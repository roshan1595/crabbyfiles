//! XMP metadata (title / description / keywords / rating /
//! label / creator) embedded in JPEG APP1, PNG `iTXt`
//! (compressed or not), WebP `XMP ` chunks, TIFF/BigTIFF tag
//! 700, or a raw `.xmp` packet. IPTC-IIM likewise reads TIFF
//! tags 33723 (IIM) and 34377 (Photoshop IRB). EXIF (see
//! [`crate::exif`]) says how the photo was taken; XMP says what
//! the photographer called it — Lightroom/Bridge/DigiKam write
//! it, and the Info panel + library search should honour it.
//!
//! [`embed_xmp`] is the write half: it replaces (or inserts)
//! the XMP packet in a JPEG/PNG/WebP copy without touching
//! image data, EXIF or ICC, so a titled/rated copy can be
//! shared while the original stays untouched.
//!
//! This is a bounded, tolerant extractor, not an XML parser:
//! input is capped, fields are length-capped, entities are
//! decoded, and malformed packets yield whatever parsed (or
//! nothing), never a panic. GPS is deliberately not read here —
//! location stays behind the EXIF location grant.

use crate::exif::Fields;

/// Cap on the XMP packet examined.
pub const MAX_XMP_BYTES: usize = 1024 * 1024;
const MAX_FIELD_CHARS: usize = 512;
const MAX_KEYWORDS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct XmpMetadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub creator: Option<String>,
    pub rights: Option<String>,
    pub keywords: Vec<String>,
    /// xmp:Rating, -1 (rejected) or 0..=5.
    pub rating: Option<i8>,
    pub label: Option<String>,
    pub create_date: Option<String>,
}

impl XmpMetadata {
    pub fn is_empty(&self) -> bool {
        *self == XmpMetadata::default()
    }

    /// Info-panel rows, in display order.
    pub fn fields(&self) -> Fields {
        let mut out = Vec::new();
        for (label, value) in [("Title", &self.title), ("Description", &self.description)] {
            if let Some(v) = value {
                if !v.is_empty() {
                    out.push((label.to_string(), v.clone()));
                }
            }
        }
        if !self.keywords.is_empty() {
            out.push(("Keywords".into(), self.keywords.join(", ")));
        }
        if let Some(v) = &self.creator {
            out.push(("Creator".into(), v.clone()));
        }
        if let Some(rating) = self.rating {
            out.push((
                "XMP rating".into(),
                if rating < 0 {
                    "Rejected".to_string()
                } else {
                    format!("{rating} / 5")
                },
            ));
        }
        for (label, value) in [
            ("Label", &self.label),
            ("Created", &self.create_date),
            ("Rights", &self.rights),
        ] {
            if let Some(v) = value {
                if !v.is_empty() {
                    out.push((label.to_string(), v.clone()));
                }
            }
        }
        out
    }
}

/// Locate the embedded XMP packet, if any.
pub fn extract_xmp(data: &[u8]) -> Option<String> {
    let packet: std::borrow::Cow<'_, [u8]> = if data.starts_with(&[0xFF, 0xD8]) {
        jpeg_xmp(data)?.into()
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        png_xmp(data)?.into()
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        webp_xmp(data)?.into()
    } else if is_tiff_container(data) {
        tiff_tag_bytes(data, 700, MAX_XMP_BYTES)?.into()
    } else if data.starts_with(b"<?xpacket") || data.starts_with(b"<x:xmpmeta") {
        data.into()
    } else {
        return None;
    };
    let capped = &packet[..packet.len().min(MAX_XMP_BYTES)];
    Some(String::from_utf8_lossy(capped).into_owned())
}

pub(crate) fn is_tiff_container(data: &[u8]) -> bool {
    data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(b"II+\0")
        || data.starts_with(b"MM\0+")
}

/// Raw bytes of one IFD0 tag in a classic TIFF or BigTIFF,
/// capped at `cap`. Types are read as bytes regardless of the
/// declared type (XMP/IPTC/ICC payloads are BYTE/UNDEFINED);
/// count is the byte count for those types. Bounded and
/// hostile-safe: every offset is checked, entry count capped.
pub(crate) fn tiff_tag_bytes(data: &[u8], want: u16, cap: usize) -> Option<Vec<u8>> {
    let le = match data.get(0..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16v = |b: &[u8]| -> Option<u16> {
        let a: [u8; 2] = b.get(..2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    };
    let u32v = |b: &[u8]| -> Option<u32> {
        let a: [u8; 4] = b.get(..4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    };
    let u64v = |b: &[u8]| -> Option<u64> {
        let a: [u8; 8] = b.get(..8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        })
    };
    let magic = u16v(data.get(2..4)?)?;
    let (big, ifd) = match magic {
        42 => (false, u32v(data.get(4..8)?)? as usize),
        43 => {
            // BigTIFF: offset size 8, reserved 0, u64 IFD offset.
            if u16v(data.get(4..6)?)? != 8 || u16v(data.get(6..8)?)? != 0 {
                return None;
            }
            (true, usize::try_from(u64v(data.get(8..16)?)?).ok()?)
        }
        _ => return None,
    };
    // The IFD must lie inside the file, past the header.
    // Checking this before any `ifd + n` arithmetic is what
    // keeps a forged BigTIFF offset near usize::MAX from
    // overflowing (panic in debug, wrap in release).
    let header_len = if big { 16 } else { 8 };
    if ifd < header_len || ifd >= data.len() {
        return None;
    }
    let (count, entry_len, inline_max) = if big {
        (
            usize::try_from(u64v(data.get(ifd..ifd.checked_add(8)?)?)?).ok()?,
            20usize,
            8usize,
        )
    } else {
        (
            u16v(data.get(ifd..ifd.checked_add(2)?)?)? as usize,
            12usize,
            4usize,
        )
    };
    if count > 4096 {
        return None;
    }
    let entries_at = ifd.checked_add(if big { 8 } else { 2 })?;
    let mut found: Option<Vec<u8>> = None;
    for i in 0..count {
        let at = entries_at.checked_add(i.checked_mul(entry_len)?)?;
        let e = data.get(at..at.checked_add(entry_len)?)?;
        if u16v(e)? != want {
            continue;
        }
        // A second entry for the same tag makes the payload
        // ambiguous; first-wins would let entry order decide
        // which ICC/XMP/IPTC the viewer believes.
        if found.is_some() {
            return None;
        }
        let ty = u16v(&e[2..4])?;
        let unit: usize = match ty {
            1 | 2 | 6 | 7 => 1,
            3 | 8 => 2,
            4 | 9 | 11 | 13 => 4,
            5 | 10 | 12 | 16 | 17 | 18 => 8,
            _ => return None,
        };
        let n = if big {
            u64v(&e[4..12])?
        } else {
            u32v(&e[4..8])? as u64
        };
        let total = usize::try_from(n.checked_mul(unit as u64)?).ok()?;
        if total > cap {
            return None;
        }
        found = Some(if total <= inline_max {
            let field = if big { &e[12..20] } else { &e[8..12] };
            field[..total].to_vec()
        } else {
            let off = if big {
                usize::try_from(u64v(&e[12..20])?).ok()?
            } else {
                u32v(&e[8..12])? as usize
            };
            data.get(off..off.checked_add(total)?)?.to_vec()
        });
    }
    found
}

fn jpeg_xmp(data: &[u8]) -> Option<&[u8]> {
    const NS: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
    let mut pos = 2usize;
    loop {
        if data.get(pos) != Some(&0xFF) {
            return None;
        }
        let marker = *data.get(pos + 1)?;
        if marker == 0xDA || marker == 0xD9 {
            return None;
        }
        let len = u16::from_be_bytes([*data.get(pos + 2)?, *data.get(pos + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        let seg = data.get(pos + 4..pos + 2 + len)?;
        if marker == 0xE1 && seg.starts_with(NS) {
            return Some(&seg[NS.len()..]);
        }
        pos += 2 + len;
    }
}

fn png_xmp(data: &[u8]) -> Option<Vec<u8>> {
    // iTXt: keyword\0 compression-flag compression-method
    // language\0 translated\0 text. Compressed text is a zlib
    // stream, inflated with the render crate's decoder capped
    // at MAX_XMP_BYTES so a zip-bomb packet cannot expand past
    // what the parser would examine anyway.
    let mut pos = 8usize;
    loop {
        let len = u32::from_be_bytes(data.get(pos..pos + 4)?.try_into().ok()?) as usize;
        let kind = data.get(pos + 4..pos + 8)?;
        let chunk = data.get(pos + 8..pos.checked_add(8)?.checked_add(len)?)?;
        if kind == b"iTXt" && chunk.starts_with(b"XML:com.adobe.xmp\0") {
            let rest = &chunk[b"XML:com.adobe.xmp\0".len()..];
            if rest.len() < 2 || rest[1] != 0 {
                return None; // unknown compression method
            }
            let compressed = rest[0] != 0;
            let rest = &rest[2..];
            let lang_end = rest.iter().position(|&b| b == 0)?;
            let rest = &rest[lang_end + 1..];
            let translated_end = rest.iter().position(|&b| b == 0)?;
            let text = &rest[translated_end + 1..];
            return if compressed {
                render::image::inflate_zlib_limited(text, MAX_XMP_BYTES).ok()
            } else {
                Some(text[..text.len().min(MAX_XMP_BYTES)].to_vec())
            };
        }
        if kind == b"IEND" {
            return None;
        }
        pos = pos.checked_add(12)?.checked_add(len)?;
    }
}

fn webp_xmp(data: &[u8]) -> Option<&[u8]> {
    let mut pos = 12usize;
    loop {
        let kind = data.get(pos..pos + 4)?;
        let len = u32::from_le_bytes(data.get(pos + 4..pos + 8)?.try_into().ok()?) as usize;
        let chunk = data.get(pos + 8..pos + 8 + len)?;
        if kind == b"XMP " {
            return Some(chunk);
        }
        pos += 8 + len + (len % 2);
    }
}

/// Parse the fields the viewer surfaces from an XMP packet.
/// Handles both attribute form (`xmp:Rating="4"`) and element
/// form (`<xmp:Rating>4</xmp:Rating>`), and rdf:Alt/Bag/Seq
/// `rdf:li` lists for dc:title/description/subject/creator.
pub fn parse_xmp(xml: &str) -> XmpMetadata {
    // Cap on a char boundary: slicing at exactly
    // MAX_XMP_BYTES panics when a multibyte character
    // straddles the cap (Leap-2 review).
    let mut cap = xml.len().min(MAX_XMP_BYTES);
    while cap > 0 && !xml.is_char_boundary(cap) {
        cap -= 1;
    }
    let xml = &xml[..cap];
    XmpMetadata {
        title: first_li(xml, "dc:title").or_else(|| element_text(xml, "dc:title")),
        description: first_li(xml, "dc:description")
            .or_else(|| element_text(xml, "dc:description")),
        creator: first_li(xml, "dc:creator").or_else(|| element_text(xml, "dc:creator")),
        rights: first_li(xml, "dc:rights").or_else(|| element_text(xml, "dc:rights")),
        keywords: all_li(xml, "dc:subject"),
        rating: attr_value(xml, "xmp:Rating")
            .or_else(|| element_text(xml, "xmp:Rating"))
            .and_then(|v| v.trim().parse::<i8>().ok())
            .filter(|r| (-1..=5).contains(r)),
        label: attr_value(xml, "xmp:Label").or_else(|| element_text(xml, "xmp:Label")),
        create_date: attr_value(xml, "xmp:CreateDate")
            .or_else(|| element_text(xml, "xmp:CreateDate")),
    }
}

/// Convenience: extract + parse in one call.
pub fn xmp_metadata(data: &[u8]) -> XmpMetadata {
    extract_xmp(data)
        .map(|xml| parse_xmp(&xml))
        .unwrap_or_default()
}

fn clean(raw: &str) -> Option<String> {
    // Bound the work: fields cap at MAX_FIELD_CHARS, so only a
    // bounded prefix (entities are <=10 bytes/char) can matter.
    let raw = raw.trim_start();
    let mut cap = raw.len().min(MAX_FIELD_CHARS * 16);
    while cap > 0 && !raw.is_char_boundary(cap) {
        cap -= 1;
    }
    let decoded = decode_entities(&raw[..cap]);
    let text = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    let text: String = text.chars().take(MAX_FIELD_CHARS).collect();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        // Search only the entity window: find(';') over the whole
        // tail is quadratic on '&'-dense hostile packets with no
        // semicolons.
        let window = &tail[..tail.len().min(11)];
        let Some(semi) = window.find(';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Inner XML of `<tag ...>...</tag>`, first occurrence.
fn element_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut rest = xml;
    loop {
        // A lookalike (`<dc:titlex>`) before the real element
        // must not veto the search, and a self-closing real
        // element must not hide a later valued one.
        let start = rest.find(&open)? + open.len();
        let after = &rest[start..];
        // Next char must end the tag name (space, '>' or '/').
        match after.chars().next() {
            Some(c) if c.is_whitespace() || c == '>' || c == '/' => {}
            _ => {
                rest = after;
                continue;
            }
        }
        let Some(gt) = after.find('>') else {
            return None;
        };
        if after[..gt].ends_with('/') {
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        let end = body.find(&close)?;
        return Some(&body[..end]);
    }
}

/// Text of `<tag>text</tag>` with nested markup stripped.
fn element_text(xml: &str, tag: &str) -> Option<String> {
    let inner = element_inner(xml, tag)?;
    clean(&strip_tags(inner))
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// All `rdf:li` texts inside `<tag>...</tag>`, capped.
fn all_li(xml: &str, tag: &str) -> Vec<String> {
    let Some(inner) = element_inner(xml, tag) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut rest = inner;
    while out.len() < MAX_KEYWORDS {
        let Some(at) = rest.find("<rdf:li") else {
            break;
        };
        let after = &rest[at + 7..];
        // `<rdf:lix>` is not an li element.
        match after.chars().next() {
            Some(c) if c.is_whitespace() || c == '>' || c == '/' => {}
            _ => {
                rest = after;
                continue;
            }
        }
        let Some(gt) = after.find('>') else { break };
        if after[..gt].ends_with('/') {
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        let Some(end) = body.find("</rdf:li>") else {
            break;
        };
        if let Some(text) = clean(&strip_tags(&body[..end])) {
            if !out.contains(&text) {
                out.push(text);
            }
        }
        rest = &body[end + 9..];
    }
    out
}

fn first_li(xml: &str, tag: &str) -> Option<String> {
    all_li(xml, tag).into_iter().next()
}

/// Attribute value `name="..."` or `name='...'`, first match.
fn attr_value(xml: &str, name: &str) -> Option<String> {
    // Search past lookalikes (`xmp:RatingExtra=`, the name
    // mentioned in text) instead of letting the first textual
    // hit veto a real attribute later in the packet. The name
    // must start at a word boundary (whitespace, as in a tag).
    let mut rest = xml;
    loop {
        let at = rest.find(name)?;
        let boundary = at == 0
            || rest[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_whitespace());
        let tail = &rest[at + name.len()..];
        if boundary {
            if let Some(v) = tail.trim_start().strip_prefix('=') {
                let v = v.trim_start();
                if let Some(quote) = v.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    let body = &v[quote.len_utf8()..];
                    if let Some(end) = body.find(quote) {
                        return clean(&body[..end]);
                    }
                }
            }
        }
        rest = tail;
    }
}

// ------------------------------------------------------------ IPTC-IIM

/// IPTC-IIM (legacy Photoshop/press metadata): headline,
/// caption, keywords, byline, credit, copyright, city/country
/// and date created, from a JPEG APP13 Photoshop IRB
/// (resource 0x0404), a raw IIM stream, or a TIFF Photoshop
/// tag payload passed through as bytes. Bounded and tolerant
/// like the XMP extractor: malformed records stop the parse,
/// fields are capped, never a panic.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IptcMetadata {
    pub headline: Option<String>,
    pub caption: Option<String>,
    pub keywords: Vec<String>,
    pub byline: Option<String>,
    pub credit: Option<String>,
    pub copyright: Option<String>,
    pub city: Option<String>,
    pub country: Option<String>,
    pub date_created: Option<String>,
}

impl IptcMetadata {
    pub fn is_empty(&self) -> bool {
        *self == IptcMetadata::default()
    }

    /// Info-panel rows, in display order.
    pub fn fields(&self) -> Fields {
        let mut out = Vec::new();
        for (label, value) in [("Headline", &self.headline), ("Caption", &self.caption)] {
            if let Some(v) = value {
                if !v.is_empty() {
                    out.push((label.to_string(), v.clone()));
                }
            }
        }
        if !self.keywords.is_empty() {
            out.push(("IPTC keywords".into(), self.keywords.join(", ")));
        }
        for (label, value) in [
            ("Byline", &self.byline),
            ("Credit", &self.credit),
            ("City", &self.city),
            ("Country", &self.country),
            ("Date created", &self.date_created),
            ("Copyright", &self.copyright),
        ] {
            if let Some(v) = value {
                if !v.is_empty() {
                    out.push((label.to_string(), v.clone()));
                }
            }
        }
        out
    }
}

/// Extract IPTC from a whole file's bytes (JPEG APP13, TIFF
/// tag 33723 IIM / 34377 Photoshop IRB, or a raw IIM stream
/// starting with the 0x1C record tag).
pub fn iptc_metadata(data: &[u8]) -> IptcMetadata {
    if is_tiff_container(data) {
        if let Some(iim) = tiff_tag_bytes(data, 33723, MAX_XMP_BYTES) {
            return parse_iim(&iim);
        }
        if let Some(irb) = tiff_tag_bytes(data, 34377, MAX_XMP_BYTES) {
            if let Some(iim) = photoshop_irb_iptc(&irb) {
                return parse_iim(iim);
            }
        }
        return IptcMetadata::default();
    }
    if data.starts_with(&[0xFF, 0xD8]) {
        if let Some(iim) = jpeg_iptc(data) {
            return parse_iim(iim);
        }
        return IptcMetadata::default();
    }
    if data.first() == Some(&0x1C) {
        return parse_iim(data);
    }
    IptcMetadata::default()
}

fn jpeg_iptc(data: &[u8]) -> Option<&[u8]> {
    const NS: &[u8] = b"Photoshop 3.0\0";
    let mut pos = 2usize;
    loop {
        if data.get(pos) != Some(&0xFF) {
            return None;
        }
        let marker = *data.get(pos + 1)?;
        if marker == 0xDA || marker == 0xD9 {
            return None;
        }
        let len = u16::from_be_bytes([*data.get(pos + 2)?, *data.get(pos + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        let seg = data.get(pos + 4..pos + 2 + len)?;
        if marker == 0xED && seg.starts_with(NS) {
            return photoshop_irb_iptc(&seg[NS.len()..]);
        }
        pos += 2 + len;
    }
}

/// Walk Photoshop Image Resource Blocks to resource 0x0404
/// (IPTC-NAA record). Blocks: "8BIM", u16 id, Pascal name
/// padded to even, u32 size, data padded to even.
fn photoshop_irb_iptc(mut data: &[u8]) -> Option<&[u8]> {
    while data.len() >= 7 {
        if &data[0..4] != b"8BIM" {
            return None;
        }
        let id = u16::from_be_bytes([data[4], data[5]]);
        let name_len = data[6] as usize;
        // Name field is padded to make its total size even
        // (a zero length still occupies one pad byte).
        let name_field = if name_len == 0 {
            2
        } else {
            (1 + name_len + 1) & !1
        };
        let size_at = 6 + name_field;
        if data.len() < size_at + 4 {
            return None;
        }
        let size = u32::from_be_bytes(data[size_at..size_at + 4].try_into().ok()?) as usize;
        let start = size_at + 4;
        let block = data.get(start..start.checked_add(size)?)?;
        if id == 0x0404 {
            return Some(block);
        }
        let advance = start + size + (size & 1);
        data = data.get(advance..)?;
    }
    None
}

/// Parse an IIM dataset stream: 0x1C, record, dataset,
/// u16 length (high bit = extended length form).
pub fn parse_iim(data: &[u8]) -> IptcMetadata {
    let mut out = IptcMetadata::default();
    let mut pos = 0usize;
    let capped = &data[..data.len().min(MAX_XMP_BYTES)];
    while pos + 5 <= capped.len() {
        if capped[pos] != 0x1C {
            break;
        }
        let record = capped[pos + 1];
        let dataset = capped[pos + 2];
        let raw_len = u16::from_be_bytes([capped[pos + 3], capped[pos + 4]]) as usize;
        pos += 5;
        let len = if raw_len & 0x8000 != 0 {
            let len_bytes = raw_len & 0x7fff;
            if len_bytes == 0 || len_bytes > 4 || pos + len_bytes > capped.len() {
                break;
            }
            let mut value = 0usize;
            for &b in &capped[pos..pos + len_bytes] {
                value = (value << 8) | b as usize;
            }
            pos += len_bytes;
            value
        } else {
            raw_len
        };
        let Some(value) = capped.get(pos..pos.saturating_add(len)) else {
            break;
        };
        pos += len;
        if record != 2 {
            continue;
        }
        let text = String::from_utf8_lossy(value)
            .trim()
            .chars()
            .take(MAX_FIELD_CHARS)
            .collect::<String>();
        if text.is_empty() {
            continue;
        }
        match dataset {
            5 => out.headline = Some(text),
            25 => {
                if out.keywords.len() < MAX_KEYWORDS && !out.keywords.contains(&text) {
                    out.keywords.push(text);
                }
            }
            55 => out.date_created = Some(format_iim_date(&text)),
            80 => out.byline = Some(text),
            90 => out.city = Some(text),
            101 => out.country = Some(text),
            110 => out.credit = Some(text),
            116 => out.copyright = Some(text),
            120 => out.caption = Some(text),
            _ => {}
        }
    }
    out
}

fn format_iim_date(text: &str) -> String {
    // CCYYMMDD -> CCYY-MM-DD only for a real calendar date:
    // 99999999 formatted as 9999-99-99 is a false claim.
    if text.len() == 8 && text.bytes().all(|b| b.is_ascii_digit()) {
        let year: u32 = text[0..4].parse().unwrap_or(0);
        let month: u32 = text[4..6].parse().unwrap_or(0);
        let day: u32 = text[6..8].parse().unwrap_or(0);
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 0,
        };
        if (1..=days).contains(&day) {
            return format!("{}-{}-{}", &text[0..4], &text[4..6], &text[6..8]);
        }
    }
    text.to_string()
}

// ------------------------------------------------------ metadata strip

/// What a strip removed, for honest UI/agent reporting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StripReport {
    pub format: &'static str,
    pub removed: Vec<String>,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

/// Remove embedded metadata (EXIF/XMP/IPTC/comments/text and
/// ancillary descriptive chunks) from JPEG, PNG or WebP
/// bytes without touching the image data, for privacy-safe
/// sharing. ICC profiles are kept (they describe colour, not
/// the photographer) unless `strip_icc` is set. Returns the
/// cleaned bytes plus a report; unknown formats are a named
/// error, never a silent copy.
pub fn strip_metadata(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    if data.starts_with(&[0xFF, 0xD8]) {
        strip_jpeg(data, strip_icc)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        strip_png(data, strip_icc)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        strip_webp(data, strip_icc)
    } else {
        Err("strip metadata: only JPEG, PNG and WebP containers are supported".into())
    }
}

fn strip_jpeg(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    let mut out = vec![0xFF, 0xD8];
    let mut removed = Vec::new();
    let mut pos = 2usize;
    loop {
        // Find the next marker (skip fill 0xFF bytes).
        if data.get(pos) != Some(&0xFF) {
            return Err("strip metadata: malformed JPEG (expected marker)".into());
        }
        let mut marker_at = pos + 1;
        while data.get(marker_at) == Some(&0xFF) {
            marker_at += 1;
        }
        let marker = *data
            .get(marker_at)
            .ok_or("strip metadata: truncated JPEG")?;
        if marker == 0xDA {
            // Start of scan: copy the SOS header, then entropy
            // data up to the next real marker (FF 00 is a
            // stuffed data byte, FF D0-D7 restarts, FF fill
            // bytes pad). Progressive JPEGs interleave further
            // segments (and further scans) after entropy data,
            // and anything after EOI is not image data at all:
            // copying to EOF verbatim would smuggle appended
            // or interleaved metadata through a "stripped"
            // file, so resume the segment walk instead.
            let len_at = marker_at + 1;
            let len = u16::from_be_bytes([
                *data.get(len_at).ok_or("strip metadata: truncated JPEG")?,
                *data
                    .get(len_at + 1)
                    .ok_or("strip metadata: truncated JPEG")?,
            ]) as usize;
            if len < 2 || len_at + len > data.len() {
                return Err("strip metadata: truncated JPEG scan header".into());
            }
            let entropy_at = len_at + len;
            out.extend_from_slice(&data[pos..entropy_at]);
            let mut i = entropy_at;
            let end = loop {
                if i + 1 >= data.len() {
                    break data.len();
                }
                if data[i] == 0xFF {
                    match data[i + 1] {
                        0x00 | 0xD0..=0xD7 => i += 2,
                        0xFF => i += 1, // fill byte
                        _ => break i,
                    }
                } else {
                    i += 1;
                }
            };
            out.extend_from_slice(&data[entropy_at..end]);
            if end >= data.len() {
                break;
            }
            pos = end;
            continue;
        }
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            if marker_at + 1 < data.len() && !removed.iter().any(|r| r == "trailing data after EOI")
            {
                removed.push("trailing data after EOI".to_string());
            }
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.extend_from_slice(&[0xFF, marker]);
            pos = marker_at + 1;
            continue;
        }
        let len_at = marker_at + 1;
        let len = u16::from_be_bytes([
            *data.get(len_at).ok_or("strip metadata: truncated JPEG")?,
            *data
                .get(len_at + 1)
                .ok_or("strip metadata: truncated JPEG")?,
        ]) as usize;
        if len < 2 {
            return Err("strip metadata: malformed JPEG segment length".into());
        }
        let seg_end = len_at + len;
        let seg = data
            .get(len_at + 2..seg_end)
            .ok_or("strip metadata: truncated JPEG segment")?;
        let label = match marker {
            0xE0 => None, // JFIF header: keep
            0xE1 if seg.starts_with(b"Exif\0\0") => Some("EXIF"),
            0xE1 if seg.starts_with(b"http://ns.adobe.com/xap/1.0/") => Some("XMP"),
            0xE1 => Some("APP1"),
            0xE2 if seg.starts_with(b"ICC_PROFILE\0") => {
                if strip_icc {
                    Some("ICC profile")
                } else {
                    None
                }
            }
            0xED => Some("Photoshop/IPTC"),
            0xEE => Some("Adobe APP14"),
            0xFE => Some("comment"),
            0xE3..=0xEF => Some("APPn metadata"),
            _ => None,
        };
        match label {
            Some(name) => {
                if !removed.iter().any(|r| r == name) {
                    removed.push(name.to_string());
                }
            }
            None => out.extend_from_slice(&data[pos..seg_end]),
        }
        pos = seg_end;
    }
    Ok((
        out.clone(),
        StripReport {
            format: "JPEG",
            removed,
            bytes_before: data.len(),
            bytes_after: out.len(),
        },
    ))
}

fn strip_png(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    let mut out = data[..8].to_vec();
    let mut removed = Vec::new();
    let mut pos = 8usize;
    let mut first = true;
    loop {
        if pos + 8 > data.len() {
            return Err("strip metadata: truncated PNG".into());
        }
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let kind = &data[pos + 4..pos + 8];
        let end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .filter(|&e| e <= data.len())
            .ok_or("strip metadata: truncated PNG chunk")?;
        // A PNG whose first chunk is not IHDR, or whose CRCs
        // do not verify, is corrupt: reporting a clean strip
        // of it would be a false-ready claim.
        if first && kind != b"IHDR" {
            return Err("strip metadata: PNG does not start with IHDR".into());
        }
        first = false;
        let stored_crc = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
        if png_crc32(kind, &data[pos + 8..end - 4]) != stored_crc {
            return Err("strip metadata: PNG chunk CRC mismatch".into());
        }
        let label = match kind {
            b"eXIf" => Some("EXIF"),
            b"tEXt" | b"iTXt" | b"zTXt" => Some("text/XMP"),
            b"tIME" => Some("timestamp"),
            b"iCCP" if strip_icc => Some("ICC profile"),
            _ => None,
        };
        match label {
            Some(name) => {
                if !removed.iter().any(|r| r == name) {
                    removed.push(name.to_string());
                }
            }
            None => out.extend_from_slice(&data[pos..end]),
        }
        pos = end;
        if kind == b"IEND" {
            break;
        }
    }
    Ok((
        out.clone(),
        StripReport {
            format: "PNG",
            removed,
            bytes_before: data.len(),
            bytes_after: out.len(),
        },
    ))
}

fn strip_webp(data: &[u8], strip_icc: bool) -> Result<(Vec<u8>, StripReport), String> {
    let mut chunks: Vec<u8> = Vec::new();
    let mut removed = Vec::new();
    let mut pos = 12usize;
    while pos + 8 <= data.len() {
        let kind = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let padded = len + (len & 1);
        let end = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(padded))
            .filter(|&e| e <= data.len())
            .ok_or("strip metadata: truncated WebP chunk")?;
        let label = match kind {
            b"EXIF" => Some("EXIF"),
            b"XMP " => Some("XMP"),
            b"ICCP" if strip_icc => Some("ICC profile"),
            _ => None,
        };
        match label {
            Some(name) => {
                if !removed.iter().any(|r| r == name) {
                    removed.push(name.to_string());
                }
            }
            None => {
                if kind == b"VP8X" && len >= 1 {
                    // Clear EXIF/XMP/ICC feature flags we removed.
                    let mut chunk = data[pos..end].to_vec();
                    if !strip_icc {
                        chunk[8] &= !0b0000_1100; // EXIF | XMP bits
                    } else {
                        chunk[8] &= !0b0010_1100; // + ICC bit
                    }
                    chunks.extend_from_slice(&chunk);
                } else {
                    chunks.extend_from_slice(&data[pos..end]);
                }
            }
        }
        pos = end;
    }
    let mut out = Vec::with_capacity(12 + chunks.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&chunks);
    Ok((
        out.clone(),
        StripReport {
            format: "WebP",
            removed,
            bytes_before: data.len(),
            bytes_after: out.len(),
        },
    ))
}

// ------------------------------------------------------ XMP embed (write)

/// What an embed did, for honest UI/agent reporting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmbedReport {
    pub format: &'static str,
    /// An existing XMP packet was replaced (vs inserted).
    pub replaced_existing: bool,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

fn bounded_field(value: &Option<String>) -> Option<String> {
    let v = value.as_deref()?.trim();
    if v.is_empty() {
        return None;
    }
    Some(v.chars().take(MAX_FIELD_CHARS).collect())
}

/// Serialize metadata as a standard XMP packet (the same shape
/// [`parse_xmp`] and Lightroom/Bridge read). Fields are capped
/// like the parser caps them; an out-of-range rating is a named
/// error rather than a silently clamped lie.
pub fn build_xmp_packet(meta: &XmpMetadata) -> Result<String, String> {
    if let Some(rating) = meta.rating {
        if !(-1..=5).contains(&rating) {
            return Err(format!("XMP rating {rating} out of range -1..=5"));
        }
    }
    let mut attrs = String::new();
    if let Some(rating) = meta.rating {
        attrs.push_str(&format!(" xmp:Rating=\"{rating}\""));
    }
    if let Some(label) = bounded_field(&meta.label) {
        attrs.push_str(&format!(" xmp:Label=\"{}\"", xml_escape(&label)));
    }
    let mut body = String::new();
    let alt = |tag: &str, value: &Option<String>, body: &mut String| {
        if let Some(v) = bounded_field(value) {
            body.push_str(&format!(
                "   <{tag}><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></{tag}>\n",
                xml_escape(&v)
            ));
        }
    };
    alt("dc:title", &meta.title, &mut body);
    alt("dc:description", &meta.description, &mut body);
    alt("dc:rights", &meta.rights, &mut body);
    if let Some(creator) = bounded_field(&meta.creator) {
        body.push_str(&format!(
            "   <dc:creator><rdf:Seq><rdf:li>{}</rdf:li></rdf:Seq></dc:creator>\n",
            xml_escape(&creator)
        ));
    }
    let keywords: Vec<String> = meta
        .keywords
        .iter()
        .filter_map(|k| bounded_field(&Some(k.clone())))
        .take(MAX_KEYWORDS)
        .collect();
    if !keywords.is_empty() {
        body.push_str("   <dc:subject><rdf:Bag>");
        for k in &keywords {
            body.push_str(&format!("<rdf:li>{}</rdf:li>", xml_escape(k)));
        }
        body.push_str("</rdf:Bag></dc:subject>\n");
    }
    if let Some(date) = bounded_field(&meta.create_date) {
        body.push_str(&format!(
            "   <xmp:CreateDate>{}</xmp:CreateDate>\n",
            xml_escape(&date)
        ));
    }
    if body.is_empty() && attrs.is_empty() {
        return Err("XMP embed: no metadata fields to write".into());
    }
    Ok(format!(
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n  <rdf:Description rdf:about=\"\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"{attrs}>\n{body}  </rdf:Description>\n </rdf:RDF>\n</x:xmpmeta>"
    ))
}

/// Replace or insert the XMP packet in JPEG, PNG or WebP bytes,
/// preserving image data, EXIF and ICC exactly. A simple
/// lossy/lossless WebP is promoted to an extended container:
/// a VP8X chunk is synthesized from the bitstream's own canvas
/// dimensions (and the VP8L alpha flag), which is exactly the
/// wrapping libwebp performs. A WebP whose first chunk is
/// neither VP8, VP8L nor VP8X, or whose header is truncated,
/// is a named error. Returns the new bytes plus a report.
pub fn embed_xmp(data: &[u8], meta: &XmpMetadata) -> Result<(Vec<u8>, EmbedReport), String> {
    let packet = build_xmp_packet(meta)?;
    if data.starts_with(&[0xFF, 0xD8]) {
        embed_jpeg(data, &packet)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        embed_png(data, &packet)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        embed_webp(data, &packet)
    } else {
        Err("embed XMP: only JPEG, PNG and WebP containers are supported".into())
    }
}

fn embed_jpeg(data: &[u8], packet: &str) -> Result<(Vec<u8>, EmbedReport), String> {
    const NS: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
    let payload_len = NS.len() + packet.len();
    if payload_len + 2 > u16::MAX as usize {
        return Err("embed XMP: packet too large for one JPEG APP1 segment".into());
    }
    // Walk segments, dropping any existing XMP APP1, and note
    // where the JFIF APP0 ends so the new APP1 follows it.
    let mut segments: Vec<&[u8]> = Vec::new();
    let mut replaced = false;
    let mut insert_at = 0usize;
    let mut pos = 2usize;
    loop {
        if data.get(pos) != Some(&0xFF) {
            return Err("embed XMP: malformed JPEG (expected marker)".into());
        }
        let mut marker_at = pos + 1;
        while data.get(marker_at) == Some(&0xFF) {
            marker_at += 1;
        }
        let marker = *data.get(marker_at).ok_or("embed XMP: truncated JPEG")?;
        if marker == 0xDA || marker == 0xD9 {
            segments.push(&data[pos..]);
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            segments.push(&data[pos..marker_at + 1]);
            pos = marker_at + 1;
            continue;
        }
        let len_at = marker_at + 1;
        let len = u16::from_be_bytes([
            *data.get(len_at).ok_or("embed XMP: truncated JPEG")?,
            *data.get(len_at + 1).ok_or("embed XMP: truncated JPEG")?,
        ]) as usize;
        if len < 2 {
            return Err("embed XMP: malformed JPEG segment length".into());
        }
        let seg_end = len_at + len;
        let seg = data
            .get(len_at + 2..seg_end)
            .ok_or("embed XMP: truncated JPEG segment")?;
        if marker == 0xE1 && seg.starts_with(NS) {
            replaced = true;
        } else {
            if marker == 0xE0 && segments.is_empty() {
                insert_at = 1; // after JFIF APP0
            }
            segments.push(&data[pos..seg_end]);
        }
        pos = seg_end;
    }
    let mut app1 = vec![0xFF, 0xE1];
    app1.extend_from_slice(&((payload_len + 2) as u16).to_be_bytes());
    app1.extend_from_slice(NS);
    app1.extend_from_slice(packet.as_bytes());
    let mut out = vec![0xFF, 0xD8];
    for (i, seg) in segments.iter().enumerate() {
        if i == insert_at {
            out.extend_from_slice(&app1);
        }
        out.extend_from_slice(seg);
    }
    if insert_at >= segments.len() {
        out.extend_from_slice(&app1);
    }
    Ok((
        out.clone(),
        EmbedReport {
            format: "JPEG",
            replaced_existing: replaced,
            bytes_before: data.len(),
            bytes_after: out.len(),
        },
    ))
}

fn png_crc32(kind: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in kind.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn embed_png(data: &[u8], packet: &str) -> Result<(Vec<u8>, EmbedReport), String> {
    let mut chunk_data = b"XML:com.adobe.xmp\0".to_vec();
    chunk_data.extend([0, 0, 0, 0]); // compression flag/method, language, translated
    chunk_data.extend_from_slice(packet.as_bytes());
    let mut itxt = Vec::new();
    itxt.extend_from_slice(&(chunk_data.len() as u32).to_be_bytes());
    itxt.extend_from_slice(b"iTXt");
    itxt.extend_from_slice(&chunk_data);
    itxt.extend_from_slice(&png_crc32(b"iTXt", &chunk_data).to_be_bytes());

    let mut out = data[..8].to_vec();
    let mut replaced = false;
    let mut inserted = false;
    let mut pos = 8usize;
    let mut first = true;
    loop {
        if pos + 8 > data.len() {
            return Err("embed XMP: truncated PNG".into());
        }
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let kind = &data[pos + 4..pos + 8];
        let end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .filter(|&e| e <= data.len())
            .ok_or("embed XMP: truncated PNG chunk")?;
        if first && kind != b"IHDR" {
            return Err("embed XMP: PNG does not start with IHDR".into());
        }
        first = false;
        let stored_crc = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
        if png_crc32(kind, &data[pos + 8..end - 4]) != stored_crc {
            return Err("embed XMP: PNG chunk CRC mismatch".into());
        }
        let is_old_xmp =
            kind == b"iTXt" && data[pos + 8..end - 4].starts_with(b"XML:com.adobe.xmp\0");
        if is_old_xmp {
            replaced = true;
        } else {
            if kind == b"IDAT" && !inserted {
                out.extend_from_slice(&itxt);
                inserted = true;
            }
            out.extend_from_slice(&data[pos..end]);
        }
        pos = end;
        if kind == b"IEND" {
            break;
        }
    }
    if !inserted {
        return Err("embed XMP: PNG has no IDAT (not an image)".into());
    }
    Ok((
        out.clone(),
        EmbedReport {
            format: "PNG",
            replaced_existing: replaced,
            bytes_before: data.len(),
            bytes_after: out.len(),
        },
    ))
}

fn embed_webp(data: &[u8], packet: &str) -> Result<(Vec<u8>, EmbedReport), String> {
    let mut chunks: Vec<u8> = Vec::new();
    let mut replaced = false;
    let mut has_vp8x = false;
    let mut pos = 12usize;
    while pos + 8 <= data.len() {
        let kind = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let padded = len + (len & 1);
        let end = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(padded))
            .filter(|&e| e <= data.len())
            .ok_or("embed XMP: truncated WebP chunk")?;
        if kind == b"XMP " {
            replaced = true;
        } else if kind == b"VP8X" && len >= 1 {
            has_vp8x = true;
            let mut chunk = data[pos..end].to_vec();
            chunk[8] |= 0b0000_0100; // XMP feature flag
            chunks.extend_from_slice(&chunk);
        } else {
            chunks.extend_from_slice(&data[pos..end]);
        }
        pos = end;
    }
    if !has_vp8x {
        // Promote simple -> extended: synthesize VP8X from the
        // first chunk's bitstream header. `chunks` currently
        // holds every original chunk verbatim (XMP excluded,
        // which a simple file cannot validly carry anyway).
        let (width, height, alpha) = webp_simple_canvas(&chunks)
            .ok_or("embed XMP: WebP has no VP8X and its VP8/VP8L header is unreadable")?;
        let mut vp8x = Vec::with_capacity(18);
        vp8x.extend_from_slice(b"VP8X");
        vp8x.extend_from_slice(&10u32.to_le_bytes());
        vp8x.push(0b0000_0100 | if alpha { 0b0001_0000 } else { 0 });
        vp8x.extend_from_slice(&[0, 0, 0]);
        vp8x.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
        vp8x.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
        vp8x.extend_from_slice(&chunks);
        chunks = vp8x;
    }
    chunks.extend_from_slice(b"XMP ");
    chunks.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    chunks.extend_from_slice(packet.as_bytes());
    if packet.len() % 2 == 1 {
        chunks.push(0);
    }
    let mut out = Vec::with_capacity(12 + chunks.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&chunks);
    Ok((
        out.clone(),
        EmbedReport {
            format: "WebP",
            replaced_existing: replaced,
            bytes_before: data.len(),
            bytes_after: out.len(),
        },
    ))
}

/// Canvas size (+ alpha use) from a simple WebP's first chunk
/// payload: VP8 lossy keyframe header (frame tag, start code,
/// 14-bit dimensions) or VP8L header (signature, 14-bit
/// dimensions-minus-one, alpha flag, version). `chunks` is the
/// chunk stream starting at the first chunk header.
fn webp_simple_canvas(chunks: &[u8]) -> Option<(u32, u32, bool)> {
    let kind = chunks.get(0..4)?;
    let len = u32::from_le_bytes(chunks.get(4..8)?.try_into().ok()?) as usize;
    let body = chunks.get(8..8usize.checked_add(len)?)?;
    match kind {
        b"VP8 " => {
            // Keyframe only: frame-type bit clear, start code
            // 9D 01 2A, then scale/dimension pairs.
            if body.len() < 10 || body[0] & 1 != 0 || body[3..6] != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let w = u16::from_le_bytes(body[6..8].try_into().ok()?) & 0x3fff;
            let h = u16::from_le_bytes(body[8..10].try_into().ok()?) & 0x3fff;
            (w > 0 && h > 0).then_some((w as u32, h as u32, false))
        }
        b"VP8L" => {
            if body.len() < 5 || body[0] != 0x2f {
                return None;
            }
            let bits = u32::from_le_bytes(body[1..5].try_into().ok()?);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            let alpha = bits >> 28 & 1 != 0;
            let version = bits >> 29;
            (version == 0).then_some((w, h, alpha))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKET: &str = r#"<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:Rating="4" xmp:Label="Green">
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Dusk &amp; Coast</rdf:li></rdf:Alt></dc:title>
   <dc:description><rdf:Alt><rdf:li xml:lang="x-default">Shot on the pier &#8212; evening</rdf:li></rdf:Alt></dc:description>
   <dc:subject><rdf:Bag><rdf:li>coast</rdf:li><rdf:li>dusk</rdf:li><rdf:li>coast</rdf:li></rdf:Bag></dc:subject>
   <dc:creator><rdf:Seq><rdf:li>Tejaswi</rdf:li></rdf:Seq></dc:creator>
   <xmp:CreateDate>2026-12-15T16:29:22</xmp:CreateDate>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>"#;

    #[test]
    fn parses_lightroom_style_packet() {
        let m = parse_xmp(PACKET);
        assert_eq!(m.title.as_deref(), Some("Dusk & Coast"));
        assert_eq!(
            m.description.as_deref(),
            Some("Shot on the pier \u{2014} evening")
        );
        assert_eq!(m.keywords, vec!["coast", "dusk"]);
        assert_eq!(m.creator.as_deref(), Some("Tejaswi"));
        assert_eq!(m.rating, Some(4));
        assert_eq!(m.label.as_deref(), Some("Green"));
        assert_eq!(m.create_date.as_deref(), Some("2026-12-15T16:29:22"));
        let fields = m.fields();
        assert!(fields
            .iter()
            .any(|(l, v)| l == "Title" && v == "Dusk & Coast"));
        assert!(fields
            .iter()
            .any(|(l, v)| l == "XMP rating" && v == "4 / 5"));
    }

    #[test]
    fn element_form_and_rejected_rating() {
        let m = parse_xmp("<xmp:Rating>-1</xmp:Rating><dc:title>Plain</dc:title>");
        assert_eq!(m.rating, Some(-1));
        assert_eq!(m.title.as_deref(), Some("Plain"));
        assert!(m.fields().iter().any(|(_, v)| v == "Rejected"));
        // Out-of-range rating is dropped, not clamped into a lie.
        assert_eq!(parse_xmp(r#"xmp:Rating="9""#).rating, None);
        assert!(parse_xmp("not xml at all").is_empty());
        assert!(parse_xmp("").is_empty());
    }

    #[test]
    fn extracts_from_jpeg_png_webp() {
        // JPEG APP1.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let payload = [
            b"http://ns.adobe.com/xap/1.0/\0".as_slice(),
            PACKET.as_bytes(),
        ]
        .concat();
        jpeg.extend(((payload.len() + 2) as u16).to_be_bytes());
        jpeg.extend(&payload);
        jpeg.extend([0xFF, 0xD9]);
        assert_eq!(xmp_metadata(&jpeg).title.as_deref(), Some("Dusk & Coast"));

        // PNG iTXt (uncompressed).
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut chunk = b"XML:com.adobe.xmp\0".to_vec();
        chunk.extend([0, 0]); // compression flag/method
        chunk.push(0); // language
        chunk.push(0); // translated
        chunk.extend(PACKET.as_bytes());
        png.extend((chunk.len() as u32).to_be_bytes());
        png.extend(b"iTXt");
        png.extend(&chunk);
        png.extend([0; 4]); // CRC (not verified)
        assert_eq!(xmp_metadata(&png).rating, Some(4));

        // WebP XMP chunk (odd length exercises padding).
        let mut webp = b"RIFF".to_vec();
        webp.extend([0; 4]);
        webp.extend(b"WEBP");
        webp.extend(b"XMP ");
        webp.extend((PACKET.len() as u32).to_le_bytes());
        webp.extend(PACKET.as_bytes());
        if PACKET.len() % 2 == 1 {
            webp.push(0);
        }
        assert_eq!(xmp_metadata(&webp).keywords.len(), 2);

        assert!(xmp_metadata(b"plain bytes").is_empty());
        assert!(xmp_metadata(&[0xFF, 0xD8, 0xFF, 0xD9]).is_empty());
    }

    #[test]
    fn compressed_itxt_and_tiff_xmp_iptc_read() {
        // Compressed iTXt: zlib stored-block stream of PACKET.
        fn zlib_stored(raw: &[u8]) -> Vec<u8> {
            let mut out = vec![0x78, 0x01, 0x01];
            out.extend((raw.len() as u16).to_le_bytes());
            out.extend((!(raw.len() as u16)).to_le_bytes());
            out.extend(raw);
            let (mut a, mut b) = (1u32, 0u32);
            for &x in raw {
                a = (a + x as u32) % 65521;
                b = (b + a) % 65521;
            }
            out.extend(((b << 16) | a).to_be_bytes());
            out
        }
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut chunk = b"XML:com.adobe.xmp\0".to_vec();
        chunk.extend([1, 0, 0, 0]); // compressed, method 0, lang, translated
        chunk.extend(zlib_stored(PACKET.as_bytes()));
        png.extend((chunk.len() as u32).to_be_bytes());
        png.extend(b"iTXt");
        png.extend(&chunk);
        png.extend([0; 4]);
        assert_eq!(xmp_metadata(&png).title.as_deref(), Some("Dusk & Coast"));
        // Corrupt compressed payload degrades to empty, no panic.
        let mut bad = png.clone();
        let at = bad.len() - 6;
        bad[at] ^= 0xff;
        let _ = xmp_metadata(&bad);

        // Classic TIFF: tag 700 XMP + tag 33723 IIM.
        let iim: &[u8] = b"\x1c\x02\x05\x00\x08Headline\x1c\x02\x19\x00\x05coast";
        let build = |big: bool| -> Vec<u8> {
            // Layout: header, IFD (2 entries), XMP payload, IIM.
            let (hdr, entry) = if big { (16usize, 20usize) } else { (8, 12) };
            let ifd_len = if big {
                8 + 2 * entry + 8
            } else {
                2 + 2 * entry + 4
            };
            let xmp_at = hdr + ifd_len;
            let iim_at = xmp_at + PACKET.len() + (PACKET.len() & 1);
            let mut out = Vec::new();
            if big {
                out.extend(b"II+\0");
                out.extend(8u16.to_le_bytes());
                out.extend(0u16.to_le_bytes());
                out.extend(16u64.to_le_bytes());
                out.extend(2u64.to_le_bytes());
                for (tag, n, at) in [(700u16, PACKET.len(), xmp_at), (33723, iim.len(), iim_at)] {
                    out.extend(tag.to_le_bytes());
                    out.extend(1u16.to_le_bytes()); // BYTE
                    out.extend((n as u64).to_le_bytes());
                    out.extend((at as u64).to_le_bytes());
                }
                out.extend(0u64.to_le_bytes());
            } else {
                out.extend(b"II*\0");
                out.extend(8u32.to_le_bytes());
                out.extend(2u16.to_le_bytes());
                for (tag, n, at) in [(700u16, PACKET.len(), xmp_at), (33723, iim.len(), iim_at)] {
                    out.extend(tag.to_le_bytes());
                    out.extend(1u16.to_le_bytes());
                    out.extend((n as u32).to_le_bytes());
                    out.extend((at as u32).to_le_bytes());
                }
                out.extend(0u32.to_le_bytes());
            }
            out.extend(PACKET.as_bytes());
            if PACKET.len() & 1 == 1 {
                out.push(0);
            }
            out.extend(iim);
            out
        };
        for big in [false, true] {
            let tiff = build(big);
            assert_eq!(xmp_metadata(&tiff).rating, Some(4), "big={big}");
            let iptc = iptc_metadata(&tiff);
            assert_eq!(iptc.headline.as_deref(), Some("Headline"), "big={big}");
            assert_eq!(iptc.keywords, vec!["coast"], "big={big}");
        }
    }

    #[test]
    fn cap_straddling_multibyte_char_does_not_panic() {
        // A 3-byte char straddling the 1 MiB cap (Leap-2 review).
        let mut xml = "x".repeat(MAX_XMP_BYTES - 1);
        xml.push('\u{20ac}');
        xml.push_str("<xmp:Rating>5</xmp:Rating>");
        let _ = parse_xmp(&xml); // must not panic
    }

    #[test]
    fn hostile_packets_are_bounded() {
        let long_title = format!("<dc:title>{}</dc:title>", "x".repeat(10_000));
        let m = parse_xmp(&long_title);
        assert_eq!(m.title.unwrap().chars().count(), MAX_FIELD_CHARS);
        let many = format!(
            "<dc:subject>{}</dc:subject>",
            (0..500)
                .map(|i| format!("<rdf:li>k{i}</rdf:li>"))
                .collect::<String>()
        );
        assert_eq!(parse_xmp(&many).keywords.len(), MAX_KEYWORDS);
        // Unterminated markup yields nothing, never panics.
        assert!(parse_xmp("<dc:title><rdf:li>oops").title.is_none());
    }
    fn iim_record(dataset: u8, value: &str) -> Vec<u8> {
        let mut out = vec![0x1C, 2, dataset];
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value.as_bytes());
        out
    }

    #[test]
    fn iptc_from_photoshop_irb_and_raw_iim() {
        let mut iim = Vec::new();
        iim.extend(iim_record(5, "Harbour at dawn"));
        iim.extend(iim_record(25, "harbour"));
        iim.extend(iim_record(25, "dawn"));
        iim.extend(iim_record(80, "A. Photographer"));
        iim.extend(iim_record(55, "20261218"));
        iim.extend(iim_record(120, "Boats in the harbour."));
        let raw = iptc_metadata(&iim);
        assert_eq!(raw.headline.as_deref(), Some("Harbour at dawn"));
        assert_eq!(raw.keywords, vec!["harbour", "dawn"]);
        assert_eq!(raw.date_created.as_deref(), Some("2026-12-18"));
        // Wrap in JPEG APP13 Photoshop IRB resource 0x0404.
        let mut irb = b"8BIM".to_vec();
        irb.extend_from_slice(&0x0404u16.to_be_bytes());
        irb.extend_from_slice(&[0, 0]); // empty Pascal name + pad
        irb.extend_from_slice(&(iim.len() as u32).to_be_bytes());
        irb.extend_from_slice(&iim);
        if iim.len() % 2 == 1 {
            irb.push(0);
        }
        let mut seg = b"Photoshop 3.0\0".to_vec();
        seg.extend_from_slice(&irb);
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xED];
        jpeg.extend_from_slice(&((seg.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(&seg);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(iptc_metadata(&jpeg), raw);
        assert!(iptc_metadata(b"not an image").is_empty());
    }

    #[test]
    fn strip_metadata_jpeg_png_webp() {
        // JPEG: EXIF APP1 + comment removed, JFIF + scan kept.
        let mut jpeg = vec![0xFF, 0xD8];
        let seg = |marker: u8, body: &[u8]| {
            let mut v = vec![0xFF, marker];
            v.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
            v.extend_from_slice(body);
            v
        };
        jpeg.extend(seg(0xE0, b"JFIF\0\x01\x01"));
        jpeg.extend(seg(0xE1, b"Exif\0\0gps-data-here"));
        jpeg.extend(seg(0xFE, b"a comment"));
        jpeg.extend(seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        jpeg.extend_from_slice(&[0x11, 0x22, 0xFF, 0xD9]);
        let (clean, report) = strip_metadata(&jpeg, false).unwrap();
        assert_eq!(report.removed, vec!["EXIF", "comment"]);
        assert!(!clean.windows(3).any(|w| w == b"gps"));
        assert!(clean.windows(4).any(|w| w == b"JFIF"));
        assert!(clean.ends_with(&[0x11, 0x22, 0xFF, 0xD9]));
        // PNG: tEXt/eXIf removed, IHDR/IDAT/IEND kept.
        let chunk = |kind: &[u8; 4], body: &[u8]| {
            let mut v = (body.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(kind);
            v.extend_from_slice(body);
            v.extend_from_slice(&png_crc32(kind, body).to_be_bytes());
            v
        };
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend(chunk(b"IHDR", &[0; 13]));
        png.extend(chunk(b"tEXt", b"Author\0Someone"));
        png.extend(chunk(b"eXIf", b"II*\0"));
        png.extend(chunk(b"IDAT", &[1, 2, 3]));
        png.extend(chunk(b"IEND", &[]));
        let (clean, report) = strip_metadata(&png, false).unwrap();
        assert_eq!(report.removed, vec!["text/XMP", "EXIF"]);
        assert!(!clean.windows(6).any(|w| w == b"Someone"));
        // WebP: EXIF/XMP removed, RIFF size fixed, VP8X flags cleared.
        let wchunk = |kind: &[u8; 4], body: &[u8]| {
            let mut v = kind.to_vec();
            v.extend_from_slice(&(body.len() as u32).to_le_bytes());
            v.extend_from_slice(body);
            if body.len() % 2 == 1 {
                v.push(0);
            }
            v
        };
        let mut body = b"WEBP".to_vec();
        body.extend(wchunk(b"VP8X", &[0x2C, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        body.extend(wchunk(b"EXIF", b"II*\0gps"));
        body.extend(wchunk(b"XMP ", b"<x/>"));
        body.extend(wchunk(b"VP8 ", &[1, 2, 3, 4]));
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&(body.len() as u32).to_le_bytes());
        webp.extend_from_slice(&body);
        let (clean, report) = strip_metadata(&webp, false).unwrap();
        assert_eq!(report.removed, vec!["EXIF", "XMP"]);
        assert_eq!(clean[20] & 0x0C, 0, "EXIF/XMP flags cleared");
        let riff_len = u32::from_le_bytes(clean[4..8].try_into().unwrap()) as usize;
        assert_eq!(riff_len + 8, clean.len());
        assert!(strip_metadata(b"GIF89a....", false).is_err());
    }
    #[test]
    fn embed_xmp_roundtrips_jpeg_png_webp() {
        let meta = XmpMetadata {
            title: Some("Dusk & <Coast>".into()),
            description: Some("Shot on the pier".into()),
            creator: Some("Roshan".into()),
            rights: None,
            keywords: vec!["coast".into(), "dusk".into()],
            rating: Some(5),
            label: Some("Green".into()),
            create_date: Some("2026-12-18T22:00:00".into()),
        };
        // JPEG with JFIF APP0 + EXIF APP1 preserved.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 16];
        jpeg.extend(b"JFIF\0");
        jpeg.extend([0; 9]);
        jpeg.extend([0xFF, 0xE1, 0, 8]);
        jpeg.extend(b"Exif\0\0");
        jpeg.extend([0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0, 0x11, 0xFF, 0xD9]);
        let (out, report) = embed_xmp(&jpeg, &meta).unwrap();
        assert_eq!(report.format, "JPEG");
        assert!(!report.replaced_existing);
        assert!(out.windows(4).any(|w| w == b"Exif"), "EXIF preserved");
        let read = xmp_metadata(&out);
        assert_eq!(read.title.as_deref(), Some("Dusk & <Coast>"));
        assert_eq!(read.keywords, vec!["coast", "dusk"]);
        assert_eq!(read.rating, Some(5));
        // Re-embed replaces, does not duplicate.
        let meta2 = XmpMetadata {
            title: Some("New".into()),
            ..Default::default()
        };
        let (out2, report2) = embed_xmp(&out, &meta2).unwrap();
        assert!(report2.replaced_existing);
        assert_eq!(xmp_metadata(&out2).title.as_deref(), Some("New"));
        assert_eq!(xmp_metadata(&out2).rating, None);

        // PNG: iTXt inserted before IDAT with a real CRC.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let mut chunk = |kind: &[u8; 4], body: &[u8]| {
            png.extend((body.len() as u32).to_be_bytes());
            png.extend(kind);
            png.extend(body);
            png.extend(png_crc32(kind, body).to_be_bytes());
        };
        chunk(b"IHDR", &[0; 13]);
        chunk(b"IDAT", &[1, 2, 3]);
        chunk(b"IEND", &[]);
        let (out, report) = embed_xmp(&png, &meta).unwrap();
        assert_eq!(report.format, "PNG");
        assert_eq!(xmp_metadata(&out).creator.as_deref(), Some("Roshan"));
        let itxt_at = out.windows(4).position(|w| w == b"iTXt").unwrap();
        let idat_at = out.windows(4).position(|w| w == b"IDAT").unwrap();
        assert!(itxt_at < idat_at);

        // WebP extended: VP8X flag set, XMP appended.
        let mut webp = b"RIFF".to_vec();
        webp.extend([0; 4]);
        webp.extend(b"WEBP");
        webp.extend(b"VP8X");
        webp.extend(10u32.to_le_bytes());
        webp.extend([0; 10]);
        webp.extend(b"VP8L");
        webp.extend(4u32.to_le_bytes());
        webp.extend([0; 4]);
        let riff_len = (webp.len() - 8) as u32;
        webp[4..8].copy_from_slice(&riff_len.to_le_bytes());
        let (out, report) = embed_xmp(&webp, &meta).unwrap();
        assert_eq!(report.format, "WebP");
        assert_eq!(out[20] & 0b100, 0b100, "VP8X XMP flag");
        assert_eq!(xmp_metadata(&out).label.as_deref(), Some("Green"));
        // Simple lossy WebP is promoted: synthesized VP8X
        // carries the keyframe canvas (64x48) + XMP flag, the
        // VP8 chunk survives verbatim, XMP reads back.
        let mut simple = b"RIFF".to_vec();
        simple.extend([0; 4]);
        simple.extend(b"WEBPVP8 ");
        let mut vp8 = vec![0x10, 0, 0, 0x9d, 0x01, 0x2a];
        vp8.extend(64u16.to_le_bytes());
        vp8.extend(48u16.to_le_bytes());
        vp8.extend([0xaa; 6]);
        simple.extend((vp8.len() as u32).to_le_bytes());
        simple.extend(&vp8);
        let (out, _) = embed_xmp(&simple, &meta).unwrap();
        assert_eq!(&out[12..16], b"VP8X");
        assert_eq!(out[20] & 0b100, 0b100, "XMP flag");
        assert_eq!(&out[24..27], &[63, 0, 0], "canvas width-1");
        assert_eq!(&out[27..30], &[47, 0, 0], "canvas height-1");
        assert!(out.windows(vp8.len()).any(|w| w == vp8.as_slice()));
        assert_eq!(xmp_metadata(&out).title.as_deref(), Some("Dusk & <Coast>"));
        assert_eq!(
            u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize,
            out.len() - 8,
            "RIFF size rewritten"
        );
        // Simple lossless with alpha: alpha flag carried over.
        let mut lossless = b"RIFF".to_vec();
        lossless.extend([0; 4]);
        lossless.extend(b"WEBPVP8L");
        let bits: u32 = 9 | (4 << 14) | (1 << 28); // 10x5, alpha
        let mut vp8l = vec![0x2f];
        vp8l.extend(bits.to_le_bytes());
        vp8l.extend([0xbb; 3]);
        lossless.extend((vp8l.len() as u32).to_le_bytes());
        lossless.extend(&vp8l);
        let (out, _) = embed_xmp(&lossless, &meta).unwrap();
        assert_eq!(out[20] & 0b1_0100, 0b1_0100, "XMP+alpha flags");
        assert_eq!(&out[24..27], &[9, 0, 0]);
        // Unreadable simple header still refuses by name.
        let mut broken = b"RIFF".to_vec();
        broken.extend([0; 4]);
        broken.extend(b"WEBPVP8 ");
        broken.extend(4u32.to_le_bytes());
        broken.extend([0; 4]);
        assert!(embed_xmp(&broken, &meta).unwrap_err().contains("VP8X"));
        // Empty metadata and bad rating refuse.
        assert!(embed_xmp(&jpeg, &XmpMetadata::default()).is_err());
        let bad = XmpMetadata {
            rating: Some(9),
            ..Default::default()
        };
        assert!(embed_xmp(&jpeg, &bad).is_err());
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn xmp_lookalikes_do_not_veto_real_fields() {
        let xml = "<x:xmpmeta><dc:titlex>Wrong</dc:titlex>\
                   <dc:title><rdf:Alt><rdf:li>Right</rdf:li></rdf:Alt></dc:title>\
                   <rdf:Description xmp:RatingExtra=\"1\" xmp:Rating=\"5\"/></x:xmpmeta>";
        let meta = parse_xmp(xml);
        assert_eq!(meta.title.as_deref(), Some("Right"));
        assert_eq!(meta.rating, Some(5));
        // rdf:lix is not a keyword.
        let xml2 = "<dc:subject><rdf:Bag><rdf:lix>no</rdf:lix>\
                    <rdf:li>yes</rdf:li></rdf:Bag></dc:subject>";
        assert_eq!(parse_xmp(xml2).keywords, vec!["yes"]);
    }

    #[test]
    fn iptc_bad_date_and_duplicate_keywords() {
        let mut stream = Vec::new();
        for (dataset, text) in [(55u8, "99999999"), (25, "dusk"), (25, "dusk")] {
            stream.extend([0x1C, 2, dataset]);
            stream.extend_from_slice(&(text.len() as u16).to_be_bytes());
            stream.extend_from_slice(text.as_bytes());
        }
        let meta = parse_iim(&stream);
        assert_eq!(
            meta.date_created.as_deref(),
            Some("99999999"),
            "not reformatted as a date"
        );
        assert_eq!(meta.keywords, vec!["dusk"]);
        // A real leap date formats.
        let mut stream = Vec::new();
        stream.extend([0x1C, 2, 55]);
        stream.extend_from_slice(&8u16.to_be_bytes());
        stream.extend_from_slice(b"20240229");
        assert_eq!(
            parse_iim(&stream).date_created.as_deref(),
            Some("2024-02-29")
        );
    }

    #[test]
    fn strip_jpeg_drops_appended_and_interleaved_metadata() {
        // EXIF appended after EOI must not survive a strip.
        let img = crate::synthetic_photo(1, 16, 12);
        let mut jpeg = crate::encode_jpeg(&img, 85);
        jpeg.extend_from_slice(b"Exif\0\0gps-appended-after-eoi");
        let (clean, report) = strip_metadata(&jpeg, false).unwrap();
        assert!(
            !clean.windows(3).any(|w| w == b"gps"),
            "appended EXIF dropped"
        );
        assert!(
            report.removed.iter().any(|r| r.contains("trailing")),
            "{report:?}"
        );
        // Re-strip is a no-op.
        let (_, second) = strip_metadata(&clean, false).unwrap();
        assert!(second.removed.is_empty(), "{second:?}");
    }

    #[test]
    fn strip_png_rejects_bad_crc_and_missing_ihdr() {
        let png = crate::hostile::seed_png(4, 4, true);
        let mut bad_crc = png.clone();
        let at = bad_crc.windows(4).position(|w| w == b"tEXt").unwrap_or(20);
        bad_crc[at + 10] ^= 0xFF;
        assert!(strip_metadata(&bad_crc, false).is_err());
        // First chunk not IHDR.
        let mut no_ihdr = vec![137, 80, 78, 71, 13, 10, 26, 10];
        no_ihdr.extend_from_slice(&png[8 + 25..]);
        assert!(strip_metadata(&no_ihdr, false).is_err());
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn bigtiff_ifd_offset_near_usize_max_refused_not_panic() {
        // IFD offset usize::MAX-6: `ifd + 8` overflows in
        // debug builds and wraps in release.
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend((u64::MAX - 6).to_le_bytes());
        assert!(tiff_tag_bytes(&data, 34675, 1024).is_none());
        assert!(tiff_tag_bytes(&data, 700, 1024).is_none());
        // Offset into the BigTIFF header itself.
        let mut data2 = data.clone();
        data2[8..16].copy_from_slice(&8u64.to_le_bytes());
        assert!(tiff_tag_bytes(&data2, 34675, 1024).is_none());
        // Nonzero reserved field is not a BigTIFF header.
        let mut data3 = data.clone();
        data3[6..8].copy_from_slice(&1u16.to_le_bytes());
        data3[8..16].copy_from_slice(&16u64.to_le_bytes());
        data3.extend(0u64.to_le_bytes());
        assert!(tiff_tag_bytes(&data3, 34675, 1024).is_none());
    }

    #[test]
    fn duplicate_tiff_metadata_tag_ambiguous() {
        // Two 34675 (ICC) entries with different payloads:
        // first-wins would make colour depend on entry order.
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(42u16.to_le_bytes());
        data.extend(8u32.to_le_bytes());
        data.extend(2u16.to_le_bytes()); // two entries
        for payload in [b"AAAA", b"BBBB"] {
            data.extend(34675u16.to_le_bytes());
            data.extend(7u16.to_le_bytes()); // UNDEFINED
            data.extend(4u32.to_le_bytes());
            data.extend(payload);
        }
        data.extend(0u32.to_le_bytes());
        assert!(tiff_tag_bytes(&data, 34675, 1024).is_none());
    }
}
