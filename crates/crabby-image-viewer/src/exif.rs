//! Extended EXIF for the info panel: camera, lens, exposure and GPS,
//! parsed from JPEG APP1, PNG `eXIf`, WebP `EXIF` and raw
//! TIFF/BigTIFF (64-bit IFDs and LONG8 pointers included).
//!
//! `crabby-core::preview` already extracts make/model/datetime/GPS
//! for the explorer properties pane; a photo viewer needs the
//! shooting data too (shutter, aperture, ISO, focal length, lens),
//! so this parser covers the full ExifIFD/GPS tag set a camera
//! writes. Defensive throughout: hostile or truncated input yields
//! the fields that did parse, never a panic or an unbounded alloc.

use render::Image;

/// Ordered label/value pairs for display.
pub type Fields = Vec<(String, String)>;

/// Display cap for one EXIF field value: a hostile ASCII tag
/// can declare ~1M chars, which the info panel and agent facade
/// would otherwise carry whole.
const MAX_FIELD_CHARS: usize = 512;

fn push(fields: &mut Fields, label: &str, value: String) {
    let value: String = value
        .trim()
        .trim_matches('\0')
        .trim()
        .chars()
        .take(MAX_FIELD_CHARS)
        .collect();
    if !value.is_empty() && !fields.iter().any(|(l, _)| l == label) {
        fields.push((label.to_string(), value));
    }
}

/// Format name from magic bytes, for the info panel header.
pub fn format_name(data: &[u8]) -> &'static str {
    if data.starts_with(&[0xFF, 0xD8]) {
        "JPEG"
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        "PNG"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "GIF"
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "WebP"
    } else if data.starts_with(b"BM") {
        "BMP"
    } else if data.len() >= 2 && data[0] == b'P' && (b'1'..=b'6').contains(&data[1]) {
        "PPM/PGM"
    } else if crate::formats::is_ico(data) {
        "ICO"
    } else if crate::formats::is_pam(data) {
        "PAM"
    } else if crate::formats::is_pfm(data) {
        "PFM"
    } else if crate::formats::is_farbfeld(data) {
        "farbfeld"
    } else if data.starts_with(b"qoif") {
        "QOI"
    } else if crate::formats::is_pcx(data) {
        "PCX"
    } else if crate::formats::is_tga(data) {
        "TGA"
    } else if data.starts_with(b"II+\0") || data.starts_with(b"MM\0+") {
        "BigTIFF"
    } else if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        "TIFF"
    } else {
        "Image"
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Locate the TIFF blob inside a container, if one is present.
fn tiff_blob(data: &[u8]) -> Option<&[u8]> {
    if data.starts_with(&[0xFF, 0xD8]) {
        // JPEG segments until SOS/EOI.
        let mut pos = 2usize;
        loop {
            if data.get(pos) != Some(&0xFF) {
                return None;
            }
            // Skip 0xFF fill bytes; standalone markers (TEM,
            // RSTn) carry no length field and must not be
            // misread as segment headers.
            let mut marker_at = pos + 1;
            while data.get(marker_at) == Some(&0xFF) {
                marker_at += 1;
            }
            let marker = *data.get(marker_at)?;
            if marker == 0xDA || marker == 0xD9 || marker == 0x00 {
                return None;
            }
            if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                pos = marker_at + 1;
                continue;
            }
            let len_at = marker_at + 1;
            let len = u16::from_be_bytes([*data.get(len_at)?, *data.get(len_at + 1)?]) as usize;
            if len < 2 {
                return None;
            }
            let segment = data.get(len_at + 2..len_at + len)?;
            if marker == 0xE1 && segment.starts_with(b"Exif\0\0") {
                return Some(&segment[6..]);
            }
            pos = len_at + len;
        }
    }
    if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        // PNG chunks: len(4) type(4) data crc(4).
        let mut pos = 8usize;
        loop {
            let len = u32::from_be_bytes([
                *data.get(pos)?,
                *data.get(pos + 1)?,
                *data.get(pos + 2)?,
                *data.get(pos + 3)?,
            ]) as usize;
            let kind = data.get(pos + 4..pos + 8)?;
            let body = data.get(pos + 8..pos + 8 + len)?;
            if kind == b"eXIf" {
                return Some(body);
            }
            if kind == b"IEND" {
                return None;
            }
            pos += 12 + len;
        }
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        // WebP chunks: type(4) len-le(4) data padded to even.
        let mut pos = 12usize;
        loop {
            let kind = data.get(pos..pos + 4)?;
            let len = u32::from_le_bytes([
                *data.get(pos + 4)?,
                *data.get(pos + 5)?,
                *data.get(pos + 6)?,
                *data.get(pos + 7)?,
            ]) as usize;
            let body = data.get(pos + 8..pos + 8 + len)?;
            if kind == b"EXIF" {
                return Some(body);
            }
            pos += 8 + len + (len % 2);
        }
    }
    if data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(b"II+\0")
        || data.starts_with(b"MM\0+")
    {
        return Some(data);
    }
    None
}

struct Tiff<'a> {
    data: &'a [u8],
    le: bool,
    /// BigTIFF (magic 43): 20-byte entries, u64 counts/offsets,
    /// 8-byte inline value field.
    big: bool,
}

impl<'a> Tiff<'a> {
    fn u16(&self, off: usize) -> Option<u16> {
        let b = self.data.get(off..off.checked_add(2)?)?;
        Some(if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    }
    fn u32(&self, off: usize) -> Option<u32> {
        let b = self.data.get(off..off.checked_add(4)?)?;
        Some(if self.le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    }
    fn u64(&self, off: usize) -> Option<u64> {
        let b = self.data.get(off..off.checked_add(8)?)?;
        Some(if self.le {
            u64::from_le_bytes(b.try_into().ok()?)
        } else {
            u64::from_be_bytes(b.try_into().ok()?)
        })
    }
    /// Parse the container header: (reader, IFD0 offset) for
    /// classic TIFF (42) and BigTIFF (43, offset size 8).
    fn open(blob: &'a [u8]) -> Option<(Tiff<'a>, usize)> {
        let le = match blob.get(0..2)? {
            b"II" => true,
            b"MM" => false,
            _ => return None,
        };
        let probe = Tiff {
            data: blob,
            le,
            big: false,
        };
        match probe.u16(2)? {
            42 => {
                let ifd0 = probe.u32(4)? as usize;
                Some((probe, ifd0))
            }
            43 => {
                if probe.u16(4)? != 8 {
                    return None;
                }
                let ifd0 = usize::try_from(probe.u64(8)?).ok()?;
                Some((
                    Tiff {
                        data: blob,
                        le,
                        big: true,
                    },
                    ifd0,
                ))
            }
            _ => None,
        }
    }
    fn field_at(&self, entry: usize) -> usize {
        entry + if self.big { 12 } else { 8 }
    }
    fn value_bytes(&self, entry: usize, ty: u16, count: u64) -> Option<&'a [u8]> {
        let unit: usize = match ty {
            1 | 2 | 6 | 7 => 1,
            3 | 8 => 2,
            4 | 9 | 11 | 13 => 4,
            5 | 10 | 12 | 16 | 17 | 18 => 8,
            _ => return None,
        };
        // Cap counts so a hostile header cannot point us at a huge
        // slice computation (the slice itself is bounds-checked).
        if count > 1_000_000 {
            return None;
        }
        let total = unit.checked_mul(count as usize)?;
        let field = self.field_at(entry);
        if total <= if self.big { 8 } else { 4 } {
            self.data.get(field..field + total)
        } else {
            let off = if self.big {
                usize::try_from(self.u64(field)?).ok()?
            } else {
                self.u32(field)? as usize
            };
            self.data.get(off..off.checked_add(total)?)
        }
    }
    fn ascii(&self, entry: usize, ty: u16, count: u64) -> Option<String> {
        if ty != 2 {
            return None;
        }
        // Slice-cap before allocating: only the first bytes can
        // survive the field cap in push().
        let bytes = self.value_bytes(entry, ty, count)?;
        let bytes = &bytes[..bytes.len().min(MAX_FIELD_CHARS * 4)];
        Some(
            String::from_utf8_lossy(bytes)
                .trim_matches('\0')
                .trim()
                .to_string(),
        )
    }
    fn long(&self, entry: usize, ty: u16, count: u64) -> Option<u32> {
        if count < 1 {
            return None;
        }
        // Signed types: a negative value is not a huge
        // unsigned one (ISO -1 must not report as 4294967295,
        // orientation -6 must not truncate into a valid tag).
        let field = self.field_at(entry);
        match ty {
            1 => self.data.get(field).map(|b| *b as u32),
            6 => self
                .data
                .get(field)
                .map(|b| *b as i8)
                .filter(|v| *v >= 0)
                .map(|v| v as u32),
            3 => self.u16(field).map(|v| v as u32),
            8 => self
                .u16(field)
                .map(|v| v as i16)
                .filter(|v| *v >= 0)
                .map(|v| v as u32),
            4 => self.u32(field),
            9 => self
                .u32(field)
                .map(|v| v as i32)
                .filter(|v| *v >= 0)
                .map(|v| v as u32),
            // BigTIFF LONG8/SLONG8 (sub-IFD pointers): only
            // values that fit u32 are usable offsets/counts.
            16 => self.u64(field).and_then(|v| u32::try_from(v).ok()),
            17 => self
                .u64(field)
                .map(|v| v as i64)
                .filter(|v| *v >= 0)
                .and_then(|v| u32::try_from(v).ok()),
            _ => None,
        }
    }
    fn rationals(&self, entry: usize, ty: u16, count: u64) -> Option<Vec<f64>> {
        if count > 16 {
            return None;
        }
        let bytes = self.value_bytes(entry, ty, count)?;
        let sub = Tiff {
            data: bytes,
            le: self.le,
            big: false,
        };
        let mut out = Vec::new();
        for i in 0..count as usize {
            let v = match ty {
                5 => {
                    let (n, d) = (sub.u32(i * 8)?, sub.u32(i * 8 + 4)?);
                    // x/0 is a missing value, not 0: reporting
                    // it as 0 fabricates a GPS coordinate /
                    // exposure the file never stated.
                    if d == 0 {
                        return None;
                    }
                    n as f64 / d as f64
                }
                10 => {
                    let (n, d) = (sub.u32(i * 8)? as i32, sub.u32(i * 8 + 4)? as i32);
                    if d == 0 {
                        return None;
                    }
                    n as f64 / d as f64
                }
                _ => return None,
            };
            out.push(v);
        }
        Some(out)
    }
    fn rational(&self, entry: usize, ty: u16, count: u64) -> Option<f64> {
        if let Some(v) = self
            .rationals(entry, ty, count)
            .and_then(|r| r.into_iter().next())
        {
            return Some(v);
        }
        // Some writers (PIL) store rationals as a SHORT/LONG pair
        // instead of type 5; accept that shape too.
        if count == 2 && (ty == 3 || ty == 4) {
            let bytes = self.value_bytes(entry, ty, count)?;
            let sub = Tiff {
                data: bytes,
                le: self.le,
                big: false,
            };
            let (n, d) = if ty == 3 {
                (sub.u16(0)? as f64, sub.u16(2)? as f64)
            } else {
                (sub.u32(0)? as f64, sub.u32(4)? as f64)
            };
            if d != 0.0 {
                return Some(n / d);
            }
        }
        None
    }
    fn entries(&self, ifd: usize) -> Vec<(u16, u16, u64, usize)> {
        let mut out = Vec::new();
        if self.big {
            if let Some(n) = self.u64(ifd) {
                for i in 0..(n as usize).min(512) {
                    let e = ifd + 8 + i * 20;
                    if let (Some(tag), Some(ty), Some(count)) =
                        (self.u16(e), self.u16(e + 2), self.u64(e + 4))
                    {
                        out.push((tag, ty, count, e));
                    }
                }
            }
        } else if let Some(n) = self.u16(ifd) {
            for i in 0..(n as usize).min(512) {
                let e = ifd + 2 + i * 12;
                if let (Some(tag), Some(ty), Some(count)) =
                    (self.u16(e), self.u16(e + 2), self.u32(e + 4))
                {
                    out.push((tag, ty, count as u64, e));
                }
            }
        }
        out
    }
}

fn shutter(v: f64) -> String {
    if v <= 0.0 {
        String::new()
    } else if v < 1.0 {
        format!("1/{} s", (1.0 / v).round() as i64)
    } else {
        format!("{v:.1} s")
    }
}

fn trim_num(v: f64) -> String {
    if (v - v.round()).abs() < 0.05 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.1}")
    }
}

/// EXIF orientation (tag 0x0112), 1..=8, if present and valid.
/// Phone cameras store the sensor frame plus this tag instead of
/// rotating pixels, so a viewer that ignores it shows most
/// portrait photos sideways.
pub fn parse_orientation(data: &[u8]) -> Option<u16> {
    let blob = tiff_blob(data)?;
    let (t, ifd0) = Tiff::open(blob)?;
    for (tag, ty, count, e) in t.entries(ifd0) {
        if tag == 0x0112 {
            // Range-check before narrowing: 65542 must not
            // truncate to orientation 6.
            return t
                .long(e, ty, count)
                .filter(|v| (1..=8).contains(v))
                .map(|v| v as u16);
        }
    }
    None
}

/// Human label for an orientation value, for the info panel.
pub fn orientation_label(v: u16) -> &'static str {
    match v {
        1 => "Normal",
        2 => "Mirrored horizontally",
        3 => "Rotated 180\u{b0}",
        4 => "Mirrored vertically",
        5 => "Mirrored + rotated 270\u{b0}",
        6 => "Rotated 90\u{b0} CW",
        7 => "Mirrored + rotated 90\u{b0}",
        8 => "Rotated 90\u{b0} CCW",
        _ => "Unknown",
    }
}

/// Apply EXIF orientation to decoded pixels, returning the image
/// as it should be displayed. Orientations 5-8 swap width/height.
/// The file itself is never modified. Invalid/1 returns `img`.
pub fn apply_orientation(img: Image, orientation: u16) -> Image {
    if !(2..=8).contains(&orientation)
        || img.width == 0
        || img.height == 0
        // Image fields are pub and Image::new only debug-
        // asserts the match: a mismatched buffer must not
        // index-panic here.
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return img;
    }
    let (w, h) = (img.width as usize, img.height as usize);
    let (ow, oh) = if orientation >= 5 { (h, w) } else { (w, h) };
    let mut out = vec![0u32; ow * oh];
    for y in 0..oh {
        for x in 0..ow {
            // Source coordinate for destination (x, y), per the
            // EXIF spec's row/column placement definitions.
            let (sx, sy) = match orientation {
                2 => (w - 1 - x, y),         // mirror horizontal
                3 => (w - 1 - x, h - 1 - y), // rotate 180
                4 => (x, h - 1 - y),         // mirror vertical
                5 => (y, x),                 // transpose
                6 => (y, h - 1 - x),         // rotate 90 CW
                7 => (w - 1 - y, h - 1 - x), // transverse
                _ => (w - 1 - y, x),         // 8: rotate 90 CCW
            };
            out[y * ow + x] = img.pixels[sy * w + sx];
        }
    }
    Image::new(ow as u32, oh as u32, out)
}

/// Parse EXIF from any supported container. Empty when none present.
pub fn parse_exif_fields(data: &[u8]) -> Fields {
    let mut fields = Fields::new();
    let Some(blob) = tiff_blob(data) else {
        return fields;
    };
    let Some((t, ifd0)) = Tiff::open(blob) else {
        return fields;
    };
    let (mut exif_ifd, mut gps_ifd) = (None, None);
    for (tag, ty, count, e) in t.entries(ifd0) {
        match tag {
            0x010F => push(
                &mut fields,
                "Camera make",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x0110 => push(
                &mut fields,
                "Camera model",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x010E => push(
                &mut fields,
                "Description",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x0112 => {
                if let Some(v) = t.long(e, ty, count) {
                    if (1..=8).contains(&v) {
                        push(
                            &mut fields,
                            "Orientation",
                            format!("{v} ({})", orientation_label(v as u16)),
                        );
                    }
                }
            }
            0x0131 => push(
                &mut fields,
                "Software",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x0132 => push(
                &mut fields,
                "Modified",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x013B => push(
                &mut fields,
                "Artist",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x8298 => push(
                &mut fields,
                "Copyright",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x829A => {
                if let Some(v) = t.rational(e, ty, count) {
                    push(&mut fields, "Shutter", shutter(v));
                }
            }
            0x829D => {
                if let Some(v) = t.rational(e, ty, count) {
                    if v > 0.0 {
                        push(&mut fields, "Aperture", format!("f/{}", trim_num(v)));
                    }
                }
            }
            0x8827 => {
                if let Some(v) = t.long(e, ty, count) {
                    push(&mut fields, "ISO", v.to_string());
                }
            }
            0x920A => {
                if let Some(v) = t.rational(e, ty, count) {
                    if v > 0.0 {
                        push(&mut fields, "Focal length", format!("{} mm", trim_num(v)));
                    }
                }
            }
            0x8769 => exif_ifd = t.long(e, ty, count).map(|v| v as usize),
            0x8825 => gps_ifd = t.long(e, ty, count).map(|v| v as usize),
            _ => {}
        }
    }
    if let Some(ifd) = exif_ifd {
        for (tag, ty, count, e) in t.entries(ifd) {
            match tag {
                0x9003 => push(
                    &mut fields,
                    "Taken",
                    t.ascii(e, ty, count).unwrap_or_default(),
                ),
                0x829A => {
                    if let Some(v) = t.rational(e, ty, count) {
                        push(&mut fields, "Shutter", shutter(v));
                    }
                }
                0x829D => {
                    if let Some(v) = t.rational(e, ty, count) {
                        if v > 0.0 {
                            push(&mut fields, "Aperture", format!("f/{}", trim_num(v)));
                        }
                    }
                }
                0x8827 => {
                    if let Some(v) = t.long(e, ty, count) {
                        push(&mut fields, "ISO", v.to_string());
                    }
                }
                0x920A => {
                    if let Some(v) = t.rational(e, ty, count) {
                        if v > 0.0 {
                            push(&mut fields, "Focal length", format!("{} mm", trim_num(v)));
                        }
                    }
                }
                0xA405 => {
                    if let Some(v) = t.long(e, ty, count) {
                        if v > 0 {
                            push(&mut fields, "Focal (35mm)", format!("{v} mm"));
                        }
                    }
                }
                0xA434 => push(
                    &mut fields,
                    "Lens",
                    t.ascii(e, ty, count).unwrap_or_default(),
                ),
                0xA002 => {
                    if let Some(v) = t.long(e, ty, count) {
                        push(&mut fields, "EXIF width", v.to_string());
                    }
                }
                0xA003 => {
                    if let Some(v) = t.long(e, ty, count) {
                        push(&mut fields, "EXIF height", v.to_string());
                    }
                }
                0x9209 => {
                    if let Some(v) = t.long(e, ty, count) {
                        push(
                            &mut fields,
                            "Flash",
                            if v & 1 == 1 {
                                "Fired".into()
                            } else {
                                "Did not fire".into()
                            },
                        );
                    }
                }
                0xA001 => {
                    if let Some(v) = t.long(e, ty, count) {
                        push(
                            &mut fields,
                            "Color space",
                            match v {
                                1 => "sRGB".into(),
                                2 => "Adobe RGB".into(),
                                _ => format!("{v}"),
                            },
                        );
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(ifd) = gps_ifd {
        let (mut lat_ref, mut lon_ref) = (String::new(), String::new());
        let (mut lat, mut lon, mut alt, mut alt_ref) = (None, None, None, None);
        for (tag, ty, count, e) in t.entries(ifd) {
            match tag {
                1 => lat_ref = t.ascii(e, ty, count).unwrap_or_default(),
                2 => lat = t.rationals(e, ty, count),
                3 => lon_ref = t.ascii(e, ty, count).unwrap_or_default(),
                4 => lon = t.rationals(e, ty, count),
                5 => alt_ref = t.long(e, ty, count),
                6 => alt = t.rational(e, ty, count),
                _ => {}
            }
        }
        // Strict DMS: a forged 999-degree latitude, 90
        // minutes, or a bogus hemisphere ref is not a place;
        // reporting it as coordinates is a false-ready claim.
        let dms =
            |parts: &[f64], reference: &str, limit: f64, pos: char, neg: char| -> Option<f64> {
                if parts.len() < 3 {
                    return None;
                }
                let (d, m, s) = (parts[0], parts[1], parts[2]);
                if !(0.0..=limit).contains(&d)
                    || !(0.0..60.0).contains(&m)
                    || !(0.0..60.0).contains(&s)
                    || d + m / 60.0 + s / 3600.0 > limit
                {
                    return None;
                }
                let reference = reference.trim().trim_matches('\0').trim();
                let sign = if reference == pos.to_string() {
                    1.0
                } else if reference == neg.to_string() {
                    -1.0
                } else {
                    return None;
                };
                Some(sign * (d + m / 60.0 + s / 3600.0))
            };
        if let (Some(lat), Some(lon)) = (lat, lon) {
            if let (Some(la), Some(lo)) = (
                dms(&lat, &lat_ref, 90.0, 'N', 'S'),
                dms(&lon, &lon_ref, 180.0, 'E', 'W'),
            ) {
                push(&mut fields, "GPS", format!("{la:.6}, {lo:.6}"));
            }
        }
        if let Some(a) = alt {
            // GPSAltitudeRef 1 = below sea level.
            let a = if alt_ref == Some(1) { -a.abs() } else { a };
            push(&mut fields, "Altitude", format!("{} m", trim_num(a)));
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a little-endian TIFF with IFD0 + ExifIFD + GPS, wrapped
    /// in a JPEG APP1 segment. Offsets computed as we lay it out.
    fn exif_jpeg() -> Vec<u8> {
        let mut tiff: Vec<u8> = Vec::new();
        let u16le = |v: &mut Vec<u8>, x: u16| v.extend_from_slice(&x.to_le_bytes());
        let u32le = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
        // Header.
        tiff.extend_from_slice(b"II");
        u16le(&mut tiff, 42);
        u32le(&mut tiff, 8); // IFD0 at 8
                             // Layout: IFD0 (2 entries = 2+24+4=30) at 8..38,
                             // strings at 38, ExifIFD after strings, rationals after that.
        let make = b"CrabbyCam\0";
        let model = b"CC-1\0";
        let strings_at = 38usize;
        let exif_at = strings_at + make.len() + model.len();
        // ExifIFD: 5 entries = 2+60+4 = 66 bytes.
        let rationals_at = exif_at + 66;
        // Rationals: shutter 1/250, aperture 28/10, focal 50/1.
        u16le(&mut tiff, 2);
        // Make (0x010F ascii)
        u16le(&mut tiff, 0x010F);
        u16le(&mut tiff, 2);
        u32le(&mut tiff, make.len() as u32);
        u32le(&mut tiff, strings_at as u32);
        // ExifIFD pointer (0x8769 long)
        u16le(&mut tiff, 0x8769);
        u16le(&mut tiff, 4);
        u32le(&mut tiff, 1);
        u32le(&mut tiff, exif_at as u32);
        u32le(&mut tiff, 0); // next IFD
        assert_eq!(tiff.len(), strings_at);
        tiff.extend_from_slice(make);
        tiff.extend_from_slice(model);
        assert_eq!(tiff.len(), exif_at);
        u16le(&mut tiff, 5);
        let rational_entry = |tiff: &mut Vec<u8>, tag: u16, off: usize| {
            u16le(tiff, tag);
            u16le(tiff, 5);
            u32le(tiff, 1);
            u32le(tiff, off as u32);
        };
        rational_entry(&mut tiff, 0x829A, rationals_at); // shutter
        rational_entry(&mut tiff, 0x829D, rationals_at + 8); // aperture
                                                             // ISO (0x8827 short, inline)
        u16le(&mut tiff, 0x8827);
        u16le(&mut tiff, 3);
        u32le(&mut tiff, 1);
        u16le(&mut tiff, 400);
        u16le(&mut tiff, 0);
        rational_entry(&mut tiff, 0x920A, rationals_at + 16); // focal
                                                              // Model is in IFD0 normally; use Lens (0xA434) pointing at model string.
        u16le(&mut tiff, 0xA434);
        u16le(&mut tiff, 2);
        u32le(&mut tiff, model.len() as u32);
        u32le(&mut tiff, (strings_at + make.len()) as u32);
        u32le(&mut tiff, 0);
        assert_eq!(tiff.len(), rationals_at);
        for (n, d) in [(1u32, 250u32), (28, 10), (50, 1)] {
            u32le(&mut tiff, n);
            u32le(&mut tiff, d);
        }
        // Wrap in JPEG APP1.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let len = (2 + 6 + tiff.len()) as u16;
        jpeg.extend_from_slice(&len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        jpeg
    }

    #[test]
    fn parses_shooting_data() {
        let fields = parse_exif_fields(&exif_jpeg());
        let get = |k: &str| fields.iter().find(|(l, _)| l == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Camera make"), Some("CrabbyCam"));
        assert_eq!(get("Shutter"), Some("1/250 s"));
        assert_eq!(get("Aperture"), Some("f/2.8"));
        assert_eq!(get("ISO"), Some("400"));
        assert_eq!(get("Focal length"), Some("50 mm"));
        assert_eq!(get("Lens"), Some("CC-1"));
    }

    #[test]
    fn orientation_all_eight() {
        // 3x2 source, pixels labelled by position:
        //   1 2 3
        //   4 5 6
        let src = || Image::new(3, 2, vec![1, 2, 3, 4, 5, 6]);
        let cases: [(u16, u32, u32, &[u32]); 8] = [
            (1, 3, 2, &[1, 2, 3, 4, 5, 6]),
            (2, 3, 2, &[3, 2, 1, 6, 5, 4]),
            (3, 3, 2, &[6, 5, 4, 3, 2, 1]),
            (4, 3, 2, &[4, 5, 6, 1, 2, 3]),
            (5, 2, 3, &[1, 4, 2, 5, 3, 6]),
            (6, 2, 3, &[4, 1, 5, 2, 6, 3]),
            (7, 2, 3, &[6, 3, 5, 2, 4, 1]),
            (8, 2, 3, &[3, 6, 2, 5, 1, 4]),
        ];
        for (o, w, h, px) in cases {
            let img = apply_orientation(src(), o);
            assert_eq!((img.width, img.height), (w, h), "orientation {o} dims");
            assert_eq!(img.pixels, px, "orientation {o} pixels");
        }
        // Invalid values are a no-op, never a panic.
        assert_eq!(apply_orientation(src(), 0).pixels, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(apply_orientation(src(), 9).pixels, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn orientation_parsed_from_tiff() {
        // Minimal little-endian TIFF, IFD0 with only Orientation=6.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes());
        tiff.extend_from_slice(&0x0112u16.to_le_bytes());
        tiff.extend_from_slice(&3u16.to_le_bytes()); // SHORT
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&6u16.to_le_bytes());
        tiff.extend_from_slice(&0u16.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_orientation(&tiff), Some(6));
        assert_eq!(parse_orientation(b"nope"), None);
        for cut in 0..tiff.len() {
            let _ = parse_orientation(&tiff[..cut]); // never panics
        }
    }

    #[test]
    fn hostile_input_is_empty_not_panic() {
        assert!(parse_exif_fields(b"").is_empty());
        assert!(parse_exif_fields(b"not an image at all").is_empty());
        assert!(parse_exif_fields(&[0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF]).is_empty());
        // Every truncation of a valid file must parse without panic.
        let jpeg = exif_jpeg();
        for cut in 0..jpeg.len() {
            let _ = parse_exif_fields(&jpeg[..cut]);
        }
    }

    #[test]
    fn png_exif_chunk() {
        // Reuse the TIFF blob from the JPEG fixture inside a PNG eXIf.
        let jpeg = exif_jpeg();
        let tiff = &jpeg[12..jpeg.len() - 2];
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&(tiff.len() as u32).to_be_bytes());
        png.extend_from_slice(b"eXIf");
        png.extend_from_slice(tiff);
        png.extend_from_slice(&[0, 0, 0, 0]); // CRC ignored by parser
        let fields = parse_exif_fields(&png);
        assert!(fields.iter().any(|(l, v)| l == "ISO" && v == "400"));
    }

    #[test]
    fn formatting() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KB");
        assert_eq!(format_name(&[0xFF, 0xD8, 0]), "JPEG");
        assert_eq!(shutter(2.0), "2.0 s");
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    fn tiff_with_orientation(ty: u16, value: u32) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(b"II");
        t.extend_from_slice(&42u16.to_le_bytes());
        t.extend_from_slice(&8u32.to_le_bytes());
        t.extend_from_slice(&1u16.to_le_bytes());
        t.extend_from_slice(&0x0112u16.to_le_bytes());
        t.extend_from_slice(&ty.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&value.to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        t
    }

    #[test]
    fn orientation_does_not_truncate_into_range() {
        // 65542 as LONG must not become orientation 6.
        assert_eq!(parse_orientation(&tiff_with_orientation(4, 65542)), None);
        assert_eq!(parse_orientation(&tiff_with_orientation(4, 6)), Some(6));
        // Signed -6 (SLONG) is not a valid orientation either.
        assert_eq!(
            parse_orientation(&tiff_with_orientation(9, (-6i32) as u32)),
            None
        );
    }

    #[test]
    fn apply_orientation_tolerates_mismatched_buffer() {
        // Image::new pads to geometry, so build the mismatch
        // through the pub fields like a hostile caller could.
        let mut img = Image::new(3, 2, vec![1; 6]);
        img.pixels.truncate(1);
        let out = apply_orientation(img, 6);
        assert_eq!(out.pixels, vec![1], "returned unchanged, no panic");
    }

    #[test]
    fn gps_forged_coordinates_not_reported() {
        // Seed EXIF with a valid GPS fix reports it; forge the
        // latitude degrees to 999 and it must disappear.
        let seed = crate::hostile::seed_exif_tiff();
        let fields = parse_exif_fields(&seed);
        assert!(
            fields.iter().any(|(l, _)| l == "GPS"),
            "valid seed GPS reported: {fields:?}"
        );
        let mut forged = seed.clone();
        // Latitude rationals start after shutter rational:
        // find the 51/1 pair (51,0,0,0, 1,0,0,0) and forge it.
        let at = forged
            .windows(8)
            .position(|w| w == [51, 0, 0, 0, 1, 0, 0, 0])
            .unwrap();
        forged[at..at + 4].copy_from_slice(&999u32.to_le_bytes());
        let fields = parse_exif_fields(&forged);
        assert!(
            !fields.iter().any(|(l, _)| l == "GPS"),
            "999-degree latitude must not report: {fields:?}"
        );
    }

    #[test]
    fn bigtiff_exif_and_orientation() {
        // BigTIFF: IFD0 (Make external, Orientation inline,
        // ExifIFD LONG8 pointer) + ExifIFD (ISO).
        let make = b"CrabbyCam Big\0";
        let ifd0_at = 16usize;
        let ifd0_len = 8 + 3 * 20 + 8;
        let make_at = ifd0_at + ifd0_len;
        let exif_at = make_at + make.len() + (make.len() & 1);
        let mut d = Vec::new();
        d.extend(b"II+\0");
        d.extend(8u16.to_le_bytes());
        d.extend(0u16.to_le_bytes());
        d.extend((ifd0_at as u64).to_le_bytes());
        d.extend(3u64.to_le_bytes());
        let entry = |d: &mut Vec<u8>, tag: u16, ty: u16, count: u64, field: [u8; 8]| {
            d.extend(tag.to_le_bytes());
            d.extend(ty.to_le_bytes());
            d.extend(count.to_le_bytes());
            d.extend(field);
        };
        let mut f = [0u8; 8];
        f[..8].copy_from_slice(&(make_at as u64).to_le_bytes());
        entry(&mut d, 0x010F, 2, make.len() as u64, f);
        let mut f = [0u8; 8];
        f[..2].copy_from_slice(&6u16.to_le_bytes());
        entry(&mut d, 0x0112, 3, 1, f);
        let mut f = [0u8; 8];
        f.copy_from_slice(&(exif_at as u64).to_le_bytes());
        entry(&mut d, 0x8769, 16, 1, f); // LONG8 pointer
        d.extend(0u64.to_le_bytes());
        d.extend(make);
        if make.len() & 1 == 1 {
            d.push(0);
        }
        assert_eq!(d.len(), exif_at);
        d.extend(1u64.to_le_bytes());
        let mut f = [0u8; 8];
        f[..2].copy_from_slice(&400u16.to_le_bytes());
        entry(&mut d, 0x8827, 3, 1, f);
        d.extend(0u64.to_le_bytes());
        assert_eq!(parse_orientation(&d), Some(6));
        let fields = parse_exif_fields(&d);
        assert!(
            fields
                .iter()
                .any(|(l, v)| l == "Camera make" && v == "CrabbyCam Big"),
            "{fields:?}"
        );
        assert!(
            fields.iter().any(|(l, v)| l == "ISO" && v == "400"),
            "{fields:?}"
        );
        assert!(fields.iter().any(|(l, _)| l == "Orientation"), "{fields:?}");
        // Truncations never panic.
        for cut in 0..d.len() {
            let _ = parse_exif_fields(&d[..cut]);
            let _ = parse_orientation(&d[..cut]);
        }
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn bigtiff_ifd_offset_near_usize_max_no_panic() {
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend((u64::MAX - 3).to_le_bytes());
        assert!(parse_orientation(&data).is_none());
        assert!(parse_exif_fields(&data).is_empty());
    }
}
