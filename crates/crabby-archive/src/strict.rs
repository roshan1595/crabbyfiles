//! Strict structural audit (Archive chunk-4): a second,
//! independent reading of an archive's *declared structure*
//! whose only job is to refuse false confidence.
//!
//! The listing path answers "entries or an error". That leaves
//! a class of hostile shapes that list cleanly and lie: a ZIP
//! whose EOCD count disagrees with its central directory, a
//! local header that does not match its directory entry, a tar
//! with entries appended after the end-of-archive marker, pax
//! records whose length fields do not parse, an ar member
//! table that runs past EOF, names that collide only after
//! Windows strips trailing dots/spaces, declared sizes whose
//! sum overflows `u64`. This module walks those structures
//! itself, bounded, and reports [`Finding`]s.
//!
//! Honesty contract: an audit with no findings means "no
//! problem was found in the structure actually examined" —
//! never "safe", "ready", or "verified". Entry *contents* are
//! not decoded here (CRC/integrity is `test_integrity`'s job),
//! 7z/RAR internals are signature-checked only, and every walk
//! that hits its cap says so via `scan_capped` instead of
//! silently reporting a prefix as the whole.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::analysis::{destination_key, unsafe_entry_name, windows_hostile_name};
use crate::{classify_link_target, ratio_budget_refuses, ArchiveDoc, CreateItem, EntryView};

/// Cap on entries/headers examined by any audit walk. Matches
/// the listing cap; hitting it sets `scan_capped`.
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
/// Cap on findings retained; further findings set
/// `findings_truncated` rather than allocating without bound
/// on an archive crafted to produce millions of them.
pub const MAX_FINDINGS: usize = 256;
/// Longest entry name (bytes) extraction targets accept
/// without complaint; longer names are flagged, not truncated.
pub const MAX_ENTRY_NAME_BYTES: usize = 4096;
/// Longest single path component (bytes) common filesystems
/// accept (ext4/NTFS/APFS all cap at 255).
pub const MAX_COMPONENT_BYTES: usize = 255;
/// Deepest entry path (components) considered ordinary;
/// deeper is flagged as a nesting-bomb shape.
pub const MAX_ENTRY_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// A fact worth surfacing (encryption present, contents
    /// not examined); not by itself a reason to refuse.
    Info,
    /// The archive is malformed or will misbehave somewhere
    /// (collisions, appended data, unknown methods).
    Warning,
    /// Extraction/conversion must refuse this shape
    /// (traversal names, escaping links, forged structure).
    Refusal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// Stable machine-readable code, e.g. `"zip.count-mismatch"`.
    pub code: &'static str,
    pub message: String,
}

impl Finding {
    fn new(severity: Severity, code: &'static str, message: String) -> Self {
        Self {
            severity,
            code,
            message,
        }
    }
}

/// Bounded finding sink shared by every audit walk.
#[derive(Default)]
struct Findings {
    list: Vec<Finding>,
    truncated: bool,
}

impl Findings {
    fn push(&mut self, severity: Severity, code: &'static str, message: String) {
        if self.list.len() >= MAX_FINDINGS {
            self.truncated = true;
            return;
        }
        self.list.push(Finding::new(severity, code, message));
    }
    fn refusal(&mut self, code: &'static str, message: String) {
        self.push(Severity::Refusal, code, message);
    }
    fn warning(&mut self, code: &'static str, message: String) {
        self.push(Severity::Warning, code, message);
    }
    fn info(&mut self, code: &'static str, message: String) {
        self.push(Severity::Info, code, message);
    }
}

// ------------------------------------------------------------ names

/// Classification of one entry name for extraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameClass {
    Safe,
    /// Traversal/absolute/control-byte shape: refuse everywhere.
    Unsafe(&'static str),
    /// Extractable on Unix, broken or colliding on Windows.
    WindowsHostile(&'static str),
}

/// Classify an entry name more strictly than the listing
/// health check: bidi/zero-width format controls (which make
/// `evil\u{202e}txt.exe` render as a different name), over-long
/// names/components, and excessive depth are all named.
pub fn classify_entry_name(name: &str) -> NameClass {
    if name.is_empty() {
        return NameClass::Unsafe("empty name");
    }
    if name.len() > MAX_ENTRY_NAME_BYTES {
        return NameClass::Unsafe("name over 4096 bytes");
    }
    if name.chars().any(|c| {
        matches!(c,
            '\u{200b}'..='\u{200f}'   // zero-width + directional marks
            | '\u{202a}'..='\u{202e}' // bidi embeddings/overrides
            | '\u{2066}'..='\u{2069}' // bidi isolates
            | '\u{feff}') // BOM / zero-width no-break space
    }) {
        return NameClass::Unsafe("bidi/zero-width format control in name");
    }
    if unsafe_entry_name(name) {
        return NameClass::Unsafe("absolute, drive-letter, control-byte, or .. name");
    }
    // Root spellings: `./` is the payload-root directory
    // entry real RPM/DEB packages carry; a bare `.` (or
    // `./` naming a file, which callers judge by kind) has
    // no destination component at all.
    if destination_key(name).is_empty() {
        return if name.ends_with('/') {
            NameClass::Safe
        } else {
            NameClass::Unsafe("name has no destination component")
        };
    }
    let components: Vec<&str> = name
        .trim_end_matches('/')
        .split(['/', '\\'])
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    if components.len() > MAX_ENTRY_DEPTH {
        return NameClass::Unsafe("path nested deeper than 64 components");
    }
    if components.iter().any(|c| c.len() > MAX_COMPONENT_BYTES) {
        return NameClass::WindowsHostile("path component over 255 bytes");
    }
    if windows_hostile_name(name.trim_end_matches('/')) {
        return NameClass::WindowsHostile(
            "reserved device name, trailing dot/space, or illegal character",
        );
    }
    NameClass::Safe
}

/// The name as Windows effectively sees it: case-folded, with
/// trailing dots/spaces stripped from every component and
/// backslashes unified. Two names with the same fold are one
/// file on Windows (and collide on default macOS volumes).
pub fn windows_fold(name: &str) -> String {
    name.trim_end_matches(['/', '\\'])
        .split(['/', '\\'])
        .map(|c| c.trim_end_matches(['.', ' ']).to_lowercase())
        // Empty and dot-only components vanish in Windows
        // path normalization; dropping them also makes the
        // fold idempotent.
        .filter(|c| !c.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether two entry names denote the same destination on a
/// case-insensitive, dot/space-stripping filesystem.
pub fn names_collide_windows(a: &str, b: &str) -> bool {
    a != b && windows_fold(a) == windows_fold(b)
}

/// One group of names colliding under [`windows_fold`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollisionGroup {
    pub folded: String,
    pub names: Vec<String>,
}

/// All Windows-fold collision groups in `names`, in
/// O(n log n): exact duplicates are *not* collisions here
/// (they are duplicates, reported separately by callers).
pub fn find_name_collisions<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<CollisionGroup> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for name in names {
        let key = name.trim_end_matches('/');
        let fold = windows_fold(key);
        if seen.insert((fold.clone(), key.to_string())) {
            groups.entry(fold).or_default().push(key.to_string());
        }
    }
    groups
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(folded, names)| CollisionGroup { folded, names })
        .collect()
}

// ------------------------------------------------------------ totals

/// Declared-size accounting that cannot lie by wrapping.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclaredTotals {
    pub entries: usize,
    pub files: usize,
    pub directories: usize,
    /// `None` when the declared sizes overflow `u64` — the
    /// listing is forged, and no total may be quoted for it.
    pub total_unpacked: Option<u64>,
    pub total_packed_known: Option<u64>,
    pub packed_unknown: usize,
    /// Entries the shared bomb budget refuses on ratio alone.
    pub extreme_ratio: usize,
    /// Largest declared file size, if any file exists.
    pub largest: Option<u64>,
}

pub fn declared_totals(entries: &[EntryView]) -> DeclaredTotals {
    let mut t = DeclaredTotals {
        entries: entries.len(),
        total_unpacked: Some(0),
        total_packed_known: Some(0),
        ..Default::default()
    };
    for e in entries {
        if e.is_dir {
            t.directories += 1;
            continue;
        }
        t.files += 1;
        t.total_unpacked = t.total_unpacked.and_then(|acc| acc.checked_add(e.size));
        match e.packed_size {
            Some(p) => {
                t.total_packed_known = t.total_packed_known.and_then(|acc| acc.checked_add(p));
            }
            None => t.packed_unknown += 1,
        }
        if ratio_budget_refuses(e.size, e.packed_size) {
            t.extreme_ratio += 1;
        }
        t.largest = Some(t.largest.map_or(e.size, |m: u64| m.max(e.size)));
    }
    t
}

// ------------------------------------------------------ destinations

/// Shape audit of a listing as extraction destinations.
/// `is_shape_clean` speaks only about names/kinds/totals —
/// contents, CRCs, and the destination filesystem are other
/// checks, and this type never claims them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DestinationAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub duplicate_names: Vec<String>,
    pub collisions: Vec<CollisionGroup>,
    pub file_is_parent: Vec<String>,
    pub totals: DeclaredTotals,
}

impl DestinationAudit {
    pub fn is_shape_clean(&self) -> bool {
        self.findings.iter().all(|f| f.severity == Severity::Info)
    }
    pub fn refusals(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Refusal)
            .count()
    }
}

pub fn audit_destinations(entries: &[EntryView]) -> DestinationAudit {
    let mut f = Findings::default();
    let mut exact: BTreeMap<&str, usize> = BTreeMap::new();
    for e in entries {
        *exact.entry(e.name.trim_end_matches('/')).or_default() += 1;
    }
    let duplicate_names: Vec<String> = exact
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(name, _)| name.to_string())
        .collect();
    for name in &duplicate_names {
        f.refusal(
            "dest.duplicate",
            format!("duplicate destination {name:?}: one entry would replace another"),
        );
    }
    let collisions = find_name_collisions(entries.iter().map(|e| e.name.as_str()));
    for group in &collisions {
        f.refusal(
            "dest.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    // File-is-parent via ancestor set lookup (linear-ish),
    // judged on the Windows fold so `Docs` file + `docs/a`
    // is caught too.
    let file_folds: HashSet<String> = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| windows_fold(&e.name))
        .collect();
    let mut file_is_parent: Vec<String> = Vec::new();
    let mut reported: HashSet<String> = HashSet::new();
    for e in entries {
        let fold = windows_fold(&e.name);
        let mut ancestor = fold.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if file_folds.contains(parent) && reported.insert(parent.to_string()) {
                file_is_parent.push(parent.to_string());
                f.refusal(
                    "dest.file-is-parent",
                    format!("{parent:?} is both a file and a parent directory"),
                );
            }
            ancestor = parent;
        }
    }
    for e in entries {
        match classify_entry_name(&e.name) {
            NameClass::Unsafe(why) => f.refusal(
                "dest.unsafe-name",
                format!("unsafe entry name {:?}: {why}", e.name),
            ),
            NameClass::WindowsHostile(why) => f.warning(
                "dest.windows-hostile-name",
                format!("Windows-hostile entry name {:?}: {why}", e.name),
            ),
            NameClass::Safe => {}
        }
        if e.is_link {
            match e.link_escape() {
                Some(crate::LinkEscape::Absolute) | Some(crate::LinkEscape::Escapes) => f.refusal(
                    "dest.escaping-link",
                    format!(
                        "link {:?} -> {:?} escapes the destination",
                        e.name,
                        e.link_target.as_deref().unwrap_or("")
                    ),
                ),
                _ => f.warning(
                    "dest.link",
                    format!("link entry {:?} (links are never extracted)", e.name),
                ),
            }
        }
        if let Some(kind) = e.special {
            f.warning(
                "dest.special",
                format!("special entry {:?} ({kind}; list only)", e.name),
            );
        }
        if e.split {
            f.warning(
                "dest.split-entry",
                format!("entry {:?} is split across volumes", e.name),
            );
        }
        if e.encryption == crate::Encryption::Yes {
            f.info(
                "dest.encrypted",
                format!("entry {:?} is password-protected", e.name),
            );
        }
    }
    let totals = declared_totals(entries);
    if totals.total_unpacked.is_none() {
        f.refusal(
            "dest.size-overflow",
            "declared unpacked sizes overflow u64: the listing is forged".into(),
        );
    }
    if totals.extreme_ratio > 0 {
        f.refusal(
            "dest.extreme-ratio",
            format!(
                "{} entr{} refused by the decompression-bomb ratio budget",
                totals.extreme_ratio,
                if totals.extreme_ratio == 1 {
                    "y"
                } else {
                    "ies"
                }
            ),
        );
    }
    DestinationAudit {
        findings: f.list,
        findings_truncated: f.truncated,
        duplicate_names,
        collisions,
        file_is_parent,
        totals,
    }
}

// ------------------------------------------------------------ create

/// Strict create-set validation beyond `preflight_create`:
/// the shared preflight problems plus directory-carried data,
/// over-long/deep names, and bidi controls. `is_ready` here
/// still only means the *names and shapes* are writable;
/// the writer re-checks everything before emitting bytes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CreateAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub files: usize,
    pub directories: usize,
    pub total_bytes: Option<u64>,
}

impl CreateAudit {
    pub fn is_ready(&self) -> bool {
        self.findings.iter().all(|f| f.severity == Severity::Info)
    }
}

pub fn audit_create_items(items: &[CreateItem]) -> CreateAudit {
    let mut f = Findings::default();
    let mut audit = CreateAudit {
        total_bytes: Some(0),
        ..Default::default()
    };
    if items.is_empty() {
        f.refusal("create.empty", "nothing to archive".into());
    }
    if items.len() > crate::MAX_CREATE_ITEMS {
        f.refusal(
            "create.too-many",
            format!("more than {} items", crate::MAX_CREATE_ITEMS),
        );
    }
    for problem in crate::preflight_create(items).problems {
        f.refusal("create.preflight", problem.to_string());
    }
    for item in items {
        if item.is_dir {
            audit.directories += 1;
            if !item.data.is_empty() {
                f.refusal(
                    "create.dir-with-data",
                    format!(
                        "folder {:?} carries {} byte(s) that would be dropped",
                        item.archive_name,
                        item.data.len()
                    ),
                );
            }
        } else {
            audit.files += 1;
            audit.total_bytes = audit
                .total_bytes
                .and_then(|acc| acc.checked_add(item.data.len() as u64));
        }
        match classify_entry_name(&item.archive_name) {
            NameClass::Unsafe(why) => f.refusal(
                "create.unsafe-name",
                format!("unsafe entry name {:?}: {why}", item.archive_name),
            ),
            NameClass::WindowsHostile(why) => f.warning(
                "create.windows-hostile-name",
                format!("Windows-hostile entry name {:?}: {why}", item.archive_name),
            ),
            NameClass::Safe => {}
        }
    }
    if let Some(total) = audit.total_bytes {
        if total > crate::MAX_CREATE_BYTES {
            f.refusal(
                "create.too-large",
                format!(
                    "items total {total} bytes, over the {} in-memory create cap",
                    crate::MAX_CREATE_BYTES
                ),
            );
        }
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ helpers

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64le(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Bitwise CRC-32 (IEEE); audit inputs are headers, so no
/// table allocation is needed on hostile bytes.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ------------------------------------------------------------ ZIP

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ZipAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    /// Entries the EOCD/ZIP64 record declares (`None` when no
    /// readable directory record exists).
    pub declared_entries: Option<u64>,
    pub entries_walked: usize,
    pub encrypted_entries: usize,
    pub aes_entries: usize,
    pub duplicate_names: Vec<String>,
    pub scan_capped: bool,
    pub zip64: bool,
    pub multi_disk: bool,
}

/// Parse the ZIP64 extra field (0x0001) values in order:
/// uncompressed, compressed, local offset, disk — each present
/// only when its classic field is saturated.
fn zip64_extra(extra: &[u8], need: [bool; 4]) -> [Option<u64>; 4] {
    let mut out = [None; 4];
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let tag = u16le(extra, pos).unwrap_or(0);
        let len = u16le(extra, pos + 2).unwrap_or(0) as usize;
        let body = extra.get(pos + 4..pos + 4 + len);
        if tag == 0x0001 {
            if let Some(body) = body {
                let mut at = 0usize;
                for (i, wanted) in need.iter().enumerate() {
                    if *wanted {
                        out[i] = if i == 3 {
                            u32le(body, at).map(|v| v as u64)
                        } else {
                            u64le(body, at)
                        };
                        at += if i == 3 { 4 } else { 8 };
                    }
                }
            }
            return out;
        }
        pos += 4 + len;
    }
    out
}

/// Walk the central directory and cross-check it against the
/// EOCD and the local headers it points at. Contents are not
/// decoded; a clean audit does not prove CRCs.
pub fn audit_zip(data: &[u8]) -> ZipAudit {
    let mut f = Findings::default();
    let mut audit = ZipAudit::default();
    let Some(probe) = crate::probe::probe_zip(data) else {
        f.refusal(
            "zip.no-eocd",
            "no readable end-of-central-directory record".into(),
        );
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    };
    audit.declared_entries = Some(probe.entries_total);
    audit.zip64 = probe.zip64;
    audit.multi_disk = probe.multi_disk;
    if probe.multi_disk {
        f.refusal(
            "zip.multi-disk",
            "central directory spans multiple disks; this file alone is incomplete".into(),
        );
    }
    if probe.strong_encryption {
        f.refusal(
            "zip.strong-encryption",
            "strong-encryption flag set; decryption is not supported".into(),
        );
    }
    let Ok(mut pos) = usize::try_from(probe.central_dir_offset) else {
        f.refusal(
            "zip.cd-offset",
            "central directory offset out of range".into(),
        );
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    };
    let cd_start = pos;
    let mut names: Vec<String> = Vec::new();
    let mut seen_names: HashMap<String, usize> = HashMap::new();
    while (audit.entries_walked as u64) < probe.entries_total {
        if audit.entries_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "zip.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} entries; the rest were not examined"),
            );
            break;
        }
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            f.refusal(
                "zip.cd-truncated",
                format!(
                    "central directory ends after {} of {} declared entries",
                    audit.entries_walked, probe.entries_total
                ),
            );
            break;
        }
        let fields = (
            u16le(data, pos + 8),  // flags
            u16le(data, pos + 10), // method
            u32le(data, pos + 20), // compressed
            u32le(data, pos + 24), // uncompressed
            u16le(data, pos + 28), // name len
            u16le(data, pos + 30), // extra len
            u16le(data, pos + 32), // comment len
            u16le(data, pos + 34), // disk start
            u32le(data, pos + 42), // local offset
        );
        let (
            Some(flags),
            Some(method),
            Some(comp),
            Some(uncomp),
            Some(nl),
            Some(el),
            Some(cl),
            Some(disk),
            Some(local_off),
        ) = fields
        else {
            f.refusal(
                "zip.cd-truncated",
                "central directory entry is truncated".into(),
            );
            break;
        };
        let name_at = pos + 46;
        let Some(name_bytes) = data.get(name_at..name_at + nl as usize) else {
            f.refusal(
                "zip.cd-truncated",
                "central directory name is truncated".into(),
            );
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let extra = data
            .get(name_at + nl as usize..name_at + nl as usize + el as usize)
            .unwrap_or(&[]);
        let z64 = zip64_extra(
            extra,
            [
                uncomp == 0xffff_ffff,
                comp == 0xffff_ffff,
                local_off == 0xffff_ffff,
                disk == 0xffff,
            ],
        );
        let uncomp64 = z64[0].unwrap_or(uncomp as u64);
        let comp64 = z64[1].unwrap_or(comp as u64);
        let local64 = z64[2].unwrap_or(local_off as u64);
        if (uncomp == 0xffff_ffff && z64[0].is_none())
            || (comp == 0xffff_ffff && z64[1].is_none())
            || (local_off == 0xffff_ffff && z64[2].is_none())
        {
            f.refusal(
                "zip.zip64-extra-missing",
                format!("entry {name:?} saturates a classic field without a ZIP64 extra value"),
            );
        }
        if flags & 0x0001 != 0 {
            audit.encrypted_entries += 1;
        }
        if method == 99 {
            audit.aes_entries += 1;
            if flags & 0x0001 == 0 {
                f.warning(
                    "zip.aes-without-encryption-flag",
                    format!("entry {name:?} uses WinZip AES method 99 without the encryption flag"),
                );
            }
        }
        if flags & 0x0040 != 0 {
            f.refusal(
                "zip.strong-encryption",
                format!("entry {name:?} sets the strong-encryption flag"),
            );
        }
        if disk != 0 || z64[3].is_some_and(|d| d != 0) {
            f.refusal(
                "zip.entry-other-disk",
                format!("entry {name:?} starts on another disk"),
            );
        }
        if let NameClass::Unsafe(why) = classify_entry_name(&name) {
            if !name.ends_with('/') {
                f.refusal(
                    "zip.unsafe-name",
                    format!("unsafe entry name {name:?}: {why}"),
                );
            }
        }
        if ratio_budget_refuses(uncomp64, Some(comp64)) {
            f.refusal(
                "zip.extreme-ratio",
                format!("entry {name:?} expands {uncomp64} from {comp64} packed bytes"),
            );
        }
        let count = seen_names.entry(name.clone()).or_default();
        *count += 1;
        if *count == 2 {
            audit.duplicate_names.push(name.clone());
            f.refusal(
                "zip.duplicate-name",
                format!("duplicate entry name {name:?} in central directory"),
            );
        }
        names.push(name.clone());
        // Cross-check the local header this entry points at:
        // signature, name agreement, and data extent staying
        // clear of the central directory.
        match usize::try_from(local64) {
            Ok(local) if data.get(local..local + 4) == Some(b"PK\x03\x04".as_slice()) => {
                let local_nl = u16le(data, local + 26).unwrap_or(0) as usize;
                let local_el = u16le(data, local + 28).unwrap_or(0) as usize;
                let local_name = data
                    .get(local + 30..local + 30 + local_nl)
                    .map(|b| String::from_utf8_lossy(b).into_owned());
                if local_name.as_deref() != Some(name.as_str()) {
                    f.refusal(
                        "zip.local-name-mismatch",
                        format!(
                            "entry {name:?}: local header name {:?} disagrees with the directory",
                            local_name.unwrap_or_default()
                        ),
                    );
                }
                let data_end = (local as u64)
                    .saturating_add(30)
                    .saturating_add(local_nl as u64)
                    .saturating_add(local_el as u64)
                    .saturating_add(comp64);
                if data_end > cd_start as u64 && local < cd_start {
                    f.refusal(
                        "zip.data-overlaps-directory",
                        format!("entry {name:?} data extent overlaps the central directory"),
                    );
                }
                if data_end > data.len() as u64 {
                    f.refusal(
                        "zip.data-past-eof",
                        format!("entry {name:?} data extent runs past end of file"),
                    );
                }
            }
            _ => {
                if !probe.multi_disk {
                    f.refusal(
                        "zip.local-header-missing",
                        format!("entry {name:?} points at no local header (offset {local64})"),
                    );
                }
            }
        }
        audit.entries_walked += 1;
        pos += 46 + nl as usize + el as usize + cl as usize;
    }
    if !audit.scan_capped
        && audit.entries_walked as u64 == probe.entries_total
        && (pos as u64)
            != probe
                .central_dir_offset
                .saturating_add(probe.central_dir_size)
    {
        f.refusal(
            "zip.cd-size-mismatch",
            format!(
                "walked directory ends at {pos}, declared size ends at {}",
                probe
                    .central_dir_offset
                    .saturating_add(probe.central_dir_size)
            ),
        );
    }
    for group in find_name_collisions(names.iter().map(|n| n.as_str())) {
        f.refusal(
            "zip.windows-collision",
            format!(
                "names collide on Windows/macOS filesystems: {}",
                group.names.join(" / ")
            ),
        );
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ TAR

/// Parse pax extended-header records (`"len key=value\n"`).
/// Strict: every length must land exactly on the next record,
/// keys are non-empty ASCII without `=`/NUL, values carry no
/// NUL, and the record count is capped. Any deviation is an
/// error naming the offset — a lenient parse here is how a
/// forged `path=` slips past a checker that read a different
/// record boundary than the extractor.
pub fn parse_pax_records(data: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if out.len() >= 1024 {
            return Err("more than 1024 pax records".into());
        }
        let rest = &data[pos..];
        let space = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| format!("pax record at {pos} has no length separator"))?;
        if space == 0 || space > 10 {
            return Err(format!("pax record at {pos} has a bogus length field"));
        }
        let len_text = std::str::from_utf8(&rest[..space])
            .map_err(|_| format!("pax record at {pos} length is not ASCII"))?;
        if !len_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("pax record at {pos} length is not decimal"));
        }
        let len: usize = len_text
            .parse()
            .map_err(|_| format!("pax record at {pos} length overflows"))?;
        // Length includes its own digits, the space, and \n.
        if len < space + 2 || pos + len > data.len() {
            return Err(format!(
                "pax record at {pos} declares {len} bytes, out of bounds"
            ));
        }
        let record = &data[pos..pos + len];
        if record.last() != Some(&b'\n') {
            return Err(format!("pax record at {pos} does not end with newline"));
        }
        let body = &record[space + 1..len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| format!("pax record at {pos} has no key=value"))?;
        let key = std::str::from_utf8(&body[..eq])
            .map_err(|_| format!("pax record at {pos} key is not UTF-8"))?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic() && b != b'=') {
            return Err(format!("pax record at {pos} has a bogus key"));
        }
        let value = &body[eq + 1..];
        if value.contains(&0) {
            return Err(format!("pax record at {pos} value contains NUL"));
        }
        out.insert(key.to_string(), String::from_utf8_lossy(value).into_owned());
        pos += len;
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TarAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub headers_walked: usize,
    pub duplicate_names: Vec<String>,
    pub scan_capped: bool,
    pub trailing_nonzero_bytes: usize,
}

fn tar_octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            v = v.checked_shl(8)?.checked_add(b as u64)?;
        }
        return Some(v);
    }
    let text: String = field
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    let text = text.trim();
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn tar_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Walk tar headers with the same suspicion as the ZIP audit:
/// checksums, pax/GNU name overrides actually parsed, link
/// targets classified, duplicates and appended data named.
pub fn audit_tar(data: &[u8]) -> TarAudit {
    let mut f = Findings::default();
    let mut audit = TarAudit::default();
    if data.len() < 512 {
        f.refusal("tar.too-short", "shorter than one tar header block".into());
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    let mut pos = 0usize;
    let mut pending_name: Option<String> = None;
    let mut pending_link: Option<String> = None;
    let mut seen: HashMap<String, usize> = HashMap::new();
    loop {
        if audit.headers_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "tar.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} headers; the rest were not examined"),
            );
            break;
        }
        let Some(block) = data.get(pos..pos + 512) else {
            if pos != data.len() {
                f.refusal(
                    "tar.truncated",
                    format!("data ends mid-header at {pos} of {}", data.len()),
                );
            }
            break;
        };
        if block.iter().all(|&b| b == 0) {
            audit.trailing_nonzero_bytes = data[pos..].iter().filter(|&&b| b != 0).count();
            if audit.trailing_nonzero_bytes > 0 {
                f.warning(
                    "tar.trailing-data",
                    format!(
                        "{} non-zero byte(s) after the end-of-archive marker (appended entries some readers still see)",
                        audit.trailing_nonzero_bytes
                    ),
                );
            }
            break;
        }
        // Header checksum (unsigned or signed sum).
        let stored = tar_octal(&block[148..156]);
        let unsigned: u64 = block
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    0x20
                } else {
                    b as u64
                }
            })
            .sum();
        let signed: i64 = block
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    0x20
                } else {
                    b as i8 as i64
                }
            })
            .sum();
        if stored.is_none_or(|s| s != unsigned && s as i64 != signed) {
            f.refusal(
                "tar.bad-checksum",
                format!("header at {pos} checksum mismatch; offsets past it cannot be trusted"),
            );
            break;
        }
        audit.headers_walked += 1;
        let typeflag = block[156];
        let Some(size) = tar_octal(&block[124..136]) else {
            f.refusal(
                "tar.bad-size",
                format!("header at {pos} size field does not parse"),
            );
            break;
        };
        let data_at = pos + 512;
        let padded = size.div_ceil(512).saturating_mul(512);
        let next = (data_at as u64).saturating_add(padded);
        if next > data.len() as u64 {
            f.refusal(
                "tar.truncated",
                format!("entry at {pos} declares {size} bytes running past end of file"),
            );
            break;
        }
        let body = &data[data_at..data_at + size as usize];
        let header_name = {
            let name = tar_cstr(&block[0..100]);
            let prefix = tar_cstr(&block[345..500]);
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };
        match typeflag {
            b'x' | b'g' => match parse_pax_records(body) {
                Ok(records) => {
                    if typeflag == b'x' {
                        if let Some(path) = records.get("path") {
                            pending_name = Some(path.clone());
                        }
                        if let Some(link) = records.get("linkpath") {
                            pending_link = Some(link.clone());
                        }
                        if let Some(sz) = records.get("size") {
                            if sz.parse::<u64>().is_err() {
                                f.refusal(
                                    "tar.pax-bad-size",
                                    format!("pax size override {sz:?} is not a number"),
                                );
                            }
                        }
                    }
                }
                Err(why) => f.refusal("tar.pax-malformed", why),
            },
            b'L' => pending_name = Some(tar_cstr(body)),
            b'K' => pending_link = Some(tar_cstr(body)),
            _ => {
                let name = pending_name.take().unwrap_or(header_name);
                let link = pending_link.take().or_else(|| {
                    let raw = tar_cstr(&block[157..257]);
                    (!raw.is_empty()).then_some(raw)
                });
                let count = seen.entry(name.clone()).or_default();
                *count += 1;
                if *count == 2 {
                    audit.duplicate_names.push(name.clone());
                    f.refusal(
                        "tar.duplicate-name",
                        format!("duplicate entry name {name:?}"),
                    );
                }
                if let NameClass::Unsafe(why) = classify_entry_name(&name) {
                    f.refusal(
                        "tar.unsafe-name",
                        format!("unsafe entry name {name:?}: {why}"),
                    );
                }
                let mode = tar_octal(&block[100..108]).unwrap_or(0);
                if mode & 0o6000 != 0 {
                    f.warning(
                        "tar.setuid-mode",
                        format!("entry {name:?} stores setuid/setgid mode bits (never applied)"),
                    );
                }
                match typeflag {
                    b'1' | b'2' => {
                        let kind = if typeflag == b'1' {
                            "hardlink"
                        } else {
                            "symlink"
                        };
                        let target = link.as_deref().unwrap_or("");
                        let class = classify_link_target(&name, Some(kind), target);
                        if class.escapes() {
                            f.refusal(
                                "tar.escaping-link",
                                format!("{kind} {name:?} -> {target:?} escapes the destination"),
                            );
                        } else {
                            f.warning(
                                "tar.link",
                                format!("{kind} entry {name:?} (links are never extracted)"),
                            );
                        }
                    }
                    b'3' | b'4' | b'6' => f.warning(
                        "tar.special",
                        format!("special entry {name:?} (device/fifo; list only)"),
                    ),
                    b'S' => f.warning(
                        "tar.sparse",
                        format!("GNU sparse entry {name:?}: expanded size exceeds stored size"),
                    ),
                    b'0' | 0 | b'5' | b'7' => {}
                    other => f.warning(
                        "tar.unknown-typeflag",
                        format!("entry {name:?} has unknown typeflag {:?}", other as char),
                    ),
                }
            }
        }
        pos = next as usize;
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ gzip

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GzipAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub header_len: Option<usize>,
    pub original_name: Option<String>,
    /// Trailer ISIZE (uncompressed size mod 2^32) when present.
    /// Quoted as declared only: verifying it needs inflation.
    pub declared_isize: Option<u32>,
}

/// Audit the first gzip member's header strictly: reserved
/// flags, extra-field subfield walk, header CRC, and a
/// present trailer. The deflate body and trailer CRC are
/// explicitly *not* verified here.
pub fn audit_gzip(data: &[u8]) -> GzipAudit {
    let mut f = Findings::default();
    let mut audit = GzipAudit::default();
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b {
        f.refusal("gzip.bad-magic", "not a gzip member".into());
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    if data[2] != 8 {
        f.refusal(
            "gzip.bad-method",
            format!("compression method {} is not deflate (8)", data[2]),
        );
    }
    let flags = data[3];
    if flags & 0xe0 != 0 {
        f.refusal(
            "gzip.reserved-flags",
            format!("reserved flag bits set ({flags:#04x})"),
        );
    }
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        match u16le(data, pos) {
            Some(xlen) => {
                let xlen = xlen as usize;
                let extra = data.get(pos + 2..pos + 2 + xlen);
                match extra {
                    Some(extra) => {
                        // Subfields: SI1 SI2 LEN(2) data[LEN].
                        let mut at = 0usize;
                        while at < extra.len() {
                            if at + 4 > extra.len() {
                                f.refusal(
                                    "gzip.extra-truncated",
                                    "extra field ends mid-subfield header".into(),
                                );
                                break;
                            }
                            let sub_len = u16le(extra, at + 2).unwrap_or(0) as usize;
                            if at + 4 + sub_len > extra.len() {
                                f.refusal(
                                    "gzip.extra-truncated",
                                    "extra subfield runs past the extra field".into(),
                                );
                                break;
                            }
                            at += 4 + sub_len;
                        }
                    }
                    None => f.refusal(
                        "gzip.extra-truncated",
                        "extra field runs past end of file".into(),
                    ),
                }
                pos += 2 + xlen;
            }
            None => f.refusal("gzip.truncated", "header ends inside extra length".into()),
        }
    }
    fn read_cstr(data: &[u8], pos: &mut usize, what: &str, f: &mut Findings) -> Option<String> {
        let start = *pos;
        while *pos < data.len() && data[*pos] != 0 {
            *pos += 1;
            if *pos - start > 4096 {
                f.refusal(
                    "gzip.field-too-long",
                    format!("{what} field over 4096 bytes"),
                );
                return None;
            }
        }
        if *pos >= data.len() {
            f.refusal("gzip.truncated", format!("header ends inside {what} field"));
            return None;
        }
        let s = String::from_utf8_lossy(&data[start..*pos]).into_owned();
        *pos += 1;
        Some(s)
    }
    if flags & 0x08 != 0 {
        audit.original_name = read_cstr(data, &mut pos, "original name", &mut f);
        if let Some(name) = &audit.original_name {
            if let NameClass::Unsafe(why) = classify_entry_name(name) {
                f.warning(
                    "gzip.unsafe-original-name",
                    format!("stored original name {name:?} is unsafe: {why}"),
                );
            }
        }
    }
    if flags & 0x10 != 0 {
        let _ = read_cstr(data, &mut pos, "comment", &mut f);
    }
    if flags & 0x02 != 0 {
        match u16le(data, pos) {
            Some(stored) => {
                if stored != crc32(&data[..pos.min(data.len())]) as u16 {
                    f.refusal("gzip.header-crc", "header CRC16 mismatch".into());
                }
                pos += 2;
            }
            None => f.refusal("gzip.truncated", "header ends inside header CRC".into()),
        }
    }
    audit.header_len = Some(pos);
    if data.len() < pos + 9 {
        f.refusal(
            "gzip.truncated",
            "no room for deflate body plus 8-byte trailer".into(),
        );
    } else {
        audit.declared_isize = u32le(data, data.len() - 4);
        f.info(
            "gzip.body-unverified",
            "deflate body and trailer CRC/ISIZE not verified by this audit".into(),
        );
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ ar

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ArAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub members_walked: usize,
    pub thin: bool,
    pub scan_capped: bool,
}

fn ar_decimal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?.trim();
    if text.is_empty() {
        return Some(0);
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Walk an `ar` member table (`.a`/`.deb`): header shape,
/// declared sizes against EOF, GNU long-name table and BSD
/// `#1/` names resolved, duplicates and unsafe names named.
/// Thin archives reference external files and are refused as
/// self-contained evidence.
pub fn audit_ar(data: &[u8]) -> ArAudit {
    let mut f = Findings::default();
    let mut audit = ArAudit::default();
    audit.thin = data.starts_with(b"!<thin>\n");
    if !audit.thin && !data.starts_with(b"!<arch>\n") {
        f.refusal("ar.bad-magic", "not an ar archive".into());
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    if audit.thin {
        f.refusal(
            "ar.thin",
            "thin ar archive: members are external files, not in this image".into(),
        );
    }
    let mut pos = 8usize;
    let mut long_names: Vec<u8> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    while pos < data.len() {
        if audit.members_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "ar.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} members; the rest were not examined"),
            );
            break;
        }
        let Some(header) = data.get(pos..pos + 60) else {
            f.refusal(
                "ar.truncated",
                format!("member header at {pos} is truncated"),
            );
            break;
        };
        if &header[58..60] != b"`\n" {
            f.refusal(
                "ar.bad-header",
                format!("member header at {pos} lacks the `\\n terminator"),
            );
            break;
        }
        let raw_name = String::from_utf8_lossy(&header[0..16])
            .trim_end()
            .to_string();
        let Some(size) = ar_decimal(&header[48..58]) else {
            f.refusal(
                "ar.bad-size",
                format!("member {raw_name:?} size field does not parse"),
            );
            break;
        };
        let body_at = pos + 60;
        let Some(body) = data.get(body_at..body_at.saturating_add(size as usize)) else {
            f.refusal(
                "ar.truncated",
                format!("member {raw_name:?} declares {size} bytes running past end of file"),
            );
            break;
        };
        audit.members_walked += 1;
        // Resolve the member name across the three spellings.
        let mut name = raw_name.clone();
        if raw_name == "//" {
            long_names = body.to_vec();
            name = String::new();
        } else if raw_name == "/" || raw_name == "/SYM64/" {
            name = String::new(); // symbol table, not a file
        } else if let Some(offset) = raw_name
            .strip_prefix('/')
            .and_then(|d| d.parse::<usize>().ok())
        {
            match long_names.get(offset..) {
                Some(rest) => {
                    let end = rest
                        .iter()
                        .position(|&b| b == b'\n' || b == 0)
                        .unwrap_or(rest.len());
                    name = String::from_utf8_lossy(&rest[..end])
                        .trim_end_matches('/')
                        .to_string();
                }
                None => f.refusal(
                    "ar.longname-out-of-range",
                    format!("member name table offset {offset} is out of range"),
                ),
            }
        } else if let Some(n) = raw_name
            .strip_prefix("#1/")
            .and_then(|d| d.parse::<usize>().ok())
        {
            // BSD style: first n body bytes are the name.
            if n > body.len() {
                f.refusal(
                    "ar.bsd-name-truncated",
                    format!("BSD member name length {n} exceeds member size"),
                );
            } else {
                name = String::from_utf8_lossy(&body[..n]).into_owned();
            }
        } else {
            name = raw_name.trim_end_matches('/').to_string();
        }
        if !name.is_empty() {
            let count = seen.entry(name.clone()).or_default();
            *count += 1;
            if *count == 2 {
                f.refusal(
                    "ar.duplicate-name",
                    format!("duplicate member name {name:?}"),
                );
            }
            if let NameClass::Unsafe(why) = classify_entry_name(&name) {
                f.refusal(
                    "ar.unsafe-name",
                    format!("unsafe member name {name:?}: {why}"),
                );
            }
        }
        // Members are 2-byte aligned, padded with '\n'.
        pos = body_at + size as usize + (size as usize % 2);
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ cpio

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpioAudit {
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub entries_walked: usize,
    pub trailer_seen: bool,
    pub scan_capped: bool,
}

fn cpio_hex(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

/// Walk a cpio newc/CRC archive: header fields, name/data
/// extents and 4-byte padding, hardlink inode reuse, link and
/// special modes, and the mandatory `TRAILER!!!` terminator
/// (its absence means truncation, however clean the prefix).
pub fn audit_cpio(data: &[u8]) -> CpioAudit {
    let mut f = Findings::default();
    let mut audit = CpioAudit::default();
    if !(data.starts_with(b"070701") || data.starts_with(b"070702")) {
        f.refusal(
            "cpio.bad-magic",
            "not a cpio newc archive (odc/binary forms are not audited here)".into(),
        );
        audit.findings = f.list;
        audit.findings_truncated = f.truncated;
        return audit;
    }
    let mut pos = 0usize;
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut inodes: HashMap<u64, String> = HashMap::new();
    while pos < data.len() {
        if audit.entries_walked >= MAX_AUDIT_ENTRIES {
            audit.scan_capped = true;
            f.warning(
                "cpio.scan-capped",
                format!("audit stopped at {MAX_AUDIT_ENTRIES} entries; the rest were not examined"),
            );
            break;
        }
        let Some(header) = data.get(pos..pos + 110) else {
            // Zero padding after the trailer is ordinary.
            if data[pos..].iter().all(|&b| b == 0) {
                break;
            }
            f.refusal("cpio.truncated", format!("header at {pos} is truncated"));
            break;
        };
        if header.iter().all(|&b| b == 0) {
            break;
        }
        if !header.starts_with(b"070701") && !header.starts_with(b"070702") {
            f.refusal(
                "cpio.bad-magic",
                format!("entry at {pos} lacks newc magic; offsets cannot be trusted"),
            );
            break;
        }
        // 13 fields of 8 hex digits after the magic.
        let field = |i: usize| cpio_hex(&header[6 + i * 8..6 + (i + 1) * 8]);
        let (Some(ino), Some(mode), Some(nlink), Some(filesize), Some(namesize)) =
            (field(0), field(1), field(4), field(6), field(11))
        else {
            f.refusal(
                "cpio.bad-field",
                format!("header at {pos} has a non-hex field"),
            );
            break;
        };
        if namesize == 0 || namesize > 4096 {
            f.refusal(
                "cpio.bad-namesize",
                format!("entry at {pos} declares namesize {namesize}"),
            );
            break;
        }
        let name_at = pos + 110;
        let Some(name_bytes) = data.get(name_at..name_at + namesize as usize) else {
            f.refusal("cpio.truncated", format!("name at {pos} is truncated"));
            break;
        };
        if name_bytes.last() != Some(&0) {
            f.refusal(
                "cpio.name-not-terminated",
                format!("entry name at {pos} lacks its NUL terminator"),
            );
            break;
        }
        let name = String::from_utf8_lossy(&name_bytes[..name_bytes.len() - 1]).into_owned();
        let data_at = (name_at + namesize as usize).div_ceil(4) * 4;
        let Some(body) = data.get(data_at..data_at.saturating_add(filesize as usize)) else {
            f.refusal(
                "cpio.truncated",
                format!("entry {name:?} declares {filesize} bytes running past end of file"),
            );
            break;
        };
        audit.entries_walked += 1;
        if name == "TRAILER!!!" {
            audit.trailer_seen = true;
            let rest = &data[data_at + filesize as usize..];
            let trailing = rest.iter().filter(|&&b| b != 0).count();
            if trailing > 0 {
                f.warning(
                    "cpio.trailing-data",
                    format!("{trailing} non-zero byte(s) after the cpio trailer"),
                );
            }
            break;
        }
        let count = seen.entry(name.clone()).or_default();
        *count += 1;
        if *count == 2 {
            f.refusal(
                "cpio.duplicate-name",
                format!("duplicate entry name {name:?}"),
            );
        }
        if let NameClass::Unsafe(why) = classify_entry_name(&name) {
            f.refusal(
                "cpio.unsafe-name",
                format!("unsafe entry name {name:?}: {why}"),
            );
        }
        match mode & 0o170000 {
            0o120000 => {
                let target = String::from_utf8_lossy(body).into_owned();
                let class = classify_link_target(&name, Some("symlink"), &target);
                if class.escapes() {
                    f.refusal(
                        "cpio.escaping-link",
                        format!("symlink {name:?} -> {target:?} escapes the destination"),
                    );
                } else {
                    f.warning(
                        "cpio.link",
                        format!("symlink entry {name:?} (links are never extracted)"),
                    );
                }
            }
            0o020000 | 0o060000 | 0o010000 | 0o140000 => f.warning(
                "cpio.special",
                format!("special entry {name:?} (device/fifo/socket; list only)"),
            ),
            _ => {}
        }
        if mode & 0o6000 != 0 {
            f.warning(
                "cpio.setuid-mode",
                format!("entry {name:?} stores setuid/setgid mode bits (never applied)"),
            );
        }
        // Hardlink sets share an inode; only the last usually
        // carries data. Name the set so a reader does not
        // mistake the empty members for empty files.
        if nlink > 1 && mode & 0o170000 == 0o100000 {
            if let Some(first) = inodes.get(&ino) {
                f.info(
                    "cpio.hardlink-set",
                    format!("{name:?} is a hardlink of {first:?} (inode {ino})"),
                );
            } else {
                inodes.insert(ino, name.clone());
            }
        }
        pos = (data_at + filesize as usize).div_ceil(4) * 4;
    }
    if !audit.trailer_seen && !audit.scan_capped {
        f.refusal(
            "cpio.no-trailer",
            "no TRAILER!!! terminator: archive is truncated or not really cpio".into(),
        );
    }
    audit.findings = f.list;
    audit.findings_truncated = f.truncated;
    audit
}

// ------------------------------------------------------------ dispatch

/// Whole-archive strict audit result. `kind` names what was
/// examined; findings speak for themselves; there is
/// deliberately no `is_safe`/`is_ready` boolean to misuse.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StrictAudit {
    pub kind: &'static str,
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    /// Entries/headers/members actually examined, when the
    /// format walk counts them.
    pub entries_examined: Option<usize>,
    pub scan_capped: bool,
}

impl StrictAudit {
    pub fn refusals(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Refusal)
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count()
    }
    /// One-line verdict that never overclaims: "no findings in
    /// the structure examined", with caps stated.
    pub fn summary(&self) -> String {
        let examined = match self.entries_examined {
            Some(n) => format!(", {n} examined"),
            None => String::new(),
        };
        let capped = if self.scan_capped {
            " (scan capped; prefix only)"
        } else {
            ""
        };
        if self.findings.is_empty() {
            format!(
                "{}: no findings in the structure examined{examined}{capped}",
                self.kind
            )
        } else {
            format!(
                "{}: {} refusal(s), {} warning(s){examined}{capped}",
                self.kind,
                self.refusals(),
                self.warnings()
            )
        }
    }
}

/// Walk a CAB/LZ4/RPM/DEB package/container through the
/// same listing builder the app opens it with, then judge
/// that listing as extraction destinations. These formats
/// used to audit signature-only (DEB: ar members only), so
/// truncated magic audited refusal-free and payload
/// traversal/links/list-only folders produced no findings
/// at all. Decoding is bounded by the same caps as open
/// (LZ4/gzip ratio-bounded, package payloads ratio-checked
/// in core), so the audit cannot be made to allocate a
/// bomb either. A structure the reader refuses is a
/// refusal finding here, never a clean signature.
fn audit_package(
    kind: &'static str,
    archive_kind: crate::ArchiveKind,
    file_name: &str,
    data: &[u8],
) -> (Vec<Finding>, bool, Option<usize>, bool) {
    let mut f = Findings::default();
    if archive_kind == crate::ArchiveKind::Deb {
        let a = audit_ar(data);
        for finding in a.findings {
            f.push(finding.severity, finding.code, finding.message);
        }
        f.truncated |= a.findings_truncated;
        f.info(
            "audit.deb-payload-walked",
            "DEB package: ar members and data payload walked; maintainer scripts are listed only, never executed".into(),
        );
    }
    let examined = match crate::build_entries(archive_kind, file_name, data, None) {
        Ok(entries) => {
            let examined = entries.len();
            if examined > crate::MAX_LISTED_ENTRIES {
                f.refusal(
                    "audit.too-many-entries",
                    format!(
                        "{kind} lists {examined} entries, over the {} entry cap",
                        crate::MAX_LISTED_ENTRIES
                    ),
                );
            }
            let dest = audit_destinations(&entries);
            for finding in dest.findings {
                f.push(finding.severity, finding.code, finding.message);
            }
            f.truncated |= dest.findings_truncated;
            // Whole-archive ratio: per-entry packed sizes are
            // unknown for these formats, so judge the total
            // against the package bytes exactly as extract /
            // convert / integrity do.
            if let Some(total) = dest.totals.total_unpacked {
                if crate::ratio_budget_refuses(total, Some(data.len() as u64)) {
                    f.refusal(
                        "audit.extreme-ratio",
                        format!(
                            "{kind} unpacks to {total} bytes from {} package bytes; decompression-bomb ratio budget refuses it",
                            data.len()
                        ),
                    );
                }
            }
            Some(examined)
        }
        Err(e) => {
            f.refusal(
                "audit.unreadable",
                format!("{kind} structure unreadable: {e}"),
            );
            None
        }
    };
    // Stream/package shape facts beyond the listing.
    let shape_warnings = match archive_kind {
        crate::ArchiveKind::Cab => crate::cab_shape_warnings(data),
        crate::ArchiveKind::Lz4 => crate::lz4_shape_warnings(data),
        _ => Vec::new(),
    };
    for warning in shape_warnings {
        f.warning("audit.shape", crate::sanitize_metadata_line(&warning));
    }
    match archive_kind {
        crate::ArchiveKind::Deb => {
            if let Ok(info) = crabby_core::deb::deb_info(data) {
                if !info.maintainer_scripts.is_empty() {
                    f.warning(
                        "audit.maintainer-scripts",
                        format!(
                            "maintainer scripts present ({}); listed only, never executed",
                            info.maintainer_scripts.join(", ")
                        ),
                    );
                }
                if !info.unverified_signatures.is_empty() {
                    f.info(
                        "audit.unverified-signatures",
                        format!(
                            "package signatures present but not verified (no keyring): {}",
                            info.unverified_signatures.join(", ")
                        ),
                    );
                }
                if !info.unknown_members.is_empty() {
                    f.warning(
                        "audit.unknown-members",
                        format!(
                            "unknown package members (not interpreted): {}",
                            info.unknown_members.join(", ")
                        ),
                    );
                }
            }
        }
        crate::ArchiveKind::Rpm => {
            if let Ok(info) = crabby_core::rpm::rpm_info(data) {
                if !info.unverified_signatures.is_empty() {
                    f.info(
                        "audit.unverified-signatures",
                        format!(
                            "package signatures present but not verified (no keyring): {}",
                            info.unverified_signatures.join(", ")
                        ),
                    );
                }
            }
        }
        _ => {}
    }
    // Findings embed archive-controlled names; keep each
    // message one line.
    let findings = f
        .list
        .into_iter()
        .map(|finding| Finding {
            message: crate::sanitize_metadata_line(&finding.message),
            ..finding
        })
        .collect();
    (findings, f.truncated, examined, false)
}

/// Audit raw archive bytes by magic. `file_name` is used only
/// for the split-volume finding. Formats whose internals this
/// module does not walk (7z, RAR, xz/bzip2/zstd bodies, ISO)
/// say exactly that as an Info finding instead of implying a
/// clean bill.
pub fn audit_archive_bytes(file_name: &str, data: &[u8]) -> StrictAudit {
    let mut out = StrictAudit::default();
    if let Some(split) = crate::probe::detect_split_volume(file_name) {
        if !split.is_first {
            out.findings.push(Finding::new(
                Severity::Refusal,
                "split.not-first-volume",
                format!(
                    "split volume {} ({}); this file alone is incomplete",
                    split
                        .index
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    split.scheme
                ),
            ));
        } else {
            out.findings.push(Finding::new(
                Severity::Warning,
                "split.first-volume",
                format!(
                    "first volume of a split set ({}); later volumes are needed",
                    split.scheme
                ),
            ));
        }
    }
    let (kind, findings, truncated, examined, capped) = if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
        || crate::probe::probe_zip(data).is_some()
    {
        let a = audit_zip(data);
        (
            "ZIP",
            a.findings,
            a.findings_truncated,
            Some(a.entries_walked),
            a.scan_capped,
        )
    } else if crabby_core::deb::is_deb(data)
        || crabby_core::cab::is_cab(data)
        || crabby_core::rpm::is_rpm(data)
        || crabby_core::lz4::is_lz4(data)
    {
        // Package/container formats are walked through the
        // real listing builder (see `audit_package`), in the
        // same detection order as `ArchiveKind::detect`.
        let (kind, archive_kind) = if crabby_core::cab::is_cab(data) {
            ("CAB", crate::ArchiveKind::Cab)
        } else if crabby_core::deb::is_deb(data) {
            ("DEB", crate::ArchiveKind::Deb)
        } else if crabby_core::rpm::is_rpm(data) {
            ("RPM", crate::ArchiveKind::Rpm)
        } else {
            ("LZ4", crate::ArchiveKind::Lz4)
        };
        let (findings, truncated, examined, capped) =
            audit_package(kind, archive_kind, file_name, data);
        (kind, findings, truncated, examined, capped)
    } else if data.starts_with(b"!<arch>\n") || data.starts_with(b"!<thin>\n") {
        let a = audit_ar(data);
        (
            "ar",
            a.findings,
            a.findings_truncated,
            Some(a.members_walked),
            a.scan_capped,
        )
    } else if data.starts_with(b"070701") || data.starts_with(b"070702") {
        let a = audit_cpio(data);
        (
            "cpio (newc)",
            a.findings,
            a.findings_truncated,
            Some(a.entries_walked),
            a.scan_capped,
        )
    } else if data.starts_with(&[0x1f, 0x8b]) {
        let a = audit_gzip(data);
        ("gzip", a.findings, a.findings_truncated, None, false)
    } else if crate::probe::probe_tar(data).is_some() {
        let a = audit_tar(data);
        (
            "TAR",
            a.findings,
            a.findings_truncated,
            Some(a.headers_walked),
            a.scan_capped,
        )
    } else if data.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        (
            "7z",
            vec![Finding::new(
                Severity::Info,
                "audit.signature-only",
                "7z signature recognized; folder structure not audited here".into(),
            )],
            false,
            None,
            false,
        )
    } else if data.starts_with(b"Rar!") {
        (
            "RAR",
            vec![Finding::new(
                Severity::Info,
                "audit.signature-only",
                "RAR signature recognized; block structure not audited here".into(),
            )],
            false,
            None,
            false,
        )
    } else if data.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])
        || data.starts_with(b"BZh")
        || data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
    {
        (
            "compressed stream",
            vec![Finding::new(
                Severity::Info,
                "audit.signature-only",
                "xz/bzip2/zstd signature recognized; stream body not audited here".into(),
            )],
            false,
            None,
            false,
        )
    } else {
        (
            "unrecognized",
            vec![Finding::new(
                Severity::Refusal,
                "audit.unrecognized",
                "no recognized archive structure in these bytes".into(),
            )],
            false,
            None,
            false,
        )
    };
    out.kind = kind;
    out.findings.extend(findings);
    out.findings_truncated = truncated;
    out.entries_examined = examined;
    out.scan_capped = capped;
    out
}

impl ArchiveDoc {
    /// Strict structural audit of this doc: destination shape
    /// of the listing plus, when the bytes are retained, the
    /// format walk. RAR docs retain a volume set instead of
    /// bytes, so their byte-level walk is reported as not
    /// examined rather than silently skipped.
    pub fn strict_audit(&self) -> StrictAudit {
        let dest = audit_destinations(&self.entries);
        let mut out = StrictAudit {
            kind: self.format.label(),
            findings: dest.findings,
            findings_truncated: dest.findings_truncated,
            entries_examined: Some(self.entries.len()),
            scan_capped: false,
        };
        if self.format == crate::ArchiveKind::Core(crate::ArchiveFormat::Rar) {
            out.findings.push(Finding::new(
                Severity::Info,
                "audit.bytes-not-retained",
                "RAR volume-set bytes not re-walked; listing shape only".into(),
            ));
        } else {
            let bytes = audit_archive_bytes(&self.display_name, self.retained_bytes());
            // The byte walk's split finding duplicates the
            // probe's, and its destination findings duplicate
            // the listing audit above (the package walk now
            // judges the same listing); keep the structural
            // findings only, and drop exact duplicates.
            let mut seen: std::collections::HashSet<(&'static str, String)> = out
                .findings
                .iter()
                .map(|f| (f.code, f.message.clone()))
                .collect();
            out.findings.extend(bytes.findings.into_iter().filter(|f| {
                !f.code.starts_with("split.")
                    && !f.code.starts_with("dest.")
                    && seen.insert((f.code, f.message.clone()))
            }));
            out.findings_truncated |= bytes.findings_truncated;
            out.scan_capped = bytes.scan_capped;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        create_archive, sample_archive, CompressionLevel, CreateFormat, CreateSpec, Encryption,
    };

    fn entry(name: &str, size: u64) -> EntryView {
        EntryView {
            index: 0,
            name: name.into(),
            size,
            packed_size: Some(size),
            is_dir: name.ends_with('/'),
            modified_unix: None,
            method: "Stored".into(),
            encryption: Encryption::No,
            decryptable: false,
            is_link: false,
            link_kind: None,
            link_target: None,
            special: None,
            crc32: None,
            solid: false,
            split: false,
            detail: String::new(),
        }
    }

    fn codes(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn audit_recognizes_cab_rpm_lz4_deb() {
        for (name, bytes, kind) in [
            ("a.cab", b"MSCF".to_vec(), "CAB"),
            ("a.rpm", vec![0xed, 0xab, 0xee, 0xdb], "RPM"),
            ("a.lz4", vec![0x04, 0x22, 0x4d, 0x18], "LZ4"),
        ] {
            let audit = audit_archive_bytes(name, &bytes);
            assert_eq!(audit.kind, kind, "{name}");
            // Magic alone is a truncated structure, not a
            // clean signature: the walk must refuse it.
            assert!(audit.refusals() > 0, "{name}: {:?}", audit.findings);
        }
        let doc = crate::sample_deb_archive();
        let audit = doc.strict_audit();
        assert_eq!(audit.kind, "DEB");
        assert!(audit
            .findings
            .iter()
            .any(|f| f.code == "audit.deb-payload-walked"));
    }

    #[test]
    fn name_classification_table() {
        for (name, want) in [
            ("docs/readme.txt", NameClass::Safe),
            ("../evil", NameClass::Unsafe("")),
            ("a/.. /evil", NameClass::Unsafe("")),
            ("a/.. ./evil", NameClass::Unsafe("")),
            ("/abs", NameClass::Unsafe("")),
            ("C:\\evil", NameClass::Unsafe("")),
            ("evil\u{202e}txt.exe", NameClass::Unsafe("")),
            ("a\u{200b}b.txt", NameClass::Unsafe("")),
            ("CON.txt", NameClass::WindowsHostile("")),
            ("dir\\NUL", NameClass::WindowsHostile("")),
            ("trailing. /x", NameClass::WindowsHostile("")),
            ("", NameClass::Unsafe("")),
        ] {
            let got = classify_entry_name(name);
            assert_eq!(
                std::mem::discriminant(&got),
                std::mem::discriminant(&want),
                "{name:?} -> {got:?}"
            );
        }
        let deep = (0..70)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(matches!(classify_entry_name(&deep), NameClass::Unsafe(_)));
        let long_comp = "x".repeat(300);
        assert!(matches!(
            classify_entry_name(&long_comp),
            NameClass::WindowsHostile(_)
        ));
    }

    #[test]
    fn windows_fold_collisions() {
        assert!(names_collide_windows("Docs/Readme.txt", "docs/README.txt"));
        assert!(names_collide_windows("a.txt ", "A.txt"));
        assert!(names_collide_windows("dir./x", "DIR/x"));
        assert!(names_collide_windows("a\\b.txt", "a/b.txt"));
        assert!(!names_collide_windows("a.txt", "a.txt"));
        assert!(!names_collide_windows("a.txt", "b.txt"));
        // Fold is idempotent.
        for name in ["Docs./Read Me. ", "A\\B/C.txt", "x"] {
            assert_eq!(windows_fold(&windows_fold(name)), windows_fold(name));
        }
        let groups = find_name_collisions(["a.txt", "A.txt", "b.txt", "a.txt", "B.TXT "]);
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn declared_totals_never_wrap() {
        let entries = vec![entry("a", u64::MAX - 1), entry("b", 100), entry("c/", 5)];
        let t = declared_totals(&entries);
        assert_eq!(t.total_unpacked, None);
        assert_eq!(t.largest, Some(u64::MAX - 1));
        assert_eq!((t.files, t.directories), (2, 1));
        let ok = declared_totals(&[entry("a", 10), entry("b", 20)]);
        assert_eq!(ok.total_unpacked, Some(30));
    }

    #[test]
    fn destination_audit_names_every_shape() {
        let mut link = entry("escape", 0);
        link.is_link = true;
        link.link_kind = Some("symlink");
        link.link_target = Some("../../etc/passwd".into());
        let entries = vec![
            entry("Docs/a.txt", 10),
            entry("docs/A.txt", 10),
            entry("dup.txt", 1),
            entry("dup.txt", 2),
            entry("parent", 1),
            entry("parent/child.txt", 1),
            entry("../evil", 1),
            link,
        ];
        let audit = audit_destinations(&entries);
        assert!(!audit.is_shape_clean());
        let found = codes(&audit.findings);
        for want in [
            "dest.duplicate",
            "dest.windows-collision",
            "dest.file-is-parent",
            "dest.unsafe-name",
            "dest.escaping-link",
        ] {
            assert!(found.contains(&want), "{want} in {found:?}");
        }
        let clean = audit_destinations(&[entry("a.txt", 1), entry("dir/", 0)]);
        assert!(clean.is_shape_clean(), "{:?}", clean.findings);
    }

    #[test]
    fn create_audit_beyond_preflight() {
        let items = vec![
            CreateItem {
                archive_name: "dir".into(),
                data: b"dropped".to_vec(),
                is_dir: true,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "evil\u{202e}x".into(),
                data: vec![],
                is_dir: false,
                modified_unix: None,
            },
        ];
        let audit = audit_create_items(&items);
        assert!(!audit.is_ready());
        assert!(codes(&audit.findings).contains(&"create.dir-with-data"));
        assert!(!audit_create_items(&[]).is_ready());
        let ok = audit_create_items(&[CreateItem {
            archive_name: "a.txt".into(),
            data: b"hi".to_vec(),
            is_dir: false,
            modified_unix: None,
        }]);
        assert!(ok.is_ready(), "{:?}", ok.findings);
        assert_eq!(ok.total_bytes, Some(2));
    }

    fn zip_bytes() -> Vec<u8> {
        create_archive(
            CreateSpec::default(),
            &[
                CreateItem {
                    archive_name: "a.txt".into(),
                    data: b"alpha".to_vec(),
                    is_dir: false,
                    modified_unix: None,
                },
                CreateItem {
                    archive_name: "b.txt".into(),
                    data: b"beta beta".to_vec(),
                    is_dir: false,
                    modified_unix: None,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn zip_audit_clean_and_forged() {
        let bytes = zip_bytes();
        let audit = audit_zip(&bytes);
        assert_eq!(audit.entries_walked, 2);
        assert_eq!(audit.declared_entries, Some(2));
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // EOCD count forged upward: directory ends early.
        let mut forged = bytes.clone();
        let eocd = forged.len() - 22;
        forged[eocd + 8..eocd + 10].copy_from_slice(&9u16.to_le_bytes());
        forged[eocd + 10..eocd + 12].copy_from_slice(&9u16.to_le_bytes());
        let audit = audit_zip(&forged);
        assert!(codes(&audit.findings).contains(&"zip.cd-truncated"));

        // EOCD count forged downward: walked size disagrees.
        let mut forged = bytes.clone();
        let eocd = forged.len() - 22;
        forged[eocd + 8..eocd + 10].copy_from_slice(&1u16.to_le_bytes());
        forged[eocd + 10..eocd + 12].copy_from_slice(&1u16.to_le_bytes());
        let audit = audit_zip(&forged);
        assert!(codes(&audit.findings).contains(&"zip.cd-size-mismatch"));

        // Local header name tampered (same length).
        let mut forged = bytes.clone();
        let at = forged.windows(5).position(|w| w == b"a.txt").unwrap();
        forged[at] = b'z';
        let audit = audit_zip(&forged);
        assert!(
            codes(&audit.findings).contains(&"zip.local-name-mismatch"),
            "{:?}",
            audit.findings
        );

        // Duplicate names in the directory.
        let dup = create_archive(
            CreateSpec {
                format: CreateFormat::Tar,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "x".into(),
                data: vec![],
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        assert!(audit_zip(&dup)
            .findings
            .iter()
            .any(|f| f.code == "zip.no-eocd"));
    }

    #[test]
    fn pax_records_strict() {
        let rec = |kv: &str| {
            let mut len = kv.len() + 3;
            loop {
                let s = format!("{len} {kv}\n");
                if s.len() == len {
                    return s.into_bytes();
                }
                len = s.len();
            }
        };
        let mut data = rec("path=docs/a.txt");
        data.extend(rec("size=123"));
        let parsed = parse_pax_records(&data).unwrap();
        assert_eq!(parsed["path"], "docs/a.txt");
        for bad in [
            &b"30 path=x\n"[..],      // length past end
            &b"9 path=x"[..],         // no newline
            &b"x path=x\n"[..],       // non-decimal length
            &b"10path=x\n"[..],       // no separator space at len
            &b"11 =value\n"[..],      // empty key
            &b"12 key\0=v\n"[..],     // NUL in key area
            &b"9999999999 k=v\n"[..], // huge length
            &b"5 k=v\n"[..],          // length too small for record
        ] {
            assert!(parse_pax_records(bad).is_err(), "{bad:?}");
        }
        assert!(parse_pax_records(b"").unwrap().is_empty());
    }

    fn tar_block(name: &str, size: u64, typeflag: u8, link: &str) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[..name.len()].copy_from_slice(name.as_bytes());
        b[100..108].copy_from_slice(format!("{:07o}\0", 0o644).as_bytes());
        b[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        b[156] = typeflag;
        b[157..157 + link.len()].copy_from_slice(link.as_bytes());
        b[257..263].copy_from_slice(b"ustar\0");
        for i in 148..156 {
            b[i] = b' ';
        }
        let sum: u64 = b.iter().map(|&x| x as u64).sum();
        b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        b
    }

    #[test]
    fn tar_audit_shapes() {
        // Clean tar via the writer.
        let bytes = create_archive(
            CreateSpec {
                format: CreateFormat::Tar,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "a.txt".into(),
                data: b"hi".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let audit = audit_tar(&bytes);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // Escaping symlink + duplicate + appended data.
        let mut d = tar_block("link", 0, b'2', "../../etc/passwd");
        d.extend(tar_block("a.txt", 0, b'0', ""));
        d.extend(tar_block("a.txt", 0, b'0', ""));
        d.extend_from_slice(&[0u8; 1024]);
        d.extend(tar_block("smuggled.txt", 0, b'0', ""));
        let audit = audit_tar(&d);
        let found = codes(&audit.findings);
        assert!(found.contains(&"tar.escaping-link"), "{found:?}");
        assert!(found.contains(&"tar.duplicate-name"), "{found:?}");
        assert!(found.contains(&"tar.trailing-data"), "{found:?}");
        assert!(audit.trailing_nonzero_bytes > 0);

        // Malformed pax header.
        let body = b"99 path=evil\n";
        let mut d = tar_block("pax", body.len() as u64, b'x', "");
        d.extend_from_slice(body);
        d.resize(d.len() + (512 - body.len() % 512) % 512, 0);
        d.extend(tar_block("a.txt", 0, b'0', ""));
        d.extend_from_slice(&[0u8; 1024]);
        let audit = audit_tar(&d);
        assert!(codes(&audit.findings).contains(&"tar.pax-malformed"));

        // Bad checksum stops the walk with a refusal.
        let mut d = tar_block("a.txt", 0, b'0', "");
        d[0] = b'Z';
        let audit = audit_tar(&d);
        assert!(codes(&audit.findings).contains(&"tar.bad-checksum"));
        assert_eq!(audit.headers_walked, 0);
    }

    #[test]
    fn gzip_audit_shapes() {
        let bytes = crate::create_archive(
            CreateSpec {
                format: CreateFormat::TarGz,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "a.txt".into(),
                data: b"hello".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let audit = audit_gzip(&bytes);
        assert!(
            audit
                .findings
                .iter()
                .all(|f| f.severity != Severity::Refusal),
            "{:?}",
            audit.findings
        );
        assert!(audit.header_len.is_some());
        assert!(audit.declared_isize.is_some());

        let mut reserved = bytes.clone();
        reserved[3] |= 0x80;
        assert!(codes(&audit_gzip(&reserved).findings).contains(&"gzip.reserved-flags"));

        // Header CRC present but wrong.
        let mut d = vec![0x1f, 0x8b, 8, 0x02, 0, 0, 0, 0, 0, 3, 0, 0];
        d.extend_from_slice(&[0u8; 9]);
        assert!(codes(&audit_gzip(&d).findings).contains(&"gzip.header-crc"));
        // Correct header CRC passes that check.
        let crc = crc32(&d[..10]) as u16;
        d[10..12].copy_from_slice(&crc.to_le_bytes());
        assert!(!codes(&audit_gzip(&d).findings).contains(&"gzip.header-crc"));

        // Truncated extra field.
        let mut d = vec![0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 3, 100, 0, 1, 2];
        d.extend_from_slice(&[0u8; 9]);
        assert!(codes(&audit_gzip(&d).findings).contains(&"gzip.extra-truncated"));
    }

    fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            0,
            0,
            0,
            0o100644,
            data.len()
        )
        .into_bytes();
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn ar_audit_shapes() {
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("debian-binary/", b"2.0\n"));
        d.extend(ar_member("data.tar.xz/", b"nested"));
        let audit = audit_ar(&d);
        assert_eq!(audit.members_walked, 2);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // Duplicate + unsafe + truncated member.
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("a.txt/", b"1"));
        d.extend(ar_member("a.txt/", b"2"));
        d.extend(ar_member("../evil/", b"3"));
        let audit = audit_ar(&d);
        let found = codes(&audit.findings);
        assert!(found.contains(&"ar.duplicate-name"), "{found:?}");
        assert!(found.contains(&"ar.unsafe-name"), "{found:?}");

        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("big/", b"1234"));
        d.truncate(d.len() - 2);
        assert!(codes(&audit_ar(&d).findings).contains(&"ar.truncated"));

        let thin = audit_ar(b"!<thin>\n");
        assert!(thin.thin);
        assert!(codes(&thin.findings).contains(&"ar.thin"));

        // GNU long-name table resolution.
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("//", b"very/long/name.txt/\n"));
        d.extend(ar_member("/0", b"data"));
        let audit = audit_ar(&d);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);
        // Out-of-range long-name offset.
        let mut d = b"!<arch>\n".to_vec();
        d.extend(ar_member("/999", b"data"));
        assert!(codes(&audit_ar(&d).findings).contains(&"ar.longname-out-of-range"));
    }

    fn cpio_entry(name: &str, mode: u32, ino: u32, nlink: u32, data: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "070701{ino:08x}{mode:08x}{:08x}{:08x}{nlink:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0,
            0,
            1_700_000_000u64,
            data.len(),
            0,
            0,
            0,
            0,
            name.len() + 1,
            0
        )
        .into_bytes();
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn cpio_audit_shapes() {
        let mut d = cpio_entry("init", 0o100755, 1, 1, b"#!/bin/sh\n");
        d.extend(cpio_entry("TRAILER!!!", 0, 0, 1, b""));
        let audit = audit_cpio(&d);
        assert!(audit.trailer_seen);
        assert!(audit.findings.is_empty(), "{:?}", audit.findings);

        // Missing trailer = truncation refusal.
        let d = cpio_entry("init", 0o100755, 1, 1, b"x");
        let audit = audit_cpio(&d);
        assert!(!audit.trailer_seen);
        assert!(codes(&audit.findings).contains(&"cpio.no-trailer"));

        // Escaping symlink + hardlink set + duplicate.
        let mut d = cpio_entry("link", 0o120777, 2, 1, b"../../etc/passwd");
        d.extend(cpio_entry("a", 0o100644, 7, 2, b"data"));
        d.extend(cpio_entry("b", 0o100644, 7, 2, b""));
        d.extend(cpio_entry("a", 0o100644, 8, 1, b"x"));
        d.extend(cpio_entry("TRAILER!!!", 0, 0, 1, b""));
        let audit = audit_cpio(&d);
        let found = codes(&audit.findings);
        assert!(found.contains(&"cpio.escaping-link"), "{found:?}");
        assert!(found.contains(&"cpio.hardlink-set"), "{found:?}");
        assert!(found.contains(&"cpio.duplicate-name"), "{found:?}");
    }

    #[test]
    fn dispatch_and_doc_audit_honesty() {
        let audit = audit_archive_bytes("x.zip", &zip_bytes());
        assert_eq!(audit.kind, "ZIP");
        assert_eq!(audit.refusals(), 0);
        assert!(audit.summary().contains("no findings"));

        let audit = audit_archive_bytes("x.bin", b"not an archive at all");
        assert_eq!(audit.kind, "unrecognized");
        assert_eq!(audit.refusals(), 1);

        // Split volume naming is a finding even with clean bytes.
        let audit = audit_archive_bytes("x.zip.002", &zip_bytes());
        assert!(codes(&audit.findings).contains(&"split.not-first-volume"));

        // 7z: signature-only honesty, never a clean bill.
        let bytes = create_archive(
            CreateSpec {
                format: CreateFormat::SevenZip,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "a.txt".into(),
                data: b"hi".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let audit = audit_archive_bytes("x.7z", &bytes);
        assert_eq!(audit.kind, "7z");
        assert!(codes(&audit.findings).contains(&"audit.signature-only"));

        // Doc-level audit on the sample: shape + structure.
        let doc = sample_archive();
        let audit = doc.strict_audit();
        assert_eq!(audit.entries_examined, Some(doc.entries.len()));
        assert!(
            audit
                .findings
                .iter()
                .all(|f| f.severity != Severity::Refusal),
            "{:?}",
            audit.findings
        );
    }

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b"hello"), 0x3610_a686);
    }
}
