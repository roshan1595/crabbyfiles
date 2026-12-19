//! Listing health analysis and create-archive preflight.
//!
//! Health: what a user should know before extracting — duplicate
//! destinations (including case-insensitive collisions that only
//! bite on Windows/macOS filesystems), unsafe names, link/split/
//! encrypted entries, empty files, the largest entries, and real
//! compression savings where packed sizes are known (solid 7z
//! entries without per-entry packed sizes are counted as unknown,
//! never estimated).
//!
//! Create preflight: validate a [`CreateItem`] set before any
//! bytes are written — empty set, unsafe names, exact and
//! case-insensitive duplicates, a file that is also a parent
//! directory, Windows-reserved device names and trailing
//! dot/space components (which Windows silently strips, creating
//! collisions), and total size. `create_archive` runs this same
//! preflight so the GUI report and the writer can never disagree.

use crate::{format_size, ratio_budget_refuses, CreateItem, Encryption, EntryView, LinkEscape};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListingHealth {
    pub files: usize,
    pub directories: usize,
    pub total_unpacked: u64,
    /// Sum over entries whose packed size is known.
    pub total_packed_known: u64,
    pub packed_unknown: usize,
    /// `1 - packed/unpacked` over known-packed entries only.
    pub savings_ratio: Option<f64>,
    pub empty_files: usize,
    pub encrypted: usize,
    pub links: usize,
    /// Link entries whose stored target is absolute or climbs
    /// above the destination (all links refuse extraction;
    /// these are the ones that would escape if created and
    /// written through). Internal/unknown-target links count
    /// in `links` only.
    pub escaping_links: Vec<String>,
    /// Device/fifo/socket/anti-item entries (list only).
    pub special: usize,
    pub split: usize,
    /// Names appearing more than once (exact).
    pub duplicate_names: Vec<String>,
    /// Groups of distinct spellings that denote one
    /// destination after normalization and case folding,
    /// e.g. `Docs/Readme.txt` vs `docs/README.txt`, or
    /// `./usr/bin/tool` vs `usr/bin/tool`.
    pub case_collisions: Vec<Vec<String>>,
    /// Entries extraction would refuse on name alone.
    pub unsafe_names: Vec<String>,
    /// Up to 5 largest files: (name, size), descending.
    pub largest: Vec<(String, u64)>,
    /// Entries that are themselves archives by name (`.zip`,
    /// `.tar.xz`, `.deb`, `.iso`, ...): extraction writes them
    /// as files; opening them is a separate, explicit step.
    pub nested_archives: Vec<String>,
    /// Entries the shared decompression-bomb budget refuses on
    /// ratio alone (past the 16 MiB allowance and expanding
    /// more than 100:1, packed size zero included): exactly the
    /// entries read/extract/convert refuse, judged by the same
    /// `crate::ratio_budget_refuses`, so health and extraction
    /// can never disagree about the bound.
    pub extreme_ratio: Vec<String>,
    /// Names Windows cannot extract as-is (reserved device
    /// names, trailing dot/space, illegal characters).
    pub windows_hostile: Vec<String>,
}

impl ListingHealth {
    pub fn is_clean(&self) -> bool {
        self.duplicate_names.is_empty()
            && self.case_collisions.is_empty()
            && self.unsafe_names.is_empty()
            && self.links == 0
            && self.special == 0
            && self.split == 0
            && self.extreme_ratio.is_empty()
            && self.windows_hostile.is_empty()
            && self.nested_archives.is_empty()
            && self.encrypted == 0
    }

    /// One-line health verdict for the sidebar/status bar.
    pub fn summary(&self) -> String {
        if self.is_clean() {
            return match self.savings_ratio {
                Some(r) if self.total_unpacked > 0 => {
                    format!("Clean · {:.0}% smaller packed", r * 100.0)
                }
                _ => "Clean listing".into(),
            };
        }
        let mut parts = Vec::new();
        if !self.unsafe_names.is_empty() {
            parts.push(format!("{} unsafe name(s)", self.unsafe_names.len()));
        }
        if !self.duplicate_names.is_empty() {
            parts.push(format!("{} duplicate(s)", self.duplicate_names.len()));
        }
        if !self.case_collisions.is_empty() {
            parts.push(format!("{} case collision(s)", self.case_collisions.len()));
        }
        if self.links > 0 {
            parts.push(format!("{} link(s)", self.links));
        }
        if self.special > 0 {
            parts.push(format!("{} special file(s)", self.special));
        }
        if self.split > 0 {
            parts.push(format!("{} split", self.split));
        }
        if self.encrypted > 0 {
            parts.push(format!("{} password-protected", self.encrypted));
        }
        if !self.extreme_ratio.is_empty() {
            parts.push(format!("{} extreme-ratio", self.extreme_ratio.len()));
        }
        if !self.windows_hostile.is_empty() {
            parts.push(format!(
                "{} Windows-hostile name(s)",
                self.windows_hostile.len()
            ));
        }
        if !self.nested_archives.is_empty() {
            parts.push(format!("{} nested archive(s)", self.nested_archives.len()));
        }
        parts.join(" · ")
    }
}

/// Name-only extraction safety, mirroring the path-slip rules:
/// absolute paths, drive letters, `..` components, backslash
/// separators smuggling traversal, and empty names are unsafe.
pub fn unsafe_entry_name(name: &str) -> bool {
    let n = name.trim();
    if n.is_empty() {
        return true;
    }
    // NUL/control bytes can truncate or smuggle the name in
    // downstream C/terminal handling; never a real entry name.
    // Bidi/zero-width format controls likewise: they make a
    // name render as a different name (`evil\u{202e}txt.exe`),
    // which the strict audit already refused while listing
    // health called it clean.
    if n.chars().any(|c| {
        c.is_control()
            || matches!(c,
                '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}')
    }) {
        return true;
    }
    if n.starts_with('/') || n.starts_with('\\') {
        return true;
    }
    let bytes = n.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return true; // drive letter
    }
    // Windows strips trailing dots/spaces from each component,
    // so ".. ", ".. ." and ".." are the same traversal there;
    // judge the stripped component, not the raw bytes.
    n.split(['/', '\\']).any(|c| {
        let t = c.trim_end_matches(' ');
        t == ".."
            || (t.len() > 2 && t.starts_with("..") && t[2..].chars().all(|x| x == '.' || x == ' '))
    })
}

/// The destination an entry name denotes, with spelling
/// noise that extraction (and Windows) normalizes away
/// removed: `./usr/bin` (the normal RPM/DEB payload
/// spelling), `usr//bin`, `usr/./bin`, and the backslash
/// spelling `usr\bin` are one destination, and duplicate /
/// collision / file-is-parent judging must use this key —
/// raw-string keys let a package carry both spellings past
/// convert preflight into an archive with two entries for
/// one destination. Case and trailing dots/spaces are kept:
/// those are judged separately (case collisions,
/// Windows-hostile), not silently folded here. The root
/// spellings (`.`, `./`) key to the empty string.
pub(crate) fn destination_key(name: &str) -> String {
    name.split(['/', '\\'])
        .filter(|c| !c.is_empty() && *c != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Archive-looking entry name (by extension only; content is
/// not inspected, so this is a hint, never a verdict).
pub fn looks_like_nested_archive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const EXTS: [&str; 21] = [
        ".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst",
        ".7z", ".rar", ".gz", ".xz", ".bz2", ".zst", ".iso", ".deb", ".cpio", ".cab", ".rpm",
        ".lz4",
    ];
    EXTS.iter().any(|e| lower.ends_with(e))
}

pub fn analyze_listing(entries: &[EntryView]) -> ListingHealth {
    let mut h = ListingHealth::default();
    let mut exact: BTreeMap<&str, usize> = BTreeMap::new();
    let mut folded: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut folded_seen: HashSet<(String, String)> = HashSet::new();
    let mut known_unpacked: u64 = 0;
    for e in entries {
        let key = e.name.trim_end_matches('/');
        *exact.entry(key).or_default() += 1;
        // Collision fold is destination-equivalence + case:
        // `./a`, `a//b`-style spellings and `A` all denote the
        // destination `a`/`a/b` (see `destination_key`), so
        // distinct spellings of one destination land in one
        // collision group even though they are not exact
        // duplicates. HashSet membership, not a linear scan
        // of the group: an archive of case-variants of one
        // name (a/A combos) must not make analysis quadratic.
        let canonical = destination_key(&e.name);
        let fold = canonical.to_lowercase();
        if folded_seen.insert((fold.clone(), key.to_string())) {
            folded.entry(fold).or_default().push(key.to_string());
        }
        // A root directory entry (`./`, the payload root in
        // real RPM/DEB packages) is benign; a file keying to
        // the root is not a name at all.
        let root_dir = e.is_dir && canonical.is_empty();
        if !root_dir && (canonical.is_empty() || unsafe_entry_name(&e.name)) {
            h.unsafe_names.push(e.name.clone());
        } else if !root_dir && windows_hostile_name(&canonical) {
            h.windows_hostile.push(e.name.clone());
        }
        if !e.is_dir && looks_like_nested_archive(&e.name) {
            h.nested_archives.push(e.name.clone());
        }
        if !e.is_dir && ratio_budget_refuses(e.size, e.packed_size) {
            h.extreme_ratio.push(e.name.clone());
        }
        if e.is_link {
            h.links += 1;
            if e.link_escape().is_some_and(LinkEscape::escapes) {
                h.escaping_links.push(e.name.clone());
            }
        }
        if e.special.is_some() {
            h.special += 1;
        }
        if e.split {
            h.split += 1;
        }
        if e.encryption == Encryption::Yes {
            h.encrypted += 1;
        }
        if e.is_dir {
            h.directories += 1;
            continue;
        }
        h.files += 1;
        h.total_unpacked = h.total_unpacked.saturating_add(e.size);
        if e.size == 0 && !e.is_link {
            h.empty_files += 1;
        }
        match e.packed_size {
            Some(p) => {
                h.total_packed_known = h.total_packed_known.saturating_add(p);
                known_unpacked = known_unpacked.saturating_add(e.size);
            }
            None => h.packed_unknown += 1,
        }
        // Bounded top-5: never materialize/sort every name.
        let cand = (e.name.clone(), e.size);
        let pos = h
            .largest
            .iter()
            .position(|x| cand.1 > x.1 || (cand.1 == x.1 && cand.0 < x.0));
        match pos {
            Some(i) => {
                h.largest.insert(i, cand);
                h.largest.truncate(5);
            }
            None if h.largest.len() < 5 => h.largest.push(cand),
            None => {}
        }
    }
    h.duplicate_names = exact
        .into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|(name, _)| name.to_string())
        .collect();
    h.case_collisions = folded.into_values().filter(|g| g.len() > 1).collect();
    if known_unpacked > 0 {
        h.savings_ratio = Some(1.0 - h.total_packed_known as f64 / known_unpacked as f64);
    }
    h
}

// ---------------------------------------------------------- create

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateProblem {
    Empty,
    UnsafeName(String),
    DuplicateName(String),
    CaseCollision(String, String),
    FileIsParent(String),
    /// CON/PRN/AUX/NUL/COM1-9/LPT1-9, or a component ending in a
    /// dot or space: Windows strips/rejects these, so an archive
    /// that is fine on Linux breaks on extraction there.
    WindowsHostile(String),
    /// A directory item carrying data every writer would drop.
    DirWithData(String),
}

impl std::fmt::Display for CreateProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "nothing to archive"),
            Self::UnsafeName(n) => write!(f, "unsafe entry name: {n}"),
            Self::DuplicateName(n) => write!(f, "duplicate entry name: {n}"),
            Self::CaseCollision(a, b) => {
                write!(
                    f,
                    "names collide on case-insensitive filesystems: {a} / {b}"
                )
            }
            Self::FileIsParent(n) => {
                write!(f, "{n} is both a file and a parent directory")
            }
            Self::WindowsHostile(n) => {
                write!(f, "name Windows cannot extract as-is: {n}")
            }
            Self::DirWithData(n) => {
                write!(f, "folder {n} carries data that would be dropped")
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreatePreflight {
    pub files: usize,
    pub directories: usize,
    pub total_bytes: u64,
    pub problems: Vec<CreateProblem>,
}

impl CreatePreflight {
    pub fn is_ready(&self) -> bool {
        self.problems.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.is_ready() {
            format!(
                "Ready: {} file(s), {} folder(s), {}",
                self.files,
                self.directories,
                format_size(self.total_bytes)
            )
        } else {
            format!(
                "Not ready: {}",
                self.problems
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        }
    }
}

/// Windows-hostile name check (see `CreateProblem::WindowsHostile`),
/// shared with the strict audit so both judge identically.
pub(crate) fn windows_hostile_name(name: &str) -> bool {
    const RESERVED: [&str; 24] = [
        "CON", "PRN", "AUX", "NUL", "COM0", "LPT0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6",
        "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8",
        "LPT9",
    ];
    // Backslash is a separator on Windows, so judge both
    // spellings; a reserved name smuggled as `dir\\CON.txt`
    // is the same device file there. Empty and `.`
    // components are normalization noise (`./usr/bin`, the
    // normal RPM/DEB payload spelling, `a//b`), not
    // trailing-dot hostility — judging them made every
    // package payload Windows-hostile. A name with no real
    // component at all (`.`, `./`) is hostile here; callers
    // that know it is a root directory entry exempt it.
    let mut any_real = false;
    let hostile = name
        .split(['/', '\\'])
        .filter(|comp| !comp.is_empty() && *comp != ".")
        .any(|comp| {
            any_real = true;
            let stem = comp.split('.').next().unwrap_or(comp);
            // Windows also strips trailing dots/spaces before the
            // reserved-name check ("CON .txt", "CON. ").
            let stem = stem.trim_end_matches(['.', ' ']);
            RESERVED.contains(&stem.to_ascii_uppercase().as_str())
                || comp.ends_with('.')
                || comp.ends_with(' ')
                || comp
                    .chars()
                    .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || c.is_control())
        });
    hostile || !any_real
}

pub fn preflight_create(items: &[CreateItem]) -> CreatePreflight {
    let mut pf = CreatePreflight::default();
    if items.is_empty() {
        pf.problems.push(CreateProblem::Empty);
        return pf;
    }
    let mut exact: BTreeMap<String, usize> = BTreeMap::new();
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    let mut file_names: Vec<String> = Vec::new();
    for item in items {
        // Destination-equivalence key (see `destination_key`):
        // `./a.txt` and `a.txt` are one destination.
        let key = destination_key(&item.archive_name);
        let root_dir = item.is_dir && key.is_empty();
        if !root_dir && (key.is_empty() || unsafe_entry_name(&item.archive_name)) {
            pf.problems
                .push(CreateProblem::UnsafeName(item.archive_name.clone()));
        } else if !root_dir && windows_hostile_name(&key) {
            pf.problems
                .push(CreateProblem::WindowsHostile(item.archive_name.clone()));
        }
        let count = exact.entry(key.clone()).or_default();
        *count += 1;
        if *count == 2 {
            pf.problems.push(CreateProblem::DuplicateName(key.clone()));
        }
        match folded.get(&key.to_lowercase()) {
            Some(prev) if *prev != key => {
                pf.problems
                    .push(CreateProblem::CaseCollision(prev.clone(), key.clone()));
            }
            _ => {
                folded.insert(key.to_lowercase(), key.clone());
            }
        }
        if item.is_dir {
            pf.directories += 1;
            if !item.data.is_empty() {
                pf.problems
                    .push(CreateProblem::DirWithData(item.archive_name.clone()));
            }
        } else {
            pf.files += 1;
            pf.total_bytes = pf.total_bytes.saturating_add(item.data.len() as u64);
            file_names.push(key);
        }
    }
    // Ancestor lookup in a set, not items x files: at the
    // 100k-item create cap the pairwise scan was ~10^10
    // comparisons on attacker-chosen names.
    let file_set: HashSet<&str> = file_names.iter().map(|f| f.as_str()).collect();
    let mut reported_parents: HashSet<String> = HashSet::new();
    for item in items {
        let key = destination_key(&item.archive_name);
        let mut ancestor = key.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if file_set.contains(parent) && reported_parents.insert(parent.to_string()) {
                pf.problems
                    .push(CreateProblem::FileIsParent(parent.to_string()));
            }
            ancestor = parent;
        }
    }
    pf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_archive, sample_archive, CreateFormat, CreateSpec};

    fn entry(name: &str, size: u64, packed: Option<u64>) -> EntryView {
        EntryView {
            index: 0,
            name: name.into(),
            size,
            packed_size: packed,
            is_dir: name.ends_with('/'),
            modified_unix: None,
            method: "Deflate".into(),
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

    #[test]
    fn sample_listing_is_clean_with_real_savings() {
        let doc = sample_archive();
        let h = analyze_listing(&doc.entries);
        assert!(h.is_clean(), "{}", h.summary());
        assert_eq!(h.files, doc.file_count());
        assert!(h.savings_ratio.unwrap() > 0.5);
        assert!(h.summary().contains("Clean"));
        assert!(!h.largest.is_empty());
    }

    #[test]
    fn health_flags_duplicates_case_unsafe_and_unknown_packed() {
        let mut link = entry("link", 0, None);
        link.is_link = true;
        let entries = vec![
            entry("Docs/Readme.txt", 100, Some(50)),
            entry("docs/README.txt", 100, Some(50)),
            entry("Docs/Readme.txt", 100, Some(50)),
            entry("../escape.txt", 10, Some(10)),
            entry("C:/abs.txt", 10, None),
            entry("empty.txt", 0, Some(2)),
            link,
        ];
        let h = analyze_listing(&entries);
        assert!(!h.is_clean());
        assert_eq!(h.duplicate_names, vec!["Docs/Readme.txt"]);
        assert_eq!(h.case_collisions.len(), 1);
        assert_eq!(h.unsafe_names.len(), 2);
        assert_eq!(h.packed_unknown, 2, "abs + link: unknown, not estimated");
        assert_eq!(h.empty_files, 1);
        assert_eq!(h.links, 1);
        assert!(h.summary().contains("unsafe"));
    }

    #[test]
    fn health_flags_nested_extreme_and_windows_hostile() {
        let entries = vec![
            entry("bundle/inner.tar.xz", 1000, Some(900)),
            entry("setup.iso", 5000, Some(5000)),
            entry("bomb.bin", 50 * 1024 * 1024, Some(1000)),
            entry("small-but-ratio.bin", 1024, Some(1)),
            entry("CON.txt", 10, Some(10)),
            entry("plain.txt", 10, Some(5)),
        ];
        let h = analyze_listing(&entries);
        assert_eq!(h.nested_archives.len(), 2);
        assert_eq!(h.extreme_ratio, vec!["bomb.bin"]);
        assert_eq!(h.windows_hostile, vec!["CON.txt"]);
        assert!(!h.is_clean());
        assert!(h.summary().contains("nested"));
        assert!(looks_like_nested_archive("a/b.TGZ"));
        assert!(!looks_like_nested_archive("notes.txt"));
    }

    #[test]
    fn extreme_ratio_matches_the_extraction_budget_boundaries() {
        // The health flag and the bomb budget are one bound:
        // 16 MiB allowance, 100:1, packed zero included. (This
        // used to flag at 10 MiB via integer division and exempt
        // packed==0, so listing and extraction disagreed.)
        let mib = 1024 * 1024;
        let cases = [
            entry("at-allowance.bin", 16 * mib, Some(1)),
            entry("past-allowance.bin", 16 * mib + 1, Some(1)),
            entry("exactly-100x.bin", 20_000_000, Some(200_000)),
            entry("just-over-100x.bin", 20_000_001, Some(200_000)),
            entry("packed-zero.bin", 20 * mib, Some(0)),
            entry("packed-unknown.bin", 20 * mib, None),
            entry("dir/", 20 * mib, Some(0)),
        ];
        let h = analyze_listing(&cases);
        assert_eq!(
            h.extreme_ratio,
            vec![
                "past-allowance.bin",
                "just-over-100x.bin",
                "packed-zero.bin"
            ]
        );
    }

    fn item(name: &str, data: &[u8], is_dir: bool) -> CreateItem {
        CreateItem {
            archive_name: name.into(),
            data: data.to_vec(),
            is_dir,
            modified_unix: None,
        }
    }

    #[test]
    fn create_preflight_catches_what_writer_must_refuse() {
        assert_eq!(preflight_create(&[]).problems, vec![CreateProblem::Empty]);
        let ok = preflight_create(&[item("a.txt", b"hi", false), item("dir", b"", true)]);
        assert!(ok.is_ready(), "{}", ok.summary());
        assert_eq!(ok.total_bytes, 2);

        let bad = preflight_create(&[
            item("Readme.txt", b"a", false),
            item("README.txt", b"b", false),
            item("CON.txt", b"c", false),
            item("trailing. ", b"d", false),
            item("parent", b"e", false),
            item("parent/child.txt", b"f", false),
            item("../evil", b"g", false),
        ]);
        assert!(!bad.is_ready());
        assert!(bad
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::CaseCollision(..))));
        assert_eq!(
            bad.problems
                .iter()
                .filter(|p| matches!(p, CreateProblem::WindowsHostile(_)))
                .count(),
            2
        );
        assert!(bad
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::FileIsParent(n) if n == "parent")));
        assert!(bad
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::UnsafeName(_))));

        // The writer itself refuses the same set (no GUI/writer drift).
        let spec = CreateSpec {
            format: CreateFormat::Zip,
            ..Default::default()
        };
        assert!(create_archive(spec, &[item("CON.txt", b"x", false)]).is_err());
        assert!(create_archive(
            spec,
            &[item("a.txt", b"x", false), item("A.txt", b"y", false)]
        )
        .is_err());
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;
    use crate::Encryption;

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

    #[test]
    fn unsafe_names_windows_stripped_traversal() {
        for name in [
            "a/.. /evil",
            "a/.. ./evil",
            ".. ",
            "a\\.. \\evil",
            "x\0y",
            "x\ty",
        ] {
            assert!(unsafe_entry_name(name), "{name:?}");
        }
        for name in ["a/b.txt", "a..b/c", ".hidden/x"] {
            assert!(!unsafe_entry_name(name), "{name:?}");
        }
        // Dot-only components are stripped to nothing/dot by
        // Windows normalization; refuse them as traversal-shaped.
        assert!(unsafe_entry_name(".../x"));
    }

    #[test]
    fn windows_hostile_backslash_and_reserved_variants() {
        let items = [
            ("dir\\CON.txt", true),
            ("COM0.txt", true),
            ("LPT0", true),
            ("CON .txt", true),
            ("a/b.txt", false),
        ];
        for (name, hostile) in items {
            let pf = preflight_create(&[CreateItem {
                archive_name: name.into(),
                data: vec![1],
                is_dir: false,
                modified_unix: None,
            }]);
            assert_eq!(!pf.is_ready(), hostile, "{name}: {}", pf.summary());
        }
    }

    #[test]
    fn preflight_dir_with_data_and_health_honesty() {
        let pf = preflight_create(&[CreateItem {
            archive_name: "dir".into(),
            data: b"dropped".to_vec(),
            is_dir: true,
            modified_unix: None,
        }]);
        assert!(pf
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::DirWithData(_))));
        // Nested archives / encryption are not "clean".
        let h = analyze_listing(&[entry("inner.zip", 10)]);
        assert!(!h.is_clean());
        assert!(h.summary().contains("nested"));
        let mut enc = entry("secret.txt", 10);
        enc.encryption = Encryption::Yes;
        let h = analyze_listing(&[enc]);
        assert!(!h.is_clean());
        assert!(h.summary().contains("password-protected"));
    }

    #[test]
    fn largest_top5_bounded_and_tie_ordered() {
        let entries: Vec<EntryView> = (0..1000)
            .map(|i| entry(&format!("f{i:04}.bin"), (i % 50) as u64))
            .collect();
        let h = analyze_listing(&entries);
        assert_eq!(h.largest.len(), 5);
        assert!(h.largest.iter().all(|(_, size)| *size == 49));
        let names: Vec<&str> = h.largest.iter().map(|(n, _)| n.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "ties ordered by name");
    }

    #[test]
    fn case_variant_flood_stays_one_group() {
        // 2^11 case variants of one name: analysis must not be
        // quadratic in the collision group.
        let entries: Vec<EntryView> = (0..2048u32)
            .map(|bits| {
                let name: String = "abcdefghijk"
                    .chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if bits & (1 << i) != 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c
                        }
                    })
                    .collect();
                entry(&format!("{name}.txt"), 1)
            })
            .collect();
        let h = analyze_listing(&entries);
        assert_eq!(h.case_collisions.len(), 1);
        assert_eq!(h.case_collisions[0].len(), 2048);
    }
}
