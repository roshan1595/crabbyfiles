//! Clipboard history model: entries with kind detection
//! (URL/email/path/colour/number/code/text), sensitive-entry
//! detection with masking, pinning, dedupe, search and a size
//! cap.
//!
//! Privacy stance, labelled in the UI: entries that look like
//! secrets are masked in lists, excluded from the on-disk
//! store, and only revealed on explicit user action. Detection
//! is heuristic and cannot catch everything; the store file is
//! plain text, so `--store` should point somewhere private.
//!
//! Honest limit: capture is on-demand or poll-while-open via
//! the platform clipboard request. There is no background
//! clipboard watcher service yet, so copies made while Crabby
//! Clipboard is closed are not recorded.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Url,
    Email,
    Path,
    Color,
    Number,
    Code,
    Text,
}

impl EntryKind {
    pub fn label(self) -> &'static str {
        match self {
            EntryKind::Url => "URL",
            EntryKind::Email => "Email",
            EntryKind::Path => "Path",
            EntryKind::Color => "Colour",
            EntryKind::Number => "Number",
            EntryKind::Code => "Code",
            EntryKind::Text => "Text",
        }
    }
    pub const ALL: [EntryKind; 7] = [
        EntryKind::Url,
        EntryKind::Email,
        EntryKind::Path,
        EntryKind::Color,
        EntryKind::Number,
        EntryKind::Code,
        EntryKind::Text,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Captured,
    Manual,
    Agent,
    Demo,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Captured => "Captured",
            Source::Manual => "Manual",
            Source::Agent => "Agent",
            Source::Demo => "Demo",
        }
    }
    /// Stable lowercase token for the on-disk store (v2+).
    /// Never localise or rename these: old stores must load.
    pub fn token(self) -> &'static str {
        match self {
            Source::Captured => "captured",
            Source::Manual => "manual",
            Source::Agent => "agent",
            Source::Demo => "demo",
        }
    }
    pub fn from_token(token: &str) -> Option<Source> {
        match token {
            "captured" => Some(Source::Captured),
            "manual" => Some(Source::Manual),
            "agent" => Some(Source::Agent),
            "demo" => Some(Source::Demo),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: u64,
    pub text: String,
    pub kind: EntryKind,
    pub pinned: bool,
    pub created_unix: i64,
    pub source: Source,
    pub sensitive: bool,
    pub copy_count: u32,
}

impl Entry {
    /// Effective sensitivity: the stored flag OR re-detection
    /// from the text. Fields are public, so a hand-built or
    /// hand-edited entry can carry a cleared flag; nothing in
    /// the model may trust the flag alone.
    pub fn is_sensitive(&self) -> bool {
        self.sensitive || looks_sensitive(&self.text)
    }

    /// One-line preview; sensitive entries are masked.
    pub fn preview(&self) -> String {
        if self.is_sensitive() {
            return masked_preview(&self.text);
        }
        let first = self.text.lines().next().unwrap_or("").trim();
        // Control characters (ESC above all) must not ride a
        // preview into a label or accessibility name.
        let mut out: String = first
            .chars()
            .map(|c| {
                // Bidi/format controls can visually reorder a
                // preview or accessible name (Trojan-source
                // style spoofing); they never render as-is.
                if c.is_control()
                    || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{61c}' | '\u{feff}')
                {
                    ' '
                } else {
                    c
                }
            })
            .take(90)
            .collect();
        if first.chars().count() > 90 || self.text.contains('\n') {
            out.push('…');
        }
        out
    }
    pub fn char_count(&self) -> usize {
        self.text.chars().count()
    }
    pub fn line_count(&self) -> usize {
        self.text.lines().count().max(1)
    }
    /// Kind-specific facts for the detail pane (host for a URL,
    /// domain for an email, parent folder for a path, RGB for a
    /// colour, shape for code/text). Sensitive entries report
    /// only that they are masked: facts must never leak the
    /// secret they describe.
    pub fn detail_facts(&self) -> Vec<(&'static str, String)> {
        if self.is_sensitive() {
            return vec![
                ("Visibility", "Masked; reveal to inspect".into()),
                ("Storage", "Never written to disk".into()),
                ("Length", format!("{} chars", self.char_count())),
            ];
        }
        let t = self.text.trim();
        let mut facts = Vec::new();
        match self.kind {
            EntryKind::Url => {
                let rest = t.split("://").nth(1).unwrap_or(t);
                let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
                facts.push(("Host", host.to_string()));
                facts.push(("Scheme", t.split("://").next().unwrap_or("").to_string()));
            }
            EntryKind::Email => {
                if let Some((_, domain)) = t.rsplit_once('@') {
                    facts.push(("Domain", domain.to_string()));
                }
            }
            EntryKind::Path => {
                // Split on either separator: Windows paths use
                // `\`, and canonicalized ones arrive verbatim
                // (`\\?\C:\...`), so `/` alone finds no parent.
                let parent = t.rsplit_once(['/', '\\']).map(|(p, _)| p).unwrap_or("");
                facts.push((
                    "Folder",
                    if parent.is_empty() {
                        "/".into()
                    } else {
                        parent.to_string()
                    },
                ));
                if let Some((_, ext)) = t.rsplit_once('.') {
                    if !ext.contains(['/', '\\']) && ext.len() <= 8 {
                        facts.push(("Extension", format!(".{ext}")));
                    }
                }
            }
            EntryKind::Color => {
                if let Some(hex) = t.strip_prefix('#') {
                    if hex.len() == 6 {
                        let v = u32::from_str_radix(hex, 16).unwrap_or(0);
                        facts.push((
                            "RGB",
                            format!("{} · {} · {}", v >> 16 & 0xff, v >> 8 & 0xff, v & 0xff),
                        ));
                    }
                }
                facts.push(("Hex", t.to_ascii_uppercase()));
            }
            EntryKind::Number => {
                facts.push((
                    "Digits",
                    t.chars().filter(|c| c.is_ascii_digit()).count().to_string(),
                ));
            }
            EntryKind::Code | EntryKind::Text => {
                facts.push(("Words", t.split_whitespace().count().to_string()));
                facts.push(("Lines", self.line_count().to_string()));
            }
        }
        facts.push((
            "Pinned",
            if self.pinned {
                "Yes; survives Clear and the cap".into()
            } else {
                "No".into()
            },
        ));
        facts
    }
}

pub fn masked_preview(text: &str) -> String {
    format!("•••••••• ({} chars, hidden)", text.chars().count())
}

/// Classify clipboard text. Order matters: a hex colour is
/// also a number-ish token; a path may contain `@`.
pub fn classify(text: &str) -> EntryKind {
    let t = text.trim();
    if t.is_empty() {
        return EntryKind::Text;
    }
    if is_color(t) {
        return EntryKind::Color;
    }
    if is_url(t) {
        return EntryKind::Url;
    }
    if is_email(t) {
        return EntryKind::Email;
    }
    if is_path(t) {
        return EntryKind::Path;
    }
    if t.parse::<f64>().is_ok()
        && t.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | ','))
    {
        return EntryKind::Number;
    }
    if looks_like_code(t) {
        return EntryKind::Code;
    }
    EntryKind::Text
}

fn is_color(t: &str) -> bool {
    if let Some(hex) = t.strip_prefix('#') {
        return matches!(hex.len(), 3 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let lower = t.to_ascii_lowercase();
    (lower.starts_with("rgb(") || lower.starts_with("rgba(") || lower.starts_with("hsl("))
        && lower.ends_with(')')
}

fn is_url(t: &str) -> bool {
    if t.contains(char::is_whitespace) {
        return false;
    }
    for scheme in ["https://", "http://", "ftp://", "file://"] {
        if let Some(rest) = t.strip_prefix(scheme) {
            return rest.contains('.') || rest.starts_with("localhost");
        }
    }
    // Bare domain with a path or known TLD shape: example.com/x
    if let Some((host, _)) = t.split_once('/') {
        return host.contains('.')
            && host
                .rsplit('.')
                .next()
                .map(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
                .unwrap_or(false);
    }
    false
}

fn is_email(t: &str) -> bool {
    if t.contains(char::is_whitespace) {
        return false;
    }
    match t.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && domain
                    .rsplit('.')
                    .next()
                    .map(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
                    .unwrap_or(false)
        }
        None => false,
    }
}

fn is_path(t: &str) -> bool {
    if t.contains('\n') {
        return false;
    }
    if t.starts_with('/')
        || t.starts_with("~/")
        || t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with("~\\")
        || t.starts_with(".\\")
        || t.starts_with("..\\")
    {
        return t.len() > 1;
    }
    // Windows verbatim/device and UNC paths. Canonicalized
    // paths on Windows arrive as `\\?\C:\...` (or
    // `\\?\UNC\server\share\...`), which starts with neither a
    // drive letter nor `/`; plain UNC is `\\server\share\...`.
    // Require a non-empty component after the prefix so a bare
    // `\\` in prose is not a path.
    for prefix in ["\\\\?\\", "\\\\.\\", "\\\\"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return !rest.is_empty()
                && !rest.starts_with('\\')
                && (rest.contains('\\') || rest.contains(':'));
        }
    }
    // Windows drive path: C:\... or C:/...
    let bytes = t.as_bytes();
    if bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    // Relative path with a file extension: src/main.rs or
    // src\main.rs
    if !t.contains(char::is_whitespace) && (t.contains('/') || t.contains('\\')) {
        if let Some((_, ext)) = t.rsplit_once('.') {
            return (1..=8).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric());
        }
    }
    false
}

fn looks_like_code(t: &str) -> bool {
    let markers = [
        "fn ",
        "let ",
        "const ",
        "import ",
        "def ",
        "class ",
        "public ",
        "return ",
        "=>",
        "();",
        "{\n",
        "};",
        "#include",
        "SELECT ",
        "INSERT ",
        "function ",
        "var ",
        "impl ",
    ];
    if markers.iter().any(|m| t.contains(m)) {
        return true;
    }
    // Multi-line with indentation and braces/semicolons.
    t.lines().count() >= 3
        && t.contains(['{', '}', ';'])
        && t.lines()
            .any(|l| l.starts_with("    ") || l.starts_with('\t'))
}

/// Heuristic secret detection. Conservative on purpose:
/// false positives only mask a preview; false negatives are
/// the risk, so known token shapes are covered explicitly.
pub fn looks_sensitive(text: &str) -> bool {
    let t = text.trim();
    if t.contains("-----BEGIN") && t.contains("PRIVATE KEY") {
        return true;
    }
    // Encrypted-message blocks are secrets even though the
    // armour itself is not a key.
    if t.contains("-----BEGIN PGP MESSAGE-----") || t.contains("-----BEGIN AGE ENCRYPTED FILE-----")
    {
        return true;
    }
    // Known token shapes anywhere in the text, not only at the
    // start: "token is ghp_...", quoted JSON, URLs with embedded
    // credentials and log lines are common copy sources. The
    // trailing-length check keeps a bare mention of a prefix
    // (docs, this comment) from masking.
    for prefix in [
        "ghp_",
        "gho_",
        "github_pat_",
        "sk_live_",
        "rk_live_",
        "AKIA",
        "xoxb-",
        "xoxp-",
        "AIza",
        "glpat-",
        "npm_",
        "pypi-",
        // Leap-3 additions: Shopify, Linear, Notion, Slack
        // app-level, HashiCorp Vault, DigitalOcean, Google
        // OAuth access tokens, SendGrid, age secret keys.
        // The trailing-length check below keeps bare mentions
        // of these prefixes visible, as with the originals.
        "shpat_",
        "shppa_",
        "lin_api_",
        "ntn_",
        "xapp-",
        "hvs.",
        "dop_v1_",
        "ya29.",
        "SG.",
        "AGE-SECRET-KEY-1",
        "ghu_",
        "ghs_",
        "ghr_",
    ] {
        // Every occurrence: a short first mention must not
        // shield a real token later in the same text.
        for (pos, _) in t.match_indices(prefix) {
            let rest = &t[pos + prefix.len()..];
            let token_chars = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .count();
            if token_chars > 8 {
                return true;
            }
        }
    }
    // OpenAI-style sk-..., but not the "sk-" inside a word
    // ("task-force"): require a non-alphanumeric boundary.
    for (pos, _) in t.match_indices("sk-") {
        let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let token_chars = t[pos + 3..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .count();
        if boundary && token_chars > 8 {
            return true;
        }
    }
    // Authorization headers and bearer/basic credentials.
    let lower_early = t.to_ascii_lowercase();
    // Require an actual credential token after the scheme:
    // prose like "the bearer of this note" is not a secret.
    for scheme in ["bearer ", "basic "] {
        for (pos, _) in lower_early.match_indices(scheme) {
            let token_chars = t[pos + scheme.len()..]
                .chars()
                .take_while(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '=')
                })
                .count();
            let token = &t[pos + scheme.len()..pos + scheme.len() + token_chars];
            // A long pure-alpha token is also a credential:
            // prose after "bearer"/"basic" is a short word
            // ("bearer of this note", "basic training"), so
            // 20+ token chars with no digit/punctuation is
            // still key-shaped, not a sentence.
            if token_chars >= 8
                && (token_chars >= 20
                    || token.bytes().any(|b| {
                        b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                    }))
            {
                return true;
            }
        }
    }
    // URLs and connection strings with an embedded password:
    // scheme://user:password@host (the password is the secret,
    // even when the rest looks like an ordinary link). A bare
    // user@host (no colon in the userinfo) is not masked.
    for (pos, _) in t.match_indices("://") {
        let rest = &t[pos + 3..];
        // Authority only: an '@' in the path/query and a port
        // colon are not userinfo (example.com:8080/@user).
        let authority = rest
            .split(['/', '?', '#', ' ', '\t', '\n', '"', '\''])
            .next()
            .unwrap_or(rest);
        if let Some((userinfo, _host)) = authority.rsplit_once('@') {
            if let Some((user, password)) = userinfo.split_once(':') {
                if !user.is_empty() && password.len() >= 3 {
                    return true;
                }
            }
        }
    }
    // Cloud / connection-string key assignments. A bare
    // mention of the name (docs, code identifiers) is not a
    // secret; an assignment of a value is.
    for name in [
        "accountkey",
        "sharedaccesskey",
        "sharedaccesssignature",
        "client_secret",
        "private_key",
        "aws_secret_access_key",
        "refresh_token",
        "access_token",
        "private_key_id",
        "database_url",
        "connection_string",
        "master_key",
        "encryption_key",
        "signing_key",
    ] {
        if has_secret_assignment(&lower_early, name) {
            return true;
        }
    }
    // Long hex keys (64-char hex secrets, session ids). A
    // 40-char git SHA stays visible; 48+ hex chars with both
    // digits and a-f letters is key-shaped, not prose.
    if t.len() >= 48
        && t.bytes().all(|b| b.is_ascii_hexdigit())
        && t.bytes().any(|b| b.is_ascii_digit())
        && t.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return true;
    }
    // Long base64/base64url blobs mixing cases and digits
    // (AWS-style secret keys, session tokens). Padding or a
    // +/ character is required so long camelCase identifiers
    // and URLs are not masked.
    if t.len() >= 40
        && !t.contains(char::is_whitespace)
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        && t.bytes().any(|b| matches!(b, b'+' | b'/' | b'='))
        && t.bytes().any(|b| b.is_ascii_lowercase())
        && t.bytes().any(|b| b.is_ascii_uppercase())
        && t.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    // US SSN shape 123-45-6789 anywhere in the text (never a
    // valid area/group/serial of all zeroes or area 666;
    // those are placeholders in docs). Digit boundaries are
    // required so longer numbers/dates do not match inside.
    {
        let b = t.as_bytes();
        if b.len() >= 11 {
            for i in 0..=b.len() - 11 {
                let w = &b[i..i + 11];
                let boundary = (i == 0 || !b[i - 1].is_ascii_digit())
                    && (i + 11 == b.len() || !b[i + 11].is_ascii_digit());
                if boundary
                    && w[3] == b'-'
                    && w[6] == b'-'
                    && w.iter()
                        .enumerate()
                        .all(|(j, c)| j == 3 || j == 6 || c.is_ascii_digit())
                    && &t[i..i + 3] != "000"
                    && &t[i + 4..i + 6] != "00"
                    && &t[i + 7..i + 11] != "0000"
                    && &t[i..i + 3] != "666"
                {
                    return true;
                }
            }
        }
    }
    // JWT anywhere in the text: three base64url segments,
    // header starts with eyJ, each segment non-trivial.
    for (pos, _) in t.match_indices("eyJ") {
        let token: String = t[pos..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let segments: Vec<&str> = token.split('.').collect();
        if segments.len() == 3
            && segments[0].len() >= 8
            && segments[1].len() >= 8
            && segments[2].len() >= 8
        {
            return true;
        }
    }
    // IBAN anywhere in the text (spaced groups or compact),
    // validated by the ISO 13616 mod-97 check so random
    // uppercase codes stay visible.
    if contains_iban(t) {
        return true;
    }
    // Credit-card-like anywhere: a run of digit groups
    // (spaces/dashes between groups) totalling 13-19 digits
    // and Luhn-valid. Group boundaries keep dates and phone
    // numbers from combining into a false card.
    if contains_card_number(t) {
        return true;
    }
    // Long single token with mixed character classes: likely a
    // password or API key rather than a word.
    // A long lowercase hyphenated slug (many short word
    // segments) is a title, not a token: slugifying a
    // benign sentence must not become "sensitive".
    let slug_shaped = t.len() >= 20
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && {
            let segments: Vec<&str> = t.split('-').collect();
            segments.len() >= 6
                && segments
                    .iter()
                    .all(|seg| !seg.is_empty() && seg.len() <= 12)
                && segments
                    .iter()
                    .filter(|seg| seg.bytes().all(|b| b.is_ascii_alphabetic()))
                    .count()
                    >= 4
        };
    if !slug_shaped && !t.contains(char::is_whitespace) && t.len() >= 20 {
        let classes = [
            t.bytes().any(|b| b.is_ascii_lowercase()),
            t.bytes().any(|b| b.is_ascii_uppercase()),
            t.bytes().any(|b| b.is_ascii_digit()),
            t.bytes().any(|b| !b.is_ascii_alphanumeric()),
        ];
        if classes.iter().filter(|c| **c).count() >= 3 {
            return true;
        }
    }
    // key = value shapes with secret-ish names. The name
    // must be a whole word followed by an assignment, so
    // "secretary: ..." and "tokenizer = ..." stay visible
    // while "password: hunter2" in a long log still masks.
    for name in [
        "password",
        "passphrase",
        "passwd",
        "api_key",
        "apikey",
        "api-key",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "authorization",
        "secret",
        "token",
        "credential",
        "session_id",
        "sessionid",
    ] {
        if has_secret_assignment(&lower_early, name) {
            return true;
        }
    }
    false
}

/// True when `name` appears in lowercased `lower` as a whole
/// word or as the final `_`-separated component of an
/// identifier (`DB_PASSWORD=...`, `oauth_client_secret=...`)
/// followed by an optional quote and `=`/`:` plus a
/// non-empty value. The after-name assignment check is what
/// keeps `secretary:` / `tokenizer =` / `password_hint=`
/// visible: there the name is a prefix, not the whole final
/// component.
fn has_secret_assignment(lower: &str, name: &str) -> bool {
    for (pos, _) in lower.match_indices(name) {
        let before_ok = pos == 0 || !matches!(lower.as_bytes()[pos - 1], b'a'..=b'z' | b'0'..=b'9');
        if !before_ok {
            continue;
        }
        let rest = lower[pos + name.len()..].trim_start_matches(['"', '\'', ' ', '\t']);
        // `=`, `:`, and the `:=` / `=>` spellings.
        let Some(value) = rest
            .strip_prefix(":=")
            .or_else(|| rest.strip_prefix("=>"))
            .or_else(|| rest.strip_prefix('='))
            .or_else(|| rest.strip_prefix(':'))
        else {
            continue;
        };
        // A value must follow on the same line (not just
        // punctuation/closing quotes); placeholders like
        // "password: <redacted>" still count, masking is
        // the safe direction. Marker-first YAML/TOML shapes
        // count too: block scalars (`|`, `>`), anchors and
        // aliases (`&`, `*`), tags (`!`) and flow values
        // (`[`, `{`) all put a non-alphanumeric before the
        // secret, and requiring an alphanumeric first
        // character let every one of them through.
        let (same_line, following) = match value.split_once('\n') {
            Some((line, rest)) => (line, Some(rest)),
            None => (value, None),
        };
        let value = same_line.trim().trim_start_matches(['"', '\'']);
        // References/placeholders are not secrets:
        // `${TOKEN}`, `$(TOKEN)` and JSON-object/array
        // values (`"apiKey": {"type": ...}` — any real
        // secret inside is caught by its own assignment).
        let placeholder = value.starts_with("${")
            || value.starts_with("$(")
            || value.starts_with("{\"")
            || value.starts_with("{'")
            || value.starts_with("[\"")
            || value.starts_with("['")
            || value == "{}"
            || value == "[]";
        if !placeholder
            && value.chars().next().is_some_and(|c| {
                c.is_alphanumeric()
                    || matches!(c, '<' | '*' | '_' | '-' | '|' | '>' | '&' | '!' | '[' | '{')
            })
        {
            return true;
        }
        if !value.is_empty() {
            continue;
        }
        // Empty same-line value: the assigned value may sit
        // on the following line (YAML nested scalar, JSON
        // pretty-printing). It counts only when that line
        // is indented or quoted and is not itself a
        // `key:`/`key=` line, so a bare `password:` label
        // followed by the next field stays visible.
        let Some(following) = following else { continue };
        for line in following.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let trimmed = line.trim();
            let bare = trimmed.trim_start_matches(['"', '\'']);
            let key_like = {
                let head: String = bare
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    .collect();
                !head.is_empty()
                    && bare[head.len()..]
                        .trim_start_matches(['"', '\'', ' ', '\t'])
                        .starts_with([':', '='])
            };
            if !key_like
                && bare
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || matches!(c, '<' | '*' | '_' | '-'))
            {
                return true;
            }
            break;
        }
    }
    false
}

/// IBAN (ISO 13616) anywhere in `t`: two-letter country code
/// from a known set, two check digits, then 11-30
/// alphanumeric BBAN characters, optionally space-grouped.
/// The mod-97 remainder must be 1, which keeps lookalike
/// order/reference codes (a 1-in-97 accident at worst, and
/// only for known country codes) from masking.
fn contains_iban(t: &str) -> bool {
    #[rustfmt::skip]
    const COUNTRIES: &[&str] = &[
        "AD", "AE", "AL", "AT", "AZ", "BA", "BE", "BG", "BH", "BR", "BY", "CH", "CR", "CY", "CZ",
        "DE", "DJ", "DK", "DO", "EE", "EG", "ES", "FI", "FO", "FR", "GB", "GE", "GI", "GL", "GR",
        "GT", "HR", "HU", "IE", "IL", "IQ", "IS", "IT", "JO", "KW", "KZ", "LB", "LC", "LI", "LT",
        "LU", "LV", "LY", "MC", "MD", "ME", "MK", "MR", "MT", "MU", "NL", "NO", "PK", "PL", "PS",
        "PT", "QA", "RO", "RS", "SA", "SC", "SD", "SE", "SI", "SK", "SM", "SO", "ST", "SV", "TL",
        "TN", "TR", "UA", "VA", "VG", "XK",
    ];
    let bytes = t.as_bytes();
    let mut i = 0;
    while i + 15 <= bytes.len() {
        // Candidate start: CCdd at a token boundary.
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if !boundary
            || !bytes[i].is_ascii_uppercase()
            || !bytes[i + 1].is_ascii_uppercase()
            || !bytes[i + 2].is_ascii_digit()
            || !bytes[i + 3].is_ascii_digit()
            || !COUNTRIES.contains(&&t[i..i + 2])
        {
            i += 1;
            continue;
        }
        // Collect the compact form: alphanumerics and single
        // spaces between groups, at most 34 significant chars.
        let mut compact = String::new();
        let mut j = i;
        while j < bytes.len() && compact.len() < 34 {
            let b = bytes[j];
            if b.is_ascii_alphanumeric() {
                if b.is_ascii_lowercase() {
                    break; // IBANs are uppercase; prose is not
                }
                compact.push(b as char);
                j += 1;
            } else if b == b' '
                && bytes.get(j + 1).is_some_and(|n| n.is_ascii_alphanumeric())
                && compact.len() >= 4
            {
                j += 1; // group separator
            } else {
                break;
            }
        }
        // Try every plausible length: the longest valid IBAN
        // wins, shorter prefixes are tried so a trailing
        // reference group does not hide a real IBAN.
        let mut len = compact.len();
        while len >= 15 {
            if iban_mod97_valid(&compact[..len]) {
                return true;
            }
            len -= 1;
        }
        i += 1;
    }
    false
}

fn iban_mod97_valid(compact: &str) -> bool {
    // Rearranged: BBAN + country + check digits, letters as
    // A=10..Z=35; remainder computed incrementally so no
    // big-integer is needed.
    let mut remainder: u32 = 0;
    for c in compact[4..].chars().chain(compact[..4].chars()) {
        match c {
            '0'..='9' => remainder = (remainder * 10 + (c as u32 - '0' as u32)) % 97,
            'A'..='Z' => {
                let value = c as u32 - 'A' as u32 + 10;
                remainder = (remainder * 100 + value) % 97;
            }
            _ => return false,
        }
    }
    remainder == 1
}

/// Luhn-valid 13-19 digit card number as digit groups
/// separated by single spaces or dashes, anywhere in `t`.
fn contains_card_number(t: &str) -> bool {
    // Collect (digit-group) runs: groups of digits joined by
    // one space or dash, not glued to other digits/letters.
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || (i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        // Maximal group sequence starting here.
        let mut groups: Vec<(usize, usize)> = Vec::new(); // byte ranges
        let mut j = i;
        loop {
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            groups.push((start, j));
            // One separator then another digit group?
            if j + 1 < bytes.len()
                && matches!(bytes[j], b' ' | b'-')
                && bytes[j + 1].is_ascii_digit()
            {
                j += 1;
                continue;
            }
            break;
        }
        // Any window of consecutive groups totalling 13-19
        // digits, Luhn-valid, with group shapes a card uses
        // (no group longer than 8, at most 5 groups).
        for a in 0..groups.len() {
            let mut digits = String::new();
            for b in a..groups.len().min(a + 5) {
                let (gs, ge) = groups[b];
                if ge - gs > 8 {
                    break;
                }
                digits.push_str(&t[gs..ge]);
                if digits.len() > 19 {
                    break;
                }
                if digits.len() >= 13 && luhn_valid(&digits) {
                    // A single unseparated group must not be
                    // part of a longer alphanumeric token.
                    let end = groups[b].1;
                    if end == bytes.len() || !bytes[end].is_ascii_alphanumeric() {
                        return true;
                    }
                }
            }
        }
        i = groups.last().map(|g| g.1).unwrap_or(i + 1);
    }
    false
}

fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    for (i, c) in digits.chars().rev().enumerate() {
        let mut d = c.to_digit(10).unwrap_or(0);
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum % 10 == 0
}

#[derive(Clone, Debug, PartialEq)]
pub enum AddOutcome {
    Added(u64),
    /// Same text already present; moved to front.
    Deduped(u64),
    Rejected(String),
}

pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
pub const DEFAULT_CAP: usize = 200;
/// Default ceiling on the total text bytes held by
/// *unpinned* entries. The count cap alone allows
/// 200 x 256 KiB (~50 MiB) of unpinned text; this budget
/// keeps memory and the on-disk store bounded well inside
/// the persistence load limit. Pinned entries are exempt,
/// exactly as they are from the count cap.
pub const DEFAULT_BYTE_BUDGET: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct History {
    /// Newest first.
    pub entries: Vec<Entry>,
    pub cap: usize,
    /// Ceiling on unpinned text bytes (see
    /// [`DEFAULT_BYTE_BUDGET`]); enforced whenever entries
    /// are added or loaded, oldest unpinned first.
    pub byte_budget: usize,
    next_id: u64,
}

impl Default for History {
    fn default() -> Self {
        Self::new(DEFAULT_CAP)
    }
}

impl History {
    pub fn new(cap: usize) -> Self {
        Self {
            entries: Vec::new(),
            cap: cap.max(1),
            byte_budget: DEFAULT_BYTE_BUDGET,
            next_id: 1,
        }
    }

    /// Set the unpinned byte budget and enforce it now.
    /// Clamped to at least one maximum-size entry, so the
    /// newest entry can always be held. Returns how many
    /// entries were dropped to fit.
    pub fn set_byte_budget(&mut self, byte_budget: usize) -> usize {
        self.byte_budget = byte_budget.max(MAX_ENTRY_BYTES);
        let before = self.entries.len();
        self.enforce_cap();
        before - self.entries.len()
    }

    /// Text bytes held by unpinned entries (the quantity
    /// `byte_budget` bounds). Sensitive entries count: they
    /// occupy memory even though they are never persisted.
    pub fn unpinned_bytes(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.pinned)
            .map(|e| e.text.len())
            .sum()
    }

    pub fn add(&mut self, text: &str, source: Source, now_unix: i64) -> AddOutcome {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return AddOutcome::Rejected("clipboard text is empty".into());
        }
        if text.len() > MAX_ENTRY_BYTES {
            return AddOutcome::Rejected(format!(
                "entry is {} KB; the limit is {} KB",
                text.len() / 1024,
                MAX_ENTRY_BYTES / 1024
            ));
        }
        if let Some(pos) = self.entries.iter().position(|e| e.text == text) {
            let mut entry = self.entries.remove(pos);
            entry.created_unix = now_unix;
            entry.source = source;
            // A hand-built copy may carry a cleared flag or a
            // wrong kind; re-copying must not resurrect it
            // unmasked.
            entry.sensitive = entry.sensitive || looks_sensitive(&entry.text);
            entry.kind = classify(&entry.text);
            let id = entry.id;
            self.entries.insert(0, entry);
            return AddOutcome::Deduped(id);
        }
        // Allocate an unused id, never 0 or u64::MAX (the
        // saturating insert path can leave next_id at MAX;
        // issuing it would overflow on the next add).
        let mut id = self.next_id.max(1);
        while id != u64::MAX && self.entries.iter().any(|e| e.id == id) {
            id += 1;
        }
        if id == u64::MAX {
            return AddOutcome::Rejected("clipboard id space exhausted".into());
        }
        self.next_id = id + 1;
        self.entries.insert(
            0,
            Entry {
                id,
                text: text.to_string(),
                kind: classify(text),
                pinned: false,
                created_unix: now_unix,
                source,
                sensitive: looks_sensitive(text),
                copy_count: 0,
            },
        );
        self.enforce_cap();
        AddOutcome::Added(id)
    }

    /// Insert a fully-formed entry (persistence/demo load).
    /// Invalid entries are refused rather than trusted: empty
    /// or oversized text, a zero/duplicate id, or text that is
    /// already present (the existing copy absorbs the pin and
    /// the larger copy count, mirroring `add`'s dedupe). This
    /// keeps a hand-edited or corrupt store from breaking the
    /// id/text uniqueness the rest of the model relies on.
    pub fn insert_entry(&mut self, mut entry: Entry) {
        // Never trust a stored flag: re-detect so a hand-edited
        // or legacy store cannot smuggle a secret in unmasked.
        entry.sensitive = entry.sensitive || looks_sensitive(&entry.text);
        entry.kind = classify(&entry.text);
        if entry.id == 0
            || entry.text.trim().is_empty()
            || entry.text.len() > MAX_ENTRY_BYTES
            || self.entries.iter().any(|e| e.id == entry.id)
        {
            return;
        }
        self.next_id = self.next_id.max(entry.id.saturating_add(1));
        if let Some(existing) = self.entries.iter_mut().find(|e| e.text == entry.text) {
            existing.pinned |= entry.pinned;
            existing.copy_count = existing.copy_count.max(entry.copy_count);
            existing.sensitive |= entry.sensitive;
            return;
        }
        self.entries.push(entry);
        self.sort_newest_first();
        self.enforce_cap();
    }

    /// Bulk-load fully-formed entries (store recovery): one
    /// sort and one cap pass instead of `insert_entry` per
    /// entry. Newest copy wins each id and each exact text;
    /// a dropped duplicate still contributes its pin and copy
    /// count to the survivor. Returns how many entries were
    /// dropped as duplicates (invalid entries are dropped
    /// silently, as in `insert_entry`).
    pub fn load_entries(&mut self, entries: Vec<Entry>) -> usize {
        let mut incoming: Vec<Entry> = entries
            .into_iter()
            .filter(|e| e.id != 0 && !e.text.trim().is_empty() && e.text.len() <= MAX_ENTRY_BYTES)
            .map(|mut e| {
                e.sensitive = e.sensitive || looks_sensitive(&e.text);
                e.kind = classify(&e.text);
                e
            })
            .collect();
        // Newest first; id breaks ties so the result does not
        // depend on file order for same-second entries.
        incoming.sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then(b.id.cmp(&a.id)));
        // Hash indexes keep a full-store load linear; the
        // naive per-entry scan is quadratic at the store
        // bound (5,000 entries, most of them pinned-exempt).
        let mut index_by_id: std::collections::HashMap<u64, usize> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.id, i))
            .collect();
        let mut index_by_text: std::collections::HashMap<String, usize> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.text.clone(), i))
            .collect();
        let mut duplicates = 0;
        for entry in incoming {
            self.next_id = self.next_id.max(entry.id.saturating_add(1));
            if let Some(&index) = index_by_id.get(&entry.id) {
                // Same id, dropped copy still contributes its
                // pin/copy count/sensitivity to the survivor,
                // exactly as a same-text duplicate does.
                let existing = &mut self.entries[index];
                existing.pinned |= entry.pinned;
                existing.copy_count = existing.copy_count.max(entry.copy_count);
                existing.sensitive |= entry.sensitive;
                duplicates += 1;
                continue;
            }
            if let Some(&index) = index_by_text.get(&entry.text) {
                let existing = &mut self.entries[index];
                existing.pinned |= entry.pinned;
                existing.copy_count = existing.copy_count.max(entry.copy_count);
                existing.sensitive |= entry.sensitive;
                duplicates += 1;
                continue;
            }
            index_by_text.insert(entry.text.clone(), self.entries.len());
            index_by_id.insert(entry.id, self.entries.len());
            self.entries.push(entry);
        }
        self.sort_newest_first();
        self.enforce_cap();
        duplicates
    }

    fn sort_newest_first(&mut self) {
        // Comparator form, not `-created_unix`: a corrupt
        // store can carry i64::MIN, which would overflow.
        self.entries
            .sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then(b.id.cmp(&a.id)));
    }

    fn enforce_cap(&mut self) {
        // Pinned entries are exempt from both bounds; drop
        // oldest unpinned first. Entries are newest-first,
        // so excess unpinned entries are the last ones; one
        // linear pass (bulk load can arrive thousands over).
        let unpinned = self.entries.iter().filter(|e| !e.pinned).count();
        let mut excess = unpinned.saturating_sub(self.cap);
        let mut drop = vec![false; self.entries.len()];
        for (index, entry) in self.entries.iter().enumerate().rev() {
            if excess == 0 {
                break;
            }
            if !entry.pinned {
                drop[index] = true;
                excess -= 1;
            }
        }
        // Byte budget: same oldest-unpinned-first order for
        // whatever the count cap left behind.
        let budget = self.byte_budget.max(MAX_ENTRY_BYTES);
        let mut bytes: usize = self
            .entries
            .iter()
            .zip(&drop)
            .filter(|(e, dropped)| !e.pinned && !**dropped)
            .map(|(e, _)| e.text.len())
            .sum();
        if bytes > budget {
            for (index, entry) in self.entries.iter().enumerate().rev() {
                if bytes <= budget {
                    break;
                }
                if !entry.pinned && !drop[index] {
                    drop[index] = true;
                    bytes -= entry.text.len();
                }
            }
        }
        if drop.iter().any(|d| *d) {
            let mut index = 0;
            self.entries.retain(|_| {
                let keep = !drop[index];
                index += 1;
                keep
            });
        }
    }

    pub fn get(&self, id: u64) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn toggle_pin(&mut self, id: u64) -> Option<bool> {
        let entry = self.entries.iter_mut().find(|e| e.id == id)?;
        entry.pinned = !entry.pinned;
        let pinned = entry.pinned;
        if !pinned {
            // Unpinning can put history over cap; restore the
            // invariant now instead of at the next add.
            self.enforce_cap();
        }
        Some(pinned)
    }

    pub fn delete(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() != before
    }

    /// Clear everything except pinned entries. Returns removed.
    pub fn clear_unpinned(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.pinned);
        before - self.entries.len()
    }

    pub fn clear_all(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Remove every sensitive entry (pinned or not): the
    /// "panic button" for secrets copied by mistake. Returns
    /// how many were removed.
    pub fn clear_sensitive(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.is_sensitive());
        before - self.entries.len()
    }

    pub fn sensitive_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_sensitive()).count()
    }

    pub fn record_copy(&mut self, id: u64) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.copy_count = e.copy_count.saturating_add(1);
        }
    }

    /// Search: whitespace-separated terms, AND semantics,
    /// Unicode case-insensitive substring over text and kind
    /// label, plus `"quoted phrases"`, `-exclude` terms,
    /// `#pin`, `kind:url` (also `kind:color`),
    /// `source:manual`, and the metadata filters
    /// `before:YYYY-MM-DD`, `after:YYYY-MM-DD` (UTC day
    /// boundaries; `after:` is inclusive, `before:` is
    /// exclusive, so the pair partitions history),
    /// `mincopies:N`, `minbytes:N`, `maxbytes:N` and
    /// `minlines:N` — the same grammar as
    /// `search_ranked`, minus fuzzy matching. Sensitive text
    /// is not searched (only its kind label), so a query
    /// cannot probe secret contents.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let (phrases, terms) = parse_query(query);
        self.entries
            .iter()
            .filter(|entry| {
                let lower = if entry.is_sensitive() {
                    String::new()
                } else {
                    entry.text.to_lowercase()
                };
                terms
                    .iter()
                    .all(|term| term_score(entry, &lower, term, false).is_some())
                    && phrases
                        .iter()
                        .all(|phrase| !entry.is_sensitive() && lower.contains(phrase.as_str()))
            })
            .collect()
    }

    pub fn count_kind(&self, kind: EntryKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }
    pub fn pinned_count(&self) -> usize {
        self.entries.iter().filter(|e| e.pinned).count()
    }
}

/// Retention policy for `History::prune_expired`. Ages in
/// seconds; `None` means keep forever. Sensitive entries get
/// their own (usually much shorter) limit because they are
/// never persisted and should not linger in memory either.
/// Pinned entries are exempt unless `expire_pinned` is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub max_age_secs: Option<i64>,
    pub sensitive_max_age_secs: Option<i64>,
    pub expire_pinned: bool,
}

impl Default for RetentionPolicy {
    /// 30 days for ordinary entries, 1 hour for sensitive.
    fn default() -> Self {
        Self {
            max_age_secs: Some(30 * 86_400),
            sensitive_max_age_secs: Some(3600),
            expire_pinned: false,
        }
    }
}

/// History statistics for the detail/status area. Byte counts
/// are of stored text; sensitive entries contribute counts
/// only, never content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryStats {
    pub total: usize,
    pub pinned: usize,
    pub sensitive: usize,
    pub total_bytes: usize,
    /// Unpinned text bytes, against `byte_budget`.
    pub unpinned_bytes: usize,
    pub byte_budget: usize,
    pub total_copies: u32,
}

impl History {
    /// Remove entries older than the policy allows. Returns
    /// how many were removed. Future-dated entries (clock
    /// skew) are kept.
    pub fn prune_expired(&mut self, now_unix: i64, policy: RetentionPolicy) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| {
            if e.pinned && !policy.expire_pinned {
                return true;
            }
            let limit = if e.is_sensitive() {
                policy.sensitive_max_age_secs
            } else {
                policy.max_age_secs
            };
            match limit {
                // Saturating: corrupt i64-extreme timestamps
                // must not overflow; a negative limit behaves
                // as zero rather than expiring the future.
                Some(max_age) => now_unix.saturating_sub(e.created_unix) <= max_age.max(0),
                None => true,
            }
        });
        before - self.entries.len()
    }

    /// Explicit pin/unpin (vs toggle). Returns the new state.
    pub fn set_pin(&mut self, id: u64, pinned: bool) -> Option<bool> {
        let entry = self.entries.iter_mut().find(|e| e.id == id)?;
        entry.pinned = pinned;
        if !pinned {
            self.enforce_cap();
        }
        Some(pinned)
    }

    /// Entries with pinned first, each group newest-first
    /// (the stored order within a group is preserved).
    pub fn pinned_first(&self) -> Vec<&Entry> {
        let mut out: Vec<&Entry> = self.entries.iter().filter(|e| e.pinned).collect();
        out.extend(self.entries.iter().filter(|e| !e.pinned));
        out
    }

    /// Most-copied entries first (ties: newest first).
    pub fn most_copied(&self, limit: usize) -> Vec<&Entry> {
        let mut out: Vec<&Entry> = self.entries.iter().collect();
        out.sort_by(|a, b| {
            b.copy_count
                .cmp(&a.copy_count)
                .then(b.created_unix.cmp(&a.created_unix))
        });
        out.truncate(limit);
        out
    }

    pub fn stats(&self) -> HistoryStats {
        HistoryStats {
            total: self.entries.len(),
            pinned: self.pinned_count(),
            sensitive: self.sensitive_count(),
            total_bytes: self
                .entries
                .iter()
                .fold(0usize, |acc, e| acc.saturating_add(e.text.len())),
            unpinned_bytes: self.unpinned_bytes(),
            byte_budget: self.byte_budget.max(MAX_ENTRY_BYTES),
            total_copies: self
                .entries
                .iter()
                .fold(0u32, |acc, e| acc.saturating_add(e.copy_count)),
        }
    }

    /// Merge another history into this one (import/sync):
    /// duplicates by exact text keep the existing copy (its
    /// timestamp/source are not overwritten by the import)
    /// and absorb the imported pin and larger copy count;
    /// new entries are added with fresh ids, cap enforced.
    /// Sensitive entries from the other history — by flag or
    /// by re-detection — are skipped, never imported.
    /// Returns (added, skipped).
    pub fn merge(&mut self, other: &History) -> (usize, usize) {
        let (mut added, mut skipped) = (0, 0);
        // Oldest first so add() leaves newest at the front.
        for entry in other.entries.iter().rev() {
            if entry.is_sensitive() {
                skipped += 1;
                continue;
            }
            if let Some(existing) = self.entries.iter_mut().find(|e| e.text == entry.text) {
                existing.pinned |= entry.pinned;
                existing.copy_count = existing.copy_count.max(entry.copy_count);
                skipped += 1;
                continue;
            }
            match self.add(&entry.text, entry.source, entry.created_unix) {
                AddOutcome::Added(id) => {
                    // The cap may have evicted the new entry
                    // immediately (all-pinned history); only
                    // count what actually landed.
                    if self.get(id).is_none() {
                        skipped += 1;
                        continue;
                    }
                    if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
                        e.copy_count = entry.copy_count;
                        e.pinned = entry.pinned;
                    }
                    added += 1;
                }
                AddOutcome::Deduped(_) | AddOutcome::Rejected(_) => skipped += 1,
            }
        }
        (added, skipped)
    }

    /// Ranked search: like `search` (including the
    /// `before:`/`after:`/`mincopies:`/`minbytes:`/
    /// `maxbytes:`/`minlines:` metadata filters), plus fuzzy
    /// subsequence matching as a fallback. Results
    /// are scored (exact substring > phrase > fuzzy, pinned
    /// and recently copied boosted) and returned best-first.
    /// Sensitive text is still never searched: a query cannot
    /// probe secret contents, only kind/source/pin filters
    /// match sensitive entries.
    pub fn search_ranked(&self, query: &str) -> Vec<&Entry> {
        let (phrases, terms) = parse_query(query);
        let mut scored: Vec<(i64, &Entry)> = Vec::new();
        for entry in &self.entries {
            let lower = if entry.is_sensitive() {
                String::new()
            } else {
                entry.text.to_lowercase()
            };
            let mut score: i64 = 0;
            let mut matched = true;
            for term in &terms {
                match term_score(entry, &lower, term, true) {
                    Some(s) => score += s,
                    None => {
                        matched = false;
                        break;
                    }
                }
            }
            if matched {
                for phrase in &phrases {
                    if entry.is_sensitive() || !lower.contains(phrase.as_str()) {
                        matched = false;
                        break;
                    }
                    score += 50;
                }
            }
            if matched {
                if entry.pinned {
                    score += 10;
                }
                score += (entry.copy_count as i64).min(10);
                scored.push((score, entry));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.created_unix.cmp(&a.1.created_unix)));
        scored.into_iter().map(|(_, e)| e).collect()
    }
}

/// Split a query into quoted phrases and bare terms.
fn parse_query(query: &str) -> (Vec<String>, Vec<String>) {
    let mut phrases = Vec::new();
    let mut rest = String::new();
    let mut chars = query.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            let phrase: String = chars.by_ref().take_while(|c| *c != '"').collect();
            if !phrase.trim().is_empty() {
                phrases.push(phrase.to_lowercase());
            }
        } else {
            rest.push(c);
        }
    }
    let terms = rest.split_whitespace().map(|t| t.to_lowercase()).collect();
    (phrases, terms)
}

/// Score one term against an entry; None = term does not
/// match. `lower_text` is the entry text Unicode-lowercased
/// once by the caller (empty for sensitive entries, whose
/// text is never searched). `fuzzy` enables subsequence
/// matching (ranked search only).
fn term_score(entry: &Entry, lower_text: &str, term: &str, fuzzy: bool) -> Option<i64> {
    if let Some(excluded) = term.strip_prefix('-') {
        if excluded.is_empty() {
            return Some(0);
        }
        return match term_score(entry, lower_text, excluded, fuzzy) {
            Some(_) => None,
            None => Some(0),
        };
    }
    if term == "#pin" || term == "#pinned" || term == "pinned" {
        return if entry.pinned { Some(5) } else { None };
    }
    if let Some(kind) = term.strip_prefix("kind:") {
        // Accept the US spelling for the Colour kind.
        let kind = if kind == "color" { "colour" } else { kind };
        return if entry.kind.label().eq_ignore_ascii_case(kind) {
            Some(5)
        } else {
            None
        };
    }
    if let Some(source) = term.strip_prefix("source:") {
        return if entry.source.label().eq_ignore_ascii_case(source)
            || entry.source.token() == source
        {
            Some(5)
        } else {
            None
        };
    }
    // Metadata filters: like kind:/source: they match
    // sensitive entries too, since they reveal nothing the
    // masked list view does not already show (age, size,
    // copy count). A malformed value matches nothing rather
    // than being treated as a text term, so a typo cannot
    // silently widen the result set.
    if let Some(date) = term.strip_prefix("before:") {
        return match day_start_unix(date) {
            Some(start) if entry.created_unix < start => Some(5),
            _ => None,
        };
    }
    if let Some(date) = term.strip_prefix("after:") {
        return match day_start_unix(date) {
            Some(start) if entry.created_unix >= start => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("mincopies:") {
        return match n.parse::<u32>() {
            Ok(n) if entry.copy_count >= n => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("minbytes:") {
        return match n.parse::<usize>() {
            Ok(n) if entry.text.len() >= n => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("maxbytes:") {
        return match n.parse::<usize>() {
            Ok(n) if entry.text.len() <= n => Some(5),
            _ => None,
        };
    }
    if let Some(n) = term.strip_prefix("minlines:") {
        return match n.parse::<usize>() {
            Ok(n) if entry.line_count() >= n => Some(5),
            _ => None,
        };
    }
    if entry.is_sensitive() {
        // Only the kind label is searchable, as in `search`.
        return if entry.kind.label().to_ascii_lowercase().contains(term) {
            Some(1)
        } else {
            None
        };
    }
    if lower_text.starts_with(term) {
        Some(40)
    } else if lower_text.contains(term) {
        Some(30)
    } else if entry.kind.label().to_ascii_lowercase().contains(term) {
        Some(10)
    } else if fuzzy && term.chars().count() >= 3 && is_subsequence(term, lower_text) {
        Some(5)
    } else {
        None
    }
}

/// Fuzzy match: every char of `needle` appears in order.
fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut chars = haystack.chars();
    needle
        .chars()
        .all(|want| chars.by_ref().any(|got| got == want))
}

/// UTC day start (Unix seconds) for a strict `YYYY-MM-DD`
/// search-filter date, or `None` for anything malformed or
/// out of range (month/day validated, leap years included).
pub(crate) fn day_start_unix(date: &str) -> Option<i64> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let field = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = &date[range];
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (year, month, day) = (field(0..4)?, field(5..7)?, field(8..10)?);
    if !(1900..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if day < 1 || day > days_in_month {
        return None;
    }
    // Days-from-civil (Howard Hinnant's algorithm), the
    // inverse of the conversion in `relative_time`.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400)
}

/// `just now`, `5 min ago`, `3 h ago`, `2 d ago`, or a date.
pub fn relative_time(now_unix: i64, then_unix: i64) -> String {
    let delta = now_unix.saturating_sub(then_unix);
    match delta {
        i64::MIN..=-1 => "in the future".into(),
        0..=44 => "just now".into(),
        45..=3599 => format!("{} min ago", (delta + 30) / 60),
        3600..=86_399 => format!("{} h ago", delta / 3600),
        86_400..=2_591_999 => format!("{} d ago", delta / 86_400),
        _ => {
            let days = then_unix.div_euclid(86_400) + 719_468;
            let era = days.div_euclid(146_097);
            let doe = days.rem_euclid(146_097);
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let y = yoe + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let y = if m <= 2 { y + 1 } else { y };
            format!("{y:04}-{m:02}-{d:02}")
        }
    }
}

/// Seeded demo history. The sensitive entry is a fake token,
/// labelled Demo, and exists to show masking.
pub fn demo_history(now_unix: i64) -> History {
    let mut h = History::default();
    let seed: [(&str, i64, bool); 9] = [
        ("https://crabbyfiles.com/creators", 120, true),
        (
            "cargo test --manifest-path crates/crabby-clock/Cargo.toml",
            600,
            false,
        ),
        ("#f06423", 1500, false),
        ("hello@crabbyfiles.com", 3600, true),
        (
            "~/workspace/unify-explorer/crates/crabby-paint/src/main.rs",
            5400,
            false,
        ),
        (
            "fn main() {\n    println!(\"hello, crab\");\n}",
            7200,
            false,
        ),
        ("ghp_demoFakeTokenForMasking1234567890", 9000, false),
        (
            "Meeting moved to Friday 4:00 PM EST. Bring the release checklist.",
            14_400,
            false,
        ),
        ("42.1648128", 20_000, false),
    ];
    for (text, ago, pinned) in seed.iter().rev() {
        if let AddOutcome::Added(id) = h.add(text, Source::Demo, now_unix - ago) {
            if *pinned {
                h.toggle_pin(id);
            }
            // Seeded copy counts so Most-copied / insights have
            // something honest to rank in demo data.
            let copies = match *text {
                t if t.starts_with("https://") => 6,
                t if t.contains('@') => 4,
                t if t.starts_with("cargo ") => 3,
                t if t.starts_with('#') => 2,
                _ => 0,
            };
            if let Some(e) = h.entries.iter_mut().find(|e| e.id == id) {
                e.copy_count = copies;
            }
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_facts_are_kind_specific_and_never_leak_secrets() {
        let mut h = History::new(50);
        h.add("https://crabbyfiles.com/creators", Source::Demo, 100);
        let facts = h.entries[0].detail_facts();
        assert!(facts
            .iter()
            .any(|(k, v)| *k == "Host" && v == "crabbyfiles.com"));
        assert!(facts.iter().any(|(k, v)| *k == "Scheme" && v == "https"));
        h.add("hello@crabbyfiles.com", Source::Demo, 101);
        assert!(h.entries[0]
            .detail_facts()
            .iter()
            .any(|(k, v)| *k == "Domain" && v == "crabbyfiles.com"));
        h.add("#f06423", Source::Demo, 102);
        assert!(h.entries[0]
            .detail_facts()
            .iter()
            .any(|(k, v)| *k == "RGB" && v == "240 \u{b7} 100 \u{b7} 35"));
        let secret = ["sk", "-1234567890abcdef1234567890"].concat();
        h.add(&secret, Source::Demo, 103);
        let e = &h.entries[0];
        assert!(e.sensitive);
        for (_, v) in e.detail_facts() {
            assert!(!v.contains("1234567890"), "fact leaked secret: {v}");
        }
    }

    #[test]
    fn classification() {
        assert_eq!(classify("https://example.com/x"), EntryKind::Url);
        assert_eq!(classify("crabbyfiles.com/creators"), EntryKind::Url);
        assert_eq!(classify("hello@crabbyfiles.com"), EntryKind::Email);
        assert_eq!(classify("/home/user/file.txt"), EntryKind::Path);
        assert_eq!(classify("C:\\Users\\roshan\\notes.txt"), EntryKind::Path);
        // Windows canonicalize() output (verbatim prefix) is
        // what the agent image-viewer copy actually hands the
        // clipboard history on Windows; it must classify as a
        // path, not text. Same for UNC and backslash-relative.
        assert_eq!(
            classify("\\\\?\\C:\\Users\\runner\\Temp\\workspace\\pic.jpg"),
            EntryKind::Path
        );
        assert_eq!(
            classify("\\\\?\\UNC\\server\\share\\pic.jpg"),
            EntryKind::Path
        );
        assert_eq!(classify("\\\\server\\share\\pic.jpg"), EntryKind::Path);
        assert_eq!(classify("src\\main.rs"), EntryKind::Path);
        assert_eq!(classify("..\\notes.txt"), EntryKind::Path);
        assert_eq!(classify("\\\\"), EntryKind::Text);
        assert_eq!(classify("src/main.rs"), EntryKind::Path);
        // Detail facts split Windows paths on `\` too. (Short
        // path: long mixed-case paths are masked as sensitive
        // by design, which hides detail facts entirely.)
        let mut h = History::new(10);
        h.add("C:\\pics\\pic.jpg", Source::Agent, 100);
        let facts = h.entries[0].detail_facts();
        assert!(
            facts.iter().any(|(k, v)| *k == "Folder" && v == "C:\\pics"),
            "{facts:?}"
        );
        assert!(facts.iter().any(|(k, v)| *k == "Extension" && v == ".jpg"));
        assert_eq!(classify("#f06423"), EntryKind::Color);
        assert_eq!(classify("rgb(240, 100, 35)"), EntryKind::Color);
        assert_eq!(classify("42.5"), EntryKind::Number);
        assert_eq!(classify("fn main() {\n    let x = 1;\n}"), EntryKind::Code);
        assert_eq!(classify("See you at the meeting tomorrow"), EntryKind::Text);
    }

    #[test]
    fn sensitive_detection_and_masking() {
        assert!(looks_sensitive("ghp_1234567890abcdefghij"));
        assert!(looks_sensitive("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(looks_sensitive(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
        ));
        assert!(looks_sensitive("4111 1111 1111 1111")); // Luhn-valid test card
        assert!(!looks_sensitive("4111 1111 1111 1112")); // Luhn-invalid
        assert!(looks_sensitive("Xk9$mQ2!vR8#nL5&pW3z"));
        assert!(looks_sensitive("api_key = abc123"));
        assert!(!looks_sensitive("hello world this is a normal sentence"));
        assert!(!looks_sensitive("https://example.com/some/long/path/here"));
        // Embedded tokens (not at offset 0) are still secrets.
        assert!(looks_sensitive(&format!(
            "token is {} ok",
            ["ghp", "_1234567890abcdef"].concat()
        )));
        assert!(looks_sensitive(&format!(
            "{{\"key\": \"{}\"}}",
            ["sk", "-1234567890abcdef"].concat()
        )));
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghij0123456789"
        ));
        // Bare prefix mentions and words containing sk- are not.
        assert!(!looks_sensitive("the ghp_ prefix means GitHub token"));
        assert!(!looks_sensitive("task-force meeting notes for Friday"));
        let mut h = History::default();
        h.add("ghp_1234567890abcdefghij", Source::Captured, 100);
        let entry = &h.entries[0];
        assert!(entry.sensitive);
        assert!(entry.preview().contains("hidden"));
        assert!(!entry.preview().contains("ghp_"));
        // Search cannot probe sensitive contents.
        assert!(h.search("ghp_1234").is_empty());
    }

    #[test]
    fn sensitive_detection_covers_credentials_and_keys() {
        // Embedded-password URLs / connection strings.
        assert!(looks_sensitive(
            "postgres://app:s3cretpw@db.example.com:5432/prod"
        ));
        assert!(looks_sensitive("https://user:hunter2@example.com/private"));
        assert!(!looks_sensitive("https://user@example.com/profile"));
        assert!(!looks_sensitive("https://crabbyfiles.com/creators"));
        // Basic auth + cloud key assignments.
        assert!(looks_sensitive("Authorization: Basic dXNlcjpwYXNzd29yZA=="));
        assert!(looks_sensitive(
            "AccountKey=abc123def456;EndpointSuffix=core.windows.net"
        ));
        assert!(looks_sensitive(
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG"
        ));
        // Long hex / base64 keys; git SHA and identifiers stay visible.
        assert!(looks_sensitive(
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        ));
        assert!(!looks_sensitive("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
        assert!(looks_sensitive("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!looks_sensitive(
            "CrabbyClipboardHistoryRetentionPolicyManager"
        ));
        // SSN shape, with doc placeholders exempt.
        assert!(looks_sensitive("078-05-1120"));
        assert!(!looks_sensitive("000-00-0000"));
        assert!(!looks_sensitive("2026-12-16"));
    }

    #[test]
    fn clear_sensitive_removes_even_pinned_secrets() {
        let mut h = History::new(50);
        h.add("ordinary note", Source::Manual, 10);
        let secret = ["ghp", "_1234567890abcdef"].concat();
        if let AddOutcome::Added(id) = h.add(&secret, Source::Captured, 20) {
            h.set_pin(id, true);
        }
        assert_eq!(h.sensitive_count(), 1);
        assert_eq!(h.clear_sensitive(), 1);
        assert_eq!(h.entries.len(), 1);
        assert_eq!(h.sensitive_count(), 0);
    }

    #[test]
    fn add_dedupe_pin_cap_search() {
        let mut h = History::new(3);
        assert_eq!(h.add("one", Source::Manual, 10), AddOutcome::Added(1));
        h.add("two", Source::Manual, 20);
        // Dedupe moves to front, keeps id.
        assert_eq!(h.add("one", Source::Captured, 30), AddOutcome::Deduped(1));
        assert_eq!(h.entries[0].text, "one");
        assert_eq!(h.entries.len(), 2);
        assert!(matches!(
            h.add("  ", Source::Manual, 40),
            AddOutcome::Rejected(_)
        ));
        // Cap: pinned exempt.
        h.toggle_pin(1);
        h.add("three", Source::Manual, 50);
        h.add("four", Source::Manual, 60);
        h.add("five", Source::Manual, 70);
        assert!(h.get(1).is_some(), "pinned survives cap");
        assert_eq!(h.entries.iter().filter(|e| !e.pinned).count(), 3);
        // Search filters.
        h.add("https://example.com", Source::Manual, 80);
        assert_eq!(h.search("kind:url").len(), 1);
        assert_eq!(h.search("#pin").len(), 1);
        assert_eq!(h.search("example").len(), 1);
        // Clear keeps pinned.
        let removed = h.clear_unpinned();
        assert!(removed > 0);
        assert_eq!(h.entries.len(), 1);
        assert!(h.entries[0].pinned);
    }

    #[test]
    fn relative_times_and_demo() {
        assert_eq!(relative_time(1000, 990), "just now");
        assert_eq!(relative_time(1000 + 300, 1000), "5 min ago");
        assert_eq!(relative_time(100_000, 100_000 - 7200), "2 h ago");
        let h = demo_history(1_797_372_330);
        assert_eq!(h.entries.len(), 9);
        assert_eq!(h.pinned_count(), 2);
        assert_eq!(h.entries.iter().filter(|e| e.sensitive).count(), 1);
        assert_eq!(h.entries[0].kind, EntryKind::Url);
    }

    #[test]
    fn expiry_policy_and_pinned_exemption() {
        let mut h = History::new(50);
        h.add("old note", Source::Manual, 0);
        h.add("pinned old", Source::Manual, 0);
        let pinned_id = h.entries[0].id;
        h.set_pin(pinned_id, true);
        h.add(&["ghp", "_1234567890abcdef"].concat(), Source::Captured, 0);
        h.add("fresh note", Source::Manual, 100_000);
        let policy = RetentionPolicy {
            max_age_secs: Some(86_400),
            sensitive_max_age_secs: Some(3600),
            expire_pinned: false,
        };
        // At t=100_000: old note (age 100k > 1d) and the
        // sensitive entry (age > 1h) expire; pinned survives.
        assert_eq!(h.prune_expired(100_000, policy), 2);
        assert_eq!(h.entries.len(), 2);
        assert!(h.get(pinned_id).is_some());
        // expire_pinned removes it too.
        let strict = RetentionPolicy {
            expire_pinned: true,
            ..policy
        };
        assert_eq!(h.prune_expired(100_000, strict), 1);
        assert_eq!(
            RetentionPolicy::default().sensitive_max_age_secs,
            Some(3600)
        );
    }

    #[test]
    fn ranked_search_phrases_exclude_fuzzy() {
        let mut h = History::new(50);
        h.add("release checklist for Friday", Source::Manual, 10);
        h.add("release notes draft", Source::Captured, 20);
        h.add("https://crabbyfiles.com/creators", Source::Captured, 30);
        h.add(&["ghp", "_1234567890abcdef"].concat(), Source::Captured, 40);
        // Phrase must match exactly.
        assert_eq!(h.search_ranked("\"release checklist\"").len(), 1);
        // Exclusion.
        let r = h.search_ranked("release -checklist");
        assert_eq!(r.len(), 1);
        assert!(r[0].text.contains("notes"));
        // Source filter.
        assert_eq!(h.search_ranked("source:manual").len(), 1);
        // Fuzzy subsequence fallback.
        assert!(!h.search_ranked("rlschk").is_empty());
        // Secrets cannot be probed, even fuzzily.
        assert!(h.search_ranked("ghp_1234").is_empty());
        assert!(h.search_ranked("ghp1234").is_empty());
        // Prefix match outranks substring match.
        h.add("checklist release", Source::Manual, 50);
        let r = h.search_ranked("release");
        assert!(r[0].text.starts_with("release"));
    }

    #[test]
    fn stats_merge_and_ordering() {
        let mut h = History::new(50);
        h.add("one", Source::Manual, 10);
        h.add("two", Source::Manual, 20);
        h.record_copy(h.entries[1].id);
        h.record_copy(h.entries[1].id);
        let stats = h.stats();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.total_copies, 2);
        assert_eq!(h.most_copied(1)[0].text, "one");
        h.set_pin(h.entries[1].id, true);
        assert_eq!(h.pinned_first()[0].text, "one");
        // Merge: duplicate skipped, new added, secret skipped.
        let mut other = History::new(50);
        other.add("two", Source::Manual, 25);
        other.add("three", Source::Manual, 26);
        other.add(&["sk", "-1234567890abcdef"].concat(), Source::Captured, 27);
        let (added, skipped) = h.merge(&other);
        assert_eq!((added, skipped), (1, 2));
        assert!(h.entries.iter().all(|e| !e.sensitive));
        assert!(h.search("three").len() == 1);
    }

    #[test]
    fn insert_entry_refuses_invalid_and_merges_duplicates() {
        fn entry(id: u64, text: &str, pinned: bool, copies: u32) -> Entry {
            Entry {
                id,
                text: text.into(),
                kind: classify(text),
                pinned,
                created_unix: id as i64,
                source: Source::Manual,
                sensitive: false,
                copy_count: copies,
            }
        }
        let mut h = History::new(50);
        h.insert_entry(entry(1, "note", false, 1));
        // Duplicate text merges pin/copy count, no second row.
        h.insert_entry(entry(2, "note", true, 5));
        assert_eq!(h.entries.len(), 1);
        assert!(h.entries[0].pinned);
        assert_eq!(h.entries[0].copy_count, 5);
        // Duplicate id, zero id, empty and oversized refused.
        h.insert_entry(entry(1, "other", false, 0));
        h.insert_entry(entry(0, "zero", false, 0));
        h.insert_entry(entry(3, "   ", false, 0));
        h.insert_entry(entry(4, &"x".repeat(MAX_ENTRY_BYTES + 1), false, 0));
        assert_eq!(h.entries.len(), 1);
        // Source tokens round-trip for the v2 store.
        for source in [
            Source::Captured,
            Source::Manual,
            Source::Agent,
            Source::Demo,
        ] {
            assert_eq!(Source::from_token(source.token()), Some(source));
        }
        assert_eq!(Source::from_token("nowhere"), None);
    }
    #[test]
    fn byte_budget_drops_oldest_unpinned_and_exempts_pinned() {
        // Budget clamps to one max entry; use entries just
        // over half that so two unpinned cannot coexist.
        let big = "x".repeat(MAX_ENTRY_BYTES / 2 + 1);
        let mut h = History::new(50);
        assert_eq!(h.set_byte_budget(1), 0);
        assert_eq!(h.byte_budget, MAX_ENTRY_BYTES);
        h.add(&format!("a{big}"), Source::Manual, 10);
        let pinned_id = h.entries[0].id;
        h.set_pin(pinned_id, true);
        h.add(&format!("b{big}"), Source::Manual, 20);
        // Pinned bytes do not count: b fits beside the pin.
        assert_eq!(h.entries.len(), 2);
        assert!(h.unpinned_bytes() <= h.byte_budget);
        // A second unpinned big entry pushes the older
        // unpinned one out; the pin and the newest survive.
        h.add(&format!("c{big}"), Source::Manual, 30);
        assert_eq!(h.entries.len(), 2);
        assert!(h.get(pinned_id).is_some());
        assert!(h.entries.iter().any(|e| e.text.starts_with('c')));
        assert!(!h.entries.iter().any(|e| e.text.starts_with('b')));
        // Sensitive entries count toward the budget too.
        let secret = ["ghp", "_1234567890abcdef"].concat();
        h.add(&secret, Source::Captured, 40);
        assert!(h.unpinned_bytes() <= h.byte_budget);
        // Stats report the budget alongside the usage.
        let stats = h.stats();
        assert_eq!(stats.byte_budget, MAX_ENTRY_BYTES);
        assert_eq!(stats.unpinned_bytes, h.unpinned_bytes());
        // Tightening the budget enforces immediately.
        let mut h2 = History::new(50);
        h2.add(&format!("a{big}"), Source::Manual, 10);
        h2.add(&format!("b{big}"), Source::Manual, 20);
        assert_eq!(h2.entries.len(), 2, "default budget holds both");
        assert_eq!(h2.set_byte_budget(MAX_ENTRY_BYTES), 1);
        assert!(h2.entries[0].text.starts_with('b'), "newest kept");
    }

    #[test]
    fn prune_expired_survives_extreme_timestamps() {
        let mut h = History::new(50);
        h.add("ancient", Source::Manual, i64::MIN);
        h.add("future", Source::Manual, i64::MAX);
        // Saturating age math: no overflow panic, ancient
        // expires, future-dated (clock skew) is kept.
        assert_eq!(h.prune_expired(1_000_000, RetentionPolicy::default()), 1);
        assert_eq!(h.entries[0].text, "future");
    }

    #[test]
    fn cleared_flag_secret_never_leaks_through_model() {
        // Hand-built entry with the flag cleared (public
        // fields): every model surface re-detects.
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut h = History::new(50);
        h.entries.push(Entry {
            id: 7,
            text: secret.clone(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        });
        let e = &h.entries[0];
        assert!(e.is_sensitive());
        assert!(!e.preview().contains("ghp_"));
        assert!(e.detail_facts().iter().all(|(_, v)| !v.contains("ghp_")));
        assert!(h.search("ghp_1234").is_empty());
        assert!(h.search_ranked("ghp1234").is_empty());
        assert!(h.search(&format!("\"{secret}\"")).is_empty());
        assert_eq!(h.stats().sensitive, 1);
        assert_eq!(h.sensitive_count(), 1);
        // Merge never imports it; prune uses the sensitive
        // limit; re-adding dedupes and repairs the flag.
        let mut target = History::new(50);
        assert_eq!(target.merge(&h), (0, 1));
        assert!(target.entries.is_empty());
        assert_eq!(h.add(&secret, Source::Captured, 10), AddOutcome::Deduped(7));
        assert!(h.entries[0].sensitive);
        let policy = RetentionPolicy {
            max_age_secs: None,
            sensitive_max_age_secs: Some(5),
            expire_pinned: false,
        };
        assert_eq!(h.prune_expired(100, policy), 1);
    }

    #[test]
    fn sensitive_detection_embedded_and_false_positives() {
        // A short first prefix mention does not shield a
        // real token later in the text.
        assert!(looks_sensitive(&format!(
            "ghp_short and {}",
            ["ghp", "_1234567890abcdef"].concat()
        )));
        // Bearer/basic prose is not a credential.
        assert!(!looks_sensitive("the bearer of this note should call home"));
        assert!(!looks_sensitive("basic training starts on Monday morning"));
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghij0123456789"
        ));
        // Port + '@' in path is not userinfo; a password URL
        // after an ordinary URL still masks.
        assert!(!looks_sensitive("ftp://ex.co:21/@u"));
        assert!(looks_sensitive(
            "see https://example.com/a then postgres://app:s3cretpw@db.example.com/prod"
        ));
        // Secret-ish names must be whole-word assignments.
        assert!(!looks_sensitive("secretary: please book the room"));
        assert!(!looks_sensitive("tokenizer = split on whitespace"));
        assert!(!looks_sensitive("the client_secret field is documented"));
        assert!(looks_sensitive("{\"client_secret\": \"abc123def456\"}"));
        assert!(looks_sensitive(&format!(
            "{} password: hunter2",
            "log line ".repeat(50)
        )));
        // Env-style names: the secret name is the final
        // `_`-component of a longer identifier.
        assert!(looks_sensitive("DB_PASSWORD=hunter2"));
        assert!(looks_sensitive("oauth_client_secret=abc123def456"));
        assert!(looks_sensitive("export APP_API_KEY=abc123def456"));
        // ...but a name that is only a prefix component, or
        // a bare mention, stays visible.
        assert!(!looks_sensitive("password_hint=blue"));
        assert!(!looks_sensitive("token_count=5"));
        assert!(!looks_sensitive("the DB_PASSWORD variable is documented"));
        // Header-style assignments.
        assert!(looks_sensitive("X-Api-Key: abc123def456"));
        assert!(looks_sensitive("Authorization: abc123def456ghi789"));
        assert!(!looks_sensitive("the x-api-key header is documented"));
        // Long pure-alpha bearer token; short prose is not.
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghijklmnopqrstuvwx"
        ));
        assert!(!looks_sensitive("the bearer responsibilities are listed"));
        // Embedded SSN / card / JWT; malformed JWT does not.
        assert!(looks_sensitive("ssn 078-05-1120 on file"));
        assert!(looks_sensitive("card 4111 1111 1111 1111 expires soon"));
        assert!(!looks_sensitive("order 4111 1111 1111 1112 shipped"));
        assert!(looks_sensitive(
            "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature ok"
        ));
        assert!(!looks_sensitive("eyJ.a.b"));
    }

    #[test]
    fn search_grammar_unicode_and_filters() {
        let mut h = History::new(50);
        h.add("Caf\u{e9} \u{dc}ber release checklist", Source::Manual, 10);
        h.add("#f06423", Source::Captured, 20);
        h.add("release notes draft", Source::Captured, 30);
        // Unicode case-insensitive, both directions.
        assert_eq!(h.search("CAF\u{c9}").len(), 1);
        assert_eq!(h.search("\u{fc}ber").len(), 1);
        // Plain search shares the ranked grammar minus fuzzy.
        assert_eq!(h.search("\"release checklist\"").len(), 1);
        assert_eq!(h.search("release -checklist").len(), 1);
        assert_eq!(h.search("source:manual").len(), 1);
        assert_eq!(h.search("kind:color").len(), 1);
        assert_eq!(h.search("kind:colour").len(), 1);
        assert!(h.search("rlschk").is_empty());
        assert!(!h.search_ranked("rlschk").is_empty());
    }

    #[test]
    fn merge_unpin_cap_and_id_exhaustion() {
        let mut h = History::new(50);
        h.add("two", Source::Manual, 20);
        let mut other = History::new(50);
        other.add("two", Source::Captured, 25);
        other.set_pin(other.entries[0].id, true);
        other.entries[0].copy_count = 5;
        assert_eq!(h.merge(&other), (0, 1));
        // Existing copy keeps its timestamp/source, absorbs
        // pin and the larger copy count.
        assert_eq!(h.entries[0].created_unix, 20);
        assert_eq!(h.entries[0].source, Source::Manual);
        assert!(h.entries[0].pinned);
        assert_eq!(h.entries[0].copy_count, 5);
        // Unpinning restores the cap immediately.
        let mut capped = History::new(2);
        capped.add("a", Source::Manual, 1);
        let a = capped.entries[0].id;
        capped.set_pin(a, true);
        capped.add("b", Source::Manual, 2);
        capped.add("c", Source::Manual, 3);
        capped.set_pin(a, false);
        assert_eq!(capped.entries.len(), 2);
        assert!(capped.get(a).is_none());
        // Id exhaustion refuses instead of overflowing.
        let mut full = History::new(50);
        full.insert_entry(Entry {
            id: u64::MAX,
            text: "note".into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: u32::MAX,
        });
        assert!(matches!(
            full.add("other", Source::Manual, 1),
            AddOutcome::Rejected(_)
        ));
        full.record_copy(u64::MAX);
        assert_eq!(full.entries[0].copy_count, u32::MAX);
        assert_eq!(full.stats().total_copies, u32::MAX);
        // Extreme timestamps do not overflow prune/relative.
        let _ = relative_time(i64::MAX, i64::MIN);
        assert_eq!(relative_time(i64::MIN, i64::MAX), "in the future");
    }

    #[test]
    fn preview_sanitises_bidi_and_load_merges_id_duplicates() {
        let mut h = History::new(50);
        h.add("safe\u{202e}evil\u{2066}text", Source::Manual, 10);
        let preview = h.entries[0].preview();
        assert!(!preview.contains('\u{202e}'), "{preview}");
        assert!(!preview.contains('\u{2066}'), "{preview}");
        // Same-id duplicate on bulk load contributes pin and
        // copy count to the survivor, like same-text dupes.
        let mut loaded = History::new(50);
        let entry = |pinned: bool, copies: u32| Entry {
            id: 7,
            text: "note".into(),
            kind: EntryKind::Text,
            pinned,
            created_unix: 10,
            source: Source::Manual,
            sensitive: false,
            copy_count: copies,
        };
        assert_eq!(
            loaded.load_entries(vec![entry(false, 1), entry(true, 9)]),
            1
        );
        assert_eq!(loaded.entries.len(), 1);
        assert!(loaded.entries[0].pinned);
        assert_eq!(loaded.entries[0].copy_count, 9);
    }

    #[test]
    fn search_metadata_filters() {
        // 2026-12-01T00:00:00Z and one second before it.
        let dec1 = day_start_unix("2026-12-01").unwrap();
        assert_eq!(dec1, 1_796_083_200);
        assert_eq!(day_start_unix("1970-01-01"), Some(0));
        assert_eq!(
            day_start_unix("2024-02-29").map(|t| t / 86_400),
            Some(19_782)
        );
        for bad in [
            "2026-13-01",
            "2026-02-30",
            "2023-02-29",
            "2026-1-1",
            "x",
            "2026/12/01",
            "1899-12-31",
        ] {
            assert_eq!(day_start_unix(bad), None, "{bad}");
        }
        let mut h = History::new(50);
        h.add("old short", Source::Manual, dec1 - 1);
        h.add("new longer entry\nwith lines", Source::Manual, dec1);
        if let Some(e) = h.entries.iter_mut().find(|e| e.text.starts_with("new")) {
            e.copy_count = 5;
        }
        let texts = |h: &History, q: &str| {
            h.search(q)
                .iter()
                .map(|e| e.text.lines().next().unwrap_or("").to_string())
                .collect::<Vec<_>>()
        };
        // after: inclusive, before: exclusive: a partition.
        assert_eq!(texts(&h, "after:2026-12-01"), vec!["new longer entry"]);
        assert_eq!(texts(&h, "before:2026-12-01"), vec!["old short"]);
        assert_eq!(texts(&h, "mincopies:5"), vec!["new longer entry"]);
        assert_eq!(texts(&h, "mincopies:6").len(), 0);
        assert_eq!(texts(&h, "minlines:2"), vec!["new longer entry"]);
        assert_eq!(texts(&h, "maxbytes:9"), vec!["old short"]);
        assert_eq!(texts(&h, "minbytes:10"), vec!["new longer entry"]);
        // Malformed filter values match nothing, never widen.
        assert!(texts(&h, "after:not-a-date").is_empty());
        assert!(texts(&h, "mincopies:many").is_empty());
        assert!(texts(&h, "minbytes:-1").is_empty());
        // Exclusion composes, and ranked search agrees.
        assert_eq!(texts(&h, "-after:2026-12-01"), vec!["old short"]);
        assert_eq!(h.search_ranked("after:2026-12-01").len(), 1);
        // Metadata filters may match sensitive entries (they
        // expose only what the masked view shows); content
        // terms still cannot probe them.
        h.add(
            "ghp_1234567890abcdefghij1234567890abcd",
            Source::Captured,
            dec1,
        );
        assert_eq!(texts(&h, "after:2026-12-01").len(), 2);
        assert!(texts(&h, "ghp_1234").is_empty());
    }

    #[test]
    fn sensitive_detection_leap3_patterns() {
        // New known-token prefixes, embedded in prose.
        for text in [
            "shopify token shpat_1234567890abcdef",
            "linear lin_api_1234567890abcdef",
            "notion ntn_1234567890abcdef",
            "vault hvs.CAESIJ1234567890",
            "sendgrid SG.1234567890abcdefghijkl.mnopqrstuvwxyz1234567890",
            "age AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
            "oauth ya29.AHES6ZRn1234567890",
            "-----BEGIN PGP MESSAGE-----\nxyz",
            "DATABASE_URL=postgres://user:pass@host/db",
            "private_key_id: abc123",
        ] {
            assert!(looks_sensitive(text), "{text:?} must mask");
        }
        // Bare prefix mentions stay visible.
        for text in [
            "Shopify tokens start with shpat_",
            "the ntn_ prefix is Notion's",
            "database_url is a config key name",
        ] {
            assert!(!looks_sensitive(text), "{text:?} must stay visible");
        }
        // IBANs: spaced and compact, embedded in text.
        assert!(looks_sensitive("pay DE89 3704 0044 0532 0130 00 please"));
        assert!(looks_sensitive("IBAN GB29NWBK60161331926819"));
        // Wrong check digits / unknown country stay visible.
        assert!(!looks_sensitive("DE88 3704 0044 0532 0130 00"));
        assert!(!looks_sensitive("XX89 3704 0044 0532 0130 00"));
        assert!(!looks_sensitive("order DE89 items shipped"));
    }
}

// ------------------------------------------------------------------
// Proof/depth round: secret-assignment detection shapes.
#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn proof_secret_assignment_value_shapes() {
        // The value starter set used to require an
        // alphanumeric first character, so YAML/TOML/JSON
        // shapes that put a marker before the secret value
        // were not detected as sensitive at all: block
        // scalars, anchors, aliases, tags and flow values
        // laundered the assignment past every gate that
        // relies on looks_sensitive.
        for text in [
            "password: |\n  hunter2x\n",
            "password: >\n  hunter2x\n",
            "password: &anchor hunter2x\n",
            "password: *anchor\n",
            "password: !!str hunter2x\n",
            "password: !custom hunter2x\n",
            "password: [hunter2x]\n",
            "password: {value: hunter2x}\n",
            "api_key = \"\"\"hunter2x\"\"\"\n",
            "token: 'hunter2x'\n",
            "\"password\": \"hunter2x\"\n",
            "DB_PASSWORD=hunter2x",
            "password:=hunter2x",
        ] {
            assert!(looks_sensitive(text), "must detect {text:?}");
        }
        // Lookalike names and empty assignments stay visible.
        for text in [
            "password_hint: first pet",
            "tokenizer = fast",
            "secretary: ada",
            "the password field is required",
            "password:\nuser: ada\n",
            "token:\nname: build\n",
        ] {
            assert!(!looks_sensitive(text), "must not mask {text:?}");
        }
        // A value on the following indented line is still
        // the assigned value.
        assert!(looks_sensitive("password:\n  hunter2x\n"));
        assert!(looks_sensitive("\"password\":\n\"hunter2x\""));
    }

    #[test]
    fn proof_placeholders_visible_credential_names_hidden() {
        // References/placeholders are not secrets.
        for text in [
            "API_TOKEN=${TOKEN_FROM_ENV}",
            "API_TOKEN := $(TOKEN_FROM_ENV)",
            "api_token=${vault:token}",
            "meeting-moved-to-friday-4-00-pm-est-bring-the-release-checklist",
            "\"apiKey\": {\"type\": \"apiKey\", \"name\": \"X-Key\"}",
        ] {
            assert!(!looks_sensitive(text), "placeholder hidden: {text}");
        }
        // Credential/cookie/session assignment names are.
        for text in [
            "MY_CREDENTIAL=hunter2x",
            "credential: hunter2x",
            "session_id=abc123",
            "password:\nhunter2x",
        ] {
            assert!(looks_sensitive(text), "secret visible: {text}");
        }
    }
}
