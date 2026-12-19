//! Live (non-demo) data feeds and the opt-in real-auth backend.
//!
//! Everything here reads real OS state and labels its source;
//! when a source is absent the result is an honest empty/unknown
//! state, never sample data dressed as real:
//!
//! - users from `/etc/passwd` (uid 1000..=59999, real login shell;
//!   `/etc/shadow` is never read, home paths are not retained);
//! - battery from `/sys/class/power_supply` (`capacity`, `status`,
//!   energy/charge + power/current for a time estimate);
//! - network from `/proc/net/route`, `/proc/net/wireless` and
//!   `/sys/class/net/*/operstate` (no SSID: `/proc/net/wireless`
//!   does not provide one, so none is invented);
//! - notifications from the Crabby Shell history file
//!   (`notifications.txt`, `crabby-shell-notifications 1` format),
//!   unread only, capped and parsed hostile-safe;
//! - media from MPRIS players on the session D-Bus;
//! - `--auth=unix-chkpwd`: verification of the *current* user via
//!   `/usr/sbin/unix_chkpwd` (argv only, secret + NUL on stdin).
//! - logind lock *request* (`Session.Lock()`, request-only: the
//!   OS owns the real lock surface; this never claims locked).
//!
//! All parsers are pure over text / injected roots so they are
//! unit-tested without touching the host.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use platform::dbus::Value;
use platform::dbus_client::{parse_bus_addresses, session_bus_addresses, Connection};

use crate::model::{
    wipe_bytes, AuthContext, AuthOutcome, BatteryState, BatteryStatus, LockNotification,
    MediaSession, NetworkKind, NetworkStatus, PlaybackState, SecureAuthenticator, UserAccount,
};
use crate::shell::sanitize_display_text;

const MAX_PASSWD_BYTES: u64 = 1024 * 1024;
const MAX_USERS: usize = 512;
const MAX_NOTIFICATION_BYTES: u64 = 1024 * 1024;
const MAX_NOTIFICATIONS: usize = 20;
const MAX_SMALL_FILE_BYTES: u64 = 64 * 1024;
const DBUS_TIMEOUT: Duration = Duration::from_millis(1500);

/// Bounded regular-file read: a fifo/device planted at a feed
/// path must refuse, never block the lock screen on open.
fn read_bounded(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000; // O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size cap",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "file is not valid UTF-8")
    })
}

fn clean_error(e: &dyn std::fmt::Display) -> String {
    sanitize_display_text(&e.to_string(), 160)
}

// ---------- current user ----------

#[cfg(unix)]
pub fn current_uid() -> Option<u32> {
    extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid takes no arguments and cannot fail.
    Some(unsafe { getuid() })
}
#[cfg(not(unix))]
pub fn current_uid() -> Option<u32> {
    None
}

// ---------- users from /etc/passwd ----------

fn is_valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric() || c == '_')
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && name
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric() || c == '_')
            .unwrap_or(false)
}

fn is_login_shell(shell: &str) -> bool {
    if !shell.starts_with('/') || shell.len() > 256 {
        return false;
    }
    if shell.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut base = "";
    for component in shell.split('/').skip(1) {
        if component.is_empty()
            || component == "."
            || component == ".."
            || matches!(
                component,
                "nologin" | "false" | "sync" | "halt" | "shutdown"
            )
        {
            return false;
        }
        base = component;
    }
    base.chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Parse `/etc/passwd` into lock-screen users: uid 1000..=59999
/// with a real login shell, capped, deduplicated, display names
/// sanitised. The current uid (when known) is marked signed in
/// and sorted first. Home paths are never retained.
pub fn parse_passwd_users(content: &str, current: Option<u32>) -> Vec<UserAccount> {
    if content.len() as u64 > MAX_PASSWD_BYTES {
        return Vec::new();
    }
    let mut rows: Vec<(u32, UserAccount)> = Vec::new();
    for line in content.lines() {
        if rows.len() >= MAX_USERS {
            break;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.chars().count() > 4096 {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 {
            continue;
        }
        let username = f[0].trim();
        let Ok(uid) = f[2].trim().parse::<u32>() else {
            continue;
        };
        let shell = f[6].trim();
        if !is_valid_username(username) || !(1000..=59999).contains(&uid) || !is_login_shell(shell)
        {
            continue;
        }
        // Duplicate username *or* uid: a second row for the
        // same uid must not also be marked signed-in/current.
        if rows
            .iter()
            .any(|(seen_uid, u)| u.id == username || *seen_uid == uid)
        {
            continue;
        }
        let gecos = sanitize_display_text(f[4].split(',').next().unwrap_or(""), 64);
        let display = if gecos.is_empty() {
            username.to_string()
        } else {
            gecos
        };
        let is_current = current == Some(uid);
        rows.push((
            uid,
            UserAccount::new(
                username,
                display,
                if is_current {
                    "Current user".to_string()
                } else {
                    format!("uid {uid}")
                },
                is_current,
            ),
        ));
    }
    rows.sort_by(|a, b| {
        b.1.signed_in
            .cmp(&a.1.signed_in)
            .then(a.0.cmp(&b.0))
            .then(a.1.id.cmp(&b.1.id))
    });
    rows.into_iter().map(|(_, u)| u).collect()
}

/// Username for a uid from passwd text (any uid: the current
/// user may be root in a greeter-like context).
pub fn username_for_uid(content: &str, uid: u32) -> Option<String> {
    if content.len() as u64 > MAX_PASSWD_BYTES {
        return None;
    }
    for line in content.lines().take(8192) {
        if line.len() > 4096 {
            continue;
        }
        let f: Vec<&str> = line.trim().split(':').collect();
        if f.len() == 7 && f[2].trim().parse::<u32>() == Ok(uid) && is_valid_username(f[0].trim()) {
            return Some(f[0].trim().to_string());
        }
    }
    None
}

/// Real users + source label + current username (from getuid via
/// `/etc/passwd`, falling back to a validated `$USER`).
pub fn discover_users() -> (Vec<UserAccount>, String, Option<String>) {
    let uid = current_uid();
    match read_bounded(Path::new("/etc/passwd"), MAX_PASSWD_BYTES) {
        Ok(content) => {
            let users = parse_passwd_users(&content, uid);
            let current = uid.and_then(|u| username_for_uid(&content, u)).or_else(|| {
                std::env::var("USER")
                    .ok()
                    .filter(|u| is_valid_username(u.trim()))
                    .map(|u| u.trim().to_string())
            });
            let label = format!("/etc/passwd: {} login user(s)", users.len());
            (users, label, current)
        }
        Err(e) => (
            Vec::new(),
            format!("/etc/passwd unreadable: {}", clean_error(&e)),
            std::env::var("USER")
                .ok()
                .filter(|u| is_valid_username(u.trim()))
                .map(|u| u.trim().to_string()),
        ),
    }
}

// ---------- battery from /sys/class/power_supply ----------

pub fn parse_battery_state(status: &str) -> BatteryState {
    match status.trim() {
        "Charging" => BatteryState::Charging,
        "Discharging" => BatteryState::Discharging,
        "Full" => BatteryState::Full,
        "Not charging" => BatteryState::NotCharging,
        _ => BatteryState::Unknown,
    }
}

/// Minutes to full/empty from energy (uWh/uW) or charge
/// (uAh/uA) counters. `None` when the counters needed for the
/// direction are missing, zero, or implausible.
#[allow(clippy::too_many_arguments)]
pub fn battery_minutes(
    state: BatteryState,
    energy_now: Option<i64>,
    energy_full: Option<i64>,
    power_now: Option<i64>,
    charge_now: Option<i64>,
    charge_full: Option<i64>,
    current_now: Option<i64>,
) -> Option<i64> {
    let estimate = |now: i64, full: i64, rate: i64| -> Option<i64> {
        if rate <= 0 || now < 0 || full <= 0 || now > full.saturating_mul(2) {
            return None;
        }
        let remaining = match state {
            BatteryState::Discharging => now,
            BatteryState::Charging => full.saturating_sub(now).max(0),
            _ => return None,
        };
        let mins = (remaining as i128 * 60) / rate as i128;
        // Range-check in i128: casting first could wrap a huge
        // counter/estimate into a plausible-looking small
        // minute count.
        if (0..=7 * 24 * 60).contains(&mins) {
            Some(mins as i64)
        } else {
            None
        }
    };
    if let (Some(now), Some(full), Some(rate)) = (energy_now, energy_full, power_now) {
        if let Some(m) = estimate(now, full, rate) {
            return Some(m);
        }
    }
    if let (Some(now), Some(full), Some(rate)) = (charge_now, charge_full, current_now) {
        return estimate(now, full, rate);
    }
    None
}

fn read_sys_i64(dir: &Path, name: &str) -> Option<i64> {
    read_bounded(&dir.join(name), 4096)
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|v| *v >= 0)
}

/// Battery from a power-supply root (injectable for tests).
/// Absent battery is `NoBattery` with no percentage — never a
/// placeholder value.
pub fn read_battery_from(root: &Path) -> (BatteryStatus, String) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return (
            BatteryStatus::no_battery(),
            format!("{} unavailable: no battery reported", root.display()),
        );
    };
    let mut dirs: Vec<PathBuf> = entries
        .take(1024)
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    dirs.sort();
    for dir in dirs {
        let kind = read_bounded(&dir.join("type"), 4096)
            .unwrap_or_default()
            .trim()
            .to_string();
        if kind != "Battery" {
            continue;
        }
        if read_sys_i64(&dir, "present") == Some(0) {
            continue;
        }
        let name = dir
            .file_name()
            .map(|n| sanitize_display_text(&n.to_string_lossy(), 32))
            .unwrap_or_else(|| "battery".into());
        let state =
            parse_battery_state(&read_bounded(&dir.join("status"), 4096).unwrap_or_default());
        let capacity = read_sys_i64(&dir, "capacity").filter(|c| (0..=100).contains(c));
        let minutes = battery_minutes(
            state,
            read_sys_i64(&dir, "energy_now"),
            read_sys_i64(&dir, "energy_full"),
            read_sys_i64(&dir, "power_now"),
            read_sys_i64(&dir, "charge_now"),
            read_sys_i64(&dir, "charge_full"),
            read_sys_i64(&dir, "current_now"),
        );
        // Missing capacity does not erase a known state or a
        // counter-based estimate.
        let status = BatteryStatus {
            percent: capacity.map(|p| p as u8),
            state,
            minutes_remaining: minutes,
        };
        return (status, format!("/sys/class/power_supply/{name}"));
    }
    (
        BatteryStatus::no_battery(),
        "/sys/class/power_supply: no battery".into(),
    )
}

pub fn read_battery() -> (BatteryStatus, String) {
    read_battery_from(Path::new("/sys/class/power_supply"))
}

// ---------- network from /proc + /sys/class/net ----------

/// Default-route interface from `/proc/net/route` text.
pub fn parse_default_route(content: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1).take(4096) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        // Iface Destination Gateway Flags RefCnt Use Metric ...;
        // destination 00000000 is the default route, flag 0x1 =
        // up. The kernel picks the lowest metric, not the
        // first line.
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        if f[1] == "00000000" && flags & 0x1 != 0 && is_valid_iface(f[0]) {
            let metric = f.get(6).and_then(|m| m.parse::<u32>().ok()).unwrap_or(0);
            if best.as_ref().is_none_or(|(m, _)| metric < *m) {
                best = Some((metric, f[0].to_string()));
            }
        }
    }
    best.map(|(_, iface)| iface)
}

fn is_valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
}

/// Wireless link quality per interface from `/proc/net/wireless`.
/// The file carries no SSID, so none is ever produced here.
pub fn parse_wireless(content: &str) -> Vec<(String, f64)> {
    let mut out = Vec::new();
    for line in content.lines().take(4096) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if !is_valid_iface(iface) {
            continue;
        }
        // status link level noise ...
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        if let Ok(link) = fields[1].trim_end_matches('.').parse::<f64>() {
            if link.is_finite() && (0.0..=1000.0).contains(&link) {
                out.push((iface.to_string(), link));
            }
        }
    }
    out
}

/// Link quality (usually 0..=70, sometimes a percentage) to bars.
pub fn signal_bars(link: f64) -> u8 {
    if !link.is_finite() || link <= 0.0 {
        return 0;
    }
    let frac = if link > 70.0 {
        (link / 100.0).min(1.0)
    } else {
        link / 70.0
    };
    ((frac * 4.0).round() as i64).clamp(0, 4) as u8
}

fn is_vpn_iface(name: &str) -> bool {
    // Prefix plus a boundary (digit, '-', '_' or end): "wg0"
    // is WireGuard, "wgate0"/"tunnel9" are just names.
    ["tun", "wg", "tap", "ppp", "tailscale"].iter().any(|p| {
        name.strip_prefix(p).is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '_')
        })
    })
}

/// Combine route/wireless/operstate into a status. No default
/// route means offline, even if an interface is up.
pub fn network_status(
    route: &str,
    wireless: &str,
    operstates: &[(String, String)],
) -> NetworkStatus {
    let wifi = parse_wireless(wireless);
    let vpn_active = operstates
        .iter()
        .any(|(name, state)| is_vpn_iface(name) && matches!(state.trim(), "up" | "unknown"));
    match parse_default_route(route) {
        Some(iface)
            if operstates.iter().any(|(name, state)| {
                name == &iface && !matches!(state.trim(), "up" | "unknown")
            }) =>
        {
            // A default route via a down interface is not
            // connectivity; do not claim Ethernet/Wi-Fi.
            NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active,
            }
        }
        Some(iface) => {
            if let Some((_, link)) = wifi.iter().find(|(n, _)| *n == iface) {
                NetworkStatus {
                    kind: NetworkKind::Wifi,
                    ssid: None, // not readable from /proc; never invented
                    signal_bars: signal_bars(*link),
                    vpn_active,
                }
            } else {
                NetworkStatus {
                    kind: NetworkKind::Ethernet,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active,
                }
            }
        }
        None => NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: None,
            signal_bars: 0,
            vpn_active,
        },
    }
}

pub fn read_network() -> (NetworkStatus, String) {
    let route =
        read_bounded(Path::new("/proc/net/route"), MAX_SMALL_FILE_BYTES).unwrap_or_default();
    let wireless =
        read_bounded(Path::new("/proc/net/wireless"), MAX_SMALL_FILE_BYTES).unwrap_or_default();
    let mut operstates = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.take(128).filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_valid_iface(&name) {
                continue;
            }
            let state = read_bounded(&entry.path().join("operstate"), 4096)
                .unwrap_or_default()
                .trim()
                .to_string();
            operstates.push((name, state));
        }
    }
    let status = network_status(&route, &wireless, &operstates);
    (
        status,
        "/proc/net/route + /proc/net/wireless + /sys/class/net".into(),
    )
}

// ---------- notifications from Crabby Shell history ----------

/// History-file path, mirroring Crabby Shell's own resolution:
/// `CRABBY_NOTIFICATIONS_FILE`, else
/// `$XDG_DATA_HOME/crabby-shell/notifications.txt`, else
/// `~/.local/share/crabby-shell/notifications.txt`.
pub fn notifications_path() -> PathBuf {
    if let Ok(p) = std::env::var("CRABBY_NOTIFICATIONS_FILE") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let data = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from(".local/share"));
    data.join("crabby-shell").join("notifications.txt")
}

fn unescape_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len().min(4096));
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
        if out.len() > 8192 {
            return None;
        }
    }
    Some(out)
}

/// Parse `crabby-shell-notifications 1` history: header line,
/// then tab-separated
/// `id created urgency read resident app title body icon category actions`
/// with `\\`, `\n`, `\r`, `\t` escaping. Unread only (waiting),
/// newest first, capped, deduplicated, fields sanitised/capped.
/// Malformed rows are skipped, never guessed at.
pub fn parse_notifications(content: &str) -> Vec<LockNotification> {
    if content.len() as u64 > MAX_NOTIFICATION_BYTES {
        return Vec::new();
    }
    let mut lines = content.lines();
    if lines.next() != Some("crabby-shell-notifications 1") {
        return Vec::new();
    }
    let mut out: Vec<LockNotification> = Vec::new();
    for line in lines.take(4096) {
        if line.is_empty() || line.len() > 16384 {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 11 {
            continue;
        }
        // Strict flag fields: urgency 0..=2, read/resident
        // exactly 0/1. Garbage is malformed, not unread:
        // malformed rows are skipped, not guessed into
        // unread lock-screen content.
        if !matches!(f[2], "0" | "1" | "2")
            || !matches!(f[3], "0" | "1")
            || !matches!(f[4], "0" | "1")
        {
            continue;
        }
        let (Ok(id), Ok(created)) = (f[0].parse::<u64>(), f[1].parse::<i64>()) else {
            continue;
        };
        // Created must be a plausible unix time.
        if !(0..=253_402_300_799).contains(&created) {
            continue;
        }
        if f[3] == "1" {
            continue; // already read: not waiting on the lock screen
        }
        if out.iter().any(|n| n.id == id) {
            continue;
        }
        let (Some(app), Some(title), Some(body)) = (
            unescape_field(f[5]),
            unescape_field(f[6]),
            unescape_field(f[7]),
        ) else {
            continue;
        };
        let category = unescape_field(f[9]).unwrap_or_default().to_lowercase();
        // Sensitivity is judged on the content too, not only
        // the category an app chose: an OTP in the title is
        // sensitive whatever category it arrived under. The
        // bare "verification"/"security" terms are kept (not
        // narrowed to "... code" phrases): a category-only
        // `security` notification like "Sign-in attempt /
        // Approve on your phone" must stay sensitive.
        // Fail-closed on the lock screen.
        let haystack = format!("{category} {} {} {}", app, title, body).to_lowercase();
        let sensitive = [
            "auth",
            "otp",
            "one-time",
            "one time code",
            "password",
            "passcode",
            "verification",
            "security",
            "2fa",
            "two-factor",
        ]
        .iter()
        .any(|k| haystack.contains(k));
        out.push(LockNotification {
            id,
            app: sanitize_display_text(&app, 64),
            title: sanitize_display_text(&title, 120),
            body: sanitize_display_text(&body, 240),
            at_unix: created,
            sensitive,
        });
    }
    out.sort_by(|a, b| b.at_unix.cmp(&a.at_unix).then(b.id.cmp(&a.id)));
    out.truncate(MAX_NOTIFICATIONS);
    out
}

pub fn read_notifications() -> (Vec<LockNotification>, String) {
    let path = notifications_path();
    match read_bounded(&path, MAX_NOTIFICATION_BYTES) {
        Ok(content) => {
            let items = parse_notifications(&content);
            let label = format!("Crabby Shell history ({} unread)", items.len());
            (items, label)
        }
        Err(_) => (Vec::new(), "no Crabby Shell notification history".into()),
    }
}

// ---------- unix_chkpwd backend (opt-in) ----------

pub const UNIX_CHKPWD_PATH: &str = "/usr/sbin/unix_chkpwd";

/// Exit-code verdict. `unix_chkpwd` returns PAM codes: 0 is
/// success, 7 (`PAM_AUTH_ERR`) / 10 (`PAM_USER_UNKNOWN`) are a
/// rejected credential; anything else (including a timeout or a
/// signal, `None`) is a backend failure — fail closed with no
/// lockout penalty.
pub fn chkpwd_verdict(exit_code: Option<i32>) -> AuthOutcome {
    match exit_code {
        Some(0) => AuthOutcome::Accepted,
        Some(7) | Some(10) => AuthOutcome::Rejected,
        _ => AuthOutcome::BackendUnavailable,
    }
}

/// Verifies the current user only, via the setuid `unix_chkpwd`
/// helper: argv array (no shell), secret + NUL on stdin, bounded
/// wait, buffers wiped. A missing/unrunnable helper is
/// `BackendUnavailable`, never success.
pub struct UnixChkpwdAuthenticator {
    helper: PathBuf,
    current_user: String,
    timeout: Duration,
}

impl UnixChkpwdAuthenticator {
    pub fn new(current_user: String) -> Self {
        Self {
            helper: PathBuf::from(UNIX_CHKPWD_PATH),
            current_user,
            timeout: Duration::from_secs(10),
        }
    }
    /// Injectable helper path/timeout for tests.
    pub fn with_helper(helper: PathBuf, current_user: String, timeout: Duration) -> Self {
        Self {
            helper,
            current_user,
            timeout,
        }
    }
}

impl SecureAuthenticator for UnixChkpwdAuthenticator {
    fn verify_secure(&mut self, ctx: &AuthContext<'_>, secret: &[u8]) -> AuthOutcome {
        // The helper can only verify the invoking user; refusing
        // anyone else here keeps a switched-to account from being
        // checked against the wrong password (or penalised).
        if ctx.user_id != self.current_user
            || !self.helper.is_absolute()
            || !is_valid_username(&self.current_user)
            || secret.is_empty()
            || secret.len() > 1024
            || secret.contains(&0)
        {
            // A NUL in the secret would truncate it at the
            // helper's C-string read ("pw\0junk" verifying as
            // "pw"); an option-like username must never reach
            // the helper argv. Fail closed, no lockout penalty.
            return AuthOutcome::BackendUnavailable;
        }
        // The username reaches the helper as argv: an option-like
        // or malformed name, and an empty/NUL/control secret,
        // must never reach it (NUL would truncate the secret
        // the helper checks).
        let user_ok = !self.current_user.is_empty()
            && self.current_user.len() <= 32
            && self
                .current_user
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false)
            && self
                .current_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !user_ok
            || secret.is_empty()
            || secret.len() > 1024
            || secret.iter().any(|b| *b == 0 || b.is_ascii_control())
            || ctx.entry_len > 256
        {
            return AuthOutcome::BackendUnavailable;
        }
        let mut child = match std::process::Command::new(&self.helper)
            .arg(&self.current_user)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(_) => return AuthOutcome::BackendUnavailable,
        };
        // Write secret + NUL from a thread so a helper that never
        // reads cannot deadlock us; the copy is wiped after.
        let mut payload = secret.to_vec();
        payload.push(0);
        let mut stdin = child.stdin.take();
        let writer = std::thread::spawn(move || {
            if let Some(mut pipe) = stdin.take() {
                let _ = pipe.write_all(&payload);
                let _ = pipe.flush();
            }
            wipe_bytes(&mut payload);
        });
        let deadline = std::time::Instant::now() + self.timeout.min(Duration::from_secs(60));
        let code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break None,
            }
        };
        let _ = writer.join();
        chkpwd_verdict(code)
    }
    fn backend_label(&self) -> &'static str {
        "unix_chkpwd (current user only)"
    }
}

// ---------- MPRIS media over the session bus ----------

fn dict_get<'a>(items: &'a [Value], key: &str) -> Option<&'a Value> {
    for item in items.iter().take(128) {
        if let Value::DictEntry(k, v) = item {
            if let Value::String(name) = k.as_ref() {
                if name == key {
                    return Some(match v.as_ref() {
                        Value::Variant { value, .. } => value.as_ref(),
                        other => other,
                    });
                }
            }
        }
    }
    None
}

fn as_str(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) => Some(sanitize_display_text(s, 160)),
        _ => None,
    }
}
fn as_bool(v: Option<&Value>) -> Option<bool> {
    match v {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}
fn as_i64(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int64(n)) => Some(*n),
        Some(Value::UInt64(n)) => i64::try_from(*n).ok(),
        Some(Value::Int32(n)) => Some(*n as i64),
        Some(Value::UInt32(n)) => Some(*n as i64),
        _ => None,
    }
}

/// Extract a media session from an MPRIS `GetAll(Player)` reply
/// body. Missing metadata stays empty/`None`; nothing is filled
/// in from sample data.
pub fn extract_mpris(props_reply: &[Value], identity: Option<&str>) -> Option<MediaSession> {
    let items = match props_reply.first() {
        Some(Value::Array { items, .. }) => items,
        _ => return None,
    };
    // Missing/invalid status is not a session at all; never
    // fabricate "Stopped" for a player we could not read.
    let state = match as_str(dict_get(items, "PlaybackStatus")).as_deref() {
        Some("Playing") => PlaybackState::Playing,
        Some("Paused") => PlaybackState::Paused,
        Some("Stopped") => PlaybackState::Stopped,
        _ => return None,
    };
    let metadata = match dict_get(items, "Metadata") {
        Some(Value::Array { items, .. }) => items.as_slice(),
        _ => &[],
    };
    let title = as_str(dict_get(metadata, "xesam:title"))
        .filter(|t| !t.is_empty())
        .or_else(|| identity.map(|i| sanitize_display_text(i, 80)))
        .unwrap_or_else(|| "Unknown title".into());
    let artist = match dict_get(metadata, "xesam:artist") {
        Some(Value::Array { items, .. }) => items
            .iter()
            .take(16)
            .filter_map(|v| as_str(Some(v)))
            .filter(|a| !a.is_empty())
            .take(4)
            .collect::<Vec<_>>()
            .join(", "),
        other => as_str(other).unwrap_or_default(),
    };
    let album = as_str(dict_get(metadata, "xesam:album")).unwrap_or_default();
    let duration_secs = as_i64(dict_get(metadata, "mpris:length"))
        .map(|us| (us / 1_000_000).clamp(0, 7 * 24 * 3600))
        .unwrap_or(0);
    let position_secs = as_i64(dict_get(items, "Position"))
        .map(|us| {
            let secs = (us / 1_000_000).clamp(0, 7 * 24 * 3600);
            // Clamp to a known duration only; a missing
            // duration must not zero a real position.
            if duration_secs > 0 {
                secs.min(duration_secs)
            } else {
                secs
            }
        })
        .unwrap_or(0);
    let volume = match dict_get(items, "Volume") {
        Some(Value::Double(v)) if v.is_finite() => Some((v.clamp(0.0, 1.0) * 100.0).round() as u8),
        _ => None,
    };
    // Capabilities are granted only when advertised, and
    // CanControl=false disables transport entirely.
    let can_control = as_bool(dict_get(items, "CanControl")).unwrap_or(true);
    let cap = |key: &str| can_control && as_bool(dict_get(items, key)).unwrap_or(false);
    Some(MediaSession {
        title,
        artist,
        album,
        state,
        position_secs,
        duration_secs,
        volume,
        // Missing capability is not ready: `cap` defaults
        // false and also honours CanControl=false.
        can_next: cap("CanGoNext"),
        can_previous: cap("CanGoPrevious"),
        can_play_pause: cap("CanPlay") || cap("CanPause"),
    })
}

pub struct MprisPlayer {
    pub bus_name: String,
    pub session: MediaSession,
}

/// Find the best MPRIS player (playing first, then paused) and
/// read its properties. `Ok(None)` = no player on the bus.
pub fn mpris_refresh(conn: &mut Connection) -> Result<Option<MprisPlayer>, String> {
    let names = conn
        .call_timeout(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "ListNames",
            &[],
            DBUS_TIMEOUT,
        )
        .map_err(|e| clean_error(&e))?;
    let mut players: Vec<String> = Vec::new();
    if let Some(Value::Array { items, .. }) = names.first() {
        for item in items.iter().take(512) {
            if let Value::String(name) = item {
                if valid_mpris_bus_name(name) && !players.contains(name) {
                    players.push(name.clone());
                }
            }
        }
    }
    players.sort();
    players.truncate(16);
    let mut best: Option<MprisPlayer> = None;
    for name in players {
        let props = conn.call_timeout(
            Some(&name),
            "/org/mpris/MediaPlayer2",
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &[Value::String("org.mpris.MediaPlayer2.Player".into())],
            DBUS_TIMEOUT,
        );
        let Ok(props) = props else { continue };
        let identity = conn
            .call_timeout(
                Some(&name),
                "/org/mpris/MediaPlayer2",
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &[
                    Value::String("org.mpris.MediaPlayer2".into()),
                    Value::String("Identity".into()),
                ],
                DBUS_TIMEOUT,
            )
            .ok()
            .and_then(|v| match v.first() {
                Some(Value::Variant { value, .. }) => as_str(Some(value)),
                other => as_str(other),
            });
        let Some(session) = extract_mpris(&props, identity.as_deref()) else {
            continue;
        };
        let rank = |s: PlaybackState| match s {
            PlaybackState::Playing => 0,
            PlaybackState::Paused => 1,
            PlaybackState::Stopped => 2,
        };
        if best
            .as_ref()
            .map(|b| rank(session.state) < rank(b.session.state))
            .unwrap_or(true)
        {
            best = Some(MprisPlayer {
                bus_name: name,
                session,
            });
        }
    }
    Ok(best)
}

fn valid_mpris_bus_name(name: &str) -> bool {
    name.len() <= 255
        && name.starts_with("org.mpris.MediaPlayer2.")
        && name["org.mpris.MediaPlayer2.".len()..]
            .split('.')
            .all(|el| {
                !el.is_empty()
                    && (el.as_bytes()[0].is_ascii_alphabetic() || el.as_bytes()[0] == b'_')
                    && el
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            })
}

/// Drive a player: `PlayPause` / `Next` / `Previous`.
pub fn mpris_control(conn: &mut Connection, bus_name: &str, method: &str) -> Result<(), String> {
    if !matches!(method, "PlayPause" | "Next" | "Previous") || !valid_mpris_bus_name(bus_name) {
        return Err("refused: not an MPRIS transport method".into());
    }
    conn.call_timeout(
        Some(bus_name),
        "/org/mpris/MediaPlayer2",
        Some("org.mpris.MediaPlayer2.Player"),
        method,
        &[],
        DBUS_TIMEOUT,
    )
    .map(|_| ())
    .map_err(|e| clean_error(&e))
}

/// Set player volume (0..=100) via the `Volume` property.
pub fn mpris_set_volume(conn: &mut Connection, bus_name: &str, percent: u8) -> Result<(), String> {
    if !valid_mpris_bus_name(bus_name) {
        return Err("refused: not an MPRIS player".into());
    }
    let value = Value::variant(Value::Double(percent.min(100) as f64 / 100.0))
        .map_err(|e| clean_error(&e))?;
    conn.call_timeout(
        Some(bus_name),
        "/org/mpris/MediaPlayer2",
        Some("org.freedesktop.DBus.Properties"),
        "Set",
        &[
            Value::String("org.mpris.MediaPlayer2.Player".into()),
            Value::String("Volume".into()),
            value,
        ],
        DBUS_TIMEOUT,
    )
    .map(|_| ())
    .map_err(|e| clean_error(&e))
}

pub fn session_bus() -> Result<Connection, String> {
    let addresses = session_bus_addresses().map_err(|e| clean_error(&e))?;
    Connection::connect_any(&addresses).map_err(|e| clean_error(&e))
}

// ---------- logind lock request (request-only) ----------

pub fn system_bus() -> Result<Connection, String> {
    // Fixed address: honoring DBUS_SYSTEM_BUS_ADDRESS would let
    // the lock-screen environment point logind calls at a fake
    // bus.
    let address = "unix:path=/run/dbus/system_bus_socket".to_string();
    let addresses = parse_bus_addresses(&address).map_err(|e| clean_error(&e))?;
    Connection::connect_any(&addresses).map_err(|e| clean_error(&e))
}

/// Ask logind to lock this session (`Session.Lock()`), falling
/// back to `Manager.LockSessions()`. This is a *request*: the OS
/// owns the real lock surface, so the result is reported as a
/// request outcome and never as "session locked by Crabby".
pub fn request_system_lock() -> Result<String, String> {
    let mut conn = system_bus()?;
    let pid = std::process::id();
    let session_path = conn
        .call_timeout(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "GetSessionByPID",
            &[Value::UInt32(pid)],
            DBUS_TIMEOUT,
        )
        .ok()
        .and_then(|v| match v.first() {
            Some(Value::ObjectPath(p))
                if p.strip_prefix("/org/freedesktop/login1/session/")
                    .is_some_and(|rest| {
                        !rest.is_empty()
                            && !rest.contains('/')
                            && rest.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    }) =>
            {
                Some(p.clone())
            }
            _ => None,
        });
    if let Some(path) = session_path {
        conn.call_timeout(
            Some("org.freedesktop.login1"),
            &path,
            Some("org.freedesktop.login1.Session"),
            "Lock",
            &[],
            DBUS_TIMEOUT,
        )
        .map_err(|e| format!("logind refused the lock request: {}", clean_error(&e)))?;
        return Ok("Lock requested from the system (logind Session.Lock). \
             The system owns the lock surface; this window did not lock the session."
            .into());
    }
    conn.call_timeout(
        Some("org.freedesktop.login1"),
        "/org/freedesktop/login1",
        Some("org.freedesktop.login1.Manager"),
        "LockSessions",
        &[],
        DBUS_TIMEOUT,
    )
    .map_err(|e| format!("logind refused the lock request: {}", clean_error(&e)))?;
    Ok(
        "Lock requested from the system for all sessions (logind LockSessions). \
         The system owns the lock surface; this window did not lock the session."
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CredentialKind;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
roshan:x:1000:1000:Roshan Kumar Singh,,,:/home/roshan:/bin/bash
family:x:1001:1001:Family:/home/family:/usr/bin/fish
svc:x:1002:1002:Service:/srv/svc:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
edge:x:59999:59999:Edge:/home/edge:/bin/zsh
over:x:60000:60000:Over:/home/over:/bin/bash
bad name:x:1003:1003:Bad:/home/bad:/bin/bash
roshan:x:1000:1000:Dup:/home/roshan:/bin/bash
";

    #[test]
    fn passwd_users_filtered_capped_and_current_first() {
        let users = parse_passwd_users(PASSWD, Some(1001));
        let ids: Vec<&str> = users.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(ids, ["family", "roshan", "edge"]);
        assert!(users[0].signed_in);
        assert_eq!(users[0].session_hint, "Current user");
        assert!(users.iter().all(|u| !u.sample));
        assert!(!format!("{users:?}").contains("/home/"));
        assert_eq!(username_for_uid(PASSWD, 1000).as_deref(), Some("roshan"));
        assert_eq!(username_for_uid(PASSWD, 4242), None);
    }

    #[test]
    fn battery_states_and_time_estimates() {
        assert_eq!(parse_battery_state("Charging"), BatteryState::Charging);
        assert_eq!(
            parse_battery_state("Not charging"),
            BatteryState::NotCharging
        );
        assert_eq!(parse_battery_state("garbage"), BatteryState::Unknown);
        // 30 Wh left at 10 W discharging = 180 min.
        assert_eq!(
            battery_minutes(
                BatteryState::Discharging,
                Some(30_000_000),
                Some(50_000_000),
                Some(10_000_000),
                None,
                None,
                None
            ),
            Some(180)
        );
        // Charge counters: 2 Ah to full at 1 A = 120 min.
        assert_eq!(
            battery_minutes(
                BatteryState::Charging,
                None,
                None,
                None,
                Some(3_000_000),
                Some(5_000_000),
                Some(1_000_000)
            ),
            Some(120)
        );
        // Zero rate / full state: no invented estimate.
        assert_eq!(
            battery_minutes(
                BatteryState::Discharging,
                Some(1),
                Some(2),
                Some(0),
                None,
                None,
                None
            ),
            None
        );
        assert_eq!(
            battery_minutes(
                BatteryState::Full,
                Some(2),
                Some(2),
                Some(1),
                None,
                None,
                None
            ),
            None
        );
    }

    #[test]
    fn battery_from_sysfs_tree_and_absent_is_honest() {
        let root = std::env::temp_dir().join(format!("crabby-lock-batt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bat = root.join("BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        for (name, value) in [
            ("type", "Battery"),
            ("present", "1"),
            ("status", "Discharging"),
            ("capacity", "64"),
            ("energy_now", "32000000"),
            ("energy_full", "50000000"),
            ("power_now", "16000000"),
        ] {
            std::fs::write(bat.join(name), value).unwrap();
        }
        let ac = root.join("AC");
        std::fs::create_dir_all(&ac).unwrap();
        std::fs::write(ac.join("type"), "Mains").unwrap();
        let (status, label) = read_battery_from(&root);
        assert_eq!(status.percent, Some(64));
        assert_eq!(status.minutes_remaining, Some(120));
        assert!(label.contains("BAT0"), "{label}");
        // Absent: no percentage, honest label.
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let (status, _) = read_battery_from(&empty);
        assert_eq!(status, BatteryStatus::no_battery());
        assert_eq!(status.percent, None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn network_route_wireless_and_vpn() {
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n";
        let wireless = "Inter-| sta-|   Quality        |   Discarded packets\n\
                         face | tus | link level noise |  nwid  crypt   frag\n\
                         wlan0: 0000   49.  -61.  -256        0      0      0\n";
        let oper = vec![
            ("wlan0".to_string(), "up".to_string()),
            ("wg0".to_string(), "unknown".to_string()),
        ];
        let net = network_status(route, wireless, &oper);
        assert_eq!(net.kind, NetworkKind::Wifi);
        assert_eq!(net.ssid, None, "SSID is never invented");
        assert_eq!(net.signal_bars, 3);
        assert!(net.vpn_active);
        // Ethernet default route.
        let route_eth = "Iface Destination Gateway Flags\neth0 00000000 0101A8C0 0003\n";
        let net = network_status(route_eth, "", &[("eth0".into(), "up".into())]);
        assert_eq!(net.kind, NetworkKind::Ethernet);
        assert!(!net.vpn_active);
        // No default route: offline even with an interface up.
        let net = network_status(
            "Iface Destination Gateway Flags\neth0 0001A8C0 00000000 0001\n",
            "",
            &[("eth0".into(), "up".into())],
        );
        assert_eq!(net.kind, NetworkKind::Offline);
        assert_eq!(signal_bars(0.0), 0);
        assert_eq!(signal_bars(70.0), 4);
        assert_eq!(signal_bars(85.0), 3);
    }

    #[test]
    fn notifications_history_parse_hostile_safe() {
        let text = "crabby-shell-notifications 1\n\
            3\t300\t1\t0\t0\tMail\tHello\\tthere\tBody \\\\ text\t\t\t\n\
            2\t200\t1\t1\t0\tMail\tAlready read\tsecret\t\t\t\n\
            1\t100\t2\t0\t0\tAuth\tCode\t123456\t\tauth.otp\t\n\
            bogus row\n\
            3\t400\t1\t0\t0\tMail\tDuplicate id\tbody\t\t\t\n";
        let items = parse_notifications(text);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, 3);
        assert_eq!(items[0].title, "Hello there");
        assert!(!items[0].sensitive);
        assert!(items[1].sensitive, "auth category marks sensitive");
        assert!(parse_notifications("nope\n").is_empty());
        assert!(parse_notifications("").is_empty());
    }

    fn ctx(user: &str) -> AuthContext<'_> {
        AuthContext {
            user_id: user,
            session_id: None,
            kind: CredentialKind::Password,
            entry_len: 4,
        }
    }

    #[test]
    fn chkpwd_verdict_mapping() {
        assert_eq!(chkpwd_verdict(Some(0)), AuthOutcome::Accepted);
        assert_eq!(chkpwd_verdict(Some(7)), AuthOutcome::Rejected);
        assert_eq!(chkpwd_verdict(Some(10)), AuthOutcome::Rejected);
        assert_eq!(chkpwd_verdict(Some(1)), AuthOutcome::BackendUnavailable);
        assert_eq!(chkpwd_verdict(None), AuthOutcome::BackendUnavailable);
    }

    #[cfg(unix)]
    #[test]
    fn chkpwd_fake_helper_accept_reject_missing_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-lock-chkpwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let helper = dir.join("unix_chkpwd");
        // Accepts only the exact secret+NUL on stdin for argv user.
        std::fs::write(
            &helper,
            "#!/bin/sh\n[ \"$1\" = \"roshan\" ] || exit 10\n\
             data=$(dd bs=1 count=5 2>/dev/null | od -An -tx1 | tr -d ' \\n')\n\
             [ \"$data\" = \"7061737300\" ] && exit 0\nexit 7\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            helper.clone(),
            "roshan".into(),
            Duration::from_secs(5),
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b"pass"),
            AuthOutcome::Accepted
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b"nope"),
            AuthOutcome::Rejected
        );
        // Another user is refused before the helper runs.
        assert_eq!(
            auth.verify_secure(&ctx("family"), b"pass"),
            AuthOutcome::BackendUnavailable
        );
        // Missing helper fails closed.
        let mut missing = UnixChkpwdAuthenticator::with_helper(
            dir.join("no-such-helper"),
            "roshan".into(),
            Duration::from_secs(1),
        );
        assert_eq!(
            missing.verify_secure(&ctx("roshan"), b"pass"),
            AuthOutcome::BackendUnavailable
        );
        // A hanging helper times out as unavailable.
        std::fs::write(&helper, "#!/bin/sh\nsleep 5\n").unwrap();
        let mut slow = UnixChkpwdAuthenticator::with_helper(
            helper,
            "roshan".into(),
            Duration::from_millis(200),
        );
        assert_eq!(
            slow.verify_secure(&ctx("roshan"), b"pass"),
            AuthOutcome::BackendUnavailable
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn dict(pairs: Vec<(&str, Value)>) -> Value {
        Value::Array {
            element: "{sv}".into(),
            items: pairs
                .into_iter()
                .map(|(k, v)| {
                    Value::DictEntry(
                        Box::new(Value::String(k.into())),
                        Box::new(Value::variant(v).unwrap()),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn mpris_extraction_from_getall() {
        let metadata = dict(vec![
            ("xesam:title", Value::String("Song".into())),
            (
                "xesam:artist",
                Value::Array {
                    element: "s".into(),
                    items: vec![Value::String("A".into()), Value::String("B".into())],
                },
            ),
            ("xesam:album", Value::String("Album".into())),
            ("mpris:length", Value::Int64(214_000_000)),
        ]);
        let props = vec![dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("Metadata", metadata),
            ("Position", Value::Int64(84_000_000)),
            ("Volume", Value::Double(0.6)),
            ("CanGoNext", Value::Bool(true)),
            ("CanGoPrevious", Value::Bool(false)),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert_eq!(m.title, "Song");
        assert_eq!(m.artist, "A, B");
        assert_eq!(m.duration_secs, 214);
        assert_eq!(m.position_secs, 84);
        assert_eq!(m.volume, Some(60));
        assert!(m.can_next && !m.can_previous && m.can_play_pause);
        // No Volume property: volume stays unknown, never invented.
        let props = vec![dict(vec![(
            "PlaybackStatus",
            Value::String("Paused".into()),
        )])];
        let m = extract_mpris(&props, Some("VLC")).unwrap();
        assert_eq!(m.volume, None);
        assert_eq!(m.title, "VLC");
        assert_eq!(m.state, PlaybackState::Paused);
        assert!(extract_mpris(&[], None).is_none());
    }

    #[test]
    fn proof5_notifications_reject_garbage_read_flag_and_extra_fields() {
        let row = |read: &str, extra: &str| {
            format!(
            "crabby-shell-notifications 1\n1\t1000\t1\t{read}\t0\tMail\tTitle\tBody\t\t\t{extra}\n"
        )
        };
        assert_eq!(parse_notifications(&row("0", "")).len(), 1);
        assert!(parse_notifications(&row("garbage", "")).is_empty());
        assert!(parse_notifications(&row("2", "")).is_empty());
        assert!(
            parse_notifications(&row("0", "\textra")).is_empty(),
            "extra field"
        );
    }

    #[test]
    fn proof5_battery_minutes_never_wraps_and_down_iface_is_offline() {
        // remaining*60/rate chosen so the i128 quotient wraps i64 to 60.
        let mins = battery_minutes(
            BatteryState::Discharging,
            Some(i64::MAX / 2),
            Some(i64::MAX / 2),
            Some(1),
            None,
            None,
            None,
        );
        assert_eq!(mins, None);
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        let status = network_status(route, "", &[("eth0".into(), "down".into())]);
        assert_eq!(
            status.kind,
            NetworkKind::Offline,
            "default route on down iface"
        );
    }

    #[test]
    fn proof5_chkpwd_refuses_option_user_and_nul_secret() {
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            std::path::PathBuf::from("/bin/true"),
            "--help".into(),
            Duration::from_secs(1),
        );
        assert_eq!(
            auth.verify_secure(&ctx("--help"), b"secret"),
            AuthOutcome::BackendUnavailable
        );
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            std::path::PathBuf::from("/bin/true"),
            "roshan".into(),
            Duration::from_secs(1),
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b"sec\0ret"),
            AuthOutcome::BackendUnavailable
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b""),
            AuthOutcome::BackendUnavailable
        );
    }

    #[test]
    fn proof5_mpris_missing_can_play_pause_is_not_ready() {
        let props = vec![dict(vec![(
            "PlaybackStatus",
            Value::String("Paused".into()),
        )])];
        let m = extract_mpris(&props, Some("VLC")).unwrap();
        assert!(
            !m.can_play_pause,
            "missing CanPlay/CanPause must not claim ready"
        );
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn battery_minutes_huge_counters_do_not_wrap() {
        // remaining*60/rate far beyond i64: casting i128 -> i64
        // before the range check wraps into a plausible value.
        for (now, full, rate) in [
            (i64::MAX / 2, i64::MAX / 2, 1),
            (i64::MAX, i64::MAX, 3),
            (4_000_000_000_000_000_000, 4_000_000_000_000_000_000, 7),
        ] {
            assert_eq!(
                battery_minutes(
                    BatteryState::Discharging,
                    Some(now),
                    Some(full),
                    Some(rate),
                    None,
                    None,
                    None,
                ),
                None,
                "now {now} full {full} rate {rate}"
            );
        }
        // Sane values still estimate.
        assert_eq!(
            battery_minutes(
                BatteryState::Discharging,
                Some(30_000_000),
                Some(60_000_000),
                Some(10_000_000),
                None,
                None,
                None,
            ),
            Some(180)
        );
    }

    #[test]
    fn notifications_sensitive_content_detected() {
        let content = "crabby-shell-notifications 1\n\
            1\t1700000000\t1\t0\t0\tMessages\tYour OTP is 123456\tDo not share\t\tchat\t\n\
            2\t1700000001\t1\t0\t0\tBank\tPassword reset\tUse code 998877\t\tchat\t\n\
            3\t1700000002\t1\t0\t0\tMail\tLunch tomorrow?\tSee you at noon\t\tchat\t\n";
        let items = parse_notifications(content);
        assert_eq!(items.len(), 3);
        let by_id = |id: u64| items.iter().find(|n| n.id == id).unwrap();
        assert!(by_id(1).sensitive, "OTP in title must be sensitive");
        assert!(by_id(2).sensitive, "password in title must be sensitive");
        assert!(!by_id(3).sensitive);
    }

    #[test]
    fn notifications_category_only_security_verification_sensitive() {
        // Regression: bare category terms must mark sensitive
        // even when title/body contain no "... code" phrase.
        let content = "crabby-shell-notifications 1\n\
            1\t1700000000\t1\t0\t0\tAccounts\tSign-in attempt\tApprove on your phone\t\tsecurity\t\n\
            2\t1700000001\t1\t0\t0\tAccounts\tConfirm it is you\tTap to continue\t\tverification\t\n\
            3\t1700000002\t1\t0\t0\tMail\tLunch tomorrow?\tSee you at noon\t\tchat\t\n";
        let items = parse_notifications(content);
        assert_eq!(items.len(), 3);
        let by_id = |id: u64| items.iter().find(|n| n.id == id).unwrap();
        assert!(by_id(1).sensitive, "security category alone is sensitive");
        assert!(
            by_id(2).sensitive,
            "verification category alone is sensitive"
        );
        assert!(!by_id(3).sensitive);
    }

    #[test]
    fn notifications_malformed_fields_skipped() {
        // read flag must be exactly 0/1, urgency/resident sane,
        // exactly 11 fields, created not absurd.
        let content = "crabby-shell-notifications 1\n\
            1\t1700000000\t1\t2\t0\tApp\tTitle\tBody\t\tchat\t\n\
            2\t1700000000\t9\t0\t0\tApp\tTitle\tBody\t\tchat\t\n\
            3\t-5\t1\t0\t0\tApp\tTitle\tBody\t\tchat\t\n\
            4\t1700000000\t1\t0\t0\tApp\tTitle\tBody\t\tchat\t\textra\n\
            5\t1700000000\t1\t0\t0\tApp\tGood\tBody\t\tchat\t\n";
        let items = parse_notifications(content);
        assert_eq!(
            items.iter().map(|n| n.id).collect::<Vec<_>>(),
            vec![5],
            "only the well-formed row survives: {items:?}"
        );
    }

    #[test]
    fn passwd_duplicate_uid_not_both_current() {
        let content = "\
alice:x:1000:1000:Alice:/home/alice:/bin/bash
mallory:x:1000:1000:Alice:/home/mallory:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
";
        let users = parse_passwd_users(content, Some(1000));
        assert_eq!(users.iter().filter(|u| u.signed_in).count(), 1);
        assert_eq!(users.len(), 2, "duplicate uid rows: {users:?}");
        assert_eq!(users[0].id, "alice");
    }

    #[test]
    fn mpris_extract_invalid_status_and_capabilities() {
        // No/invalid PlaybackStatus: no session, not "Stopped".
        let props = vec![dict_for_test(vec![(
            "Metadata",
            Value::dict(
                "s",
                "v",
                vec![(
                    Value::String("xesam:title".into()),
                    Value::variant(Value::String("Song".into())).unwrap(),
                )],
            ),
        )])];
        assert!(extract_mpris(&props, Some("Player")).is_none());
        let props = vec![dict_for_test(vec![(
            "PlaybackStatus",
            Value::String("Exploding".into()),
        )])];
        assert!(extract_mpris(&props, Some("Player")).is_none());
        // Missing CanPlay/CanPause must not default to allowed.
        let props = vec![dict_for_test(vec![
            ("PlaybackStatus", Value::String("Paused".into())),
            (
                "Metadata",
                Value::dict(
                    "s",
                    "v",
                    vec![(
                        Value::String("xesam:title".into()),
                        Value::variant(Value::String("Song".into())).unwrap(),
                    )],
                ),
            ),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert!(!m.can_play_pause, "capability granted by default");
        // CanControl=false disables transport even if Can* say yes.
        let props = vec![dict_for_test(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanControl", Value::Bool(false)),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
            ("CanGoPrevious", Value::Bool(true)),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert!(!m.can_play_pause && !m.can_next && !m.can_previous);
    }

    fn dict_for_test(pairs: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            pairs
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    #[test]
    fn mpris_position_without_duration_not_zeroed() {
        let props = vec![dict_for_test(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("Position", Value::Int64(84_000_000)),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert_eq!(m.position_secs, 84, "position clamped to missing duration");
        assert_eq!(m.duration_secs, 0);
    }

    #[test]
    fn network_vpn_and_route_metric() {
        // "wgate0" is not WireGuard; "wg0" is.
        let status = network_status(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n",
            "",
            &[
                ("wgate0".into(), "up".into()),
                ("tunnel9".into(), "up".into()),
            ],
        );
        assert!(!status.vpn_active, "prefix lookalikes counted as VPN");
        let status = network_status(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n",
            "",
            &[("wg0".into(), "up".into())],
        );
        assert!(status.vpn_active);
        // Lowest metric default route wins, not the first line.
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
            eth0 00000000 0101A8C0 0003 0 0 600 00000000 0 0 0\n\
            wlan0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        assert_eq!(parse_default_route(route).as_deref(), Some("wlan0"));
    }

    #[test]
    fn chkpwd_rejects_nul_secret_and_bad_user() {
        // A secret containing NUL would be truncated by the
        // helper's C-string read: "pw\0junk" must not verify as
        // "pw". Fail closed without invoking the helper.
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            PathBuf::from("/bin/true"),
            "alice".into(),
            Duration::from_secs(1),
        );
        let ctx = AuthContext {
            user_id: "alice",
            session_id: None,
            kind: crate::model::CredentialKind::Password,
            entry_len: 4,
        };
        assert_eq!(
            auth.verify_secure(&ctx, b"pw\0junk"),
            AuthOutcome::BackendUnavailable
        );
        assert_eq!(
            auth.verify_secure(&ctx, b""),
            AuthOutcome::BackendUnavailable
        );
        // Option-like username must never reach the helper argv.
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            PathBuf::from("/bin/true"),
            "--help".into(),
            Duration::from_secs(1),
        );
        let ctx = AuthContext {
            user_id: "--help",
            session_id: None,
            kind: crate::model::CredentialKind::Password,
            entry_len: 4,
        };
        assert_eq!(
            auth.verify_secure(&ctx, b"pw"),
            AuthOutcome::BackendUnavailable
        );
    }

    #[test]
    fn seeded_lock_parsers_invariants() {
        let mut s = 0x5eed_10ccu64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..2000 {
            let r = next();
            let now = (r % 4_000_000_000) as i64;
            let full = ((r >> 16) % 4_000_000_000) as i64;
            let rate = ((r >> 32) % 1_000_000) as i64;
            if let Some(mins) = battery_minutes(
                if r % 2 == 0 {
                    BatteryState::Charging
                } else {
                    BatteryState::Discharging
                },
                Some(now),
                Some(full),
                Some(rate),
                None,
                None,
                None,
            ) {
                assert!((0..=7 * 24 * 60).contains(&mins));
            }
            let bars = signal_bars((r % 2000) as f64 - 500.0);
            assert!(bars <= 4);
            let content = format!(
                "crabby-shell-notifications 1\n{}\t{}\t{}\t{}\t0\tApp{}\tTitle {}\tBody\t\tcat{}\t\n",
                r % 100,
                1_700_000_000 + (r % 100_000) as i64,
                r % 4,
                r % 2,
                r % 10,
                r % 10,
                r % 10,
            );
            let items = parse_notifications(&content);
            assert!(items.len() <= 20);
            for n in &items {
                assert!(n.title.chars().count() <= 120);
                assert!(n.at_unix >= 0);
            }
        }
    }
}
