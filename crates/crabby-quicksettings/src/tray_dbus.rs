//! StatusNotifierItem watcher/host transport over the session
//! bus (platform D-Bus client, pure Rust, no new dependencies).
//!
//! Two roles, decided at connect time:
//! - **Watcher owner**: `org.kde.StatusNotifierWatcher` was free,
//!   so this process owns it and serves
//!   `RegisterStatusNotifierItem` / `RegisterStatusNotifierHost`,
//!   the `RegisteredStatusNotifierItems` /
//!   `IsStatusNotifierHostRegistered` / `ProtocolVersion`
//!   properties, and the registered/unregistered/host signals.
//!   Apps registering with us are fetched (properties + dbusmenu
//!   layout) and shown; owner-vanished cleanup uses
//!   `NameOwnerChanged`.
//! - **Host client**: another watcher (KDE/GNOME extension/…)
//!   already owns the name. We register as a host, read the
//!   registered items, subscribe to its signals, and fetch each
//!   item the same way.
//!
//! Either way the registry only ever contains items actually
//! read from the bus; every app-supplied string passes through
//! [`TrayItem::validate_and_sanitize`], counts are capped, and
//! calls are timeout-bounded. Activate / SecondaryActivate /
//! ContextMenu / Scroll and dbusmenu `clicked` events are sent
//! for real and their errors reported, never simulated.
//!
//! Honest limits: `IconPixmap` rendering is not decoded (the
//! themed `IconName` drives the glyph; an item with only a
//! pixmap shows the generic glyph and its title/tooltip), and
//! dbusmenu submenus are flattened with indentation rather than
//! nested flyouts. XEmbed legacy tray icons are out of scope.

use std::time::Duration;

use platform::dbus::{Message, MessageType, Value};
use platform::dbus_client::{session_bus_addresses, Connection};

use crate::tray::{
    TrayCategory, TrayItem, TrayMenuEntry, TrayRegistry, TrayStatus, ITEM_INTERFACE,
    MAX_MENU_ITEMS, MENU_INTERFACE, WATCHER_PATH, WATCHER_SERVICE,
};

const PROPS: &str = "org.freedesktop.DBus.Properties";
const DBUS: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
/// Registered-item strings / property dicts from a hostile app
/// or watcher are capped before any allocation-heavy work.
const MAX_REGISTERED: usize = 512;
const MAX_PROPS: usize = 128;
const MAX_MENU_DEPTH: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayRole {
    /// We own org.kde.StatusNotifierWatcher.
    Watcher,
    /// Another process owns the watcher; we are a host.
    Host,
}

impl TrayRole {
    pub fn label(self) -> &'static str {
        match self {
            TrayRole::Watcher => "watcher (Crabby owns org.kde.StatusNotifierWatcher)",
            TrayRole::Host => "host (registered with the existing watcher)",
        }
    }
}

/// A D-Bus well-known or unique bus name: dot-separated
/// elements of [A-Za-z0-9_-], no element starting with a digit
/// (unique names are `:N.N`), bounded length.
pub fn valid_bus_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if let Some(unique) = name.strip_prefix(':') {
        let mut parts = unique.split('.');
        return matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), None)
                if !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().all(|c| c.is_ascii_digit())
                    && b.bytes().all(|c| c.is_ascii_digit())
        );
    }
    name.contains('.')
        && name.split('.').all(|el| {
            !el.is_empty()
                && (el.as_bytes()[0].is_ascii_alphabetic() || el.as_bytes()[0] == b'_')
                && el
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        })
}

/// A D-Bus object path: `/`-separated elements of [A-Za-z0-9_],
/// no empty elements, no trailing slash (root `/` alone is not
/// an item/menu path here).
pub fn valid_object_path(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 255
        && path.starts_with('/')
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|el| !el.is_empty() && el.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

/// Split a RegisteredStatusNotifierItems entry
/// (`service/path`, service may itself contain no `/`) into
/// (service, path). A bare service means the default path.
pub fn parse_registered(entry: &str) -> Option<(String, String)> {
    let entry = entry.trim();
    if entry.is_empty() || entry.len() > 512 || entry.chars().any(|c| c.is_control()) {
        return None;
    }
    let (service, path) = match entry.find('/') {
        Some(i) if i > 0 => (&entry[..i], &entry[i..]),
        None => (entry, "/StatusNotifierItem"),
        _ => return None,
    };
    if valid_bus_name(service) && valid_object_path(path) {
        Some((service.to_string(), path.to_string()))
    } else {
        None
    }
}

fn as_str(v: &Value) -> Option<&str> {
    // Iterative with a depth cap: a hostile peer can nest
    // variants arbitrarily deep in a hand-built Value tree.
    let mut cur = v;
    for _ in 0..8 {
        match cur {
            Value::String(s) | Value::ObjectPath(s) => return Some(s),
            Value::Variant { value, .. } => cur = value,
            _ => return None,
        }
    }
    None
}

/// Clone a property value with hard bounds on string bytes,
/// array/struct/dict width and nesting depth, so a hostile
/// item's `IconPixmap` (or megabyte title) is never cloned
/// verbatim into the registry path. Oversized leaves become
/// `Bool(false)`, which every consumer already treats as
/// "not a usable value".
fn bounded_clone(v: &Value, depth: u8) -> Value {
    const MAX_STR: usize = 4096;
    const MAX_ITEMS: usize = 64;
    if depth > 6 {
        return Value::Bool(false);
    }
    match v {
        Value::String(s) | Value::ObjectPath(s) if s.len() > MAX_STR => {
            Value::String(s.chars().take(MAX_STR).collect())
        }
        Value::Variant { signature, value } => Value::Variant {
            signature: signature.clone(),
            value: Box::new(bounded_clone(value, depth + 1)),
        },
        Value::Array { element, items } => Value::Array {
            element: element.clone(),
            items: items
                .iter()
                .take(MAX_ITEMS)
                .map(|i| bounded_clone(i, depth + 1))
                .collect(),
        },
        Value::Struct(fields) => Value::Struct(
            fields
                .iter()
                .take(MAX_ITEMS)
                .map(|i| bounded_clone(i, depth + 1))
                .collect(),
        ),
        Value::DictEntry(k, val) => Value::DictEntry(
            Box::new(bounded_clone(k, depth + 1)),
            Box::new(bounded_clone(val, depth + 1)),
        ),
        other => other.clone(),
    }
}

/// Flatten an `a{sv}` property dict into (key, value) pairs.
pub fn prop_pairs(v: &Value) -> Vec<(String, Value)> {
    let mut cur = v;
    for _ in 0..8 {
        match cur {
            Value::Variant { value, .. } => cur = value,
            _ => break,
        }
    }
    let items = match cur {
        Value::Array { items, .. } => items,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for item in items.iter().take(MAX_PROPS) {
        if let Value::DictEntry(k, val) = item {
            if let Some(key) = as_str(k) {
                if key.len() > 128 || out.iter().any(|(k, _)| k == key) {
                    continue;
                }
                let inner = match &**val {
                    Value::Variant { value, .. } => bounded_clone(value, 0),
                    other => bounded_clone(other, 0),
                };
                out.push((key.to_string(), inner));
            }
        }
    }
    out
}

fn prop<'a>(props: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    props.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Build a (not yet sanitized) TrayItem from SNI properties.
/// ToolTip is `(sa(iiay)ss)`: icon name, pixmaps, title, text.
pub fn item_from_props(service: &str, path: &str, props: &[(String, Value)]) -> TrayItem {
    let get = |k: &str| {
        prop(props, k)
            .and_then(as_str)
            .unwrap_or("")
            .chars()
            .take(1024)
            .collect::<String>()
    };
    let mut tooltip = String::new();
    if let Some(Value::Struct(fields)) = prop(props, "ToolTip") {
        let title: String = fields
            .get(2)
            .and_then(as_str)
            .unwrap_or("")
            .chars()
            .take(512)
            .collect();
        let text: String = fields
            .get(3)
            .and_then(as_str)
            .unwrap_or("")
            .chars()
            .take(512)
            .collect();
        let (title, text) = (title.as_str(), text.as_str());
        tooltip = match (title.trim(), text.trim()) {
            ("", t) => t.to_string(),
            (t, "") => t.to_string(),
            (t, x) => format!("{t} — {x}"),
        };
    }
    TrayItem {
        service: service.to_string(),
        path: path.to_string(),
        app_id: get("Id"),
        title: get("Title"),
        category: TrayCategory::from_sni_value(&get("Category"))
            .unwrap_or(TrayCategory::ApplicationStatus),
        // Unknown/missing status is not evidence of activity.
        status: TrayStatus::from_sni_value(&get("Status")).unwrap_or(TrayStatus::Passive),
        icon_name: get("IconName"),
        tooltip,
        menu_path: get("Menu"),
        menu_entries: Vec::new(),
        menu_items: Vec::new(),
        pinned: false,
        seq: 0,
    }
}

/// Parse a dbusmenu `GetLayout` reply body:
/// `(u revision, (i id, a{sv} props, av children))`.
/// Flattened depth-first, capped, mnemonics (`_`) stripped.
pub fn parse_menu_layout(values: &[Value]) -> Vec<TrayMenuEntry> {
    let mut out = Vec::new();
    // Visited-node budget: empty-label nodes push nothing, so
    // the item cap alone cannot bound a branching hostile tree.
    let mut budget = 512usize;
    if let Some(root) = values.get(1) {
        walk_menu(root, 0, true, &mut out, &mut budget);
    }
    out
}

fn walk_menu(
    node: &Value,
    depth: u8,
    is_root: bool,
    out: &mut Vec<TrayMenuEntry>,
    budget: &mut usize,
) {
    if out.len() >= MAX_MENU_ITEMS || depth > MAX_MENU_DEPTH || *budget == 0 {
        return;
    }
    *budget -= 1;
    let mut cur = node;
    for _ in 0..8 {
        match cur {
            Value::Variant { value, .. } => cur = value,
            _ => break,
        }
    }
    let fields = match cur {
        Value::Struct(f) => f,
        _ => return,
    };
    let id = match fields.first() {
        Some(Value::Int32(i)) => *i,
        _ => return,
    };
    let props = fields.get(1).map(prop_pairs).unwrap_or_default();
    let raw_label: String = prop(&props, "label")
        .and_then(as_str)
        .unwrap_or("")
        .chars()
        .take(256)
        .collect();
    let label = raw_label
        .replace("__", "\u{1}")
        .replace('_', "")
        .replace('\u{1}', "_");
    let separator = prop(&props, "type").and_then(as_str) == Some("separator");
    let enabled = !matches!(prop(&props, "enabled"), Some(Value::Bool(false)));
    let visible = !matches!(prop(&props, "visible"), Some(Value::Bool(false)));
    // Duplicate ids make a click ambiguous: first entry wins.
    if !is_root && (separator || !label.trim().is_empty()) && !out.iter().any(|e| e.id == id) {
        out.push(TrayMenuEntry {
            id,
            label: label.trim().to_string(),
            enabled,
            visible,
            separator,
            depth,
        });
    }
    if let Some(Value::Array { items, .. }) = fields.get(2) {
        for child in items.iter().take(MAX_MENU_ITEMS * 2) {
            walk_menu(
                child,
                if is_root { 0 } else { depth + 1 },
                false,
                out,
                budget,
            );
            if out.len() >= MAX_MENU_ITEMS {
                break;
            }
        }
    }
}

/// Resolve a `RegisterStatusNotifierItem` argument against the
/// caller's unique bus name. An object-path argument belongs
/// to the sender; a service argument may name the sender or a
/// well-known name (which the bus, not the caller, arbitrates),
/// but never *another* connection's unique name — that would
/// let one app register (and later unregister) another's item.
pub fn registration_target(arg: &str, sender: &str) -> Option<(String, String)> {
    if arg.starts_with('/') {
        if valid_bus_name(sender) && valid_object_path(arg) {
            return Some((sender.to_string(), arg.to_string()));
        }
        return None;
    }
    let (service, path) = parse_registered(arg)?;
    if service.starts_with(':') && service != sender {
        return None;
    }
    Some((service, path))
}

/// A host registers itself: the argument must be the sender's
/// own bus name (or empty, meaning the sender), never a third
/// party's name planted in the host list.
pub fn host_registration(arg: &str, sender: &str) -> Option<String> {
    let host = if arg.is_empty() { sender } else { arg };
    if host == sender && valid_bus_name(host) {
        Some(host.to_string())
    } else {
        None
    }
}

/// Apply a host registration to the host list. Returns true
/// only when the host is accepted (newly added) or was
/// already present — the only cases where the caller may
/// reply success and emit `StatusNotifierHostRegistered`.
/// A rejected third-party name, or a new host beyond the
/// cap, returns false and leaves the list unchanged, so
/// the caller must reply with an error and emit nothing.
pub fn register_host(hosts: &mut Vec<String>, arg: &str, sender: &str) -> bool {
    let Some(host) = host_registration(arg, sender) else {
        return false;
    };
    if hosts.contains(&host) {
        return true;
    }
    if hosts.len() >= 64 {
        return false;
    }
    hosts.push(host);
    true
}

/// Whether a menu click may be sent: the entry must exist in
/// the fetched layout and be clickable there. A stale/forged
/// id must not activate a disabled, invisible or separator
/// entry the user never saw as actionable.
pub fn menu_click_allowed(item: &TrayItem, entry_id: i32) -> bool {
    valid_bus_name(&item.service)
        && valid_object_path(&item.menu_path)
        && item
            .menu_entries
            .iter()
            .any(|e| e.id == entry_id && e.clickable())
}

pub struct SniTransport {
    conn: Connection,
    pub role: TrayRole,
    pub registry: TrayRegistry,
    hosts: Vec<String>,
    /// Last transport event for the status line (honest, capped).
    pub last_event: String,
}

impl SniTransport {
    /// Connect to the session bus and take the watcher or host
    /// role. Errors are returned verbatim for the status line;
    /// nothing is faked when the bus is absent.
    pub fn connect() -> Result<SniTransport, String> {
        let addresses = session_bus_addresses().map_err(|e| e.to_string())?;
        let mut conn = Connection::connect_any(&addresses).map_err(|e| e.to_string())?;
        // DO_NOT_QUEUE (4): if a watcher exists we become a host
        // immediately instead of queueing to replace it later.
        let code = conn
            .request_name(WATCHER_SERVICE, 4)
            .map_err(|e| e.to_string())?;
        let role = if code == 1 || code == 4 {
            TrayRole::Watcher
        } else {
            TrayRole::Host
        };
        let mut t = SniTransport {
            conn,
            role,
            registry: TrayRegistry::new(),
            hosts: Vec::new(),
            last_event: String::new(),
        };
        // Watch registrations, item signals and owner changes.
        for rule in [
            format!("type='signal',interface='{WATCHER_SERVICE}'"),
            format!("type='signal',interface='{ITEM_INTERFACE}'"),
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged'".to_string(),
            format!("type='signal',interface='{MENU_INTERFACE}',member='LayoutUpdated'"),
        ] {
            let _ = t.conn.add_match(&rule);
        }
        match role {
            TrayRole::Watcher => {
                t.last_event =
                    "Owning org.kde.StatusNotifierWatcher; waiting for tray apps to register."
                        .into();
            }
            TrayRole::Host => {
                let me = t.conn.unique_name().to_string();
                t.conn
                    .call_timeout(
                        Some(WATCHER_SERVICE),
                        WATCHER_PATH,
                        Some(WATCHER_SERVICE),
                        "RegisterStatusNotifierHost",
                        &[Value::String(me)],
                        CALL_TIMEOUT,
                    )
                    .map_err(|e| format!("RegisterStatusNotifierHost failed: {e}"))?;
                t.refresh_registered()?;
                t.last_event = format!(
                    "Registered as tray host; {} item(s) from the existing watcher.",
                    t.registry.len()
                );
            }
        }
        Ok(t)
    }

    fn refresh_registered(&mut self) -> Result<(), String> {
        let values = self
            .conn
            .call_timeout(
                Some(WATCHER_SERVICE),
                WATCHER_PATH,
                Some(PROPS),
                "Get",
                &[
                    Value::String(WATCHER_SERVICE.into()),
                    Value::String("RegisteredStatusNotifierItems".into()),
                ],
                CALL_TIMEOUT,
            )
            .map_err(|e| e.to_string())?;
        let mut seen = Vec::new();
        if let Some(Value::Variant { value, .. }) = values.into_iter().next() {
            if let Value::Array { items, .. } = *value {
                for item in items.iter().take(MAX_REGISTERED) {
                    if let Some(entry) = as_str(item) {
                        if let Some(pair) = parse_registered(entry) {
                            // A watcher listing the same item 512
                            // times must not make us fetch it 512
                            // times (3s timeout each).
                            if !seen.contains(&pair) {
                                seen.push(pair);
                            }
                        }
                    }
                }
            }
        }
        for (service, path) in &seen {
            self.fetch_item(service, path);
        }
        // Drop items the watcher no longer lists.
        let stale: Vec<(String, String)> = self
            .registry
            .ordered()
            .iter()
            .map(|i| (i.service.clone(), i.path.clone()))
            .filter(|k| !seen.contains(k))
            .collect();
        for (service, path) in stale {
            self.registry.unregister(&service, &path);
        }
        Ok(())
    }

    /// Fetch one item's properties + menu and register it.
    /// Failures keep any previous entry and are noted, never
    /// replaced with invented data.
    pub fn fetch_item(&mut self, service: &str, path: &str) {
        let props = match self.conn.call_timeout(
            Some(service),
            path,
            Some(PROPS),
            "GetAll",
            &[Value::String(ITEM_INTERFACE.into())],
            CALL_TIMEOUT,
        ) {
            Ok(values) => values.first().map(prop_pairs).unwrap_or_default(),
            Err(e) => {
                self.last_event = format!("Tray item {service}{path} unreadable: {e}");
                return;
            }
        };
        let mut item = item_from_props(service, path, &props);
        if !item.menu_path.is_empty() && item.menu_path != "/" {
            if let Ok(values) = self.conn.call_timeout(
                Some(service),
                &item.menu_path.clone(),
                Some(MENU_INTERFACE),
                "GetLayout",
                &[
                    Value::Int32(0),
                    Value::Int32(-1),
                    Value::array("s", Vec::new()),
                ],
                CALL_TIMEOUT,
            ) {
                item.menu_entries = parse_menu_layout(&values);
            }
        }
        let title = item.title.clone();
        match self.registry.try_register(item) {
            Ok(_) => {
                self.last_event = format!("Tray item registered: {title} ({service})");
            }
            Err(e) => {
                self.last_event = format!("Tray item {service}{path} refused: {e}");
            }
        }
    }

    fn reply(&mut self, call: &Message, args: &[Value]) {
        if let Ok(msg) = Message::method_return(
            self.conn.next_serial(),
            call.serial,
            call.fields.sender.as_deref(),
            args,
        ) {
            let _ = self.conn.send(&msg);
        }
    }

    fn reply_error(&mut self, call: &Message, name: &str, text: &str) {
        if let Ok(msg) = Message::error(
            self.conn.next_serial(),
            call.serial,
            call.fields.sender.as_deref(),
            name,
            text,
        ) {
            let _ = self.conn.send(&msg);
        }
    }

    fn emit(&mut self, member: &str, args: &[Value]) {
        let _ = self
            .conn
            .send_signal(WATCHER_PATH, WATCHER_SERVICE, member, args);
    }

    fn registered_strings(&self) -> Vec<Value> {
        self.registry
            .ordered()
            .iter()
            .map(|i| Value::String(format!("{}{}", i.service, i.path)))
            .collect()
    }

    /// Serve one watcher method call. Returns true if handled.
    fn serve_watcher(&mut self, msg: &Message) -> bool {
        let member = msg.fields.member.as_deref().unwrap_or("");
        let sender = msg.fields.sender.clone().unwrap_or_default();
        let args = msg.body_values().unwrap_or_default();
        match (msg.fields.interface.as_deref(), member) {
            (Some(WATCHER_SERVICE), "RegisterStatusNotifierItem") => {
                // Argument is a service name or an object path
                // (then the sender owns it), per spec.
                let arg = args.first().and_then(as_str).unwrap_or("").to_string();
                let (service, path) = if let Some((s, p)) = registration_target(&arg, &sender) {
                    (s, p)
                } else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        "RegisterStatusNotifierItem needs a service or object path",
                    );
                    return true;
                };
                self.reply(msg, &[]);
                self.fetch_item(&service, &path);
                self.emit(
                    "StatusNotifierItemRegistered",
                    &[Value::String(format!("{service}{path}"))],
                );
                true
            }
            (Some(WATCHER_SERVICE), "RegisterStatusNotifierHost") => {
                let arg = args.first().and_then(as_str).unwrap_or("").to_string();
                // Success reply + signal only on accept /
                // already-present; a rejected name gets an
                // error and no StatusNotifierHostRegistered.
                if register_host(&mut self.hosts, &arg, &sender) {
                    self.reply(msg, &[]);
                    self.emit("StatusNotifierHostRegistered", &[]);
                    self.last_event = "A tray host registered with Crabby's watcher.".into();
                } else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        "RegisterStatusNotifierHost needs the sender's own bus name",
                    );
                    self.last_event = "Refused a tray host registration for another name.".into();
                }
                true
            }
            (Some(PROPS), "Get") => {
                let iface = args.first().and_then(as_str).unwrap_or("");
                let key = args.get(1).and_then(as_str).unwrap_or("");
                if iface != WATCHER_SERVICE {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.UnknownInterface",
                        "only the watcher interface is served here",
                    );
                    return true;
                }
                let value = match key {
                    "RegisteredStatusNotifierItems" => Value::array("s", self.registered_strings()),
                    "IsStatusNotifierHostRegistered" => {
                        // We are ourselves a host surface.
                        Value::Bool(true)
                    }
                    "ProtocolVersion" => Value::Int32(0),
                    _ => {
                        self.reply_error(
                            msg,
                            "org.freedesktop.DBus.Error.UnknownProperty",
                            "unknown watcher property",
                        );
                        return true;
                    }
                };
                match Value::variant(value) {
                    Ok(v) => self.reply(msg, &[v]),
                    Err(e) => {
                        self.reply_error(msg, "org.freedesktop.DBus.Error.Failed", &e.to_string())
                    }
                }
                true
            }
            (Some(PROPS), "GetAll") => {
                if args.first().and_then(as_str) != Some(WATCHER_SERVICE) {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.UnknownInterface",
                        "only the watcher interface is served here",
                    );
                    return true;
                }
                let dict = Value::dict(
                    "s",
                    "v",
                    vec![
                        (
                            Value::String("RegisteredStatusNotifierItems".into()),
                            Value::variant(Value::array("s", self.registered_strings()))
                                .unwrap_or(Value::Bool(false)),
                        ),
                        (
                            Value::String("IsStatusNotifierHostRegistered".into()),
                            Value::variant(Value::Bool(true)).unwrap_or(Value::Bool(false)),
                        ),
                        (
                            Value::String("ProtocolVersion".into()),
                            Value::variant(Value::Int32(0)).unwrap_or(Value::Bool(false)),
                        ),
                    ],
                );
                self.reply(msg, &[dict]);
                true
            }
            (Some("org.freedesktop.DBus.Introspectable"), "Introspect") => {
                self.reply(msg, &[Value::String(WATCHER_INTROSPECT.to_string())]);
                true
            }
            _ => false,
        }
    }

    /// Process pending bus traffic for up to `timeout`.
    /// Returns true when the registry changed (redraw/persist).
    pub fn poll(&mut self, timeout: Duration) -> bool {
        let before: Vec<String> = self
            .registry
            .ordered()
            .iter()
            .map(|i| format!("{}|{:?}|{}", i.key(), i.status, i.title))
            .collect();
        // Drain a bounded burst so a chatty app cannot starve UI.
        for n in 0..64 {
            let wait = if n == 0 { timeout } else { Duration::ZERO };
            let msg = match self.conn.recv_message(wait) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => {
                    self.last_event = format!("Tray bus connection lost: {e}");
                    break;
                }
            };
            self.handle(msg);
        }
        let after: Vec<String> = self
            .registry
            .ordered()
            .iter()
            .map(|i| format!("{}|{:?}|{}", i.key(), i.status, i.title))
            .collect();
        before != after
    }

    fn handle(&mut self, msg: Message) {
        match msg.message_type {
            MessageType::MethodCall => {
                if self.role == TrayRole::Watcher
                    && msg.fields.path.as_deref() == Some(WATCHER_PATH)
                {
                    if !self.serve_watcher(&msg) {
                        self.reply_error(
                            &msg,
                            "org.freedesktop.DBus.Error.UnknownMethod",
                            "unknown watcher method",
                        );
                    }
                }
            }
            MessageType::Signal => {
                let iface = msg.fields.interface.as_deref().unwrap_or("");
                let member = msg.fields.member.as_deref().unwrap_or("");
                let sender = msg.fields.sender.clone().unwrap_or_default();
                let args = msg.body_values().unwrap_or_default();
                match (iface, member) {
                    (WATCHER_SERVICE, "StatusNotifierItemRegistered") => {
                        if self.role == TrayRole::Host {
                            if let Some((s, p)) =
                                args.first().and_then(as_str).and_then(parse_registered)
                            {
                                self.fetch_item(&s, &p);
                            }
                        }
                    }
                    (WATCHER_SERVICE, "StatusNotifierItemUnregistered") => {
                        if self.role == TrayRole::Host {
                            if let Some((s, p)) =
                                args.first().and_then(as_str).and_then(parse_registered)
                            {
                                self.registry.unregister(&s, &p);
                                self.last_event = format!("Tray item unregistered: {s}");
                            }
                        }
                    }
                    (ITEM_INTERFACE, "NewStatus") => {
                        let path = msg.fields.path.clone().unwrap_or_default();
                        if let Some(status) = args
                            .first()
                            .and_then(as_str)
                            .and_then(TrayStatus::from_sni_value)
                        {
                            if !self.registry.set_status(&sender, &path, status) {
                                self.fetch_item(&sender, &path);
                            }
                        }
                    }
                    (ITEM_INTERFACE, "NewTitle")
                    | (ITEM_INTERFACE, "NewIcon")
                    | (ITEM_INTERFACE, "NewToolTip")
                    | (ITEM_INTERFACE, "NewAttentionIcon")
                    | (MENU_INTERFACE, "LayoutUpdated") => {
                        // Refetch the item (menu path differs from
                        // item path; resolve by owner).
                        let path = msg.fields.path.clone().unwrap_or_default();
                        let item_path = if self.registry.get(&sender, &path).is_some() {
                            path
                        } else {
                            self.registry
                                .ordered()
                                .iter()
                                .find(|i| i.service == sender)
                                .map(|i| i.path.clone())
                                .unwrap_or(path)
                        };
                        if self.registry.get(&sender, &item_path).is_some() {
                            self.fetch_item(&sender, &item_path);
                        }
                    }
                    (DBUS, "NameOwnerChanged") => {
                        let name = args.first().and_then(as_str).unwrap_or("");
                        let new_owner = args.get(2).and_then(as_str).unwrap_or("");
                        if new_owner.is_empty() && !name.is_empty() {
                            let removed = self.registry.owner_vanished(name);
                            self.hosts.retain(|h| h != name);
                            if removed > 0 {
                                self.last_event =
                                    format!("Tray app {name} exited; {removed} item(s) removed.");
                                if self.role == TrayRole::Watcher {
                                    self.emit(
                                        "StatusNotifierItemUnregistered",
                                        &[Value::String(name.to_string())],
                                    );
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn item_call(&mut self, item: &TrayItem, member: &str, args: &[Value]) -> Result<(), String> {
        if !valid_bus_name(&item.service) || !valid_object_path(&item.path) {
            return Err(format!("refusing {member} to a malformed tray identity"));
        }
        self.conn
            .call_timeout(
                Some(&item.service),
                &item.path,
                Some(ITEM_INTERFACE),
                member,
                args,
                CALL_TIMEOUT,
            )
            .map(|_| ())
            .map_err(|e| format!("{member} to {} failed: {e}", item.title))
    }

    pub fn activate(&mut self, item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        self.item_call(item, "Activate", &[Value::Int32(x), Value::Int32(y)])
    }
    pub fn secondary_activate(&mut self, item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        self.item_call(
            item,
            "SecondaryActivate",
            &[Value::Int32(x), Value::Int32(y)],
        )
    }
    pub fn context_menu(&mut self, item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        self.item_call(item, "ContextMenu", &[Value::Int32(x), Value::Int32(y)])
    }
    pub fn scroll(&mut self, item: &TrayItem, delta: i32, horizontal: bool) -> Result<(), String> {
        self.item_call(
            item,
            "Scroll",
            &[
                Value::Int32(delta),
                Value::String(if horizontal { "horizontal" } else { "vertical" }.into()),
            ],
        )
    }

    /// Send a dbusmenu `clicked` event for `entry_id`.
    pub fn menu_click(&mut self, item: &TrayItem, entry_id: i32) -> Result<(), String> {
        if item.menu_path.is_empty() || item.menu_path == "/" {
            return Err(format!("{} exposes no dbusmenu", item.title));
        }
        if !menu_click_allowed(item, entry_id) {
            return Err(format!(
                "menu entry {entry_id} is not a clickable entry of {}",
                item.title
            ));
        }
        // AboutToShow first (some apps populate lazily); a
        // failure there does not block the click itself.
        let _ = self.conn.call_timeout(
            Some(&item.service),
            &item.menu_path,
            Some(MENU_INTERFACE),
            "AboutToShow",
            &[Value::Int32(0)],
            CALL_TIMEOUT,
        );
        self.conn
            .call_timeout(
                Some(&item.service),
                &item.menu_path,
                Some(MENU_INTERFACE),
                "Event",
                &[
                    Value::Int32(entry_id),
                    Value::String("clicked".into()),
                    Value::variant(Value::Int32(0)).map_err(|e| e.to_string())?,
                    Value::UInt32(0),
                ],
                CALL_TIMEOUT,
            )
            .map(|_| ())
            .map_err(|e| format!("menu click on {} failed: {e}", item.title))
    }
}

const WATCHER_INTROSPECT: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node><interface name="org.kde.StatusNotifierWatcher">
<method name="RegisterStatusNotifierItem"><arg name="service" type="s" direction="in"/></method>
<method name="RegisterStatusNotifierHost"><arg name="service" type="s" direction="in"/></method>
<property name="RegisteredStatusNotifierItems" type="as" access="read"/>
<property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
<property name="ProtocolVersion" type="i" access="read"/>
<signal name="StatusNotifierItemRegistered"><arg name="service" type="s"/></signal>
<signal name="StatusNotifierItemUnregistered"><arg name="service" type="s"/></signal>
<signal name="StatusNotifierHostRegistered"/>
</interface></node>"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn variant(v: Value) -> Value {
        Value::variant(v).unwrap()
    }

    #[test]
    fn registered_entries_parse() {
        assert_eq!(
            parse_registered(":1.42/StatusNotifierItem"),
            Some((":1.42".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App"),
            Some(("org.example.App".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App/org/example/Tray"),
            Some(("org.example.App".into(), "/org/example/Tray".into()))
        );
        assert_eq!(parse_registered(""), None);
        assert_eq!(parse_registered("/only/path"), None);
        assert_eq!(parse_registered("bad\u{7}name/x"), None);
        assert_eq!(parse_registered(&"x".repeat(600)), None);
    }

    #[test]
    fn item_props_extract_and_sanitize() {
        let props = prop_pairs(&Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("Id".into()),
                    variant(Value::String("mail".into())),
                ),
                (
                    Value::String("Title".into()),
                    variant(Value::String("Mail\u{202e}evil".into())),
                ),
                (
                    Value::String("Category".into()),
                    variant(Value::String("Communications".into())),
                ),
                (
                    Value::String("Status".into()),
                    variant(Value::String("NeedsAttention".into())),
                ),
                (
                    Value::String("IconName".into()),
                    variant(Value::String("mail-unread".into())),
                ),
                (
                    Value::String("Menu".into()),
                    variant(Value::ObjectPath("/MenuBar".into())),
                ),
                (
                    Value::String("ToolTip".into()),
                    variant(Value::Struct(vec![
                        Value::String("mail".into()),
                        Value::array("(iiay)", vec![]),
                        Value::String("3 unread".into()),
                        Value::String("from Alex".into()),
                    ])),
                ),
            ],
        ));
        let mut item = item_from_props(":1.9", "/StatusNotifierItem", &props);
        item.validate_and_sanitize().unwrap();
        assert_eq!(item.app_id, "mail");
        assert_eq!(item.title, "Mailevil");
        assert_eq!(item.category, TrayCategory::Communications);
        assert_eq!(item.status, TrayStatus::NeedsAttention);
        assert_eq!(item.tooltip, "3 unread — from Alex");
        assert_eq!(item.menu_path, "/MenuBar");
        // Unknown category/status fall back, never panic;
        // unknown status is Passive, not invented activity.
        let bare = item_from_props(":1.1", "/StatusNotifierItem", &[]);
        assert_eq!(bare.category, TrayCategory::ApplicationStatus);
        assert_eq!(bare.status, TrayStatus::Passive);
    }

    #[test]
    fn menu_layout_flattens_with_state() {
        let entry = |id: i32, label: &str, extra: Vec<(Value, Value)>, kids: Vec<Value>| {
            let mut props = vec![(
                Value::String("label".into()),
                variant(Value::String(label.into())),
            )];
            props.extend(extra);
            Value::Struct(vec![
                Value::Int32(id),
                Value::dict("s", "v", props),
                Value::array("v", kids.into_iter().map(variant).collect()),
            ])
        };
        let layout = vec![
            Value::UInt32(7),
            entry(
                0,
                "",
                vec![],
                vec![
                    entry(1, "_Open", vec![], vec![]),
                    entry(
                        2,
                        "",
                        vec![(
                            Value::String("type".into()),
                            variant(Value::String("separator".into())),
                        )],
                        vec![],
                    ),
                    entry(
                        3,
                        "More",
                        vec![],
                        vec![entry(
                            4,
                            "Sub _item",
                            vec![(Value::String("enabled".into()), variant(Value::Bool(false)))],
                            vec![],
                        )],
                    ),
                    entry(
                        5,
                        "Hidden",
                        vec![(Value::String("visible".into()), variant(Value::Bool(false)))],
                        vec![],
                    ),
                ],
            ),
        ];
        let entries = parse_menu_layout(&layout);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].label, "Open");
        assert!(entries[0].clickable());
        assert!(entries[1].separator && !entries[1].clickable());
        assert_eq!(entries[3].label, "Sub item");
        assert_eq!(entries[3].depth, 1);
        assert!(!entries[3].clickable(), "disabled");
        assert!(!entries[4].visible && !entries[4].clickable());
        // Hostile shapes yield nothing, not a panic.
        assert!(parse_menu_layout(&[]).is_empty());
        assert!(parse_menu_layout(&[Value::String("x".into())]).is_empty());
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn variant(v: Value) -> Value {
        Value::variant(v).unwrap()
    }

    #[test]
    fn registered_entries_validate_bus_name_and_path() {
        for bad in [
            "org.example.App /StatusNotifierItem",
            "org.example.App/Status Notifier",
            "org.example.App//StatusNotifierItem",
            "org.example.App/StatusNotifierItem/",
            "org.example.App/StatusNotifierItem/../Menu",
            "org.example.App/.hidden",
            "9org.example.App/StatusNotifierItem",
            "org..example.App/StatusNotifierItem",
            "org.example.App./StatusNotifierItem",
            "-org.example.App/StatusNotifierItem",
            "org.example.App/Status-Notifier",
            ":1/StatusNotifierItem",
            ":1.x/StatusNotifierItem",
            "org.example.App/StatusNotifierItem\u{202e}",
            "org.example.App\t/StatusNotifierItem",
        ] {
            assert_eq!(parse_registered(bad), None, "{bad:?} must be refused");
        }
        assert_eq!(
            parse_registered(":1.42/StatusNotifierItem"),
            Some((":1.42".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App"),
            Some(("org.example.App".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App/org/example/Menu_Bar2"),
            Some(("org.example.App".into(), "/org/example/Menu_Bar2".into()))
        );
    }

    #[test]
    fn prop_pairs_bounds_hostile_values() {
        // A hostile item's GetAll reply: megabyte strings and a
        // huge pixmap array must not be cloned verbatim into the
        // registry path.
        let huge = "x".repeat(1_000_000);
        let pixmap = Value::array(
            "y",
            (0..100_000).map(|_| Value::Byte(7)).collect::<Vec<_>>(),
        );
        let props = Value::dict(
            "s",
            "v",
            vec![
                (Value::String("Title".into()), variant(Value::String(huge))),
                (Value::String("IconPixmap".into()), variant(pixmap)),
            ],
        );
        let pairs = prop_pairs(&props);
        let rendered = format!("{pairs:?}");
        assert!(
            rendered.len() < 100_000,
            "prop_pairs cloned {} bytes of hostile data",
            rendered.len()
        );
        // Deeply nested variants must not recurse without bound.
        let mut nested = Value::String("leaf".into());
        for _ in 0..500 {
            // Hand-built: Value::variant() itself depth-caps, so
            // construct the variant node directly.
            nested = Value::Variant {
                signature: "v".into(),
                value: Box::new(nested),
            };
        }
        let props = Value::dict("s", "v", vec![(Value::String("Title".into()), nested)]);
        let pairs = prop_pairs(&props);
        assert!(format!("{pairs:?}").len() < 10_000);
    }

    #[test]
    fn menu_walk_has_node_budget_and_label_cap() {
        // Empty-label branching tree: nothing is pushed, so the
        // item cap never trips; traversal must still be bounded
        // by a visited-node budget, not 64^depth.
        fn node(depth: u32) -> Value {
            let children = if depth == 0 {
                Vec::new()
            } else {
                (0..64).map(|_| node(depth - 1)).collect()
            };
            Value::Struct(vec![
                Value::Int32(1),
                Value::dict("s", "v", vec![]),
                Value::array("v", children.into_iter().map(variant).collect()),
            ])
        }
        // Depth 4 => 64^4 leaves if unbounded; with a budget this
        // returns promptly. (The fixture itself is smaller.)
        let layout = vec![Value::UInt32(1), node(3)];
        let entries = parse_menu_layout(&layout);
        assert!(entries.is_empty());
        // Huge label is capped before mnemonic rewriting.
        let layout = vec![
            Value::UInt32(1),
            Value::Struct(vec![
                Value::Int32(0),
                Value::dict("s", "v", vec![]),
                Value::array(
                    "v",
                    vec![variant(Value::Struct(vec![
                        Value::Int32(9),
                        Value::dict(
                            "s",
                            "v",
                            vec![(
                                Value::String("label".into()),
                                variant(Value::String("_".repeat(500_000))),
                            )],
                        ),
                        Value::array("v", vec![]),
                    ]))],
                ),
            ]),
        ];
        let entries = parse_menu_layout(&layout);
        assert!(entries.iter().all(|e| e.label.chars().count() <= 256));
        // Duplicate ids: only the first entry with an id is kept,
        // so a click can never be ambiguous.
        let mk = |id: i32, label: &str| {
            variant(Value::Struct(vec![
                Value::Int32(id),
                Value::dict(
                    "s",
                    "v",
                    vec![(
                        Value::String("label".into()),
                        variant(Value::String(label.into())),
                    )],
                ),
                Value::array("v", vec![]),
            ]))
        };
        let layout = vec![
            Value::UInt32(1),
            Value::Struct(vec![
                Value::Int32(0),
                Value::dict("s", "v", vec![]),
                Value::array("v", vec![mk(5, "First"), mk(5, "Second"), mk(6, "Third")]),
            ]),
        ];
        let entries = parse_menu_layout(&layout);
        assert_eq!(
            entries.iter().map(|e| e.label.as_str()).collect::<Vec<_>>(),
            vec!["First", "Third"]
        );
    }

    #[test]
    fn item_from_props_unknown_status_not_active_and_strings_capped() {
        let props = vec![
            ("Status".to_string(), Value::String("Exploding".into())),
            ("Title".to_string(), Value::String("t".repeat(100_000))),
            (
                "ToolTip".to_string(),
                Value::Struct(vec![
                    Value::String(String::new()),
                    Value::array("v", vec![]),
                    Value::String("a".repeat(100_000)),
                    Value::String("b".repeat(100_000)),
                ]),
            ),
        ];
        let item = item_from_props("org.example.App", "/StatusNotifierItem", &props);
        assert_ne!(
            item.status,
            TrayStatus::Active,
            "unknown status must not be reported Active"
        );
        assert!(item.title.chars().count() <= 1024);
        assert!(item.tooltip.chars().count() <= 2048);
    }

    #[test]
    fn seeded_menu_and_registered_corpus() {
        let mut s = 0x5eed_7a11u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let fragments = [
            "org.example.App",
            ":1.42",
            "/",
            "/StatusNotifierItem",
            "..",
            " ",
            "\u{202e}",
            "a",
            "-",
            "_",
            ".",
            "9",
            "",
            "/Menu",
            "xxxx",
        ];
        for _ in 0..3000 {
            let r = next();
            let entry = format!(
                "{}{}{}",
                fragments[(r % 15) as usize],
                fragments[((r >> 8) % 15) as usize],
                fragments[((r >> 16) % 15) as usize]
            );
            if let Some((service, path)) = parse_registered(&entry) {
                assert!(!service.contains(char::is_whitespace));
                assert!(!service.contains('\u{202e}'));
                assert!(path.starts_with('/'));
                assert!(!path.contains("//"));
                assert!(!path.contains(' '));
                assert!(service.len() <= 256 && path.len() <= 256);
            }
        }
    }
}

#[cfg(test)]
mod proof_tests2 {
    use super::*;

    #[test]
    fn registration_cannot_impersonate_unique_name() {
        // Path form belongs to the sender.
        assert_eq!(
            registration_target("/StatusNotifierItem", ":1.42"),
            Some((":1.42".into(), "/StatusNotifierItem".into()))
        );
        // Another connection's unique name is refused.
        assert_eq!(
            registration_target(":1.99/StatusNotifierItem", ":1.42"),
            None
        );
        assert_eq!(registration_target(":1.99", ":1.42"), None);
        // Own unique name and well-known names are fine.
        assert!(registration_target(":1.42/StatusNotifierItem", ":1.42").is_some());
        assert!(registration_target("org.example.App/StatusNotifierItem", ":1.42").is_some());
        // Hosts register only themselves.
        assert_eq!(host_registration("", ":1.42").as_deref(), Some(":1.42"));
        assert_eq!(
            host_registration(":1.42", ":1.42").as_deref(),
            Some(":1.42")
        );
        assert_eq!(host_registration("org.example.Host", ":1.42"), None);
        assert_eq!(host_registration(":1.99", ":1.42"), None);
    }

    #[test]
    fn register_host_rejected_name_not_accepted() {
        // Only accept / already-present may succeed (and thus
        // emit StatusNotifierHostRegistered); a rejected
        // third-party name must not be recorded or accepted.
        let mut hosts: Vec<String> = Vec::new();
        assert!(!register_host(&mut hosts, "org.example.Host", ":1.42"));
        assert!(!register_host(&mut hosts, ":1.99", ":1.42"));
        assert!(hosts.is_empty(), "rejected hosts recorded: {hosts:?}");
        assert!(register_host(&mut hosts, "", ":1.42"));
        assert_eq!(hosts, vec![":1.42".to_string()]);
        // Already-present succeeds without duplicating.
        assert!(register_host(&mut hosts, ":1.42", ":1.42"));
        assert_eq!(hosts.len(), 1);
        // A new host beyond the cap is refused, but an
        // already-present host still succeeds.
        let mut full: Vec<String> = (0..64).map(|i| format!(":1.{}", i + 100)).collect();
        assert!(!register_host(&mut full, ":1.42", ":1.42"));
        assert_eq!(full.len(), 64);
        assert!(register_host(&mut full, ":1.100", ":1.100"));
        assert_eq!(full.len(), 64);
    }

    #[test]
    fn menu_click_requires_clickable_entry() {
        let mut item = item_from_props("org.example.App", "/StatusNotifierItem", &[]);
        item.menu_path = "/MenuBar".into();
        item.menu_entries = vec![
            TrayMenuEntry {
                id: 1,
                label: "Open".into(),
                enabled: true,
                visible: true,
                separator: false,
                depth: 0,
            },
            TrayMenuEntry {
                id: 2,
                label: "Disabled".into(),
                enabled: false,
                visible: true,
                separator: false,
                depth: 0,
            },
            TrayMenuEntry {
                id: 3,
                label: String::new(),
                enabled: true,
                visible: true,
                separator: true,
                depth: 0,
            },
        ];
        assert!(menu_click_allowed(&item, 1));
        assert!(!menu_click_allowed(&item, 2), "disabled");
        assert!(!menu_click_allowed(&item, 3), "separator");
        assert!(!menu_click_allowed(&item, 99), "nonexistent");
        item.service = "evil name".into();
        assert!(!menu_click_allowed(&item, 1), "forged service");
    }
}
