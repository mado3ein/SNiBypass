//! Configuration: load / normalise / atomic save.
//! Faithful port of `snibypass/config.py` — same `config.json` keys
//! (UPPERCASE), aliases, defaults, clamps and normalisation, so an existing
//! Python config file works unchanged and vice versa.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "SNiBypass";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const AUTHOR: &str = "@DevMado3ein";
pub const AUTHOR_URL: &str = "https://t.me/DevMado3ein";

/// Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4).
pub const CLOUDFLARE_V4: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

pub const DEFAULT_FAKE_SNIS: &[&str] = &[
    "soft98.ir",
    "aparat.com",
    "digikala.com",
    "snapp.ir",
    "divar.ir",
    "torob.com",
    "varzesh3.com",
    "alibaba.ir",
];
pub const DEFAULT_TARGET_IPS: &[&str] = &[
    "185.207.197.240",
    "185.225.195.9",
    "194.87.44.122",
    "83.217.195.7",
];
pub const DEFAULT_UPDATE_SOURCES: &[&str] =
    &["https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    Mask,
    Ghost,
    Off,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Mask => "mask",
            Method::Ghost => "ghost",
            Method::Off => "off",
        }
    }
    pub fn needs_admin(self) -> bool {
        !matches!(self, Method::Off)
    }
    pub fn title(self) -> &'static str {
        match self {
            Method::Mask => "SNI-MASK  (new, recommended)",
            Method::Ghost => "GHOST-RECIPE  (one confirmed GhostSNI method)",
            Method::Off => "DIRECT  (baseline, no WinDivert)",
        }
    }
    pub fn tagline(self) -> &'static str {
        match self {
            Method::Mask => "ClientHello clone + Iranian SNI, out-of-window PSH+ACK",
            Method::Ghost => "Confirmed GhostSNI recipe: ACK+RST win0 + TS/NOP + close_notify",
            Method::Off => "Plain TCP relay, no decoy - works without Administrator",
        }
    }
    pub const ALL: [Method; 3] = [Method::Mask, Method::Ghost, Method::Off];
}

impl std::str::FromStr for Method {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mask" => Ok(Method::Mask),
            "ghost" => Ok(Method::Ghost),
            "off" => Ok(Method::Off),
            other => Err(format!("unknown method {other:?}")),
        }
    }
}
impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lower-case a hostname and keep only the bare ASCII name (port of `norm_domain`).
/// Non-ASCII names are dropped (Python IDNA-encodes them; fake SNIs are ASCII
/// in practice — documented divergence, see README).
pub fn norm_domain(value: &str) -> String {
    let mut text = value
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string();
    if text.is_empty() {
        return String::new();
    }
    if let Some(idx) = text.find("://") {
        let scheme = &text[..idx];
        if !scheme.is_empty()
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
        {
            text = text[idx + 3..].to_string();
        }
    }
    text = text
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();
    if let Some(idx) = text.rfind('@') {
        text = text[idx + 1..].to_string();
    }
    if let Some(rest) = text.strip_prefix('[') {
        text = rest.split(']').next().unwrap_or("").to_string();
    } else if text.matches(':').count() == 1 {
        text = text.split(':').next().unwrap_or("").to_string();
    }
    let text = text.trim().trim_end_matches('.');
    if text.is_empty()
        || !text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        || text.starts_with('.')
        || text.contains("..")
        || text.len() > 253
    {
        return String::new();
    }
    text.to_ascii_lowercase()
}

/// Canonical `"ip:port"` for an IPv4 endpoint, or `None` (port of `norm_endpoint`).
pub fn norm_endpoint(value: &str, default_port: u16) -> Option<String> {
    let text = value.trim().trim_matches(|c| c == '"' || c == '\'');
    if text.is_empty() {
        return None;
    }
    let text = text.split('#').next().unwrap_or("").trim();
    if text.starts_with('[') {
        return None; // IPv6 targets are out of scope for the IPv4 injector
    }
    let (host, port) = match text.matches(':').count() {
        0 => (text, u32::from(default_port)),
        1 => {
            let (h, p) = text.split_once(':')?;
            (h, p.trim().parse::<u32>().ok()?)
        }
        _ => return None,
    };
    let host = host.trim();
    let octets: Vec<&str> = host.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    for o in &octets {
        if o.is_empty() || o.len() > 3 || !o.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if o.parse::<u32>().ok()? > 255 || (o.len() > 1 && o.starts_with('0')) {
            return None;
        }
    }
    if !(1..=65535).contains(&port) {
        return None;
    }
    Some(format!("{host}:{port}"))
}

fn norm_key(key: &str) -> String {
    let k = key.trim().to_uppercase().replace(['-', ' '], "_");
    match k.as_str() {
        "TARGETS" => "TARGET_IPS",
        "SNI" => "FAKE_SNI",
        "SNIS" => "FAKE_SNIS",
        "UPDATE_URLS" | "UPDATE_URL" | "IP_SOURCES" => "UPDATE_SOURCES",
        "ALERT" => "DECOY_ALERT",
        "SEQ_OFFSET" => "DECOY_SEQ_OFFSET",
        _ => return k,
    }
    .to_string()
}

fn as_bool(v: Option<&Value>, default: bool) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        None | Some(Value::Null) => default,
        Some(other) => {
            let text = value_to_string(other).trim().to_ascii_lowercase();
            match text.as_str() {
                "1" | "true" | "yes" | "on" | "y" => true,
                "0" | "false" | "no" | "off" | "n" => false,
                _ => default,
            }
        }
    }
}
fn as_int(v: Option<&Value>, default: i64, lo: i64, hi: i64) -> i64 {
    let n = match v {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        Some(Value::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    };
    match n {
        Some(x) if x.is_finite() => (x as i64).clamp(lo, hi),
        _ => default,
    }
}
fn as_float(v: Option<&Value>, default: f64, lo: f64, hi: f64) -> f64 {
    let n = match v {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        Some(Value::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    };
    match n {
        Some(x) if !x.is_nan() => x.clamp(lo, hi),
        _ => default,
    }
}
fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}
fn as_list(v: Option<&Value>) -> Vec<Value> {
    match v {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(Value::String(s)) => s
            .split(['\r', '\n', ',', ';'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| Value::String(p.to_string()))
            .collect(),
        Some(other) => vec![other.clone()],
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct Config {
    pub listen_host: String,
    pub listen_port: u16,
    pub target_port: u16,
    pub target_ip: String,
    pub target_ips: Vec<String>,
    pub method: Method,
    pub fake_sni: String,
    pub fake_snis: Vec<String>,
    pub decoy_seq_offset: u32,
    pub decoy_random_offset: bool,
    pub mask_pad_sni: bool,
    pub decoy_alert: bool,
    pub connect_timeout: f64,
    pub connect_retries: u32,
    pub probe_timeout: f64,
    pub health_interval: u32,
    pub cooldown_seconds: u32,
    pub max_connections: usize,
    pub idle_timeout: u32,
    pub exclude_cloudflare: bool,
    pub update_sources: Vec<String>,
    pub update_verify: bool,
    pub update_max: usize,
    pub update_timeout: f64,
    pub auto_update_on_start: bool,
    pub update_max_age_hours: f64,
    pub last_update: String,
    pub log_level: String,
    pub log_file: String,
    pub quiet: bool,
    pub unicode_ui: bool,
    /// Where this config was loaded from / will be saved to (not serialised).
    #[serde(skip)]
    pub path: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self::from_value(&Map::new(), PathBuf::from("config.json"))
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref().to_path_buf();
        let data = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| {
                serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()
            })
            .and_then(|v| {
                if let Value::Object(m) = v {
                    Some(m)
                } else {
                    None
                }
            })
            .unwrap_or_default();
        Self::from_value(&data, path)
    }

    /// Build from a raw JSON object, applying aliases + normalisation exactly
    /// like the Python `Config(data)`.
    pub fn from_value(data: &Map<String, Value>, path: PathBuf) -> Self {
        // Start from built-in defaults, overlay user values (normalised keys).
        let mut v: Map<String, Value> = serde_json::to_value(Self::defaults_raw())
            .ok()
            .and_then(|x| {
                if let Value::Object(m) = x {
                    Some(m)
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let normalized: Map<String, Value> = data
            .iter()
            .map(|(k, val)| (norm_key(k), val.clone()))
            .collect();
        // A list given on its own must not be polluted by the default primary.
        if normalized.contains_key("TARGET_IPS") && !normalized.contains_key("TARGET_IP") {
            v.insert("TARGET_IP".into(), Value::String(String::new()));
        }
        if normalized.contains_key("FAKE_SNIS") && !normalized.contains_key("FAKE_SNI") {
            v.insert("FAKE_SNI".into(), Value::String(String::new()));
        }
        for (k, val) in normalized {
            v.insert(k, val);
        }
        let mut cfg = Self::normalize(&v);
        cfg.path = path;
        cfg
    }

    fn defaults_raw() -> Self {
        // Raw defaults (pre-normalisation values from Python DEFAULTS).
        Self {
            listen_host: "127.0.0.1".into(),
            listen_port: 40443,
            target_port: 443,
            target_ip: DEFAULT_TARGET_IPS[0].into(),
            target_ips: DEFAULT_TARGET_IPS.iter().map(|s| s.to_string()).collect(),
            method: Method::Mask,
            fake_sni: DEFAULT_FAKE_SNIS[0].into(),
            fake_snis: DEFAULT_FAKE_SNIS.iter().map(|s| s.to_string()).collect(),
            decoy_seq_offset: 32768,
            decoy_random_offset: true,
            mask_pad_sni: false,
            decoy_alert: true,
            connect_timeout: 4.0,
            connect_retries: 3,
            probe_timeout: 2.5,
            health_interval: 60,
            cooldown_seconds: 45,
            max_connections: 256,
            idle_timeout: 0,
            exclude_cloudflare: true,
            update_sources: DEFAULT_UPDATE_SOURCES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            update_verify: true,
            update_max: 12,
            update_timeout: 10.0,
            auto_update_on_start: true,
            update_max_age_hours: 6.0,
            last_update: String::new(),
            log_level: "info".into(),
            log_file: String::new(),
            quiet: false,
            unicode_ui: false,
            path: PathBuf::from("config.json"),
        }
    }

    fn normalize(v: &Map<String, Value>) -> Self {
        let get = |k: &str| v.get(k);
        let listen_host = {
            let s = value_to_string(get("LISTEN_HOST").unwrap_or(&Value::Null));
            let s = s.trim();
            if s.is_empty() {
                "127.0.0.1".to_string()
            } else {
                s.to_string()
            }
        };
        let listen_port = as_int(get("LISTEN_PORT"), 40443, 0, 65535) as u16;
        let target_port = as_int(get("TARGET_PORT"), 443, 1, 65535) as u16;

        let mut targets: Vec<String> = Vec::new();
        for item in as_list(get("TARGET_IPS")) {
            let item = match &item {
                Value::Object(m) => ["ip", "address", "server"]
                    .iter()
                    .find_map(|k| m.get(*k))
                    .map(value_to_string)
                    .unwrap_or_default(),
                other => value_to_string(other),
            };
            if let Some(ep) = norm_endpoint(&item, target_port) {
                if !targets.contains(&ep) {
                    targets.push(ep);
                }
            }
        }
        if let Some(primary) = norm_endpoint(
            &value_to_string(get("TARGET_IP").unwrap_or(&Value::Null)),
            target_port,
        ) {
            let primary_ip = primary.split(':').next().unwrap_or("");
            if !targets
                .iter()
                .any(|t| t.split(':').next() == Some(primary_ip))
            {
                targets.insert(0, primary);
            }
        }
        if targets.is_empty() {
            targets = vec![format!("{}:{target_port}", DEFAULT_TARGET_IPS[0])];
        }
        let target_ip = targets[0].split(':').next().unwrap_or("").to_string();

        let mut pool: Vec<String> = Vec::new();
        for item in as_list(get("FAKE_SNIS")) {
            let d = norm_domain(&value_to_string(&item));
            if !d.is_empty() && !pool.contains(&d) {
                pool.push(d);
            }
        }
        let primary_sni = norm_domain(&value_to_string(get("FAKE_SNI").unwrap_or(&Value::Null)));
        if !primary_sni.is_empty() && !pool.contains(&primary_sni) {
            pool.insert(0, primary_sni.clone());
        }
        if pool.is_empty() {
            pool = DEFAULT_FAKE_SNIS.iter().map(|s| s.to_string()).collect();
        }
        let fake_sni = if primary_sni.is_empty() {
            pool[0].clone()
        } else {
            primary_sni
        };

        let method = value_to_string(get("METHOD").unwrap_or(&Value::Null))
            .trim()
            .to_ascii_lowercase()
            .parse::<Method>()
            .unwrap_or(Method::Mask);

        let mut sources: Vec<String> = Vec::new();
        for item in as_list(get("UPDATE_SOURCES")) {
            let text = value_to_string(&item).trim().to_string();
            if !text.is_empty() && !sources.contains(&text) {
                sources.push(text);
            }
        }

        Self {
            listen_host,
            listen_port,
            target_port,
            target_ip,
            target_ips: targets,
            method,
            fake_sni,
            fake_snis: pool,
            decoy_seq_offset: as_int(get("DECOY_SEQ_OFFSET"), 32768, 2048, 65535) as u32,
            // Fallbacks below mirror Python normalize() (used when a key is
            // explicitly null/invalid; missing keys keep the DEFAULTS value
            // because from_value pre-fills them).
            decoy_random_offset: as_bool(get("DECOY_RANDOM_OFFSET"), false),
            mask_pad_sni: as_bool(get("MASK_PAD_SNI"), false),
            decoy_alert: as_bool(get("DECOY_ALERT"), true),
            connect_timeout: as_float(get("CONNECT_TIMEOUT"), 4.0, 0.5, 60.0),
            connect_retries: as_int(get("CONNECT_RETRIES"), 3, 1, 10) as u32,
            probe_timeout: as_float(get("PROBE_TIMEOUT"), 2.5, 0.3, 15.0),
            health_interval: as_int(get("HEALTH_INTERVAL"), 60, 0, 3600) as u32,
            cooldown_seconds: as_int(get("COOLDOWN_SECONDS"), 45, 0, 3600) as u32,
            max_connections: as_int(get("MAX_CONNECTIONS"), 256, 8, 4096) as usize,
            idle_timeout: as_int(get("IDLE_TIMEOUT"), 0, 0, 86400) as u32,
            exclude_cloudflare: as_bool(get("EXCLUDE_CLOUDFLARE"), true),
            update_sources: sources,
            update_verify: as_bool(get("UPDATE_VERIFY"), true),
            update_max: as_int(get("UPDATE_MAX"), 12, 1, 64) as usize,
            update_timeout: as_float(get("UPDATE_TIMEOUT"), 10.0, 2.0, 60.0),
            auto_update_on_start: as_bool(get("AUTO_UPDATE_ON_START"), false),
            update_max_age_hours: as_float(get("UPDATE_MAX_AGE_HOURS"), 24.0, 0.0, 720.0),
            last_update: value_to_string(get("LAST_UPDATE").unwrap_or(&Value::Null)),
            log_level: {
                let s = value_to_string(get("LOG_LEVEL").unwrap_or(&Value::Null));
                let s = s.trim().to_ascii_lowercase();
                if s.is_empty() {
                    "info".into()
                } else {
                    s
                }
            },
            log_file: value_to_string(get("LOG_FILE").unwrap_or(&Value::Null))
                .trim()
                .to_string(),
            quiet: as_bool(get("QUIET"), false),
            unicode_ui: as_bool(get("UNICODE_UI"), false),
            path: PathBuf::from("config.json"),
        }
    }

    /// Re-normalise in place after GUI edits (round-trips through JSON).
    pub fn renormalize(&mut self) {
        let path = self.path.clone();
        if let Ok(Value::Object(m)) = serde_json::to_value(&*self) {
            *self = Self::from_value(&m, path);
        }
    }

    pub fn save(&self) -> std::io::Result<PathBuf> {
        self.save_to(&self.path.clone())
    }

    /// Atomic save (tmp file + rename), like the Python version.
    pub fn save_to(&self, target: &Path) -> std::io::Result<PathBuf> {
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut normalized = self.clone();
        normalized.renormalize();
        let text = serde_json::to_string_pretty(&normalized).unwrap_or_default() + "\n";
        let tmp = target.with_extension("json.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, target)?;
        Ok(target.to_path_buf())
    }

    pub fn sni_pool(&self) -> Vec<String> {
        let pool: Vec<String> = self
            .fake_snis
            .iter()
            .filter(|d| !d.is_empty())
            .cloned()
            .collect();
        if pool.is_empty() {
            vec![self.fake_sni.clone()]
        } else {
            pool
        }
    }

    pub fn endpoints(&self) -> Vec<(Ipv4Addr, u16)> {
        self.target_ips
            .iter()
            .filter_map(|item| {
                let (host, port) = item.split_once(':')?;
                Some((host.parse().ok()?, port.parse().unwrap_or(self.target_port)))
            })
            .collect()
    }

    /// Hours since `LAST_UPDATE` (`%Y-%m-%d %H:%M:%S` local), if parseable.
    pub fn update_age_hours(&self) -> Option<f64> {
        let text = self.last_update.trim();
        if text.len() < 19 {
            return None;
        }
        let parse = |s: &str| -> Option<i64> {
            let n: Vec<i64> = [0usize, 5, 8, 11, 14, 17]
                .iter()
                .map(|&i| s.get(i..i + if i == 0 { 4 } else { 2 })?.parse().ok())
                .collect::<Option<Vec<_>>>()?;
            // days-from-civil (Howard Hinnant), local time treated as naive;
            // only the *difference* to a similarly-naive now matters, and the
            // Python version also used local mktime. Approximation: compare
            // against UTC now — off by the TZ offset, acceptable for a
            // staleness check measured in hours (documented).
            let (y, m, d) = (n[0], n[1], n[2]);
            let y_adj = if m <= 2 { y - 1 } else { y };
            let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
            let yoe = y_adj - era * 400;
            let mp = (m + 9) % 12;
            let doy = (153 * mp + 2) / 5 + d - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            let days = era * 146097 + doe - 719468;
            Some(days * 86400 + n[3] * 3600 + n[4] * 60 + n[5])
        };
        let stamp = parse(&text[..19])?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as i64;
        Some(((now - stamp) as f64 / 3600.0).max(0.0))
    }

    /// Keys whose current value differs from the tuned "optimal" profile.
    pub fn optimal_diffs(&self) -> Vec<(&'static str, String, String)> {
        let o = Self::optimal();
        let mut out = Vec::new();
        macro_rules! diff {
            ($field:ident, $key:expr) => {
                if self.$field != o.$field {
                    out.push((
                        $key,
                        format!("{:?}", self.$field),
                        format!("{:?}", o.$field),
                    ));
                }
            };
        }
        diff!(decoy_seq_offset, "DECOY_SEQ_OFFSET");
        diff!(decoy_random_offset, "DECOY_RANDOM_OFFSET");
        diff!(mask_pad_sni, "MASK_PAD_SNI");
        diff!(decoy_alert, "DECOY_ALERT");
        diff!(connect_timeout, "CONNECT_TIMEOUT");
        diff!(connect_retries, "CONNECT_RETRIES");
        diff!(probe_timeout, "PROBE_TIMEOUT");
        diff!(health_interval, "HEALTH_INTERVAL");
        diff!(cooldown_seconds, "COOLDOWN_SECONDS");
        diff!(max_connections, "MAX_CONNECTIONS");
        diff!(idle_timeout, "IDLE_TIMEOUT");
        diff!(exclude_cloudflare, "EXCLUDE_CLOUDFLARE");
        diff!(update_verify, "UPDATE_VERIFY");
        diff!(update_max, "UPDATE_MAX");
        diff!(update_timeout, "UPDATE_TIMEOUT");
        diff!(auto_update_on_start, "AUTO_UPDATE_ON_START");
        diff!(update_max_age_hours, "UPDATE_MAX_AGE_HOURS");
        diff!(log_level, "LOG_LEVEL");
        diff!(unicode_ui, "UNICODE_UI");
        out
    }

    fn optimal() -> Self {
        Self::defaults_raw() // OPTIMAL_SETTINGS == built-in defaults in the original
    }

    /// Apply the tuned profile in place; returns changed key names.
    /// Method, listen address/port, targets, fake SNIs, sources and log file
    /// are intentionally left untouched.
    pub fn apply_optimal_settings(&mut self) -> Vec<&'static str> {
        let changed: Vec<&'static str> = self.optimal_diffs().iter().map(|(k, _, _)| *k).collect();
        let o = Self::optimal();
        self.decoy_seq_offset = o.decoy_seq_offset;
        self.decoy_random_offset = o.decoy_random_offset;
        self.mask_pad_sni = o.mask_pad_sni;
        self.decoy_alert = o.decoy_alert;
        self.connect_timeout = o.connect_timeout;
        self.connect_retries = o.connect_retries;
        self.probe_timeout = o.probe_timeout;
        self.health_interval = o.health_interval;
        self.cooldown_seconds = o.cooldown_seconds;
        self.max_connections = o.max_connections;
        self.idle_timeout = o.idle_timeout;
        self.exclude_cloudflare = o.exclude_cloudflare;
        self.update_verify = o.update_verify;
        self.update_max = o.update_max;
        self.update_timeout = o.update_timeout;
        self.auto_update_on_start = o.auto_update_on_start;
        self.update_max_age_hours = o.update_max_age_hours;
        self.log_level = o.log_level;
        self.unicode_ui = o.unicode_ui;
        changed
    }
}

/// Format a unix timestamp as local-ish `%Y-%m-%d %H:%M:%S` (UTC; see
/// `update_age_hours` note). Used for `LAST_UPDATE` stamps.
pub fn format_stamp(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86400);
    let secs = unix_secs.rem_euclid(86400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(json: &str) -> Config {
        let v: Value = serde_json::from_str(json).unwrap();
        let Value::Object(m) = v else { panic!() };
        Config::from_value(&m, PathBuf::from("config.json"))
    }

    #[test]
    fn defaults_match_python() {
        let c = Config::default();
        assert_eq!(c.listen_host, "127.0.0.1");
        assert_eq!(c.listen_port, 40443);
        assert_eq!(c.method, Method::Mask);
        assert_eq!(c.fake_sni, "soft98.ir");
        assert_eq!(c.target_ip, "185.207.197.240");
        assert_eq!(c.target_ips.len(), 4);
        assert_eq!(c.target_ips[0], "185.207.197.240:443");
        assert!(c.decoy_random_offset && c.auto_update_on_start);
        assert_eq!(c.update_max_age_hours, 6.0);
        assert_eq!(c.max_connections, 256);
    }

    #[test]
    fn shipped_config_json_loads() {
        // The repo's config.json (empty UPDATE_SOURCES etc.)
        let c = cfg(
            r#"{"LISTEN_PORT":40443,"TARGET_IPS":["109.176.239.73:443","104.19.229.21:443"],
            "TARGET_IP":"185.207.197.240","METHOD":"mask","UPDATE_SOURCES":[]}"#,
        );
        assert_eq!(c.target_ips[0], "185.207.197.240:443"); // primary inserted first
        assert_eq!(c.target_ips.len(), 3);
        assert!(c.update_sources.is_empty());
    }

    #[test]
    fn aliases_and_clamps_and_coercion() {
        let c = cfg(
            r#"{"targets":"1.2.3.4, 5.6.7.8:8443","sni":"https://Aparat.com/x",
            "CONNECT_TIMEOUT":"999","CONNECT_RETRIES":0,"MAX_CONNECTIONS":2,
            "DECOY_ALERT":"off","METHOD":"bogus","LISTEN_PORT":70000}"#,
        );
        assert_eq!(c.target_ips, vec!["1.2.3.4:443", "5.6.7.8:8443"]);
        assert_eq!(c.target_ip, "1.2.3.4");
        assert_eq!(c.fake_sni, "aparat.com");
        assert_eq!(c.connect_timeout, 60.0);
        assert_eq!(c.connect_retries, 1);
        assert_eq!(c.max_connections, 8);
        assert!(!c.decoy_alert);
        assert_eq!(c.method, Method::Mask);
        assert_eq!(c.listen_port, 65535);
    }

    #[test]
    fn invalid_targets_fall_back() {
        let c = cfg(r#"{"TARGET_IPS":["999.1.1.1","01.2.3.4","[::1]:443","nope"]}"#);
        assert_eq!(c.target_ips, vec!["185.207.197.240:443"]);
        assert!(norm_endpoint("1.2.3.4:0", 443).is_none());
        assert_eq!(norm_domain("https://user@Soft98.ir.:443/a"), "soft98.ir");
        assert_eq!(norm_domain("bad_domain!"), "");
    }

    #[test]
    fn serializes_uppercase_keys() {
        let text = serde_json::to_string(&Config::default()).unwrap();
        assert!(text.contains("\"LISTEN_PORT\":40443"));
        assert!(text.contains("\"METHOD\":\"mask\""));
        assert!(!text.contains("path"));
    }

    #[test]
    fn stamp_roundtrip() {
        assert_eq!(format_stamp(0), "1970-01-01 00:00:00");
        assert_eq!(format_stamp(1_767_225_600), "2026-01-01 00:00:00");
    }
}
