//! Target IP pool: parsing, Cloudflare filtering, probing and smart
//! failover (port of `snibypass/ips.py`).
//!
//! Performance notes vs the Python version: probing is async with bounded
//! concurrency (no thread-per-probe), pool state lives behind one short-held
//! `Mutex` (never held across `.await`), and candidate ordering is
//! fastest-first with round-robin spreading over the healthy head.

use crate::config::{norm_endpoint, CLOUDFLARE_V4};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Target {
    pub ip: Ipv4Addr,
    pub port: u16,
}

impl Target {
    pub fn new(ip: Ipv4Addr, port: u16) -> Self {
        Self { ip, port }
    }
    pub fn key(&self) -> String {
        format!("{}:{}", self.ip, self.port)
    }
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::from((self.ip, self.port))
    }
}
impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

fn parse_cidr(cidr: &str) -> (u32, u32) {
    let (ip, bits) = cidr.split_once('/').unwrap();
    let base = u32::from(ip.parse::<Ipv4Addr>().unwrap());
    let bits: u32 = bits.parse().unwrap();
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (base & mask, mask)
}

pub fn is_cloudflare_ip(ip: Ipv4Addr) -> bool {
    let addr = u32::from(ip);
    CLOUDFLARE_V4.iter().any(|cidr| {
        let (base, mask) = parse_cidr(cidr);
        addr & mask == base
    })
}

/// Public IPv4 check mirroring Python `ipaddress` flags
/// (private / loopback / link-local / multicast / reserved / unspecified).
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
        return false;
    }
    if ip.is_private() || ip.is_link_local() {
        return false;
    }
    // Reserved / special ranges Python flags but std does not cover fully:
    match o {
        [0, ..] => false,             // 0.0.0.0/8 "this host"
        [100, 64..=127, ..] => false, // 100.64.0.0/10 CGNAT (is_private in py3.13+)
        [192, 0, 0, ..] => false,     // 192.0.0.0/24 IETF special
        [192, 0, 2, ..] => false,     // TEST-NET-1
        [198, 51, 100, ..] => false,  // TEST-NET-2
        [203, 0, 113, ..] => false,   // TEST-NET-3
        [198, 18..=19, ..] => false,  // benchmarking
        [240..=255, ..] => false,     // reserved / broadcast
        _ => true,
    }
}

pub fn target_from_text(text: &str, default_port: u16) -> Option<Target> {
    let ep = norm_endpoint(text, default_port)?;
    let (host, port) = ep.split_once(':')?;
    Some(Target::new(host.parse().ok()?, port.parse().ok()?))
}

pub fn make_targets(endpoints: &[(Ipv4Addr, u16)]) -> Vec<Target> {
    let mut seen = HashSet::new();
    endpoints
        .iter()
        .map(|&(ip, port)| Target::new(ip, port))
        .filter(|t| seen.insert(*t))
        .collect()
}

/// TCP connect probe. Returns (alive, latency_ms rounded to 0.1).
pub async fn probe_target(target: Target, timeout: Duration) -> (bool, Option<f64>) {
    let started = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(target.socket_addr())).await {
        Ok(Ok(_stream)) => {
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            (true, Some((ms * 10.0).round() / 10.0))
        }
        _ => (false, None),
    }
}

/// Probe many targets in parallel with bounded concurrency; results in
/// input order. This is the fast path used by health checks and the updater.
pub async fn probe_many(
    targets: &[Target],
    timeout: Duration,
    max_concurrency: usize,
) -> Vec<(Target, bool, Option<f64>)> {
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for (idx, &target) in targets.iter().enumerate() {
        let sem = semaphore.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let (ok, ms) = probe_target(target, timeout).await;
            (idx, target, ok, ms)
        });
    }
    let mut out: Vec<Option<(Target, bool, Option<f64>)>> = vec![None; targets.len()];
    while let Some(joined) = set.join_next().await {
        if let Ok((idx, target, ok, ms)) = joined {
            out[idx] = Some((target, ok, ms));
        }
    }
    out.into_iter()
        .enumerate()
        .map(|(i, r)| r.unwrap_or((targets[i], false, None)))
        .collect()
}

// ------------------------------------------------------------ list parsing
/// Find IPv4 endpoint tokens in a line, like the Python regex
/// `(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])`.
pub fn find_ipv4_tokens(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.'))
        {
            if let Some((token, end)) = scan_ipv4(&text[i..]) {
                let after_ok = end >= text.len() - i
                    || !(bytes[i + end].is_ascii_digit() || bytes[i + end] == b'.');
                if after_ok {
                    out.push(token);
                    i += end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn scan_ipv4(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut pos = 0;
    for part in 0..4 {
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - start < 3 {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        if part < 3 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    // optional :port (1-5 digits)
    if bytes.get(pos) == Some(&b':') {
        let mut p = pos + 1;
        let start = p;
        while p < bytes.len() && bytes[p].is_ascii_digit() && p - start < 5 {
            p += 1;
        }
        if p > start {
            pos = p;
        }
    }
    Some((s[..pos].to_string(), pos))
}

fn extract_json_items(data: &serde_json::Value, depth: usize) -> Vec<String> {
    use serde_json::Value;
    if depth > 6 {
        return Vec::new();
    }
    match data {
        Value::String(s) => vec![s.clone()],
        Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    Value::Object(map) => {
                        let mut picked = false;
                        for key in ["ip", "address", "server", "host", "addr", "endpoint"] {
                            if let Some(Value::String(value)) = map.get(key) {
                                if !value.trim().is_empty() {
                                    let value = value.trim();
                                    match map.get("port") {
                                        Some(p) if !value.contains(':') && !p.is_null() => {
                                            let p = match p {
                                                Value::String(s) => s.clone(),
                                                other => other.to_string(),
                                            };
                                            if !p.is_empty() {
                                                out.push(format!("{value}:{p}"));
                                            } else {
                                                out.push(value.to_string());
                                            }
                                        }
                                        _ => out.push(value.to_string()),
                                    }
                                    picked = true;
                                    break;
                                }
                            }
                        }
                        if !picked {
                            out.extend(extract_json_items(item, depth + 1));
                        }
                    }
                    other => out.extend(extract_json_items(other, depth + 1)),
                }
            }
            out
        }
        Value::Object(map) => {
            for key in [
                "TARGET_IPS",
                "target_ips",
                "ips",
                "IPs",
                "servers",
                "proxies",
                "list",
                "data",
                "results",
                "nodes",
            ] {
                if let Some(v @ (Value::Array(_) | Value::Object(_))) = map.get(key) {
                    let found = extract_json_items(v, depth + 1);
                    if !found.is_empty() {
                        return found;
                    }
                }
            }
            let mut out = Vec::new();
            for value in map.values() {
                match value {
                    Value::String(s) if !find_ipv4_tokens(s).is_empty() => out.push(s.clone()),
                    Value::Array(_) | Value::Object(_) => {
                        out.extend(extract_json_items(value, depth + 1))
                    }
                    _ => {}
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn entries_from_text(text: &str) -> Vec<String> {
    let stripped = text.trim();
    if stripped.is_empty() {
        return Vec::new();
    }
    if stripped.starts_with('[') || stripped.starts_with('{') {
        if let Ok(decoded) = serde_json::from_str::<serde_json::Value>(stripped) {
            return extract_json_items(&decoded, 0);
        }
    }
    let mut entries = Vec::new();
    for line in stripped.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('{') {
            if let Ok(decoded) = serde_json::from_str::<serde_json::Value>(line) {
                entries.extend(extract_json_items(&decoded, 0));
                continue;
            }
        }
        let tokens = find_ipv4_tokens(line);
        if tokens.is_empty() {
            entries.push(line.to_string());
        } else {
            entries.extend(tokens);
        }
    }
    entries
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ParseStats {
    pub raw: usize,
    pub valid: usize,
    pub excluded_cloudflare: usize,
    pub excluded_private: usize,
    pub excluded_invalid: usize,
    pub duplicates: usize,
}

impl ParseStats {
    pub fn add(&mut self, other: &ParseStats) {
        self.raw += other.raw;
        self.valid += other.valid;
        self.excluded_cloudflare += other.excluded_cloudflare;
        self.excluded_private += other.excluded_private;
        self.excluded_invalid += other.excluded_invalid;
        self.duplicates += other.duplicates;
    }
}

/// Parse arbitrary IP-list content into validated, filtered targets.
pub fn parse_entries(
    text: &str,
    default_port: u16,
    exclude_cloudflare: bool,
    allow_private: bool,
    max_items: usize,
) -> (Vec<Target>, ParseStats) {
    let mut stats = ParseStats::default();
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    for raw in entries_from_text(text) {
        stats.raw += 1;
        let raw = raw.trim().trim_matches(|c| c == '"' || c == '\'');
        if raw.is_empty() {
            stats.excluded_invalid += 1;
            continue;
        }
        let endpoint_text = match raw.split_once("://") {
            Some((_, rest)) => rest.split('/').next().unwrap_or(rest),
            None => raw,
        };
        let target = target_from_text(endpoint_text, default_port).or_else(|| {
            find_ipv4_tokens(raw)
                .first()
                .and_then(|m| target_from_text(m, default_port))
        });
        let Some(target) = target else {
            stats.excluded_invalid += 1;
            continue;
        };
        if !is_public_ipv4(target.ip) && !allow_private {
            stats.excluded_private += 1;
            continue;
        }
        if exclude_cloudflare && is_cloudflare_ip(target.ip) {
            stats.excluded_cloudflare += 1;
            continue;
        }
        if !seen.insert(target) {
            stats.duplicates += 1;
            continue;
        }
        targets.push(target);
        stats.valid += 1;
        if max_items > 0 && targets.len() >= max_items {
            break;
        }
    }
    (targets, stats)
}

// ---------------------------------------------------------------- live pool
fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TargetState {
    pub latency_ms: Option<f64>,
    pub last_ok: f64,
    pub last_fail: f64,
    pub last_used: f64,
    pub fails: u32,
    pub cooldown_until: f64,
    pub tested: bool,
}

impl TargetState {
    pub fn status(&self, now: f64) -> String {
        if self.cooldown_until > now {
            format!("cool {}s", (self.cooldown_until - now) as i64)
        } else if !self.tested {
            "untested".into()
        } else if self.last_ok <= 0.0 && self.last_fail > 0.0 {
            "offline".into()
        } else {
            "online".into()
        }
    }
    fn is_offline(&self) -> bool {
        self.tested && self.last_ok <= 0.0 && self.last_fail > 0.0
    }
}

/// One dashboard row; `Serialize` so egui/Tauri can bind directly.
#[derive(Clone, Debug, Serialize)]
pub struct TargetRow {
    pub target: String,
    pub latency_ms: Option<f64>,
    pub status: String,
    pub fails: u32,
    pub tested: bool,
    pub cooldown: f64,
}

struct PoolInner {
    targets: Vec<Target>,
    state: HashMap<Target, TargetState>,
    rr: usize,
}

/// Thread-safe target list with health state, cooldowns and smart ordering.
/// Cheap to clone-share via `Arc<TargetPool>` between GUI and relay tasks.
pub struct TargetPool {
    inner: Mutex<PoolInner>,
}

impl TargetPool {
    pub fn new(targets: Vec<Target>) -> Self {
        Self {
            inner: Mutex::new(PoolInner {
                state: targets
                    .iter()
                    .map(|t| (*t, TargetState::default()))
                    .collect(),
                targets,
                rr: 0,
            }),
        }
    }

    pub fn set_targets(&self, targets: Vec<Target>) {
        let mut g = self.inner.lock().unwrap();
        g.state = targets
            .iter()
            .map(|t| (*t, g.state.get(t).copied().unwrap_or_default()))
            .collect();
        g.targets = targets;
        g.rr = 0;
    }

    pub fn targets(&self) -> Vec<Target> {
        self.inner.lock().unwrap().targets.clone()
    }
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().targets.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn mark_ok(&self, target: Target, latency_ms: Option<f64>) {
        let mut g = self.inner.lock().unwrap();
        let st = g.state.entry(target).or_default();
        st.last_ok = now_secs();
        st.fails = 0;
        st.cooldown_until = 0.0;
        st.tested = true;
        if latency_ms.is_some() {
            st.latency_ms = latency_ms;
        }
    }

    /// `probe=true` records the failure without starting a cooldown
    /// (health probes must not punish a target the relay could still use).
    pub fn mark_fail(&self, target: Target, cooldown: Option<f64>, probe: bool) {
        let mut g = self.inner.lock().unwrap();
        let st = g.state.entry(target).or_default();
        let now = now_secs();
        st.last_fail = now;
        st.fails += 1;
        st.tested = true;
        if !probe {
            st.cooldown_until = now + cooldown.unwrap_or(45.0);
        }
    }

    pub fn apply_probe(&self, target: Target, ok: bool, latency_ms: Option<f64>) {
        let mut g = self.inner.lock().unwrap();
        let st = g.state.entry(target).or_default();
        let now = now_secs();
        st.tested = true;
        if ok {
            st.last_ok = now;
            st.fails = 0;
            st.cooldown_until = 0.0;
            st.latency_ms = latency_ms;
        } else {
            st.last_fail = now;
            st.fails += 1;
        }
    }

    pub async fn probe_all(
        &self,
        timeout: Duration,
        workers: usize,
        only_untested: bool,
    ) -> Vec<TargetRow> {
        let targets = {
            let g = self.inner.lock().unwrap();
            if only_untested {
                let now = now_secs();
                g.targets
                    .iter()
                    .copied()
                    .filter(|t| {
                        let st = g.state.get(t).copied().unwrap_or_default();
                        !st.tested || st.cooldown_until > now
                    })
                    .collect::<Vec<_>>()
            } else {
                g.targets.clone()
            }
        };
        if targets.is_empty() {
            return self.rows();
        }
        for (target, ok, ms) in probe_many(&targets, timeout, workers).await {
            self.apply_probe(target, ok, ms);
        }
        self.rows()
    }

    /// Ordered targets to try for a new connection: healthy first by
    /// (fails, latency, last-used), cooling ones last; the healthy head is
    /// round-robin rotated so repeated connections spread across the pool.
    pub fn candidates(&self, limit: usize) -> Vec<Target> {
        let mut g = self.inner.lock().unwrap();
        if g.targets.is_empty() {
            return Vec::new();
        }
        let now = now_secs();
        let mut alive: Vec<(u32, f64, f64, usize, Target)> = Vec::new();
        let mut cooling: Vec<(f64, u32, usize, Target)> = Vec::new();
        for (idx, t) in g.targets.iter().enumerate() {
            let st = g.state.get(t).copied().unwrap_or_default();
            if st.cooldown_until > now {
                cooling.push((st.cooldown_until, st.fails, idx, *t));
            } else {
                alive.push((
                    st.fails,
                    st.latency_ms.unwrap_or(9999.0),
                    st.last_used,
                    idx,
                    *t,
                ));
            }
        }
        alive.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        cooling.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n_head = alive.len();
        let mut ordered: Vec<Target> = alive
            .iter()
            .map(|x| x.4)
            .chain(cooling.iter().map(|x| x.3))
            .collect();
        if n_head > 1 {
            let start = g.rr % n_head;
            g.rr = (start + 1) % n_head;
            ordered[..n_head].rotate_left(start);
        }
        let chosen: Vec<Target> = ordered.into_iter().take(limit.max(1)).collect();
        for t in &chosen {
            g.state.entry(*t).or_default().last_used = now;
        }
        chosen
    }

    pub fn rows(&self) -> Vec<TargetRow> {
        let g = self.inner.lock().unwrap();
        let now = now_secs();
        g.targets
            .iter()
            .map(|t| {
                let st = g.state.get(t).copied().unwrap_or_default();
                TargetRow {
                    target: t.key(),
                    latency_ms: st.latency_ms,
                    status: st.status(now),
                    fails: st.fails,
                    tested: st.tested,
                    cooldown: (st.cooldown_until - now).max(0.0),
                }
            })
            .collect()
    }

    pub fn healthy_count(&self) -> usize {
        let g = self.inner.lock().unwrap();
        let now = now_secs();
        g.targets
            .iter()
            .filter(|t| {
                let st = g.state.get(t).copied().unwrap_or_default();
                st.cooldown_until <= now && !st.is_offline()
            })
            .count()
    }

    pub fn tested_count(&self) -> usize {
        let g = self.inner.lock().unwrap();
        g.targets
            .iter()
            .filter(|t| g.state.get(t).is_some_and(|st| st.tested))
            .count()
    }

    /// Online targets first (fastest first); untested/offline at the end.
    pub fn sort_by_latency(&self) {
        let mut g = self.inner.lock().unwrap();
        let now = now_secs();
        let state = g.state.clone();
        let mut indexed: Vec<(usize, Target)> = g.targets.iter().copied().enumerate().collect();
        indexed.sort_by_key(|(idx, t)| {
            let st = state.get(t).copied().unwrap_or_default();
            let online = st.cooldown_until <= now && !st.is_offline();
            match (online, st.latency_ms) {
                (true, Some(ms)) => (0u8, (ms * 10.0) as i64, *idx as i64),
                (true, None) => (1, 0, *idx as i64),
                _ => (2, *idx as i64, 0),
            }
        });
        g.targets = indexed.into_iter().map(|(_, t)| t).collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflare_and_private_filtering() {
        assert!(is_cloudflare_ip("104.19.229.21".parse().unwrap()));
        assert!(is_cloudflare_ip("172.64.1.1".parse().unwrap()));
        assert!(!is_cloudflare_ip("185.207.197.240".parse().unwrap()));
        for private in [
            "10.0.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "0.0.0.0",
            "100.64.1.1",
            "240.1.1.1",
        ] {
            assert!(!is_public_ipv4(private.parse().unwrap()), "{private}");
        }
        assert!(is_public_ipv4("185.207.197.240".parse().unwrap()));
    }

    #[test]
    fn parse_text_json_jsonl() {
        let text = "# comment\n185.207.197.240:443\n104.19.229.21:443  # cloudflare\n10.0.0.1\n185.207.197.240:443\nbogus\n83.217.195.7\n";
        let (targets, stats) = parse_entries(text, 443, true, false, 0);
        assert_eq!(targets.len(), 2);
        assert_eq!(stats.excluded_cloudflare, 1);
        assert_eq!(stats.excluded_private, 1);
        assert_eq!(stats.duplicates, 1);
        assert_eq!(stats.excluded_invalid, 1);

        let json = r#"{"ips":[{"ip":"194.87.44.122","port":8443},"83.217.195.7"]}"#;
        let (targets, _) = parse_entries(json, 443, true, false, 0);
        assert_eq!(targets[0].key(), "194.87.44.122:8443");
        assert_eq!(targets.len(), 2);

        let jsonl = "{\"ip\": \"194.87.44.122\"}\n{\"server\": \"83.217.195.7:443\"}\n";
        let (targets, _) = parse_entries(jsonl, 443, true, false, 0);
        assert_eq!(targets.len(), 2);

        // tokens embedded in prose, version-like strings rejected
        assert_eq!(
            find_ipv4_tokens("see 1.2.3.4:443 and 1.2.3.4.5"),
            vec!["1.2.3.4:443"]
        );
    }

    #[test]
    fn pool_ordering_cooldown_rotation() {
        let a: Target = target_from_text("185.207.197.240", 443).unwrap();
        let b: Target = target_from_text("194.87.44.122", 443).unwrap();
        let c: Target = target_from_text("83.217.195.7", 443).unwrap();
        let pool = TargetPool::new(vec![a, b, c]);
        pool.apply_probe(a, true, Some(120.0));
        pool.apply_probe(b, true, Some(30.0));
        pool.mark_fail(c, Some(45.0), false);
        let first = pool.candidates(3);
        assert_eq!(first[2], c, "cooling target last");
        assert!(first[..2].contains(&a) && first[..2].contains(&b));
        assert_eq!(pool.healthy_count(), 2);
        assert_eq!(pool.rows()[2].status.starts_with("cool"), true);
        pool.sort_by_latency();
        assert_eq!(pool.targets()[0], b, "fastest first");
    }
}
