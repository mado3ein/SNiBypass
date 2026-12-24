//! Pull fresh target IPs from GitHub (or any URL / local file), filter them
//! and save (port of `snibypass/updater.py`):
//! fetch -> parse (txt / json / json-lines) -> drop Cloudflare & invalid ->
//! optional TCP health-check -> sort by latency -> atomic config save.
//! Nothing is written when the update fails or yields zero usable IPs.
//!
//! Fetches run in parallel (bounded) on blocking threads via `ureq`
//! (feature `http`); verification probing is async/parallel. Without the
//! `http` feature only local-file sources work.

use crate::config::{format_stamp, Config};
use crate::ips::{parse_entries, probe_many, ParseStats, Target, TargetPool};
use crate::slog;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
pub const USER_AGENT: &str = "SNiBypass/1.0 (+https://t.me/DevMado3ein)";

#[derive(Clone, Debug, Serialize)]
pub struct SourceResult {
    pub source: String,
    pub ok: bool,
    pub bytes: usize,
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct UpdateReport {
    pub ok: bool,
    pub verified: bool,
    pub sources: Vec<SourceResult>,
    pub stats: ParseStats,
    pub candidates: usize,
    pub alive: usize,
    #[serde(skip)]
    pub targets: Vec<Target>,
    pub target_keys: Vec<String>,
    pub latencies: HashMap<String, f64>,
    pub errors: Vec<String>,
    pub elapsed_secs: f64,
    pub saved: bool,
}

impl UpdateReport {
    pub fn sources_ok(&self) -> usize {
        self.sources.iter().filter(|s| s.ok).count()
    }
}

/// Turn GitHub blob links into raw links; leave everything else untouched.
pub fn normalize_source_url(source: &str) -> String {
    let text = source
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .replace(' ', "%20");
    if text.is_empty() {
        return String::new();
    }
    if let Some(rest) = strip_github_prefix(&text) {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() >= 4 && parts[2] == "blob" {
            return format!(
                "https://raw.githubusercontent.com/{}/{}/{}",
                parts[0],
                parts[1],
                parts[3..].join("/")
            );
        }
        if parts.len() == 2 || (parts.len() == 3 && parts[2].is_empty()) {
            return format!(
                "https://raw.githubusercontent.com/{}/{}/HEAD/README.md",
                parts[0], parts[1]
            );
        }
    }
    if let Some(rest) = strip_prefix_ci(&text, "https://gist.github.com/")
        .or_else(|| strip_prefix_ci(&text, "http://gist.github.com/"))
    {
        let parts: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
        if parts.len() == 2 {
            return format!(
                "https://gist.githubusercontent.com/{}/{}/raw",
                parts[0], parts[1]
            );
        }
    }
    if let Some(rest) = strip_prefix_ci(&text, "github.com/") {
        return normalize_source_url(&format!("https://github.com/{rest}"));
    }
    text
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

fn strip_github_prefix(text: &str) -> Option<&str> {
    for prefix in [
        "https://github.com/",
        "http://github.com/",
        "https://www.github.com/",
        "http://www.github.com/",
    ] {
        if let Some(rest) = strip_prefix_ci(text, prefix) {
            return Some(rest);
        }
    }
    None
}

/// Add a cache-buster to GitHub raw URLs so a new commit is seen immediately.
pub fn fresh_fetch_url(url: &str) -> String {
    let is_github_raw = url.contains("://raw.githubusercontent.com/")
        || url.contains("://gist.githubusercontent.com/");
    if !is_github_raw {
        return url.to_string();
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}t={stamp}")
}

/// Fetch and decode one source (http/https URL or local file). Blocking;
/// call from `spawn_blocking` in async code.
pub fn read_source_text(source: &str, timeout: Duration) -> (Option<String>, SourceResult) {
    let url = normalize_source_url(source);
    let fail = |error: String| {
        (
            None,
            SourceResult {
                source: source.to_string(),
                ok: false,
                bytes: 0,
                error,
            },
        )
    };
    if url.is_empty() {
        return fail("empty source".into());
    }
    let is_http =
        strip_prefix_ci(&url, "https://").is_some() || strip_prefix_ci(&url, "http://").is_some();
    if !is_http {
        let path = url.strip_prefix("file://").unwrap_or(&url);
        return match std::fs::read(path) {
            Ok(data) if data.len() > MAX_SOURCE_BYTES => fail("source is larger than 2 MB".into()),
            Ok(data) => {
                let bytes = data.len();
                (
                    Some(
                        String::from_utf8_lossy(&data)
                            .trim_start_matches('\u{feff}')
                            .to_string(),
                    ),
                    SourceResult {
                        source: source.to_string(),
                        ok: true,
                        bytes,
                        error: String::new(),
                    },
                )
            }
            Err(e) => fail(format!("cannot read local file: {e}")),
        };
    }
    #[cfg(feature = "http")]
    {
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .user_agent(USER_AGENT)
            .build();
        match agent
            .get(&fresh_fetch_url(&url))
            .set("Accept", "application/json, text/plain, */*")
            .set("Cache-Control", "no-cache")
            .call()
        {
            Ok(resp) => {
                use std::io::Read;
                let mut data = Vec::new();
                let read = resp
                    .into_reader()
                    .take((MAX_SOURCE_BYTES + 1) as u64)
                    .read_to_end(&mut data);
                match read {
                    Ok(_) if data.len() > MAX_SOURCE_BYTES => {
                        fail("source is larger than 2 MB".into())
                    }
                    Ok(_) => {
                        let bytes = data.len();
                        (
                            Some(
                                String::from_utf8_lossy(&data)
                                    .trim_start_matches('\u{feff}')
                                    .to_string(),
                            ),
                            SourceResult {
                                source: source.to_string(),
                                ok: true,
                                bytes,
                                error: String::new(),
                            },
                        )
                    }
                    Err(e) => fail(format!("network error: {e}")),
                }
            }
            Err(ureq::Error::Status(code, _)) => fail(format!("HTTP {code}")),
            Err(e) => fail(format!("network error: {e}")),
        }
    }
    #[cfg(not(feature = "http"))]
    {
        let _ = timeout;
        fail("built without the 'http' feature; only local-file sources work".into())
    }
}

pub struct UpdateOptions {
    pub sources: Option<Vec<String>>,
    pub verify: Option<bool>,
    pub max_targets: Option<usize>,
    pub timeout: Option<Duration>,
    pub save: bool,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            sources: None,
            verify: None,
            max_targets: None,
            timeout: None,
            save: true,
        }
    }
}

/// Fetch IP lists, filter, optionally verify, pick the final set and save.
/// `progress` receives human-readable lines for the GUI/CLI log pane.
pub async fn run_update(
    cfg: &mut Config,
    pool: Option<&Arc<TargetPool>>,
    options: UpdateOptions,
    progress: Option<&(dyn Fn(String) + Send + Sync)>,
) -> UpdateReport {
    let started = Instant::now();
    let mut report = UpdateReport::default();
    let say = |msg: String| {
        if let Some(p) = progress {
            p(msg);
        }
    };
    let sources: Vec<String> = options
        .sources
        .clone()
        .unwrap_or_else(|| cfg.update_sources.clone())
        .iter()
        .map(|s| normalize_source_url(s))
        .filter(|s| !s.is_empty())
        .collect();
    let do_verify = options.verify.unwrap_or(cfg.update_verify);
    let limit = options.max_targets.unwrap_or(cfg.update_max).clamp(1, 64);
    let fetch_timeout = options
        .timeout
        .unwrap_or_else(|| Duration::from_secs_f64(cfg.update_timeout));
    report.verified = do_verify;

    if sources.is_empty() {
        report
            .errors
            .push("no UPDATE_SOURCES configured (add a GitHub raw URL in Settings)".into());
        report.elapsed_secs = started.elapsed().as_secs_f64();
        return report;
    }

    say(format!("Fetching {} source(s)...", sources.len()));
    // Parallel fetch (bounded by source count, which is small in practice).
    let mut fetches = tokio::task::JoinSet::new();
    for (idx, source) in sources.iter().enumerate() {
        let source = source.clone();
        fetches.spawn_blocking(move || (idx, read_source_text(&source, fetch_timeout)));
    }
    let mut fetched: Vec<Option<(Option<String>, SourceResult)>> = vec![None; sources.len()];
    while let Some(joined) = fetches.join_next().await {
        if let Ok((idx, result)) = joined {
            fetched[idx] = Some(result);
        }
    }

    let mut combined: Vec<Target> = Vec::new();
    let mut seen: HashSet<Target> = HashSet::new();
    for (source, item) in sources.iter().zip(fetched) {
        let Some((text, result)) = item else { continue };
        if !result.ok || text.is_none() {
            say(format!("  [fail] {} -> {}", source, result.error));
            report.errors.push(format!("{}: {}", source, result.error));
            report.sources.push(result);
            continue;
        }
        let text = text.unwrap();
        let (targets, stats) =
            parse_entries(&text, cfg.target_port, cfg.exclude_cloudflare, false, 5000);
        report.stats.add(&stats);
        let mut added = 0;
        for t in targets {
            if seen.insert(t) {
                combined.push(t);
                added += 1;
            }
        }
        say(format!(
            "  [ok]   {} -> {} B, {} new (cf-filtered {}, invalid {})",
            source,
            result.bytes,
            added,
            stats.excluded_cloudflare,
            stats.excluded_invalid + stats.excluded_private
        ));
        report.sources.push(result);
    }

    report.candidates = combined.len();
    if combined.is_empty() {
        report
            .errors
            .push("no usable non-Cloudflare IPv4 targets found in the sources".into());
        report.elapsed_secs = started.elapsed().as_secs_f64();
        return report;
    }

    let mut latencies: HashMap<String, f64> = HashMap::new();
    let final_targets: Vec<Target>;
    if do_verify {
        say(format!(
            "Probing {} candidate(s) (timeout {}s)...",
            combined.len(),
            cfg.probe_timeout
        ));
        let results = probe_many(
            &combined,
            Duration::from_secs_f64(cfg.probe_timeout),
            16.min(combined.len().max(1)),
        )
        .await;
        let mut alive: Vec<(Target, f64)> = Vec::new();
        for (target, ok, ms) in results {
            if ok {
                if let Some(ms) = ms {
                    latencies.insert(target.key(), ms);
                    alive.push((target, ms));
                }
            }
        }
        alive.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        report.alive = alive.len();
        final_targets = alive.into_iter().take(limit).map(|(t, _)| t).collect();
        say(format!(
            "  alive: {}/{} -> keeping {}",
            report.alive,
            combined.len(),
            final_targets.len()
        ));
        if final_targets.is_empty() {
            report
                .errors
                .push("none of the fetched IPs answered TCP; existing list kept".into());
            report.elapsed_secs = started.elapsed().as_secs_f64();
            return report;
        }
    } else {
        final_targets = combined.into_iter().take(limit).collect();
        say(format!(
            "  skipping probe (fast mode) -> keeping first {}",
            final_targets.len()
        ));
    }

    report.target_keys = final_targets.iter().map(|t| t.key()).collect();
    report.targets = final_targets.clone();
    report.latencies = latencies.clone();
    report.ok = true;

    if options.save {
        cfg.target_ips = report.target_keys.clone();
        cfg.target_ip = final_targets[0].ip.to_string();
        cfg.target_port = final_targets[0].port;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        cfg.last_update = format_stamp(now);
        cfg.renormalize();
        match cfg.save() {
            Ok(_) => report.saved = true,
            Err(e) => report.errors.push(format!("cannot save config: {e}")),
        }
        if let Some(pool) = pool {
            pool.set_targets(final_targets.clone());
            for t in &final_targets {
                if let Some(ms) = latencies.get(&t.key()) {
                    pool.apply_probe(*t, true, Some(*ms));
                }
            }
        }
    }
    report.elapsed_secs = started.elapsed().as_secs_f64();
    slog!(
        "ok",
        "update: saved {} target(s) from {}/{} source(s) in {:.1}s",
        final_targets.len(),
        report.sources_ok(),
        report.sources.len(),
        report.elapsed_secs
    );
    report
}

/// Run the GitHub update on start when enabled and the list is stale.
pub async fn maybe_auto_update(
    cfg: &mut Config,
    pool: Option<&Arc<TargetPool>>,
    progress: Option<&(dyn Fn(String) + Send + Sync)>,
) -> Option<UpdateReport> {
    if !cfg.auto_update_on_start || cfg.update_sources.is_empty() {
        return None;
    }
    if let Some(age) = cfg.update_age_hours() {
        if cfg.update_max_age_hours > 0.0 && age < cfg.update_max_age_hours {
            return None;
        }
    }
    Some(run_update(cfg, pool, UpdateOptions::default(), progress).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_url_normalisation() {
        assert_eq!(
            normalize_source_url("https://github.com/mado3ein/SNiBypass/blob/main/ips.txt"),
            "https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt"
        );
        assert_eq!(
            normalize_source_url("https://www.github.com/foo/bar"),
            "https://raw.githubusercontent.com/foo/bar/HEAD/README.md"
        );
        assert_eq!(
            normalize_source_url("github.com/foo/bar/blob/dev/list.txt"),
            "https://raw.githubusercontent.com/foo/bar/dev/list.txt"
        );
        assert_eq!(
            normalize_source_url("https://gist.github.com/user/abc123"),
            "https://gist.githubusercontent.com/user/abc123/raw"
        );
        assert_eq!(
            normalize_source_url("https://example.com/ips.txt"),
            "https://example.com/ips.txt"
        );
        assert!(
            fresh_fetch_url("https://raw.githubusercontent.com/a/b/main/ips.txt").contains("?t=")
        );
        assert_eq!(
            fresh_fetch_url("https://example.com/ips.txt"),
            "https://example.com/ips.txt"
        );
    }

    #[tokio::test]
    async fn update_from_local_file_no_verify() {
        let dir = std::env::temp_dir().join(format!("snibypass-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let list = dir.join("ips.txt");
        std::fs::write(
            &list,
            "185.207.197.240:443\n104.19.229.21:443\n83.217.195.7\n",
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.path = dir.join("config.json");
        let report = run_update(
            &mut cfg,
            None,
            UpdateOptions {
                sources: Some(vec![list.to_string_lossy().to_string()]),
                verify: Some(false),
                ..Default::default()
            },
            None,
        )
        .await;
        assert!(report.ok && report.saved);
        assert_eq!(
            report.target_keys,
            vec!["185.207.197.240:443", "83.217.195.7:443"]
        );
        assert_eq!(report.stats.excluded_cloudflare, 1);
        let reloaded = Config::load(&cfg.path);
        assert_eq!(reloaded.target_ips, report.target_keys);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
