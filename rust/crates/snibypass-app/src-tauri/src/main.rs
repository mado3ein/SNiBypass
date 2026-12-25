//! SNiBypass graphical app — Tauri v2 backend on the real `snibypass-core`
//! Engine (no mock data). Commands wrap Engine's async API; log entries and
//! update/auto-test progress stream to the Persian RTL frontend as events,
//! and the dashboard polls `get_snapshot` once a second.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use snibypass_core::config::norm_endpoint;
use snibypass_core::{Config, Engine, LogEntry, Method, ServiceSnapshot, UpdateOptions};
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State};

struct AppState {
    engine: Arc<Engine>,
    config_path: PathBuf,
}

/// Everything the frontend needs for a full render. `config` keeps the
/// on-disk SCREAMING_SNAKE_CASE keys of config.json.
#[derive(Serialize)]
struct UiState {
    snapshot: ServiceSnapshot,
    config: serde_json::Value,
    config_path: String,
    logs: Vec<LogEntry>,
}

#[derive(Deserialize)]
struct SettingsInput {
    listen_port: u16,
    target_port: u16,
    fake_snis: String,
    connect_timeout: f64,
    connect_retries: u32,
    health_interval: u32,
    exclude_cloudflare: bool,
    auto_update: bool,
    update_sources: String,
}

/// Map core (English) errors to Persian UI messages, keeping the original
/// text appended for troubleshooting.
fn fa_error(raw: String) -> String {
    let lower = raw.to_ascii_lowercase();
    let hint = if lower.contains("windivert.dll not found") {
        "فایل WinDivert.dll پیدا نشد؛ باید کنار فایل اجرایی برنامه باشد (WinDivert64.sys هم همین‌طور)."
    } else if lower.contains("administrator") {
        "این روش به دسترسی Administrator نیاز دارد؛ برنامه را با «Run as administrator» اجرا کنید، یا روش off را انتخاب کنید."
    } else if lower.contains("driver file not found") {
        "فایل درایور WinDivert64.sys پیدا نشد؛ باید کنار WinDivert.dll و فایل اجرایی باشد."
    } else if lower.contains("blocked the windivert driver") {
        "ویندوز درایور WinDivert را مسدود کرد (بررسی امضا)؛ نسخه‌ی رسمی WinDivert را از reqrypt.org بگیرید."
    } else if lower.contains("cannot listen") || lower.contains("10048") {
        "پورت شنود در دسترس نیست؛ احتمالاً برنامه‌ی دیگری از آن استفاده می‌کند. پورت را در تنظیمات عوض کنید یا آن برنامه را ببندید."
    } else if lower.contains("needs windows") {
        "روش‌های mask و ghost فقط روی ویندوز با WinDivert کار می‌کنند؛ روی این سیستم روش off را انتخاب کنید."
    } else {
        "خطا رخ داد."
    };
    format!("{hint}\n({raw})")
}

fn ui_state(state: &AppState) -> UiState {
    UiState {
        snapshot: state.engine.snapshot(),
        config: serde_json::to_value(state.engine.config()).unwrap_or_default(),
        config_path: state.config_path.display().to_string(),
        logs: state.engine.recent_logs(200),
    }
}

/// Apply a config change, restarting the relay if it was running so the
/// change (method / settings / IP list) takes effect immediately.
async fn apply_config(state: &AppState, cfg: Config) -> Result<UiState, String> {
    let was_running = state.engine.is_running();
    if was_running {
        state.engine.stop().await;
    }
    state
        .engine
        .set_config(cfg, true)
        .map_err(|e| fa_error(format!("cannot save config.json: {e}")))?;
    if was_running {
        state
            .engine
            .start()
            .await
            .map_err(|e| fa_error(e.to_string()))?;
    }
    Ok(ui_state(state))
}

#[tauri::command]
fn get_state(state: State<'_, AppState>) -> UiState {
    ui_state(&state)
}

#[tauri::command]
fn get_snapshot(state: State<'_, AppState>) -> ServiceSnapshot {
    state.engine.snapshot()
}

#[tauri::command]
async fn start_relay(state: State<'_, AppState>) -> Result<UiState, String> {
    state
        .engine
        .start()
        .await
        .map_err(|e| fa_error(e.to_string()))?;
    Ok(ui_state(&state))
}

#[tauri::command]
async fn stop_relay(state: State<'_, AppState>) -> Result<UiState, String> {
    state.engine.stop().await;
    Ok(ui_state(&state))
}

#[tauri::command]
async fn set_method(state: State<'_, AppState>, method: String) -> Result<UiState, String> {
    let method: Method = method.parse().map_err(|e: String| fa_error(e))?;
    let mut cfg = state.engine.config();
    cfg.method = method;
    apply_config(&state, cfg).await
}

#[tauri::command]
async fn probe_all(state: State<'_, AppState>) -> Result<UiState, String> {
    state.engine.probe_all().await;
    Ok(ui_state(&state))
}

#[tauri::command]
async fn update_ips(app: AppHandle, state: State<'_, AppState>) -> Result<UiState, String> {
    let progress = |msg: String| {
        let _ = app.emit("progress", msg);
    };
    let report = state
        .engine
        .update_ips(UpdateOptions::default(), Some(&progress))
        .await;
    if report.ok {
        Ok(ui_state(&state))
    } else {
        let detail = if report.errors.is_empty() {
            "no usable IPs found".to_string()
        } else {
            report.errors.join("; ")
        };
        Err(fa_error(format!(
            "IP update failed, current list kept: {detail}"
        )))
    }
}

#[tauri::command]
async fn add_ip(state: State<'_, AppState>, addr: String) -> Result<UiState, String> {
    let mut cfg = state.engine.config();
    let endpoint = norm_endpoint(&addr, cfg.target_port)
        .ok_or_else(|| fa_error(format!("invalid IP endpoint: {addr:?}")))?;
    // The user's own server IP must be tried first; appending it behind the
    // shipped sample IPs means most connections land on servers that do not
    // host the client's SNI. Make it primary (front of the pool).
    cfg.target_ips.retain(|t| t != &endpoint);
    cfg.target_ips.insert(0, endpoint.clone());
    cfg.target_ip = endpoint.split(':').next().unwrap_or_default().to_string();
    apply_config(&state, cfg).await
}

#[tauri::command]
async fn remove_ip(state: State<'_, AppState>, target: String) -> Result<UiState, String> {
    let mut cfg = state.engine.config();
    if cfg.target_ips.len() <= 1 {
        return Err(fa_error("cannot remove the last target IP".to_string()));
    }
    cfg.target_ips.retain(|t| t != &target);
    apply_config(&state, cfg).await
}

#[tauri::command]
async fn save_settings(
    state: State<'_, AppState>,
    settings: SettingsInput,
) -> Result<UiState, String> {
    let mut cfg = state.engine.config();
    cfg.listen_port = settings.listen_port;
    cfg.target_port = settings.target_port;
    cfg.fake_snis = settings
        .fake_snis
        .split([',', '\n', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(first) = cfg.fake_snis.first() {
        cfg.fake_sni = first.clone();
    }
    cfg.connect_timeout = settings.connect_timeout;
    cfg.connect_retries = settings.connect_retries;
    cfg.health_interval = settings.health_interval;
    cfg.exclude_cloudflare = settings.exclude_cloudflare;
    cfg.auto_update_on_start = settings.auto_update;
    cfg.update_sources = settings
        .update_sources
        .split(['\n', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    apply_config(&state, cfg).await
}

#[tauri::command]
async fn auto_test(
    app: AppHandle,
    state: State<'_, AppState>,
    domain: String,
) -> Result<String, String> {
    let domain = domain.trim().to_string();
    if domain.is_empty() {
        return Err(fa_error("auto-test domain is empty".to_string()));
    }
    let progress = |msg: String| {
        let _ = app.emit("progress", msg);
    };
    let (_ip, results) = state
        .engine
        .auto_test(&domain, None, &Method::ALL, Some(&progress))
        .await;
    let mut out: Vec<String> = results.iter().map(|r| r.line()).collect();
    let best = results.iter().filter(|r| r.ok).min_by(|a, b| {
        a.latency_ms
            .unwrap_or(f64::MAX)
            .partial_cmp(&b.latency_ms.unwrap_or(f64::MAX))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    match best {
        Some(r) => out.push(format!("→ Recommended: {}", r.method)),
        None => out.push("→ هیچ روشی موفق نبود؛ IPها و دامنه را بررسی کنید.".to_string()),
    }
    Ok(out.join("\n"))
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) -> UiState {
    snibypass_core::log::clear();
    ui_state(&state)
}

/// Config location: a `config.json` next to the exe wins (portable mode,
/// same as the Python original); otherwise the per-user app config dir
/// (`%APPDATA%\ir.snibypass.app\config.json` on Windows), created on save.
fn resolve_config_path(app: &tauri::App) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable = dir.join("config.json");
            if portable.exists() {
                return portable;
            }
        }
    }
    app.path()
        .app_config_dir()
        .map(|d| d.join("config.json"))
        .unwrap_or_else(|_| PathBuf::from("config.json"))
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let config_path = resolve_config_path(app);
            let engine = Engine::new(Config::load(&config_path));

            // Stream log entries to the frontend.
            let handle = app.handle().clone();
            let mut rx = engine.subscribe_logs();
            tauri::async_runtime::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(entry) => {
                            let _ = handle.emit("log-entry", entry);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            // Refresh the IP list on start when enabled and stale.
            let bg = engine.clone();
            tauri::async_runtime::spawn(async move {
                let _ = bg.maybe_auto_update(None).await;
            });

            app.manage(AppState {
                engine,
                config_path,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_snapshot,
            start_relay,
            stop_relay,
            set_method,
            probe_all,
            update_ips,
            add_ip,
            remove_ip,
            save_settings,
            auto_test,
            clear_logs
        ])
        .run(tauri::generate_context!())
        .expect("error while running SNiBypass");
}
