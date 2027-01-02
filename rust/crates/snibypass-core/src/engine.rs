//! GUI-facing facade. The Tauri GUI (chosen over an egui prototype) binds
//! to this one
//! type instead of wiring config/pool/relay/updater/tester themselves:
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use snibypass_core::{Config, Engine};
//! let engine = Engine::new(Config::load("config.json"));
//! engine.start().await?;                 // relay + health + injector
//! let snap = engine.snapshot();          // serialisable dashboard state
//! let logs = engine.recent_logs(50);     // or engine.subscribe_logs()
//! engine.stop().await;
//! # Ok(()) }
//! ```
//!
//! State types (`ServiceSnapshot`, `TargetRow`, `LogEntry`, `UpdateReport`,
//! `TestResult`) are all `serde::Serialize`, so Tauri commands can return them and Tauri events can stream them
//! (`snapshot()` polling or `subscribe_logs()` push) with no conversion layer.

use crate::config::Config;
#[cfg(feature = "tester")]
use crate::config::Method;
use crate::ips::{make_targets, TargetPool};
use crate::log::{self, LogEntry};
use crate::relay::{RelayService, ServiceError, ServiceSnapshot};
#[cfg(feature = "tester")]
use crate::tester::{auto_test, TestResult};
use crate::updater::{maybe_auto_update, run_update, UpdateOptions, UpdateReport};
#[cfg(feature = "tester")]
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::broadcast;

pub struct Engine {
    config: RwLock<Config>,
    pool: Arc<TargetPool>,
    relay: RwLock<Option<Arc<RelayService>>>,
}

impl Engine {
    pub fn new(config: Config) -> Arc<Self> {
        log::configure(&config.log_level, &config.log_file);
        let pool = Arc::new(TargetPool::new(make_targets(&config.endpoints())));
        Arc::new(Self {
            config: RwLock::new(config),
            pool,
            relay: RwLock::new(None),
        })
    }

    pub fn config(&self) -> Config {
        self.config.read().unwrap().clone()
    }

    /// Replace the config (GUI settings save). Takes effect on next start;
    /// the pool is re-seeded immediately so the dashboard reflects it.
    pub fn set_config(&self, mut config: Config, save: bool) -> std::io::Result<()> {
        config.renormalize();
        if save {
            config.save()?;
        }
        log::configure(&config.log_level, &config.log_file);
        self.pool.set_targets(make_targets(&config.endpoints()));
        *self.config.write().unwrap() = config;
        Ok(())
    }

    pub fn pool(&self) -> Arc<TargetPool> {
        self.pool.clone()
    }

    pub fn is_running(&self) -> bool {
        self.relay
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|r| r.is_running())
    }

    /// Start the relay (bind -> arm injector -> health loop). Returns the
    /// actual listen port (relevant when `LISTEN_PORT = 0`).
    pub async fn start(&self) -> Result<u16, ServiceError> {
        if let Some(relay) = self.relay.read().unwrap().as_ref() {
            if relay.is_running() {
                return Ok(relay.local_port().unwrap_or(0));
            }
        }
        let relay = Arc::new(RelayService::new(self.config(), Some(self.pool.clone())));
        let port = relay.start().await?;
        *self.relay.write().unwrap() = Some(relay);
        Ok(port)
    }

    pub async fn stop(&self) {
        // Keep the stopped relay so snapshot() still reports final stats.
        let relay = self.relay.read().unwrap().clone();
        if let Some(relay) = relay {
            relay.stop().await;
        }
    }

    /// Dashboard snapshot; valid whether or not the relay is running.
    pub fn snapshot(&self) -> ServiceSnapshot {
        if let Some(relay) = self.relay.read().unwrap().as_ref() {
            return relay.snapshot();
        }
        let cfg = self.config();
        ServiceSnapshot {
            running: false,
            method: cfg.method.to_string(),
            listen: format!("{}:{}", cfg.listen_host, cfg.listen_port),
            uptime_secs: 0.0,
            connections: 0,
            active: 0,
            failed_conns: 0,
            failovers: 0,
            bytes_up: 0,
            bytes_down: 0,
            decoys: 0,
            alerts: 0,
            injector_errors: 0,
            injector_active: false,
            targets_total: self.pool.len(),
            targets_healthy: self.pool.healthy_count(),
            rows: self.pool.rows(),
        }
    }

    pub fn recent_logs(&self, count: usize) -> Vec<LogEntry> {
        log::recent(count)
    }
    pub fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        log::subscribe()
    }

    /// Probe all targets now (parallel, bounded) and return dashboard rows.
    pub async fn probe_all(&self) -> Vec<crate::ips::TargetRow> {
        let timeout = Duration::from_secs_f64(self.config().probe_timeout);
        self.pool.probe_all(timeout, 12, false).await
    }

    /// "UPDATE IPs FROM GITHUB": fetch, filter, verify, save, reseed pool.
    pub async fn update_ips(
        &self,
        options: UpdateOptions,
        progress: Option<&(dyn Fn(String) + Send + Sync)>,
    ) -> UpdateReport {
        let mut cfg = self.config();
        let report = run_update(&mut cfg, Some(&self.pool), options, progress).await;
        if report.ok {
            *self.config.write().unwrap() = cfg;
            self.restart_if_running().await;
        }
        report
    }

    /// Auto-update on start when enabled and stale; `None` if skipped.
    pub async fn maybe_auto_update(
        &self,
        progress: Option<&(dyn Fn(String) + Send + Sync)>,
    ) -> Option<UpdateReport> {
        let mut cfg = self.config();
        let report = maybe_auto_update(&mut cfg, Some(&self.pool), progress).await;
        if let Some(report) = &report {
            if report.ok {
                *self.config.write().unwrap() = cfg;
                self.restart_if_running().await;
            }
        }
        report
    }

    /// The WinDivert filter is built from the pool when the relay is
    /// constructed; if the IP list changed while running, rebuild the relay
    /// or packets to the new targets bypass the injector (no decoy, DPI
    /// sees the real SNI) while the UI still shows "running".
    async fn restart_if_running(&self) {
        if self.is_running() {
            self.stop().await;
            if let Err(e) = self.start().await {
                crate::slog!("warn", "relay restart after IP update failed: {e}");
            }
        }
    }

    /// AUTO-TEST: try mask/ghost/off (or a subset) against a real domain.
    #[cfg(feature = "tester")]
    pub async fn auto_test(
        &self,
        domain: &str,
        ip: Option<Ipv4Addr>,
        methods: &[Method],
        progress: Option<&(dyn Fn(String) + Send + Sync)>,
    ) -> (Option<Ipv4Addr>, Vec<TestResult>) {
        auto_test(
            &self.config(),
            domain,
            ip,
            443,
            methods,
            Duration::from_secs(8),
            progress,
        )
        .await
    }
}
