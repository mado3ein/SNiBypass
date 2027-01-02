//! SNiBypass core — GUI-agnostic Rust rewrite of the Python original
//! (https://github.com/mado3ein/SNiBypass, GPL-3.0; see NOTICE).
//!
//! A local TCP relay (`127.0.0.1:40443` by default) with smart multi-IP
//! failover and two SNI-spoof decoy methods (`mask`, `ghost`; Windows +
//! WinDivert + Administrator) plus a plain-relay baseline (`off`, anywhere).
//!
//! Front-ends (CLI today; the Tauri GUI — chosen over an egui prototype —
//! next) bind to [`Engine`] and the serialisable state types it returns:
//! Tauri commands wrap its async start/stop/probe/update/auto-test methods
//! and emit `ServiceSnapshot`/`LogEntry` events. Nothing in this crate
//! knows about any UI toolkit.

pub mod config;
pub mod engine;
pub mod injector;
#[cfg(windows)]
pub mod injector_windows;
pub mod ips;
pub mod log;
pub mod packet;
pub mod relay;
pub mod rng;
#[cfg(feature = "tester")]
pub mod tester;
pub mod tls;
mod tls_template;
pub mod updater;

pub use config::{Config, Method};
pub use engine::Engine;
pub use injector::{DecoyEngine, DecoyError, DecoyInjector, InjectorStats};
pub use ips::{Target, TargetPool, TargetRow};
pub use log::LogEntry;
pub use relay::{RelayService, ServiceError, ServiceSnapshot};
#[cfg(feature = "tester")]
pub use tester::TestResult;
pub use updater::{UpdateOptions, UpdateReport};
