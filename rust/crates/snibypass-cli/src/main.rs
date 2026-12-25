//! Headless CLI front-end proving the core end-to-end. The graphical
//! versions (egui / Tauri prototypes) bind to the same `snibypass-core`
//! `Engine` API this file uses.

use snibypass_core::{Config, Engine, Method, UpdateOptions};
use std::path::PathBuf;
use std::time::Duration;

fn usage() {
    println!(
        "SNiBypass (Rust core) {}\n\
         Usage: snibypass [--config config.json] [--method mask|ghost|off] [--port N]\n\
         \x20                [--update] [--probe] [--test DOMAIN] [--help]\n\
         \n\
         With no action flag: start the relay and run until Ctrl+C.\n\
         mask/ghost need Windows + WinDivert + Administrator; off works anywhere.",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = PathBuf::from("config.json");
    let mut method: Option<Method> = None;
    let mut port: Option<u16> = None;
    let mut action = "run";
    let mut test_domain = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                usage();
                return;
            }
            "--config" => {
                i += 1;
                config_path = args.get(i).map(PathBuf::from).unwrap_or(config_path);
            }
            "--method" => {
                i += 1;
                method = args.get(i).and_then(|s| s.parse().ok());
                if method.is_none() {
                    eprintln!("--method must be mask|ghost|off");
                    std::process::exit(2);
                }
            }
            "--port" => {
                i += 1;
                port = args.get(i).and_then(|s| s.parse().ok());
            }
            "--update" => action = "update",
            "--probe" => action = "probe",
            "--test" => {
                action = "test";
                i += 1;
                test_domain = args.get(i).cloned().unwrap_or_default();
            }
            other => {
                eprintln!("unknown argument: {other}");
                usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let mut cfg = Config::load(&config_path);
    if let Some(m) = method {
        cfg.method = m;
    }
    if let Some(p) = port {
        cfg.listen_port = p;
    }
    cfg.renormalize();
    let engine = Engine::new(cfg);

    // Stream engine logs to stdout.
    let mut logs = engine.subscribe_logs();
    tokio::spawn(async move {
        while let Ok(entry) = logs.recv().await {
            println!("[{:5}] {}", entry.level.to_uppercase(), entry.message);
        }
    });

    match action {
        "update" => {
            let progress = |msg: String| println!("{msg}");
            let report = engine
                .update_ips(UpdateOptions::default(), Some(&progress))
                .await;
            if report.ok {
                println!("updated: {} target(s) saved", report.target_keys.len());
                for (key, ms) in &report.latencies {
                    println!("  {key}  {ms:.1} ms");
                }
            } else {
                for e in &report.errors {
                    eprintln!("update failed: {e}");
                }
                std::process::exit(1);
            }
        }
        "probe" => {
            for row in engine.probe_all().await {
                let ms = row
                    .latency_ms
                    .map(|m| format!("{m:.1} ms"))
                    .unwrap_or_else(|| "-".into());
                println!("{:22} {:10} {}", row.target, row.status, ms);
            }
        }
        "test" => {
            if test_domain.is_empty() {
                eprintln!("--test needs a domain, e.g. --test www.google.com");
                std::process::exit(2);
            }
            let progress = |msg: String| println!("{msg}");
            let (_ip, results) = engine
                .auto_test(&test_domain, None, &Method::ALL, Some(&progress))
                .await;
            for r in &results {
                println!("{}", r.line());
            }
            if !results.iter().any(|r| r.ok) {
                std::process::exit(1);
            }
        }
        _ => {
            let progress = |msg: String| println!("{msg}");
            let _ = engine.maybe_auto_update(Some(&progress)).await;
            match engine.start().await {
                Ok(port) => {
                    println!(
                        "SNiBypass relay on 127.0.0.1:{port} (method={}) - Ctrl+C to stop",
                        engine.config().method
                    );
                    let _ = tokio::signal::ctrl_c().await;
                    engine.stop().await;
                    let snap = engine.snapshot();
                    println!(
                        "stopped: {} connection(s), {} failover(s), up {} B / down {} B",
                        snap.connections, snap.failovers, snap.bytes_up, snap.bytes_down
                    );
                }
                Err(e) => {
                    eprintln!("cannot start: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
    // Let the log printer flush.
    tokio::time::sleep(Duration::from_millis(50)).await;
}
