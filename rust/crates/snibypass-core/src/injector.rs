//! Decoy injector abstraction + the mask/ghost decision logic.
//!
//! Port of `snibypass/injector.py`, split in two:
//! * [`DecoyEngine`] — pure, OS-independent state machine. Feed it outbound
//!   IPv4/TCP packets; it decides when to emit decoys through a sender
//!   callback. Unit-tested on Linux with a fake sender.
//! * [`DecoyInjector`] trait — the platform transport. On Windows this is
//!   WinDivert (see `injector_windows.rs`, DLL loaded dynamically); on other
//!   platforms `mask`/`ghost` fail clearly at start and `off` works anywhere.
//!
//! Methods (unchanged from the original):
//! * **mask** — clone the real ClientHello, swap only the SNI for an
//!   equal-length whitelisted Iranian domain, send the clone far behind the
//!   real sequence number (PSH+ACK). DPI sees a genuine Iranian handshake;
//!   the server drops the clone as old data.
//! * **ghost** — GhostSNI recipe `ws-ts-ack-tlsalert`: out-of-window
//!   synthetic ClientHello as ACK+RST win0 + TS/NOP, then a plaintext TLS
//!   close_notify. The real ClientHello is untouched.
//! * **off** — plain relay, no injection, no Administrator needed.

use crate::config::{Config, Method};
use crate::packet::{
    build_ghost_alert, build_ghost_main, build_mask_decoy, flags, mask_offset, parse_ipv4_tcp,
};
use crate::rng::Rng;
use crate::slog;
use crate::tls::{
    make_client_hello, parse_client_hello, rewrite_sni, same_length_sni, HANDSHAKE_CLIENT_HELLO,
    TLS_CLOSE_NOTIFY, TLS_HANDSHAKE,
};
use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const REGISTER_TTL: Duration = Duration::from_secs(20);

#[derive(Clone, Debug)]
pub struct DecoyError(pub String);
impl std::fmt::Display for DecoyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for DecoyError {}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct InjectorStats {
    pub decoys: u64,
    pub alerts: u64,
    pub skipped: u64,
    pub errors: u64,
}

#[cfg(windows)]
#[derive(Default)]
pub(crate) struct AtomicStats {
    pub decoys: AtomicU64,
    pub alerts: AtomicU64,
    pub skipped: AtomicU64,
    pub errors: AtomicU64,
}
#[cfg(windows)]
impl AtomicStats {
    pub fn snapshot(&self) -> InjectorStats {
        InjectorStats {
            decoys: self.decoys.load(Ordering::Relaxed),
            alerts: self.alerts.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Platform transport for decoys. Implementations must be thread-safe; the
/// relay registers each outbound connection's local port before `connect()`.
pub trait DecoyInjector: Send + Sync {
    fn start(&self) -> Result<(), DecoyError>;
    fn stop(&self);
    fn enabled(&self) -> bool;
    /// Arm a local outbound port; the next handshake on it gets one decoy.
    fn register(&self, local_port: u16, dst: Ipv4Addr, dst_port: u16) -> bool;
    fn unregister(&self, local_port: u16);
    fn stats(&self) -> InjectorStats;
}

/// `off` method: no injection anywhere, no admin rights.
pub struct NoopInjector;
impl DecoyInjector for NoopInjector {
    fn start(&self) -> Result<(), DecoyError> {
        Ok(())
    }
    fn stop(&self) {}
    fn enabled(&self) -> bool {
        false
    }
    fn register(&self, _: u16, _: Ipv4Addr, _: u16) -> bool {
        false
    }
    fn unregister(&self, _: u16) {}
    fn stats(&self) -> InjectorStats {
        InjectorStats::default()
    }
}

/// mask/ghost requested on a platform without WinDivert.
pub struct UnsupportedInjector {
    method: Method,
}
impl DecoyInjector for UnsupportedInjector {
    fn start(&self) -> Result<(), DecoyError> {
        Err(DecoyError(format!(
            "method '{}' needs Windows + WinDivert (Administrator); \
             on this platform choose method 'off' (plain relay, no admin)",
            self.method
        )))
    }
    fn stop(&self) {}
    fn enabled(&self) -> bool {
        false
    }
    fn register(&self, _: u16, _: Ipv4Addr, _: u16) -> bool {
        false
    }
    fn unregister(&self, _: u16) {}
    fn stats(&self) -> InjectorStats {
        InjectorStats::default()
    }
}

/// Build the right injector for the configured method/platform.
pub fn create_injector(cfg: &Config, targets: &[(Ipv4Addr, u16)]) -> Arc<dyn DecoyInjector> {
    match cfg.method {
        Method::Off => Arc::new(NoopInjector),
        #[allow(unused_variables)]
        method => {
            #[cfg(windows)]
            {
                Arc::new(crate::injector_windows::WinDivertInjector::new(
                    cfg,
                    targets.to_vec(),
                ))
            }
            #[cfg(not(windows))]
            {
                let _ = targets;
                Arc::new(UnsupportedInjector { method })
            }
        }
    }
}

// ------------------------------------------------------------- pure engine
#[derive(Clone, Debug)]
struct Arm {
    dst_ip: Ipv4Addr,
    dst_port: u16,
    expires_at: Instant,
    sni: String,
}

#[derive(Clone, Copy, Default)]
struct ConnState {
    syn_seq: Option<u32>,
    done: bool,
}

/// What the transport should do with the original packet after `process`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessOutcome {
    /// Send the original packet on (decoys, if any, were already emitted).
    PassOriginal,
    /// The engine already sent the original (ghost: real ACK first).
    AlreadySent,
}

/// OS-independent mask/ghost state machine (the heart of the injector).
pub struct DecoyEngine {
    method: Method,
    snis: Vec<String>,
    decoy_alert: bool,
    mask_pad_sni: bool,
    decoy_random_offset: bool,
    decoy_seq_offset: u32,
    pending: HashMap<u16, Arm>,
    states: HashMap<u16, ConnState>,
    sni_rr: usize,
    rng: Rng,
    pub stats: InjectorStats,
}

impl DecoyEngine {
    pub fn new(cfg: &Config) -> Self {
        let pool: Vec<String> = cfg
            .sni_pool()
            .into_iter()
            .filter(|d| d.len() <= 200)
            .collect();
        Self {
            method: cfg.method,
            snis: if pool.is_empty() {
                vec!["soft98.ir".into()]
            } else {
                pool
            },
            decoy_alert: cfg.decoy_alert,
            mask_pad_sni: cfg.mask_pad_sni,
            decoy_random_offset: cfg.decoy_random_offset,
            decoy_seq_offset: cfg.decoy_seq_offset,
            pending: HashMap::new(),
            states: HashMap::new(),
            sni_rr: 0,
            rng: Rng::new(),
            stats: InjectorStats::default(),
        }
    }

    pub fn register(&mut self, local_port: u16, dst_ip: Ipv4Addr, dst_port: u16) {
        let sni = self.snis[self.sni_rr % self.snis.len()].clone();
        self.sni_rr += 1;
        self.pending.insert(
            local_port,
            Arm {
                dst_ip,
                dst_port,
                expires_at: Instant::now() + REGISTER_TTL,
                sni,
            },
        );
        self.states.remove(&local_port);
    }

    pub fn unregister(&mut self, local_port: u16) {
        self.pending.remove(&local_port);
        self.states.remove(&local_port);
    }

    pub fn clear(&mut self) {
        self.pending.clear();
        self.states.clear();
    }

    fn finish(&mut self, port: u16) {
        self.pending.remove(&port);
        self.states.remove(&port);
    }

    /// Handle one outbound packet. `send` transmits a raw packet (decoy or,
    /// for ghost, the original ACK). Mirrors Python `_process`.
    pub fn process(&mut self, packet: &[u8], send: &mut dyn FnMut(&[u8])) -> ProcessOutcome {
        let Some(view) = parse_ipv4_tcp(packet) else {
            return ProcessOutcome::PassOriginal;
        };
        let port = view.src_port;
        let now = Instant::now();
        let arm = match self.pending.get(&port) {
            None => return ProcessOutcome::PassOriginal,
            Some(arm) if now > arm.expires_at => {
                self.finish(port);
                return ProcessOutcome::PassOriginal;
            }
            Some(arm) => arm.clone(),
        };
        if arm.dst_ip.octets() != view.dst_ip || arm.dst_port != view.dst_port {
            return ProcessOutcome::PassOriginal;
        }
        let state = self.states.entry(port).or_default();
        let payload = view.payload(packet);

        match self.method {
            Method::Ghost => {
                // 1) remember the client's ISN from the SYN
                if view.has(flags::SYN) && !view.has(flags::ACK) && payload.is_empty() {
                    if state.syn_seq.is_none() {
                        state.syn_seq = Some(view.seq);
                    }
                    return ProcessOutcome::PassOriginal;
                }
                // 2) third handshake ACK: pass the real ACK, then inject
                if !state.done
                    && view.has(flags::ACK)
                    && !view.has(flags::SYN)
                    && !view.has(flags::RST)
                    && !view.has(flags::FIN)
                    && payload.is_empty()
                {
                    let syn_seq = state.syn_seq.unwrap_or_else(|| view.seq.wrapping_sub(1));
                    send(packet);
                    self.emit_ghost(packet, syn_seq, &arm, send);
                    self.finish(port);
                    return ProcessOutcome::AlreadySent;
                }
                ProcessOutcome::PassOriginal
            }
            Method::Mask => {
                if !state.done
                    && payload.len() >= 9
                    && payload[0] == TLS_HANDSHAKE
                    && payload[5] == HANDSHAKE_CLIENT_HELLO
                {
                    let payload = payload.to_vec();
                    self.emit_mask(packet, &payload, send);
                    self.finish(port);
                }
                ProcessOutcome::PassOriginal
            }
            Method::Off => ProcessOutcome::PassOriginal,
        }
    }

    fn emit_ghost(&mut self, base: &[u8], syn_seq: u32, arm: &Arm, send: &mut dyn FnMut(&[u8])) {
        let fake = make_client_hello(&arm.sni, &mut self.rng);
        let Some(main) = build_ghost_main(base, syn_seq, &fake, 0) else {
            self.stats.errors += 1;
            return;
        };
        let main_seq = parse_ipv4_tcp(&main).map(|v| v.seq).unwrap_or(0);
        send(&main);
        self.stats.decoys += 1;
        if self.decoy_alert {
            if let Some(alert) = build_ghost_alert(base, main_seq, &TLS_CLOSE_NOTIFY) {
                send(&alert);
                self.stats.alerts += 1;
            }
        }
        slog!(
            "debug",
            "ghost decoy: sni={} len={} seq={}",
            arm.sni,
            fake.len(),
            main_seq
        );
    }

    fn emit_mask(&mut self, base: &[u8], payload: &[u8], send: &mut dyn FnMut(&[u8])) {
        let (decoy_payload, note) = match parse_client_hello(payload) {
            Some(info) if !info.sni.is_empty() => {
                let fake_host =
                    same_length_sni(info.sni.len(), &self.snis, &mut self.rng, self.mask_pad_sni);
                match rewrite_sni(payload, &fake_host) {
                    Some(clone) if clone.len() > payload.len().max(1400) => {
                        // Never emit a decoy larger than the real segment that
                        // would risk exceeding the path MTU.
                        let note = format!(
                            "clone -> {fake_host} (synthetic, length {}B)",
                            fake_host.len()
                        );
                        (make_client_hello(&fake_host, &mut self.rng), note)
                    }
                    Some(clone) => {
                        let note = format!(
                            "clone {} -> {} ({}B{})",
                            info.sni,
                            fake_host,
                            fake_host.len(),
                            if fake_host.len() == info.sni.len() {
                                ""
                            } else {
                                " adjusted"
                            }
                        );
                        (clone, note)
                    }
                    None => {
                        let sni = self.snis[self.rng.below(self.snis.len())].clone();
                        (
                            make_client_hello(&sni, &mut self.rng),
                            "synthetic fallback".to_string(),
                        )
                    }
                }
            }
            _ => {
                let sni = self.snis[self.rng.below(self.snis.len())].clone();
                (
                    make_client_hello(&sni, &mut self.rng),
                    "synthetic fallback (hello split across segments)".to_string(),
                )
            }
        };
        let offset = mask_offset(
            self.decoy_random_offset,
            self.decoy_seq_offset,
            decoy_payload.len(),
            &mut self.rng,
        );
        match build_mask_decoy(base, &decoy_payload, offset) {
            Some(decoy) => {
                send(&decoy);
                self.stats.decoys += 1;
                slog!(
                    "debug",
                    "mask decoy: {} len={} offset={}",
                    note,
                    decoy_payload.len(),
                    offset
                );
            }
            None => self.stats.errors += 1,
        }
    }
}

/// Shared flag so transports can report liveness without a lock.
#[cfg(windows)]
pub(crate) type AliveFlag = Arc<AtomicBool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::sample_packet;
    use crate::tls::{make_client_hello, read_sni};

    fn engine(method: Method) -> DecoyEngine {
        let mut cfg = Config::default();
        cfg.method = method;
        DecoyEngine::new(&cfg)
    }

    #[test]
    fn mask_emits_clone_before_original() {
        let mut eng = engine(Method::Mask);
        eng.register(51000, "185.207.197.240".parse().unwrap(), 443);
        let mut rng = Rng::new();
        let hello = make_client_hello("www.google.com", &mut rng);
        let pkt = sample_packet(&hello, 100_000, flags::ACK | flags::PSH);
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let outcome = eng.process(&pkt, &mut |p| sent.push(p.to_vec()));
        assert_eq!(outcome, ProcessOutcome::PassOriginal);
        assert_eq!(sent.len(), 1, "one decoy");
        let decoy_view = parse_ipv4_tcp(&sent[0]).unwrap();
        assert!(decoy_view.seq < 100_000 - 2048, "out of window behind");
        let decoy_sni = read_sni(decoy_view.payload(&sent[0])).unwrap();
        assert_ne!(decoy_sni, "www.google.com");
        assert_eq!(eng.stats.decoys, 1);
        // second hello on same port: arm consumed, no more decoys
        let mut sent2 = Vec::new();
        eng.process(&pkt, &mut |p| sent2.push(p.to_vec()));
        assert!(sent2.is_empty());
    }

    #[test]
    fn ghost_syn_then_ack_emits_main_and_alert() {
        let mut eng = engine(Method::Ghost);
        eng.register(51000, "185.207.197.240".parse().unwrap(), 443);
        let syn = sample_packet(&[], 5000, flags::SYN);
        let ack = sample_packet(&[], 5001, flags::ACK);
        let mut sent: Vec<Vec<u8>> = Vec::new();
        assert_eq!(
            eng.process(&syn, &mut |p| sent.push(p.to_vec())),
            ProcessOutcome::PassOriginal
        );
        assert!(sent.is_empty());
        let outcome = eng.process(&ack, &mut |p| sent.push(p.to_vec()));
        assert_eq!(outcome, ProcessOutcome::AlreadySent);
        assert_eq!(sent.len(), 3, "real ACK + ghost main + close_notify");
        assert_eq!(sent[0], ack, "real ACK passed first, untouched");
        let main_view = parse_ipv4_tcp(&sent[1]).unwrap();
        assert!(main_view.has(flags::RST));
        assert_eq!(main_view.seq, 5001 - 517);
        assert!(read_sni(main_view.payload(&sent[1])).is_some());
        assert_eq!(eng.stats.decoys, 1);
        assert_eq!(eng.stats.alerts, 1);
    }

    #[test]
    fn unarmed_and_wrong_dst_packets_pass() {
        let mut eng = engine(Method::Mask);
        let pkt = sample_packet(&[0x16; 100], 1, flags::ACK | flags::PSH);
        let mut sent = Vec::new();
        eng.process(&pkt, &mut |p| sent.push(p.to_vec()));
        assert!(sent.is_empty());
        eng.register(51000, "1.2.3.4".parse().unwrap(), 443); // different dst
        eng.process(&pkt, &mut |p| sent.push(p.to_vec()));
        assert!(sent.is_empty());
    }

    #[test]
    fn unsupported_platform_fails_clearly() {
        let inj = UnsupportedInjector {
            method: Method::Mask,
        };
        let err = inj.start().unwrap_err().to_string();
        assert!(err.contains("Windows") && err.contains("off"));
    }
}
