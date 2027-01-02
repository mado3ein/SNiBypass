//! Local TCP relay with smart multi-IP failover, health monitor and decoy
//! injector (port of `snibypass/proxy.py`, async/tokio edition).
//!
//! Speed choices vs the Python original:
//! * one async task per connection instead of 3 OS threads per connection;
//! * fixed 64 KiB buffers reused for the life of each direction — the relay
//!   hot path performs **zero allocations** after setup;
//! * `TCP_NODELAY` + keepalive (30 s / 10 s, same values as the original);
//! * **staggered connect (Happy-Eyeballs style)**: candidate targets are
//!   tried in pool order, but if the first has not connected within
//!   [`CONNECT_STAGGER`] the next attempt starts in parallel and the first
//!   success wins. A fast first target therefore behaves exactly like the
//!   original sequential failover; a slow/hung one no longer blocks the
//!   connection for the full connect timeout. Only real failures are marked
//!   + cooled down; cancelled losing attempts are not punished. (One benign
//!   side effect: in `ghost` mode a losing attempt's handshake ACK may emit
//!   an extra decoy — harmless, it is out-of-window by construction.)
//! * health probing is parallel with bounded concurrency.

use crate::config::Config;
use crate::injector::{create_injector, DecoyInjector, InjectorStats};
use crate::ips::{make_targets, Target, TargetPool, TargetRow};
use crate::slog;
use serde::Serialize;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

pub const BUFFER_SIZE: usize = 65536;
/// Delay before starting the next candidate in parallel. Deliberately much
/// larger than classic Happy-Eyeballs (250 ms): pool entries are distinct
/// servers, not interchangeable addresses of one host, and on high-latency
/// links a correct first target often needs >250 ms to handshake. A short
/// stagger lets a wrong-but-fast sample IP win and the ClientHello lands on
/// a server that does not host the client's SNI. 1.5 s still rescues a hung
/// first target well before the 4 s connect timeout.
pub const CONNECT_STAGGER: Duration = Duration::from_millis(1500);

#[derive(Clone, Debug)]
pub struct ServiceError(pub String);
impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ServiceError {}

#[derive(Default)]
struct Stats {
    connections: AtomicU64,
    active: AtomicUsize,
    failed_conns: AtomicU64,
    failovers: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

/// Serializable dashboard state — the exact shape a GUI binds to
/// (egui reads it directly; Tauri can return it from a command / event).
#[derive(Clone, Debug, Serialize)]
pub struct ServiceSnapshot {
    pub running: bool,
    pub method: String,
    pub listen: String,
    pub uptime_secs: f64,
    pub connections: u64,
    pub active: usize,
    pub failed_conns: u64,
    pub failovers: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub decoys: u64,
    pub alerts: u64,
    pub injector_errors: u64,
    pub injector_active: bool,
    pub targets_total: usize,
    pub targets_healthy: usize,
    pub rows: Vec<TargetRow>,
}

fn tune_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&keepalive);
}

/// Owns the listener, target pool, health task and injector.
/// Cheap to share: wrap in `Arc` and hand clones to GUI + tasks.
pub struct RelayService {
    cfg: Config,
    pool: Arc<TargetPool>,
    injector: Arc<dyn DecoyInjector>,
    stats: Arc<Stats>,
    running: AtomicBool,
    local_port: AtomicUsize,
    started_at: std::sync::Mutex<Option<Instant>>,
    stop_tx: std::sync::Mutex<Option<watch::Sender<bool>>>,
    stop_rx: std::sync::Mutex<Option<watch::Receiver<bool>>>,
    tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    conn_permits: Arc<Semaphore>,
}

impl RelayService {
    pub fn new(cfg: Config, pool: Option<Arc<TargetPool>>) -> Self {
        let pool =
            pool.unwrap_or_else(|| Arc::new(TargetPool::new(make_targets(&cfg.endpoints()))));
        let targets: Vec<(Ipv4Addr, u16)> = pool.targets().iter().map(|t| (t.ip, t.port)).collect();
        let injector = create_injector(&cfg, &targets);
        let max = cfg.max_connections;
        Self {
            cfg,
            pool,
            injector,
            stats: Arc::new(Stats::default()),
            running: AtomicBool::new(false),
            local_port: AtomicUsize::new(0),
            started_at: std::sync::Mutex::new(None),
            stop_tx: std::sync::Mutex::new(None),
            stop_rx: std::sync::Mutex::new(None),
            tasks: std::sync::Mutex::new(Vec::new()),
            conn_permits: Arc::new(Semaphore::new(max)),
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }
    pub fn pool(&self) -> Arc<TargetPool> {
        self.pool.clone()
    }
    pub fn injector(&self) -> Arc<dyn DecoyInjector> {
        self.injector.clone()
    }
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
    pub fn local_port(&self) -> Option<u16> {
        match self.local_port.load(Ordering::SeqCst) {
            0 => None,
            p => Some(p as u16),
        }
    }

    /// Bind first (busy port never leaves WinDivert open), then arm the
    /// injector, then go live — same order as the Python original.
    pub async fn start(self: &Arc<Self>) -> Result<u16, ServiceError> {
        if self.is_running() {
            return Ok(self.local_port().unwrap_or(self.cfg.listen_port));
        }
        let listen_ip: Ipv4Addr = self.cfg.listen_host.parse().unwrap_or(Ipv4Addr::LOCALHOST);
        let addr = SocketAddr::from((listen_ip, self.cfg.listen_port));
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            ServiceError(format!(
                "cannot listen on {}:{} - {e}. Change LISTEN_PORT in Settings or close the program using that port.",
                self.cfg.listen_host, self.cfg.listen_port
            ))
        })?;
        let local_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(self.cfg.listen_port);

        if let Err(e) = self.injector.start() {
            return Err(ServiceError(e.0));
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        *self.stop_tx.lock().unwrap() = Some(stop_tx);
        *self.stop_rx.lock().unwrap() = Some(stop_rx.clone());
        self.local_port.store(local_port as usize, Ordering::SeqCst);
        *self.started_at.lock().unwrap() = Some(Instant::now());
        self.running.store(true, Ordering::SeqCst);
        slog!(
            "ok",
            "relay listening on {}:{} | method={} | targets={} | fake SNI={}",
            self.cfg.listen_host,
            local_port,
            self.cfg.method,
            self.pool.len(),
            self.cfg.fake_sni
        );

        let accept = {
            let svc = self.clone();
            let mut stop_rx = stop_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => break,
                        accepted = listener.accept() => match accepted {
                            Ok((client, addr)) => svc.on_accept(client, addr),
                            Err(_) => break,
                        }
                    }
                }
            })
        };
        let health = {
            let svc = self.clone();
            tokio::spawn(async move { svc.health_loop(stop_rx).await })
        };
        self.tasks.lock().unwrap().extend([accept, health]);
        Ok(local_port)
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().unwrap().take() {
            let _ = tx.send(true);
        }
        let tasks: Vec<_> = self.tasks.lock().unwrap().drain(..).collect();
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        self.injector.stop();
        let was_running = self.running.swap(false, Ordering::SeqCst);
        self.local_port.store(0, Ordering::SeqCst);
        if was_running {
            slog!("info", "relay stopped");
        }
    }

    fn on_accept(self: &Arc<Self>, client: TcpStream, addr: SocketAddr) {
        let Ok(permit) = self.conn_permits.clone().try_acquire_owned() else {
            slog!(
                "warn",
                "connection limit {} reached; dropping {}",
                self.cfg.max_connections,
                addr.ip()
            );
            return; // client dropped/closed
        };
        let svc = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            svc.handle_client(client, addr).await;
        });
    }

    async fn handle_client(&self, mut client: TcpStream, addr: SocketAddr) {
        self.stats.connections.fetch_add(1, Ordering::Relaxed);
        let retries = self.cfg.connect_retries.max(1) as usize;
        let candidates = self.pool.candidates(retries);
        let Some((mut upstream, chosen, attempt_no, local_port)) =
            self.connect_staggered(&candidates).await
        else {
            self.stats.failed_conns.fetch_add(1, Ordering::Relaxed);
            slog!(
                "warn",
                "no reachable target for {} after {} attempt(s)",
                addr.ip(),
                candidates.len()
            );
            return;
        };
        if attempt_no > 1 {
            self.stats
                .failovers
                .fetch_add((attempt_no - 1) as u64, Ordering::Relaxed);
            slog!("info", "failover: {} -> {}", addr.ip(), chosen);
        }
        tune_socket(&client);
        tune_socket(&upstream);
        self.stats.active.fetch_add(1, Ordering::Relaxed);
        // Stop must terminate live connections too, not just the listener:
        // otherwise traffic keeps flowing (unmasked, injector closed) after
        // the user presses Stop or a settings change restarts the relay.
        let stop_rx = self.stop_rx.lock().unwrap().clone();
        match stop_rx {
            Some(mut rx) => {
                tokio::select! {
                    _ = relay_bidirectional(&mut client, &mut upstream, &self.stats, self.cfg.idle_timeout) => {}
                    _ = rx.changed() => {}
                }
            }
            None => {
                relay_bidirectional(&mut client, &mut upstream, &self.stats, self.cfg.idle_timeout).await;
            }
        }
        self.stats.active.fetch_sub(1, Ordering::Relaxed);
        if let Some(port) = local_port {
            self.injector.unregister(port);
        }
    }

    /// Staggered parallel connect; first success wins (see module docs).
    async fn connect_staggered(
        &self,
        candidates: &[Target],
    ) -> Option<(TcpStream, Target, usize, Option<u16>)> {
        if candidates.is_empty() {
            return None;
        }
        let timeout = Duration::from_secs_f64(self.cfg.connect_timeout);
        let cooldown = f64::from(self.cfg.cooldown_seconds);
        let mut set: JoinSet<(usize, Target, Result<(TcpStream, f64, Option<u16>), String>)> =
            JoinSet::new();
        let mut next = 0usize;
        macro_rules! spawn_next {
            () => {
                if next < candidates.len() {
                    let (idx, target) = (next, candidates[next]);
                    next += 1;
                    let injector = self.injector.clone();
                    set.spawn(async move {
                        let result = connect_one(target, timeout, &injector).await;
                        (idx, target, result)
                    });
                }
            };
        }
        spawn_next!();
        loop {
            // Wait for a result, or stagger-start the next candidate.
            let joined = if next < candidates.len() {
                match tokio::time::timeout(CONNECT_STAGGER, set.join_next()).await {
                    Ok(joined) => joined,
                    Err(_) => {
                        spawn_next!();
                        continue;
                    }
                }
            } else {
                set.join_next().await
            };
            let Some(joined) = joined else { return None };
            let Ok((idx, target, result)) = joined else {
                continue;
            };
            match result {
                Ok((stream, latency_ms, local_port)) => {
                    self.pool.mark_ok(target, Some(latency_ms));
                    set.abort_all(); // losers dropped; not marked as failures
                    return Some((stream, target, idx + 1, local_port));
                }
                Err(e) => {
                    self.pool.mark_fail(target, Some(cooldown), false);
                    slog!("warn", "target {} failed: {}", target, e);
                    if set.is_empty() {
                        if next >= candidates.len() {
                            return None;
                        }
                        spawn_next!();
                    }
                }
            }
        }
    }

    async fn health_loop(&self, mut stop_rx: watch::Receiver<bool>) {
        let probe_timeout = Duration::from_secs_f64(self.cfg.probe_timeout);
        let rows = self.pool.probe_all(probe_timeout, 12, false).await;
        let online = rows.iter().filter(|r| r.status == "online").count();
        slog!(
            "info",
            "health probe: {}/{} target(s) online",
            online,
            rows.len()
        );
        let interval = self.cfg.health_interval;
        if interval == 0 {
            return;
        }
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(u64::from(interval))) => {
                    if !self.is_running() { break; }
                    self.pool.probe_all(probe_timeout, 12, false).await;
                }
            }
        }
    }

    pub fn snapshot(&self) -> ServiceSnapshot {
        let injector: InjectorStats = self.injector.stats();
        ServiceSnapshot {
            running: self.is_running(),
            method: self.cfg.method.to_string(),
            listen: format!(
                "{}:{}",
                self.cfg.listen_host,
                self.local_port().unwrap_or(self.cfg.listen_port)
            ),
            uptime_secs: self
                .started_at
                .lock()
                .unwrap()
                .map(|t| t.elapsed().as_secs_f64())
                .unwrap_or(0.0),
            connections: self.stats.connections.load(Ordering::Relaxed),
            active: self.stats.active.load(Ordering::Relaxed),
            failed_conns: self.stats.failed_conns.load(Ordering::Relaxed),
            failovers: self.stats.failovers.load(Ordering::Relaxed),
            bytes_up: self.stats.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.stats.bytes_down.load(Ordering::Relaxed),
            decoys: injector.decoys,
            alerts: injector.alerts,
            injector_errors: injector.errors,
            injector_active: self.injector.enabled(),
            targets_total: self.pool.len(),
            targets_healthy: self.pool.healthy_count(),
            rows: self.pool.rows(),
        }
    }
}

/// Bind first so the source port is known (and the injector armed) before
/// the handshake starts — essential for mask/ghost, same as the original.
async fn connect_one(
    target: Target,
    timeout: Duration,
    injector: &Arc<dyn DecoyInjector>,
) -> Result<(TcpStream, f64, Option<u16>), String> {
    let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
    socket
        .bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .map_err(|e| e.to_string())?;
    let local_port = socket.local_addr().ok().map(|a| a.port());
    let armed = match local_port {
        Some(port) => injector.register(port, target.ip, target.port),
        None => false,
    };
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, socket.connect(target.socket_addr())).await;
    match result {
        Ok(Ok(stream)) => {
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            Ok((
                stream,
                (ms * 10.0).round() / 10.0,
                if armed { local_port } else { None },
            ))
        }
        Ok(Err(e)) => {
            if armed {
                if let Some(port) = local_port {
                    injector.unregister(port);
                }
            }
            Err(e.to_string())
        }
        Err(_) => {
            if armed {
                if let Some(port) = local_port {
                    injector.unregister(port);
                }
            }
            Err(format!(
                "connect timed out after {:.1}s",
                timeout.as_secs_f64()
            ))
        }
    }
}

/// Bidirectional pump with half-close semantics and optional idle timeout.
/// Two fixed buffers, no per-chunk allocation or locking (atomic counters).
async fn relay_bidirectional(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    stats: &Stats,
    idle_timeout: u32,
) {
    let (mut client_r, mut client_w) = client.split();
    let (mut up_r, mut up_w) = upstream.split();
    let idle = if idle_timeout == 0 {
        None
    } else {
        Some(Duration::from_secs(u64::from(idle_timeout)))
    };

    /// Returns true on error (Python original closes both sockets then);
    /// clean EOF half-closes and lets the other direction finish.
    async fn pump<R, W>(src: &mut R, dst: &mut W, counter: &AtomicU64, idle: Option<Duration>) -> bool
    where
        R: AsyncReadExt + Unpin,
        W: AsyncWriteExt + Unpin,
    {
        let mut buf = vec![0u8; BUFFER_SIZE].into_boxed_slice();
        let mut errored = false;
        loop {
            let read = match idle {
                Some(limit) => match tokio::time::timeout(limit, src.read(&mut buf)).await {
                    Ok(r) => r,
                    Err(_) => break, // idle too long
                },
                None => src.read(&mut buf).await,
            };
            match read {
                Ok(0) => break,
                Err(_) => {
                    errored = true;
                    break;
                }
                Ok(n) => {
                    if dst.write_all(&buf[..n]).await.is_err() {
                        errored = true;
                        break;
                    }
                    counter.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = dst.shutdown().await; // half-close: propagate EOF, keep other direction
        errored
    }

    let mut up = Box::pin(pump(&mut client_r, &mut up_w, &stats.bytes_up, idle));
    let mut down = Box::pin(pump(&mut up_r, &mut client_w, &stats.bytes_down, idle));
    let (mut up_done, mut down_done) = (false, false);
    while !up_done || !down_done {
        tokio::select! {
            r = &mut up, if !up_done => { up_done = true; if r { break; } }
            r = &mut down, if !down_done => { down_done = true; if r { break; } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn relay_off_mode_end_to_end_with_failover() {
        // Echo server = the "target".
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut cfg = Config::default();
        cfg.method = crate::config::Method::Off;
        cfg.listen_port = 0;
        cfg.health_interval = 0;
        cfg.connect_retries = 2;
        cfg.connect_timeout = 1.0;
        // First candidate dead (closed port), second = echo server.
        let pool = Arc::new(TargetPool::new(vec![
            Target::new(Ipv4Addr::LOCALHOST, 9),
            Target::new(Ipv4Addr::LOCALHOST, echo_port),
        ]));
        let svc = Arc::new(RelayService::new(cfg, Some(pool)));
        let port = svc.start().await.unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"ping-sni").await.unwrap();
        let mut buf = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ping-sni");
        let snap = svc.snapshot();
        assert!(snap.running);
        assert_eq!(snap.connections, 1);
        assert!(snap.bytes_up >= 8 && snap.bytes_down >= 8);
        drop(client);
        svc.stop().await;
        assert!(!svc.is_running());
    }
}
