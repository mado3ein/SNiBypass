//! End-to-end relay test: real TLS handshake + HTTP request through
//! SNiBypass (port of `snibypass/tester.py`, the AUTO-TEST feature).
//! Certificate verification is off, exactly like the original — the point is
//! proving the handshake/HTTP exchange survives the DPI, not validating PKI.

use crate::config::{Config, Method};
use crate::ips::{make_targets, TargetPool};
use crate::relay::RelayService;
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream as StdTcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize)]
pub struct TestResult {
    pub ok: bool,
    pub method: String,
    pub domain: String,
    pub target: String,
    pub latency_ms: Option<f64>,
    pub http_status: String,
    pub error: String,
    pub decoys: u64,
}

impl TestResult {
    pub fn line(&self) -> String {
        let state = if self.ok { "PASS" } else { "FAIL" };
        let extra = if !self.http_status.is_empty() {
            &self.http_status
        } else {
            &self.error
        };
        let ms = self
            .latency_ms
            .map(|ms| format!("{ms:.0} ms"))
            .unwrap_or_else(|| "-".into());
        format!("{state:4}  {:5}  {ms:>8}  {extra}", self.method)
    }
}

/// Resolve an A record over DoH (immune to poisoned local DNS), falling back
/// to the system resolver. Returns (ip, source-note).
pub fn doh_resolve(domain: &str, timeout: Duration) -> (Option<Ipv4Addr>, String) {
    let mut errors: Vec<String> = Vec::new();
    #[cfg(feature = "http")]
    for endpoint in ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"] {
        let url = format!("{endpoint}?name={domain}&type=A");
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .user_agent("SNiBypass/1.0")
            .build();
        match agent.get(&url).set("Accept", "application/dns-json").call() {
            Ok(resp) => match resp.into_string().map_err(|e| e.to_string()).and_then(|t| {
                serde_json::from_str::<serde_json::Value>(&t).map_err(|e| e.to_string())
            }) {
                Ok(payload) => {
                    if let Some(answers) = payload.get("Answer").and_then(|a| a.as_array()) {
                        for answer in answers {
                            if answer.get("type").and_then(|t| t.as_u64()) == Some(1) {
                                if let Some(ip) = answer
                                    .get("data")
                                    .and_then(|d| d.as_str())
                                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                                {
                                    return (Some(ip), endpoint.to_string());
                                }
                            }
                        }
                    }
                    errors.push(format!("{endpoint}: no A record"));
                }
                Err(e) => errors.push(format!("{endpoint}: {e}")),
            },
            Err(e) => errors.push(format!("{endpoint}: {e}")),
        }
    }
    match std::net::ToSocketAddrs::to_socket_addrs(&(domain, 443)) {
        Ok(mut addrs) => {
            if let Some(addr) = addrs.find(|a| a.is_ipv4()) {
                if let std::net::IpAddr::V4(ip) = addr.ip() {
                    return (Some(ip), "system-dns".into());
                }
            }
            errors.push("system-dns: no A record".into());
        }
        Err(e) => errors.push(format!("system-dns: {e}")),
    }
    (None, errors.join("; "))
}

fn test_config(cfg: &Config, method: Method, ip: Ipv4Addr, port: u16, timeout: Duration) -> Config {
    let mut data = cfg.clone();
    data.method = method;
    data.listen_host = "127.0.0.1".into();
    data.listen_port = 0;
    data.target_ips = vec![format!("{ip}:{port}")];
    data.target_ip = ip.to_string();
    data.target_port = port;
    data.connect_retries = 1;
    data.connect_timeout = cfg
        .connect_timeout
        .min((timeout.as_secs_f64() / 2.0).max(1.0));
    data.health_interval = 0;
    data.probe_timeout = 1.5;
    data.auto_update_on_start = false;
    data.renormalize();
    data
}

#[derive(Debug)]
struct NoVerify;
#[allow(deprecated)] // ring provider: no PQ, but small & proven; see README
impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Start a temporary relay with `method` and try a real HTTPS request
/// through it. Async wrapper: the TLS client itself is blocking rustls on a
/// `spawn_blocking` thread while the relay runs on the tokio runtime.
pub async fn test_method(
    cfg: &Config,
    method: Method,
    domain: &str,
    ip: Ipv4Addr,
    port: u16,
    timeout: Duration,
    path: &str,
) -> TestResult {
    let mut result = TestResult {
        ok: false,
        method: method.to_string(),
        domain: domain.to_string(),
        target: format!("{ip}:{port}"),
        latency_ms: None,
        http_status: String::new(),
        error: String::new(),
        decoys: 0,
    };
    let temp_cfg = test_config(cfg, method, ip, port, timeout);
    let pool = Arc::new(TargetPool::new(make_targets(&[(ip, port)])));
    let service = Arc::new(RelayService::new(temp_cfg, Some(pool)));
    let started = Instant::now();
    let local_port = match service.start().await {
        Ok(port) => port,
        Err(e) => {
            result.error = e.0.chars().take(160).collect();
            return result;
        }
    };
    let domain_owned = domain.to_string();
    let path_owned = path.to_string();
    let client = tokio::task::spawn_blocking(move || {
        https_get_via_relay(local_port, &domain_owned, &path_owned, timeout)
    })
    .await;
    result.decoys = service.injector().stats().decoys;
    service.stop().await;
    match client {
        Ok(Ok((handshake_ms, status))) => {
            result.latency_ms = Some((handshake_ms * 10.0).round() / 10.0);
            result.http_status = status;
            result.ok = true;
        }
        Ok(Err(e)) => result.error = e.chars().take(160).collect(),
        Err(e) => result.error = format!("test task failed: {e}"),
    }
    if result.latency_ms.is_none() && result.ok {
        result.latency_ms = Some((started.elapsed().as_secs_f64() * 10000.0).round() / 10.0);
    }
    result
}

#[allow(deprecated)]
fn https_get_via_relay(
    local_port: u16,
    domain: &str,
    path: &str,
    timeout: Duration,
) -> Result<(f64, String), String> {
    let raw = StdTcpStream::connect_timeout(
        &std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, local_port)),
        timeout,
    )
    .map_err(|e| format!("connection refused: {e}"))?;
    raw.set_nodelay(true).ok();
    raw.set_read_timeout(Some(timeout)).ok();
    raw.set_write_timeout(Some(timeout)).ok();

    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS config failed: {e}"))?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoVerify))
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name = rustls::pki_types::ServerName::try_from(domain.to_string())
        .map_err(|_| format!("invalid domain {domain:?}"))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, raw);

    let tls_started = Instant::now();
    // Drive the handshake by attempting the request write.
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: SNiBypass-Test/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let handshake_ms = tls_started.elapsed().as_secs_f64() * 1000.0;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    while data.len() < 8192 {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    if data.starts_with(b"HTTP/") {
        let status = String::from_utf8_lossy(&data)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        Ok((handshake_ms, status))
    } else if !data.is_empty() {
        Ok((
            handshake_ms,
            format!("{} bytes (non-HTTP reply)", data.len()),
        ))
    } else {
        Err("TLS handshake ok but empty reply (DPI reset or server closed)".into())
    }
}

/// Try several methods against one domain; returns (resolved ip, results).
pub async fn auto_test(
    cfg: &Config,
    domain: &str,
    ip: Option<Ipv4Addr>,
    port: u16,
    methods: &[Method],
    timeout: Duration,
    progress: Option<&(dyn Fn(String) + Send + Sync)>,
) -> (Option<Ipv4Addr>, Vec<TestResult>) {
    let (resolved, note) = match ip {
        Some(ip) => (Some(ip), "manual --ip".to_string()),
        None => {
            let domain_owned = domain.to_string();
            let doh_timeout = timeout.min(Duration::from_secs(6));
            tokio::task::spawn_blocking(move || doh_resolve(&domain_owned, doh_timeout))
                .await
                .unwrap_or((None, "resolver task failed".into()))
        }
    };
    let Some(resolved) = resolved else {
        return (
            None,
            vec![TestResult {
                ok: false,
                method: "dns".into(),
                domain: domain.to_string(),
                target: "-".into(),
                latency_ms: None,
                http_status: String::new(),
                error: format!("cannot resolve {domain}: {note}"),
                decoys: 0,
            }],
        );
    };
    let mut results = Vec::new();
    for &method in methods {
        if let Some(p) = progress {
            p(format!(
                "testing {method} via {resolved}:{port} (SNI {domain}) ..."
            ));
        }
        results.push(test_method(cfg, method, domain, resolved, port, timeout, "/").await);
    }
    (Some(resolved), results)
}
