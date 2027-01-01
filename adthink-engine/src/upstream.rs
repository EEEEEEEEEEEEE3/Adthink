//! Upstream DNS transports: plain UDP/TCP, DoT, DoH, DoQ, DoH3 and DNSCrypt
//! (via `sdns://` stamps). Mirrors the Go engine's pool behavior:
//! `fastest` races all upstreams in parallel, `failover` and `roundrobin` try
//! them in order, and every mode ends with a sequential TCP-capable fallback
//! pass (DoH / DoT / plain TCP). Host names are resolved only through the
//! direct bootstrap resolver (never the system resolver).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock, RwLock};
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, MessageType};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::dnscrypt::{self, DnscryptConfig, Stamp};

const DEFAULT_TIMEOUT_MS: u64 = 5000;
const DNS_MAX_WIRE: usize = 65535;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Fastest,
    Failover,
    RoundRobin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    H3,
    Dnscrypt,
}

#[derive(Clone, Debug)]
struct Upstream {
    scheme: Scheme,
    host: String,
    port: u16,
    /// DoH / DoH3 request path (starts with `/`).
    path: String,
    dnscrypt: Option<DnscryptConfig>,
}

impl Upstream {
    fn is_tcp_capable(&self) -> bool {
        matches!(self.scheme, Scheme::Https | Scheme::Tls | Scheme::Tcp)
    }
}

struct Config {
    urls: Vec<String>,
    ups: Vec<Upstream>,
    mode: Mode,
    timeout: Duration,
    prefer_ipv6: bool,
    insecure: bool,
    rr: AtomicU64,
}

impl Config {
    fn default_config() -> Self {
        Self {
            urls: Vec::new(),
            ups: Vec::new(),
            mode: Mode::Fastest,
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            prefer_ipv6: false,
            insecure: false,
            rr: AtomicU64::new(0),
        }
    }
}

fn config_cell() -> &'static RwLock<Arc<Config>> {
    static CONFIG: OnceLock<RwLock<Arc<Config>>> = OnceLock::new();
    CONFIG.get_or_init(|| RwLock::new(Arc::new(Config::default_config())))
}

fn current_config() -> Arc<Config> {
    config_cell().read().unwrap().clone()
}

/// Split a comma / semicolon / whitespace separated upstream list.
fn split_urls(s: &str) -> Vec<String> {
    s.split(|c: char| matches!(c, ',' | ';' | '\n' | '\r' | '\t' | ' '))
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .collect()
}

/// Add a scheme for bare host/IP entries and expand the friendly aliases
/// (`doq://` -> `quic://`, `doh3://` -> `h3://`, `dot://` -> `tls://`).
pub fn normalize_url(raw: &str) -> String {
    let s = raw.trim();
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.starts_with("doq://").then(|| &s["doq://".len()..]) {
        return format!("quic://{rest}");
    }
    if let Some(rest) = lower
        .starts_with("doh3://")
        .then(|| &s["doh3://".len()..])
    {
        return format!("h3://{rest}");
    }
    if let Some(rest) = lower.starts_with("dot://").then(|| &s["dot://".len()..]) {
        return format!("tls://{rest}");
    }
    if s.contains("://") {
        return s.to_string();
    }
    format!("udp://{s}")
}

fn scheme_and_rest(normalized: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = normalized.split_once("://")?;
    Some((scheme, rest))
}

fn parse_upstream(raw: &str) -> Result<Upstream, String> {
    let normalized = normalize_url(raw);
    let (scheme_raw, rest) = scheme_and_rest(&normalized)
        .ok_or_else(|| "missing scheme".to_string())?;
    let scheme_lower = scheme_raw.to_ascii_lowercase();

    if scheme_lower == "sdns" {
        let stamp = dnscrypt::parse_stamp(&normalized)?;
        return match stamp {
            Stamp::Plain { addr } => {
                let (host, port) = dnscrypt::split_host_port(&addr, 53)?;
                Ok(make_upstream(raw, Scheme::Udp, host, port, String::new(), None))
            }
            Stamp::Doh { host, port, path } => Ok(make_upstream(
                raw,
                Scheme::Https,
                host,
                port,
                path,
                None,
            )),
            Stamp::Dot { host, port } => {
                Ok(make_upstream(raw, Scheme::Tls, host, port, String::new(), None))
            }
            Stamp::Doq { host, port } => {
                Ok(make_upstream(raw, Scheme::Quic, host, port, String::new(), None))
            }
            Stamp::Dnscrypt(cfg) => {
                let host = cfg.addr.clone();
                let port = dnscrypt::split_host_port(&cfg.addr, 443).map(|(_, p)| p).unwrap_or(443);
                Ok(make_upstream(
                    raw,
                    Scheme::Dnscrypt,
                    host,
                    port,
                    String::new(),
                    Some(cfg),
                ))
            }
        };
    }

    let scheme = match scheme_lower.as_str() {
        "udp" => Scheme::Udp,
        "tcp" => Scheme::Tcp,
        "tls" => Scheme::Tls,
        "https" => Scheme::Https,
        "quic" => Scheme::Quic,
        "h3" => Scheme::H3,
        other => return Err(format!("unsupported scheme {other:?}")),
    };

    let default_port = match scheme {
        Scheme::Https | Scheme::H3 => 443,
        Scheme::Tls | Scheme::Quic => 853,
        _ => 53,
    };

    let mut authority = rest;
    let mut path = String::new();
    if matches!(scheme, Scheme::Https | Scheme::H3) {
        match rest.find('/') {
            Some(idx) => {
                authority = &rest[..idx];
                path = rest[idx..].to_string();
            }
            None => {}
        }
        if let Some(hash) = path.find('#') {
            path.truncate(hash);
        }
        if path.is_empty() {
            path = "/dns-query".to_string();
        }
    } else {
        // Strip a trailing slash or any path component.
        if let Some(idx) = rest.find('/') {
            authority = &rest[..idx];
        }
    }
    // Drop optional userinfo (`user@host`).
    if let Some(idx) = authority.rfind('@') {
        authority = &authority[idx + 1..];
    }
    if authority.is_empty() {
        return Err("missing host".to_string());
    }
    let (host, port) = dnscrypt::split_host_port(authority, default_port)?;
    if host.is_empty() {
        return Err("missing host".to_string());
    }
    Ok(make_upstream(raw, scheme, host, port, path, None))
}

fn make_upstream(
    _raw: &str,
    scheme: Scheme,
    host: String,
    port: u16,
    path: String,
    dnscrypt: Option<DnscryptConfig>,
) -> Upstream {
    Upstream {
        scheme,
        host,
        port,
        path,
        dnscrypt,
    }
}

/// Configure the upstream pool. Replaces the old configuration atomically;
/// in-flight queries keep the snapshot they started with.
pub fn set_upstreams(
    urls_csv: &str,
    mode: &str,
    timeout_ms: i64,
    prefer_ipv6: bool,
    insecure: bool,
) -> Result<(), String> {
    let urls = split_urls(urls_csv);
    if urls.is_empty() {
        return Err("adthink: at least one upstream URL is required".to_string());
    }
    let mut ups = Vec::with_capacity(urls.len());
    for raw in &urls {
        match parse_upstream(raw) {
            Ok(u) => ups.push(u),
            Err(e) => return Err(format!("adthink: upstream {raw:?}: {e}")),
        }
    }
    let mode = match mode.trim().to_ascii_lowercase().as_str() {
        "failover" => Mode::Failover,
        "roundrobin" => Mode::RoundRobin,
        _ => Mode::Fastest,
    };
    let timeout = if timeout_ms > 0 {
        Duration::from_millis(timeout_ms as u64)
    } else {
        Duration::from_millis(DEFAULT_TIMEOUT_MS)
    };
    let next = Arc::new(Config {
        urls,
        ups,
        mode,
        timeout,
        prefer_ipv6,
        insecure,
        rr: AtomicU64::new(0),
    });
    *config_cell().write().unwrap() = next;
    Ok(())
}

/// Raw upstream entries of the current configuration, in pool order.
pub fn current_urls() -> Vec<String> {
    current_config().urls.clone()
}

fn pool_error(last_err: Option<String>) -> String {
    match last_err {
        None => "adthink: all upstreams failed".to_string(),
        Some(err) => {
            let collapsed = err.split_whitespace().collect::<Vec<_>>().join(" ");
            let msg = if collapsed.chars().count() > 300 {
                let prefix: String = collapsed.chars().take(297).collect();
                format!("{prefix}...")
            } else {
                collapsed
            };
            format!("adthink: all upstreams failed: {msg}")
        }
    }
}

/// Exchange `req` using the current upstream pool. Returns the response and
/// the raw upstream URL that answered.
pub async fn exchange(req: &Message) -> Result<(Message, String), String> {
    let cfg = current_config();
    if cfg.ups.is_empty() {
        return Err("adthink: no upstream configured".to_string());
    }
    let n = cfg.ups.len();
    let per_try = cfg.timeout;
    let total_budget = if n > 1 {
        match cfg.mode {
            Mode::Fastest => per_try * 2,
            Mode::Failover | Mode::RoundRobin => per_try * (n as u32) * 2,
        }
    } else {
        per_try
    };
    let deadline = tokio::time::Instant::now() + total_budget;

    match cfg.mode {
        Mode::Failover | Mode::RoundRobin => {
            let start = if cfg.mode == Mode::RoundRobin {
                (cfg.rr.fetch_add(1, Ordering::SeqCst) % n as u64) as usize
            } else {
                0
            };
            let mut last_err: Option<String> = None;
            for k in 0..n {
                let i = (start + k) % n;
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                match attempt(&cfg, i, req, deadline).await {
                    Ok(resp) => return Ok((resp, cfg.urls[i].clone())),
                    Err(e) => last_err = Some(e),
                }
            }
            if tokio::time::Instant::now() < deadline {
                for i in 0..n {
                    if !cfg.ups[i].is_tcp_capable() {
                        continue;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        break;
                    }
                    match attempt(&cfg, i, req, deadline).await {
                        Ok(resp) => return Ok((resp, cfg.urls[i].clone())),
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            Err(pool_error(last_err))
        }
        Mode::Fastest => {
            let mut futs = FuturesUnordered::new();
            for i in 0..n {
                let cfg_ref = &cfg;
                futs.push(async move {
                    let r = attempt(cfg_ref, i, req, deadline).await;
                    (i, r)
                });
            }
            let mut last_err: Option<String> = None;
            while let Some((i, res)) = futs.next().await {
                match res {
                    Ok(resp) => return Ok((resp, cfg.urls[i].clone())),
                    Err(e) => last_err = Some(e),
                }
            }
            // Fallback pass: retry TCP capable upstreams sequentially.
            if tokio::time::Instant::now() < deadline {
                for i in 0..n {
                    if !cfg.ups[i].is_tcp_capable() {
                        continue;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        break;
                    }
                    match attempt(&cfg, i, req, deadline).await {
                        Ok(resp) => return Ok((resp, cfg.urls[i].clone())),
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            Err(pool_error(last_err))
        }
    }
}

/// Parse a bootstrap server entry (`ip`, `ip:port`, `[v6]:port`).
fn parse_bootstrap_addr(server: &str) -> Option<SocketAddr> {
    let s = server.trim();
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

/// Last-resort exchange: when every configured upstream failed, try the
/// configured bootstrap servers as plain UDP DNS with a fresh timeout per
/// server (capped at 4 s). Mirrors the Go engine's `fallbackExchange`.
pub async fn fallback_exchange(req: &Message) -> Result<(Message, String), String> {
    let cfg = current_config();
    let servers = crate::qos::qos().bootstrap;
    if servers.is_empty() {
        return Err("adthink: no fallback DNS servers".to_string());
    }
    let per_try = if cfg.timeout.is_zero() {
        Duration::from_millis(DEFAULT_TIMEOUT_MS)
    } else {
        cfg.timeout.min(Duration::from_secs(4))
    };
    let mut last_err: Option<String> = None;
    for srv in servers {
        let Some(addr) = parse_bootstrap_addr(&srv) else {
            last_err = Some(format!("fallback {srv}: invalid address"));
            continue;
        };
        match tokio::time::timeout(per_try, exchange_udp(addr, req)).await {
            Ok(Ok(resp)) => return Ok((resp, format!("fallback {srv}"))),
            Ok(Err(e)) => last_err = Some(format!("fallback {srv}: {e}")),
            Err(_) => last_err = Some(format!("fallback {srv}: timed out")),
        }
    }
    Err(last_err.unwrap_or_else(|| "adthink: fallback DNS failed".to_string()))
}

/// Try upstream `idx` once with its own timeout budget, bounded by the pool
/// deadline.
async fn attempt(
    cfg: &Config,
    idx: usize,
    req: &Message,
    deadline: tokio::time::Instant,
) -> Result<Message, String> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(format!("adthink: upstream {} timed out", cfg.urls[idx]));
    }
    let budget = cfg.timeout.min(remaining);
    let up = &cfg.ups[idx];
    let raw = &cfg.urls[idx];
    match tokio::time::timeout(
        budget,
        exchange_with(up, req, cfg.prefer_ipv6, cfg.insecure),
    )
    .await
    {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => Err(format!("{raw}: {e}")),
        Err(_) => Err(format!("{raw}: timed out")),
    }
}

async fn resolve_target(up: &Upstream, prefer_ipv6: bool) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = up.host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    crate::bootstrap::resolve_host(&up.host, prefer_ipv6).await
}

async fn exchange_with(
    up: &Upstream,
    req: &Message,
    prefer_ipv6: bool,
    insecure: bool,
) -> Result<Message, String> {
    if up.scheme == Scheme::Dnscrypt {
        let cfg = up
            .dnscrypt
            .as_ref()
            .ok_or_else(|| "missing DNSCrypt configuration".to_string())?;
        let wire = req
            .to_vec()
            .map_err(|e| format!("encode query: {e}"))?;
        let out = dnscrypt::exchange(cfg, &wire).await?;
        return Message::from_vec(&out).map_err(|e| format!("bad DNSCrypt response: {e}"));
    }

    let addrs = resolve_target(up, prefer_ipv6).await?;
    if addrs.is_empty() {
        return Err(format!("no addresses for {}", up.host));
    }
    let mut last_err: Option<String> = None;
    for ip in addrs {
        let addr = SocketAddr::new(ip, up.port);
        let res = match up.scheme {
            Scheme::Udp => match exchange_udp(addr, req).await {
                // TC bit set: retry the same upstream over TCP for a full answer.
                Ok(resp) if resp.metadata.truncation => exchange_tcp(addr, req).await,
                other => other,
            },
            Scheme::Tcp => exchange_tcp(addr, req).await,
            Scheme::Tls => exchange_dot(addr, &up.host, req, insecure).await,
            Scheme::Https => exchange_doh(up, addr, req, insecure).await,
            Scheme::Quic => exchange_doq(addr, &up.host, req, insecure).await,
            Scheme::H3 => exchange_doh3(up, addr, req, insecure).await,
            Scheme::Dnscrypt => unreachable!(),
        };
        match res {
            Ok(resp) => return Ok(resp),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| "upstream exchange failed".to_string()))
}

async fn exchange_udp(addr: SocketAddr, req: &Message) -> Result<Message, String> {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    sock.connect(addr)
        .await
        .map_err(|e| format!("udp connect {addr}: {e}"))?;
    let wire = req.to_vec().map_err(|e| format!("encode query: {e}"))?;
    if wire.len() > DNS_MAX_WIRE {
        return Err("query too large".to_string());
    }
    sock.send(&wire)
        .await
        .map_err(|e| format!("udp send: {e}"))?;
    let mut buf = vec![0u8; DNS_MAX_WIRE];
    let n = sock
        .recv(&mut buf)
        .await
        .map_err(|e| format!("udp recv: {e}"))?;
    let resp = Message::from_vec(&buf[..n]).map_err(|e| format!("bad DNS response: {e}"))?;
    validate_response(&resp, req)
}

async fn exchange_tcp(addr: SocketAddr, req: &Message) -> Result<Message, String> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect {addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    exchange_stream(stream, req).await
}

async fn exchange_stream<S>(mut stream: S, req: &Message) -> Result<Message, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let wire = req.to_vec().map_err(|e| format!("encode query: {e}"))?;
    if wire.len() > DNS_MAX_WIRE {
        return Err("query too large".to_string());
    }
    let len = (wire.len() as u16).to_be_bytes();
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&len);
    framed.extend_from_slice(&wire);
    stream
        .write_all(&framed)
        .await
        .map_err(|e| format!("stream write: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("stream flush: {e}"))?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("stream read length: {e}"))?;
    let rlen = u16::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; rlen];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| format!("stream read body: {e}"))?;
    let resp = Message::from_vec(&body).map_err(|e| format!("bad DNS response: {e}"))?;
    validate_response(&resp, req)
}

fn validate_response(resp: &Message, req: &Message) -> Result<Message, String> {
    if resp.metadata.message_type != MessageType::Response {
        return Err("reply is not a DNS response".to_string());
    }
    if resp.metadata.id != req.metadata.id {
        return Err("reply id does not match query".to_string());
    }
    Ok(resp.clone())
}

// ---------------------------------------------------------------------------
// TLS configuration
// ---------------------------------------------------------------------------

#[allow(deprecated)]
fn install_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Debug)]
struct NoCertificateVerification(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(deprecated)]
fn tls_client_config(insecure: bool, alpn: &[&[u8]]) -> Result<rustls::ClientConfig, String> {
    install_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {e}"))?;
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

// ---------------------------------------------------------------------------
// DoT
// ---------------------------------------------------------------------------

async fn exchange_dot(
    addr: SocketAddr,
    host: &str,
    req: &Message,
    insecure: bool,
) -> Result<Message, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("dot connect {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let config = tls_client_config(insecure, &[b"dot"])?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| format!("invalid TLS server name {host:?}"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("dot handshake with {host}: {e}"))?;
    exchange_stream(tls, req).await
}

// ---------------------------------------------------------------------------
// DoH (RFC 8484, POST)
// ---------------------------------------------------------------------------

fn host_for_url(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn doh_client(
    host: &str,
    port: u16,
    addr: SocketAddr,
    insecure: bool,
) -> Result<reqwest::Client, String> {
    static CLIENTS: OnceLock<Mutex<HashMap<(String, SocketAddr, bool), reqwest::Client>>> =
        OnceLock::new();
    let cache = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (host.to_string(), addr, insecure);
    if let Some(client) = cache.lock().unwrap().get(&key) {
        return Ok(client.clone());
    }
    let tls = tls_client_config(insecure, &[b"h2", b"http/1.1"])?;
    let mut builder = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .https_only(true)
        .http2_adaptive_window(true);
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(host, SocketAddr::new(addr.ip(), port));
    }
    let client = builder
        .build()
        .map_err(|e| format!("DoH client: {e}"))?;
    cache
        .lock()
        .unwrap()
        .insert(key, client.clone());
    Ok(client)
}

async fn exchange_doh(
    up: &Upstream,
    addr: SocketAddr,
    req: &Message,
    insecure: bool,
) -> Result<Message, String> {
    let client = doh_client(&up.host, up.port, addr, insecure)?;
    let url = format!("https://{}{}", host_for_url(&up.host, up.port), up.path);
    let wire = req.to_vec().map_err(|e| format!("encode query: {e}"))?;
    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
        .header(reqwest::header::ACCEPT, "application/dns-message")
        .body(wire)
        .send()
        .await
        .map_err(|e| format!("DoH request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("DoH HTTP status {}", status.as_u16()));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("DoH body read failed: {e}"))?;
    let msg = Message::from_vec(&body).map_err(|e| format!("bad DoH DNS response: {e}"))?;
    validate_response(&msg, req)
}

// ---------------------------------------------------------------------------
// QUIC helpers (DoQ and DoH3)
// ---------------------------------------------------------------------------

fn quic_client_config(alpn: &[&[u8]], insecure: bool) -> Result<quinn::ClientConfig, String> {
    let tls = tls_client_config(insecure, alpn)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("QUIC TLS config: {e}"))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

fn quic_endpoint(addr: SocketAddr) -> Result<quinn::Endpoint, String> {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    quinn::Endpoint::client(bind).map_err(|e| format!("QUIC endpoint: {e}"))
}

async fn exchange_doq(
    addr: SocketAddr,
    host: &str,
    req: &Message,
    insecure: bool,
) -> Result<Message, String> {
    let endpoint = quic_endpoint(addr)?;
    let config = quic_client_config(&[b"doq"], insecure)?;
    let connecting = endpoint
        .connect_with(config, addr, host)
        .map_err(|e| format!("doq connect {host}: {e}"))?;
    let conn = connecting
        .await
        .map_err(|e| format!("doq handshake with {host}: {e}"))?;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("doq open stream: {e}"))?;
    let wire = req.to_vec().map_err(|e| format!("encode query: {e}"))?;
    if wire.len() > DNS_MAX_WIRE {
        return Err("query too large".to_string());
    }
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(&wire);
    send.write_all(&framed)
        .await
        .map_err(|e| format!("doq write: {e}"))?;
    send.finish()
        .map_err(|e| format!("doq finish: {e}"))?;

    let data = recv
        .read_to_end(2 + DNS_MAX_WIRE + 2)
        .await
        .map_err(|e| format!("doq read: {e}"))?;
    if data.len() < 2 {
        return Err("doq response too short".to_string());
    }
    let rlen = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() < 2 + rlen {
        return Err("doq response length mismatch".to_string());
    }
    let msg = Message::from_vec(&data[2..2 + rlen])
        .map_err(|e| format!("bad DoQ DNS response: {e}"))?;
    validate_response(&msg, req)
}

async fn exchange_doh3(
    up: &Upstream,
    addr: SocketAddr,
    req: &Message,
    insecure: bool,
) -> Result<Message, String> {
    let endpoint = quic_endpoint(addr)?;
    let config = quic_client_config(&[b"h3"], insecure)?;
    let connecting = endpoint
        .connect_with(config, addr, &up.host)
        .map_err(|e| format!("h3 connect {}: {e}", up.host))?;
    let conn = connecting
        .await
        .map_err(|e| format!("h3 handshake with {}: {e}", up.host))?;
    let h3_conn = h3_quinn::Connection::new(conn);
    let (mut driver, mut send_request) = h3::client::new(h3_conn)
        .await
        .map_err(|e| format!("h3 setup: {e}"))?;
    let driver_task = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });

    let url = format!("https://{}{}", host_for_url(&up.host, up.port), up.path);
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(&url)
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .body(())
        .map_err(|e| format!("h3 request build: {e}"))?;
    let wire = req.to_vec().map_err(|e| format!("encode query: {e}"))?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| format!("h3 send request: {e}"))?;
    stream
        .send_data(Bytes::from(wire))
        .await
        .map_err(|e| format!("h3 send body: {e}"))?;
    stream
        .finish()
        .await
        .map_err(|e| format!("h3 finish request: {e}"))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|e| format!("h3 recv response: {e}"))?;
    if !response.status().is_success() {
        let status = response.status();
        drop(stream);
        drop(send_request);
        driver_task.abort();
        return Err(format!("h3 HTTP status {}", status.as_u16()));
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| format!("h3 recv body: {e}"))?
    {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body.extend_from_slice(bytes);
            let n = bytes.len();
            chunk.advance(n);
        }
    }
    drop(stream);
    drop(send_request);
    driver_task.abort();
    let msg = Message::from_vec(&body).map_err(|e| format!("bad DoH3 DNS response: {e}"))?;
    validate_response(&msg, req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;

    fn make_query(name: &str, qtype: RecordType) -> Message {
        let mut m = Message::new(0x5151, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.queries.push(Query::query(
            Name::from_ascii(format!("{name}.")).unwrap(),
            qtype,
        ));
        m
    }

    fn answer_for(req: &Message, ip: Ipv4Addr) -> Vec<u8> {
        let q = req.queries[0].clone();
        let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
        resp.metadata.recursion_desired = true;
        resp.metadata.recursion_available = true;
        resp.queries.push(q.clone());
        let mut rec = Record::from_rdata(q.name().clone(), 60, RData::A(A(ip)));
        rec.dns_class = DNSClass::IN;
        resp.answers.push(rec);
        resp.to_vec().unwrap()
    }

    async fn start_udp_server(
        ip: Ipv4Addr,
        truncate: bool,
        hits: Option<Arc<AtomicUsize>>,
    ) -> SocketAddr {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if let Some(h) = &hits {
                    h.fetch_add(1, Ordering::SeqCst);
                }
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let out = if truncate {
                    let q = req.queries[0].clone();
                    let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.truncation = true;
                    resp.metadata.recursion_available = true;
                    resp.queries.push(q);
                    resp.to_vec().unwrap()
                } else {
                    answer_for(&req, ip)
                };
                let _ = sock.send_to(&out, peer).await;
            }
        });
        addr
    }

    async fn start_tcp_server(ip: Ipv4Addr) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    loop {
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; len];
                        if stream.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        let Ok(req) = Message::from_vec(&body) else {
                            break;
                        };
                        let out = answer_for(&req, ip);
                        let mut framed = Vec::with_capacity(2 + out.len());
                        framed.extend_from_slice(&(out.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&out);
                        if stream.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn normalize_and_split() {
        assert_eq!(normalize_url("doq://dns.example"), "quic://dns.example");
        assert_eq!(normalize_url("DoH3://dns.example/q"), "h3://dns.example/q");
        assert_eq!(normalize_url("dot://1.1.1.1"), "tls://1.1.1.1");
        assert_eq!(normalize_url("1.1.1.1"), "udp://1.1.1.1");
        assert_eq!(normalize_url(" https://dns.example/dns-query "), "https://dns.example/dns-query");
        assert_eq!(
            split_urls("udp://a, tcp://b;https://c\n\tdot://d  "),
            vec!["udp://a", "tcp://b", "https://c", "dot://d"]
        );
        assert!(split_urls(" , ; ").is_empty());
    }

    #[test]
    fn parses_endpoints() {
        let u = parse_upstream("dns.example").unwrap();
        assert_eq!(u.scheme, Scheme::Udp);
        assert_eq!((u.host.as_str(), u.port), ("dns.example", 53));

        let u = parse_upstream("tcp://1.2.3.4:5353").unwrap();
        assert_eq!(u.scheme, Scheme::Tcp);
        assert_eq!(u.port, 5353);

        let u = parse_upstream("quic://dns.adguard-dns.com").unwrap();
        assert_eq!(u.scheme, Scheme::Quic);
        assert_eq!(u.port, 853);

        let u = parse_upstream("https://dns.google/dns-query").unwrap();
        assert_eq!(u.scheme, Scheme::Https);
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/dns-query");

        let u = parse_upstream("h3://dns.adguard-dns.com/dns-query").unwrap();
        assert_eq!(u.scheme, Scheme::H3);
        assert_eq!(u.path, "/dns-query");

        let u = parse_upstream("https://[2001:db8::1]:8443/q").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path, "/q");

        assert!(parse_upstream("ftp://x").is_err());
        assert!(parse_upstream("https://").is_err());
    }

    #[test]
    fn set_upstreams_validation() {
        let _guard = crate::test_support::lock();
        assert!(set_upstreams("  ,  ", "fastest", 0, false, false).is_err());
        assert!(set_upstreams("ftp://bad", "fastest", 0, false, false).is_err());
        assert!(set_upstreams("udp://1.1.1.1:53", "weird", 0, false, false).is_ok());
        assert_eq!(current_urls(), vec!["udp://1.1.1.1:53"]);
    }

    #[tokio::test]
    async fn udp_exchange_answers() {
        let _guard = crate::test_support::lock();
        let addr = start_udp_server(Ipv4Addr::new(198, 51, 100, 1), false, None).await;
        set_upstreams(&format!("udp://{addr}"), "fastest", 1000, false, false).unwrap();
        let req = make_query("example.test", RecordType::A);
        let (resp, url) = exchange(&req).await.unwrap();
        assert_eq!(url, format!("udp://{addr}"));
        assert_eq!(resp.answers.len(), 1);
        assert!(matches!(&resp.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[tokio::test]
    async fn tcp_exchange_answers() {
        let _guard = crate::test_support::lock();
        let addr = start_tcp_server(Ipv4Addr::new(198, 51, 100, 2)).await;
        set_upstreams(&format!("tcp://{addr}"), "fastest", 1000, false, false).unwrap();
        let req = make_query("example.test", RecordType::A);
        let (resp, _) = exchange(&req).await.unwrap();
        assert!(matches!(&resp.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 2)));
    }

    #[tokio::test]
    async fn udp_truncated_retries_over_tcp_on_same_port() {
        let _guard = crate::test_support::lock();
        // Bind TCP first on an ephemeral port, then UDP on the same port number.
        let tcp_addr = start_tcp_server(Ipv4Addr::new(198, 51, 100, 3)).await;
        let udp_sock = UdpSocket::bind(tcp_addr).await.unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();
        assert_eq!(udp_addr, tcp_addr);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let q = req.queries[0].clone();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.truncation = true;
                resp.queries.push(q);
                let _ = udp_sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        set_upstreams(&format!("udp://{udp_addr}"), "fastest", 1000, false, false).unwrap();
        let req = make_query("example.test", RecordType::A);
        let (resp, _) = exchange(&req).await.unwrap();
        assert!(!resp.metadata.truncation);
        assert!(matches!(&resp.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 3)));
    }

    #[tokio::test]
    async fn failover_uses_second_server_when_first_is_dead() {
        let _guard = crate::test_support::lock();
        // A UDP socket that never answers (bound but not read by this test).
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let good = start_udp_server(Ipv4Addr::new(198, 51, 100, 4), false, None).await;
        // Drop `dead` only after the query so the port has no listener? It is
        // bound, so packets are accepted and silently dropped (timeout path).
        set_upstreams(
            &format!("udp://{dead_addr}, tcp://{good}"),
            "failover",
            200,
            false,
            false,
        )
        .unwrap();
        // Use TCP-capable good server so the fallback pass finds it quickly.
        let tcp_good = start_tcp_server(Ipv4Addr::new(198, 51, 100, 5)).await;
        set_upstreams(
            &format!("udp://{dead_addr}, tcp://{tcp_good}"),
            "failover",
            200,
            false,
            false,
        )
        .unwrap();
        let req = make_query("example.test", RecordType::A);
        let (resp, url) = exchange(&req).await.unwrap();
        assert_eq!(url, format!("tcp://{tcp_good}"));
        assert!(matches!(&resp.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 5)));
        drop(dead);
        let _ = good;
    }

    #[tokio::test]
    async fn roundrobin_rotates_start_server() {
        let _guard = crate::test_support::lock();
        let a = start_tcp_server(Ipv4Addr::new(198, 51, 100, 6)).await;
        let b = start_tcp_server(Ipv4Addr::new(198, 51, 100, 7)).await;
        set_upstreams(
            &format!("tcp://{a}, tcp://{b}"),
            "roundrobin",
            1000,
            false,
            false,
        )
        .unwrap();
        let req = make_query("example.test", RecordType::A);
        let (_, u1) = exchange(&req).await.unwrap();
        let (_, u2) = exchange(&req).await.unwrap();
        let (_, u3) = exchange(&req).await.unwrap();
        assert_eq!(u1, format!("tcp://{a}"));
        assert_eq!(u2, format!("tcp://{b}"));
        assert_eq!(u3, format!("tcp://{a}"));
    }

    #[tokio::test]
    async fn fastest_returns_first_answer() {
        let _guard = crate::test_support::lock();
        let a = start_udp_server(Ipv4Addr::new(198, 51, 100, 8), false, None).await;
        let b = start_udp_server(Ipv4Addr::new(198, 51, 100, 9), false, None).await;
        set_upstreams(
            &format!("udp://{a}, udp://{b}"),
            "fastest",
            1000,
            false,
            false,
        )
        .unwrap();
        let req = make_query("example.test", RecordType::A);
        let (resp, url) = exchange(&req).await.unwrap();
        assert!(url == format!("udp://{a}") || url == format!("udp://{b}"));
        let ip = match &resp.answers[0].data {
            RData::A(a) => a.0,
            other => panic!("unexpected {other:?}"),
        };
        assert!(ip == Ipv4Addr::new(198, 51, 100, 8) || ip == Ipv4Addr::new(198, 51, 100, 9));
    }

    #[tokio::test]
    async fn fallback_exchange_uses_bootstrap_server() {
        let _guard = crate::test_support::lock();
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let boot = start_udp_server(Ipv4Addr::new(198, 51, 100, 10), false, None).await;
        assert!(crate::qos::set_qos(true, 2000, 0, 0, &boot.to_string(), false).is_ok());
        set_upstreams(&format!("udp://{dead_addr}"), "fastest", 150, false, false).unwrap();
        let req = make_query("fallback.test", RecordType::A);
        let err = exchange(&req).await.unwrap_err();
        assert!(err.starts_with("adthink: all upstreams failed"), "{err}");
        let (resp, detail) = fallback_exchange(&req).await.unwrap();
        assert_eq!(detail, format!("fallback {boot}"));
        assert!(matches!(&resp.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 10)));
        let _ = crate::qos::set_qos(true, 2000, 0, 0, "", false);
        drop(dead);
    }

    #[tokio::test]
    async fn all_failed_reports_pool_error() {
        let _guard = crate::test_support::lock();
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        set_upstreams(&format!("udp://{dead_addr}"), "fastest", 120, false, false).unwrap();
        let req = make_query("example.test", RecordType::A);
        let err = exchange(&req).await.unwrap_err();
        assert!(err.starts_with("adthink: all upstreams failed"), "{err}");
        drop(dead);
    }

    #[test]
    fn pool_error_truncates() {
        let long = "x".repeat(500);
        let msg = pool_error(Some(long));
        assert!(msg.starts_with("adthink: all upstreams failed: "));
        assert!(msg.ends_with("..."));
        assert_eq!(msg.chars().count(), "adthink: all upstreams failed: ".len() + 300);
        assert_eq!(pool_error(None), "adthink: all upstreams failed");
    }

    /// Optional manual smoke test against public resolvers (needs internet).
    #[tokio::test]
    #[ignore]
    async fn live_upstreams_smoke() {
        let _guard = crate::test_support::lock();
        let _ = crate::qos::set_qos(
            true,
            2000,
            0,
            604800,
            "1.1.1.1:53, 8.8.8.8:53",
            false,
        );
        crate::bootstrap::clear_cache();
        let req = make_query("example.com", RecordType::A);
        println!(
            "LIVE_ADDRS adguard={:?} cloudflare={:?}",
            crate::bootstrap::resolve_host("dns.adguard-dns.com", false).await,
            crate::bootstrap::resolve_host("cloudflare-dns.com", false).await
        );
        for url in [
            "tls://1.1.1.1",
            "tls://94.140.14.14",
            "tls://dns.google",
            "tls://cloudflare-dns.com",
            "quic://94.140.14.14",
            "quic://dns.adguard-dns.com",
            "quic://cloudflare-dns.com",
            "h3://dns.adguard-dns.com/dns-query",
            "h3://cloudflare-dns.com/dns-query",
            "h3://94.140.14.14/dns-query",
        ] {
            match set_upstreams(url, "failover", 2500, false, false) {
                Ok(()) => match exchange(&req).await {
                    Ok((resp, used)) => println!(
                        "LIVE_OK {url} used={used} answers={}",
                        resp.answers.len()
                    ),
                    Err(e) => println!("LIVE_ERR {url}: {e}"),
                },
                Err(e) => println!("LIVE_CFG_ERR {url}: {e}"),
            }
        }
    }

    #[tokio::test]
    async fn set_upstreams_accepts_aliases_and_bare_hosts() {
        let _guard = crate::test_support::lock();
        let mut raw = vec![0u8];
        raw.extend_from_slice(&[0u8; 8]);
        raw.push(10);
        raw.extend_from_slice(b"1.2.3.4:53");
        let stamp = format!(
            "sdns://{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw)
        );
        let res = set_upstreams(
            &format!(
                "dns.example, doq://dns.example, doh3://dns.example/q, dot://dns.example, {stamp}"
            ),
            "failover",
            1000,
            true,
            true,
        );
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(current_urls().len(), 5);
        // Avoid leaking this config into lib.rs tests: restore an empty pool.
        assert!(set_upstreams("udp://127.0.0.1:1", "fastest", 0, false, false).is_ok());
    }

}
