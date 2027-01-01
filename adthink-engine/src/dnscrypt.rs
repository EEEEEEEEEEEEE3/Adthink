//! DNSCrypt v2 (direct, no relays) and `sdns://` DNS stamp decoding.
//!
//! Supports ES version 1 (X25519-XSalsa20Poly1305) via `crypto_box::SalsaBox`.
//! ES version 2 (XChaCha20-Poly1305) certificates need the optional
//! `crypto_box` "chacha20" feature, which is not enabled in Cargo.toml, so
//! they are skipped with a clear error when no ES1 certificate exists.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use crypto_box::aead::Aead;
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::{RData, RecordType};
use tokio::net::UdpSocket;

const RESOLVER_MAGIC: &[u8; 8] = b"r6fnvWj8";
const DNSCRYPT_DEFAULT_PORT: u16 = 443;
const NET_TIMEOUT: Duration = Duration::from_secs(4);
const CERT_CACHE_MAX: Duration = Duration::from_secs(3600);

/// Parsed DNSCrypt upstream taken from an `sdns://` stamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnscryptConfig {
    /// Resolver address, usually `ip:port` (port defaults to 443).
    pub addr: String,
    /// Certificate provider name (usually starts with `2.dnscrypt-cert.`).
    pub provider_name: String,
    /// Ed25519 public key of the provider (from the stamp).
    pub provider_pk: [u8; 32],
}

/// Decoded `sdns://` stamp. `Plain`/`Doh`/`Dot`/`Doq` are converted to normal
/// upstream URLs by `upstream.rs`; `Dnscrypt` uses the client in this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stamp {
    Plain { addr: String },
    Doh { host: String, port: u16, path: String },
    Dot { host: String, port: u16 },
    Doq { host: String, port: u16 },
    Dnscrypt(DnscryptConfig),
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "adthink: malformed DNS stamp".to_string())?;
        if end > self.data.len() {
            return Err("adthink: truncated DNS stamp".to_string());
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn lp(&mut self) -> Result<&'a [u8], String> {
        let len = self.take(1)?[0] as usize;
        self.take(len)
    }
}

fn stamp_str(bytes: &[u8]) -> Result<String, String> {
    std::str::from_utf8(bytes)
        .map(|s| s.to_string())
        .map_err(|_| "adthink: DNS stamp contains invalid text".to_string())
}

/// Split `host:port` / `[v6]:port` / `host` into (host, optional port).
pub(crate) fn split_host_port(addr: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = addr.trim();
    if s.is_empty() {
        return Err("adthink: empty address".to_string());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("adthink: invalid address {addr:?}"))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("adthink: invalid port in {addr:?}"))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(format!("adthink: invalid address {addr:?}"));
        };
        return Ok((host.to_string(), port));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("adthink: invalid port in {addr:?}"))?;
            return Ok((host.to_string(), port));
        }
    }
    Ok((s.to_string(), default_port))
}

/// Decode an `sdns://` stamp.
pub fn parse_stamp(stamp: &str) -> Result<Stamp, String> {
    let s = stamp.trim();
    let lower = s.to_ascii_lowercase();
    let body = s
        .get("sdns://".len()..)
        .filter(|_| lower.starts_with("sdns://"))
        .ok_or_else(|| "adthink: invalid DNS stamp (missing sdns://)".to_string())?;
    let body = body.trim_end_matches('=');
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|e| format!("adthink: invalid DNS stamp base64: {e}"))?;
    if raw.is_empty() {
        return Err("adthink: empty DNS stamp".to_string());
    }
    let proto = raw[0];
    let mut r = Reader::new(&raw[1..]);
    let _props = r.take(8)?; // properties are informational for us

    match proto {
        0x00 => {
            let addr = stamp_str(r.lp()?)?;
            if addr.trim().is_empty() {
                return Err("adthink: plain DNS stamp has no address".to_string());
            }
            Ok(Stamp::Plain { addr })
        }
        0x01 => {
            let addr = stamp_str(r.lp()?)?;
            let pk: [u8; 32] = r
                .take(32)?
                .try_into()
                .map_err(|_| "adthink: bad DNSCrypt public key length".to_string())?;
            let provider_name = stamp_str(r.lp()?)?;
            if addr.trim().is_empty() {
                return Err("adthink: DNSCrypt stamp has no address".to_string());
            }
            if provider_name.trim().is_empty() {
                return Err("adthink: DNSCrypt stamp has no provider name".to_string());
            }
            Ok(Stamp::Dnscrypt(DnscryptConfig {
                addr,
                provider_name,
                provider_pk: pk,
            }))
        }
        0x02 => {
            let addr = stamp_str(r.lp()?)?;
            let _hashes = r.lp()?;
            let hostname = stamp_str(r.lp()?)?;
            let path = stamp_str(r.lp()?)?;
            let port = if addr.trim().is_empty() {
                443
            } else {
                split_host_port(&addr, 443)?.1
            };
            let host = if hostname.trim().is_empty() {
                if addr.trim().is_empty() {
                    return Err("adthink: DoH stamp has no host".to_string());
                }
                split_host_port(&addr, 443)?.0
            } else {
                hostname
            };
            let path = if path.trim().is_empty() {
                "/dns-query".to_string()
            } else if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            };
            Ok(Stamp::Doh { host, port, path })
        }
        0x03 | 0x04 => {
            let addr = stamp_str(r.lp()?)?;
            let _hashes = r.lp()?;
            let hostname = stamp_str(r.lp()?)?;
            let port = if addr.trim().is_empty() {
                853
            } else {
                split_host_port(&addr, 853)?.1
            };
            let host = if hostname.trim().is_empty() {
                if addr.trim().is_empty() {
                    return Err("adthink: DNS stamp has no host".to_string());
                }
                split_host_port(&addr, 853)?.0
            } else {
                hostname
            };
            if proto == 0x03 {
                Ok(Stamp::Dot { host, port })
            } else {
                Ok(Stamp::Doq { host, port })
            }
        }
        other => Err(format!(
            "adthink: unsupported DNS stamp protocol 0x{other:02x}"
        )),
    }
}

// ---------------------------------------------------------------------------
// DNSCrypt v2 client
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Cert {
    resolver_pk: [u8; 32],
    client_magic: [u8; 8],
    serial: u32,
    ts_end: u32,
}

struct CachedCert {
    cert: Cert,
    expires: Instant,
}

fn cert_cache() -> &'static Mutex<HashMap<String, CachedCert>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedCert>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drop every cached DNSCrypt certificate (used by tests).
#[doc(hidden)]
pub fn clear_cert_cache() {
    if let Ok(mut guard) = cert_cache().lock() {
        guard.clear();
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn cert_query_name(provider: &str) -> String {
    let p = provider.trim().trim_end_matches('.');
    if p.to_ascii_lowercase().starts_with("2.dnscrypt-cert.") {
        p.to_string()
    } else {
        format!("2.dnscrypt-cert.{p}")
    }
}

/// Parse and verify one raw certificate blob. Only ES version 1 is accepted
/// by the client; ES1 is returned when valid.
fn verify_cert(cert: &[u8], provider_pk: &[u8; 32], now: u64) -> Result<Cert, String> {
    if cert.len() < 124 {
        return Err("certificate too short".to_string());
    }
    if &cert[0..4] != b"DNSC" {
        return Err("bad certificate magic".to_string());
    }
    let es_version = u16::from_be_bytes([cert[4], cert[5]]);
    let signature = ed25519_dalek::Signature::from_slice(&cert[8..72])
        .map_err(|_| "bad certificate signature encoding".to_string())?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(provider_pk)
        .map_err(|_| "bad provider public key".to_string())?;
    verifying_key
        .verify_strict(&cert[72..], &signature)
        .map_err(|_| "certificate signature verification failed".to_string())?;

    let resolver_pk: [u8; 32] = cert[72..104]
        .try_into()
        .map_err(|_| "bad resolver public key".to_string())?;
    let client_magic: [u8; 8] = cert[104..112]
        .try_into()
        .map_err(|_| "bad client magic".to_string())?;
    let serial = u32::from_be_bytes(cert[112..116].try_into().unwrap());
    let ts_start = u32::from_be_bytes(cert[116..120].try_into().unwrap());
    let ts_end = u32::from_be_bytes(cert[120..124].try_into().unwrap());
    if ts_start >= ts_end || now < u64::from(ts_start) || now > u64::from(ts_end) {
        return Err("certificate is outside its validity window".to_string());
    }
    if es_version != 1 {
        return Err(format!(
            "unsupported DNSCrypt ES version {es_version} (only XSalsa20 is enabled)"
        ));
    }
    Ok(Cert {
        resolver_pk,
        client_magic,
        serial,
        ts_end,
    })
}

async fn resolve_resolver_addr(addr: &str) -> Result<SocketAddr, String> {
    let s = addr.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let (host, port) = split_host_port(s, DNSCRYPT_DEFAULT_PORT)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = crate::bootstrap::resolve_host(&host, false).await?;
    let ip = *addrs
        .first()
        .ok_or_else(|| format!("adthink: cannot resolve DNSCrypt resolver {host}"))?;
    Ok(SocketAddr::new(ip, port))
}

async fn fetch_cert(cfg: &DnscryptConfig) -> Result<Cert, String> {
    let server = resolve_resolver_addr(&cfg.addr).await?;
    let name = cert_query_name(&cfg.provider_name);
    let msg = crate::dns::make_query(&name, RecordType::TXT)
        .ok_or_else(|| format!("adthink: invalid DNSCrypt provider name {name:?}"))?;
    let qid = msg.metadata.id;
    let wire = msg
        .to_vec()
        .map_err(|e| format!("adthink: encode certificate query failed: {e}"))?;

    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("adthink: DNSCrypt socket error: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("adthink: DNSCrypt connect failed: {e}"))?;

    let exchange = async {
        sock.send(&wire)
            .await
            .map_err(|e| format!("adthink: DNSCrypt certificate query send failed: {e}"))?;
        let mut buf = vec![0u8; 4096];
        loop {
            let n = sock
                .recv(&mut buf)
                .await
                .map_err(|e| format!("adthink: DNSCrypt certificate query failed: {e}"))?;
            let Ok(resp) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            if resp.metadata.message_type != MessageType::Response || resp.metadata.id != qid {
                continue;
            }
            let now = now_unix();
            let mut best: Option<Cert> = None;
            let mut last_err: Option<String> = None;
            for rec in &resp.answers {
                if let RData::TXT(txt) = &rec.data {
                    let blob: Vec<u8> = txt
                        .txt_data
                        .iter()
                        .flat_map(|chunk| chunk.iter().copied())
                        .collect();
                    match verify_cert(&blob, &cfg.provider_pk, now) {
                        Ok(cert) => {
                            if best
                                .as_ref()
                                .map_or(true, |b| cert.serial > b.serial)
                            {
                                best = Some(cert);
                            }
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            return match best {
                Some(cert) => Ok(cert),
                None => Err(format!(
                    "adthink: no valid DNSCrypt certificate from {} ({})",
                    cfg.addr,
                    last_err.unwrap_or_else(|| "no TXT certificate records".to_string())
                )),
            };
        }
    };

    match tokio::time::timeout(NET_TIMEOUT, exchange).await {
        Ok(res) => res,
        Err(_) => Err(format!("adthink: DNSCrypt certificate query to {} timed out", cfg.addr)),
    }
}

async fn get_cert(cfg: &DnscryptConfig) -> Result<Cert, String> {
    let key = format!("{}|{}", cfg.addr, cert_query_name(&cfg.provider_name));
    if let Ok(guard) = cert_cache().lock() {
        if let Some(entry) = guard.get(&key) {
            if Instant::now() < entry.expires {
                return Ok(entry.cert.clone());
            }
        }
    }
    let cert = fetch_cert(cfg).await?;
    let now = now_unix();
    let left = u64::from(cert.ts_end).saturating_sub(now).max(1);
    let expires = Instant::now() + Duration::from_secs(left).min(CERT_CACHE_MAX);
    if let Ok(mut guard) = cert_cache().lock() {
        guard.insert(
            key,
            CachedCert {
                expires,
                cert: cert.clone(),
            },
        );
    }
    Ok(cert)
}

/// ISO/IEC 7816-4 padding: append 0x80 and zeros up to a multiple of 64.
fn pad_query(query: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(query.len() + 64);
    out.extend_from_slice(query);
    out.push(0x80);
    let rem = out.len() % 64;
    if rem != 0 {
        out.resize(out.len() + (64 - rem), 0);
    }
    out
}

fn unpad(mut data: Vec<u8>) -> Result<Vec<u8>, String> {
    let marker = data
        .iter()
        .rposition(|&b| b != 0)
        .filter(|&pos| data.get(pos) == Some(&0x80))
        .ok_or_else(|| "adthink: invalid DNSCrypt padding".to_string())?;
    data.truncate(marker);
    Ok(data)
}

/// Send one DNS wire query through a DNSCrypt resolver and return the
/// decrypted DNS wire response (original query id restored).
pub async fn exchange(cfg: &DnscryptConfig, query_wire: &[u8]) -> Result<Vec<u8>, String> {
    if query_wire.len() < 12 {
        return Err("adthink: DNS query too short".to_string());
    }
    let server = resolve_resolver_addr(&cfg.addr).await?;
    let cert = get_cert(cfg).await?;

    // Fresh client key pair and nonce for this query.
    let mut sk_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sk_bytes);
    let client_sk = SecretKey::from(sk_bytes);
    let client_pk = client_sk.public_key().to_bytes();
    let mut client_nonce = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut client_nonce);

    // Encrypt a copy of the query with a random transaction id.
    let orig_id = [query_wire[0], query_wire[1]];
    let mut inner = query_wire.to_vec();
    let random_id: u16 = rand::random();
    inner[0..2].copy_from_slice(&random_id.to_be_bytes());
    let padded = pad_query(&inner);

    let resolver_pk = PublicKey::from(cert.resolver_pk);
    let salsa = SalsaBox::new(&resolver_pk, &client_sk);
    let mut nonce24 = [0u8; 24];
    nonce24[..12].copy_from_slice(&client_nonce);
    let nonce = crypto_box::Nonce::from_slice(&nonce24);
    let sealed = salsa
        .encrypt(nonce, padded.as_slice())
        .map_err(|_| "adthink: DNSCrypt encryption failed".to_string())?;

    let mut packet = Vec::with_capacity(8 + 32 + 12 + sealed.len());
    packet.extend_from_slice(&cert.client_magic);
    packet.extend_from_slice(&client_pk);
    packet.extend_from_slice(&client_nonce);
    packet.extend_from_slice(&sealed);

    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("adthink: DNSCrypt socket error: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("adthink: DNSCrypt connect failed: {e}"))?;

    let exchange = async {
        sock.send(&packet)
            .await
            .map_err(|e| format!("adthink: DNSCrypt send failed: {e}"))?;
        let mut buf = vec![0u8; 65535];
        let n = sock
            .recv(&mut buf)
            .await
            .map_err(|e| format!("adthink: DNSCrypt receive failed: {e}"))?;
        let resp = &buf[..n];
        if resp.len() < 8 + 24 + 16 {
            return Err("adthink: DNSCrypt response too short".to_string());
        }
        if &resp[0..8] != RESOLVER_MAGIC {
            return Err("adthink: invalid DNSCrypt resolver magic".to_string());
        }
        let resp_nonce = &resp[8..32];
        if resp_nonce[..12] != client_nonce {
            return Err("adthink: DNSCrypt nonce mismatch".to_string());
        }
        let sealed_resp = &resp[32..];
        let rnonce = crypto_box::Nonce::from_slice(resp_nonce);
        let plaintext = salsa
            .decrypt(rnonce, sealed_resp)
            .map_err(|_| "adthink: DNSCrypt response authentication failed".to_string())?;
        let mut dns = unpad(plaintext)?;
        if dns.len() < 12 {
            return Err("adthink: DNSCrypt response is not a DNS message".to_string());
        }
        dns[0..2].copy_from_slice(&orig_id);
        if Message::from_vec(&dns).is_err() {
            return Err("adthink: DNSCrypt response is malformed".to_string());
        }
        Ok(dns)
    };

    match tokio::time::timeout(NET_TIMEOUT, exchange).await {
        Ok(res) => res,
        Err(_) => Err(format!("adthink: DNSCrypt query to {} timed out", cfg.addr)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::rdata::{A, TXT};
    use hickory_proto::rr::{DNSClass, Name, Record};
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn make_stamp(proto: u8, parts: &[&[u8]]) -> String {
        let mut raw = vec![proto];
        raw.extend_from_slice(&[0u8; 8]);
        for p in parts {
            raw.push(p.len() as u8);
            raw.extend_from_slice(p);
        }
        format!(
            "sdns://{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        )
    }

    #[test]
    fn parses_all_supported_stamps() {
        let plain = make_stamp(0x00, &[b"1.2.3.4:53"]);
        assert_eq!(
            parse_stamp(&plain).unwrap(),
            Stamp::Plain {
                addr: "1.2.3.4:53".to_string()
            }
        );

        let pk = [9u8; 32];
        let mut raw = vec![0x01u8];
        raw.extend_from_slice(&[0u8; 8]);
        raw.push(7);
        raw.extend_from_slice(b"9.9.9.9");
        raw.extend_from_slice(&pk);
        raw.push(25);
        raw.extend_from_slice(b"2.dnscrypt-cert.quad9.net");
        let dnscrypt = format!(
            "sdns://{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        );
        match parse_stamp(&dnscrypt).unwrap() {
            Stamp::Dnscrypt(c) => {
                assert_eq!(c.addr, "9.9.9.9");
                assert_eq!(c.provider_pk, pk);
                assert_eq!(c.provider_name, "2.dnscrypt-cert.quad9.net");
            }
            other => panic!("unexpected {other:?}"),
        }

        let doh = make_stamp(
            0x02,
            &[b"1.1.1.1:443", b"", b"dns.example", b"/dns-query"],
        );
        assert_eq!(
            parse_stamp(&doh).unwrap(),
            Stamp::Doh {
                host: "dns.example".to_string(),
                port: 443,
                path: "/dns-query".to_string()
            }
        );

        let dot = make_stamp(0x03, &[b"9.9.9.9:853", b"", b"dns.quad9.net"]);
        assert_eq!(
            parse_stamp(&dot).unwrap(),
            Stamp::Dot {
                host: "dns.quad9.net".to_string(),
                port: 853
            }
        );

        let doq = make_stamp(0x04, &[b"", b"", b"dns.adguard-dns.com"]);
        assert_eq!(
            parse_stamp(&doq).unwrap(),
            Stamp::Doq {
                host: "dns.adguard-dns.com".to_string(),
                port: 853
            }
        );
    }

    #[test]
    fn rejects_bad_stamps() {
        assert!(parse_stamp("https://example.com").is_err());
        assert!(parse_stamp("sdns://!!!").is_err());
        let unsupported = make_stamp(0x05, &[b"x"]);
        assert!(parse_stamp(&unsupported).is_err());
    }

    #[test]
    fn padding_roundtrip() {
        for len in [1usize, 12, 63, 64, 65, 100] {
            let data = vec![0xAB; len];
            let padded = pad_query(&data);
            assert_eq!(padded.len() % 64, 0);
            assert_eq!(unpad(padded).unwrap(), data);
        }
        assert!(unpad(vec![1, 2, 3]).is_err());
    }

    /// Mock DNSCrypt server: answers certificate TXT queries and encrypted
    /// queries with a fixed A record.
    async fn start_mock_server() -> (SocketAddr, DnscryptConfig) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let provider_pk = signing.verifying_key().to_bytes();

        let mut resolve_sk_bytes = [0u8; 32];
        resolve_sk_bytes[0] = 42;
        resolve_sk_bytes[31] = 9;
        let resolve_sk = SecretKey::from(resolve_sk_bytes);
        let resolve_pk = resolve_sk.public_key().to_bytes();
        let client_magic = *b"testmgc!";

        let now = now_unix() as u32;
        let ts_start = now.saturating_sub(3600);
        let ts_end = now.saturating_add(24 * 3600);
        let serial = 1u32;
        let mut cert = Vec::with_capacity(124);
        cert.extend_from_slice(b"DNSC");
        cert.extend_from_slice(&1u16.to_be_bytes()); // ES version 1
        cert.extend_from_slice(&0u16.to_be_bytes());
        cert.extend_from_slice(&[0u8; 64]); // signature placeholder
        cert.extend_from_slice(&resolve_pk);
        cert.extend_from_slice(&client_magic);
        cert.extend_from_slice(&serial.to_be_bytes());
        cert.extend_from_slice(&ts_start.to_be_bytes());
        cert.extend_from_slice(&ts_end.to_be_bytes());
        let sig = signing.sign(&cert[72..]);
        cert[8..72].copy_from_slice(&sig.to_bytes());

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let provider_name = "2.dnscrypt-cert.test".to_string();
        let cfg = DnscryptConfig {
            addr: format!("127.0.0.1:{}", addr.port()),
            provider_name: provider_name.clone(),
            provider_pk,
        };

        let resolve_sk = Arc::new(resolve_sk);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let data = &buf[..n];
                let reply: Option<Vec<u8>> = if data.len() >= 8 && &data[..8] == &client_magic {
                    // Encrypted query.
                    let client_pk_bytes: [u8; 32] = data[8..40].try_into().unwrap();
                    let client_nonce = &data[40..52];
                    let sealed = &data[52..];
                    let client_pk = PublicKey::from(client_pk_bytes);
                    let salsa = SalsaBox::new(&client_pk, &resolve_sk);
                    let mut nonce24 = [0u8; 24];
                    nonce24[..12].copy_from_slice(client_nonce);
                    let nonce = crypto_box::Nonce::from_slice(&nonce24);
                    let plaintext = match salsa.decrypt(nonce, sealed) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    let inner = match unpad(plaintext) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    let Ok(req) = Message::from_vec(&inner) else {
                        continue;
                    };
                    let Some(q) = req.queries.first().cloned() else {
                        continue;
                    };
                    let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.recursion_desired = true;
                    resp.metadata.recursion_available = true;
                    resp.queries.push(q.clone());
                    if q.query_type() == RecordType::A {
                        let mut rec = Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(203, 0, 113, 5))),
                        );
                        rec.dns_class = DNSClass::IN;
                        resp.answers.push(rec);
                    }
                    let resp_wire = resp.to_vec().unwrap();
                    let mut padded = resp_wire;
                    padded.push(0x80);
                    while padded.len() % 64 != 0 {
                        padded.push(0);
                    }
                    let mut server_nonce = [0u8; 12];
                    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut server_nonce);
                    let mut full_nonce = [0u8; 24];
                    full_nonce[..12].copy_from_slice(client_nonce);
                    full_nonce[12..].copy_from_slice(&server_nonce);
                    let sealed_resp = match salsa.encrypt(
                        crypto_box::Nonce::from_slice(&full_nonce),
                        padded.as_slice(),
                    ) {
                        Ok(c) => c,
                        Err(_) => continue,
                    };
                    let mut out = Vec::new();
                    out.extend_from_slice(RESOLVER_MAGIC);
                    out.extend_from_slice(&full_nonce);
                    out.extend_from_slice(&sealed_resp);
                    Some(out)
                } else if let Ok(req) = Message::from_vec(data) {
                    if req
                        .queries
                        .iter()
                        .any(|q| q.query_type() == RecordType::TXT)
                    {
                        let q = req.queries[0].clone();
                        let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                        resp.metadata.recursion_desired = true;
                        resp.metadata.recursion_available = true;
                        resp.queries.push(q.clone());
                        let txt = TXT::try_new(std::iter::once(cert.clone())).unwrap();
                        let mut rec = Record::from_rdata(q.name().clone(), 60, RData::TXT(txt));
                        rec.dns_class = DNSClass::IN;
                        resp.answers.push(rec);
                        Some(resp.to_vec().unwrap())
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(out) = reply {
                    let _ = sock.send_to(&out, peer).await;
                }
            }
        });
        (addr, cfg)
    }

    #[tokio::test]
    async fn dnscrypt_query_roundtrip() {
        clear_cert_cache();
        let (_addr, cfg) = start_mock_server().await;
        let mut q = Message::new(0x4321, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.queries.push(Query::query(
            Name::from_ascii("example.test.").unwrap(),
            RecordType::A,
        ));
        let wire = q.to_vec().unwrap();
        let out = exchange(&cfg, &wire).await.unwrap();
        let resp = Message::from_vec(&out).unwrap();
        assert_eq!(resp.metadata.id, 0x4321);
        assert_eq!(resp.metadata.message_type, MessageType::Response);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            RData::A(a) => assert_eq!(a.0, Ipv4Addr::new(203, 0, 113, 5)),
            other => panic!("unexpected rdata {other:?}"),
        }
    }

    #[tokio::test]
    async fn dnscrypt_rejects_bad_provider_key() {
        clear_cert_cache();
        let (_addr, mut cfg) = start_mock_server().await;
        cfg.provider_pk = [1u8; 32];
        let mut q = Message::new(1, MessageType::Query, OpCode::Query);
        q.queries.push(Query::query(
            Name::from_ascii("example.test.").unwrap(),
            RecordType::A,
        ));
        let wire = q.to_vec().unwrap();
        let err = exchange(&cfg, &wire).await.unwrap_err();
        assert!(err.contains("certificate"), "unexpected error: {err}");
    }
}
