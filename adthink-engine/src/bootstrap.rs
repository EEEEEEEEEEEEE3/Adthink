//! Direct bootstrap resolver for upstream host names.
//!
//! The system resolver would send those lookups into the VPN's own TUN and
//! loop back into this engine, so host names are resolved with plain DNS sent
//! directly by IP to the configured bootstrap servers. Results are cached for
//! the record TTL, clamped to 30..600 seconds (mirrors the Go engine's
//! `bootstrap.go`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_proto::rr::{RData, RecordType};
use tokio::net::UdpSocket;

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(4);
const MIN_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_CACHE_TTL: Duration = Duration::from_secs(600);
const DEFAULT_BOOTSTRAP: [&str; 3] = ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"];

struct CacheEntry {
    addrs: Vec<IpAddr>,
    expires: Instant,
}

fn cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drop every cached bootstrap result (used by tests).
#[doc(hidden)]
pub fn clear_cache() {
    if let Ok(mut guard) = cache().lock() {
        guard.clear();
    }
}

fn bootstrap_servers() -> Vec<String> {
    let list = crate::qos::qos().bootstrap;
    if list.is_empty() {
        DEFAULT_BOOTSTRAP.iter().map(|s| s.to_string()).collect()
    } else {
        list
    }
}

fn parse_server(raw: &str) -> Option<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    // Bare IP without a port: default plain DNS port 53.
    s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53))
}

fn order_addrs(addrs: &[IpAddr], prefer_ipv6: bool) -> Vec<IpAddr> {
    let mut v6: Vec<IpAddr> = addrs.iter().copied().filter(|a| a.is_ipv6()).collect();
    let mut v4: Vec<IpAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
    if prefer_ipv6 {
        v6.append(&mut v4);
        v6
    } else {
        v4.append(&mut v6);
        v4
    }
}

fn unique_addrs(addrs: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(addrs.len());
    for a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// Resolve `host` to IP addresses using direct plain-DNS queries to the
/// configured bootstrap servers. IP literals are returned as-is. Addresses
/// are ordered IPv4-first, or IPv6-first when `prefer_ipv6` is true.
pub async fn resolve_host(host: &str, prefer_ipv6: bool) -> Result<Vec<IpAddr>, String> {
    let mut h = host.trim().to_ascii_lowercase();
    while let Some(stripped) = h.strip_suffix('.') {
        h = stripped.to_string();
    }
    if h.is_empty() {
        return Err("adthink: empty bootstrap host".to_string());
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        // Normalize IPv4-mapped IPv6 addresses to plain IPv4.
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Ok(vec![IpAddr::V4(v4)]);
            }
        }
        return Ok(vec![ip]);
    }

    if let Ok(guard) = cache().lock() {
        if let Some(entry) = guard.get(&h) {
            if Instant::now() < entry.expires && !entry.addrs.is_empty() {
                return Ok(order_addrs(&entry.addrs, prefer_ipv6));
            }
        }
    }

    let (v4_res, v6_res) = tokio::join!(
        lookup_direct(&h, RecordType::A),
        lookup_direct(&h, RecordType::AAAA)
    );

    let mut all: Vec<IpAddr> = Vec::new();
    let mut last_err: Option<String> = None;
    let mut min_ttl: Option<u32> = None;

    for res in [v4_res, v6_res] {
        match res {
            Ok((ips, ttl)) => {
                if !ips.is_empty() {
                    all.extend(ips);
                    min_ttl = Some(match min_ttl {
                        Some(cur) => cur.min(ttl),
                        None => ttl,
                    });
                }
            }
            Err(e) => {
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
        }
    }

    let all = unique_addrs(all);
    if all.is_empty() {
        return Err(last_err
            .unwrap_or_else(|| format!("adthink: bootstrap found no addresses for {host}")));
    }

    let ttl = Duration::from_secs(u64::from(min_ttl.unwrap_or(60)))
        .clamp(MIN_CACHE_TTL, MAX_CACHE_TTL);
    if let Ok(mut guard) = cache().lock() {
        guard.insert(
            h,
            CacheEntry {
                addrs: all.clone(),
                expires: Instant::now() + ttl,
            },
        );
    }
    Ok(order_addrs(&all, prefer_ipv6))
}

/// Send one plain DNS query (A or AAAA) directly to the bootstrap servers,
/// trying each server in order until one answers.
async fn lookup_direct(host: &str, qtype: RecordType) -> Result<(Vec<IpAddr>, u32), String> {
    let servers: Vec<SocketAddr> = bootstrap_servers()
        .iter()
        .filter_map(|s| parse_server(s))
        .collect();
    if servers.is_empty() {
        return Err("adthink: no bootstrap DNS servers configured".to_string());
    }

    let mut msg = crate::dns::make_query(host, qtype)
        .ok_or_else(|| format!("adthink: invalid bootstrap host name {host:?}"))?;
    let qid = msg.metadata.id;
    let mut edns = Edns::new();
    edns.set_max_payload(1232).set_dnssec_ok(false);
    msg.edns = Some(edns);
    let wire = msg
        .to_vec()
        .map_err(|e| format!("adthink: encode bootstrap query failed: {e}"))?;

    let mut last_err: Option<String> = None;
    for server in servers {
        match query_server(server, qid, &wire, qtype, host).await {
            Ok(Some(found)) => return Ok(found),
            Ok(None) => {
                // NXDOMAIN: a valid "no such name" answer.
                return Ok((Vec::new(), 60));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| "adthink: bootstrap lookup failed".to_string()))
}

async fn query_server(
    server: SocketAddr,
    qid: u16,
    wire: &[u8],
    qtype: RecordType,
    host: &str,
) -> Result<Option<(Vec<IpAddr>, u32)>, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("adthink: bootstrap socket error: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("adthink: bootstrap connect {server} failed: {e}"))?;

    let exchange = async {
        sock.send(wire)
            .await
            .map_err(|e| format!("adthink: bootstrap send to {server} failed: {e}"))?;
        let mut buf = vec![0u8; 4096];
        loop {
            let n = sock
                .recv(&mut buf)
                .await
                .map_err(|e| format!("adthink: bootstrap receive from {server} failed: {e}"))?;
            let Ok(resp) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            if resp.metadata.message_type != MessageType::Response || resp.metadata.id != qid {
                continue;
            }
            let rcode = resp.metadata.response_code;
            if rcode == ResponseCode::NXDomain {
                return Ok(None);
            }
            if rcode != ResponseCode::NoError {
                return Err(format!(
                    "adthink: bootstrap {server} answered {rcode:?}"
                ));
            }
            if resp.metadata.truncation {
                return Err(format!("adthink: bootstrap {server} answer was truncated"));
            }
            let mut ips = Vec::new();
            let mut ttl: Option<u32> = None;
            for rec in &resp.answers {
                match &rec.data {
                    RData::A(a) => {
                        if qtype == RecordType::A {
                            ips.push(IpAddr::V4(a.0));
                            ttl = Some(ttl.map_or(rec.ttl, |t| t.min(rec.ttl)));
                        }
                    }
                    RData::AAAA(aaaa) => {
                        if qtype == RecordType::AAAA {
                            ips.push(IpAddr::V6(aaaa.0));
                            ttl = Some(ttl.map_or(rec.ttl, |t| t.min(rec.ttl)));
                        }
                    }
                    _ => {}
                }
            }
            if ips.is_empty() {
                return Err(format!(
                    "adthink: bootstrap {server} returned no {qtype} records for {host}"
                ));
            }
            return Ok(Some((unique_addrs(ips), ttl.unwrap_or(60))));
        }
    };

    match tokio::time::timeout(BOOTSTRAP_TIMEOUT, exchange).await {
        Ok(res) => res,
        Err(_) => Err(format!("adthink: bootstrap {server} timed out")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{DNSClass, Name, Record, RecordType};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    /// Start a tiny UDP DNS stub that answers A/AAAA from fixed tables.
    async fn start_stub(a: Ipv4Addr, ttl_a: u32, aaaa: Ipv6Addr, ttl_aaaa: u32) -> SocketAddr {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let Some(q) = req.queries.first().cloned() else {
                    continue;
                };
                let mut resp = Message::new(
                    req.metadata.id,
                    MessageType::Response,
                    OpCode::Query,
                );
                resp.metadata.recursion_desired = true;
                resp.metadata.recursion_available = true;
                resp.queries.push(q.clone());
                match q.query_type() {
                    RecordType::A => {
                        let mut rec = Record::from_rdata(
                            q.name().clone(),
                            ttl_a,
                            RData::A(A(a)),
                        );
                        rec.dns_class = DNSClass::IN;
                        resp.answers.push(rec);
                    }
                    RecordType::AAAA => {
                        let mut rec = Record::from_rdata(
                            q.name().clone(),
                            ttl_aaaa,
                            RData::AAAA(AAAA(aaaa)),
                        );
                        rec.dns_class = DNSClass::IN;
                        resp.answers.push(rec);
                    }
                    _ => {}
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    async fn use_bootstrap(addr: SocketAddr) {
        clear_cache();
        crate::qos::set_qos(
            true,
            2000,
            0,
            604800,
            &format!("127.0.0.1:{}", addr.port()),
            false,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn resolves_a_and_aaaa_and_orders_by_preference() {
        let _guard = crate::test_support::lock();
        let stub = start_stub(
            Ipv4Addr::new(192, 0, 2, 10),
            120,
            "2001:db8::1".parse().unwrap(),
            45,
        )
        .await;
        use_bootstrap(stub).await;

        let v4_first = resolve_host("upstream.test.example", false).await.unwrap();
        assert_eq!(
            v4_first,
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                IpAddr::V6("2001:db8::1".parse().unwrap())
            ]
        );
        let v6_first = resolve_host("upstream.test.example", true).await.unwrap();
        assert_eq!(v6_first[0], IpAddr::V6("2001:db8::1".parse().unwrap()));
        assert_eq!(v6_first[1], IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    }

    #[tokio::test]
    async fn ip_literals_bypass_bootstrap() {
        let _guard = crate::test_support::lock();
        let v4 = resolve_host("1.2.3.4", false).await.unwrap();
        assert_eq!(v4, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
        let v6 = resolve_host("2001:db8::5", false).await.unwrap();
        assert_eq!(v6, vec![IpAddr::V6("2001:db8::5".parse().unwrap())]);
    }

    #[tokio::test]
    async fn caches_result_until_ttl() {
        let _guard = crate::test_support::lock();
        let stub = start_stub(Ipv4Addr::new(198, 51, 100, 7), 300, "2001:db8::7".parse().unwrap(), 300).await;
        use_bootstrap(stub).await;
        let first = resolve_host("cached.test.example", false).await.unwrap();
        assert!(!first.is_empty());
        assert!(cache().lock().unwrap().contains_key("cached.test.example"));
        // A second lookup must not need the network; anything cached is fine.
        let second = resolve_host("cached.test.example", false).await.unwrap();
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn fails_without_servers() {
        let _guard = crate::test_support::lock();
        clear_cache();
        crate::qos::set_qos(true, 2000, 0, 604800, "127.0.0.1:1", false).unwrap();
        let res = resolve_host("no-server.test.example", false).await;
        assert!(res.is_err());
    }

    #[test]
    fn parses_server_forms() {
        assert_eq!(
            parse_server("1.1.1.1"),
            Some("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_server("8.8.8.8:5353"),
            Some("8.8.8.8:5353".parse().unwrap())
        );
        assert_eq!(parse_server("not an ip"), None);
    }

    // Keep the unused imports referenced if hickory changes names.
    #[test]
    fn query_builder_works() {
        let q: Message = crate::dns::make_query("example.com", RecordType::A).unwrap();
        assert_eq!(q.queries.len(), 1);
        let name: &Name = q.queries[0].name();
        assert_eq!(name.to_ascii(), "example.com.");
        let _ = Query::query(name.clone(), RecordType::A);
    }
}
