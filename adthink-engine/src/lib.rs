// Adthink Engine (Rust)
//
// DNS filtering engine for the Adthink Android VPN service. The VpnService
// routes DNS traffic (DNS-only mode) or all traffic (lockdown full-tunnel
// mode) to a TUN file descriptor. This crate reads raw IP packets from that
// descriptor, applies block/allow rules, forwards allowed queries to one or
// more upstream resolvers (plain UDP/TCP, DoT, DoH, DoQ, DoH3, DNSCrypt) and
// writes the DNS replies back into the TUN.

pub mod bootstrap;
pub mod cache;
pub mod diag;
pub mod dns;
pub mod dnscrypt;
mod jni;
pub mod qos;
pub mod rules;
pub mod state;
pub mod tunnel;
pub mod upstream;

use std::sync::OnceLock;
use std::time::Instant;

use hickory_proto::op::MessageType;
use tokio::runtime::Runtime;

static RT: OnceLock<Runtime> = OnceLock::new();

/// Global Tokio runtime used for all engine async work.
pub fn rt() -> &'static Runtime {
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("adthink-rt")
            .enable_all()
            .build()
            .expect("adthink: failed to build async runtime")
    })
}

/// Handles one DNS wire query and returns the DNS wire response, or `None` if
/// the query must be ignored. Blocks the calling thread on the engine runtime.
pub fn process_query(query: &[u8]) -> Option<Vec<u8>> {
    rt().block_on(process_query_async(query))
}

/// Handles one DNS wire query: rules -> cache -> upstream -> log/stats.
pub async fn process_query_async(query: &[u8]) -> Option<Vec<u8>> {
    let req = dns::parse_query(query)?;
    if req.metadata.message_type != MessageType::Query {
        return None;
    }

    let (domain, qtype_num) = match req.queries.first() {
        Some(q) => {
            let name = q.name().to_ascii();
            (
                dns::normalize_name(&name),
                u16::from(q.query_type()),
            )
        }
        None => (String::new(), 0u16),
    };

    state::note_query();

    if !domain.is_empty() && rules::is_blocked(&domain) {
        let out = dns::block_response(&req)?;
        state::note_blocked(&domain, qtype_num, 0, "blocklist");
        return Some(out);
    }

    let qs = qos::qos();
    let latency_start = Instant::now();

    let mut resp = None;
    let mut detail = String::new();
    let mut err: Option<String> = None;

    if let Some(cached) = cache::get(&req) {
        resp = Some(cached.msg);
        detail = "cache".to_string();
        state::note_cache_hit(false);
    } else {
        match upstream::exchange(&req).await {
            Ok((mut answer, url)) => {
                // Apply QoS TTL limits to upstream answers, then cache them.
                cache::clamp_ttls(&mut answer, qs.min_ttl, qs.max_ttl);
                cache::put(&req, &answer);
                detail = url;
                resp = Some(answer);
            }
            Err(e) => {
                // Last resort: when every configured upstream failed, try the
                // configured bootstrap servers as plain UDP DNS with a fresh
                // timeout. Mirrors the Go engine's fallbackExchange.
                match upstream::fallback_exchange(&req).await {
                    Ok((mut answer, fb_detail)) => {
                        cache::clamp_ttls(&mut answer, qs.min_ttl, qs.max_ttl);
                        cache::put(&req, &answer);
                        detail = fb_detail;
                        resp = Some(answer);
                    }
                    Err(_) => {
                        if qs.stale_on_error {
                            // Serve an expired cached answer when every upstream failed.
                            if let Some(stale) = cache::get_stale(&req) {
                                resp = Some(stale);
                                detail = "stale cache".to_string();
                                state::note_cache_hit(true);
                            } else {
                                err = Some(e);
                            }
                        } else {
                            err = Some(e);
                        }
                    }
                }
            }
        }
    }

    let latency_ms = latency_start.elapsed().as_millis().min(u64::MAX as u128) as u64;

    if let Some(mut answer) = resp {
        answer.metadata.id = req.metadata.id;
        state::note_allowed(&domain, qtype_num, latency_ms, &detail);
        return answer.to_vec().ok();
    }

    let err_text = err.unwrap_or_else(|| "empty upstream response".to_string());
    state::note_error(&domain, qtype_num, latency_ms, &err_text);
    dns::error_response(&req)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard, OnceLock};

    pub fn lock() -> MutexGuard<'static, ()> {
        static M: OnceLock<Mutex<()>> = OnceLock::new();
        M.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Resets all engine state (stats, log, rules, QoS/cache, tunnel).
    pub fn reset_all() {
        crate::state::reset_state_for_test();
        crate::rules::set_rules("", "");
        let _ = crate::qos::set_qos(true, 2000, 0, 0, "", false);
        crate::tunnel::stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use serde_json::Value;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn query_wire(name: &str, qtype: RecordType, id: u16) -> Vec<u8> {
        let mut q = Message::query();
        q.metadata.id = id;
        q.metadata.message_type = MessageType::Query;
        q.metadata.op_code = OpCode::Query;
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        q.to_vec().unwrap()
    }

    fn response_of(wire: &[u8]) -> Message {
        Message::from_vec(wire).expect("valid DNS response")
    }

    /// Local plain-DNS UDP server: answers A queries with 93.184.216.34.
    fn start_dns_server() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicBool>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = hits.clone();
        let stop_bg = stop.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_bg.load(Ordering::Relaxed) {
                let (n, peer) = match sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.queries = req.queries.clone();
                if let Some(q) = req.queries.first() {
                    if q.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                        ));
                    }
                }
                if let Ok(bytes) = resp.to_vec() {
                    let _ = sock.send_to(&bytes, peer);
                }
            }
        });
        (addr, hits, stop)
    }

    fn parse_json(s: &str) -> Value {
        serde_json::from_str(s).expect("valid json")
    }

    #[test]
    fn process_query_end_to_end() {
        let _guard = test_support::lock();
        test_support::reset_all();

        let (addr, hits, stop) = start_dns_server();
        let up = format!("udp://{addr}");
        upstream::set_upstreams(&up, "fastest", 2000, false, false).expect("set upstreams");
        assert_eq!(
            rules::set_rules("0.0.0.0 blocked.test\n", "0.0.0.0 ok.blocked.test\n"),
            1
        );

        // Blocked A -> 0.0.0.0.
        let out = process_query(&query_wire("blocked.test.", RecordType::A, 0x1111))
            .expect("blocked A response");
        let resp = response_of(&out);
        assert_eq!(resp.metadata.id, 0x1111);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            RData::A(a) => assert_eq!(a.0, Ipv4Addr::UNSPECIFIED),
            other => panic!("unexpected rdata {other:?}"),
        }
        assert_eq!(hits.load(Ordering::Relaxed), 0, "blocked query must not hit upstream");

        // Blocked AAAA -> ::.
        let out = process_query(&query_wire("blocked.test.", RecordType::AAAA, 0x2222))
            .expect("blocked AAAA response");
        let resp = response_of(&out);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            RData::AAAA(a) => assert_eq!(a.0, std::net::Ipv6Addr::UNSPECIFIED),
            other => panic!("unexpected rdata {other:?}"),
        }

        // Blocked MX -> NXDOMAIN.
        let out = process_query(&query_wire("blocked.test.", RecordType::MX, 0x3333))
            .expect("blocked MX response");
        let resp = response_of(&out);
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
        assert!(resp.answers.is_empty());

        // Allow rule overrides block -> real upstream answer.
        let out = process_query(&query_wire("ok.blocked.test.", RecordType::A, 0x4444))
            .expect("allowed response");
        let resp = response_of(&out);
        assert_eq!(resp.metadata.id, 0x4444);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        match &resp.answers[0].data {
            RData::A(a) => assert_eq!(a.0, Ipv4Addr::new(93, 184, 216, 34)),
            other => panic!("unexpected rdata {other:?}"),
        }
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Second identical query is served from cache (upstream not hit again).
        let out = process_query(&query_wire("ok.blocked.test.", RecordType::A, 0x5555))
            .expect("cached response");
        let resp = response_of(&out);
        assert_eq!(resp.metadata.id, 0x5555);
        match &resp.answers[0].data {
            RData::A(a) => assert_eq!(a.0, Ipv4Addr::new(93, 184, 216, 34)),
            other => panic!("unexpected rdata {other:?}"),
        }
        assert_eq!(hits.load(Ordering::Relaxed), 1, "cache hit must not hit upstream");

        // Invalid input and response packets are ignored without touching stats.
        assert!(process_query(&[0u8, 1, 2]).is_none());
        let answer_wire = resp.to_vec().unwrap();
        assert!(process_query(&answer_wire).is_none());

        // Check stats and log.
        let st = parse_json(&state::stats_json());
        assert_eq!(st["total"], 5);
        assert_eq!(st["blocked"], 3);
        assert_eq!(st["allowed"], 2);
        assert_eq!(st["errors"], 0);
        assert_eq!(st["cacheHits"], 1);
        assert_eq!(st["staleHits"], 0);

        let log = parse_json(&state::query_log_json(100));
        let arr = log.as_array().expect("log array");
        assert_eq!(arr.len(), 5);
        // Newest first: the cached allowed query is at index 0.
        assert_eq!(arr[0]["domain"], "ok.blocked.test");
        assert_eq!(arr[0]["type"], "A");
        assert_eq!(arr[0]["result"], "ok");
        assert_eq!(arr[0]["detail"], "cache");
        // The upstream answer carries the upstream URL as detail.
        assert_eq!(arr[1]["domain"], "ok.blocked.test");
        assert_eq!(arr[1]["detail"], up);
        // Blocked entries.
        assert_eq!(arr[2]["domain"], "blocked.test");
        assert_eq!(arr[2]["type"], "MX");
        assert_eq!(arr[2]["blocked"], true);
        assert_eq!(arr[2]["result"], "blocked");
        assert_eq!(arr[2]["detail"], "blocklist");

        // Upstream failure -> last-resort bootstrap fallback. Point bootstrap
        // at the live local server: the answer must be used with detail
        // "fallback <server>".
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        qos::set_qos(true, 2000, 0, 0, &addr.to_string(), false).expect("set bootstrap");
        upstream::set_upstreams(&format!("udp://{dead_addr}"), "fastest", 200, false, false)
            .expect("set dead upstream");
        let out = process_query(&query_wire("fallback.test.", RecordType::A, 0x6666))
            .expect("fallback response");
        let resp = response_of(&out);
        assert_eq!(resp.metadata.id, 0x6666);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        match &resp.answers[0].data {
            RData::A(a) => assert_eq!(a.0, Ipv4Addr::new(93, 184, 216, 34)),
            other => panic!("unexpected rdata {other:?}"),
        }
        let log = parse_json(&state::query_log_json(100));
        assert_eq!(log[0]["detail"], format!("fallback {addr}"));

        // When the fallback also fails -> SERVFAIL, error counter, not part of
        // avg latency.
        let dead_boot = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_boot_addr = dead_boot.local_addr().unwrap();
        qos::set_qos(true, 2000, 0, 0, &dead_boot_addr.to_string(), false)
            .expect("set dead bootstrap");
        let out = process_query(&query_wire("fail.test.", RecordType::A, 0x7777))
            .expect("servfail response");
        let resp = response_of(&out);
        assert_eq!(resp.metadata.id, 0x7777);
        assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);

        let st = parse_json(&state::stats_json());
        assert_eq!(st["total"], 7);
        assert_eq!(st["errors"], 1);
        assert_eq!(st["allowed"], 3);
        assert_eq!(st["blocked"], 3);

        drop(dead);
        drop(dead_boot);
        stop.store(true, Ordering::Relaxed);
        test_support::reset_all();
    }
}
