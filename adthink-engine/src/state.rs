// Adthink Engine: stats counters and query log.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

pub const MAX_LOG_ENTRIES: usize = 1000;

/// One row of the query log returned by `query_log_json`.
#[derive(Clone, Debug)]
struct LogEntry {
    time: i64,
    domain: String,
    qtype: String,
    blocked: bool,
    latency_ms: u64,
    result: &'static str,
    detail: String,
}

#[derive(Debug)]
struct Stats {
    total: u64,
    blocked: u64,
    allowed: u64,
    errors: u64,
    latency_count: u64,
    latency_sum: f64,
    cache_hits: u64,
    stale_hits: u64,
}

impl Stats {
    const fn new() -> Self {
        Stats {
            total: 0,
            blocked: 0,
            allowed: 0,
            errors: 0,
            latency_count: 0,
            latency_sum: 0.0,
            cache_hits: 0,
            stale_hits: 0,
        }
    }
}

static STATS: LazyLock<Mutex<Stats>> = LazyLock::new(|| Mutex::new(Stats::new()));
static LOG: LazyLock<Mutex<VecDeque<LogEntry>>> = LazyLock::new(|| Mutex::new(VecDeque::new()));

/// Milliseconds since the Unix epoch (0 if the clock is before the epoch).
pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis().min(i64::MAX as u128) as i64,
        Err(_) => 0,
    }
}

pub fn note_query() {
    let mut st = STATS.lock().unwrap_or_else(|e| e.into_inner());
    st.total += 1;
}

pub fn note_cache_hit(stale: bool) {
    let mut st = STATS.lock().unwrap_or_else(|e| e.into_inner());
    if stale {
        st.stale_hits += 1;
    }
    st.cache_hits += 1;
}

fn append_log(entry: LogEntry) {
    let mut log = LOG.lock().unwrap_or_else(|e| e.into_inner());
    if log.len() >= MAX_LOG_ENTRIES {
        // Drop the oldest half to amortize the copy (same as the Go engine).
        let keep = MAX_LOG_ENTRIES / 2;
        let drop_n = log.len() - keep;
        log.drain(..drop_n);
    }
    log.push_back(entry);
}

pub fn note_blocked(domain: &str, qtype: u16, latency_ms: u64, detail: &str) {
    let entry = LogEntry {
        time: now_ms(),
        domain: domain.to_string(),
        qtype: qtype_string(qtype),
        blocked: true,
        latency_ms,
        result: "blocked",
        detail: detail.to_string(),
    };
    {
        let mut st = STATS.lock().unwrap_or_else(|e| e.into_inner());
        st.blocked += 1;
    }
    append_log(entry);
}

pub fn note_allowed(domain: &str, qtype: u16, latency_ms: u64, detail: &str) {
    let entry = LogEntry {
        time: now_ms(),
        domain: domain.to_string(),
        qtype: qtype_string(qtype),
        blocked: false,
        latency_ms,
        result: "ok",
        detail: detail.to_string(),
    };
    {
        let mut st = STATS.lock().unwrap_or_else(|e| e.into_inner());
        st.allowed += 1;
        st.latency_count += 1;
        st.latency_sum += latency_ms as f64;
    }
    append_log(entry);
}

/// Failed queries count as errors and are excluded from the average latency.
pub fn note_error(domain: &str, qtype: u16, latency_ms: u64, detail: &str) {
    let entry = LogEntry {
        time: now_ms(),
        domain: domain.to_string(),
        qtype: qtype_string(qtype),
        blocked: false,
        latency_ms,
        result: "error",
        detail: detail.to_string(),
    };
    {
        let mut st = STATS.lock().unwrap_or_else(|e| e.into_inner());
        st.errors += 1;
    }
    append_log(entry);
}

/// JSON counters: {"total","blocked","allowed","errors","avgMs","cacheHits","staleHits"}.
pub fn stats_json() -> String {
    let (total, blocked, allowed, errors, cache_hits, stale_hits, avg_ms) = {
        let st = STATS.lock().unwrap_or_else(|e| e.into_inner());
        let avg = if st.latency_count > 0 {
            ((st.latency_sum / st.latency_count as f64) * 100.0).round() / 100.0
        } else {
            0.0
        };
        (
            st.total,
            st.blocked,
            st.allowed,
            st.errors,
            st.cache_hits,
            st.stale_hits,
            avg,
        )
    };
    let out = json!({
        "total": total,
        "blocked": blocked,
        "allowed": allowed,
        "errors": errors,
        "avgMs": avg_ms,
        "cacheHits": cache_hits,
        "staleHits": stale_hits,
    });
    serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string())
}

/// JSON array of the last `limit` entries, newest first. A zero limit means 100.
pub fn query_log_json(limit: usize) -> String {
    let limit = if limit == 0 { 100 } else { limit };
    let entries: Vec<Value> = {
        let log = LOG.lock().unwrap_or_else(|e| e.into_inner());
        log.iter()
            .rev()
            .take(limit)
            .map(|e| {
                json!({
                    "time": e.time,
                    "domain": e.domain,
                    "type": e.qtype,
                    "blocked": e.blocked,
                    "latencyMs": e.latency_ms,
                    "result": e.result,
                    "detail": e.detail,
                })
            })
            .collect()
    };
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_string())
}

/// Clears the query log. Counters are not reset.
pub fn clear_query_log() {
    let mut log = LOG.lock().unwrap_or_else(|e| e.into_inner());
    log.clear();
}

/// DNS query type name (A, AAAA, HTTPS, ...); unknown types use the number.
pub fn qtype_string(qtype: u16) -> String {
    let name = match qtype {
        0 => "",
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        39 => "DNAME",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        64 => "SVCB",
        65 => "HTTPS",
        252 => "AXFR",
        255 => "ANY",
        257 => "CAA",
        _ => return qtype.to_string(),
    };
    name.to_string()
}

/// Resets counters and log (used by tests).
pub fn reset_state_for_test() {
    let mut st = STATS.lock().unwrap_or_else(|e| e.into_inner());
    *st = Stats::new();
    let mut log = LOG.lock().unwrap_or_else(|e| e.into_inner());
    log.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_of(s: &str) -> Value {
        serde_json::from_str(s).expect("valid json")
    }

    #[test]
    fn stats_and_log_semantics() {
        let _guard = crate::test_support::lock();
        reset_state_for_test();

        for _ in 0..5 {
            note_query();
        }
        note_blocked("ads.test", 1, 0, "blocklist");
        note_allowed("example.com", 1, 10, "cache");
        note_cache_hit(false);
        note_allowed("example.org", 28, 20, "udp://1.1.1.1:53");
        note_error("fail.test", 1, 50, "timeout");
        note_cache_hit(true);

        let st = json_of(&stats_json());
        assert_eq!(st["total"], 5);
        assert_eq!(st["blocked"], 1);
        assert_eq!(st["allowed"], 2);
        assert_eq!(st["errors"], 1);
        assert_eq!(st["avgMs"], 15.0);
        assert_eq!(st["cacheHits"], 2);
        assert_eq!(st["staleHits"], 1);

        let log = json_of(&query_log_json(100));
        let arr = log.as_array().expect("array");
        assert_eq!(arr.len(), 4);
        // Newest first.
        assert_eq!(arr[0]["domain"], "fail.test");
        assert_eq!(arr[0]["type"], "A");
        assert_eq!(arr[0]["result"], "error");
        assert_eq!(arr[0]["blocked"], false);
        assert_eq!(arr[0]["latencyMs"], 50);
        assert_eq!(arr[0]["detail"], "timeout");
        assert!(arr[0]["time"].as_i64().unwrap() > 0);

        assert_eq!(arr[1]["domain"], "example.org");
        assert_eq!(arr[1]["type"], "AAAA");
        assert_eq!(arr[1]["result"], "ok");
        assert_eq!(arr[1]["detail"], "udp://1.1.1.1:53");

        assert_eq!(arr[3]["domain"], "ads.test");
        assert_eq!(arr[3]["blocked"], true);
        assert_eq!(arr[3]["result"], "blocked");
        assert_eq!(arr[3]["detail"], "blocklist");

        // Limit keeps the newest entries only.
        let limited = json_of(&query_log_json(2));
        let arr = limited.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["domain"], "fail.test");
        assert_eq!(arr[1]["domain"], "example.org");

        // Zero limit means default 100 (still returns all 4 stored entries).
        let defaulted = json_of(&query_log_json(0));
        assert_eq!(defaulted.as_array().unwrap().len(), 4);

        clear_query_log();
        let empty = json_of(&query_log_json(100));
        assert_eq!(empty.as_array().unwrap().len(), 0);
        // Counters are not reset by clear_query_log.
        assert_eq!(json_of(&stats_json())["total"], 5);

        reset_state_for_test();
        let st = json_of(&stats_json());
        assert_eq!(st["total"], 0);
        assert_eq!(st["avgMs"], 0.0);
    }

    #[test]
    fn log_is_bounded() {
        let _guard = crate::test_support::lock();
        reset_state_for_test();
        for i in 0..1005 {
            note_blocked(&format!("d{i}.test"), 1, 0, "blocklist");
        }
        let log = LOG.lock().unwrap();
        assert!(log.len() <= MAX_LOG_ENTRIES);
        assert_eq!(log.back().unwrap().domain, "d1004.test");
        assert_eq!(log.front().unwrap().domain, "d500.test");
        drop(log);
        reset_state_for_test();
    }

    #[test]
    fn qtype_names() {
        assert_eq!(qtype_string(0), "");
        assert_eq!(qtype_string(1), "A");
        assert_eq!(qtype_string(28), "AAAA");
        assert_eq!(qtype_string(65), "HTTPS");
        assert_eq!(qtype_string(999), "999");
    }
}
