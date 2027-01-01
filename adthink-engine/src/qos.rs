// Adthink Engine: QoS controls (DNS answer cache, TTL limits, custom bootstrap).

use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};

use crate::cache::QueryCache;

pub const DEFAULT_CACHE_ENTRIES: u64 = 2000;
pub const MAX_CACHE_ENTRIES: u64 = 50000;
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;

pub const DEFAULT_BOOTSTRAP: [&str; 3] = ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"];

/// Snapshot of the QoS settings.
#[derive(Clone, Debug, PartialEq)]
pub struct QosSnapshot {
    pub cache_enabled: bool,
    pub cache_entries: u64,
    pub min_ttl: u32,
    pub max_ttl: u32,
    pub stale_on_error: bool,
    pub bootstrap: Vec<String>,
}

pub type QosSettings = QosSnapshot;

pub struct QosState {
    pub settings: QosSnapshot,
    pub cache: QueryCache,
}

impl QosState {
    fn new(settings: QosSnapshot) -> Self {
        let cap = if settings.cache_enabled && settings.cache_entries > 0 {
            settings.cache_entries.min(usize::MAX as u64) as usize
        } else {
            0
        };
        QosState {
            settings,
            cache: QueryCache::new(cap),
        }
    }
}

fn default_snapshot() -> QosSnapshot {
    QosSnapshot {
        cache_enabled: true,
        cache_entries: DEFAULT_CACHE_ENTRIES,
        min_ttl: 0,
        max_ttl: 0,
        stale_on_error: false,
        bootstrap: DEFAULT_BOOTSTRAP.iter().map(|s| s.to_string()).collect(),
    }
}

static CURRENT: LazyLock<RwLock<Arc<QosState>>> =
    LazyLock::new(|| RwLock::new(Arc::new(QosState::new(default_snapshot()))));

/// Current QoS state (settings + bound cache).
pub fn state() -> Arc<QosState> {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Snapshot of the current QoS settings.
pub fn qos() -> QosSnapshot {
    state().settings.clone()
}

/// Bootstrap servers ("ip:port") used to resolve upstream host names.
pub fn bootstrap_addrs() -> Vec<String> {
    state().settings.bootstrap.clone()
}

fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| matches!(c, ',' | ';' | '\n' | '\r' | '\t' | ' '))
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .collect()
}

/// Parses one bootstrap entry ("ip" or "ip:port" or "[v6]:port").
fn parse_bootstrap_entry(f: &str) -> Result<String, String> {
    let invalid_server = || format!("adthink: invalid bootstrap server {f:?} (use an IP address)");
    let invalid_port = || format!("adthink: invalid bootstrap port in {f:?}");

    let colon_count = f.matches(':').count();
    let (host, port): (&str, &str) = if let Some(rest) = f.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(invalid_server());
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            (host, "53")
        } else if let Some(port) = after.strip_prefix(':') {
            if port.is_empty() {
                return Err(invalid_port());
            }
            (host, port)
        } else {
            return Err(invalid_server());
        }
    } else if colon_count == 0 {
        (f, "53")
    } else if colon_count == 1 {
        let (host, port) = f.split_once(':').expect("one colon");
        if port.is_empty() {
            return Err(invalid_port());
        }
        (host, port)
    } else {
        // Bare IPv6 literal without brackets.
        (f, "53")
    };

    let ip: IpAddr = host.parse().map_err(|_| invalid_server())?;
    if port.parse::<u16>().is_err() {
        return Err(invalid_port());
    }
    let host_str = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{}]", v6),
    };
    Ok(format!("{host_str}:{port}"))
}

/// Parses a comma/space separated bootstrap server list. Empty input returns
/// an empty list (the caller keeps the defaults).
pub fn parse_bootstrap_servers(csv: &str) -> Result<Vec<String>, String> {
    let fields = split_list(csv);
    if fields.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(fields.len());
    for f in &fields {
        out.push(parse_bootstrap_entry(f)?);
    }
    Ok(out)
}

/// Updates the QoS settings.
///
/// `cache_entries` 0 keeps the default (2000); values above 50000 are clamped.
/// `min_ttl_sec`/`max_ttl_sec` clamp answer TTLs (0 means no limit) and are
/// clamped to 7 days. A non-zero max below min is rejected.
///
/// `bootstrap_csv` is a comma separated list of plain-DNS bootstrap resolvers
/// (IP or IP:port). An empty value uses the built-in servers.
///
/// This clears the cache (a new cache is installed).
pub fn set_qos(
    cache_enabled: bool,
    cache_entries: u64,
    min_ttl_sec: u64,
    max_ttl_sec: u64,
    bootstrap_csv: &str,
    stale_on_error: bool,
) -> Result<(), String> {
    let entries = if cache_entries > 0 {
        cache_entries.min(MAX_CACHE_ENTRIES)
    } else {
        DEFAULT_CACHE_ENTRIES
    };
    let min_ttl = min_ttl_sec.min(MAX_TTL_SECS);
    let max_ttl = max_ttl_sec.min(MAX_TTL_SECS);
    if max_ttl > 0 && min_ttl > max_ttl {
        return Err(format!(
            "adthink: min TTL {min_ttl}s is larger than max TTL {max_ttl}s"
        ));
    }
    let servers = parse_bootstrap_servers(bootstrap_csv)?;
    let bootstrap = if servers.is_empty() {
        DEFAULT_BOOTSTRAP.iter().map(|s| s.to_string()).collect()
    } else {
        servers
    };
    let snapshot = QosSnapshot {
        cache_enabled,
        cache_entries: entries,
        min_ttl: min_ttl as u32,
        max_ttl: max_ttl as u32,
        stale_on_error,
        bootstrap,
    };
    let next = Arc::new(QosState::new(snapshot));
    let mut guard = CURRENT.write().unwrap_or_else(|e| e.into_inner());
    *guard = next;
    Ok(())
}

// Re-exports so callers can use either `qos::cache_get` or `cache::get`.
pub use crate::cache::{
    clamp_ttls, get as cache_get, get_stale as cache_get_stale, put as cache_put,
};

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;

    fn answer_pair(name: &str, ttl: u32) -> (Message, Message) {
        let mut req = Message::query();
        req.metadata.id = 1;
        req.metadata.message_type = MessageType::Query;
        req.metadata.op_code = OpCode::Query;
        let qname = Name::from_ascii(name).unwrap();
        req.add_query(Query::query(qname, RecordType::A));
        let mut resp = Message::response(1, OpCode::Query);
        resp.queries = req.queries.clone();
        resp.add_answer(Record::from_rdata(
            req.queries[0].name().clone(),
            ttl,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        (req, resp)
    }

    #[test]
    fn validation_and_cache_toggle() {
        let _guard = crate::test_support::lock();
        let _ = set_qos(true, 2000, 0, 0, "", false);

        assert!(set_qos(true, 50, 60, 30, "", false).is_err());
        assert!(set_qos(true, 50, 0, 0, "not-an-ip", false).is_err());
        assert!(set_qos(true, 50, 0, 0, "1.1.1.1:notaport", false).is_err());
        assert_eq!(qos().min_ttl, 0, "failed call must not change settings");

        set_qos(true, 50, 10, 300, "9.9.9.9, 1.0.0.1:5353", true).expect("valid qos");
        let q = qos();
        assert!(q.cache_enabled);
        assert!(q.stale_on_error);
        assert_eq!(q.cache_entries, 50);
        assert_eq!(q.min_ttl, 10);
        assert_eq!(q.max_ttl, 300);
        assert_eq!(q.bootstrap, vec!["9.9.9.9:53", "1.0.0.1:5353"]);
        assert_eq!(bootstrap_addrs(), q.bootstrap);

        // IPv6 bootstrap entries are supported with or without brackets/port.
        set_qos(true, 10, 0, 0, "2606:4700:4700::1111, [2001:4860:4860::8888]:53", false)
            .expect("v6 bootstrap");
        assert_eq!(
            bootstrap_addrs(),
            vec!["[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"]
        );

        // Cache off: nothing is stored, defaults restored for empty bootstrap.
        set_qos(false, 50, 0, 0, "", false).unwrap();
        let req_resp = answer_pair("nocache.example.", 300);
        cache_put(&req_resp.0, &req_resp.1);
        assert!(cache_get(&req_resp.0).is_none());
        assert_eq!(bootstrap_addrs().len(), 3);
        assert_eq!(bootstrap_addrs()[0], "1.1.1.1:53");

        // Entries clamp and defaults.
        set_qos(true, 999999, 0, 0, "", false).unwrap();
        assert_eq!(qos().cache_entries, MAX_CACHE_ENTRIES);
        set_qos(true, 0, 0, 0, "", false).unwrap();
        assert_eq!(qos().cache_entries, DEFAULT_CACHE_ENTRIES);
        let _ = set_qos(true, 2000, 0, 0, "", false);
    }
}
