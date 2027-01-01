// Adthink Engine: in-memory DNS answer cache.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;

/// Expired answers can be served as stale answers for at most 24 hours.
pub const STALE_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// TTL given to stale answers so clients retry soon.
pub const STALE_TTL: u32 = 30;

/// Fresh cached answer. (`stale` is always false; use `get_stale` for stale.)
#[derive(Clone, Debug)]
pub struct CachedAnswer {
    pub msg: Message,
    pub stale: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Clone)]
struct CacheItem {
    msg: Message,
    stored: SystemTime,
    expires: SystemTime,
}

pub struct QueryCache {
    max: usize,
    items: Mutex<HashMap<CacheKey, CacheItem>>,
}

fn cache_key_for(req: &Message) -> Option<CacheKey> {
    if req.queries.len() != 1 {
        return None;
    }
    let q = &req.queries[0];
    let name = q.name().to_ascii().to_lowercase();
    if name.is_empty() {
        return None;
    }
    Some(CacheKey {
        name,
        qtype: u16::from(q.query_type()),
        qclass: u16::from(q.query_class()),
    })
}

fn min_answer_ttl(msg: &Message) -> Option<u32> {
    let mut min: Option<u32> = None;
    for rr in &msg.answers {
        if rr.record_type() == RecordType::OPT {
            continue;
        }
        min = Some(match min {
            Some(cur) => cur.min(rr.ttl),
            None => rr.ttl,
        });
    }
    min
}

fn adjust_ttls(msg: &mut Message, f: impl Fn(u32) -> u32) {
    for section in [
        &mut msg.answers,
        &mut msg.authorities,
        &mut msg.additionals,
    ] {
        for rr in section.iter_mut() {
            if rr.record_type() == RecordType::OPT {
                continue;
            }
            rr.ttl = f(rr.ttl);
        }
    }
}

impl QueryCache {
    pub fn new(max: usize) -> Self {
        QueryCache {
            max,
            items: Mutex::new(HashMap::new()),
        }
    }

    pub fn len(&self) -> usize {
        self.items.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a copy of a fresh cached answer with TTLs reduced by the time
    /// the answer has been in the cache. The reply ID is set to the request ID.
    pub fn get(&self, req: &Message) -> Option<Message> {
        if self.max == 0 {
            return None;
        }
        let key = cache_key_for(req)?;
        let now = SystemTime::now();
        let item = {
            let items = self.items.lock().unwrap_or_else(|e| e.into_inner());
            match items.get(&key) {
                Some(it) if now < it.expires => Some(it.clone()),
                _ => None,
            }
        }?;
        let mut msg = item.msg;
        let elapsed = now
            .duration_since(item.stored)
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or(0);
        adjust_ttls(&mut msg, |ttl| ttl.saturating_sub(elapsed));
        msg.metadata.id = req.metadata.id;
        Some(msg)
    }

    /// Returns an expired cached answer if it is no older than STALE_WINDOW.
    /// The answer gets a short TTL so clients retry soon.
    pub fn get_stale(&self, req: &Message) -> Option<Message> {
        if self.max == 0 {
            return None;
        }
        let key = cache_key_for(req)?;
        let now = SystemTime::now();
        let item = {
            let items = self.items.lock().unwrap_or_else(|e| e.into_inner());
            items.get(&key).cloned()
        }?;
        if now < item.expires {
            // Not stale: a normal get() covers this.
            return None;
        }
        let stale_until = item.stored + STALE_WINDOW;
        if now > stale_until {
            return None;
        }
        let mut msg = item.msg;
        adjust_ttls(&mut msg, |_| STALE_TTL);
        msg.metadata.id = req.metadata.id;
        Some(msg)
    }

    /// Stores a successful answer. Negative, truncated and empty answers are
    /// not cached. The cache lifetime is the smallest answer TTL.
    pub fn put(&self, req: &Message, resp: &Message) {
        if self.max == 0 {
            return;
        }
        if resp.metadata.response_code != ResponseCode::NoError || resp.metadata.truncation {
            return;
        }
        if resp.answers.is_empty() {
            return;
        }
        let Some(key) = cache_key_for(req) else {
            return;
        };
        let Some(ttl) = min_answer_ttl(resp) else {
            return;
        };
        if ttl == 0 {
            return;
        }
        let mut cp = resp.clone();
        cp.metadata.id = req.metadata.id;
        let now = SystemTime::now();
        let expires = now + Duration::from_secs(ttl as u64);
        let item = CacheItem {
            msg: cp,
            stored: now,
            expires,
        };
        let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if !items.contains_key(&key) && items.len() >= self.max {
            evict_locked(&mut items, now, self.max);
        }
        items.insert(key, item);
    }

    #[cfg(test)]
    pub(crate) fn put_at(
        &self,
        req: &Message,
        resp: &Message,
        stored: SystemTime,
        expires: SystemTime,
    ) {
        let key = cache_key_for(req).expect("valid key");
        let mut items = self.items.lock().unwrap();
        items.insert(
            key,
            CacheItem {
                msg: resp.clone(),
                stored,
                expires,
            },
        );
    }
}

fn evict_locked(items: &mut HashMap<CacheKey, CacheItem>, now: SystemTime, max: usize) {
    // Drop entries that are too old to serve even as stale answers.
    items.retain(|_, it| now <= it.stored + STALE_WINDOW);
    // Then drop expired entries (they can no longer be fresh hits).
    items.retain(|_, it| now < it.expires);
    if items.len() < max {
        return;
    }
    // Still full: drop the entry that expires first (and for ties, the oldest).
    let victim = items
        .iter()
        .min_by(|a, b| {
            a.1.expires
                .cmp(&b.1.expires)
                .then_with(|| a.1.stored.cmp(&b.1.stored))
        })
        .map(|(k, _)| k.clone());
    if let Some(k) = victim {
        items.remove(&k);
    }
}

/// Clamps TTL values in all sections of a DNS message when a limit is set.
/// OPT pseudo-records are skipped (their TTL field is not a TTL).
pub fn clamp_ttls(msg: &mut Message, min_ttl: u32, max_ttl: u32) {
    if min_ttl == 0 && max_ttl == 0 {
        return;
    }
    adjust_ttls(msg, |mut ttl| {
        if min_ttl > 0 && ttl < min_ttl {
            ttl = min_ttl;
        }
        if max_ttl > 0 && ttl > max_ttl {
            ttl = max_ttl;
        }
        ttl
    });
}

// ---------------------------------------------------------------------------
// Global cache bound to the current QoS state
// ---------------------------------------------------------------------------

/// Returns a fresh cached answer for `req` from the active cache.
pub fn get(req: &Message) -> Option<CachedAnswer> {
    let state = crate::qos::state();
    state
        .cache
        .get(req)
        .map(|msg| CachedAnswer { msg, stale: false })
}

/// Returns an expired cached answer for `req` from the active cache.
pub fn get_stale(req: &Message) -> Option<Message> {
    let state = crate::qos::state();
    state.cache.get_stale(req)
}

/// Stores an answer in the active cache.
pub fn put(req: &Message, resp: &Message) {
    let state = crate::qos::state();
    state.cache.put(req, resp);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::rdata::NS;
    use hickory_proto::rr::{Name, RData, Record};
    use std::net::Ipv4Addr;

    fn make_query(name: &str, id: u16) -> Message {
        let mut req = Message::query();
        req.metadata.id = id;
        req.metadata.message_type = MessageType::Query;
        req.metadata.op_code = OpCode::Query;
        req.metadata.recursion_desired = true;
        let qname = Name::from_ascii(name).unwrap();
        req.add_query(Query::query(qname, RecordType::A));
        req
    }

    fn make_answer(req: &Message, ttl: u32) -> Message {
        let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
        resp.metadata.recursion_available = true;
        resp.queries = req.queries.clone();
        let q = &req.queries[0];
        resp.add_answer(Record::from_rdata(
            q.name().clone(),
            ttl,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        resp
    }

    #[test]
    fn cache_hit_and_ttl() {
        let c = QueryCache::new(10);
        let req = make_query("Example.COM.", 1);
        let resp = make_answer(&req, 120);
        c.put(&req, &resp);

        let req2 = make_query("example.com.", 4242);
        let got = c.get(&req2).expect("expected cache hit");
        assert_eq!(got.metadata.id, 4242);
        assert_eq!(got.answers.len(), 1);
        assert!(got.answers[0].ttl <= 120);

        // Cache must not hand out the stored message itself.
        let mut mutated = got.clone();
        mutated.answers[0].ttl = 1;
        let again = c.get(&req2).expect("second hit");
        assert_eq!(again.answers[0].ttl, 120);
    }

    #[test]
    fn cache_skips_negative_zero_and_truncated() {
        let c = QueryCache::new(10);
        let req = make_query("zero.example.", 1);
        let resp = make_answer(&req, 0);
        c.put(&req, &resp);
        assert!(c.get(&req).is_none());

        let req_nx = make_query("nx.example.", 2);
        let mut nx = make_answer(&req_nx, 60);
        nx.metadata.response_code = ResponseCode::NXDomain;
        c.put(&req_nx, &nx);
        assert!(c.get(&req_nx).is_none());

        let req_tc = make_query("tc.example.", 3);
        let mut tc = make_answer(&req_tc, 60);
        tc.metadata.truncation = true;
        c.put(&req_tc, &tc);
        assert!(c.get(&req_tc).is_none());

        let req_empty = make_query("empty.example.", 4);
        let mut empty = make_answer(&req_empty, 60);
        empty.answers.clear();
        c.put(&req_empty, &empty);
        assert!(c.get(&req_empty).is_none());

        assert_eq!(c.len(), 0);
    }

    #[test]
    fn cache_eviction() {
        let c = QueryCache::new(2);
        for (i, name) in ["a.example.", "b.example.", "c.example."].iter().enumerate() {
            let req = make_query(name, i as u16);
            let resp = make_answer(&req, 300);
            c.put(&req, &resp);
        }
        assert!(c.len() <= 2);
        let last = make_query("c.example.", 9);
        assert!(c.get(&last).is_some());
    }

    #[test]
    fn stale_answers_and_window() {
        let c = QueryCache::new(10);
        let req = make_query("stale.example.", 7);
        let resp = make_answer(&req, 60);
        let now = SystemTime::now();

        // Fresh entry is not stale.
        c.put_at(&req, &resp, now - Duration::from_secs(10), now + Duration::from_secs(50));
        assert!(c.get_stale(&req).is_none());
        assert!(c.get(&req).is_some());

        // Expired 10 seconds ago: served with the short stale TTL.
        c.put_at(&req, &resp, now - Duration::from_secs(3600), now - Duration::from_secs(10));
        assert!(c.get(&req).is_none());
        let stale = c.get_stale(&req).expect("stale answer");
        assert_eq!(stale.metadata.id, 7);
        assert_eq!(stale.answers[0].ttl, STALE_TTL);

        // Older than the 24h stale window: not served.
        c.put_at(
            &req,
            &resp,
            now - Duration::from_secs(25 * 3600),
            now - Duration::from_secs(24 * 3600 + 60),
        );
        assert!(c.get_stale(&req).is_none());
    }

    #[test]
    fn clamp_ttls_works() {
        let req = make_query("clamp.example.", 1);
        let mut resp = make_answer(&req, 5);
        let ns = Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            100000,
            RData::NS(NS(Name::from_ascii("ns.example.").unwrap())),
        );
        resp.authorities.push(ns);
        clamp_ttls(&mut resp, 30, 3600);
        assert_eq!(resp.answers[0].ttl, 30);
        assert_eq!(resp.authorities[0].ttl, 3600);
    }
}
