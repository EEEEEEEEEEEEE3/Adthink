//! DNS wire helpers shared by the engine: parsing, synthetic block/error
//! answers and MTU truncation. Mirrors the old Go engine's `blockResponse`,
//! `SetRcode(ServFail)` and TUN-side truncation behavior.

use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

/// Parse a DNS wire message. Returns `None` for malformed input. The caller
/// must reject responses (`metadata.message_type == MessageType::Response`).
pub fn parse_query(wire: &[u8]) -> Option<Message> {
    Message::from_vec(wire).ok()
}

/// Normalize a domain name: lowercase ASCII and strip one trailing dot.
pub fn normalize_name(name: &str) -> String {
    let mut s = name.trim();
    if let Some(stripped) = s.strip_suffix('.') {
        s = stripped;
    }
    s.to_ascii_lowercase()
}

/// Copy the request metadata and question(s) like Go's `dns.Msg.SetReply`.
fn reply_base(req: &Message) -> Message {
    let mut resp = Message::new(
        req.metadata.id,
        MessageType::Response,
        req.metadata.op_code,
    );
    resp.metadata.op_code = req.metadata.op_code;
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.checking_disabled = req.metadata.checking_disabled;
    resp.queries = req.queries.clone();
    resp
}

/// Synthetic answer for a blocked domain:
/// A -> 0.0.0.0, AAAA -> ::, anything else -> NXDOMAIN.
/// A request with no question gets FORMERR (same as the Go engine).
pub fn block_response(req: &Message) -> Option<Vec<u8>> {
    let mut resp = reply_base(req);
    resp.metadata.recursion_available = true;
    if req.queries.is_empty() {
        resp.metadata.response_code = ResponseCode::FormErr;
        return resp.to_vec().ok();
    }
    let q: &Query = &req.queries[0];
    match q.query_type() {
        RecordType::A => {
            let mut rec = Record::from_rdata(
                q.name().clone(),
                60,
                RData::A(A(Ipv4Addr::UNSPECIFIED)),
            );
            rec.dns_class = DNSClass::IN;
            resp.answers.push(rec);
        }
        RecordType::AAAA => {
            let mut rec = Record::from_rdata(
                q.name().clone(),
                60,
                RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
            );
            rec.dns_class = DNSClass::IN;
            resp.answers.push(rec);
        }
        _ => {
            resp.metadata.response_code = ResponseCode::NXDomain;
        }
    }
    resp.to_vec().ok()
}

/// SERVFAIL answer that echoes the request id and question(s).
pub fn error_response(req: &Message) -> Option<Vec<u8>> {
    let mut resp = reply_base(req);
    resp.metadata.response_code = ResponseCode::ServFail;
    resp.to_vec().ok()
}

/// Fit a DNS wire reply into `mtu` bytes.
///
/// If the message already fits it is returned unchanged. Otherwise the TC bit
/// is set and the answer section is removed (the authority/additional sections
/// are dropped too if the result is still too large). Returns an empty vector
/// when even the truncated header + question does not fit; callers must then
/// not send anything.
pub fn truncate_to_mtu(wire: &[u8], mtu: usize) -> Vec<u8> {
    if wire.len() <= mtu {
        return wire.to_vec();
    }
    let Ok(mut msg) = Message::from_vec(wire) else {
        return Vec::new();
    };
    msg.metadata.truncation = true;
    msg.answers.clear();
    if let Ok(out) = msg.to_vec() {
        if out.len() <= mtu {
            return out;
        }
    }
    msg.authorities.clear();
    msg.additionals.clear();
    msg.edns = None;
    match msg.to_vec() {
        Ok(out) if out.len() <= mtu => out,
        _ => Vec::new(),
    }
}

/// Build a freshly randomized query message (used by bootstrap and DNSCrypt
/// certificate lookups).
pub fn make_query(name: &str, qtype: RecordType) -> Option<Message> {
    let fqdn = format!("{}.", normalize_name(name));
    let name = Name::from_ascii(fqdn).ok()?;
    let mut msg = Message::new(
        rand::random::<u16>(),
        MessageType::Query,
        OpCode::Query,
    );
    msg.metadata.recursion_desired = true;
    msg.queries.push(Query::query(name, qtype));
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: RecordType) -> Vec<u8> {
        let fqdn = format!("{name}.");
        let mut msg = Message::new(0x1234, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.queries
            .push(Query::query(Name::from_ascii(fqdn).unwrap(), qtype));
        msg.to_vec().unwrap()
    }

    #[test]
    fn normalize_names() {
        assert_eq!(normalize_name("Example.COM."), "example.com");
        assert_eq!(normalize_name(" example.com "), "example.com");
        assert_eq!(normalize_name("a.b.c"), "a.b.c");
    }

    #[test]
    fn parse_valid_and_invalid() {
        let wire = query("example.com", RecordType::A);
        let msg = parse_query(&wire).unwrap();
        assert_eq!(msg.metadata.id, 0x1234);
        assert_eq!(msg.queries.len(), 1);
        assert!(parse_query(&[0u8, 1, 2]).is_none());
        assert!(parse_query(&[]).is_none());
    }

    #[test]
    fn block_a_returns_zero_address() {
        let wire = query("ads.example.com", RecordType::A);
        let req = parse_query(&wire).unwrap();
        let out = block_response(&req).unwrap();
        let resp = Message::from_vec(&out).unwrap();
        assert_eq!(resp.metadata.id, 0x1234);
        assert_eq!(resp.metadata.message_type, MessageType::Response);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.recursion_available);
        assert!(resp.metadata.recursion_desired);
        assert_eq!(resp.queries.len(), 1);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].ttl, 60);
        assert_eq!(resp.answers[0].dns_class, DNSClass::IN);
        match &resp.answers[0].data {
            RData::A(a) => assert_eq!(a.0, Ipv4Addr::UNSPECIFIED),
            other => panic!("unexpected rdata {other:?}"),
        }
    }

    #[test]
    fn block_aaaa_returns_unspecified_v6() {
        let wire = query("ads.example.com", RecordType::AAAA);
        let req = parse_query(&wire).unwrap();
        let out = block_response(&req).unwrap();
        let resp = Message::from_vec(&out).unwrap();
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            RData::AAAA(a) => assert_eq!(a.0, Ipv6Addr::UNSPECIFIED),
            other => panic!("unexpected rdata {other:?}"),
        }
    }

    #[test]
    fn block_other_types_returns_nxdomain() {
        for qtype in [RecordType::HTTPS, RecordType::TXT, RecordType::MX] {
            let wire = query("ads.example.com", qtype);
            let req = parse_query(&wire).unwrap();
            let out = block_response(&req).unwrap();
            let resp = Message::from_vec(&out).unwrap();
            assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
            assert!(resp.answers.is_empty());
            assert_eq!(resp.queries.len(), 1);
        }
    }

    #[test]
    fn block_without_question_is_formerr() {
        let mut req = Message::new(7, MessageType::Query, OpCode::Query);
        req.queries.clear();
        let out = block_response(&req).unwrap();
        let resp = Message::from_vec(&out).unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::FormErr);
        assert!(resp.answers.is_empty());
    }

    #[test]
    fn error_response_is_servfail() {
        let wire = query("example.com", RecordType::A);
        let req = parse_query(&wire).unwrap();
        let out = error_response(&req).unwrap();
        let resp = Message::from_vec(&out).unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(resp.metadata.id, 0x1234);
        assert_eq!(resp.queries.len(), 1);
        assert!(resp.answers.is_empty());
    }

    #[test]
    fn truncate_keeps_small_messages() {
        let wire = query("example.com", RecordType::A);
        assert_eq!(truncate_to_mtu(&wire, 512), wire);
    }

    #[test]
    fn truncate_sets_tc_and_drops_answers() {
        let wire = query("example.com", RecordType::TXT);
        let req = parse_query(&wire).unwrap();
        let mut resp = reply_base(&req);
        for i in 0..20 {
            resp.answers.push(Record::from_rdata(
                req.queries[0].name().clone(),
                60,
                RData::TXT(
                    hickory_proto::rr::rdata::TXT::try_new(
                        std::iter::once(format!("record-{i}-padding-padding-padding-padding")
                            .into_bytes()),
                    )
                    .unwrap(),
                ),
            ));
        }
        let big = resp.to_vec().unwrap();
        assert!(big.len() > 200);
        let out = truncate_to_mtu(&big, 200);
        assert!(out.len() <= 200);
        let parsed = Message::from_vec(&out).unwrap();
        assert!(parsed.metadata.truncation);
        assert!(parsed.answers.is_empty());
        assert_eq!(parsed.queries.len(), 1);
        assert_eq!(parsed.metadata.id, 0x1234);
    }

    #[test]
    fn truncate_returns_empty_when_impossible() {
        let wire = query("example.com", RecordType::A);
        assert!(truncate_to_mtu(&wire, 4).is_empty());
    }
}
