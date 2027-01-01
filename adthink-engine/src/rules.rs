// Adthink Engine: block/allow rule parsing and matching.
//
// Rules are line based and accept:
//   - plain domains:       example.com
//   - hosts-file lines:    0.0.0.0 example.com  /  ::1 example.com
//   - wildcard subdomains: *.example.com
//   - comments:            # or ! at line start, or trailing # comment
//
// A plain domain blocks the domain itself and all of its subdomains
// (example.com also blocks ads.example.com). A wildcard (*.example.com)
// blocks only subdomains. Allow rules override block rules.
//
// Rules are stored as 64-bit hashes (FNV-1a) in hash sets instead of full
// domain strings, exactly like the Go engine.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};

const IGNORED_RULE_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
];

/// Lowercases a queried DNS name and removes the trailing dot.
pub fn normalize_domain(name: &str) -> String {
    let d = name.trim().to_lowercase();
    d.strip_suffix('.').unwrap_or(&d).to_string()
}

/// Parses one rule token: (domain, is_wildcard, usable).
fn normalize_rule_domain(raw: &str) -> Option<(String, bool)> {
    let mut d = raw.trim().to_lowercase();
    d = d.trim_matches(|c| c == '"' || c == '\'').to_string();
    if d.is_empty() {
        return None;
    }
    let mut wildcard = false;
    if let Some(rest) = d.strip_prefix("*.") {
        wildcard = true;
        d = rest.to_string();
    }
    let trimmed = d.trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let forbidden = ['*', '/', '\\', ':', '?', '#', '[', ']', '@', ' ', '\t'];
    if trimmed.chars().any(|c| forbidden.contains(&c)) {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    if IGNORED_RULE_HOSTS.contains(&trimmed) {
        return None;
    }
    // Single-label host names are too broad (and usually hosts boilerplate).
    if !trimmed.contains('.') {
        return None;
    }
    for c in trimmed.chars() {
        if c == '.' || c == '-' || c == '_' {
            continue;
        }
        if !c.is_alphabetic() && !c.is_numeric() {
            return None;
        }
    }
    Some((trimmed.to_string(), wildcard))
}

/// FNV-1a 64-bit over the normalized domain bytes.
fn rule_hash(d: &str) -> u64 {
    const OFFSET64: u64 = 14695981039346656037;
    const PRIME64: u64 = 1099511628211;
    let mut h: u64 = OFFSET64;
    for b in d.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(PRIME64);
    }
    h
}

fn parse_rule_text(text: &str) -> (HashSet<u64>, HashSet<u64>) {
    let mut exact = HashSet::new();
    let mut wild = HashSet::new();
    for raw_line in text.split('\n') {
        let mut line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with('[')
        {
            continue;
        }
        if let Some(i) = line.find('#') {
            line = line[..i].trim();
        }
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let first = fields[0];
        let first_ip_candidate = first.trim_matches(|c| c == '[' || c == ']');
        let cands: &[&str] = if first_ip_candidate.parse::<IpAddr>().is_ok() {
            // Hosts-file line: every following token is a hostname.
            if fields.len() < 2 {
                continue;
            }
            &fields[1..]
        } else if first.contains("://") {
            // URLs are not domain rules; ignore them.
            continue;
        } else {
            &fields[..1]
        };
        for c in cands {
            if let Some((d, w)) = normalize_rule_domain(c) {
                if w {
                    wild.insert(rule_hash(&d));
                } else {
                    exact.insert(rule_hash(&d));
                }
            }
        }
    }
    (exact, wild)
}

/// Immutable snapshot of the active block and allow rules (stored as hashes).
#[derive(Default)]
struct RuleSet {
    block: HashSet<u64>,
    block_wild: HashSet<u64>,
    allow: HashSet<u64>,
    allow_wild: HashSet<u64>,
    block_count: u64,
}

impl RuleSet {
    fn blocked(&self, domain: &str) -> bool {
        let d = normalize_domain(domain);
        if d.is_empty() {
            return false;
        }

        // Allow rules always win over block rules.
        let mut suffix: &str = &d;
        let mut parent = false;
        loop {
            if self.allow.contains(&rule_hash(suffix)) {
                return false;
            }
            if parent && self.allow_wild.contains(&rule_hash(suffix)) {
                return false;
            }
            match suffix.find('.') {
                Some(i) if i + 1 < suffix.len() => {
                    suffix = &suffix[i + 1..];
                    parent = true;
                }
                _ => break,
            }
        }

        let mut suffix: &str = &d;
        let mut parent = false;
        loop {
            if self.block.contains(&rule_hash(suffix)) {
                return true;
            }
            if parent && self.block_wild.contains(&rule_hash(suffix)) {
                return true;
            }
            match suffix.find('.') {
                Some(i) if i + 1 < suffix.len() => {
                    suffix = &suffix[i + 1..];
                    parent = true;
                }
                _ => break,
            }
        }
        false
    }
}

static RULES: LazyLock<RwLock<Arc<RuleSet>>> =
    LazyLock::new(|| RwLock::new(Arc::new(RuleSet::default())));

fn snapshot() -> Arc<RuleSet> {
    RULES.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Replaces all active block and allow rules atomically. Returns the number of
/// unique block rules loaded.
pub fn set_rules(block_raw: &str, allow_raw: &str) -> u64 {
    let (b_exact, b_wild) = parse_rule_text(block_raw);
    let (a_exact, a_wild) = parse_rule_text(allow_raw);
    let count = (b_exact.len() + b_wild.len()) as u64;
    let rs = Arc::new(RuleSet {
        block: b_exact,
        block_wild: b_wild,
        allow: a_exact,
        allow_wild: a_wild,
        block_count: count,
    });
    let mut guard = RULES.write().unwrap_or_else(|e| e.into_inner());
    *guard = rs;
    count
}

pub fn is_blocked(domain: &str) -> bool {
    snapshot().blocked(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_and_matching() {
        let _guard = crate::test_support::lock();
        let count = set_rules(
            r#"
# comment line
! adblock style comment
0.0.0.0 ads.example.com
::1 tracker.example
plain.test
*.wild.test
0.0.0.0 localhost localhost.localdomain
0.0.0.0 0.0.0.0
http://ignored.test/path
not-a-domain
"#,
            r#"
allowed.example.com
ok.wild.test
"#,
        );
        assert_eq!(count, 4);

        let cases: &[(&str, bool)] = &[
            ("ads.example.com", true),
            ("sub.ads.example.com", true),
            ("ADS.EXAMPLE.COM.", true),
            ("tracker.example", true),
            ("plain.test", true),
            ("x.plain.test", true),
            ("wild.test", false),
            ("a.wild.test", true),
            ("ok.wild.test", false),
            ("deep.ok.wild.test", false),
            ("allowed.example.com", false),
            ("example.com", false),
            ("localhost", false),
            ("not-a-domain", false),
            ("", false),
        ];
        for (domain, want) in cases {
            assert_eq!(is_blocked(domain), *want, "is_blocked({domain:?})");
        }
        set_rules("", "");
    }

    #[test]
    fn allow_overrides_block() {
        let _guard = crate::test_support::lock();
        set_rules("0.0.0.0 example.com\n", "good.example.com\nok.example.com\n");
        assert!(is_blocked("example.com"));
        assert!(is_blocked("bad.example.com"));
        assert!(!is_blocked("good.example.com"));
        assert!(!is_blocked("sub.ok.example.com"));
        set_rules("", "");
    }

    #[test]
    fn wildcard_does_not_block_apex() {
        let _guard = crate::test_support::lock();
        set_rules("*.tracker.test\n", "");
        assert!(!is_blocked("tracker.test"));
        assert!(is_blocked("a.tracker.test"));
        assert!(is_blocked("a.b.tracker.test"));
        set_rules("", "");
    }

    #[test]
    fn empty_rules_block_nothing() {
        let _guard = crate::test_support::lock();
        assert_eq!(set_rules("", ""), 0);
        assert!(!is_blocked("example.com"));
    }

    #[test]
    fn rule_deduplication() {
        let _guard = crate::test_support::lock();
        let count = set_rules(
            "example.com\nexample.com\n0.0.0.0 example.com\n*.wild.test\n*.wild.test\n",
            "",
        );
        assert_eq!(count, 2);
        assert!(is_blocked("example.com"));
        assert!(is_blocked("x.wild.test"));
        assert!(!is_blocked("wild.test"));
        // Trailing comment and CRLF lines.
        assert_eq!(set_rules("example.com # inline\r\n!x\r\n[Adblock]\r\n", ""), 1);
        set_rules("", "");
    }

    #[test]
    fn hosts_line_and_ipv6_ignored() {
        let _guard = crate::test_support::lock();
        assert_eq!(
            set_rules(":: blocked6.test\n0.0.0.0 a.test b.test\n1.2.3.4\n", ""),
            3
        );
        assert!(is_blocked("blocked6.test"));
        assert!(is_blocked("b.test"));
        assert!(!is_blocked("1.2.3.4"));
        set_rules("", "");
    }
}
