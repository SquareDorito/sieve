use serde::{Deserialize, Serialize};
use xxhash_rust::xxh64::xxh64;

/// Compact 32-bit identifier for a compiled rule inside an arena or snapshot.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuleId(pub u32);

/// Network request resource types aligned with browser webRequest / DNR and uBO grammar.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ResourceType {
    Script = 0,
    Image = 1,
    Stylesheet = 2,
    Object = 3,
    XmlHttpRequest = 4,
    Subdocument = 5,
    Ping = 6,
    WebSocket = 7,
    Media = 8,
    Font = 9,
    Document = 10,
    Other = 11,
}

impl ResourceType {
    #[inline]
    pub const fn bit(self) -> u64 {
        1u64 << (self as u32)
    }

    #[inline]
    pub const fn neg_bit(self) -> u64 {
        1u64 << ((self as u32) + 12)
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "script" => Some(Self::Script),
            "image" | "img" => Some(Self::Image),
            "stylesheet" | "css" => Some(Self::Stylesheet),
            "object" | "object-subrequest" | "object_subrequest" => Some(Self::Object),
            "xmlhttprequest" | "xhr" | "fetch" => Some(Self::XmlHttpRequest),
            "subdocument" | "sub_frame" | "frame" | "iframe" => Some(Self::Subdocument),
            "ping" | "beacon" | "csp_report" => Some(Self::Ping),
            "websocket" => Some(Self::WebSocket),
            "media" => Some(Self::Media),
            "font" => Some(Self::Font),
            "document" | "doc" | "main_frame" => Some(Self::Document),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Script => "SCRIPT",
            Self::Image => "IMAGE",
            Self::Stylesheet => "STYLESHEET",
            Self::Object => "OBJECT",
            Self::XmlHttpRequest => "XMLHTTPREQUEST",
            Self::Subdocument => "SUBDOCUMENT",
            Self::Ping => "PING",
            Self::WebSocket => "WEBSOCKET",
            Self::Media => "MEDIA",
            Self::Font => "FONT",
            Self::Document => "DOCUMENT",
            Self::Other => "OTHER",
        }
    }
}

/// 64-bit option and structural bitflags packed onto compiled network rules.
pub mod flags {
    // Bits 0..12: Positive resource-type mask
    pub const TYPE_SCRIPT: u64 = 1 << 0;
    pub const TYPE_IMAGE: u64 = 1 << 1;
    pub const TYPE_STYLESHEET: u64 = 1 << 2;
    pub const TYPE_OBJECT: u64 = 1 << 3;
    pub const TYPE_XMLHTTPREQUEST: u64 = 1 << 4;
    pub const TYPE_SUBDOCUMENT: u64 = 1 << 5;
    pub const TYPE_PING: u64 = 1 << 6;
    pub const TYPE_WEBSOCKET: u64 = 1 << 7;
    pub const TYPE_MEDIA: u64 = 1 << 8;
    pub const TYPE_FONT: u64 = 1 << 9;
    pub const TYPE_DOCUMENT: u64 = 1 << 10;
    pub const TYPE_OTHER: u64 = 1 << 11;
    pub const ALL_TYPE_INCLUDE_MASK: u64 = (1 << 12) - 1;

    // Bits 12..24: Negated (~type) resource-type mask
    pub const ALL_TYPE_EXCLUDE_MASK: u64 = ((1 << 12) - 1) << 12;

    // Bits 24..42: Constraint, precedence, anchor, and action flags
    pub const HAS_TYPE_INCLUDE: u64 = 1 << 24;
    pub const HAS_TYPE_EXCLUDE: u64 = 1 << 25;
    pub const THIRD_PARTY: u64 = 1 << 26;
    pub const FIRST_PARTY: u64 = 1 << 27;
    pub const MATCH_CASE: u64 = 1 << 28;
    pub const IMPORTANT: u64 = 1 << 29;
    pub const BADFILTER: u64 = 1 << 30;
    pub const EXCEPTION: u64 = 1 << 31;
    pub const DOMAIN_ANCHOR: u64 = 1 << 32;
    pub const LEFT_ANCHOR: u64 = 1 << 33;
    pub const RIGHT_ANCHOR: u64 = 1 << 34;
    pub const IS_REGEX: u64 = 1 << 35;
    pub const HAS_REDIRECT: u64 = 1 << 36;
    pub const HAS_REDIRECT_RULE: u64 = 1 << 37;
    pub const HAS_REMOVEPARAM: u64 = 1 << 38;
    pub const HAS_CSP: u64 = 1 << 39;
    pub const HAS_INCLUDE_DOMAINS: u64 = 1 << 40;
    pub const HAS_EXCLUDE_DOMAINS: u64 = 1 << 41;
}

/// Specification for `$removeparam` query-string sanitization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoveParamSpec {
    /// Remove all query parameters.
    All,
    /// Remove an exact parameter name (case-sensitive by default unless rule lacks `$match-case`).
    Exact(String),
    /// Remove parameters whose `key=value` or `key` matches a regex literal.
    Regex { pattern: String, case_insensitive: bool },
}

/// Compiled Intermediate Representation of a network filter rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRule {
    pub id: RuleId,
    pub raw: String,
    /// Pattern after stripping leading `@@`, `||`, `|`, trailing `|`, and `$options`.
    pub pattern: String,
    /// Extracted hostname prefix for `||example.com...` domain-anchored rules (lowercased).
    pub domain_anchor_host: Option<String>,
    pub flags: u64,
    /// Sorted xxHash64 hashes of positive `$domain=` constraints.
    pub include_domains: Vec<u64>,
    /// Sorted xxHash64 hashes of negated `$domain=~...` constraints.
    pub exclude_domains: Vec<u64>,
    /// Original lowercased positive `$domain=` names (used for Chrome MV3 DNR export).
    #[serde(default)]
    pub include_domain_names: Vec<String>,
    /// Original lowercased negated `$domain=~...` names (used for Chrome MV3 DNR export).
    #[serde(default)]
    pub exclude_domain_names: Vec<String>,
    pub redirect: Option<String>,
    pub removeparam: Option<RemoveParamSpec>,
    pub csp: Option<String>,
    pub source_list: u16,
    pub source_line: u32,
    /// Canonical hash ignoring `$badfilter` for compile-time rule nullification.
    pub canonical_hash: u64,
}

impl NetworkRule {
    #[inline]
    pub const fn is_exception(&self) -> bool {
        (self.flags & flags::EXCEPTION) != 0
    }

    #[inline]
    pub const fn is_important(&self) -> bool {
        (self.flags & flags::IMPORTANT) != 0
    }

    #[inline]
    pub const fn is_badfilter(&self) -> bool {
        (self.flags & flags::BADFILTER) != 0
    }

    #[inline]
    pub const fn is_regex(&self) -> bool {
        (self.flags & flags::IS_REGEX) != 0
    }

    #[inline]
    pub const fn is_domain_anchored(&self) -> bool {
        (self.flags & flags::DOMAIN_ANCHOR) != 0
    }

    #[inline]
    pub const fn match_case(&self) -> bool {
        (self.flags & flags::MATCH_CASE) != 0
    }

    /// Evaluates whether a `ResourceType` passes the bitflag include/exclude masks.
    #[inline]
    pub const fn matches_resource_type(&self, rt: ResourceType) -> bool {
        if (self.flags & flags::HAS_TYPE_INCLUDE) != 0 && (self.flags & rt.bit()) == 0 {
            return false;
        }
        if (self.flags & flags::HAS_TYPE_EXCLUDE) != 0 && (self.flags & rt.neg_bit()) != 0 {
            return false;
        }
        true
    }
}

/// AST operation for extended procedural cosmetic selectors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum ProceduralOp {
    Has {
        selector: String,
    },
    HasText {
        pattern: String,
        is_regex: bool,
        case_insensitive: bool,
    },
    XPath {
        query: String,
    },
    UpwardSteps {
        steps: u32,
    },
    UpwardSelector {
        selector: String,
    },
    Remove,
    Style {
        declaration: String,
    },
}

/// Compiled Intermediate Representation of a cosmetic (element-hiding / procedural) rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticRule {
    pub id: RuleId,
    pub raw: String,
    pub is_exception: bool,
    pub include_domains: Vec<u64>,
    pub exclude_domains: Vec<u64>,
    /// Original domain strings retained for reverse-trie indexing during compilation.
    pub include_domain_names: Vec<String>,
    pub base_selector: String,
    pub procedural_ops: Vec<ProceduralOp>,
    pub source_list: u16,
    pub source_line: u32,
}

impl CosmeticRule {
    #[inline]
    pub fn is_generic(&self) -> bool {
        self.include_domains.is_empty()
    }

    #[inline]
    pub fn is_procedural(&self) -> bool {
        !self.procedural_ops.is_empty()
    }
}

/// Compiled Intermediate Representation of an audited scriptlet injection rule (`##+js(...)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptletRule {
    pub id: RuleId,
    pub raw: String,
    pub is_exception: bool,
    pub include_domains: Vec<u64>,
    pub exclude_domains: Vec<u64>,
    pub include_domain_names: Vec<String>,
    pub canonical_name: String,
    pub args: Vec<String>,
    pub source_list: u16,
    pub source_line: u32,
}

/// Unified parsed rule variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParsedRule {
    Network(NetworkRule),
    Cosmetic(CosmeticRule),
    Scriptlet(ScriptletRule),
}

/// Computes a deterministic 64-bit xxHash over a normalized (lowercased, dot-trimmed) hostname.
#[inline]
pub fn hash_domain(domain: &str) -> u64 {
    let trimmed = domain.trim().trim_matches('.');
    if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
        xxh64(trimmed.as_bytes(), 0)
    } else {
        let lower = trimmed.to_ascii_lowercase();
        xxh64(lower.as_bytes(), 0)
    }
}

/// Checks if `hostname` or any of its parent domain suffixes matches a sorted `u64` domain hash slice.
pub fn domain_matches_sorted_hashes(hostname: &str, sorted_hashes: &[u64]) -> bool {
    if sorted_hashes.is_empty() || hostname.is_empty() {
        return false;
    }
    let clean = hostname.trim_matches('.');
    if clean.is_empty() {
        return false;
    }
    let lower_owned;
    let host = if clean.bytes().any(|b| b.is_ascii_uppercase()) {
        lower_owned = clean.to_ascii_lowercase();
        lower_owned.as_str()
    } else {
        clean
    };

    let mut current = host;
    loop {
        let h = xxh64(current.as_bytes(), 0);
        if sorted_hashes.binary_search(&h).is_ok() {
            return true;
        }
        match current.find('.') {
            Some(idx) if idx + 1 < current.len() => current = &current[idx + 1..],
            _ => return false,
        }
    }
}

/// Extracts a lightweight eTLD+1 registrable domain from a hostname (without port).
/// Handles standard single-label TLDs and common multipart public suffixes.
pub fn extract_etld_plus_one(host: &str) -> &str {
    let clean = host.trim_matches('.');
    if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
        return clean;
    }
    let parts: smallvec::SmallVec<[&str; 8]> = clean.split('.').collect();
    if parts.len() <= 2 {
        return clean;
    }
    let last_two = (
        parts[parts.len() - 2].to_ascii_lowercase(),
        parts[parts.len() - 1].to_ascii_lowercase(),
    );
    let is_multipart_tld = matches!(
        (last_two.0.as_str(), last_two.1.as_str()),
        ("co", "uk" | "jp" | "kr" | "nz" | "za" | "in" | "il" | "id")
            | ("com", "au" | "br" | "cn" | "mx" | "sg" | "tw" | "tr" | "ar" | "hk")
            | ("org", "uk" | "au" | "nz")
            | ("gov", "uk" | "au" | "ca")
            | ("ac", "uk" | "jp")
            | ("net", "au" | "uk")
    );
    let keep = if is_multipart_tld && parts.len() >= 3 {
        3
    } else {
        2
    };
    let skip_labels = parts.len() - keep;
    let mut byte_offset = 0;
    for label in &parts[..skip_labels] {
        byte_offset += label.len() + 1;
    }
    &clean[byte_offset..]
}

/// Extracts the lowercased host (without scheme, credentials, or port) from a URL string.
pub fn extract_host_from_url(url: &str) -> Option<&str> {
    let after_scheme = match url.find("://") {
        Some(idx) => &url[idx + 3..],
        None => {
            if let Some(rest) = url.strip_prefix("//") {
                rest
            } else {
                url
            }
        }
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        return None;
    }
    // Handle IPv6 bracketed host
    if host_port.starts_with('[') {
        return host_port.find(']').map(|end| &host_port[..=end]);
    }
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty() { None } else { Some(host) }
}

/// Determines whether `request_host` is third-party relative to `source_host`.
pub fn is_third_party(request_host: &str, source_host: &str) -> bool {
    if request_host.is_empty() || source_host.is_empty() {
        return false;
    }
    let req_etld = extract_etld_plus_one(request_host);
    let src_etld = extract_etld_plus_one(source_host);
    !req_etld.eq_ignore_ascii_case(src_etld)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_suffix_hash_matching() {
        let mut hashes = vec![hash_domain("example.com"), hash_domain("ads.net")];
        hashes.sort_unstable();
        assert!(domain_matches_sorted_hashes("sub.example.com", &hashes));
        assert!(domain_matches_sorted_hashes("EXAMPLE.COM", &hashes));
        assert!(!domain_matches_sorted_hashes("notexample.com", &hashes));
    }

    #[test]
    fn etld_and_third_party_detection() {
        assert_eq!(extract_etld_plus_one("sub.ads.example.com"), "example.com");
        assert_eq!(extract_etld_plus_one("cdn.news.co.uk"), "news.co.uk");
        assert!(!is_third_party("cdn.example.com", "www.example.com"));
        assert!(is_third_party("ads.doubleclick.net", "www.example.com"));
    }

    #[test]
    fn host_extraction() {
        assert_eq!(
            extract_host_from_url("https://sub.ads.example.com:8443/track?id=1"),
            Some("sub.ads.example.com")
        );
        assert_eq!(
            extract_host_from_url("//cdn.site.org/a.js"),
            Some("cdn.site.org")
        );
    }
}
