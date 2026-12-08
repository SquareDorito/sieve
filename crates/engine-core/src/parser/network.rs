use xxhash_rust::xxh64::xxh64;

use crate::ir::{NetworkRule, RemoveParamSpec, ResourceType, RuleId, flags};
use crate::parser::parse_domain_list;

/// Parses a single network filter line into `NetworkRule` IR.
pub fn parse_network_rule(
    line: &str,
    id: RuleId,
    source_list: u16,
    source_line: u32,
) -> Result<NetworkRule, String> {
    let raw = line.to_string();
    let mut working = line;
    let mut rule_flags: u64 = 0;

    if let Some(rest) = working.strip_prefix("@@") {
        rule_flags |= flags::EXCEPTION;
        working = rest;
    }

    let (pattern_part, options_part) = split_pattern_and_options(working);

    let mut include_domains = Vec::new();
    let mut exclude_domains = Vec::new();
    let mut include_domain_names = Vec::new();
    let mut exclude_domain_names = Vec::new();
    let mut redirect: Option<String> = None;
    let mut removeparam: Option<RemoveParamSpec> = None;
    let mut csp: Option<String> = None;

    if let Some(opts) = options_part {
        parse_options(
            opts,
            &mut rule_flags,
            &mut include_domains,
            &mut exclude_domains,
            &mut include_domain_names,
            &mut exclude_domain_names,
            &mut redirect,
            &mut removeparam,
            &mut csp,
        )?;
    }

    if !include_domains.is_empty() {
        rule_flags |= flags::HAS_INCLUDE_DOMAINS;
    }
    if !exclude_domains.is_empty() {
        rule_flags |= flags::HAS_EXCLUDE_DOMAINS;
    }

    // Parse pattern anchors or regex literal.
    let (pattern, domain_anchor_host) = if is_regex_literal(pattern_part) {
        rule_flags |= flags::IS_REGEX;
        let inner = &pattern_part[1..pattern_part.len() - 1];
        // Validate regex syntax eagerly with regex-automata.
        regex_automata::meta::Regex::new(inner)
            .map_err(|e| format!("invalid regex literal '/{inner}/': {e}"))?;
        (inner.to_string(), None)
    } else {
        let mut pat = pattern_part;
        if let Some(rest) = pat.strip_prefix("||") {
            rule_flags |= flags::DOMAIN_ANCHOR;
            pat = rest;
        } else if let Some(rest) = pat.strip_prefix('|') {
            rule_flags |= flags::LEFT_ANCHOR;
            pat = rest;
        }
        if let Some(rest) = pat.strip_suffix('|') {
            rule_flags |= flags::RIGHT_ANCHOR;
            pat = rest;
        }

        let normalized_pat = if (rule_flags & flags::MATCH_CASE) != 0 {
            pat.to_string()
        } else {
            pat.to_ascii_lowercase()
        };

        let domain_host = if (rule_flags & flags::DOMAIN_ANCHOR) != 0 {
            extract_domain_anchor_host(&normalized_pat)
        } else {
            None
        };

        (normalized_pat, domain_host)
    };

    if pattern.is_empty()
        && (rule_flags & (flags::HAS_REMOVEPARAM | flags::HAS_CSP | flags::HAS_INCLUDE_DOMAINS))
            == 0
    {
        return Err("empty network pattern without action or domain scope".to_string());
    }

    let canonical_hash = compute_canonical_hash(
        &pattern,
        rule_flags & !flags::BADFILTER,
        &include_domains,
        &exclude_domains,
        redirect.as_deref(),
        removeparam.as_ref(),
        csp.as_deref(),
    );

    Ok(NetworkRule {
        id,
        raw,
        pattern,
        domain_anchor_host,
        flags: rule_flags,
        include_domains,
        exclude_domains,
        include_domain_names,
        exclude_domain_names,
        redirect,
        removeparam,
        csp,
        source_list,
        source_line,
        canonical_hash,
    })
}

fn is_regex_literal(s: &str) -> bool {
    s.len() >= 2 && s.starts_with('/') && s.ends_with('/')
}

/// Splits `pattern$options` while respecting `/regex/` literals (where `$` can be a regex anchor).
fn split_pattern_and_options(input: &str) -> (&str, Option<&str>) {
    if input.starts_with('/') {
        // Scan for closing unescaped `/`
        let bytes = input.as_bytes();
        let mut i = 1;
        let mut escaped = false;
        while i < bytes.len() {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'/' {
                let rest = &input[i + 1..];
                if let Some(opts) = rest.strip_prefix('$') {
                    return (&input[..=i], Some(opts));
                }
                if rest.is_empty() {
                    return (input, None);
                }
                // Not a pure regex literal (e.g. `/ads/banner.js$script`), fall through to normal `$` split.
                break;
            }
            i += 1;
        }
    }

    // Normal rule: find the rightmost `$` that looks like an options separator.
    // Note: `$csp=...` or `$removeparam=/...$/` may itself contain `$`, so we scan left-to-right
    // for the first `$` whose right side starts with a known option keyword or `~`.
    let bytes = input.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'$' {
            let candidate = &input[idx + 1..];
            if !candidate.is_empty() && looks_like_option_list(candidate) {
                return (&input[..idx], Some(candidate));
            }
        }
    }
    (input, None)
}

fn looks_like_option_list(s: &str) -> bool {
    let first = s.split(',').next().unwrap_or("").trim();
    let key = first.split('=').next().unwrap_or("").trim();
    let stripped = key.strip_prefix('~').unwrap_or(key);
    matches!(
        stripped.to_ascii_lowercase().as_str(),
        "script"
            | "image"
            | "img"
            | "stylesheet"
            | "css"
            | "object"
            | "object-subrequest"
            | "xmlhttprequest"
            | "xhr"
            | "fetch"
            | "subdocument"
            | "frame"
            | "ping"
            | "beacon"
            | "websocket"
            | "media"
            | "font"
            | "document"
            | "doc"
            | "other"
            | "all"
            | "third-party"
            | "3p"
            | "first-party"
            | "1p"
            | "match-case"
            | "important"
            | "badfilter"
            | "domain"
            | "from"
            | "redirect"
            | "redirect-rule"
            | "rewrite"
            | "removeparam"
            | "csp"
            | "empty"
            | "mp4"
            | "popup"
            | "generichide"
            | "elemhide"
            | "specifichide"
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_options(
    opts: &str,
    rule_flags: &mut u64,
    include_domains: &mut Vec<u64>,
    exclude_domains: &mut Vec<u64>,
    include_domain_names: &mut Vec<String>,
    exclude_domain_names: &mut Vec<String>,
    redirect: &mut Option<String>,
    removeparam: &mut Option<RemoveParamSpec>,
    csp: &mut Option<String>,
) -> Result<(), String> {
    // Handle `$csp=` carefully because CSP values may contain commas or semicolons.
    for token in split_options(opts) {
        let opt = token.trim();
        if opt.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = match opt.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (opt, None),
        };
        let (negated, key_str) = match raw_key.strip_prefix('~') {
            Some(rest) => (true, rest.to_ascii_lowercase()),
            None => (false, raw_key.to_ascii_lowercase()),
        };

        if let Some(rt) = ResourceType::from_name(&key_str) {
            if negated {
                *rule_flags |= flags::HAS_TYPE_EXCLUDE | rt.neg_bit();
            } else {
                *rule_flags |= flags::HAS_TYPE_INCLUDE | rt.bit();
            }
            continue;
        }

        match key_str.as_str() {
            "all" => {
                *rule_flags |= flags::HAS_TYPE_INCLUDE | flags::ALL_TYPE_INCLUDE_MASK;
            }
            "third-party" | "3p" => {
                if negated {
                    *rule_flags |= flags::FIRST_PARTY;
                } else {
                    *rule_flags |= flags::THIRD_PARTY;
                }
            }
            "first-party" | "1p" => {
                if negated {
                    *rule_flags |= flags::THIRD_PARTY;
                } else {
                    *rule_flags |= flags::FIRST_PARTY;
                }
            }
            "match-case" => {
                if !negated {
                    *rule_flags |= flags::MATCH_CASE;
                }
            }
            "important" => {
                if !negated {
                    *rule_flags |= flags::IMPORTANT;
                }
            }
            "badfilter" => {
                if !negated {
                    *rule_flags |= flags::BADFILTER;
                }
            }
            "domain" | "from" => {
                let val = raw_val.ok_or_else(|| "missing value for $domain".to_string())?;
                let (inc, exc, inc_names, exc_names) = parse_domain_list(val, '|');
                include_domains.extend(inc);
                exclude_domains.extend(exc);
                include_domain_names.extend(inc_names);
                exclude_domain_names.extend(exc_names);
                include_domains.sort_unstable();
                include_domains.dedup();
                exclude_domains.sort_unstable();
                exclude_domains.dedup();
                include_domain_names.sort();
                include_domain_names.dedup();
                exclude_domain_names.sort();
                exclude_domain_names.dedup();
            }
            "redirect" | "rewrite" => {
                let val = raw_val.ok_or_else(|| "missing value for $redirect".to_string())?;
                let cleaned = val.strip_prefix("abp-resource:").unwrap_or(val);
                *rule_flags |= flags::HAS_REDIRECT;
                *redirect = Some(cleaned.to_string());
            }
            "redirect-rule" => {
                let val = raw_val.ok_or_else(|| "missing value for $redirect-rule".to_string())?;
                *rule_flags |= flags::HAS_REDIRECT_RULE;
                *redirect = Some(val.to_string());
            }
            "removeparam" => {
                *rule_flags |= flags::HAS_REMOVEPARAM;
                *removeparam = Some(match raw_val {
                    None | Some("") => RemoveParamSpec::All,
                    Some(v) if v.starts_with('/') && v.len() >= 2 => {
                        if let Some(body) = v.strip_suffix("/i") {
                            RemoveParamSpec::Regex {
                                pattern: body[1..].to_string(),
                                case_insensitive: true,
                            }
                        } else if let Some(body) = v.strip_suffix('/') {
                            RemoveParamSpec::Regex {
                                pattern: body[1..].to_string(),
                                case_insensitive: false,
                            }
                        } else {
                            RemoveParamSpec::Exact(v.to_string())
                        }
                    }
                    Some(v) => RemoveParamSpec::Exact(v.to_string()),
                });
            }
            "csp" => {
                *rule_flags |= flags::HAS_CSP;
                *csp = raw_val.map(|v| v.to_string());
            }
            "empty" => {
                *rule_flags |= flags::HAS_REDIRECT;
                *redirect = Some("empty".to_string());
            }
            "mp4" => {
                *rule_flags |= flags::HAS_REDIRECT | flags::HAS_TYPE_INCLUDE | flags::TYPE_MEDIA;
                *redirect = Some("noopmp4-1s".to_string());
            }
            // Cosmetic/popup-only modifiers must never be treated as blanket network rules.
            "popup" | "generichide" | "elemhide" | "specifichide" | "inline-script" => {
                return Err(format!("non-network modifier '${key_str}'"));
            }
            other => {
                return Err(format!("unsupported network option '${other}'"));
            }
        }
    }
    Ok(())
}

/// Splits comma-separated options while keeping `$removeparam=/a,b/` regexes intact.
fn split_options(opts: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = opts.as_bytes();
    let mut start = 0;
    let mut in_regex = false;
    let mut escaped = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_regex {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'/' {
                in_regex = false;
            }
        } else if b == b'/' && i > start && bytes[i - 1] == b'=' {
            in_regex = true;
        } else if b == b',' {
            out.push(&opts[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start <= opts.len() {
        out.push(&opts[start..]);
    }
    out
}

/// Extracts the concrete hostname prefix from a domain-anchored pattern (after stripping `||`).
/// Example: `ads.example.com^$script` -> `Some("ads.example.com")`
/// Example: `ads.example.com/banner.js` -> `Some("ads.example.com")`
/// Example: `ads.*.com^` -> `None` (contains wildcard in host portion)
fn extract_domain_anchor_host(pattern_after_pipes: &str) -> Option<String> {
    let end = pattern_after_pipes
        .find(['^', '/', '?', '#', ':'])
        .unwrap_or(pattern_after_pipes.len());
    let host_part = &pattern_after_pipes[..end];
    if host_part.is_empty() || host_part.contains('*') {
        return None;
    }
    if host_part
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        Some(host_part.trim_matches('.').to_ascii_lowercase())
    } else {
        None
    }
}

fn compute_canonical_hash(
    pattern: &str,
    canonical_flags: u64,
    include_domains: &[u64],
    exclude_domains: &[u64],
    redirect: Option<&str>,
    removeparam: Option<&RemoveParamSpec>,
    csp: Option<&str>,
) -> u64 {
    let mut buf = Vec::with_capacity(pattern.len() + 64);
    buf.extend_from_slice(pattern.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&canonical_flags.to_le_bytes());
    for h in include_domains {
        buf.extend_from_slice(&h.to_le_bytes());
    }
    buf.push(1);
    for h in exclude_domains {
        buf.extend_from_slice(&h.to_le_bytes());
    }
    if let Some(r) = redirect {
        buf.push(2);
        buf.extend_from_slice(r.as_bytes());
    }
    if let Some(rp) = removeparam {
        buf.push(3);
        match rp {
            RemoveParamSpec::All => buf.push(0),
            RemoveParamSpec::Exact(s) => {
                buf.push(1);
                buf.extend_from_slice(s.as_bytes());
            }
            RemoveParamSpec::Regex {
                pattern,
                case_insensitive,
            } => {
                buf.push(2);
                buf.push(u8::from(*case_insensitive));
                buf.extend_from_slice(pattern.as_bytes());
            }
        }
    }
    if let Some(c) = csp {
        buf.push(4);
        buf.extend_from_slice(c.as_bytes());
    }
    xxh64(&buf, 0x51E7_E001)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_filter_list;

    #[test]
    fn parses_domain_anchor_and_options() {
        let r = parse_network_rule(
            "||ads.example.com^$script,third-party,domain=news.com|~sub.news.com",
            RuleId(1),
            0,
            10,
        )
        .unwrap();
        assert!(r.is_domain_anchored());
        assert_eq!(r.domain_anchor_host.as_deref(), Some("ads.example.com"));
        assert!(r.matches_resource_type(ResourceType::Script));
        assert!(!r.matches_resource_type(ResourceType::Image));
        assert_ne!(r.flags & flags::THIRD_PARTY, 0);
        assert_eq!(r.include_domains.len(), 1);
        assert_eq!(r.exclude_domains.len(), 1);
    }

    #[test]
    fn parses_regex_redirect_removeparam_csp() {
        let re = parse_network_rule(r"/banner\d{2,4}\.js/$script,third-party", RuleId(0), 0, 1)
            .unwrap();
        assert!(re.is_regex());
        assert_eq!(re.pattern, r"banner\d{2,4}\.js");

        let red = parse_network_rule(
            "||videoplatform.test/ad-broker.js$script,redirect=noopjs",
            RuleId(1),
            0,
            2,
        )
        .unwrap();
        assert_eq!(red.redirect.as_deref(), Some("noopjs"));

        let rp = parse_network_rule("$removeparam=fbclid", RuleId(2), 0, 3).unwrap();
        assert_eq!(rp.removeparam, Some(RemoveParamSpec::Exact("fbclid".into())));

        let csp = parse_network_rule("||popads.net^$csp=script-src 'self'", RuleId(3), 0, 4)
            .unwrap();
        assert_eq!(csp.csp.as_deref(), Some("script-src 'self'"));
    }

    #[test]
    fn badfilter_cancels_matching_rule_at_compile_time() {
        let list = "\
||deprecated.test^$script,third-party
||deprecated.test^$third-party,script,badfilter
||active.test^$script
";
        let report = parse_filter_list(list, 0);
        assert_eq!(report.badfilter_nullified, 1);
        assert_eq!(report.network_rules.len(), 1);
        assert_eq!(
            report.network_rules[0].domain_anchor_host.as_deref(),
            Some("active.test")
        );
    }
}
