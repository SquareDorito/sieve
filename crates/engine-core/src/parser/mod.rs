pub mod cosmetic;
pub mod network;
pub mod scriptlet;

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::ir::{CosmeticRule, NetworkRule, ParsedRule, RuleId, ScriptletRule, hash_domain};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseWarning {
    pub source_list: u16,
    pub line: u32,
    pub raw: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ParseReport {
    pub network_rules: Vec<NetworkRule>,
    pub cosmetic_rules: Vec<CosmeticRule>,
    pub scriptlet_rules: Vec<ScriptletRule>,
    pub warnings: Vec<ParseWarning>,
    pub badfilter_nullified: usize,
    pub total_lines: usize,
}

/// Parses a single filter line into a `ParsedRule`, or returns `Ok(None)` for comments/blanks.
pub fn parse_rule(
    raw_line: &str,
    id: RuleId,
    source_list: u16,
    source_line: u32,
) -> Result<Option<ParsedRule>, String> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
        return Ok(None);
    }

    // Detect cosmetic / scriptlet delimiters before network parsing.
    if let Some((domains_part, is_exception, is_scriptlet, body)) = split_cosmetic_or_scriptlet(line)
    {
        if is_scriptlet {
            let rule = scriptlet::parse_scriptlet_rule(
                line,
                domains_part,
                is_exception,
                body,
                id,
                source_list,
                source_line,
            )?;
            return Ok(Some(ParsedRule::Scriptlet(rule)));
        } else {
            let rule = cosmetic::parse_cosmetic_rule(
                line,
                domains_part,
                is_exception,
                body,
                id,
                source_list,
                source_line,
            )?;
            return Ok(Some(ParsedRule::Cosmetic(rule)));
        }
    }

    let net = network::parse_network_rule(line, id, source_list, source_line)?;
    Ok(Some(ParsedRule::Network(net)))
}

/// Parses an entire filter list text, applies compile-time `$badfilter` nullification,
/// and assigns contiguous `RuleId`s per category.
pub fn parse_filter_list(text: &str, source_list: u16) -> ParseReport {
    let mut report = ParseReport::default();
    let mut raw_network: Vec<NetworkRule> = Vec::new();
    let mut badfilter_hashes: HashSet<u64> = HashSet::new();

    for (idx, line) in text.lines().enumerate() {
        report.total_lines += 1;
        let line_no = (idx + 1) as u32;
        match parse_rule(line, RuleId(0), source_list, line_no) {
            Ok(None) => {}
            Ok(Some(ParsedRule::Network(rule))) => {
                if rule.is_badfilter() {
                    badfilter_hashes.insert(rule.canonical_hash);
                } else {
                    raw_network.push(rule);
                }
            }
            Ok(Some(ParsedRule::Cosmetic(mut rule))) => {
                rule.id = RuleId(report.cosmetic_rules.len() as u32);
                report.cosmetic_rules.push(rule);
            }
            Ok(Some(ParsedRule::Scriptlet(mut rule))) => {
                rule.id = RuleId(report.scriptlet_rules.len() as u32);
                report.scriptlet_rules.push(rule);
            }
            Err(reason) => {
                report.warnings.push(ParseWarning {
                    source_list,
                    line: line_no,
                    raw: line.trim().to_string(),
                    reason,
                });
            }
        }
    }

    // Apply `$badfilter` cancellations at compile time.
    for mut rule in raw_network {
        if badfilter_hashes.contains(&rule.canonical_hash) {
            report.badfilter_nullified += 1;
            continue;
        }
        rule.id = RuleId(report.network_rules.len() as u32);
        report.network_rules.push(rule);
    }

    report
}

/// Splits domain prefix from cosmetic/scriptlet delimiter (`##+js(`, `#@#+js(`, `##`, `#@#`).
fn split_cosmetic_or_scriptlet(line: &str) -> Option<(&str, bool, bool, &str)> {
    // Do not misclassify network rules containing URL fragments unless the prefix looks like
    // a valid comma-separated domain list (or empty).
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'#' {
            let prefix = &line[..i];
            if !is_valid_cosmetic_domain_prefix(prefix) {
                return None;
            }
            let rest = &line[i..];
            if let Some(after) = rest.strip_prefix("#@#+js(") {
                return Some((prefix, true, true, after));
            }
            if let Some(after) = rest.strip_prefix("##+js(") {
                return Some((prefix, false, true, after));
            }
            if let Some(after) = rest.strip_prefix("#@#") {
                return Some((prefix, true, false, after));
            }
            if let Some(after) = rest.strip_prefix("##") {
                return Some((prefix, false, false, after));
            }
            return None;
        }
        i += 1;
    }
    None
}

fn is_valid_cosmetic_domain_prefix(prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    // Network rules with schemes or anchors cannot be cosmetic domain prefixes.
    if prefix.contains('/') || prefix.contains('?') || prefix.contains('$') || prefix.contains('|') {
        return false;
    }
    prefix.split(',').all(|part| {
        let d = part.trim().strip_prefix('~').unwrap_or(part.trim());
        !d.is_empty()
            && d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'*')
    })
}

/// Parses a separated list of domains (`sep` is `,` for cosmetic/scriptlets, `|` for `$domain=`).
pub(crate) fn parse_domain_list(
    raw: &str,
    sep: char,
) -> (Vec<u64>, Vec<u64>, Vec<String>, Vec<String>) {
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    let mut include_names = Vec::new();
    let mut exclude_names = Vec::new();

    for token in raw.split(sep) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('~') {
            let clean = neg.trim().trim_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                exclude.push(hash_domain(&clean));
                exclude_names.push(clean);
            }
        } else {
            let clean = trimmed.trim_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                include.push(hash_domain(&clean));
                include_names.push(clean);
            }
        }
    }

    include.sort_unstable();
    include.dedup();
    exclude.sort_unstable();
    exclude.dedup();
    include_names.sort();
    include_names.dedup();
    exclude_names.sort();
    exclude_names.dedup();
    (include, exclude, include_names, exclude_names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_rules_parse_cleanly_without_warnings() {
        let content = include_str!("../../../../lists/starter-rules.txt");
        let report = parse_filter_list(content, 0);
        assert!(
            report.warnings.is_empty(),
            "unexpected parse warnings: {:?}",
            report.warnings
        );
        assert!(report.network_rules.len() > 500);
        assert!(!report.cosmetic_rules.is_empty());
        assert!(!report.scriptlet_rules.is_empty());
        assert_eq!(report.badfilter_nullified, 1);
    }
}
