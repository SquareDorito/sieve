use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::collections::HashSet;

use crate::index::domain_trie::DomainTrie;
use crate::index::token_index::{TokenIndex, hash_token};
use crate::ir::{CosmeticRule, ProceduralOp, ScriptletRule, domain_matches_sorted_hashes};

/// Matched procedural cosmetic rule returned for content-script execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProceduralMatch {
    pub rule_id: u32,
    pub raw: String,
    pub base_selector: String,
    pub ops: Vec<ProceduralOp>,
}

/// Result of querying cosmetic rules for a hostname.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticLookupResult {
    /// Standard CSS selectors to inject immediately (`display: none !important`).
    pub css_selectors: Vec<String>,
    /// Procedural rules requiring DOM/AST evaluation.
    pub procedural: Vec<ProceduralMatch>,
    /// Selectors explicitly disabled via `#@#` on this hostname (used to filter generic tokens too).
    pub exceptions: Vec<String>,
}

/// Matched scriptlet ready for sandboxed MAIN-world execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptletMatch {
    pub rule_id: u32,
    pub raw: String,
    pub canonical_name: String,
    pub args: Vec<String>,
}

/// Dual-channel cosmetic & scriptlet index (domain trie + generic class/id inverted index).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CosmeticIndex {
    pub cosmetic_rules: Vec<CosmeticRule>,
    pub scriptlet_rules: Vec<ScriptletRule>,
    #[serde(skip)]
    domain_cosmetic_trie: DomainTrie,
    #[serde(skip)]
    domain_scriptlet_trie: DomainTrie,
    #[serde(skip)]
    generic_class_index: TokenIndex,
    #[serde(skip)]
    generic_id_index: TokenIndex,
    /// Generic CSS rules that cannot be keyed by class or id (e.g. `div[data-ad-slot]`).
    #[serde(skip)]
    generic_unindexed: Vec<u32>,
    /// Generic cosmetic exceptions (`#@#.foo`).
    #[serde(skip)]
    generic_exceptions: HashSet<String>,
    /// Global (domainless) scriptlets.
    #[serde(skip)]
    global_scriptlets: Vec<u32>,
}

impl CosmeticIndex {
    pub fn build(cosmetic_rules: Vec<CosmeticRule>, scriptlet_rules: Vec<ScriptletRule>) -> Self {
        let mut idx = Self {
            cosmetic_rules,
            scriptlet_rules,
            ..Default::default()
        };
        idx.rebuild_runtime_indexes();
        idx
    }

    pub fn rebuild_runtime_indexes(&mut self) {
        let mut domain_cosmetic_entries: Vec<(&str, u32)> = Vec::new();
        let mut class_entries: Vec<(u32, String)> = Vec::new();
        let mut id_entries: Vec<(u32, String)> = Vec::new();
        let mut generic_unindexed = Vec::new();
        let mut generic_exceptions = HashSet::new();

        for (i, rule) in self.cosmetic_rules.iter().enumerate() {
            let idx = i as u32;
            if rule.is_generic() {
                if rule.is_exception {
                    generic_exceptions.insert(rule.base_selector.clone());
                } else if !rule.is_procedural() {
                    if let Some(cls) = extract_simple_class(&rule.base_selector) {
                        class_entries.push((idx, cls.to_string()));
                    } else if let Some(id) = extract_simple_id(&rule.base_selector) {
                        id_entries.push((idx, id.to_string()));
                    } else {
                        generic_unindexed.push(idx);
                    }
                } else {
                    generic_unindexed.push(idx);
                }
            } else {
                for domain in &rule.include_domain_names {
                    domain_cosmetic_entries.push((domain.as_str(), idx));
                }
            }
        }

        let mut domain_scriptlet_entries: Vec<(&str, u32)> = Vec::new();
        let mut global_scriptlets = Vec::new();
        for (i, rule) in self.scriptlet_rules.iter().enumerate() {
            let idx = i as u32;
            if rule.include_domain_names.is_empty() {
                global_scriptlets.push(idx);
            } else {
                for domain in &rule.include_domain_names {
                    domain_scriptlet_entries.push((domain.as_str(), idx));
                }
            }
        }

        self.domain_cosmetic_trie = DomainTrie::build(domain_cosmetic_entries);
        self.domain_scriptlet_trie = DomainTrie::build(domain_scriptlet_entries);
        self.generic_class_index = build_exact_token_index(&class_entries);
        self.generic_id_index = build_exact_token_index(&id_entries);
        self.generic_unindexed = generic_unindexed;
        self.generic_exceptions = generic_exceptions;
        self.global_scriptlets = global_scriptlets;
    }

    /// Queries domain-specific CSS selectors, procedural rules, and unindexed generic rules
    /// applicable to `hostname` (for early `document_start` injection).
    pub fn lookup_for_hostname(&self, hostname: &str) -> CosmeticLookupResult {
        let mut candidates = SmallVec::<[u32; 32]>::new();
        self.domain_cosmetic_trie.lookup_into(hostname, &mut candidates);

        let mut exceptions: HashSet<&str> = self
            .generic_exceptions
            .iter()
            .map(String::as_str)
            .collect();

        // First pass: collect domain exceptions
        for &idx in &candidates {
            let rule = &self.cosmetic_rules[idx as usize];
            if rule.is_exception && !domain_matches_sorted_hashes(hostname, &rule.exclude_domains) {
                exceptions.insert(rule.base_selector.as_str());
            }
        }

        let mut css_selectors = Vec::new();
        let mut procedural = Vec::new();

        // Domain-specific rules
        for &idx in &candidates {
            let rule = &self.cosmetic_rules[idx as usize];
            if rule.is_exception || domain_matches_sorted_hashes(hostname, &rule.exclude_domains) {
                continue;
            }
            if exceptions.contains(rule.base_selector.as_str()) {
                continue;
            }
            if rule.is_procedural() {
                procedural.push(ProceduralMatch {
                    rule_id: rule.id.0,
                    raw: rule.raw.clone(),
                    base_selector: rule.base_selector.clone(),
                    ops: rule.procedural_ops.clone(),
                });
            } else {
                css_selectors.push(rule.base_selector.clone());
            }
        }

        // Unindexed generic attribute/complex selectors
        for &idx in &self.generic_unindexed {
            let rule = &self.cosmetic_rules[idx as usize];
            if domain_matches_sorted_hashes(hostname, &rule.exclude_domains)
                || exceptions.contains(rule.base_selector.as_str())
            {
                continue;
            }
            if rule.is_procedural() {
                procedural.push(ProceduralMatch {
                    rule_id: rule.id.0,
                    raw: rule.raw.clone(),
                    base_selector: rule.base_selector.clone(),
                    ops: rule.procedural_ops.clone(),
                });
            } else {
                css_selectors.push(rule.base_selector.clone());
            }
        }

        CosmeticLookupResult {
            css_selectors,
            procedural,
            exceptions: exceptions.into_iter().map(String::from).collect(),
        }
    }

    /// On-demand generic cosmetic lookup given observed DOM class names and element IDs.
    pub fn lookup_generic_tokens(
        &self,
        hostname: &str,
        classes: &[&str],
        ids: &[&str],
    ) -> Vec<String> {
        let mut exceptions: HashSet<&str> = self
            .generic_exceptions
            .iter()
            .map(String::as_str)
            .collect();

        let mut domain_candidates = SmallVec::<[u32; 32]>::new();
        self.domain_cosmetic_trie
            .lookup_into(hostname, &mut domain_candidates);
        for &idx in &domain_candidates {
            let rule = &self.cosmetic_rules[idx as usize];
            if rule.is_exception && !domain_matches_sorted_hashes(hostname, &rule.exclude_domains) {
                exceptions.insert(rule.base_selector.as_str());
            }
        }

        let class_hashes: SmallVec<[u32; 32]> = classes.iter().map(|c| hash_token(c)).collect();
        let id_hashes: SmallVec<[u32; 16]> = ids.iter().map(|id| hash_token(id)).collect();

        let mut matched_ids = SmallVec::<[u32; 32]>::new();
        self.generic_class_index
            .lookup_hashes_into(&class_hashes, &mut matched_ids);
        self.generic_id_index
            .lookup_hashes_into(&id_hashes, &mut matched_ids);

        matched_ids.sort_unstable();
        matched_ids.dedup();

        let mut selectors = Vec::with_capacity(matched_ids.len());
        for idx in matched_ids {
            let rule = &self.cosmetic_rules[idx as usize];
            if !domain_matches_sorted_hashes(hostname, &rule.exclude_domains)
                && !exceptions.contains(rule.base_selector.as_str())
            {
                selectors.push(rule.base_selector.clone());
            }
        }
        selectors
    }

    /// Queries audited scriptlets applicable to `hostname`, honoring `#@#+js` exceptions.
    pub fn scriptlets_for_hostname(&self, hostname: &str) -> Vec<ScriptletMatch> {
        let mut candidates = SmallVec::<[u32; 32]>::new();
        self.domain_scriptlet_trie
            .lookup_into(hostname, &mut candidates);
        candidates.extend_from_slice(&self.global_scriptlets);

        let mut suppressed: HashSet<(&str, &[String])> = HashSet::new();
        for &idx in &candidates {
            let rule = &self.scriptlet_rules[idx as usize];
            if rule.is_exception && !domain_matches_sorted_hashes(hostname, &rule.exclude_domains) {
                suppressed.insert((rule.canonical_name.as_str(), rule.args.as_slice()));
            }
        }

        let mut out = Vec::new();
        for &idx in &candidates {
            let rule = &self.scriptlet_rules[idx as usize];
            if rule.is_exception || domain_matches_sorted_hashes(hostname, &rule.exclude_domains) {
                continue;
            }
            if suppressed.contains(&(rule.canonical_name.as_str(), rule.args.as_slice())) {
                continue;
            }
            out.push(ScriptletMatch {
                rule_id: rule.id.0,
                raw: rule.raw.clone(),
                canonical_name: rule.canonical_name.clone(),
                args: rule.args.clone(),
            });
        }
        out
    }
}

fn build_exact_token_index(entries: &[(u32, String)]) -> TokenIndex {
    use crate::index::token_index::TokenBucket;
    use std::collections::HashMap;

    let mut grouped: HashMap<u32, Vec<u32>> = HashMap::new();
    for (idx, token) in entries {
        grouped.entry(hash_token(token)).or_default().push(*idx);
    }
    let mut keys: Vec<u32> = grouped.keys().copied().collect();
    keys.sort_unstable();

    let mut buckets = Vec::with_capacity(keys.len());
    let mut rule_ids = Vec::new();
    for k in keys {
        let mut ids = grouped.remove(&k).unwrap_or_default();
        ids.sort_unstable();
        ids.dedup();
        let offset = rule_ids.len() as u32;
        let count = ids.len() as u32;
        rule_ids.extend_from_slice(&ids);
        buckets.push(TokenBucket {
            token_hash: k,
            rule_offset: offset,
            rule_count: count,
            _pad: 0,
        });
    }
    TokenIndex::from_raw(buckets, rule_ids, Vec::new())
}

fn extract_simple_class(selector: &str) -> Option<&str> {
    let rest = selector.strip_prefix('.')?;
    if !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(rest)
    } else {
        None
    }
}

fn extract_simple_id(selector: &str) -> Option<&str> {
    let rest = selector.strip_prefix('#')?;
    if !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(rest)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_filter_list;

    #[test]
    fn domain_and_generic_cosmetic_with_exceptions() {
        let list = "\
##.ad-banner
###ad-header
example.com##.sponsor-post
example.com#@#.ad-banner
videoplatform.test##+js(set, canRunAds, true)
";
        let report = parse_filter_list(list, 0);
        let idx = CosmeticIndex::build(report.cosmetic_rules, report.scriptlet_rules);

        let res = idx.lookup_for_hostname("sub.example.com");
        assert!(res.css_selectors.contains(&".sponsor-post".to_string()));

        // Exception suppresses `.ad-banner` on example.com, but not on other sites
        let ex_tokens = idx.lookup_generic_tokens("example.com", &["ad-banner"], &["ad-header"]);
        assert!(!ex_tokens.contains(&".ad-banner".to_string()));
        assert!(ex_tokens.contains(&"#ad-header".to_string()));

        let other_tokens = idx.lookup_generic_tokens("news.org", &["ad-banner"], &[]);
        assert_eq!(other_tokens, vec![".ad-banner".to_string()]);

        let scripts = idx.scriptlets_for_hostname("videoplatform.test");
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].canonical_name, "set-constant");
    }
}
