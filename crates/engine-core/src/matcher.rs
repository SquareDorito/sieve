use bytemuck::{Pod, Zeroable};
use regex_automata::meta::Regex as DfaRegex;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::collections::HashMap;

use crate::index::{
    CosmeticIndex, CosmeticLookupResult, DomainTrie, ScriptletMatch, TokenIndex,
};
use crate::ir::{
    NetworkRule, RemoveParamSpec, ResourceType, domain_matches_sorted_hashes,
    extract_host_from_url, flags, is_third_party,
};
use crate::parser::parse_filter_list;

/// Flat 64-byte `#[repr(C)]` network rule descriptor stored in contiguous linear memory
/// and directly castable from `.bin` snapshots via `bytemuck`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct FlatNetworkRule {
    pub id: u32,
    pub source_line: u32,
    pub flags: u64,
    pub raw_offset: u32,
    pub raw_len: u32,
    pub pattern_offset: u32,
    pub pattern_len: u32,
    pub inc_domain_offset: u32,
    pub inc_domain_len: u32,
    pub exc_domain_offset: u32,
    pub exc_domain_len: u32,
    pub redirect_offset: u32,
    pub redirect_len: u32,
    pub removeparam_offset: u32,
    pub removeparam_len: u32,
    pub csp_offset: u32,
    pub csp_len: u32,
    pub source_list: u16,
    /// 0 = None, 1 = All, 2 = Exact, 3 = Regex (case-sensitive), 4 = Regex (case-insensitive)
    pub removeparam_kind: u8,
    pub _pad: u8,
    pub _pad2: u32,
}

/// Request context passed to the matching engine.
#[derive(Clone, Debug)]
pub struct RequestContext<'a> {
    pub url: &'a str,
    pub source_url: &'a str,
    pub resource_type: ResourceType,
}

/// Final network filtering decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Blocked,
    AllowedByException,
    Redirected,
    ParamStripped,
    Unmodified,
}

/// Summary of a matched rule included in decisions and traces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedRuleInfo {
    pub rule_id: u32,
    pub raw: String,
    pub source_list: u16,
    pub source_line: u32,
    pub is_sandbox: bool,
}

/// Fast-path match result (zero trace allocation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchResult {
    pub verdict: Verdict,
    pub winning_rule: Option<MatchedRuleInfo>,
    pub redirect_target: Option<String>,
    pub rewritten_url: Option<String>,
    pub csp: Option<String>,
}

/// Evaluation stage where a candidate rule succeeded or was pruned.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CandidateStage {
    Stage1Bitmask,
    Stage2Pattern,
    Precedence,
}

/// Outcome of a single candidate in the DevTools Candidate Funnel.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CandidateOutcome {
    Matched,
    Rejected,
}

/// Detailed diagnostic record for one rule scanned during a traced match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateTrace {
    pub rule_id: u32,
    pub raw: String,
    pub source_list: u16,
    pub source_line: u32,
    pub is_sandbox: bool,
    pub stage: CandidateStage,
    pub outcome: CandidateOutcome,
    pub reason: String,
}

/// Complete traced match result surfaced to the DevTools Inspector Candidate Funnel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracedMatchResult {
    pub result: MatchResult,
    pub candidates_scanned: usize,
    pub candidates: Vec<CandidateTrace>,
    pub precedence_summary: String,
}

/// High-level statistics reported by the compiled engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStats {
    pub network_rule_count: usize,
    pub cosmetic_rule_count: usize,
    pub scriptlet_rule_count: usize,
    pub trie_node_count: usize,
    pub token_bucket_count: usize,
    pub fallback_rule_count: usize,
    pub string_table_bytes: usize,
    pub sandbox_rule_count: usize,
}

/// Core compiled content-filtering engine.
#[derive(Clone, Debug, Default)]
pub struct Engine {
    pub(crate) rules: Vec<FlatNetworkRule>,
    pub(crate) domain_hashes: Vec<u64>,
    pub(crate) strings: Vec<u8>,
    pub(crate) domain_trie: DomainTrie,
    pub(crate) token_index: TokenIndex,
    pub(crate) cosmetic_index: CosmeticIndex,
    pub(crate) regexes: HashMap<u32, DfaRegex>,
    pub(crate) sandbox_overlay: Option<Box<Engine>>,
}

impl Engine {
    /// Compiles raw EasyList / uBO filter text into an indexed `Engine`.
    pub fn from_filter_list(text: &str, source_list: u16) -> Self {
        let report = parse_filter_list(text, source_list);
        Self::from_parsed(
            &report.network_rules,
            report.cosmetic_rules,
            report.scriptlet_rules,
        )
    }

    /// Compiles multiple `(source_list_id, text)` filter lists into one unified `Engine`.
    pub fn from_filter_lists(lists: &[(u16, &str)]) -> Self {
        let mut all_net = Vec::new();
        let mut all_cosmetic = Vec::new();
        let mut all_scriptlets = Vec::new();

        for &(list_id, text) in lists {
            let report = parse_filter_list(text, list_id);
            all_net.extend(report.network_rules);
            all_cosmetic.extend(report.cosmetic_rules);
            all_scriptlets.extend(report.scriptlet_rules);
        }

        // Reassign contiguous IDs across combined lists
        for (i, r) in all_net.iter_mut().enumerate() {
            r.id = crate::ir::RuleId(i as u32);
        }
        for (i, r) in all_cosmetic.iter_mut().enumerate() {
            r.id = crate::ir::RuleId(i as u32);
        }
        for (i, r) in all_scriptlets.iter_mut().enumerate() {
            r.id = crate::ir::RuleId(i as u32);
        }

        Self::from_parsed(&all_net, all_cosmetic, all_scriptlets)
    }

    /// Compiles parsed IR vectors into flat arena buffers, tries, inverted indexes, and DFAs.
    pub fn from_parsed(
        network_rules: &[NetworkRule],
        cosmetic_rules: Vec<crate::ir::CosmeticRule>,
        scriptlet_rules: Vec<crate::ir::ScriptletRule>,
    ) -> Self {
        let mut flat_rules = Vec::with_capacity(network_rules.len());
        let mut domain_hashes = Vec::new();
        let mut strings = Vec::new();
        let mut trie_entries: Vec<(&str, u32)> = Vec::new();
        let mut token_entries: Vec<(u32, &str, bool)> = Vec::new();
        let mut regexes = HashMap::new();

        for (idx, rule) in network_rules.iter().enumerate() {
            let rule_idx = idx as u32;

            let (raw_offset, raw_len) = intern_str(&mut strings, &rule.raw);
            let (pattern_offset, pattern_len) = intern_str(&mut strings, &rule.pattern);

            let inc_domain_offset = domain_hashes.len() as u32;
            domain_hashes.extend_from_slice(&rule.include_domains);
            let inc_domain_len = rule.include_domains.len() as u32;

            let exc_domain_offset = domain_hashes.len() as u32;
            domain_hashes.extend_from_slice(&rule.exclude_domains);
            let exc_domain_len = rule.exclude_domains.len() as u32;

            let (redirect_offset, redirect_len) = rule
                .redirect
                .as_deref()
                .map(|s| intern_str(&mut strings, s))
                .unwrap_or((0, 0));

            let (removeparam_kind, removeparam_offset, removeparam_len) = match &rule.removeparam {
                None => (0u8, 0u32, 0u32),
                Some(RemoveParamSpec::All) => (1, 0, 0),
                Some(RemoveParamSpec::Exact(s)) => {
                    let (o, l) = intern_str(&mut strings, s);
                    (2, o, l)
                }
                Some(RemoveParamSpec::Regex {
                    pattern,
                    case_insensitive,
                }) => {
                    let (o, l) = intern_str(&mut strings, pattern);
                    (if *case_insensitive { 4 } else { 3 }, o, l)
                }
            };

            let (csp_offset, csp_len) = rule
                .csp
                .as_deref()
                .map(|s| intern_str(&mut strings, s))
                .unwrap_or((0, 0));

            if let Some(ref host) = rule.domain_anchor_host {
                trie_entries.push((host.as_str(), rule_idx));
            } else {
                token_entries.push((rule_idx, rule.pattern.as_str(), rule.is_regex()));
            }

            if rule.is_regex()
                && let Ok(re) = build_dfa_regex(&rule.pattern, rule.match_case())
            {
                regexes.insert(rule_idx, re);
            }

            flat_rules.push(FlatNetworkRule {
                id: rule_idx,
                source_line: rule.source_line,
                flags: rule.flags,
                raw_offset,
                raw_len,
                pattern_offset,
                pattern_len,
                inc_domain_offset,
                inc_domain_len,
                exc_domain_offset,
                exc_domain_len,
                redirect_offset,
                redirect_len,
                removeparam_offset,
                removeparam_len,
                csp_offset,
                csp_len,
                source_list: rule.source_list,
                removeparam_kind,
                _pad: 0,
                _pad2: 0,
            });
        }

        let domain_trie = DomainTrie::build(trie_entries);
        let token_index = TokenIndex::build(token_entries);
        let cosmetic_index = CosmeticIndex::build(cosmetic_rules, scriptlet_rules);

        Self {
            rules: flat_rules,
            domain_hashes,
            strings,
            domain_trie,
            token_index,
            cosmetic_index,
            regexes,
            sandbox_overlay: None,
        }
    }

    /// Rebuilds runtime DFA regex caches after zero-copy snapshot deserialization.
    pub(crate) fn rebuild_regex_cache(&mut self) {
        self.regexes.clear();
        for (idx, rule) in self.rules.iter().enumerate() {
            if (rule.flags & flags::IS_REGEX) != 0 {
                let pat = self.get_str(rule.pattern_offset, rule.pattern_len);
                let match_case = (rule.flags & flags::MATCH_CASE) != 0;
                if let Ok(re) = build_dfa_regex(pat, match_case) {
                    self.regexes.insert(idx as u32, re);
                }
            }
        }
    }

    /// Hot-reloads custom DevTools Rule Sandbox rules into a lightweight overlay (< 1 ms).
    pub fn set_sandbox_rules(&mut self, rules_text: &str) -> usize {
        if rules_text.trim().is_empty() {
            self.sandbox_overlay = None;
            return 0;
        }
        // Source list ID 65535 denotes DevTools Sandbox rules.
        let overlay = Engine::from_filter_list(rules_text, u16::MAX);
        let count = overlay.rules.len()
            + overlay.cosmetic_index.cosmetic_rules.len()
            + overlay.cosmetic_index.scriptlet_rules.len();
        self.sandbox_overlay = Some(Box::new(overlay));
        count
    }

    /// Clears any active DevTools Rule Sandbox overlay.
    pub fn clear_sandbox_rules(&mut self) {
        self.sandbox_overlay = None;
    }

    /// Returns diagnostic statistics for the loaded engine.
    pub fn stats(&self) -> EngineStats {
        let sandbox_rule_count = self
            .sandbox_overlay
            .as_ref()
            .map(|s| {
                s.rules.len()
                    + s.cosmetic_index.cosmetic_rules.len()
                    + s.cosmetic_index.scriptlet_rules.len()
            })
            .unwrap_or(0);
        EngineStats {
            network_rule_count: self.rules.len(),
            cosmetic_rule_count: self.cosmetic_index.cosmetic_rules.len(),
            scriptlet_rule_count: self.cosmetic_index.scriptlet_rules.len(),
            trie_node_count: self.domain_trie.nodes.len(),
            token_bucket_count: self.token_index.buckets.len(),
            fallback_rule_count: self.token_index.fallback_rule_ids.len(),
            string_table_bytes: self.strings.len(),
            sandbox_rule_count,
        }
    }

    /// Fast-path network matching without trace allocation.
    pub fn match_request(&self, ctx: &RequestContext<'_>) -> MatchResult {
        self.evaluate_internal(ctx, false).result
    }

    /// Full traced matching producing the Candidate Funnel for DevTools inspection.
    pub fn match_request_traced(&self, ctx: &RequestContext<'_>) -> TracedMatchResult {
        self.evaluate_internal(ctx, true)
    }

    /// Queries cosmetic rules for a hostname (merges sandbox overlay if active).
    pub fn cosmetic_for_hostname(&self, hostname: &str) -> CosmeticLookupResult {
        let mut base = self.cosmetic_index.lookup_for_hostname(hostname);
        if let Some(ref overlay) = self.sandbox_overlay {
            let ov = overlay.cosmetic_index.lookup_for_hostname(hostname);
            base.exceptions.extend(ov.exceptions);
            let exc_set: std::collections::HashSet<&str> =
                base.exceptions.iter().map(String::as_str).collect();
            base.css_selectors
                .retain(|s| !exc_set.contains(s.as_str()));
            for sel in ov.css_selectors {
                if !exc_set.contains(sel.as_str()) {
                    base.css_selectors.push(sel);
                }
            }
            base.procedural.extend(ov.procedural);
        }
        base
    }

    /// Queries on-demand generic cosmetic selectors for observed DOM classes and IDs.
    pub fn cosmetic_for_tokens(
        &self,
        hostname: &str,
        classes: &[&str],
        ids: &[&str],
    ) -> Vec<String> {
        let mut out = self
            .cosmetic_index
            .lookup_generic_tokens(hostname, classes, ids);
        if let Some(ref overlay) = self.sandbox_overlay {
            let ov = overlay
                .cosmetic_index
                .lookup_generic_tokens(hostname, classes, ids);
            out.extend(ov);
        }
        out
    }

    /// Queries audited scriptlets applicable to a hostname.
    pub fn scriptlets_for_hostname(&self, hostname: &str) -> Vec<ScriptletMatch> {
        let mut out = self.cosmetic_index.scriptlets_for_hostname(hostname);
        if let Some(ref overlay) = self.sandbox_overlay {
            out.extend(overlay.cosmetic_index.scriptlets_for_hostname(hostname));
        }
        out
    }

    #[inline]
    pub(crate) fn get_str(&self, offset: u32, len: u32) -> &str {
        if len == 0 {
            return "";
        }
        let start = offset as usize;
        let end = start + len as usize;
        std::str::from_utf8(&self.strings[start..end]).unwrap_or("")
    }

    #[inline]
    fn get_domain_slice(&self, offset: u32, len: u32) -> &[u64] {
        if len == 0 {
            return &[];
        }
        let start = offset as usize;
        let end = start + len as usize;
        &self.domain_hashes[start..end]
    }

    fn evaluate_internal(&self, ctx: &RequestContext<'_>, trace: bool) -> TracedMatchResult {
        let req_host = extract_host_from_url(ctx.url).unwrap_or("");
        let src_host = extract_host_from_url(ctx.source_url).unwrap_or("");
        let third_party = is_third_party(req_host, src_host);

        let mut traces: Vec<CandidateTrace> = if trace {
            Vec::with_capacity(16)
        } else {
            Vec::new()
        };

        let mut acc = EvalAccumulator::default();
        let mut scanned = 0usize;

        // Evaluate base engine
        scanned += self.scan_layer(
            ctx,
            req_host,
            src_host,
            third_party,
            false,
            trace,
            &mut traces,
            &mut acc,
        );

        // Evaluate sandbox overlay if active (sandbox rules take tie-break priority)
        if let Some(ref overlay) = self.sandbox_overlay {
            scanned += overlay.scan_layer(
                ctx,
                req_host,
                src_host,
                third_party,
                true,
                trace,
                &mut traces,
                &mut acc,
            );
        }

        // Resolve Precedence Hierarchy:
        // 1. $important blocking rule
        // 2. @@ exception rule
        // 3. Standard blocking / redirect rule
        // 4. $removeparam query stripping
        // 5. Default UNMODIFIED (with optional $csp header)
        let (result, precedence_summary) = if let Some(imp) = acc.important_block {
            let (verdict, redirect_target) = if let Some(ref target) = imp.redirect {
                (Verdict::Redirected, Some(target.clone()))
            } else {
                (Verdict::Blocked, None)
            };
            (
                MatchResult {
                    verdict,
                    winning_rule: Some(imp.info),
                    redirect_target,
                    rewritten_url: None,
                    csp: None,
                },
                "Important blocking rule ($important) overrides exceptions and default permit."
                    .to_string(),
            )
        } else if let Some(exc) = acc.exception {
            (
                MatchResult {
                    verdict: Verdict::AllowedByException,
                    winning_rule: Some(exc.info),
                    redirect_target: None,
                    rewritten_url: None,
                    csp: None,
                },
                "Exception rule (@@) overrides standard blocking rules.".to_string(),
            )
        } else if let Some(blk) = acc.normal_block {
            let (verdict, redirect_target) = if let Some(ref target) = blk.redirect {
                (Verdict::Redirected, Some(target.clone()))
            } else {
                (Verdict::Blocked, None)
            };
            (
                MatchResult {
                    verdict,
                    winning_rule: Some(blk.info),
                    redirect_target,
                    rewritten_url: None,
                    csp: None,
                },
                "Non-whitelisted block rule takes priority over default permit.".to_string(),
            )
        } else if let Some((rewritten, info)) = acc.apply_removeparam(ctx.url) {
            (
                MatchResult {
                    verdict: Verdict::ParamStripped,
                    winning_rule: Some(info),
                    redirect_target: None,
                    rewritten_url: Some(rewritten),
                    csp: acc.csp_directive,
                },
                "Query tracking parameter stripped by $removeparam rule.".to_string(),
            )
        } else {
            (
                MatchResult {
                    verdict: Verdict::Unmodified,
                    winning_rule: None,
                    redirect_target: None,
                    rewritten_url: None,
                    csp: acc.csp_directive,
                },
                "No blocking rule matched; request permitted by default.".to_string(),
            )
        };

        TracedMatchResult {
            result,
            candidates_scanned: scanned,
            candidates: traces,
            precedence_summary,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_layer(
        &self,
        ctx: &RequestContext<'_>,
        req_host: &str,
        src_host: &str,
        third_party: bool,
        is_sandbox: bool,
        trace: bool,
        traces: &mut Vec<CandidateTrace>,
        acc: &mut EvalAccumulator,
    ) -> usize {
        let mut candidates = SmallVec::<[u32; 32]>::new();
        self.domain_trie.lookup_into(req_host, &mut candidates);
        self.token_index.lookup_url_into(ctx.url, &mut candidates);

        if candidates.len() > 1 {
            candidates.sort_unstable();
            candidates.dedup();
        }

        let has_query = ctx.url.contains('?');
        let mut scanned = 0usize;

        for rule_idx in candidates {
            let rule = &self.rules[rule_idx as usize];
            if (rule.flags & flags::HAS_REMOVEPARAM) != 0 && !has_query {
                continue;
            }
            scanned += 1;

            // --- Stage 1: Integer Bitmask & Domain Scope Filters ---
            if let Some(reject_reason) =
                self.check_stage1(rule, ctx.resource_type, third_party, src_host)
            {
                if trace {
                    traces.push(CandidateTrace {
                        rule_id: rule.id,
                        raw: self.get_str(rule.raw_offset, rule.raw_len).to_string(),
                        source_list: rule.source_list,
                        source_line: rule.source_line,
                        is_sandbox,
                        stage: CandidateStage::Stage1Bitmask,
                        outcome: CandidateOutcome::Rejected,
                        reason: reject_reason,
                    });
                }
                continue;
            }

            // --- Stage 2: Pattern / Anchor / DFA Regex Verification ---
            if let Some(reject_reason) = self.check_stage2(rule, rule_idx, ctx.url, req_host) {
                if trace {
                    traces.push(CandidateTrace {
                        rule_id: rule.id,
                        raw: self.get_str(rule.raw_offset, rule.raw_len).to_string(),
                        source_list: rule.source_list,
                        source_line: rule.source_line,
                        is_sandbox,
                        stage: CandidateStage::Stage2Pattern,
                        outcome: CandidateOutcome::Rejected,
                        reason: reject_reason,
                    });
                }
                continue;
            }

            // Candidate matched both stages!
            let raw = self.get_str(rule.raw_offset, rule.raw_len).to_string();
            if trace {
                traces.push(CandidateTrace {
                    rule_id: rule.id,
                    raw: raw.clone(),
                    source_list: rule.source_list,
                    source_line: rule.source_line,
                    is_sandbox,
                    stage: CandidateStage::Precedence,
                    outcome: CandidateOutcome::Matched,
                    reason: "Candidate accepted".to_string(),
                });
            }

            let info = MatchedRuleInfo {
                rule_id: rule.id,
                raw,
                source_list: rule.source_list,
                source_line: rule.source_line,
                is_sandbox,
            };

            let is_exception = (rule.flags & flags::EXCEPTION) != 0;
            let is_important = (rule.flags & flags::IMPORTANT) != 0;
            let is_removeparam = (rule.flags & flags::HAS_REMOVEPARAM) != 0;
            let is_csp = (rule.flags & flags::HAS_CSP) != 0;

            if is_exception {
                if acc.exception.is_none() || is_sandbox {
                    acc.exception = Some(MatchedCandidate {
                        info,
                        redirect: None,
                    });
                }
            } else if is_removeparam {
                let param_str = self
                    .get_str(rule.removeparam_offset, rule.removeparam_len)
                    .to_string();
                acc.removeparams.push((rule.removeparam_kind, param_str, info));
            } else if is_csp {
                let csp = self.get_str(rule.csp_offset, rule.csp_len);
                if !csp.is_empty() {
                    acc.csp_directive = Some(csp.to_string());
                }
            } else {
                let redirect = if rule.redirect_len > 0 {
                    Some(
                        self.get_str(rule.redirect_offset, rule.redirect_len)
                            .to_string(),
                    )
                } else {
                    None
                };
                let cand = MatchedCandidate { info, redirect };
                if is_important {
                    if acc.important_block.is_none() || is_sandbox {
                        acc.important_block = Some(cand);
                    }
                } else if acc.normal_block.is_none() || is_sandbox {
                    acc.normal_block = Some(cand);
                }
            }
        }

        scanned
    }

    #[inline]
    fn check_stage1(
        &self,
        rule: &FlatNetworkRule,
        rt: ResourceType,
        third_party: bool,
        src_host: &str,
    ) -> Option<String> {
        let f = rule.flags;
        if (f & flags::HAS_TYPE_INCLUDE) != 0 && (f & rt.bit()) == 0 {
            return Some(format!(
                "Bitmask mismatch: request type {} not in rule type mask",
                rt.as_str()
            ));
        }
        if (f & flags::HAS_TYPE_EXCLUDE) != 0 && (f & rt.neg_bit()) != 0 {
            return Some(format!(
                "Bitmask mismatch: request type {} excluded by ~type modifier",
                rt.as_str()
            ));
        }
        if (f & flags::THIRD_PARTY) != 0 && !third_party {
            return Some("Scope mismatch: requires $third-party but request is first-party".into());
        }
        if (f & flags::FIRST_PARTY) != 0 && third_party {
            return Some("Scope mismatch: requires $~third-party but request is third-party".into());
        }
        if (f & flags::HAS_INCLUDE_DOMAINS) != 0 {
            let inc = self.get_domain_slice(rule.inc_domain_offset, rule.inc_domain_len);
            if !domain_matches_sorted_hashes(src_host, inc) {
                return Some(format!(
                    "Domain scope mismatch: initiator '{src_host}' not in $domain include set"
                ));
            }
        }
        if (f & flags::HAS_EXCLUDE_DOMAINS) != 0 {
            let exc = self.get_domain_slice(rule.exc_domain_offset, rule.exc_domain_len);
            if domain_matches_sorted_hashes(src_host, exc) {
                return Some(format!(
                    "Domain scope mismatch: initiator '{src_host}' excluded by $domain=~"
                ));
            }
        }
        None
    }

    #[inline]
    fn check_stage2(
        &self,
        rule: &FlatNetworkRule,
        rule_idx: u32,
        url: &str,
        req_host: &str,
    ) -> Option<String> {
        let pat = self.get_str(rule.pattern_offset, rule.pattern_len);
        if pat.is_empty() {
            return None;
        }

        let f = rule.flags;
        if (f & flags::IS_REGEX) != 0 {
            let matched = self
                .regexes
                .get(&rule_idx)
                .map(|re| re.is_match(url))
                .unwrap_or(false);
            return if matched {
                None
            } else {
                Some(format!("Regex DFA mismatch: /{pat}/"))
            };
        }

        let match_case = (f & flags::MATCH_CASE) != 0;
        let domain_anchor = (f & flags::DOMAIN_ANCHOR) != 0;
        let left_anchor = (f & flags::LEFT_ANCHOR) != 0;
        let right_anchor = (f & flags::RIGHT_ANCHOR) != 0;

        if domain_anchor {
            if matches_domain_anchored(url, req_host, pat, right_anchor, match_case) {
                None
            } else {
                Some(format!("Domain anchor mismatch: host='{req_host}', pattern='||{pat}'"))
            }
        } else if left_anchor {
            if glob_match_anchored(url.as_bytes(), pat.as_bytes(), right_anchor, match_case) {
                None
            } else {
                Some(format!("Left anchor mismatch: '|{pat}'"))
            }
        } else if matches_substring_glob(url.as_bytes(), pat.as_bytes(), right_anchor, match_case) {
            None
        } else {
            Some(format!("Pattern mismatch: '{pat}'"))
        }
    }
}

struct MatchedCandidate {
    info: MatchedRuleInfo,
    redirect: Option<String>,
}

#[derive(Default)]
struct EvalAccumulator {
    important_block: Option<MatchedCandidate>,
    exception: Option<MatchedCandidate>,
    normal_block: Option<MatchedCandidate>,
    removeparams: Vec<(u8, String, MatchedRuleInfo)>,
    csp_directive: Option<String>,
}

impl EvalAccumulator {
    fn apply_removeparam(&self, url: &str) -> Option<(String, MatchedRuleInfo)> {
        if self.removeparams.is_empty() {
            return None;
        }
        let q_idx = url.find('?')?;
        let base = &url[..q_idx];
        let after_q = &url[q_idx + 1..];
        let (query, fragment) = match after_q.find('#') {
            Some(h) => (&after_q[..h], Some(&after_q[h..])),
            None => (after_q, None),
        };
        if query.is_empty() {
            return None;
        }

        let mut kept: Vec<&str> = Vec::new();
        let mut winning_info: Option<MatchedRuleInfo> = None;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let key = pair.split('=').next().unwrap_or(pair);
            let mut stripped_by: Option<&MatchedRuleInfo> = None;

            for (kind, spec, info) in &self.removeparams {
                let matches = match *kind {
                    1 => true, // All
                    2 => key.eq_ignore_ascii_case(spec),
                    3 | 4 => build_dfa_regex(spec, *kind == 3)
                        .map(|re| re.is_match(pair))
                        .unwrap_or(false),
                    _ => false,
                };
                if matches {
                    stripped_by = Some(info);
                    break;
                }
            }

            if let Some(info) = stripped_by {
                if winning_info.is_none() {
                    winning_info = Some(info.clone());
                }
            } else {
                kept.push(pair);
            }
        }

        let info = winning_info?;
        let mut rebuilt = String::with_capacity(url.len());
        rebuilt.push_str(base);
        if !kept.is_empty() {
            rebuilt.push('?');
            rebuilt.push_str(&kept.join("&"));
        }
        if let Some(frag) = fragment {
            rebuilt.push_str(frag);
        }
        Some((rebuilt, info))
    }
}

fn intern_str(table: &mut Vec<u8>, s: &str) -> (u32, u32) {
    if s.is_empty() {
        return (0, 0);
    }
    let offset = table.len() as u32;
    table.extend_from_slice(s.as_bytes());
    (offset, s.len() as u32)
}

fn build_dfa_regex(
    pattern: &str,
    match_case: bool,
) -> Result<DfaRegex, Box<regex_automata::meta::BuildError>> {
    let syntax = regex_automata::util::syntax::Config::new().case_insensitive(!match_case);
    DfaRegex::builder()
        .syntax(syntax)
        .build(pattern)
        .map_err(Box::new)
}

#[inline]
fn is_separator_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'%')
}

#[inline]
fn bytes_eq(a: u8, b: u8, match_case: bool) -> bool {
    if match_case {
        a == b
    } else {
        a.eq_ignore_ascii_case(&b)
    }
}

/// Evaluates `||pattern` anchored at the start of the host or any subdomain `.` boundary.
fn matches_domain_anchored(
    url: &str,
    req_host: &str,
    pattern: &str,
    right_anchor: bool,
    match_case: bool,
) -> bool {
    if req_host.is_empty() {
        return false;
    }
    // Locate where `req_host` begins in `url`
    let host_start = match url.find("://") {
        Some(idx) => {
            let after = idx + 3;
            let auth_end = url[after..]
                .find(['/', '?', '#'])
                .map(|p| after + p)
                .unwrap_or(url.len());
            match url[after..auth_end].rfind('@') {
                Some(at) => after + at + 1,
                None => after,
            }
        }
        None => 0,
    };

    let host_end = host_start + req_host.len();
    if host_end > url.len() {
        return false;
    }

    let url_bytes = url.as_bytes();
    let pat_bytes = pattern.as_bytes();

    // Try matching starting at `host_start` and after every `.` within the host.
    let mut pos = host_start;
    loop {
        if glob_match_anchored(&url_bytes[pos..], pat_bytes, right_anchor, match_case) {
            return true;
        }
        match url_bytes[pos..host_end].iter().position(|&b| b == b'.') {
            Some(dot_rel) => pos = pos + dot_rel + 1,
            None => return false,
        }
    }
}

/// Evaluates an unanchored pattern (may contain `*` and `^`, optionally right-anchored with `|`).
fn matches_substring_glob(
    haystack: &[u8],
    pattern: &[u8],
    right_anchor: bool,
    match_case: bool,
) -> bool {
    // Fast path for exact right-anchored literal without `*` or `^`.
    if right_anchor && !pattern.contains(&b'*') && !pattern.contains(&b'^') {
        if pattern.len() > haystack.len() {
            return false;
        }
        let tail = &haystack[haystack.len() - pattern.len()..];
        return tail
            .iter()
            .zip(pattern.iter())
            .all(|(&a, &b)| bytes_eq(a, b, match_case));
    }

    for start in 0..=haystack.len() {
        if glob_match_anchored(&haystack[start..], pattern, right_anchor, match_case) {
            return true;
        }
    }
    false
}

/// Linear-time two-pointer glob matcher anchored at index 0 of `text`, supporting `*` and `^`.
/// When `right_anchor` is true, the entire `text` must be consumed.
fn glob_match_anchored(
    text: &[u8],
    pattern: &[u8],
    right_anchor: bool,
    match_case: bool,
) -> bool {
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while pi < pattern.len() {
        let p = pattern[pi];
        if p == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
            continue;
        }

        if p == b'^' {
            if ti == text.len() {
                // `^` matches end-of-string!
                pi += 1;
                continue;
            }
            if is_separator_byte(text[ti]) {
                ti += 1;
                pi += 1;
                continue;
            }
        } else if ti < text.len() && bytes_eq(text[ti], p, match_case) {
            ti += 1;
            pi += 1;
            continue;
        }

        // Backtrack to last `*` if available
        if let Some(sp) = star_pi
            && star_ti < text.len()
        {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
            continue;
        }
        return false;
    }

    if !right_anchor || ti == text.len() {
        return true;
    }

    // If right_anchor is true and there was a `*`, try advancing `star_ti` to match suffix at end.
    if let Some(sp) = star_pi {
        let mut next_star_ti = star_ti + 1;
        while next_star_ti <= text.len() {
            if glob_match_anchored(&text[next_star_ti..], &pattern[sp + 1..], true, match_case) {
                return true;
            }
            next_star_ti += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_important_over_exception_over_block() {
        let list = "\
||ads.example.com^$script
@@||ads.example.com/safe.js$script
||critical.example.com^$script,important
@@||critical.example.com^$script
";
        let engine = Engine::from_filter_list(list, 0);

        let r1 = engine.match_request(&RequestContext {
            url: "https://ads.example.com/tracker.js",
            source_url: "https://news.test/",
            resource_type: ResourceType::Script,
        });
        assert_eq!(r1.verdict, Verdict::Blocked);

        let r2 = engine.match_request(&RequestContext {
            url: "https://ads.example.com/safe.js",
            source_url: "https://news.test/",
            resource_type: ResourceType::Script,
        });
        assert_eq!(r2.verdict, Verdict::AllowedByException);

        let r3 = engine.match_request(&RequestContext {
            url: "https://critical.example.com/evil.js",
            source_url: "https://news.test/",
            resource_type: ResourceType::Script,
        });
        assert_eq!(r3.verdict, Verdict::Blocked);
    }

    #[test]
    fn redirect_removeparam_regex_and_sandbox_overlay() {
        let list = "\
||videoplatform.test/ad-broker.js$script,redirect=noopjs
$removeparam=fbclid
/banner\\d{2,4}\\.js/$script,third-party
";
        let mut engine = Engine::from_filter_list(list, 0);

        let red = engine.match_request(&RequestContext {
            url: "https://videoplatform.test/ad-broker.js",
            source_url: "https://videoplatform.test/watch",
            resource_type: ResourceType::Script,
        });
        assert_eq!(red.verdict, Verdict::Redirected);
        assert_eq!(red.redirect_target.as_deref(), Some("noopjs"));

        let rp = engine.match_request(&RequestContext {
            url: "https://shop.test/item?id=9&fbclid=abc123&ref=home#top",
            source_url: "https://shop.test/",
            resource_type: ResourceType::Document,
        });
        assert_eq!(rp.verdict, Verdict::ParamStripped);
        assert_eq!(
            rp.rewritten_url.as_deref(),
            Some("https://shop.test/item?id=9&ref=home#top")
        );

        let re = engine.match_request(&RequestContext {
            url: "https://cdn.adnet.test/assets/banner300.js",
            source_url: "https://news.test/",
            resource_type: ResourceType::Script,
        });
        assert_eq!(re.verdict, Verdict::Blocked);

        // Hot-reload sandbox exception overrides base block
        engine.set_sandbox_rules("@@||cdn.adnet.test/assets/banner300.js$script");
        let after_sandbox = engine.match_request_traced(&RequestContext {
            url: "https://cdn.adnet.test/assets/banner300.js",
            source_url: "https://news.test/",
            resource_type: ResourceType::Script,
        });
        assert_eq!(after_sandbox.result.verdict, Verdict::AllowedByException);
        assert!(after_sandbox.result.winning_rule.unwrap().is_sandbox);
    }

    #[test]
    fn traced_candidate_funnel_reports_rejection_reasons() {
        let list = "\
||delivery.net/loader$script
/loader.js$stylesheet
||ad-delivery.net^$third-party,script
@@||ad-delivery.net/whitelist$script
";
        let engine = Engine::from_filter_list(list, 0);
        let traced = engine.match_request_traced(&RequestContext {
            url: "https://engine.ad-delivery.net/loader.js",
            source_url: "https://publisher.test/article",
            resource_type: ResourceType::Script,
        });

        assert_eq!(traced.result.verdict, Verdict::Blocked);
        assert!(traced.candidates_scanned >= 3);
        assert!(traced
            .candidates
            .iter()
            .any(|c| c.outcome == CandidateOutcome::Rejected
                && c.stage == CandidateStage::Stage1Bitmask));
        assert!(traced
            .candidates
            .iter()
            .any(|c| c.outcome == CandidateOutcome::Matched));
    }

    #[test]
    fn generichide_is_not_treated_as_network_exception() {
        let list = "\
||max.com^
@@||max.com^$generichide
";
        let engine = Engine::from_filter_list(list, 0);

        // `$generichide` exception must not whitelist XHR network requests
        let xhr = engine.match_request(&RequestContext {
            url: "https://fly.live.cnn.us.prd.media.max.com/live/main.mpd",
            source_url: "https://www.cnn.com/",
            resource_type: ResourceType::XmlHttpRequest,
        });
        assert_eq!(xhr.verdict, Verdict::Blocked);
    }
}
