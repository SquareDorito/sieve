use bytemuck::{Pod, Zeroable};
use smallvec::SmallVec;
use std::collections::HashMap;
use xxhash_rust::xxh32::xxh32;

/// Universal high-frequency stop tokens discarded from rare-token indexing.
const STOP_TOKENS: &[&str] = &[
    "http", "https", "www", "com", "net", "org", "html", "htm", "php", "asp", "jsp", "index",
    "cdn", "static", "assets", "default", "common", "public", "files", "media", "images", "img",
    "css", "json", "xml", "api", "app", "web",
];

/// Flat 16-byte `#[repr(C)]` bucket entry for zero-copy snapshot loading.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct TokenBucket {
    pub token_hash: u32,
    pub rule_offset: u32,
    pub rule_count: u32,
    pub _pad: u32,
}

/// Inverted index mapping rarest token hashes to candidate rule ID slices.
#[derive(Clone, Debug, Default)]
pub struct TokenIndex {
    /// Sorted by `token_hash` for O(log N) cache-friendly binary search.
    pub buckets: Vec<TokenBucket>,
    pub rule_ids: Vec<u32>,
    /// Rules that contain no indexable literal token (e.g., pure regexes or `$removeparam`-only rules).
    pub fallback_rule_ids: Vec<u32>,
}

impl TokenIndex {
    /// Builds a rare-token inverted index from `(rule_id, pattern_str, is_regex)` tuples.
    pub fn build<'a>(entries: impl IntoIterator<Item = (u32, &'a str, bool)>) -> Self {
        let mut extracted: Vec<(u32, SmallVec<[u32; 8]>)> = Vec::new();
        let mut freq: HashMap<u32, u32> = HashMap::new();

        for (rule_id, pattern, is_regex) in entries {
            let tokens = if is_regex {
                extract_regex_literal_tokens(pattern)
            } else {
                extract_pattern_tokens(pattern)
            };
            for &t in &tokens {
                *freq.entry(t).or_insert(0) += 1;
            }
            extracted.push((rule_id, tokens));
        }

        let mut grouped: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut fallback_rule_ids: Vec<u32> = Vec::new();

        for (rule_id, tokens) in extracted {
            if let Some(&rarest) = tokens.iter().min_by_key(|&&t| (freq[&t], t)) {
                grouped.entry(rarest).or_default().push(rule_id);
            } else {
                fallback_rule_ids.push(rule_id);
            }
        }

        let mut keys: Vec<u32> = grouped.keys().copied().collect();
        keys.sort_unstable();

        let mut buckets = Vec::with_capacity(keys.len());
        let mut rule_ids = Vec::new();

        for token_hash in keys {
            let mut ids = grouped.remove(&token_hash).unwrap_or_default();
            ids.sort_unstable();
            ids.dedup();
            let offset = rule_ids.len() as u32;
            let count = ids.len() as u32;
            rule_ids.extend_from_slice(&ids);
            buckets.push(TokenBucket {
                token_hash,
                rule_offset: offset,
                rule_count: count,
                _pad: 0,
            });
        }

        fallback_rule_ids.sort_unstable();
        fallback_rule_ids.dedup();

        Self {
            buckets,
            rule_ids,
            fallback_rule_ids,
        }
    }

    pub fn from_raw(
        buckets: Vec<TokenBucket>,
        rule_ids: Vec<u32>,
        fallback_rule_ids: Vec<u32>,
    ) -> Self {
        Self {
            buckets,
            rule_ids,
            fallback_rule_ids,
        }
    }

    /// Tokenizes a runtime URL and pushes all candidate rule IDs (plus fallback rules) into `out`.
    #[inline]
    pub fn lookup_url_into(&self, url: &str, out: &mut SmallVec<[u32; 32]>) {
        if !self.buckets.is_empty() {
            let tokens = extract_url_tokens(url);
            for tok in tokens {
                if let Ok(idx) = self.buckets.binary_search_by_key(&tok, |b| b.token_hash) {
                    let bucket = &self.buckets[idx];
                    let start = bucket.rule_offset as usize;
                    let end = start + bucket.rule_count as usize;
                    out.extend_from_slice(&self.rule_ids[start..end]);
                }
            }
        }
        out.extend_from_slice(&self.fallback_rule_ids);
    }

    /// Looks up exact pre-hashed tokens (used by generic cosmetic class/id lookup).
    #[inline]
    pub fn lookup_hashes_into(&self, hashes: &[u32], out: &mut SmallVec<[u32; 32]>) {
        for &tok in hashes {
            if let Ok(idx) = self.buckets.binary_search_by_key(&tok, |b| b.token_hash) {
                let bucket = &self.buckets[idx];
                let start = bucket.rule_offset as usize;
                let end = start + bucket.rule_count as usize;
                out.extend_from_slice(&self.rule_ids[start..end]);
            }
        }
    }
}

/// Computes a case-insensitive 32-bit xxHash for a token.
#[inline]
pub fn hash_token(token: &str) -> u32 {
    if token.bytes().all(|b| !b.is_ascii_uppercase()) {
        xxh32(token.as_bytes(), 0x51E7_0001)
    } else {
        let mut buf = [0u8; 64];
        if token.len() <= buf.len() {
            for (i, b) in token.bytes().enumerate() {
                buf[i] = b.to_ascii_lowercase();
            }
            xxh32(&buf[..token.len()], 0x51E7_0001)
        } else {
            let lower = token.to_ascii_lowercase();
            xxh32(lower.as_bytes(), 0x51E7_0001)
        }
    }
}

#[inline]
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_stop_token(tok: &str) -> bool {
    STOP_TOKENS.iter().any(|s| s.eq_ignore_ascii_case(tok))
}

/// Extracts indexable alphanumeric tokens (len >= 3) from a filter pattern,
/// excluding tokens adjacent to `*` wildcards (which could match partial words).
fn extract_pattern_tokens(pattern: &str) -> SmallVec<[u32; 8]> {
    let bytes = pattern.as_bytes();
    let mut out = SmallVec::new();
    let mut i = 0;

    while i < bytes.len() {
        if !is_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            i += 1;
        }
        let end = i;

        // Skip partial tokens glued directly to `*` wildcards (e.g. `ad*banner` -> skip `banner`
        // if URL might have `mybanner` as one token).
        let left_wildcard = start > 0 && bytes[start - 1] == b'*';
        let right_wildcard = end < bytes.len() && bytes[end] == b'*';
        if left_wildcard || right_wildcard {
            continue;
        }

        // Skip tokens right at unanchored edges unless bounded by separator/anchor?
        // In EasyList, `/banner.js` has `/` before `banner` and `.` after `banner`.
        // Only require boundary at both ends if pattern has non-separator prefix/suffix,
        // wait: if pattern is `banner.js` (no leading separator), `mybanner.js` would tokenize as
        // `mybanner` instead of `banner`. So only index tokens delimited on both sides OR length >= 3
        // when bounded by non-alnum characters.
        let left_bounded = start > 0 && !is_token_byte(bytes[start - 1]);
        let right_bounded = end < bytes.len() && !is_token_byte(bytes[end]);
        if !(left_bounded && right_bounded) {
            continue;
        }

        let slice = &pattern[start..end];
        if slice.len() >= 3 && !is_stop_token(slice) {
            let h = hash_token(slice);
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// Conservatively extracts guaranteed literal tokens from simple regexes (no top-level `|`).
fn extract_regex_literal_tokens(regex: &str) -> SmallVec<[u32; 8]> {
    // If regex uses alternation or optional quantifiers broadly, fall back to full scan safely.
    if regex.contains('|') || regex.contains('?') || regex.contains('*') {
        return SmallVec::new();
    }
    extract_pattern_tokens(regex)
}

/// Extracts all alphanumeric tokens (len >= 3) from a runtime URL.
pub fn extract_url_tokens(url: &str) -> SmallVec<[u32; 32]> {
    let bytes = url.as_bytes();
    let mut out = SmallVec::new();
    let mut i = 0;

    while i < bytes.len() {
        if !is_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            i += 1;
        }
        if i - start >= 3 {
            let slice = &url[start..i];
            if !is_stop_token(slice) {
                let h = hash_token(slice);
                if !out.contains(&h) {
                    out.push(h);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rare_token_indexing_prunes_candidates() {
        let index = TokenIndex::build([
            (1, "/ad-delivery.net/loader.js", false),
            (2, "/prebid/hb-*.js", false),
            (3, "/telemetry/beacon^", false),
            (4, "", false), // fallback
        ]);

        let mut out = SmallVec::new();
        index.lookup_url_into("https://cdn.site.test/telemetry/beacon?x=1", &mut out);
        assert!(out.contains(&3));
        assert!(out.contains(&4));
        assert!(!out.contains(&1));
        assert!(!out.contains(&2));
    }
}
