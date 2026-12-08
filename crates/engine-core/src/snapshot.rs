use bytemuck::{Pod, cast_slice};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::index::{CosmeticIndex, DomainTrie, TokenBucket, TokenIndex, TrieNode};
use crate::matcher::{Engine, FlatNetworkRule};

/// Magic bytes identifying a Sieve binary filter snapshot ("ADBL").
pub const SNAPSHOT_MAGIC: [u8; 4] = [0x41, 0x44, 0x42, 0x4C];
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
const SECTION_COUNT: usize = 9;
/// Fixed header size: 4 (magic) + 4 (version) + 32 (sha256) + 4 (rule_count) + 4 (pad)
/// + 9 * 16 (section offset+len pairs) = 192 bytes (64-bit aligned).
const HEADER_SIZE: usize = 48 + SECTION_COUNT * 16;

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot buffer too short ({0} bytes)")]
    TooShort(usize),
    #[error("invalid snapshot magic header")]
    InvalidMagic,
    #[error("unsupported snapshot schema version {0} (expected {SNAPSHOT_SCHEMA_VERSION})")]
    UnsupportedVersion(u32),
    #[error("snapshot SHA-256 checksum mismatch")]
    ChecksumMismatch,
    #[error("corrupt section bounds (section {index}: offset={offset}, len={len})")]
    CorruptSection { index: usize, offset: u64, len: u64 },
    #[error("invalid section alignment or element size for section {0}")]
    InvalidSectionLayout(usize),
    #[error("failed to decode cosmetic metadata section: {0}")]
    CosmeticDecode(String),
}

#[derive(Clone, Debug)]
pub struct SnapshotHeader {
    pub schema_version: u32,
    pub sha256: [u8; 32],
    pub total_rule_count: u32,
}

impl Engine {
    /// Serializes the compiled engine into a deterministic, 64-bit aligned binary snapshot (`.bin`).
    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>, SnapshotError> {
        let cosmetic_bytes = serde_json::to_vec(&self.cosmetic_index)
            .map_err(|e| SnapshotError::CosmeticDecode(e.to_string()))?;

        let sections: [&[u8]; SECTION_COUNT] = [
            cast_slice(&self.domain_trie.nodes),
            cast_slice(&self.domain_trie.rule_ids),
            cast_slice(&self.token_index.buckets),
            cast_slice(&self.token_index.rule_ids),
            cast_slice(&self.token_index.fallback_rule_ids),
            cast_slice(&self.rules),
            cast_slice(&self.domain_hashes),
            &self.strings,
            &cosmetic_bytes,
        ];

        // Compute aligned section directory
        let mut dir = [(0u64, 0u64); SECTION_COUNT];
        let mut cursor = align8(HEADER_SIZE);
        for (i, sec) in sections.iter().enumerate() {
            dir[i] = (cursor as u64, sec.len() as u64);
            cursor = align8(cursor + sec.len());
        }

        let mut out = vec![0u8; cursor];

        // Copy payload blocks
        for (i, sec) in sections.iter().enumerate() {
            let start = dir[i].0 as usize;
            let end = start + sec.len();
            out[start..end].copy_from_slice(sec);
        }

        // Compute SHA-256 over the entire payload region (from HEADER_SIZE to end)
        let mut hasher = Sha256::new();
        hasher.update(&out[HEADER_SIZE..]);
        let digest: [u8; 32] = hasher.finalize().into();

        // Write header
        let total_rules = (self.rules.len()
            + self.cosmetic_index.cosmetic_rules.len()
            + self.cosmetic_index.scriptlet_rules.len()) as u32;

        out[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
        out[4..8].copy_from_slice(&SNAPSHOT_SCHEMA_VERSION.to_le_bytes());
        out[8..40].copy_from_slice(&digest);
        out[40..44].copy_from_slice(&total_rules.to_le_bytes());
        out[44..48].copy_from_slice(&0u32.to_le_bytes());

        for (i, &(offset, len)) in dir.iter().enumerate() {
            let base = 48 + i * 16;
            out[base..base + 8].copy_from_slice(&offset.to_le_bytes());
            out[base + 8..base + 16].copy_from_slice(&len.to_le_bytes());
        }

        Ok(out)
    }

    /// Reads the header metadata from a binary snapshot without loading payload buffers.
    pub fn inspect_snapshot_header(bytes: &[u8]) -> Result<SnapshotHeader, SnapshotError> {
        if bytes.len() < HEADER_SIZE {
            return Err(SnapshotError::TooShort(bytes.len()));
        }
        if bytes[0..4] != SNAPSHOT_MAGIC {
            return Err(SnapshotError::InvalidMagic);
        }
        let schema_version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(SnapshotError::UnsupportedVersion(schema_version));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[8..40]);
        let total_rule_count = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
        Ok(SnapshotHeader {
            schema_version,
            sha256,
            total_rule_count,
        })
    }

    /// Deserializes a compiled `Engine` from a binary `.bin` snapshot using typed slice casts.
    pub fn from_snapshot_bytes(
        bytes: &[u8],
        verify_checksum: bool,
    ) -> Result<Self, SnapshotError> {
        let header = Self::inspect_snapshot_header(bytes)?;

        if verify_checksum {
            let mut hasher = Sha256::new();
            hasher.update(&bytes[HEADER_SIZE..]);
            let computed: [u8; 32] = hasher.finalize().into();
            if computed != header.sha256 {
                return Err(SnapshotError::ChecksumMismatch);
            }
        }

        let mut slices: [&[u8]; SECTION_COUNT] = [&[]; SECTION_COUNT];
        for (i, slot) in slices.iter_mut().enumerate() {
            let base = 48 + i * 16;
            let offset = u64::from_le_bytes(bytes[base..base + 8].try_into().unwrap());
            let len = u64::from_le_bytes(bytes[base + 8..base + 16].try_into().unwrap());
            let start = offset as usize;
            let end = start.checked_add(len as usize).ok_or(SnapshotError::CorruptSection {
                index: i,
                offset,
                len,
            })?;
            if end > bytes.len() || start < HEADER_SIZE {
                return Err(SnapshotError::CorruptSection {
                    index: i,
                    offset,
                    len,
                });
            }
            *slot = &bytes[start..end];
        }

        let trie_nodes: Vec<TrieNode> = read_pod_vec(slices[0], 0)?;
        let trie_rule_ids: Vec<u32> = read_pod_vec(slices[1], 1)?;
        let token_buckets: Vec<TokenBucket> = read_pod_vec(slices[2], 2)?;
        let token_rule_ids: Vec<u32> = read_pod_vec(slices[3], 3)?;
        let fallback_rule_ids: Vec<u32> = read_pod_vec(slices[4], 4)?;
        let rules: Vec<FlatNetworkRule> = read_pod_vec(slices[5], 5)?;
        let domain_hashes: Vec<u64> = read_pod_vec(slices[6], 6)?;
        let strings = slices[7].to_vec();

        let mut cosmetic_index: CosmeticIndex = serde_json::from_slice(slices[8])
            .map_err(|e| SnapshotError::CosmeticDecode(e.to_string()))?;
        cosmetic_index.rebuild_runtime_indexes();

        let mut engine = Self {
            rules,
            domain_hashes,
            strings,
            domain_trie: DomainTrie::from_raw(trie_nodes, trie_rule_ids),
            token_index: TokenIndex::from_raw(token_buckets, token_rule_ids, fallback_rule_ids),
            cosmetic_index,
            regexes: std::collections::HashMap::new(),
            sandbox_overlay: None,
        };
        engine.rebuild_regex_cache();
        Ok(engine)
    }
}

#[inline]
const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn read_pod_vec<T: Pod>(raw: &[u8], section_index: usize) -> Result<Vec<T>, SnapshotError> {
    let elem_size = std::mem::size_of::<T>();
    if !raw.len().is_multiple_of(elem_size) {
        return Err(SnapshotError::InvalidSectionLayout(section_index));
    }
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    // Fast path: aligned direct cast; fallback handles unaligned slices safely (e.g. JS Uint8Array offsets).
    match bytemuck::try_cast_slice::<u8, T>(raw) {
        Ok(slice) => Ok(slice.to_vec()),
        Err(_) => {
            let count = raw.len() / elem_size;
            let mut out = vec![T::zeroed(); count];
            bytemuck::cast_slice_mut::<T, u8>(&mut out).copy_from_slice(raw);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ResourceType;
    use crate::matcher::{RequestContext, Verdict};

    #[test]
    fn snapshot_roundtrip_preserves_exact_verdicts_and_cosmetics() {
        let list = include_str!("../../../lists/starter-rules.txt");
        let original = Engine::from_filter_list(list, 0);
        let bytes = original.to_snapshot_bytes().unwrap();

        assert_eq!(&bytes[0..4], &SNAPSHOT_MAGIC);
        let loaded = Engine::from_snapshot_bytes(&bytes, true).unwrap();

        assert_eq!(loaded.stats().network_rule_count, original.stats().network_rule_count);
        assert_eq!(loaded.stats().cosmetic_rule_count, original.stats().cosmetic_rule_count);

        let r1 = loaded.match_request(&RequestContext {
            url: "https://googleads.g.doubleclick.net/pagead/ads",
            source_url: "https://news.example.com/",
            resource_type: ResourceType::Script,
        });
        assert_eq!(r1.verdict, Verdict::Blocked);

        let r2 = loaded.match_request(&RequestContext {
            url: "https://videoplatform.test/ad-broker.js",
            source_url: "https://videoplatform.test/watch",
            resource_type: ResourceType::Script,
        });
        assert_eq!(r2.verdict, Verdict::Redirected);
        assert_eq!(r2.redirect_target.as_deref(), Some("noopjs"));

        let cos = loaded.cosmetic_for_hostname("videoplatform.test");
        assert!(cos.css_selectors.contains(&"div[data-ad-slot]".to_string()));
        assert!(!cos.procedural.is_empty());

        let scr = loaded.scriptlets_for_hostname("videoplatform.test");
        assert!(scr.iter().any(|s| s.canonical_name == "set-constant"));
    }

    #[test]
    fn detects_corrupted_snapshot_checksum() {
        let engine = Engine::from_filter_list("||doubleclick.net^\n", 0);
        let mut bytes = engine.to_snapshot_bytes().unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        assert!(matches!(
            Engine::from_snapshot_bytes(&bytes, true),
            Err(SnapshotError::ChecksumMismatch)
        ));
    }
}
