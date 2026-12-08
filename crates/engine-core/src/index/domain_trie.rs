use bytemuck::{Pod, Zeroable};
use smallvec::SmallVec;
use std::collections::BTreeMap;
use xxhash_rust::xxh64::xxh64;

/// Contiguous, arena-allocated node for the reversed-domain radix trie.
/// Fixed 24-byte `#[repr(C)]` layout enabling zero-copy snapshot casting via `bytemuck`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct TrieNode {
    /// xxHash64 of lowercased DNS label (`0` for root).
    pub label_hash: u64,
    /// Start index in `nodes` of this node's children (sorted by `label_hash`).
    pub first_child: u32,
    /// Number of direct children.
    pub child_count: u32,
    /// Start index in `rule_ids` for rules anchored at this domain.
    pub rule_offset: u32,
    /// Number of rule IDs stored at this domain.
    pub rule_count: u32,
}

/// Arena-allocated reversed-domain trie (`com` -> `example` -> `ads`).
#[derive(Clone, Debug, Default)]
pub struct DomainTrie {
    pub nodes: Vec<TrieNode>,
    pub rule_ids: Vec<u32>,
}

#[derive(Default)]
struct BuildNode {
    children: BTreeMap<u64, BuildNode>,
    rules: Vec<u32>,
}

impl DomainTrie {
    /// Compiles an iterator of `(domain_str, rule_id)` pairs into a cache-local BFS arena trie.
    pub fn build<'a>(entries: impl IntoIterator<Item = (&'a str, u32)>) -> Self {
        let mut root = BuildNode::default();

        for (domain, rule_id) in entries {
            let clean = domain.trim().trim_matches('.');
            if clean.is_empty() {
                continue;
            }
            let mut cur = &mut root;
            for label in clean.rsplit('.') {
                if label.is_empty() {
                    continue;
                }
                let h = hash_label(label);
                cur = cur.children.entry(h).or_default();
            }
            cur.rules.push(rule_id);
        }

        // Flatten into contiguous BFS arena so every node's children are adjacent & sorted.
        let mut nodes: Vec<TrieNode> = Vec::new();
        let mut rule_ids: Vec<u32> = Vec::new();

        // Queue holds (index_in_nodes, &BuildNode)
        let mut queue: Vec<(usize, &BuildNode)> = Vec::new();
        nodes.push(TrieNode::default());
        queue.push((0, &root));

        let mut head = 0;
        while head < queue.len() {
            let (node_idx, bnode) = queue[head];
            head += 1;

            // Emit rule IDs for this node
            let rule_offset = rule_ids.len() as u32;
            if !bnode.rules.is_empty() {
                let mut deduped = bnode.rules.clone();
                deduped.sort_unstable();
                deduped.dedup();
                rule_ids.extend_from_slice(&deduped);
            }
            let rule_count = rule_ids.len() as u32 - rule_offset;

            let first_child = nodes.len() as u32;
            let child_count = bnode.children.len() as u32;

            // BTreeMap iterates in sorted `label_hash` order.
            for (&label_hash, child) in &bnode.children {
                let child_idx = nodes.len();
                nodes.push(TrieNode {
                    label_hash,
                    first_child: 0,
                    child_count: 0,
                    rule_offset: 0,
                    rule_count: 0,
                });
                queue.push((child_idx, child));
            }

            nodes[node_idx].first_child = first_child;
            nodes[node_idx].child_count = child_count;
            nodes[node_idx].rule_offset = rule_offset;
            nodes[node_idx].rule_count = rule_count;
        }

        Self { nodes, rule_ids }
    }

    /// Reconstructs a `DomainTrie` directly from flat snapshot slices.
    pub fn from_raw(nodes: Vec<TrieNode>, rule_ids: Vec<u32>) -> Self {
        Self { nodes, rule_ids }
    }

    /// Traverses `hostname` in reverse label order in O(L) time, pushing all matching rule IDs
    /// (for exact host and all ancestor suffixes) into `out`.
    #[inline]
    pub fn lookup_into(&self, hostname: &str, out: &mut SmallVec<[u32; 32]>) {
        if self.nodes.is_empty() || hostname.is_empty() {
            return;
        }
        let clean = hostname.trim_matches('.');
        if clean.is_empty() {
            return;
        }

        let mut cur_idx = 0usize;
        // Root-level rules (if any)
        self.push_node_rules(cur_idx, out);

        for label in clean.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            let node = &self.nodes[cur_idx];
            if node.child_count == 0 {
                break;
            }
            let target_hash = hash_label(label);
            let start = node.first_child as usize;
            let end = start + node.child_count as usize;
            let children = &self.nodes[start..end];

            let found = if children.len() <= 8 {
                children.iter().position(|c| c.label_hash == target_hash)
            } else {
                children
                    .binary_search_by_key(&target_hash, |c| c.label_hash)
                    .ok()
            };

            match found {
                Some(rel_idx) => {
                    cur_idx = start + rel_idx;
                    self.push_node_rules(cur_idx, out);
                }
                None => break,
            }
        }
    }

    #[inline]
    fn push_node_rules(&self, node_idx: usize, out: &mut SmallVec<[u32; 32]>) {
        let node = &self.nodes[node_idx];
        if node.rule_count > 0 {
            let start = node.rule_offset as usize;
            let end = start + node.rule_count as usize;
            out.extend_from_slice(&self.rule_ids[start..end]);
        }
    }
}

#[inline]
fn hash_label(label: &str) -> u64 {
    if label.bytes().all(|b| !b.is_ascii_uppercase()) {
        xxh64(label.as_bytes(), 0xD0A1_0001)
    } else {
        let mut buf = [0u8; 64];
        if label.len() <= buf.len() {
            for (i, b) in label.bytes().enumerate() {
                buf[i] = b.to_ascii_lowercase();
            }
            xxh64(&buf[..label.len()], 0xD0A1_0001)
        } else {
            let lower = label.to_ascii_lowercase();
            xxh64(lower.as_bytes(), 0xD0A1_0001)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reversed_radix_trie_matches_exact_and_ancestor_domains() {
        let trie = DomainTrie::build([
            ("example.com", 10),
            ("ads.example.com", 20),
            ("doubleclick.net", 30),
        ]);

        let mut out = SmallVec::new();
        trie.lookup_into("sub.ads.example.com", &mut out);
        assert_eq!(out.as_slice(), &[10, 20]);

        out.clear();
        trie.lookup_into("EXAMPLE.COM", &mut out);
        assert_eq!(out.as_slice(), &[10]);

        out.clear();
        trie.lookup_into("notexample.com", &mut out);
        assert!(out.is_empty());
    }
}
