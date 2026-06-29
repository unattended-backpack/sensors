//! A small binary hash tree over 32-byte leaves, used for both the registry
//! root and the per-site sealed-entry root.
//!
//! Hashing is SHA-256 with distinct domain tags for leaves vs. internal nodes,
//! so a leaf hash can never be confused for an internal node (second-preimage
//! hardening). Odd levels duplicate their last node.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const NODE_TAG: &[u8] = b"loranet/hashtree/node/v1";

/// Hash two child digests into their parent.
fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NODE_TAG);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The hash-tree root over `leaves`.
///
/// Convention: an empty slice yields the all-zero root, and a single leaf is its
/// own root (no hashing). Both branches matter for callers that may pass tiny
/// sets in tests.
pub fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            // Duplicate the last node to pair it.
            let last = *level.last().unwrap();
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_node(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// An inclusion proof: the sibling hashes from a leaf up to the root, plus the
/// leaf's index (whose bits say whether each sibling sits on the left or right).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HashTreeBranch {
    pub index: usize,
    pub siblings: Vec<[u8; 32]>,
}

impl HashTreeBranch {
    /// Recompute the root implied by this branch and a given leaf. Compare it to
    /// the trusted root to check membership.
    pub fn root_from_leaf(&self, leaf: [u8; 32]) -> [u8; 32] {
        let mut node = leaf;
        let mut idx = self.index;
        for sib in &self.siblings {
            node = if idx % 2 == 0 {
                hash_node(&node, sib)
            } else {
                hash_node(sib, &node)
            };
            idx /= 2;
        }
        node
    }
}

/// Build the inclusion proof for `leaves[index]`. Mirrors [`root`] exactly,
/// including the duplicate-last rule for odd levels.
pub fn branch(leaves: &[[u8; 32]], index: usize) -> HashTreeBranch {
    assert!(index < leaves.len(), "leaf index out of range");
    let mut siblings = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut idx = index;
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let sib = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
        siblings.push(level[sib]);

        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_node(&pair[0], &pair[1]));
        }
        level = next;
        idx /= 2;
    }
    HashTreeBranch { index, siblings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(i: u8) -> [u8; 32] {
        let mut l = [0u8; 32];
        l[0] = i;
        l
    }

    #[test]
    fn single_leaf_is_its_own_root() {
        let leaves = [leaf(1)];
        assert_eq!(root(&leaves), leaf(1));
        assert!(branch(&leaves, 0).siblings.is_empty());
    }

    #[test]
    fn branches_verify_for_every_index() {
        // Exercise both even and odd level sizes.
        for n in 1..=9usize {
            let leaves: Vec<[u8; 32]> = (0..n as u8).map(leaf).collect();
            let r = root(&leaves);
            for i in 0..n {
                let b = branch(&leaves, i);
                assert_eq!(b.root_from_leaf(leaves[i]), r, "n={n} i={i}");
            }
        }
    }

    #[test]
    fn wrong_leaf_fails_verification() {
        let leaves: Vec<[u8; 32]> = (0..5u8).map(leaf).collect();
        let r = root(&leaves);
        let b = branch(&leaves, 2);
        assert_ne!(b.root_from_leaf(leaf(99)), r);
    }
}
