//! The enrolled-device registry.
//!
//! On Ethereum this is a hash-tree root over the enrolled device keys. The guest
//! is given only the root (a public input) and, per contributing object, a
//! branch proving `(device_id, pubkey)` is enrolled — so it checks membership
//! without holding the whole set.
//!
//! Initial leaf = `H(device_id ‖ pubkey)`. Key rotation / revocation
//! (`active-until-epoch`) is left for later milestones; the leaf format is
//! versioned so it can grow.

use crate::hashtree::{self, HashTreeBranch};
use crate::types::DeviceId;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const LEAF_TAG: &[u8] = b"loranet/registry/leaf/v1";

/// One enrolled device: its id and ed25519 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    pub device_id: DeviceId,
    pub pubkey: [u8; 32],
}

/// The canonical leaf hash for a `(device_id, pubkey)` pair.
pub fn enrollment_leaf(device_id: DeviceId, pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LEAF_TAG);
    h.update(device_id.to_bytes());
    h.update(pubkey);
    h.finalize().into()
}

/// Check a device's enrollment proof against a trusted registry root. This is
/// exactly what the guest runs for each contributing object.
pub fn verify_enrollment(
    root: &[u8; 32],
    device_id: DeviceId,
    pubkey: &[u8; 32],
    branch: &HashTreeBranch,
) -> bool {
    let leaf = enrollment_leaf(device_id, pubkey);
    &branch.root_from_leaf(leaf) == root
}

/// The full registry, held off-chain by whoever maintains enrollment. Produces
/// the on-chain root and the per-device branches sensors carry in their objects.
#[derive(Clone, Debug)]
pub struct RegistryTree {
    /// Sorted by `device_id`; leaf order matches this.
    entries: Vec<RegistryEntry>,
    leaves: Vec<[u8; 32]>,
}

impl RegistryTree {
    /// Build from an unordered set of entries. Sorting by `device_id` makes the
    /// root deterministic regardless of enrollment order. A repeated
    /// `device_id` is a caller bug and panics.
    pub fn new(mut entries: Vec<RegistryEntry>) -> Self {
        entries.sort_by_key(|e| e.device_id);
        for w in entries.windows(2) {
            assert_ne!(w[0].device_id, w[1].device_id, "duplicate device_id in registry");
        }
        let leaves = entries
            .iter()
            .map(|e| enrollment_leaf(e.device_id, &e.pubkey))
            .collect();
        Self { entries, leaves }
    }

    /// The root that lands on-chain.
    pub fn root(&self) -> [u8; 32] {
        hashtree::root(&self.leaves)
    }

    /// The inclusion proof for `device_id`, or `None` if it is not enrolled.
    pub fn branch_for(&self, device_id: DeviceId) -> Option<HashTreeBranch> {
        let idx = self.entries.iter().position(|e| e.device_id == device_id)?;
        Some(hashtree::branch(&self.leaves, idx))
    }

    pub fn entries(&self) -> &[RegistryEntry] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, k: u8) -> RegistryEntry {
        RegistryEntry { device_id: DeviceId(id), pubkey: [k; 32] }
    }

    #[test]
    fn root_is_order_independent() {
        let a = RegistryTree::new(alloc::vec![entry(1, 1), entry(2, 2), entry(3, 3)]);
        let b = RegistryTree::new(alloc::vec![entry(3, 3), entry(1, 1), entry(2, 2)]);
        assert_eq!(a.root(), b.root());
    }

    #[test]
    fn enrolled_devices_verify_unenrolled_do_not() {
        let tree = RegistryTree::new(alloc::vec![entry(1, 1), entry(2, 2), entry(7, 7)]);
        let root = tree.root();

        let branch = tree.branch_for(DeviceId(7)).expect("enrolled");
        assert!(verify_enrollment(&root, DeviceId(7), &[7u8; 32], &branch));

        // Right device, wrong key → fails (the leaf binds both).
        assert!(!verify_enrollment(&root, DeviceId(7), &[8u8; 32], &branch));
        // Unenrolled device has no branch at all.
        assert!(tree.branch_for(DeviceId(99)).is_none());
    }
}
