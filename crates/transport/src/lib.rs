//! Transport: how sensor objects get from sources to a prover/exit.
//!
//! The walking skeleton uses [`DirectTransport`] — an in-memory queue with no
//! loss, latency, or topology. The deterministic discrete-event mesh simulator
//! implements the same [`Transport`] trait later and swaps in to tell the
//! resilience story (downed nodes, redundant exits), with no changes upstream.

use protocol::SensorObject;

/// Moves sensor objects from sources to a prover/exit. Implementations dedup by
/// `(device_id, counter)` when draining, so the same reading reaching multiple
/// exits is collapsed before it ever reaches the prover.
pub trait Transport {
    /// Hand a sensor object to the transport.
    fn submit(&mut self, obj: SensorObject);
    /// Take everything queued for an exit, deduplicated by `(device_id, counter)`.
    fn drain_for_exit(&mut self) -> Vec<SensorObject>;
}

/// Lossless in-memory transport for the headless skeleton.
#[derive(Default)]
pub struct DirectTransport {
    queued: Vec<SensorObject>,
}

impl DirectTransport {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Transport for DirectTransport {
    fn submit(&mut self, obj: SensorObject) {
        self.queued.push(obj);
    }

    fn drain_for_exit(&mut self) -> Vec<SensorObject> {
        // Dedup by (device_id, counter), keeping the first occurrence. The
        // protocol layer also dedups (and rejects conflicts); doing it here too
        // keeps the batch tidy and mirrors what a real exit node would do.
        let drained = std::mem::take(&mut self.queued);
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(drained.len());
        for obj in drained {
            if seen.insert(obj.dedup_key()) {
                out.push(obj);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Building real signed objects needs the sensor crate; here we only check
    // the queue/dedup mechanics, so a tiny object factory suffices.
    fn obj(device_id: u64, counter: u64) -> SensorObject {
        SensorObject {
            device_id: protocol::DeviceId(device_id),
            epoch: 1,
            counter,
            commitment: protocol::CompressedRistretto([0u8; 32]),
            signature: [0u8; 64],
            pubkey: [0u8; 32],
            enrollment: protocol::hashtree::HashTreeBranch { index: 0, siblings: Vec::new() },
            aggregate_cts: Vec::new(),
            equality_proofs: Vec::new(),
            openings: Vec::new(),
        }
    }

    #[test]
    fn drains_and_dedups_by_key() {
        let mut t = DirectTransport::new();
        t.submit(obj(0, 0));
        t.submit(obj(1, 0));
        t.submit(obj(0, 0)); // duplicate reaching a second exit
        let drained = t.drain_for_exit();
        assert_eq!(drained.len(), 2);
        // Drained queue is empty afterward.
        assert!(t.drain_for_exit().is_empty());
    }
}
