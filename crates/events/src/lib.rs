//! The event stream: the seam between the simulation engine and the
//! visualization.
//!
//! Every meaningful step emits one [`Event`], appended to a replayable
//! JSON-lines log. The engine only ever *writes* events; the visualization only
//! ever *reads* them. This crate therefore depends on nothing else in the
//! workspace — callers convert their domain types (commitments, roots) into the
//! plain strings/numbers here, keeping the viz free of any crypto dependency.
//!
//! Hashes and commitments are carried as `0x`-prefixed hex strings so the log is
//! human-readable and trivially consumed by a web front end.

use serde::{Deserialize, Serialize};
use std::io::{self, Write};

/// One record in the event stream. `kind` tags the variant in JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum Event {
    /// A sensor produced and signed a sealed reading.
    SensorSigned { device_id: u64, epoch: u64, commitment: String },
    /// A sensor object moved from one node toward an exit.
    PacketSent { from: String, to: String },
    /// A sensor object arrived at a node.
    PacketDelivered { node: String },
    /// A duplicate `(device_id, counter)` was collapsed at aggregation.
    Deduped { device_id: u64, counter: u64 },
    /// The prover summed the commitments into the sealed aggregate.
    Aggregated { count: u64, summed_commitment: String },
    /// Proof generation began (the "generating proof" demo moment).
    ProofStarted,
    /// Proof generation finished.
    ProofComplete { proof_id: String, ms: u64 },
    /// The proof + outputs were submitted to L1.
    Submitted { tx: String },
    /// The on-chain epoch state advanced.
    StateAdvanced { epoch: u64, root: String },
    /// A funder decrypted and revealed a value (the seal coming off).
    FunderDecrypted { who: String, scope: String, value: u64 },
}

/// Appends events to a writer as JSON lines (one compact object per line),
/// flushing each so a live consumer sees them immediately.
pub struct Emitter<W: Write> {
    writer: W,
}

impl<W: Write> Emitter<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }

    /// Serialize one event as a single line and flush.
    pub fn emit(&mut self, event: &Event) -> io::Result<()> {
        serde_json::to_writer(&mut self.writer, event)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_round_trips_and_is_one_line_per_event() {
        let mut buf = Vec::new();
        {
            let mut em = Emitter::new(&mut buf);
            em.emit(&Event::ProofStarted).unwrap();
            em.emit(&Event::FunderDecrypted {
                who: "funder-0".into(),
                scope: "aggregate".into(),
                value: 260,
            })
            .unwrap();
        }
        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        // Each line parses back to an Event.
        for line in lines {
            let _: Event = serde_json::from_str(line).unwrap();
        }
    }
}
