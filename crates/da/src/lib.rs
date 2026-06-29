//! Data availability for the per-epoch backing payload.
//!
//! What's published each epoch (so funders can audit and the aggregate can be
//! read) is the [`DaPayload`]: per-sensor public entries, the individual `(v, r)`
//! openings, and the summed per-funder aggregate ciphertexts. Its hash /
//! versioned hash is committed on-chain as `da_hash`.
//!
//! Data availability is via EIP-4844 blobs, and publication is *atomic with
//! finalization*: the backing payload rides the epoch's `submitEpoch`
//! transaction as a blob, and the contract refuses to finalize unless that blob
//! is present ([`build_sidecar`] makes it; the chain layer attaches it).
//! Retrieval is the auditor path via the beacon node ([`BlobFetcher`]). Blobs
//! prune in ~18 days, acceptable because an auditing funder pulls them within
//! that window. There is no non-blob backend — testing runs against the local
//! testnet's consensus layer.
//!
//! The structured [`DaPayload`] (de)serialization lives here so both the
//! orchestrator (writer) and funder (reader) share it.

mod blob;

pub use blob::{build_blob_artifacts, BlobArtifacts, BlobFetcher};
// The canonical DA payload is defined in `protocol` (the guest builds it too);
// re-export for the host/funder.
pub use protocol::{DaPayload, DaSite};

/// The on-chain commitment to a published payload (the blob versioned hash).
pub type DaHash = [u8; 32];
