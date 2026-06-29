//! Error type. `no_std`-friendly: a plain enum, no `String`, no allocation.

use core::fmt;

/// Everything that can make [`crate::verify_and_aggregate`] reject a batch.
///
/// In a zkVM guest a returned `Err` means the program panics / fails to produce
/// a proof — i.e. a dishonest batch simply cannot be proven. So each variant is
/// a soundness boundary, not just a diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// The batch contained no sensor objects; there is nothing to aggregate.
    EmptyBatch,
    /// An object's `epoch` did not match the batch's declared `epoch_id`.
    EpochMismatch,
    /// A public key did not decode as a valid ed25519 verifying key.
    MalformedKey,
    /// A commitment did not decode as a canonical compressed ristretto point.
    MalformedCommitment,
    /// An ElGamal ciphertext point did not decode as a canonical ristretto point.
    MalformedCiphertext,
    /// An object's aggregate-channel data (ciphertexts/proofs) did not match the
    /// number of funder keys.
    AggregateChannelMismatch,
    /// A value-equality proof tying an aggregate ciphertext to its commitment
    /// failed to verify.
    AggregateProofInvalid,
    /// A signature over `(device_id, epoch, counter, C)` failed verification.
    BadSignature,
    /// A contributing device key is not enrolled under the registry root.
    NotEnrolled,
    /// Two objects share a `(device_id, counter)` but commit to *different*
    /// values. A benign duplicate (identical object reaching two exits) is
    /// deduplicated silently; this is the malicious / buggy case and is fatal.
    ConflictingDuplicate,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ProtocolError::EmptyBatch => "empty batch",
            ProtocolError::EpochMismatch => "object epoch does not match batch epoch",
            ProtocolError::MalformedKey => "malformed device public key",
            ProtocolError::MalformedCommitment => "malformed commitment point",
            ProtocolError::MalformedCiphertext => "malformed ElGamal ciphertext point",
            ProtocolError::AggregateChannelMismatch => {
                "aggregate-channel data does not match funder key count"
            }
            ProtocolError::AggregateProofInvalid => "value-equality proof failed",
            ProtocolError::BadSignature => "signature verification failed",
            ProtocolError::NotEnrolled => "device not enrolled under registry root",
            ProtocolError::ConflictingDuplicate => {
                "conflicting commitments for one (device_id, counter)"
            }
        };
        f.write_str(s)
    }
}
