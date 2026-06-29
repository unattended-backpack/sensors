//! Signature binding.
//!
//! Each device signs the canonical serialization of `(device_id, epoch,
//! counter, C)` with its enrolled ed25519 key. The guest verifies it. Binding
//! the counter and device id is what gives replay/dedup detection; binding `C`
//! is what stops a device from later claiming it committed to something else.
//!
//! This module **verifies only** — signing lives host-side in the `sensor`
//! crate, keeping all RNG out of the guest path.

use crate::error::ProtocolError;
use crate::types::DeviceId;
use alloc::vec::Vec;
use curve25519_dalek::ristretto::CompressedRistretto;
use ed25519_dalek::{Signature, VerifyingKey};

/// Domain tag so a device signature can never be replayed as some other kind of
/// ed25519 message. Part of the frozen wire format.
const SIG_DOMAIN: &[u8] = b"loranet/sensor-reading/v1";

/// The exact bytes a device signs (and the guest reconstructs and verifies).
///
/// Layout: `SIG_DOMAIN ‖ device_id_le(8) ‖ epoch_le(8) ‖ counter_le(8) ‖ C(32)`.
/// Fixed-width little-endian fields make it unambiguous without a length prefix.
pub fn signing_message(
    device_id: DeviceId,
    epoch: u64,
    counter: u64,
    commitment: &CompressedRistretto,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_DOMAIN.len() + 8 + 8 + 8 + 32);
    m.extend_from_slice(SIG_DOMAIN);
    m.extend_from_slice(&device_id.to_bytes());
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&counter.to_le_bytes());
    m.extend_from_slice(commitment.as_bytes());
    m
}

/// Verify `signature` over `(device_id, epoch, counter, commitment)` under
/// `pubkey`. Uses `verify_strict` to reject the malleable / small-order edge
/// cases ed25519 otherwise allows.
pub fn verify_signature(
    pubkey: &[u8; 32],
    device_id: DeviceId,
    epoch: u64,
    counter: u64,
    commitment: &CompressedRistretto,
    signature: &[u8; 64],
) -> Result<(), ProtocolError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| ProtocolError::MalformedKey)?;
    let sig = Signature::from_bytes(signature);
    let msg = signing_message(device_id, epoch, counter, commitment);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| ProtocolError::BadSignature)
}
