//! The encrypted opening channel — the only path by which `(v, r)` ever leaves
//! a sensor.
//!
//! A sensor commits to `v` (sealed, public) and separately encrypts the
//! *opening* `(v, r)` to the funder set. The opening, not just `v`, is required:
//! a funder recomputes `v·G + r·H` and checks it equals the on-chain commitment,
//! so a value alone would be unverifiable and a cheating device could whisper a
//! different `v` than it committed.
//!
//! Scheme: an anonymous "sealed box". A fresh ephemeral x25519 key per ciphertext
//! does ECDH with the recipient's public key; the shared secret is run through
//! SHA-512 (with the two public keys bound in) to derive a one-time
//! ChaCha20-Poly1305 key + nonce. Because the key is unique per message the
//! nonce need not be stored — the recipient re-derives both from the ephemeral
//! public key carried in the ciphertext.
//!
//! This is the 1-of-3 form: the sensor seals the opening once per funder, so any
//! single funder can open alone. A 2-of-3 threshold form comes later.

use protocol::Scalar;

use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, Key, KeyInit, Nonce};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

/// A funder's long-term encryption public key.
pub type FunderPublicKey = PublicKey;
/// A funder's long-term encryption secret key (held only by that funder).
pub type FunderSecret = StaticSecret;

const KDF_DOMAIN: &[u8] = b"loranet/opening-seal/kdf/v1";
/// 8-byte little-endian value followed by the 32-byte blinding scalar.
const OPENING_LEN: usize = 8 + 32;

/// The plaintext a funder ultimately recovers: enough to reopen the commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    pub value: u64,
    pub blinding: Scalar,
}

impl Opening {
    fn to_bytes(&self) -> [u8; OPENING_LEN] {
        let mut b = [0u8; OPENING_LEN];
        b[..8].copy_from_slice(&self.value.to_le_bytes());
        b[8..].copy_from_slice(&self.blinding.to_bytes());
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Opening> {
        if b.len() != OPENING_LEN {
            return None;
        }
        let mut v = [0u8; 8];
        v.copy_from_slice(&b[..8]);
        let mut r = [0u8; 32];
        r.copy_from_slice(&b[8..]);
        Some(Opening {
            value: u64::from_le_bytes(v),
            blinding: Scalar::from_bytes_mod_order(r),
        })
    }
}

/// One sealed opening addressed to one funder. Opaque: reveals nothing about
/// `(v, r)` without that funder's secret key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedOpening {
    /// Which funder in the set this ciphertext is for (0..funders.len()).
    pub recipient_index: u8,
    pub ephemeral_pub: [u8; 32],
    pub ciphertext: Vec<u8>,
}

impl EncryptedOpening {
    /// Canonical serialization, used to hash the published openings into the
    /// on-chain `da_hash` and to persist them on the data-availability layer.
    /// Layout: `recipient_index(1) ‖ ephemeral_pub(32) ‖ ciphertext(rest)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1 + 32 + self.ciphertext.len());
        b.push(self.recipient_index);
        b.extend_from_slice(&self.ephemeral_pub);
        b.extend_from_slice(&self.ciphertext);
        b
    }

    /// Inverse of [`EncryptedOpening::to_bytes`]. `None` if the buffer is too
    /// short to contain the index and ephemeral key.
    pub fn from_bytes(b: &[u8]) -> Option<EncryptedOpening> {
        if b.len() < 1 + 32 {
            return None;
        }
        let mut ephemeral_pub = [0u8; 32];
        ephemeral_pub.copy_from_slice(&b[1..33]);
        Some(EncryptedOpening {
            recipient_index: b[0],
            ephemeral_pub,
            ciphertext: b[33..].to_vec(),
        })
    }
}

/// Why opening a ciphertext failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpeningError {
    /// AEAD authentication failed (wrong key, or tampered ciphertext).
    Decrypt,
    /// Decryption succeeded but the plaintext was not a well-formed opening.
    Malformed,
}

/// Derive the one-time symmetric key and nonce from an ECDH shared secret,
/// binding both public keys so a ciphertext cannot be reinterpreted under a
/// different pairing.
fn derive_key_nonce(eph_pub: &PublicKey, recipient_pub: &PublicKey, shared: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let mut h = Sha512::new();
    h.update(KDF_DOMAIN);
    h.update(eph_pub.as_bytes());
    h.update(recipient_pub.as_bytes());
    h.update(shared);
    let d = h.finalize();
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&d[..32]);
    nonce.copy_from_slice(&d[32..44]);
    (key, nonce)
}

/// Encrypt an opening to one funder.
pub fn seal(
    opening: &Opening,
    recipient_index: u8,
    recipient_pub: &FunderPublicKey,
    rng: impl RngCore + CryptoRng,
) -> EncryptedOpening {
    let ephemeral = EphemeralSecret::random_from_rng(rng);
    let eph_pub = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(recipient_pub);
    let (key, nonce) = derive_key_nonce(&eph_pub, recipient_pub, shared.as_bytes());

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), opening.to_bytes().as_ref())
        .expect("AEAD encryption is infallible for valid keys/nonces");

    EncryptedOpening {
        recipient_index,
        ephemeral_pub: eph_pub.to_bytes(),
        ciphertext,
    }
}

/// Decrypt a sealed opening with a funder's secret key.
pub fn open(enc: &EncryptedOpening, secret: &FunderSecret) -> Result<Opening, OpeningError> {
    let eph_pub = PublicKey::from(enc.ephemeral_pub);
    let recipient_pub = PublicKey::from(secret);
    let shared = secret.diffie_hellman(&eph_pub);
    let (key, nonce) = derive_key_nonce(&eph_pub, &recipient_pub, shared.as_bytes());

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), enc.ciphertext.as_ref())
        .map_err(|_| OpeningError::Decrypt)?;
    Opening::from_bytes(&plaintext).ok_or(OpeningError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn funder() -> (FunderSecret, FunderPublicKey) {
        let s = StaticSecret::random_from_rng(OsRng);
        let p = PublicKey::from(&s);
        (s, p)
    }

    #[test]
    fn round_trip() {
        let (secret, public) = funder();
        let opening = Opening { value: 4242, blinding: Scalar::from(99u64) };
        let enc = seal(&opening, 0, &public, OsRng);
        assert_eq!(open(&enc, &secret).unwrap(), opening);
    }

    #[test]
    fn wrong_funder_cannot_open() {
        let (_secret, public) = funder();
        let (other_secret, _) = funder();
        let enc = seal(&Opening { value: 1, blinding: Scalar::from(2u64) }, 0, &public, OsRng);
        assert_eq!(open(&enc, &other_secret), Err(OpeningError::Decrypt));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (secret, public) = funder();
        let mut enc = seal(&Opening { value: 7, blinding: Scalar::from(8u64) }, 0, &public, OsRng);
        enc.ciphertext[0] ^= 0x01;
        assert_eq!(open(&enc, &secret), Err(OpeningError::Decrypt));
    }
}
