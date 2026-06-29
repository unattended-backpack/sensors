//! The canonical DA payload — the bytes published in the blob — built and
//! serialized in the guest so the blob binding ties to data the proof verified.
//!
//! [`build`] constructs the payload from the deduplicated sensor objects (their
//! public per-site entries + opaque opening bytes) and the summed aggregate
//! ciphertexts. The guest calls it inside `verify_and_aggregate` and binds the
//! blob over `to_bytes()`; the host calls the *same* function so its blob (and
//! hence KZG commitment) matches the guest's binding byte-for-byte. There is no
//! unverified `da_payload` witness — the payload is whatever the proof aggregated.
//!
//! Openings are carried opaquely (the prover is blind); the funder interprets
//! them. Encoding is order-independent of the input because [`build`] sorts and
//! deduplicates by `(device_id, counter)`, matching the aggregation.

use crate::elgamal::Ciphertext;
use crate::types::SensorObject;
use alloc::vec::Vec;
use curve25519_dalek::ristretto::CompressedRistretto;

/// One site's published data: identity, commitment, and the per-funder opening
/// blobs (opaque sealed boxes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaSite {
    pub device_id: u64,
    pub counter: u64,
    pub commitment: CompressedRistretto,
    pub openings: Vec<Vec<u8>>,
}

/// The full payload published per epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaPayload {
    pub sites: Vec<DaSite>,
    /// Summed ElGamal aggregate ciphertext, one per funder.
    pub aggregate_ciphertexts: Vec<Ciphertext>,
}

/// Build the canonical payload from sensor objects + summed aggregate
/// ciphertexts. Sorts and dedups by `(device_id, counter)` so the result is
/// identical regardless of input order (and matches the aggregation's set).
pub fn build(objects: &[SensorObject], aggregate_ciphertexts: Vec<Ciphertext>) -> DaPayload {
    let mut order: Vec<&SensorObject> = objects.iter().collect();
    order.sort_by(|a, b| a.dedup_key().cmp(&b.dedup_key()));

    let mut sites: Vec<DaSite> = Vec::with_capacity(order.len());
    for obj in order {
        if let Some(last) = sites.last() {
            if (last.device_id, last.counter) == (obj.device_id.0, obj.counter) {
                continue; // collapse duplicates (verify_and_aggregate rejects conflicts)
            }
        }
        sites.push(DaSite {
            device_id: obj.device_id.0,
            counter: obj.counter,
            commitment: obj.commitment,
            openings: obj.openings.clone(),
        });
    }
    DaPayload { sites, aggregate_ciphertexts }
}

impl DaPayload {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_u32(&mut b, self.sites.len() as u32);
        for site in &self.sites {
            b.extend_from_slice(&site.device_id.to_le_bytes());
            b.extend_from_slice(&site.counter.to_le_bytes());
            b.extend_from_slice(site.commitment.as_bytes());
            put_u32(&mut b, site.openings.len() as u32);
            for o in &site.openings {
                put_u32(&mut b, o.len() as u32);
                b.extend_from_slice(o);
            }
        }
        put_u32(&mut b, self.aggregate_ciphertexts.len() as u32);
        for ct in &self.aggregate_ciphertexts {
            b.extend_from_slice(&ct.to_bytes());
        }
        b
    }

    pub fn from_bytes(data: &[u8]) -> Option<DaPayload> {
        let mut c = 0usize;
        let n_sites = get_u32(data, &mut c)? as usize;
        let mut sites = Vec::with_capacity(n_sites);
        for _ in 0..n_sites {
            let device_id = u64::from_le_bytes(take(data, &mut c, 8)?.try_into().ok()?);
            let counter = u64::from_le_bytes(take(data, &mut c, 8)?.try_into().ok()?);
            let commitment = CompressedRistretto(take(data, &mut c, 32)?.try_into().ok()?);
            let n_open = get_u32(data, &mut c)? as usize;
            let mut openings = Vec::with_capacity(n_open);
            for _ in 0..n_open {
                let len = get_u32(data, &mut c)? as usize;
                openings.push(take(data, &mut c, len)?.to_vec());
            }
            sites.push(DaSite { device_id, counter, commitment, openings });
        }
        let n_agg = get_u32(data, &mut c)? as usize;
        let mut aggregate_ciphertexts = Vec::with_capacity(n_agg);
        for _ in 0..n_agg {
            let cb: [u8; 64] = take(data, &mut c, 64)?.try_into().ok()?;
            aggregate_ciphertexts.push(Ciphertext::from_bytes(&cb));
        }
        Some(DaPayload { sites, aggregate_ciphertexts })
    }
}

fn put_u32(b: &mut Vec<u8>, n: u32) {
    b.extend_from_slice(&n.to_le_bytes());
}
fn get_u32(data: &[u8], c: &mut usize) -> Option<u32> {
    Some(u32::from_le_bytes(take(data, c, 4)?.try_into().ok()?))
}
fn take<'a>(data: &'a [u8], c: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = c.checked_add(n)?;
    let slice = data.get(*c..end)?;
    *c = end;
    Some(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn payload_round_trips() {
        let payload = DaPayload {
            sites: vec![
                DaSite {
                    device_id: 3,
                    counter: 1,
                    commitment: CompressedRistretto([7u8; 32]),
                    openings: vec![vec![1, 2, 3], vec![4, 5]],
                },
                DaSite {
                    device_id: 9,
                    counter: 0,
                    commitment: CompressedRistretto([8u8; 32]),
                    openings: vec![],
                },
            ],
            aggregate_ciphertexts: vec![Ciphertext::from_bytes(&[9u8; 64])],
        };
        assert_eq!(DaPayload::from_bytes(&payload.to_bytes()), Some(payload));
    }
}
