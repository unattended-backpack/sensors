//! EIP-4844 blob data availability.
//!
//! The backing payload rides the epoch's *finalizing transaction* as a blob:
//! [`build_sidecar`] turns the payload bytes into a blob sidecar and its
//! versioned hash (which the proof commits as `da_hash`), and the chain layer
//! attaches that sidecar to the `submitEpoch` call. The contract checks
//! `blobhash(0) == da_hash`, so finalization and data publication are atomic.
//!
//! [`BlobFetcher`] is the auditor side: given the versioned hash and the L1
//! block the epoch finalized in, it pulls the blob back from the consensus
//! layer's beacon `blob_sidecars` API and decodes the payload. Blobs prune in
//! ~18 days, so an auditing funder runs this within that window.

use crate::DaHash;
use alloy::eips::eip4844::env_settings::EnvKzgSettings;
use alloy::eips::eip4844::Blob;
use alloy::eips::eip7594::{BlobTransactionSidecarEip7594, BlobTransactionSidecarVariant};
use alloy::eips::BlockNumberOrTag;
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// EIP-4844 versioned-hash version byte for KZG commitments.
const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

/// Everything needed to post the blob and prove the point-evaluation binding.
pub struct BlobArtifacts {
    /// Sidecar (blobs + commitments + cell proofs, EIP-7594) for the `postBlobs`
    /// tx. Post-Osaka chains require this v1 sidecar; pre-Osaka used `Eip4844`.
    pub sidecar: BlobTransactionSidecarVariant,
    /// KZG commitment (48 bytes) — passed to `submitEpoch` for point-evaluation.
    pub commitment: [u8; 48],
    /// Blob versioned hash (= `da_hash`).
    pub da_hash: DaHash,
    /// Fiat-Shamir evaluation point (32 BE) the guest commits.
    pub z: [u8; 32],
    /// Claimed evaluation `P(z)` (32 BE) the guest commits.
    pub y: [u8; 32],
    /// KZG opening proof at `z` (48 bytes) — passed to `submitEpoch`.
    pub kzg_proof: [u8; 48],
}

/// Build the blob from `payload` and compute the point-evaluation artifacts.
///
/// The blob bytes come from the *same* field-element encoding the guest uses, so
/// the guest's barycentric evaluation matches c-kzg's. This function asserts that
/// equality (`guest y == c-kzg y`) — the cross-check that validates the in-guest
/// evaluation against the reference implementation.
pub fn build_blob_artifacts(payload: &[u8]) -> Result<BlobArtifacts> {
    let fes = protocol::blob::encode_to_field_elements(payload);
    let blob_bytes = protocol::blob::field_elements_to_blob_bytes(&fes);

    let settings = EnvKzgSettings::Default;
    let kzg = settings.get();

    let ckzg_blob = c_kzg::Blob::from_bytes(&blob_bytes).map_err(|e| anyhow!("c-kzg blob: {e:?}"))?;
    let commitment_kzg =
        kzg.blob_to_kzg_commitment(&ckzg_blob).map_err(|e| anyhow!("commitment: {e:?}"))?;
    let commitment: [u8; 48] = commitment_kzg.to_bytes().into_inner();

    // The guest's binding (z, y) via pure-Rust barycentric.
    let binding = protocol::blob::bind(payload, &commitment);

    // c-kzg opening proof + evaluation at z; assert the guest matched.
    let z32 = c_kzg::Bytes32::from_bytes(&binding.z).map_err(|e| anyhow!("z: {e:?}"))?;
    let (proof, y_ckzg) =
        kzg.compute_kzg_proof(&ckzg_blob, &z32).map_err(|e| anyhow!("compute proof: {e:?}"))?;
    let y_guest = c_kzg::Bytes32::from_bytes(&binding.y).map_err(|e| anyhow!("y: {e:?}"))?;
    ensure!(y_ckzg == y_guest, "guest barycentric y != c-kzg y (blob eval mismatch)");
    let kzg_proof: [u8; 48] = proof.to_bytes().into_inner();

    // EIP-7594 (post-Osaka) sidecar: blobs + commitments + cell proofs. alloy
    // recomputes them from the same bytes via the default KZG settings. The
    // point-evaluation artifacts above (commitment, z, y, kzg_proof) are
    // unchanged by 7594 — only the DA sidecar format moved to cell proofs.
    let alloy_blob = Blob::from_slice(&blob_bytes);
    let sidecar = BlobTransactionSidecarVariant::Eip7594(
        BlobTransactionSidecarEip7594::try_from_blobs(vec![alloy_blob])
            .map_err(|e| anyhow!("eip7594 sidecar: {e:?}"))?,
    );

    Ok(BlobArtifacts {
        sidecar,
        commitment,
        da_hash: binding.da_hash,
        z: binding.z,
        y: binding.y,
        kzg_proof,
    })
}

/// Read-only retrieval of a published blob from the beacon node.
pub struct BlobFetcher {
    provider: DynProvider,
    beacon_url: String,
    http: reqwest::Client,
}

impl BlobFetcher {
    /// Connect read-only (no signer): an EL RPC for the block timestamp and a
    /// beacon HTTP endpoint for the blob sidecars.
    pub async fn connect(rpc_url: &str, beacon_url: &str) -> Result<Self> {
        let provider = ProviderBuilder::new()
            .connect_http(rpc_url.parse().context("parsing L1_RPC url")?)
            .erased();
        Ok(Self {
            provider,
            beacon_url: beacon_url.trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
        })
    }

    /// versioned_hash = 0x01 ‖ sha256(commitment)[1..].
    fn versioned_hash(commitment: &[u8]) -> DaHash {
        let mut h: [u8; 32] = Sha256::digest(commitment).into();
        h[0] = VERSIONED_HASH_VERSION_KZG;
        h
    }

    async fn beacon_get<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T> {
        let url = format!("{}{}", self.beacon_url, path);
        let resp = self.http.get(&url).send().await.with_context(|| format!("GET {url}"))?;
        if !resp.status().is_success() {
            bail!("beacon {url} returned {}", resp.status());
        }
        resp.json().await.with_context(|| format!("decoding {url}"))
    }

    /// Fetch the payload published under `da_hash`, posted in L1 `block`.
    pub async fn fetch(&self, da_hash: &DaHash, block: u64) -> Result<Vec<u8>> {
        // EL block → CL slot via beacon genesis + slot length.
        let el_block = self
            .provider
            .get_block_by_number(BlockNumberOrTag::Number(block))
            .await
            .context("reading publishing block")?
            .ok_or_else(|| anyhow!("publishing block {block} not found"))?;
        let timestamp = el_block.header.timestamp;

        let genesis: Wrap<GenesisData> = self.beacon_get("/eth/v1/beacon/genesis").await?;
        let spec: Wrap<SpecData> = self.beacon_get("/eth/v1/config/spec").await?;
        let genesis_time: u64 = genesis.data.genesis_time.parse().context("genesis_time")?;
        let seconds_per_slot: u64 =
            spec.data.seconds_per_slot.parse().context("SECONDS_PER_SLOT")?;
        if timestamp < genesis_time || seconds_per_slot == 0 {
            bail!("cannot derive slot from timestamps");
        }
        let slot = (timestamp - genesis_time) / seconds_per_slot;

        let sidecars: Wrap<Vec<SidecarItem>> =
            self.beacon_get(&format!("/eth/v1/beacon/blob_sidecars/{slot}")).await?;
        for sc in sidecars.data {
            let commitment = parse_hex(&sc.kzg_commitment)?;
            if Self::versioned_hash(&commitment) == *da_hash {
                let raw = parse_hex(&sc.blob)?;
                return protocol::blob::decode_blob_bytes(&raw)
                    .ok_or_else(|| anyhow!("blob did not decode"));
            }
        }
        bail!("blob {} not found at slot {slot}", hex::encode(da_hash))
    }
}

#[derive(Deserialize)]
struct Wrap<T> {
    data: T,
}
#[derive(Deserialize)]
struct GenesisData {
    genesis_time: String,
}
#[derive(Deserialize)]
struct SpecData {
    #[serde(rename = "SECONDS_PER_SLOT")]
    seconds_per_slot: String,
}
#[derive(Deserialize)]
struct SidecarItem {
    blob: String,
    kzg_commitment: String,
}

fn parse_hex(s: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(s.trim_start_matches("0x"))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_eval_matches_ckzg_and_proof_verifies() {
        // build_blob_artifacts asserts guest y == c-kzg y internally; reaching
        // past it means the in-guest barycentric matched the reference.
        let payload: Vec<u8> = (0..6000u32).map(|i| (i.wrapping_mul(7) % 251) as u8).collect();
        let a = build_blob_artifacts(&payload).expect("artifacts");

        assert_eq!(a.da_hash[0], 0x01, "versioned hash prefix");

        // Independently verify the point-eval the contract precompile will check.
        let kzg = EnvKzgSettings::Default;
        let ok = kzg
            .get()
            .verify_kzg_proof(
                &c_kzg::Bytes48::from_bytes(&a.commitment).unwrap(),
                &c_kzg::Bytes32::from_bytes(&a.z).unwrap(),
                &c_kzg::Bytes32::from_bytes(&a.y).unwrap(),
                &c_kzg::Bytes48::from_bytes(&a.kzg_proof).unwrap(),
            )
            .unwrap();
        assert!(ok, "KZG point-evaluation must verify");
    }
}
