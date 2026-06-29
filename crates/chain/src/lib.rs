//! The alloy client for the loranet contracts.
//!
//! Talks to a configurable L1 RPC (the local Sacristy node by default). It does
//! not deploy — deployment is done by `make deploy` (forge), which records the
//! addresses in `deployments/latest.json`; this crate loads that file and the
//! `L1_RPC` / signer from the environment, then submits proven epochs and reads
//! state back.
//!
//! The contract stores the aggregate as opaque bytes and does no curve math, so
//! everything here is plain field plumbing between the Rust `PublicOutputs` and
//! the Solidity struct of the same shape.

use alloy::eips::eip7594::BlobTransactionSidecarVariant;
use alloy::network::EthereumWallet;
use alloy::primitives::{Address, Bytes};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::path::Path;

sol! {
    #[sol(rpc)]
    contract EpochStateContract {
        struct PublicOutputs {
            uint64 epochId;
            bytes32 perSiteRoot;
            bytes32 summedCommitment;
            bytes32 registryRoot;
            bytes32 daHash;
            bytes32 blobZ;
            bytes32 blobY;
            uint64 count;
        }
        function postBlobs() external;
        function submitEpoch(PublicOutputs outputs, bytes commitment, bytes kzgProof, uint8[] systems, bytes[] proofs) external;
        function getEpoch(uint64 epochId) external view returns (PublicOutputs);
        function finalized(uint64 epochId) external view returns (bool);
        function latestEpoch() external view returns (uint64);
    }

    #[sol(rpc)]
    contract RegistryContract {
        function root() external view returns (bytes32);
        function setRoot(bytes32 root_) external;
    }

    #[sol(rpc)]
    contract Risc0SelectableContract {
        function SELECTOR() external view returns (bytes4);
    }
}

/// Deployed contract addresses, as written by `make deploy`.
#[derive(Debug, Clone, Deserialize)]
pub struct Deployment {
    pub chain_id: u64,
    pub rpc_url: String,
    pub sp1_verifier: String,
    pub risc0_verifier: String,
    pub registry: String,
    pub epoch_state: String,
}

impl Deployment {
    /// Load from a `deployments/latest.json` file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading deployment file {}", path.display()))?;
        serde_json::from_str(&text).context("parsing deployment JSON")
    }
}

/// A connected client bound to the deployed contracts.
pub struct ChainClient {
    provider: DynProvider,
    epoch_state: Address,
    registry: Address,
    risc0_verifier: Address,
    chain_id: u64,
}

impl ChainClient {
    /// Connect to `rpc_url`, signing with `private_key`, against the addresses in
    /// `deployment`. `rpc_url` overrides whatever the deployment file recorded,
    /// so the runtime target stays configurable.
    pub async fn connect(rpc_url: &str, private_key: &str, deployment: &Deployment) -> Result<Self> {
        let signer: PrivateKeySigner = private_key
            .trim()
            .parse()
            .context("parsing ADMIN_PRIVATE_KEY")?;
        let wallet = EthereumWallet::from(signer);
        let provider = ProviderBuilder::new()
            .wallet(wallet)
            .connect_http(rpc_url.parse().context("parsing L1_RPC url")?)
            .erased();
        let chain_id = provider.get_chain_id().await.context("querying chain id")?;

        Ok(Self {
            provider,
            epoch_state: deployment.epoch_state.parse().context("parsing epoch_state address")?,
            registry: deployment.registry.parse().context("parsing registry address")?,
            risc0_verifier: deployment
                .risc0_verifier
                .parse()
                .context("parsing risc0_verifier address")?,
            chain_id,
        })
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The RISC Zero verifier's 4-byte proof selector. The prover bundle stores
    /// the raw Groth16 seal; the on-chain verifier expects this selector prefixed
    /// (risc0-ethereum `encode_seal`), so the submit path reads it here and
    /// prepends it before submitting the R0 proof.
    pub async fn risc0_selector(&self) -> Result<[u8; 4]> {
        let c = Risc0SelectableContract::new(self.risc0_verifier, self.provider.clone());
        Ok(c.SELECTOR().call().await.context("reading R0 verifier SELECTOR")?.0)
    }

    /// The registry root currently anchored on-chain.
    pub async fn registry_root(&self) -> Result<[u8; 32]> {
        let registry = RegistryContract::new(self.registry, self.provider.clone());
        Ok(registry.root().call().await.context("reading registry root")?.0)
    }

    /// Set the registry root (owner-only; the deployer key is the owner).
    pub async fn set_registry_root(&self, root: &[u8; 32]) -> Result<String> {
        let registry = RegistryContract::new(self.registry, self.provider.clone());
        let receipt = registry
            .setRoot((*root).into())
            .send()
            .await
            .context("sending setRoot")?
            .get_receipt()
            .await
            .context("awaiting setRoot receipt")?;
        Ok(format!("{:#x}", receipt.transaction_hash))
    }

    /// Post the backing-data blob to L1 by calling `postBlobs()` in a
    /// blob-carrying transaction. The contract records the versioned hash, so a
    /// later `submit_epoch` for that `da_hash` will be accepted. Returns
    /// `(tx hash, block number)` — the block locates the blob for beacon retrieval.
    pub async fn post_blobs(&self, sidecar: BlobTransactionSidecarVariant) -> Result<(String, u64)> {
        let epoch_state = EpochStateContract::new(self.epoch_state, self.provider.clone());
        let mut tx = epoch_state.postBlobs().into_transaction_request();
        // Attach the EIP-7594 sidecar (post-Osaka cell-proof format) and derive
        // the blob versioned hashes from it.
        tx.sidecar = Some(sidecar);
        tx.populate_blob_hashes();
        let receipt = self
            .provider
            .send_transaction(tx)
            .await
            .context("sending postBlobs blob tx")?
            .get_receipt()
            .await
            .context("awaiting postBlobs receipt")?;
        let block = receipt
            .block_number
            .ok_or_else(|| anyhow!("postBlobs receipt has no block number"))?;
        Ok((format!("{:#x}", receipt.transaction_hash), block))
    }

    /// Submit a proven epoch aggregate (a normal, non-blob transaction). The
    /// contract requires `outputs.da_hash` posted via `post_blobs`, the
    /// point-evaluation over `(commitment, kzg_proof)`, and a quorum: each
    /// `(systems[i], proofs[i])` is checked by that system's verifier.
    pub async fn submit_epoch(
        &self,
        outputs: &protocol::PublicOutputs,
        commitment: &[u8; 48],
        kzg_proof: &[u8; 48],
        systems: &[u8],
        proofs: &[Vec<u8>],
    ) -> Result<String> {
        let epoch_state = EpochStateContract::new(self.epoch_state, self.provider.clone());
        let proof_bytes: Vec<Bytes> = proofs.iter().map(|p| Bytes::copy_from_slice(p)).collect();
        let receipt = epoch_state
            .submitEpoch(
                to_sol(outputs),
                Bytes::copy_from_slice(commitment),
                Bytes::copy_from_slice(kzg_proof),
                systems.to_vec(),
                proof_bytes,
            )
            .send()
            .await
            .context("sending submitEpoch")?
            .get_receipt()
            .await
            .context("awaiting submitEpoch receipt")?;
        Ok(format!("{:#x}", receipt.transaction_hash))
    }

    /// Read back a finalized epoch's public outputs.
    pub async fn get_epoch(&self, epoch_id: u64) -> Result<protocol::PublicOutputs> {
        let epoch_state = EpochStateContract::new(self.epoch_state, self.provider.clone());
        let o = epoch_state.getEpoch(epoch_id).call().await.context("reading epoch")?;
        Ok(from_sol(&o))
    }

    /// The highest finalized epoch (only meaningful once at least one exists).
    pub async fn latest_epoch(&self) -> Result<u64> {
        let epoch_state = EpochStateContract::new(self.epoch_state, self.provider.clone());
        Ok(epoch_state.latestEpoch().call().await.context("reading latestEpoch")?)
    }
}

fn to_sol(o: &protocol::PublicOutputs) -> EpochStateContract::PublicOutputs {
    EpochStateContract::PublicOutputs {
        epochId: o.epoch_id,
        perSiteRoot: o.per_site_root.into(),
        summedCommitment: o.summed_commitment.into(),
        registryRoot: o.registry_root.into(),
        daHash: o.da_hash.into(),
        blobZ: o.blob_z.into(),
        blobY: o.blob_y.into(),
        count: o.count,
    }
}

fn from_sol(o: &EpochStateContract::PublicOutputs) -> protocol::PublicOutputs {
    protocol::PublicOutputs {
        epoch_id: o.epochId,
        per_site_root: o.perSiteRoot.0,
        summed_commitment: o.summedCommitment.0,
        registry_root: o.registryRoot.0,
        da_hash: o.daHash.0,
        blob_z: o.blobZ.0,
        blob_y: o.blobY.0,
        count: o.count,
    }
}
