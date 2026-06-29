//! The real prover host: requests proofs from a Hierophant instance and packages
//! them for the on-chain quorum.
//!
//! Two systems over the *same* guest program and the *same* witness, producing
//! the *same* ABI journal (`abi.encode(PublicOutputs)`):
//!
//! * **SP1** — a PLONK proof via the standard `sp1-sdk` network client, which
//!   reads `NETWORK_RPC_URL` (point it at the Hierophant) and `NETWORK_PRIVATE_KEY`.
//! * **RISC Zero** — a Groth16 proof via the Bonsai-shaped REST surface Hierophant
//!   exposes (`http://<hierophant>:9010/bonsai`).
//!
//! Both guest ELFs are embedded at build time (build.rs runs sp1-build +
//! risc0-build inside the Petros image). The result is a [`ZkQuorumBundle`]: the
//! journal plus, per system, its proof bytes and program commitment (SP1 vkey /
//! RISC Zero image id).

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{thread::sleep, time::Duration, time::Instant};

/// SP1 guest ELF, compiled by build.rs.
pub const SP1_ELF: &[u8] = sp1_sdk::include_elf!("loranet-guest-sp1");

// RISC Zero guest ELF + image id, embedded by build.rs (risc0-build):
//   LORANET_GUEST_RISC0_ELF: &[u8]
//   LORANET_GUEST_RISC0_ID:  [u32; 8]
include!(concat!(env!("OUT_DIR"), "/methods.rs"));

/// How to reach the RISC Zero (Bonsai) side. The SP1 network endpoint + key come
/// from `NETWORK_RPC_URL` / `NETWORK_PRIVATE_KEY`.
#[derive(Clone, Debug)]
pub struct ZkConfig {
    /// Hierophant's Bonsai root, e.g. `http://hierophant:9010/bonsai`.
    pub bonsai_url: String,
    /// API key — Hierophant ignores it but the SDK requires a value.
    pub bonsai_key: String,
    pub timeout_secs: u64,
    pub poll_secs: u64,
}

impl ZkConfig {
    pub fn from_env() -> Self {
        Self {
            bonsai_url: std::env::var("BONSAI_API_URL")
                .unwrap_or_else(|_| "http://localhost:9010/bonsai".into()),
            bonsai_key: std::env::var("BONSAI_API_KEY").unwrap_or_default(),
            timeout_secs: std::env::var("PROOF_TIMEOUT_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(3600),
            poll_secs: 5,
        }
    }
}

/// RISC Zero guest execution stats (from an execute-only Hierophant session).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct R0ExecStats {
    /// Number of proving segments the execution splits into.
    pub segments: usize,
    /// Total cycles including padding/overhead — this is what proving cost tracks.
    pub total_cycles: u64,
    /// User cycles actually executed by the guest.
    pub user_cycles: u64,
}

/// One system's contribution to the quorum.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemProof {
    /// Proof bytes the on-chain verifier consumes (SP1 PLONK proof / R0 seal).
    pub proof_bytes: Vec<u8>,
    /// Program commitment registered on-chain (SP1 vkey / R0 image id).
    pub program_commitment: [u8; 32],
}

/// Everything `submitEpoch` needs for a 2-of-N quorum over one epoch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkQuorumBundle {
    /// `abi.encode(PublicOutputs)` — identical across both systems.
    pub journal: Vec<u8>,
    pub sp1: SystemProof,
    pub risc0: SystemProof,
}

pub struct ZkProver {
    config: ZkConfig,
    http: reqwest::blocking::Client,
}

impl ZkProver {
    pub fn new(config: ZkConfig) -> Self {
        Self { config, http: reqwest::blocking::Client::new() }
    }

    /// Prove `guest_input` (postcard-serialized `protocol::GuestInput`) on both
    /// systems. Cross-checks the two journals match.
    pub fn init_logging(&self) {
        sp1_sdk::utils::setup_logger();
    }

    pub fn prove(&self, guest_input: &[u8]) -> Result<ZkQuorumBundle> {
        self.init_logging();
        log::info!("requesting SP1 PLONK proof ...");
        let (sp1_journal, sp1) = self.prove_sp1(guest_input).context("SP1 proof")?;
        log::info!("requesting RISC Zero Groth16 proof ...");
        let (r0_journal, risc0) = self.prove_risc0(guest_input).context("RISC Zero proof")?;

        if sp1_journal != r0_journal {
            bail!("journal mismatch between SP1 and RISC Zero — guests diverged");
        }
        Ok(ZkQuorumBundle { journal: sp1_journal, sp1, risc0 })
    }

    /// SP1 PLONK proof via the network client (→ Hierophant).
    pub fn prove_sp1(&self, guest_input: &[u8]) -> Result<(Vec<u8>, SystemProof)> {
        use sp1_sdk::{HashableKey, Prover, ProverClient, SP1Stdin};

        let client = ProverClient::builder().network().build();
        let (pk, vk) = client.setup(SP1_ELF);

        let mut stdin = SP1Stdin::new();
        stdin.write_slice(guest_input);

        let proof = client
            .prove(&pk, &stdin)
            .plonk()
            .run()
            .map_err(|e| anyhow!("SP1 prove: {e}"))?;

        let journal = proof.public_values.as_slice().to_vec();
        let proof_bytes = proof.bytes();
        let program_commitment = parse_bytes32(&vk.bytes32().to_string())?;
        Ok((journal, SystemProof { proof_bytes, program_commitment }))
    }

    /// RISC Zero Groth16 proof via the Bonsai surface (→ Hierophant).
    pub fn prove_risc0(&self, guest_input: &[u8]) -> Result<(Vec<u8>, SystemProof)> {
        use bonsai_sdk::blocking::{Client, SessionId};

        let image_id: risc0_zkvm::Digest = LORANET_GUEST_RISC0_ID.into();
        let image_id_hex = hex::encode(image_id.as_bytes());

        let client = Client::from_parts(
            self.config.bonsai_url.clone(),
            self.config.bonsai_key.clone(),
            risc0_zkvm::VERSION,
        )
        .map_err(|e| anyhow!("bonsai client: {e}"))?;

        client
            .upload_img(&image_id_hex, LORANET_GUEST_RISC0_ELF.to_vec())
            .map_err(|e| anyhow!("upload_img: {e}"))?;

        // The guest reads its witness as `Vec<u8>` via risc0 serde; encode to match.
        let input_words =
            risc0_zkvm::serde::to_vec(&guest_input.to_vec()).context("serialize input")?;
        let input_bytes: Vec<u8> = bytemuck::cast_slice(&input_words).to_vec();
        let input_id = client.upload_input(input_bytes).map_err(|e| anyhow!("upload_input: {e}"))?;

        let uuid = self.create_session(&image_id_hex, &input_id, "groth16", false)?;
        let session = SessionId::new(uuid);
        let receipt_bytes = self.poll_session(&client, &session)?;

        let receipt: risc0_zkvm::Receipt =
            bincode::deserialize(&receipt_bytes).context("deserialize receipt")?;
        receipt.verify(image_id).map_err(|e| anyhow!("receipt verify: {e}"))?;

        let journal = receipt.journal.bytes.clone();
        // The raw Groth16 seal. On-chain submission prepends the RISC Zero
        // verifier selector (via risc0-ethereum's encode_seal); deferred to the
        // submit step.
        let seal = receipt
            .inner
            .groth16()
            .map_err(|e| anyhow!("not a groth16 receipt: {e}"))?
            .seal
            .clone();
        let program_commitment: [u8; 32] =
            image_id.as_bytes().try_into().context("image id length")?;
        Ok((journal, SystemProof { proof_bytes: seal, program_commitment }))
    }

    /// Retrieve a *already-running or completed* RISC Zero session by its uuid and
    /// build the same `(journal, SystemProof)` `prove_risc0` returns. Lets us
    /// recover a receipt when the original host poll timed out but the worker kept
    /// going (the worker reports to Hierophant independently of the requester).
    /// Set `PROOF_TIMEOUT_SECS` high enough to outlast the remaining proving.
    pub fn fetch_risc0(&self, uuid: &str) -> Result<(Vec<u8>, SystemProof)> {
        use bonsai_sdk::blocking::{Client, SessionId};

        let image_id: risc0_zkvm::Digest = LORANET_GUEST_RISC0_ID.into();
        let client = Client::from_parts(
            self.config.bonsai_url.clone(),
            self.config.bonsai_key.clone(),
            risc0_zkvm::VERSION,
        )
        .map_err(|e| anyhow!("bonsai client: {e}"))?;

        let session = SessionId::new(uuid.to_string());
        let receipt_bytes = self.poll_session(&client, &session)?;

        let receipt: risc0_zkvm::Receipt =
            bincode::deserialize(&receipt_bytes).context("deserialize receipt")?;
        receipt.verify(image_id).map_err(|e| anyhow!("receipt verify: {e}"))?;

        let journal = receipt.journal.bytes.clone();
        let seal = receipt
            .inner
            .groth16()
            .map_err(|e| anyhow!("not a groth16 receipt: {e}"))?
            .seal
            .clone();
        let program_commitment: [u8; 32] =
            image_id.as_bytes().try_into().context("image id length")?;
        Ok((journal, SystemProof { proof_bytes: seal, program_commitment }))
    }

    /// Execute the RISC Zero guest on Hierophant *without proving* and return its
    /// cycle stats. Cheap way to gauge how heavy the (mostly unaccelerated) R0
    /// guest is relative to the SP1 side before committing to a Groth16 proof.
    pub fn execute_risc0(&self, guest_input: &[u8]) -> Result<R0ExecStats> {
        use bonsai_sdk::blocking::{Client, SessionId};

        let image_id: risc0_zkvm::Digest = LORANET_GUEST_RISC0_ID.into();
        let image_id_hex = hex::encode(image_id.as_bytes());

        let client = Client::from_parts(
            self.config.bonsai_url.clone(),
            self.config.bonsai_key.clone(),
            risc0_zkvm::VERSION,
        )
        .map_err(|e| anyhow!("bonsai client: {e}"))?;

        client
            .upload_img(&image_id_hex, LORANET_GUEST_RISC0_ELF.to_vec())
            .map_err(|e| anyhow!("upload_img: {e}"))?;
        let input_words =
            risc0_zkvm::serde::to_vec(&guest_input.to_vec()).context("serialize input")?;
        let input_bytes: Vec<u8> = bytemuck::cast_slice(&input_words).to_vec();
        let input_id = client.upload_input(input_bytes).map_err(|e| anyhow!("upload_input: {e}"))?;

        let uuid = self.create_session(&image_id_hex, &input_id, "groth16", true)?;
        let session = SessionId::new(uuid);

        let deadline = Instant::now() + Duration::from_secs(self.config.timeout_secs);
        loop {
            if Instant::now() >= deadline {
                bail!("timed out waiting for RISC Zero execute-only session {}", session.uuid);
            }
            let res = session.status(&client).map_err(|e| anyhow!("session.status: {e}"))?;
            match res.status.as_str() {
                "RUNNING" => {
                    if let Some(state) = &res.state {
                        log::info!("R0 execute: {state}");
                    }
                    sleep(Duration::from_secs(self.config.poll_secs));
                }
                "SUCCEEDED" => {
                    let st = res
                        .stats
                        .ok_or_else(|| anyhow!("execute-only session returned no stats"))?;
                    return Ok(R0ExecStats {
                        segments: st.segments,
                        total_cycles: st.total_cycles,
                        user_cycles: st.cycles,
                    });
                }
                "FAILED" => bail!("session failed: {}", res.error_msg.unwrap_or_default()),
                other => {
                    log::warn!("unexpected session status {other}");
                    sleep(Duration::from_secs(self.config.poll_secs));
                }
            }
        }
    }

    fn create_session(
        &self,
        img: &str,
        input: &str,
        proof_mode: &str,
        execute_only: bool,
    ) -> Result<String> {
        let url = format!("{}/sessions/create", self.config.bonsai_url.trim_end_matches('/'));
        let body = SessionCreateBody {
            img,
            input,
            assumptions: Vec::new(),
            execute_only,
            proof_mode,
        };
        let resp: SessionCreateResp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.json())
            .map_err(|e| anyhow!("POST {url}: {e}"))?;
        Ok(resp.uuid)
    }

    fn poll_session(
        &self,
        client: &bonsai_sdk::blocking::Client,
        session: &bonsai_sdk::blocking::SessionId,
    ) -> Result<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(self.config.timeout_secs);
        loop {
            if Instant::now() >= deadline {
                bail!("timed out waiting for RISC Zero session {}", session.uuid);
            }
            let res = session.status(client).map_err(|e| anyhow!("session.status: {e}"))?;
            match res.status.as_str() {
                "RUNNING" => sleep(Duration::from_secs(self.config.poll_secs)),
                "SUCCEEDED" => {
                    let url = res.receipt_url.ok_or_else(|| anyhow!("no receipt_url"))?;
                    return client.download(&url).map_err(|e| anyhow!("download: {e}"));
                }
                "FAILED" => bail!("session failed: {}", res.error_msg.unwrap_or_default()),
                other => {
                    log::warn!("unexpected session status {other}");
                    sleep(Duration::from_secs(self.config.poll_secs));
                }
            }
        }
    }
}

fn parse_bytes32(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim_start_matches("0x")).context("hex vkey")?;
    bytes.as_slice().try_into().context("vkey must be 32 bytes")
}

#[derive(Serialize)]
struct SessionCreateBody<'a> {
    img: &'a str,
    input: &'a str,
    assumptions: Vec<String>,
    execute_only: bool,
    proof_mode: &'a str,
}

#[derive(Deserialize)]
struct SessionCreateResp {
    uuid: String,
}
