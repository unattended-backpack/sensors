//! Submit a *real* proven epoch to L1.
//!
//! Counterpart to the mock demo in `main.rs`: loads the SP1 + RISC Zero proof
//! bundles produced by the prover host, rebuilds the epoch's DA artifacts
//! deterministically, posts the backing blob, and submits the 2-of-N quorum with
//! the real proofs — the R0 raw seal selector-prefixed for the on-chain verifier.
//!
//! Run after `emit_witness` → prove (SP1 + R0) → `make deploy`:
//!   L1_RPC=.. ADMIN_PRIVATE_KEY=.. \
//!   cargo run -p orchestrator --bin submit_epoch

use anyhow::{bail, Context, Result};

use chain::{ChainClient, Deployment};
use da::{BlobArtifacts, BlobFetcher, DaPayload};
use funder::SealedSite;
use orchestrator::{build_epoch, AGG_MAX};

/// Pull a `program_commitment`-style `Vec<u8>` field (`<system>.proof_bytes`)
/// out of a bundle JSON (serde serializes `Vec<u8>` as an array of numbers).
fn proof_bytes(bundle: &serde_json::Value, system: &str) -> Result<Vec<u8>> {
    let arr = bundle
        .get(system)
        .and_then(|s| s.get("proof_bytes"))
        .and_then(|p| p.as_array())
        .with_context(|| format!("bundle missing {system}.proof_bytes"))?;
    arr.iter()
        .map(|n| {
            n.as_u64()
                .filter(|x| *x <= 255)
                .map(|x| x as u8)
                .context("non-byte value in proof_bytes")
        })
        .collect()
}

fn read_json(path: &str) -> Result<serde_json::Value> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {path}"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let l1_rpc = std::env::var("L1_RPC").unwrap_or_else(|_| "http://rpc.sacristy.local".into());
    let private_key = std::env::var("ADMIN_PRIVATE_KEY")
        .context("ADMIN_PRIVATE_KEY must be set (a key funded on L1_RPC)")?;
    let deployments_file =
        std::env::var("DEPLOYMENTS_FILE").unwrap_or_else(|_| "deployments/latest.json".into());
    let witness_dir = std::env::var("WITNESS_DIR").unwrap_or_else(|_| "witness".into());

    // The proofs are bound to the witness's epoch; take it from there.
    let meta = read_json(&format!("{witness_dir}/meta.json"))
        .context("reading witness meta.json (run `emit_witness` first)")?;
    let epoch = meta["epoch_id"].as_u64().context("meta.json missing epoch_id")?;

    let sp1_bundle = read_json(&format!("{witness_dir}/bundle_sp1.json"))
        .context("bundle_sp1.json missing — produce the SP1 proof first")?;
    let r0_bundle = read_json(&format!("{witness_dir}/bundle_risc0.json"))
        .context("bundle_risc0.json missing — produce the RISC Zero proof first")?;
    let sp1_proof = proof_bytes(&sp1_bundle, "sp1")?; // already selector-prefixed by the SP1 SDK
    let r0_seal = proof_bytes(&r0_bundle, "risc0")?; // raw Groth16 seal (no selector)

    let deployment = Deployment::load(&deployments_file)
        .with_context(|| format!("{deployments_file} not found — run `make deploy` first"))?;
    let client = ChainClient::connect(&l1_rpc, &private_key, &deployment).await?;

    // The proofs and the (deterministic) DA artifacts are bound to this epoch, so
    // the chain's next epoch must be it.
    let next = client.latest_epoch().await?.saturating_add(1);
    if next != epoch {
        bail!(
            "on-chain next epoch is {next} but the proofs are for epoch {epoch} — \
             submit against a chain whose next epoch matches the proven witness"
        );
    }
    println!(
        "Submitting real SP1 + RISC Zero proofs for epoch {epoch} to {l1_rpc} (chain id {})",
        client.chain_id()
    );

    // Rebuild the epoch deterministically (same SEED) for its DA blob, KZG
    // commitment/opening, and the public outputs the proofs commit to.
    let ep = build_epoch(epoch)?;
    let BlobArtifacts { sidecar, commitment, kzg_proof, da_hash, .. } = ep.artifacts;
    let outputs = ep.expected;

    // Step 1: post the backing blob (its versioned hash gates the submission).
    let (post_tx, da_block) = client.post_blobs(sidecar).await.context("posting DA blob")?;
    println!("Posted DA blob to L1 — tx {post_tx}");
    client.set_registry_root(&ep.registry.root()).await?;

    // Step 2: submit the quorum. SP1 (index 0) goes raw; RISC Zero (index 1) gets
    // its verifier selector prefixed onto the raw seal (risc0-ethereum encode_seal).
    let selector = client.risc0_selector().await.context("reading R0 verifier selector")?;
    let mut r0_proof = selector.to_vec();
    r0_proof.extend_from_slice(&r0_seal);

    let systems = [0u8, 1u8];
    let proofs = vec![sp1_proof, r0_proof];
    let tx = client
        .submit_epoch(&outputs, &commitment, &kzg_proof, &systems, &proofs)
        .await
        .context("submitEpoch with real proofs")?;
    println!("Submitted real 2-of-2 quorum (SP1 PLONK + RISC Zero Groth16) — tx {tx}");

    let onchain = client.get_epoch(epoch).await?;
    println!(
        "Epoch {epoch} finalized on-chain. per-site root 0x{}",
        hex::encode(onchain.per_site_root)
    );

    // Step 3: funder reveal against the live finalized epoch — fetch the blob
    // from the beacon, open the aggregate with one decryption, then audit each
    // site, checking the per-site sum against the sealed on-chain aggregate.
    let l1_beacon =
        std::env::var("L1_BEACON").unwrap_or_else(|_| "http://beacon.sacristy.local".into());
    let fetcher = BlobFetcher::connect(&l1_rpc, &l1_beacon).await?;
    let fetched = fetcher
        .fetch(&da_hash, da_block)
        .await
        .context("fetching DA payload from beacon")?;
    let payload = DaPayload::from_bytes(&fetched).context("decoding DA payload")?;
    let funder = &ep.funders[0];

    println!("\nFunder 0 opens the AGGREGATE with one decryption (no individual data):");
    let total = funder
        .open_aggregate(&payload.aggregate_ciphertexts[funder.index() as usize], AGG_MAX)
        .context("funder could not open the aggregate")?;
    println!("  REVEALED TOTAL: {total} L");

    println!("\nFunder 0 audits individual sites against the sealed on-chain aggregate:");
    let sites: Vec<SealedSite> = payload
        .sites
        .iter()
        .map(|s| SealedSite {
            device_id: s.device_id,
            commitment: s.commitment,
            opening: sensor::EncryptedOpening::from_bytes(&s.openings[funder.index() as usize])
                .expect("opening blob decodes"),
        })
        .collect();
    let report = funder
        .audit(&sites, &onchain.summed_commitment)
        .map_err(|e| anyhow::anyhow!("audit failed: {e:?}"))?;
    for (device_id, value) in &report.per_site {
        println!("  sensor {device_id}: {value} L");
    }
    println!("\n  Audit total {} L matches the sealed on-chain aggregate.", report.total);
    Ok(())
}
