//! The mock demo runner (all proofs mocked).
//!
//! Builds one epoch via [`orchestrator::build_epoch`], runs the blind mock prover,
//! posts the DA blob, submits the quorum (two mock proofs) to L1, and has a funder
//! open the aggregate then drill into individual sites. The real-proof path emits
//! the same epoch's witness via the `emit_witness` binary and proves it on a
//! Hierophant instance.

use anyhow::{Context, Result};
use events::{Emitter, Event};
use std::fs::File;
use std::time::Instant;

use chain::{ChainClient, Deployment};
use da::{BlobArtifacts, BlobFetcher, DaPayload};
use funder::SealedSite;
use orchestrator::{build_epoch, AGG_MAX};
use prover::{Batch, MockProver, Prover};

fn hx(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

#[tokio::main]
async fn main() -> Result<()> {
    let l1_rpc = std::env::var("L1_RPC").unwrap_or_else(|_| "http://rpc.sacristy.local".into());
    let l1_beacon =
        std::env::var("L1_BEACON").unwrap_or_else(|_| "http://beacon.sacristy.local".into());
    let private_key = std::env::var("ADMIN_PRIVATE_KEY")
        .context("ADMIN_PRIVATE_KEY must be set (a key funded on L1_RPC)")?;
    let deployments_file =
        std::env::var("DEPLOYMENTS_FILE").unwrap_or_else(|_| "deployments/latest.json".into());
    let events_file = std::env::var("EVENTS_FILE").unwrap_or_else(|_| "events.jsonl".into());

    let mut emitter = Emitter::new(File::create(&events_file).context("creating event log")?);
    println!("loranet demo — verifiable water distribution\n");

    // --- Connect to L1 and pick the next epoch ------------------------------
    let deployment = Deployment::load(&deployments_file)
        .with_context(|| format!("{deployments_file} not found — run `make deploy` first"))?;
    let client = ChainClient::connect(&l1_rpc, &private_key, &deployment).await?;
    let epoch = client.latest_epoch().await?.saturating_add(1);
    println!("Chain: connected to {l1_rpc} (chain id {}), epoch {epoch}", client.chain_id());
    println!("DA: EIP-4844 blobs — posted then proven in two steps (beacon {l1_beacon})\n");

    // --- Build the epoch (funders, sensors, readings, payload, blob) --------
    let ep = build_epoch(epoch)?;
    let BlobArtifacts { sidecar, commitment, da_hash, kzg_proof, .. } = ep.artifacts;
    println!(
        "Enrolled {} sensors, {} funders. Registry root {}",
        ep.objects.len(),
        ep.funders.len(),
        hx(&ep.registry.root())
    );

    println!("\nSensors signing sealed readings:");
    for (i, reading) in ep.readings.iter().enumerate() {
        let commitment = hx(reading.object.commitment.as_bytes());
        println!("  sensor {i}: value sealed → {commitment}");
        emitter.emit(&Event::SensorSigned { device_id: i as u64, epoch, commitment }).ok();
    }
    println!("\nBuilt DA blob. da_hash {}", hx(&da_hash));

    // --- Blind prover (mock): verify proofs, aggregate, bind the blob -------
    println!("\nProver (blind — sees no values) verifying proofs, aggregating, binding blob:");
    emitter.emit(&Event::ProofStarted).ok();
    let started = Instant::now();
    let batch = Batch {
        epoch_id: epoch,
        registry_root: ep.registry.root(),
        blob_commitment: commitment,
        funder_keys: ep.agg_keys.clone(),
        objects: ep.objects.clone(),
    };
    let bundle = MockProver::new()
        .prove(&batch)
        .map_err(|e| anyhow::anyhow!("aggregation failed: {e}"))?;
    let ms = started.elapsed().as_millis() as u64;
    let outputs = &bundle.public_outputs;
    println!("  aggregated {} readings", outputs.count);
    println!("  sealed aggregate (opaque): {}", hx(&outputs.summed_commitment));
    emitter
        .emit(&Event::Aggregated { count: outputs.count, summed_commitment: hx(&outputs.summed_commitment) })
        .ok();
    emitter.emit(&Event::ProofComplete { proof_id: bundle.proof_id(), ms }).ok();

    // --- Step 1: post the backing blob to L1 (separate from proving) --------
    let (post_tx, da_block) = client.post_blobs(sidecar).await.context("posting DA blob")?;
    println!("\nPosted DA blob to L1 — tx {post_tx}");

    // --- Step 2: submit the quorum (point-eval binds it to the posted blob) ---
    client.set_registry_root(&ep.registry.root()).await?;
    let systems = [0u8, 1u8];
    let proofs = vec![bundle.proof_bytes.clone(), bundle.proof_bytes.clone()];
    let tx = client
        .submit_epoch(outputs, &commitment, &kzg_proof, &systems, &proofs)
        .await?;
    println!("Submitted quorum proof to L1 — tx {tx}");
    emitter.emit(&Event::Submitted { tx: tx.clone() }).ok();

    let onchain = client.get_epoch(epoch).await?;
    println!("On-chain epoch {epoch} finalized. per-site root {}", hx(&onchain.per_site_root));
    emitter.emit(&Event::StateAdvanced { epoch, root: hx(&onchain.per_site_root) }).ok();

    // --- Funder reveal: aggregate first (common path), then drill-down ------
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
    emitter.emit(&Event::FunderDecrypted { who: "funder-0".into(), scope: "aggregate".into(), value: total }).ok();

    println!("\nFunder 0 drills into individual sites (audit), verifying each against L1:");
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

    println!("\nEvent log written to {events_file}");
    Ok(())
}
