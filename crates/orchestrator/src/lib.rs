//! Shared epoch construction for the orchestrator binaries.
//!
//! [`build_epoch`] deterministically (seeded) builds one full epoch: funders,
//! sensors, signed readings, the aggregated objects, the DA payload + blob
//! artifacts, the zkVM [`GuestInput`] witness, and the natively-computed
//! expected [`PublicOutputs`]. The mock demo (`main`) and the real-proof witness
//! emitter (`emit_witness`) both build on this, so the witness handed to the
//! zkVM is exactly what the mock path aggregates.

use anyhow::{Context, Result};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use da::{build_blob_artifacts, BlobArtifacts};
use funder::Funder;
use protocol::registry::{RegistryEntry, RegistryTree};
use protocol::{
    verify_and_aggregate, AggregationInputs, Ciphertext, DaPayload, GuestInput, PublicOutputs,
    RistrettoPoint, SensorObject,
};
use sensor::{FunderPubkeys, Reading, Sensor};

/// Fixed seed: the whole epoch is reproducible (so the funder can regenerate its
/// keys, and the witness is identical across runs).
pub const SEED: u64 = 0xC0FFEE;
/// One funder key is all the demo needs. In production a threshold scheme can be
/// a simple 1/N quorum where each funder holds its own key, so the aggregate
/// channel's per-funder cost stays at one regardless.
pub const NUM_FUNDERS: usize = 1;
/// Ten sites, one daily volume (litres) each.
pub const DAILY_VOLUMES: [u64; 10] = [120, 85, 200, 64, 175, 90, 130, 45, 210, 100];
/// Upper bound for the aggregate discrete-log recovery (well above any total).
pub const AGG_MAX: u64 = 10_000_000;

/// Everything one epoch produces, shared by the demo binaries.
pub struct Epoch {
    pub epoch_id: u64,
    pub funders: Vec<Funder>,
    pub funder_pubkeys: Vec<FunderPubkeys>,
    pub agg_keys: Vec<RistrettoPoint>,
    pub registry: RegistryTree,
    pub readings: Vec<Reading>,
    pub objects: Vec<SensorObject>,
    pub payload: DaPayload,
    pub payload_bytes: Vec<u8>,
    pub artifacts: BlobArtifacts,
    /// The postcard witness for the zkVM guest.
    pub guest_input: GuestInput,
    /// Expected public outputs, computed natively over the same inputs — the
    /// guest's journal must equal `expected.to_journal()`.
    pub expected: PublicOutputs,
}

/// Build one deterministic epoch for `epoch_id`.
pub fn build_epoch(epoch_id: u64) -> Result<Epoch> {
    let mut rng = ChaCha20Rng::seed_from_u64(SEED);

    let funders: Vec<Funder> =
        (0..NUM_FUNDERS).map(|j| Funder::generate(j as u8, &mut rng)).collect();
    let funder_pubkeys: Vec<FunderPubkeys> = funders.iter().map(Funder::pubkeys).collect();
    let agg_keys: Vec<RistrettoPoint> = funder_pubkeys.iter().map(|f| f.aggregate).collect();

    let sensors: Vec<Sensor> = (0..DAILY_VOLUMES.len())
        .map(|i| Sensor::generate(protocol::DeviceId(i as u64), &mut rng))
        .collect();
    let registry = RegistryTree::new(
        sensors.iter().map(Sensor::registry_entry).collect::<Vec<RegistryEntry>>(),
    );

    let readings: Vec<Reading> = sensors
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let branch = registry.branch_for(s.device_id()).expect("enrolled");
            s.produce(epoch_id, 0, DAILY_VOLUMES[i], &branch, &funder_pubkeys, &mut rng)
        })
        .collect();
    let objects: Vec<SensorObject> = readings.iter().map(|r| r.object.clone()).collect();

    // Summed per-funder aggregate ciphertexts (same as the guest computes).
    let agg_cts: Vec<Ciphertext> = (0..NUM_FUNDERS)
        .map(|j| protocol::elgamal::sum(&objects.iter().map(|o| o.aggregate_cts[j]).collect::<Vec<_>>()))
        .collect::<core::result::Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("summing aggregate channel: {e}"))?;

    let payload = protocol::payload::build(&objects, agg_cts);
    let payload_bytes = payload.to_bytes();
    let artifacts = build_blob_artifacts(&payload_bytes).context("building DA blob artifacts")?;

    let guest_input = GuestInput {
        epoch_id,
        registry_root: registry.root(),
        blob_commitment: artifacts.commitment.to_vec(),
        funder_keys: agg_keys.iter().map(|p| p.compress().to_bytes()).collect(),
        objects: objects.clone(),
    };

    // Native cross-check: same result the guest must reproduce.
    let inputs = AggregationInputs {
        epoch_id,
        registry_root: registry.root(),
        blob_commitment: artifacts.commitment,
        funder_keys: &agg_keys,
        objects: &objects,
    };
    let expected = verify_and_aggregate(&inputs)
        .map_err(|e| anyhow::anyhow!("native verify_and_aggregate: {e}"))?
        .public_outputs;

    Ok(Epoch {
        epoch_id,
        funders,
        funder_pubkeys,
        agg_keys,
        registry,
        readings,
        objects,
        payload,
        payload_bytes,
        artifacts,
        guest_input,
        expected,
    })
}
