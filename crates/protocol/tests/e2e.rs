//! End-to-end exercise of the aggregation spine: build enrolled sensors, sign
//! real readings, run `verify_and_aggregate`, and check the sealed aggregate
//! opens to the true sum — plus the dedup and tamper-rejection guarantees.

use ed25519_dalek::{Signer, SigningKey};
use protocol::registry::{RegistryEntry, RegistryTree};
use protocol::signing::signing_message;
use protocol::{
    verify_and_aggregate, AggregationInputs, CompressedRistretto, DeviceId, Generators,
    ProtocolError, Scalar, SensorObject,
};
use rand_core::{OsRng, RngCore};

const EPOCH: u64 = 7;

/// A sensor's private state plus the public object it emits.
struct Sensor {
    value: u64,
    blinding: Scalar,
    object: SensorObject,
}

fn rand_scalar() -> Scalar {
    let mut wide = [0u8; 64];
    OsRng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Build `n` enrolled sensors, each committing `values[i]` for `EPOCH`.
fn build_network(values: &[u64]) -> (RegistryTree, Vec<Sensor>) {
    let gens = Generators::new();

    // Keys + identities first, so we can build the registry before the objects
    // (each object needs its enrollment branch, which needs the finished tree).
    let keys: Vec<SigningKey> = (0..values.len()).map(|_| SigningKey::generate(&mut OsRng)).collect();
    let entries: Vec<RegistryEntry> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| RegistryEntry {
            device_id: DeviceId(i as u64),
            pubkey: k.verifying_key().to_bytes(),
        })
        .collect();
    let registry = RegistryTree::new(entries);

    let sensors = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let device_id = DeviceId(i as u64);
            let value = values[i];
            let blinding = rand_scalar();
            let commitment = gens.commit(Scalar::from(value), blinding).compress();

            let msg = signing_message(device_id, EPOCH, 0, &commitment);
            let signature = key.sign(&msg).to_bytes();

            let object = SensorObject {
                device_id,
                epoch: EPOCH,
                counter: 0,
                commitment,
                signature,
                pubkey: key.verifying_key().to_bytes(),
                enrollment: registry.branch_for(device_id).expect("enrolled"),
                // This suite exercises the core spine; the aggregate channel is
                // covered separately (see the elgamal/equality tests and the
                // sensor e2e), so no funder ciphertexts here.
                aggregate_cts: Vec::new(),
                equality_proofs: Vec::new(),
                openings: Vec::new(),
            };
            Sensor { value, blinding, object }
        })
        .collect();

    (registry, sensors)
}

fn inputs<'a>(registry: &RegistryTree, objects: &'a [SensorObject]) -> AggregationInputs<'a> {
    AggregationInputs {
        epoch_id: EPOCH,
        registry_root: registry.root(),
        blob_commitment: [0u8; 48],
        funder_keys: &[],
        objects,
    }
}

#[test]
fn sealed_aggregate_opens_to_the_true_sum() {
    let values = [10u64, 25, 7, 40, 3, 88, 12, 19, 6, 50];
    let (registry, sensors) = build_network(&values);
    let objects: Vec<SensorObject> = sensors.iter().map(|s| s.object.clone()).collect();

    let out = verify_and_aggregate(&inputs(&registry, &objects)).expect("valid batch").public_outputs;
    assert_eq!(out.count, values.len() as u64);

    // The funder reconstructs (Σv, Σr) from the openings, recomputes the
    // commitment, and it must equal the sealed aggregate stored on-chain.
    let gens = Generators::new();
    let sum_v: u64 = sensors.iter().map(|s| s.value).sum();
    let sum_r: Scalar = sensors.iter().fold(Scalar::ZERO, |acc, s| acc + s.blinding);
    let reopened = gens.commit(Scalar::from(sum_v), sum_r).compress().to_bytes();

    assert_eq!(out.summed_commitment, reopened, "aggregate must open to Σv");
}

#[test]
fn duplicate_reading_is_counted_once() {
    let values = [10u64, 25, 7];
    let (registry, sensors) = build_network(&values);
    let mut objects: Vec<SensorObject> = sensors.iter().map(|s| s.object.clone()).collect();
    // The same reading reaches a second exit: an identical duplicate.
    objects.push(sensors[1].object.clone());

    let out = verify_and_aggregate(&inputs(&registry, &objects)).expect("valid batch").public_outputs;
    assert_eq!(out.count, 3, "identical duplicate must collapse");

    // And the result is identical to the no-duplicate batch — convergence.
    let deduped: Vec<SensorObject> = sensors.iter().map(|s| s.object.clone()).collect();
    let clean = verify_and_aggregate(&inputs(&registry, &deduped)).unwrap().public_outputs;
    assert_eq!(out.summed_commitment, clean.summed_commitment);
    assert_eq!(out.per_site_root, clean.per_site_root);
}

#[test]
fn conflicting_duplicate_is_rejected() {
    let values = [10u64, 25, 7];
    let (registry, sensors) = build_network(&values);
    let mut objects: Vec<SensorObject> = sensors.iter().map(|s| s.object.clone()).collect();

    // Same (device_id, counter), different commitment → a forgery attempt.
    let mut evil = sensors[0].object.clone();
    let mut c = evil.commitment.to_bytes();
    c[0] ^= 0xff;
    evil.commitment = CompressedRistretto(c);
    objects.push(evil);

    assert_eq!(
        verify_and_aggregate(&inputs(&registry, &objects)).unwrap_err(),
        ProtocolError::ConflictingDuplicate
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let values = [10u64, 25, 7];
    let (registry, sensors) = build_network(&values);
    let mut objects: Vec<SensorObject> = sensors.iter().map(|s| s.object.clone()).collect();
    objects[2].signature[0] ^= 0x01;

    assert_eq!(
        verify_and_aggregate(&inputs(&registry, &objects)).unwrap_err(),
        ProtocolError::BadSignature
    );
}

#[test]
fn tampered_commitment_is_rejected() {
    let values = [10u64, 25, 7];
    let (registry, sensors) = build_network(&values);
    let mut objects: Vec<SensorObject> = sensors.iter().map(|s| s.object.clone()).collect();
    // Flip a commitment byte but leave the signature: the signature now covers
    // a different C, so verification must fail (or the point fails to decode).
    let mut c = objects[1].commitment.to_bytes();
    c[5] ^= 0x80;
    objects[1].commitment = CompressedRistretto(c);

    assert!(verify_and_aggregate(&inputs(&registry, &objects)).is_err());
}

#[test]
fn unenrolled_device_is_rejected() {
    let values = [10u64, 25, 7];
    let (registry, sensors) = build_network(&values);
    let mut objects: Vec<SensorObject> = sensors.iter().map(|s| s.object.clone()).collect();
    // Swap in a key that is not the enrolled one: its leaf is not under the root.
    objects[0].pubkey = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();

    assert_eq!(
        verify_and_aggregate(&inputs(&registry, &objects)).unwrap_err(),
        ProtocolError::NotEnrolled
    );
}
