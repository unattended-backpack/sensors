//! Full slice through the trust story at the data level: sensors produce signed,
//! sealed readings; the (blind) protocol verifies and aggregates them; a funder
//! reopens each individual site via its `(v, r)` opening; and a funder opens the
//! *aggregate* with a single ElGamal decryption — never touching the individuals.

use protocol::registry::{RegistryEntry, RegistryTree};
use protocol::{elgamal, verify_and_aggregate, AggregationInputs, Generators, RistrettoPoint, Scalar};
use rand_core::{OsRng, RngCore};
use sensor::{open, FunderPubkeys, FunderSecret, Reading, Sensor};
use x25519_dalek::{PublicKey, StaticSecret};

const EPOCH: u64 = 42;

fn rand_scalar() -> Scalar {
    let mut w = [0u8; 64];
    OsRng.fill_bytes(&mut w);
    Scalar::from_bytes_mod_order_wide(&w)
}

/// A funder's two secrets and the public bundle a sensor encrypts to.
struct FunderKit {
    sealed_secret: FunderSecret,
    aggregate_secret: Scalar,
}

fn funder_set(n: usize) -> (Vec<FunderKit>, Vec<FunderPubkeys>, Vec<RistrettoPoint>) {
    let mut kits = Vec::new();
    let mut pubs = Vec::new();
    let mut agg_pubs = Vec::new();
    for _ in 0..n {
        let sealed_secret = StaticSecret::random_from_rng(OsRng);
        let aggregate_secret = rand_scalar();
        let aggregate = elgamal::public_key(&aggregate_secret);
        pubs.push(FunderPubkeys { sealed: PublicKey::from(&sealed_secret), aggregate });
        agg_pubs.push(aggregate);
        kits.push(FunderKit { sealed_secret, aggregate_secret });
    }
    (kits, pubs, agg_pubs)
}

#[test]
fn sensors_to_protocol_to_funder() {
    let values = [10u64, 25, 7, 40, 3, 88, 12, 19, 6, 50];
    let (kits, funder_pubs, agg_pubs) = funder_set(3);

    // Generate devices, then enroll them all into one registry.
    let sensors: Vec<Sensor> = (0..values.len())
        .map(|i| Sensor::generate(protocol::DeviceId(i as u64), OsRng))
        .collect();
    let entries: Vec<RegistryEntry> = sensors.iter().map(Sensor::registry_entry).collect();
    let registry = RegistryTree::new(entries);

    // Each sensor produces its sealed reading.
    let readings: Vec<Reading> = sensors
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let branch = registry.branch_for(s.device_id()).expect("enrolled");
            s.produce(EPOCH, 0, values[i], &branch, &funder_pubs, OsRng)
        })
        .collect();

    // The blind prover/guest verifies and aggregates the public objects only —
    // including verifying every value-equality proof on the aggregate channel.
    let objects: Vec<_> = readings.iter().map(|r| r.object.clone()).collect();

    let inputs = AggregationInputs {
        epoch_id: EPOCH,
        registry_root: registry.root(),
        blob_commitment: [0u8; 48],
        funder_keys: &agg_pubs,
        objects: &objects,
    };
    let result = verify_and_aggregate(&inputs).expect("valid batch");
    let out = result.public_outputs;
    assert_eq!(out.count, values.len() as u64);

    let gens = Generators::new();
    let total: u64 = values.iter().sum();

    // Individual channel: funder 0 opens each site's (v, r) and reopens its
    // on-chain commitment.
    let mut sum_v = 0u64;
    let mut sum_r = Scalar::ZERO;
    for (i, reading) in readings.iter().enumerate() {
        let opening = open(&reading.openings[0], &kits[0].sealed_secret).expect("funder 0 opens");
        assert_eq!(opening.value, values[i]);
        let recomputed = gens.commit(Scalar::from(opening.value), opening.blinding).compress();
        assert_eq!(recomputed, reading.object.commitment, "site {i} must reopen");
        sum_v += opening.value;
        sum_r += opening.blinding;
    }
    let reopened_aggregate = gens.commit(Scalar::from(sum_v), sum_r).compress().to_bytes();
    assert_eq!(out.summed_commitment, reopened_aggregate);
    assert_eq!(sum_v, total);

    // Aggregate channel: funder 0 opens the aggregate with ONE decryption of the
    // summed ElGamal ciphertext — no individual openings touched.
    let agg_ct = result.aggregate_ciphertexts[0];
    let point = elgamal::decrypt_point(&agg_ct, &kits[0].aggregate_secret).unwrap();
    assert_eq!(elgamal::recover_value(&point, 10_000), Some(total));

    // The single zkVM guest entrypoint: the same batch routed through the
    // postcard witness + `run` yields the identical ABI journal.
    let gi = protocol::GuestInput {
        epoch_id: EPOCH,
        registry_root: registry.root(),
        blob_commitment: vec![0u8; 48],
        funder_keys: agg_pubs.iter().map(|p| p.compress().to_bytes()).collect(),
        objects: objects.clone(),
    };
    let journal = protocol::run(&gi.to_bytes()).expect("guest run");
    assert_eq!(journal, out.to_journal());
}
