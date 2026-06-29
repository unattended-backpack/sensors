//! Prints a valid EIP-4844 point-evaluation vector (da_hash, z, y, commitment,
//! proof) for a fixed payload, for hardcoding into the Solidity tests.
//!
//!   cargo run -p da --example blob_vector

fn main() {
    let a = da::build_blob_artifacts(b"loranet-forge-test-vector").expect("artifacts");
    println!("DA_HASH    0x{}", hex::encode(a.da_hash));
    println!("BLOB_Z     0x{}", hex::encode(a.z));
    println!("BLOB_Y     0x{}", hex::encode(a.y));
    println!("COMMITMENT 0x{}", hex::encode(a.commitment));
    println!("KZG_PROOF  0x{}", hex::encode(a.kzg_proof));
}
