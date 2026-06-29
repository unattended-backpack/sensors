//! Emit the zkVM witness for one epoch (for proving on a Hierophant instance).
//!
//!   cargo run -p orchestrator --bin emit_witness -- [epoch] [out_dir]
//!
//! Writes `guest_input.bin` (the postcard `GuestInput` the SP1/RISC Zero guests
//! read) and `meta.json` (the natively-expected outputs + the blob commitment /
//! KZG proof needed for on-chain submission). The witness is built from the
//! *same* deterministic epoch the mock demo uses, so the guest's journal must
//! match `meta.expected_journal`.

use anyhow::{Context, Result};
use orchestrator::build_epoch;
use std::path::PathBuf;

fn hx(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let epoch: u64 = args.get(1).map(|s| s.parse()).transpose()?.unwrap_or(1);
    let out_dir = PathBuf::from(args.get(2).map(String::as_str).unwrap_or("witness"));
    std::fs::create_dir_all(&out_dir).context("creating output dir")?;

    let ep = build_epoch(epoch)?;

    let witness_path = out_dir.join("guest_input.bin");
    std::fs::write(&witness_path, ep.guest_input.to_bytes()).context("writing guest_input.bin")?;

    let meta = serde_json::json!({
        "epoch_id": epoch,
        "expected_journal": hx(&ep.expected.to_journal()),
        "da_hash": hx(&ep.expected.da_hash),
        "blob_z": hx(&ep.expected.blob_z),
        "blob_y": hx(&ep.expected.blob_y),
        "summed_commitment": hx(&ep.expected.summed_commitment),
        "per_site_root": hx(&ep.expected.per_site_root),
        "registry_root": hx(&ep.expected.registry_root),
        "count": ep.expected.count,
        "commitment": hx(&ep.artifacts.commitment),
        "kzg_proof": hx(&ep.artifacts.kzg_proof),
    });
    let meta_path = out_dir.join("meta.json");
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?).context("writing meta.json")?;

    eprintln!(
        "wrote {} ({} bytes) and {} — expected journal {}",
        witness_path.display(),
        ep.guest_input.to_bytes().len(),
        meta_path.display(),
        hx(&ep.expected.to_journal()),
    );
    Ok(())
}
