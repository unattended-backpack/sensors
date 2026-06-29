//! Retrieve a RISC Zero Groth16 receipt by session uuid and write the quorum
//! bundle — for recovering a proof whose host poll timed out while the worker
//! kept going. Set PROOF_TIMEOUT_SECS to outlast the remaining proving.
//!
//!   BONSAI_API_URL=http://hierophant:9010/bonsai PROOF_TIMEOUT_SECS=7200 \
//!   cargo run --release --bin fetch_risc0 -- <session_uuid> [bundle.json]

use anyhow::{Context, Result};
use loranet_zkprover::{ZkConfig, ZkProver};

fn main() -> Result<()> {
    let uuid = std::env::args()
        .nth(1)
        .context("usage: fetch_risc0 <session_uuid> [bundle.json]")?;
    let out = std::env::args().nth(2).unwrap_or_else(|| "bundle_risc0.json".into());

    let prover = ZkProver::new(ZkConfig::from_env());
    prover.init_logging();

    let (journal, p) = prover.fetch_risc0(&uuid).context("fetch R0 receipt")?;
    let bundle = serde_json::json!({
        "journal": format!("0x{}", hex::encode(&journal)),
        "sp1": serde_json::Value::Null,
        "risc0": serde_json::to_value(&p)?,
    });
    std::fs::write(&out, serde_json::to_vec_pretty(&bundle)?)
        .with_context(|| format!("writing {out}"))?;
    eprintln!("wrote {out}: journal {} bytes", journal.len());
    Ok(())
}
