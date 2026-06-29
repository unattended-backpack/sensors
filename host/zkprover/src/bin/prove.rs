//! Request proofs for one epoch from Hierophant. Both guest ELFs are embedded at
//! build time; only the endpoints + system selection are configured:
//!
//!   NETWORK_RPC_URL=<hierophant:9000> NETWORK_PRIVATE_KEY=… \
//!   BONSAI_API_URL=http://<hierophant:9010>/bonsai \
//!   PROVE_SYSTEMS=sp1            # or sp1,risc0 (default sp1)
//!   cargo run --release --bin prove -- <guest_input.bin> [bundle.json]
//!
//! `guest_input.bin` is from `orchestrator emit_witness`; `bundle.json` carries
//! the journal + whichever systems' proofs were produced.

use anyhow::{bail, Context, Result};
use loranet_zkprover::{ZkConfig, ZkProver};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let input_path = args.get(1).context("usage: prove <guest_input.bin> [bundle.json]")?;
    let out_path = args.get(2).map(String::as_str).unwrap_or("bundle.json");
    let systems = std::env::var("PROVE_SYSTEMS").unwrap_or_else(|_| "sp1".into());
    let do_sp1 = systems.contains("sp1");
    let do_risc0 = systems.contains("risc0");

    let guest_input = std::fs::read(input_path)
        .with_context(|| format!("reading guest input {input_path}"))?;

    let prover = ZkProver::new(ZkConfig::from_env());
    prover.init_logging();

    let mut journal: Option<Vec<u8>> = None;
    let mut sp1 = serde_json::Value::Null;
    let mut risc0 = serde_json::Value::Null;

    if do_sp1 {
        let (j, p) = prover.prove_sp1(&guest_input).context("SP1 proof")?;
        journal = Some(j);
        sp1 = serde_json::to_value(&p)?;
    }
    if do_risc0 {
        let (j, p) = prover.prove_risc0(&guest_input).context("RISC Zero proof")?;
        if let Some(existing) = &journal {
            if existing != &j {
                bail!("journal mismatch between SP1 and RISC Zero — guests diverged");
            }
        }
        journal = Some(j);
        risc0 = serde_json::to_value(&p)?;
    }

    let journal = journal.context("no systems selected (set PROVE_SYSTEMS)")?;
    let bundle = serde_json::json!({
        "journal": format!("0x{}", hex::encode(&journal)),
        "sp1": sp1,
        "risc0": risc0,
    });
    std::fs::write(out_path, serde_json::to_vec_pretty(&bundle)?)
        .with_context(|| format!("writing {out_path}"))?;
    eprintln!("wrote {out_path}: journal {} bytes, systems [{systems}]", journal.len());
    Ok(())
}
