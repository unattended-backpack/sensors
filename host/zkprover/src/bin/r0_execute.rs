//! Fast R0 correctness oracle: run the RISC Zero guest through the in-process
//! rv32im executor (accelerators ACTIVE, but NO proving) and print the journal.
//!
//! The journal is fixed at execution time — the proof only attests it — so this
//! reproduces the exact PublicOutputs a full Groth16 proof would commit, in
//! seconds instead of ~30 minutes. Compare its output to the native
//! `expected_journal` to check whether R0's accelerated crypto is bit-faithful.
//!
//!   cargo run --release --bin r0_execute -- <guest_input.bin>

use anyhow::{Context, Result};
use loranet_zkprover::LORANET_GUEST_RISC0_ELF;
use risc0_zkvm::{ExecutorEnv, ExecutorImpl};

fn main() -> Result<()> {
    let path = std::env::args()
        .nth(1)
        .context("usage: r0_execute <guest_input.bin>")?;
    let witness = std::fs::read(&path).with_context(|| format!("reading {path}"))?;

    // The guest reads its witness as `Vec<u8>` via `env::read()`.
    let env = ExecutorEnv::builder()
        .write(&witness)
        .map_err(|e| anyhow::anyhow!("env write: {e}"))?
        .build()
        .map_err(|e| anyhow::anyhow!("env build: {e}"))?;

    let session = ExecutorImpl::from_elf(env, LORANET_GUEST_RISC0_ELF)?
        .run()
        .context("executor run")?;
    let journal = session.journal.context("guest produced no journal")?.bytes;
    println!("0x{}", hex::encode(&journal));
    Ok(())
}
