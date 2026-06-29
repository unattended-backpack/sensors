//! Execute the RISC Zero guest on Hierophant *without proving* and print its
//! cycle stats. Gauges how heavy the (mostly unaccelerated) R0 guest is before
//! committing to a full Groth16 proof:
//!
//!   BONSAI_API_URL=http://hierophant:9010/bonsai \
//!   cargo run --release --bin measure_r0 -- <guest_input.bin>

use anyhow::{Context, Result};
use loranet_zkprover::{ZkConfig, ZkProver};

fn main() -> Result<()> {
    let input_path = std::env::args()
        .nth(1)
        .context("usage: measure_r0 <guest_input.bin>")?;
    let guest_input =
        std::fs::read(&input_path).with_context(|| format!("reading {input_path}"))?;

    let prover = ZkProver::new(ZkConfig::from_env());
    prover.init_logging();

    let stats = prover.execute_risc0(&guest_input).context("R0 execute-only")?;
    let mhz = stats.total_cycles as f64 / 1_000_000.0;
    eprintln!("RISC Zero guest execution:");
    eprintln!("  user cycles : {}", stats.user_cycles);
    eprintln!("  total cycles: {} ({:.1}M)", stats.total_cycles, mhz);
    eprintln!("  segments    : {}", stats.segments);
    Ok(())
}
