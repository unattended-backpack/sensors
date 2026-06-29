//! Build both zkVM guests at compile time (Petros has the toolchains):
//!   - SP1: `sp1-build` compiles `guest/sp1` to its 32-bit (v5) ELF, building
//!     in the guest dir so its `[patch.crates-io]` precompiles apply.
//!     `include_elf!("loranet-guest-sp1")` picks it up.
//!   - RISC Zero: `risc0-build` compiles + embeds the guest via `methods.rs`.

use sp1_build::BuildArgs;

fn main() {
    sp1_build::build_program_with_args(
        "../../guest/sp1",
        BuildArgs { locked: true, ..Default::default() },
    );
    risc0_build::embed_methods();
}
