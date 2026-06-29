//! RISC Zero guest wrapper. Thin: hook RISC Zero's I/O to the single shared guest
//! program `protocol::run` — the exact same logic the SP1 guest runs (the whole
//! point of keeping it in `protocol`).

#![no_main]
risc0_zkvm::guest::entry!(main);

use risc0_zkvm::guest::env;

fn main() {
    // The full witness: a postcard-encoded `protocol::GuestInput`, read as bytes.
    let input: Vec<u8> = env::read();

    // Run the shared guest program. An `Err` means a dishonest batch — panic so
    // no proof is produced.
    let journal = protocol::run(&input).expect("verify_and_aggregate rejected the batch");

    // Commit the ABI-encoded PublicOutputs to the journal.
    env::commit_slice(&journal);
}
