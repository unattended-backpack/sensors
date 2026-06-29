//! SP1 guest wrapper. Thin: hook SP1's I/O to the single shared guest program
//! `protocol::run`. All the actual logic (verify signatures + enrollment + value-
//! equality proofs, dedup, sum the sealed aggregate, bind the DA blob) lives in
//! `protocol` and is identical to what the RISC Zero guest runs.

#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    // The full witness: a postcard-encoded `protocol::GuestInput`.
    let input = sp1_zkvm::io::read_vec();

    // Run the shared guest program. An `Err` means a dishonest batch — panic so
    // no proof is produced.
    let journal = protocol::run(&input).expect("verify_and_aggregate rejected the batch");

    // Commit the ABI-encoded PublicOutputs as the public values.
    sp1_zkvm::io::commit_slice(&journal);
}
