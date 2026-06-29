//! # `protocol` — the single-sourced crypto + aggregation spine
//!
//! This crate is the one place the cryptographic construction of the verifiable
//! water-distribution demo lives. The *same source* is compiled:
//!
//! * **natively** — for the simulator, the host prover, and every test, and
//! * **inside a zkVM guest** — where [`verify_and_aggregate`] is the program
//!   whose correct execution gets proven to Ethereum.
//!
//! To make the second build possible the crate is `#![no_std]` (with `alloc`).
//! It is also **verification-only**: it never generates randomness or signs
//! anything, so there is no RNG to smuggle into a guest. Signing and encryption
//! live in the host-side `sensor` crate.
//!
//! ## The blind prover (the property to protect)
//!
//! The prover — and therefore this guest program — sees **neither the individual
//! values nor their sum**. Its witness is commitments, signatures, and (later)
//! range proofs; never a plaintext value `v`. Anything that takes `v` as a guest
//! input has broken the central property of the design.
//!
//! Because the prover is blind it cannot range-check `v` with a plain `assert!`.
//! Early on we rely on RoT-attested bounds (the device firmware bounds the value
//! before signing) and accept the documented wrapping gap; the sound version
//! later closes it with in-guest range-proof verification. See [`aggregate`] for
//! where this bites.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod aggregate;
pub mod blob;
pub mod commitment;
pub mod da;
pub mod elgamal;
pub mod equality;
pub mod error;
pub mod guest_io;
pub mod hashtree;
pub mod payload;
pub mod registry;
pub mod signing;
pub mod types;

pub use aggregate::{verify_and_aggregate, AggregationInputs, AggregationResult, PublicOutputs};
pub use elgamal::Ciphertext;
pub use guest_io::{run, GuestError, GuestInput};
pub use payload::{DaPayload, DaSite};
pub use equality::EqualityProof;
pub use commitment::{commit, Generators};
pub use error::ProtocolError;
pub use types::{DeviceId, SensorObject};

// Re-export the curve primitives callers need to construct inputs, so the rest
// of the workspace pins the *same* dalek version through this crate.
pub use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
