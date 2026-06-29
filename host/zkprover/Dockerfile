# Builds both loranet zkVM guests + the prover host inside the Petros image
# (which carries the SP1 + RISC Zero guest toolchains), mirroring Hierophant's
# fibonacci Dockerfiles. Build context is the loranet repo root.
ARG BUILD_IMAGE=petros:latest
FROM ${BUILD_IMAGE}

WORKDIR /loranet
# The shared no_std guest crate, both guest wrappers, and the prover host. The
# guests path-dep ../../crates/protocol; host build.rs compiles both via
# sp1-build + risc0-build. --chown to the Petros build user (uid 10001) so cargo
# can write target/ inside the copied tree.
COPY --chown=10001:10001 crates/protocol/ crates/protocol/
COPY --chown=10001:10001 guest/ guest/
COPY --chown=10001:10001 host/zkprover/ host/zkprover/

WORKDIR /loranet/host/zkprover
# build.rs runs sp1-build (32-bit guest, patches apply) + risc0-build.
ENV RISC0_BUILD_LOCKED=1
# Build all host bins: `prove` (request proofs) + `measure_r0` (execute-only
# cycle/segment measurement). build.rs compiles both guests once for either.
RUN cargo build --release --bins --locked

# SP1 talks to Hierophant's network gRPC; throwaway key with no assets (same as
# Hierophant's fibonacci test). Endpoints are overridden at run time to point at
# the hierophant container.
ENV RUST_LOG=info
ENV SP1_PROVER=network
ENV NETWORK_PRIVATE_KEY=9edaae0d468d0dbb808b2f4ac28b4319186ab9824b9f28d9ac1ad99f8868bb96
ENV NETWORK_RPC_URL=http://hierophant:9000
ENV BONSAI_API_URL=http://hierophant:9010/bonsai
ENV BONSAI_API_KEY=

# Reads the witness from a mounted /witness dir and writes the quorum bundle.
CMD ["./target/release/prove", "/witness/guest_input.bin", "/witness/bundle.json"]
