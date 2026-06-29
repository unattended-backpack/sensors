# Vendored zkVM verifier contracts

Sovereign, in-repo copies of the upstream zkVM verifier contracts the loranet
`EpochState` quorum depends on. The deploy script (`script/Deploy.s.sol`)
deploys these **directly** and never routes through the upstream
`SP1VerifierGateway` (`Ownable`, with an irreversible `freezeRoute` killswitch)
or `RiscZeroVerifierRouter` (`Ownable2Step`). The base verifiers below are
immutable and admin-free: once deployed, no one — including us — can freeze,
upgrade, or shut them down.

Every `.sol` here is byte-identical to its upstream source (kept with its
original SPDX header). The only added artifacts are this README, the loranet
`R0Verifier.sol` wrapper (one directory up), and the `openzeppelin/` foundry
remapping.

## SP1 — `sp1/`

- Source: `github.com/succinctlabs/sp1-contracts`, `contracts/src/v5.0.0/`
  (`SP1VerifierPlonk.sol`, `PlonkVerifier.sol`) plus
  `contracts/src/ISP1Verifier.sol`.
- License: MIT (per each file's SPDX header).
- Version match — loranet's prover is `sp1-sdk` 5.2.4, whose PLONK proofs
  report **circuit version `v5.0.0`**. The deployed verifier
  (`SP1VerifierPlonk.sol`) reports `VERSION() == "v5.0.0"` and
  `VERIFIER_HASH() == 0xd4e8ecd2357dd882209800acd6abb443d231cf287d77ba62b732ce937c8b56e7`
  (selector `0xd4e8ecd2`); the SP1 proof's first 4 bytes are this selector.
- `SP1VerifierPlonk` already exposes
  `verifyProof(bytes32 programVKey, bytes publicValues, bytes proofBytes)`,
  which **is** loranet's `ISystemVerifier` shape — so SP1 is wired with no
  adapter. `SP1_VKEY` (the program commitment) is independent of the proof
  system. loranet runs SP1 in PLONK mode only; the Groth16 verifier is not
  vendored.

## RISC Zero — `risc0/`

- Source: `github.com/risc0/risc0-ethereum`, tag `v3.0.1`, `contracts/src/`.
- License: `groth16/RiscZeroGroth16Verifier.sol` is GPL-3.0; the interfaces,
  `Util`, `StructHash`, `ControlID`, and `Groth16Verifier` are Apache-2.0 (per
  each file's SPDX header).
- Version match — loranet's prover is `risc0-zkvm` 3.0.5: the verifier reports
  `VERSION() == "3.0.0"` and
  `ControlID.CONTROL_ROOT == a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56`.
  This control root is stable across the zkVM 3.0 circuit (identical for
  upstream v3.0.0 and v3.0.1), and this exact contract is deployed canonically
  on Ethereum mainnet at `0x2a098988600d87650Fb061FfAff08B97149Fa84D`.
- The loranet `R0Verifier` (in `../R0Verifier.sol`) inherits
  `RiscZeroGroth16Verifier(control_root, bn254_control_id)` and adds the
  `ISystemVerifier.verifyProof` shape so the quorum loop can call it uniformly
  — one deployment, no separate adapter. It maps
  `verifyProof(commitment, publicValues, proof)` onto the native
  `verify(proof, imageId, sha256(publicValues))` (the R0 guest commits
  `abi.encode(PublicOutputs)` as its journal).

## OpenZeppelin — `openzeppelin/`

- `contracts/utils/math/SafeCast.sol`, OpenZeppelin Contracts v5.1.0 (MIT).
  Pulled in by the RISC Zero verifier; kept to preserve that contract
  byte-for-byte. Resolved via the
  `openzeppelin/=src/verifier/vendor/openzeppelin/` remapping in
  `foundry.toml`.

## Re-verifying a vendored bump

`test/VendoredVerifiers.t.sol` pins all of the anchors above. When the prover
stack changes version, re-pin by recomputing them: the SP1 PLONK verifier's
`VERIFIER_HASH()` must equal `sha256` of that `sp1-verifier`'s `plonk_vk.bin`
(and match the proof selector), and the RISC Zero `ControlID` must match the
new `risc0-zkvm` release (cross-check against its canonical mainnet
deployment). Update `sp1/<version>/` to the matching `sp1-contracts` directory.
