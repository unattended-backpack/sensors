# loranet — verifiable water-distribution demo.
#
# Chain interactions target a configurable L1 RPC (a local Sacristy node by
# default). Configuration is loaded from `.env.maintainer` then `.env`; a local
# `.env` overrides the committed maintainer defaults.
#
# Usage:
#   make deps      # Install contract dependencies (soldeer).
#   make build     # Compile contracts.
#   make test      # Run contract + Rust tests.
#   make deploy    # Deploy contracts to $(L1_RPC).
#   make help      # Show all commands.

# Load configuration from `.env.maintainer` (committed defaults) if it exists.
-include .env.maintainer

# Load local configuration from `.env` (overrides maintainer defaults).
-include .env

# L1 connection. Default points at the local Sacristy L1; override in `.env`
# (or on the command line: `make deploy L1_RPC=http://localhost:8545`).
L1_RPC ?= http://rpc.sacristy.local

CONTRACTS_DIR := contracts
DEPLOYMENTS_DIR := deployments
FORGE_STD_DIR := $(CONTRACTS_DIR)/dependencies/forge-std-1.12.0

# `-include` loads vars into make's scope but does NOT export them to recipe
# shells. The `${VAR:?msg}` checks below run in the shell, so export what they
# read.
export L1_RPC
export L1_BEACON
export ADMIN_PRIVATE_KEY

# Program commitments wired into the verifiers: the guests' SP1 verification key
# and RISC Zero image id. Default to the values baked into the proof bundles
# (`program_commitment`), so `make deploy` works after proving; override via
# `.env` or the environment. Empty until the matching proof has been produced.
SP1_VKEY ?= $(shell python3 -c "import json;print('0x'+bytes(json.load(open('$(CURDIR)/witness/bundle_sp1.json'))['sp1']['program_commitment']).hex())" 2>/dev/null)
R0_IMAGE_ID ?= $(shell python3 -c "import json;print('0x'+bytes(json.load(open('$(CURDIR)/witness/bundle_risc0.json'))['risc0']['program_commitment']).hex())" 2>/dev/null)
PROVER_QUORUM ?= 2
export SP1_VKEY
export R0_IMAGE_ID
export PROVER_QUORUM

# ---------------------------------------------------------------------------
# Contracts
# ---------------------------------------------------------------------------

.PHONY: deps
deps:
	@cd $(CONTRACTS_DIR) && forge soldeer install

.PHONY: build
build:
	@[ -d $(FORGE_STD_DIR) ] || $(MAKE) deps
	@cd $(CONTRACTS_DIR) && forge build

.PHONY: test-contracts
test-contracts:
	@[ -d $(FORGE_STD_DIR) ] || $(MAKE) deps
	@cd $(CONTRACTS_DIR) && forge test -vv

# Confirm the vendored verifiers are pinned to loranet's prover stack (SP1
# circuit v5.0.0 verifier hash, RISC Zero 3.0 control root + version) and the R0
# adapter maps verifyProof -> verify correctly. The sovereign-deploy safety check.
.PHONY: verify-pins
verify-pins:
	@[ -d $(FORGE_STD_DIR) ] || $(MAKE) deps
	@cd $(CONTRACTS_DIR) && forge test --match-contract 'VendoredVerifiersTest|R0VerifierTest' -vv

# Generate Solidity test fixtures (hex) from the prover proof bundles, so the
# real-proof integration test (`ProofVerificationTest`) can feed actual proofs
# to the vendored verifiers. Skips a system whose bundle is absent.
.PHONY: proof-fixtures
proof-fixtures:
	@mkdir -p $(CONTRACTS_DIR)/test/fixtures
	@python3 -c "import json; b=json.load(open('witness/bundle_risc0.json')); json.dump({'imageId':'0x'+bytes(b['risc0']['program_commitment']).hex(),'journal':b['journal'],'seal':'0x'+bytes(b['risc0']['proof_bytes']).hex()}, open('$(CONTRACTS_DIR)/test/fixtures/r0_proof.json','w'), indent=2); print('wrote test/fixtures/r0_proof.json')" 2>/dev/null || echo "skip r0 fixture (witness/bundle_risc0.json absent)"
	@python3 -c "import json; b=json.load(open('witness/bundle_sp1.json')); json.dump({'vkey':'0x'+bytes(b['sp1']['program_commitment']).hex(),'publicValues':b['journal'],'proof':'0x'+bytes(b['sp1']['proof_bytes']).hex()}, open('$(CONTRACTS_DIR)/test/fixtures/sp1_proof.json','w'), indent=2); print('wrote test/fixtures/sp1_proof.json')" 2>/dev/null || echo "skip sp1 fixture (witness/bundle_sp1.json absent)"

.PHONY: fmt
fmt:
	@cd $(CONTRACTS_DIR) && forge fmt
	@cargo fmt

# ---------------------------------------------------------------------------
# Rust
# ---------------------------------------------------------------------------

.PHONY: test-rust
test-rust:
	@cargo test

# ---------------------------------------------------------------------------
# Deployment
# ---------------------------------------------------------------------------

# Deploy the contract set to $(L1_RPC). Mirrors the Sacristy pattern: run the
# forge script, tee its output, then parse the `key: value` address lines the
# script prints and record them in $(DEPLOYMENTS_DIR)/latest.json for the Rust
# (alloy) side to pick up.
.PHONY: deploy
deploy: build
	@: $${ADMIN_PRIVATE_KEY:?must be set in .env (a key funded on $(L1_RPC))}
	@: $${SP1_VKEY:?set SP1_VKEY, or produce witness/bundle_sp1.json via the SP1 proof}
	@: $${R0_IMAGE_ID:?set R0_IMAGE_ID, or produce witness/bundle_risc0.json via the R0 proof}
	@echo "Deploying loranet contracts to $(L1_RPC) ..."
	@echo "  SP1_VKEY=$(SP1_VKEY)  R0_IMAGE_ID=$(R0_IMAGE_ID)  PROVER_QUORUM=$(PROVER_QUORUM)"
	@mkdir -p $(DEPLOYMENTS_DIR)
	@cd $(CONTRACTS_DIR) && \
		forge script script/Deploy.s.sol \
		--rpc-url $(L1_RPC) \
		--private-key $(ADMIN_PRIVATE_KEY) \
		--broadcast --slow \
		| tee $(CURDIR)/deploy.log
	@SP1=$$(grep -m1 '^\s*sp1_verifier:' deploy.log | awk '{print $$NF}'); \
	 R0=$$(grep -m1 '^\s*risc0_verifier:' deploy.log | awk '{print $$NF}'); \
	 REGISTRY=$$(grep -m1 '^\s*registry:' deploy.log | awk '{print $$NF}'); \
	 EPOCH_STATE=$$(grep -m1 '^\s*epoch_state:' deploy.log | awk '{print $$NF}'); \
	 CHAIN_ID=$$(grep -m1 '^\s*chain_id:' deploy.log | awk '{print $$NF}'); \
	 if [ -z "$$SP1" ] || [ -z "$$R0" ] || [ -z "$$REGISTRY" ] || [ -z "$$EPOCH_STATE" ]; then \
		echo "Error: could not extract deployed addresses from deploy log."; exit 1; \
	 fi; \
	 printf '{\n  "chain_id": %s,\n  "rpc_url": "%s",\n  "sp1_verifier": "%s",\n  "risc0_verifier": "%s",\n  "registry": "%s",\n  "epoch_state": "%s"\n}\n' \
		"$$CHAIN_ID" "$(L1_RPC)" "$$SP1" "$$R0" "$$REGISTRY" "$$EPOCH_STATE" \
		> $(DEPLOYMENTS_DIR)/latest.json; \
	 echo ""; \
	 echo "Wrote $(DEPLOYMENTS_DIR)/latest.json:"; \
	 cat $(DEPLOYMENTS_DIR)/latest.json
	@rm -f deploy.log

# Submit a real proven epoch (SP1 PLONK + RISC Zero Groth16) to $(L1_RPC):
# loads the proof bundles, posts the DA blob, and submits the quorum (R0 seal
# selector-prefixed). Requires `make deploy` and both proof bundles.
.PHONY: submit
submit:
	@: $${ADMIN_PRIVATE_KEY:?must be set in .env (a key funded on $(L1_RPC))}
	@test -f $(DEPLOYMENTS_DIR)/latest.json || { \
		echo "No deployment found — run 'make deploy' first."; exit 1; }
	@test -f witness/bundle_sp1.json   || { echo "Missing witness/bundle_sp1.json — produce the SP1 proof first."; exit 1; }
	@test -f witness/bundle_risc0.json || { echo "Missing witness/bundle_risc0.json — produce the RISC Zero proof first."; exit 1; }
	@cargo run --quiet -p orchestrator --bin submit_epoch

# Run the end-to-end demo against an already-deployed contract set. Reads
# addresses from deployments/latest.json and L1_RPC / ADMIN_PRIVATE_KEY from the
# environment (exported above).
.PHONY: demo
demo: build
	@: $${ADMIN_PRIVATE_KEY:?must be set in .env (a key funded on $(L1_RPC))}
	@test -f $(DEPLOYMENTS_DIR)/latest.json || { \
		echo "No deployment found — run 'make deploy' first."; exit 1; }
	@cargo run --quiet -p orchestrator

# Convenience: a throwaway local L1 fallback when Sacristy isn't running.
.PHONY: anvil
anvil:
	@echo "Starting local anvil on :8545 (Ctrl-C to stop) ..."
	@anvil

# ---------------------------------------------------------------------------
# Global
# ---------------------------------------------------------------------------

.PHONY: test
test: test-contracts test-rust

.PHONY: clean
clean:
	@cd $(CONTRACTS_DIR) && forge clean
	@cargo clean
	@rm -rf $(DEPLOYMENTS_DIR) deploy.log

.PHONY: help
help:
	@echo "loranet"
	@echo ""
	@echo "  deps            Install contract dependencies (forge soldeer install)."
	@echo "  build           Compile contracts."
	@echo "  test            Run contract + Rust tests."
	@echo "  test-contracts  Run forge tests only."
	@echo "  verify-pins     Confirm vendored verifiers match the prover stack."
	@echo "  test-rust       Run cargo tests only."
	@echo "  fmt             Format Solidity + Rust."
	@echo "  deploy          Deploy contracts to \$$L1_RPC and record addresses."
	@echo "  proof-fixtures  Generate verifier test fixtures from the proof bundles."
	@echo "  submit          Submit a real proven epoch (SP1 + RISC Zero) to \$$L1_RPC."
	@echo "  demo            Run the end-to-end demo against the deployed contracts."
	@echo "  anvil           Start a throwaway local L1 on :8545."
	@echo "  clean           Remove build artifacts and deployments."
	@echo "  help            Show this help message."
	@echo ""
	@echo "Configuration (set in .env; see .env.example):"
	@echo "  L1_RPC              L1 execution RPC URL (current: $(L1_RPC))"
	@echo "  ADMIN_PRIVATE_KEY   deployer key, funded on L1_RPC"
	@echo "  SP1_VKEY            SP1 program commitment (default: from bundle_sp1.json)"
	@echo "  R0_IMAGE_ID         RISC Zero image id (default: from bundle_risc0.json)"
	@echo "  PROVER_QUORUM       distinct systems required to finalize (default: 2)"
	@echo ""
	@echo "Deploy workflow:"
	@echo "  cp .env.example .env   # then fill in ADMIN_PRIVATE_KEY"
	@echo "  make deploy            # against your local Sacristy L1"
	@echo "  make deploy L1_RPC=http://localhost:8545   # against 'make anvil'"

.DEFAULT_GOAL := help
