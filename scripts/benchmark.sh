#!/usr/bin/env bash
# ZkIdenAA reproducibility harness (TDSC major revision).
#
# Reproduces the circuit and gas measurements reported in Tables III/IV:
#   1. Compile the Compatibility Circuit (circom)
#   2. Print R1CS statistics (snarkjs r1cs info)
#   3. Static analysis (circomspect)
#   4. Solidity tests + gas report (forge)
#
# Prerequisites: circom, snarkjs, circomspect, forge (foundry), solc (>=0.8.29).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

for tool in circom snarkjs circomspect forge; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing tool: $tool"; exit 1; }
done

echo "==> Installing JS dependencies"
npm ci

echo "==> Compiling Compatibility Circuit"
mkdir -p crypto/circuits/out/zk_login_compatibility
circom crypto/circuits/zk_login_compatibility.circom \
  --r1cs --wasm --sym \
  -o crypto/circuits/out/zk_login_compatibility \
  -l node_modules

echo "==> R1CS statistics"
snarkjs r1cs info crypto/circuits/out/zk_login_compatibility/zk_login_compatibility.r1cs

echo "==> Compiling H2cum-only subcircuit (single-circuit comparison)"
mkdir -p crypto/circuits/out/h2cum_only
circom crypto/circuits/bench/h2cum_only.circom \
  --r1cs \
  -o crypto/circuits/out/h2cum_only \
  -l node_modules
snarkjs r1cs info crypto/circuits/out/h2cum_only/h2cum_only.r1cs

echo "==> Circomspect"
circomspect -L node_modules crypto/circuits/zk_login_compatibility.circom | tee reproducibility/circomspect_report.txt

echo "==> Forge build"
forge build --sizes

echo "==> Forge tests + gas report"
forge test
forge test --gas-report 2>&1 | tee reproducibility/gas-report.txt

echo "==> Baseline profile (direct Poseidon-8, via-ir)"
FOUNDRY_PROFILE=baseline forge build --sizes
FOUNDRY_PROFILE=baseline forge test

echo "==> Done. Reports written to reproducibility/."