#!/usr/bin/env bash
# Compile and validate the representative single-circuit baseline.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -d crypto/circuits/vendor/circom-rsa-verify ]; then
  bash scripts/fetch_baseline_deps.sh
fi

mkdir -p crypto/circuits/bench/out
circom crypto/circuits/bench/baseline_single_circuit.circom \
  --r1cs --wasm --sym \
  -o crypto/circuits/bench/out \
  -l crypto/circuits/vendor/circom-rsa-verify/circom-ecdsa/node_modules

snarkjs r1cs info crypto/circuits/bench/out/baseline_single_circuit.r1cs

node scripts/gen_baseline_input.mjs
snarkjs wtns calculate \
  crypto/circuits/bench/out/baseline_single_circuit_js/baseline_single_circuit.wasm \
  /tmp/baseline_input.json /tmp/baseline.wtns
snarkjs wtns check \
  crypto/circuits/bench/out/baseline_single_circuit.r1cs \
  /tmp/baseline.wtns

echo "Representative single-circuit baseline: witness check passed."
