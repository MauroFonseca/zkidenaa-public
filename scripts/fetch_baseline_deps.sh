#!/usr/bin/env bash
# Fetch the public RSA/JWT dependencies for the representative single-circuit
# baseline. The dependencies are not vendored in the repository.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR="$ROOT/crypto/circuits/vendor"
RSA_COMMIT="9b2f35842705455e3a57c44cda6cf70a3aceeb31"

mkdir -p "$VENDOR"
if [ ! -d "$VENDOR/circom-rsa-verify" ]; then
  git clone https://github.com/zkp-application/circom-rsa-verify.git "$VENDOR/circom-rsa-verify"
fi
git -C "$VENDOR/circom-rsa-verify" fetch --all --tags
git -C "$VENDOR/circom-rsa-verify" checkout "$RSA_COMMIT"
git -C "$VENDOR/circom-rsa-verify" submodule update --init --recursive

# bigint.circom resolves circomlib through ../node_modules/circomlib
mkdir -p "$VENDOR/circom-rsa-verify/circom-ecdsa/node_modules"
ln -sfn ../../circomlib "$VENDOR/circom-rsa-verify/circom-ecdsa/node_modules/circomlib"

echo "Baseline dependencies ready in $VENDOR/circom-rsa-verify"
