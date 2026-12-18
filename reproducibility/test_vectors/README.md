# ZkIdenAA test vectors

These files are produced by `scripts/e2e_update_account.mjs` after a successful
`updateAccount` on a testnet. They are self-checking vectors for the binding
between the identity proof and the compatibility proof.

Each vector contains:

- `jwt_sha256`, `jwt_kid`, `jwt_sub`, `aud`, `iss_b64`, `nonce`, `jwt_exp`
  (the JWT itself is not stored)
- `expTimestamp`, `address_seed`, `account_id`, `pk_eph`, `jwt_length`
- `h1`, `h2`
- `jwtProof_pubSignals` and `poseidonProof_pubSignals`
- `tx_hash`, `block`, `gas_used`

Checks:

1. `jwtProof_pubSignals[0] == poseidonProof_pubSignals[0] == h1`
2. `poseidonProof_pubSignals[1] == h2`
3. `account_id == keccak256(abi.encode(address_seed, iss_b64))`

The script checks (1) and (2) before sending the transaction. Check (3) can be
recomputed with `viem` as shown in `scripts/e2e_update_account.mjs`.

The directory also contains:

- `load_2026-12-17_n20.json`: 20 sequential EntryPoint UserOperations on one
  harness account, with per-operation gas, block, transaction hash and wall
  time.
- `load_concurrent_independent_*.json`: concurrent waves of two EntryPoint
  UserOperations on two harness accounts with independent AccountIDs, on the
  Base Sepolia staked registry.
- `prover_multitoken_*.json`: per-token prover round-trip measurements with
  `jwt_sha256` and proof fingerprints. The id_tokens themselves are not stored.
