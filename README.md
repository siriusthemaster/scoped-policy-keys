# Scoped spending keys

Research prototype of scoped spending keys inside one shared private policy.

One policy holds a full spend key, a scoped spend key, and an update key. A stealth account spend proves in zero knowledge that the approving key was allowed to do that exact action. The proof opens the sighash preimage inside the circuit and recomputes the sighash. The limits, the keys, and the policy location stay private. One rotation in the store changes the scoped keys for every account under the policy.

This builds on the public keystore reference at [github.com/siriusthemaster/private-policy-keystore](https://github.com/siriusthemaster/private-policy-keystore). MicrochainLabs described scoped keys and asked for the sighash preimage to be opened inside the policy, in [ethereum/ERCs pull 2413](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8090479339). Their zk-smart-account-kit keeps the scope commitment in each account. This prototype puts the scoped keys in the shared policy.

Checked on 29 December 2026: MicrochainLabs had published zk-smart-account-kit and the ZK Statements Playground, and had offered to prototype a scope policy against the keystore statement. Their public repositories that day still kept the scope commitment in each account. No shared-policy scoped-key prototype from them was found.

## Proof system

The proof is a real Groth16 proof over BLS12-381. Tests generate it and the chain verifies it. It is hiding. It is not a mock verifier.

It is not BN254. It is not hash-based, and it is not post-quantum. The verifier uses a trusted setup produced locally for this circuit.

## What works

- One policy encodes full spend keys, scoped spend keys, update keys, and optional guardians.
- A scoped key is limited to a target set, a payee, selectors, a per-payment value cap, a latest expiry, and a maximum account nonce.
- A spend opens chain id, account, recipient, amount, calldata, nonce, fee recipient, fee amount, and expiry, then recomputes the sighash.
- A full-key spend binds the calldata hash and can authorize a call of any length.
- A scoped spend opens at most 68 bytes of calldata.
- A native scoped spend counts the recipient amount and the relayer fee against the value cap.
- An ERC-20 scope allows one token and only `transfer` or `approve`. The calldata amount is checked against the token cap. The relayer fee is checked against a separate native fee cap.
- A scoped key is refused on the escape path, so it cannot reveal the policy key or skip the private scope.
- One rotation removes a scoped key for every account that shares the policy location.
- A proof for one account is rejected by a sibling account.

## Run

Requirements: Go 1.27, Foundry with the Prague hardfork, and Python 3 with `pycryptodome`.

```bash
cd protocol
bash demo.sh
```

The demo builds the prover, runs the local trusted setup if the proving key is missing, starts a local chain, and exercises full spends, scoped spends, cap rejections, an ERC-20 transfer, rotation, and key recovery.

The proving key is large and is not stored in git. A clean checkout regenerates it. The regenerated verifying key can differ from the committed one, because the local setup is not a ceremony.

## Measurements

See [protocol/docs/MEASUREMENTS.md](protocol/docs/MEASUREMENTS.md). Numbers are local, not mainnet measurements.

On this machine the scoped circuit has 1340920 constraints, against 692506 for the unscoped keystore reference. The machine has 4 cores. In the same-session comparison, the median of five resident-prover runs was 31988 ms for a scoped native spend and 20852 ms for the baseline private spend. Groth16 verification gas was 433321, against 433300. The main tradeoff is proving time.

## What is simplified

- The private path proves a Poseidon2 indexed tree maintained by the store, not an Ethereum state branch.
- The policy is a fixed role encoding, not a general program.
- Approval keys are EdDSA keys on the BLS12-381 companion curve.
- Calldata opened by a scoped spend is at most 68 bytes, enough for `transfer` and `approve`.
- The nonce ceiling bounds total scoped outflow. It is not a running balance and it is not a daily window.
- The trusted setup is local.
- Frame transactions are not implemented.

## What proofs and tests do not cover

- They do not cover a production trusted setup or a multi-party ceremony.
- They do not cover BN254, LeanVM, or a hash-based on-chain verifier.
- They do not cover Ethereum state-trie proofs or notes.
- They do not cover a running total that survives across the nonce ceiling, or a daily window.
- They do not cover scoped calldata longer than 68 bytes.
- They do not cover a relayer market or fee estimation.
- The host rejects a mismatched preimage before proving. The circuit also recomputes the sighash, so a proof still cannot bind a different action.
- Native scope and ERC-20 scope are separate modes. One policy has one mode.
- They do not cover side channels in the prover.
- They do not cover mainnet deployment, and they do not claim that spending with this verifier is post-quantum.
- Foundry tests that use an accepting verifier check contract guards only. The Groth16 verifier is exercised by the proof tests and the demo.
- Halmos checks the store and account guards with an accepting verifier. Each check is repeated with the guard removed and must fail.
- The signature gadget rejects small-order keys. The host also rejects the identity public key.

## Tests

```bash
cd protocol
bash scripts/test.sh
bash scripts/halmos-mutation.sh
slither contracts --exclude-dependencies
```

`scripts/test.sh` sets the fuzz seed from the commit hash and starts a local prover for the proof tests. Address derivation is covered by `protocol/test/test_address_privacy.py`.
