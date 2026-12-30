# Parameters and choices

This prototype follows the shared-policy design of the draft ERC Private Policy Keystore, and adds scoped keys. The unscoped baseline is the public reference at https://github.com/siriusthemaster/private-policy-keystore.

## Proof system

The working proof is Groth16 over BLS12-381, generated with gnark and verified on chain. Groth16 is hiding. It uses a local trusted setup and it is not post-quantum.

`PolicyVerifier.verifierId()` is the runtime code hash of the generated verifier. The circuit requires the last 32 bytes of the policy to equal that identifier.

## Policy encoding

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version, must be 3 |
| 1 | 1 | kind: 0 without guardians, 1 with guardians |
| 2 | 1 | full spend threshold |
| 3 | 1 | update threshold |
| 4 | 1 | guardian threshold |
| 5 | 1 | scoped threshold |
| 6 | 1 | full spend key count, at most 3 |
| 7 | 1 | update key count, at most 3 |
| 8 | 1 | guardian key count, at most 3 |
| 9 | 1 | scoped key count, at most 3 |
| 10 | 96 | full spend public keys |
| 106 | 96 | update public keys |
| 202 | 96 | guardian public keys |
| 298 | 96 | scoped public keys |
| 394 | 1 | scope mode: 0 native, 1 ERC-20 |
| 395 | 1 | target count, 1 to 4 for native scope, exactly 1 for ERC-20 scope |
| 396 | 80 | four target addresses |
| 476 | 20 | payee used by ERC-20 `transfer` and `approve` |
| 496 | 4 | first allowed selector |
| 500 | 4 | optional second selector |
| 504 | 32 | value cap |
| 536 | 32 | native fee cap, used only in ERC-20 mode |
| 568 | 8 | latest allowed expiry |
| 576 | 8 | maximum account nonce |
| 584 | 32 | verifier identifier |

Unused key slots and unused targets are zero. Spend, update, guardian, and scoped keys must be disjoint.

A native scope requires empty calldata, zero selectors, and a zero fee-cap field. The recipient must be in the target set. The recipient amount plus the relayer fee must be at most the value cap. Fee and amount use the same unit.

An ERC-20 scope requires exactly one token target and a 68-byte call. The selector must be `transfer` (`0xa9059cbb`) or `approve` (`0x095ea7b3`), and it must be one of the selectors named in the policy. Other `(address, uint256)` functions, including `increaseAllowance`, are rejected because they can break a per-payment cap. The address argument must equal the payee. The native amount must be zero. The calldata amount must be at most the token cap. The relayer fee must be at most the native fee cap. Those two amounts use different units, so they are not compared with each other.

A scoped spend also requires the account nonce to be at most the maximum account nonce, and the expiry to be at most the latest allowed expiry.

## Sighash preimage

The account still computes:

`keccak256("PPK_SPEND_V2" || chainid || account || recipient || amount || keccak256(calldata) || nonce || feeRecipient || feeAmount || expiry)`

`StealthAccount.spendPreimage` returns that packed preimage. On a spend, the circuit recomputes the sender commitment and the sighash and checks them against the public limbs.

A full-key spend takes the calldata hash as a private input. The call can be any length. The account still hashes the calldata it was given, so the proof binds that call.

A scoped spend opens the calldata, at most 68 bytes, and hashes that opening. The scope checks read the opened bytes.

An update still uses the draft update sighash. A scoped key cannot approve an update.

## Scoped outflow bound

The account nonce starts at 0 and increases by 1 on every successful spend, including a full-key spend. A scoped spend is allowed only when the current nonce is at most the maximum account nonce. A fresh account can therefore make at most `maxNonce + 1` scoped spends.

For a native scope, scoped outflow from one account is at most `(maxNonce + 1) * cap` wei, counting recipient amount and relayer fee together.

For an ERC-20 scope, token outflow from one account is at most `(maxNonce + 1) * cap` token units, and native fee outflow is at most `(maxNonce + 1) * feeCap` wei.

This bound needs no new contract state. The nonce is already in the account and in the sighash.

Caveats:

- The ceiling is one number in the shared policy. Each account has its own nonce. A leaked scoped key can spend from every account under the policy, and each account has its own ceiling.
- A full-key spend consumes the same nonce, so it reduces the remaining scoped budget of that account.
- `approve` replaces the allowance. The payee can pull up to the cap after each approve. If the payee pulls before the next approve, total pulls can reach `(maxNonce + 1) * cap`.
- An allowance already granted survives a later rotation.
- The latest expiry bounds when a scoped approval can be submitted. Before that time, repetition is limited by the nonce ceiling.
- The nonce ceiling does not stop a full key from spending the rest of the balance.

A running total would be a tighter bound. It needs private state that this prototype does not add. The nonce ceiling is the stateless bound used here.

## Other choices

- The store, factory, tree, salt, and escape-hatch path are the keystore reference design.
- `MAX_ROOT_AGE` is 64 blocks on the local chain.
- The escape path reveals the policy key. A scoped key cannot take that path.
- The public inputs remain the 17 limbs of the reference verifier.
