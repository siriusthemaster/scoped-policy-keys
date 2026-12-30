# Notes for the draft authors

This prototype is a scoped-key option for the shared private policy in ethereum/ERCs pull 2413.
It is not a general policy language.

Checked on 29 December 2026: MicrochainLabs had published zk-smart-account-kit, whose scope commitment lives in each account, and had offered to prototype a scope policy against the keystore statement.
No shared-policy scoped-key prototype from them was found.
Their comment on that pull request asked a policy to take the transaction preimage as a private input and recompute the sighash.
This circuit does that.

## What the prototype shows

A fixed policy encoding can hold a full spend key, a scoped spend key, and an update key.
The scoped key is limited to a target set, a payee, selectors, a per-payment cap, a latest expiry, and a maximum account nonce.
The limits stay private.
One rotation in the store changes the scoped keys for every account that shares the location.

A native scoped spend counts the recipient amount and the relayer fee against the value cap.
An ERC-20 scope allows one token and only `transfer` or `approve`.
The token amount is checked against the token cap.
The relayer fee is checked against a separate native fee cap.
Those two amounts use different units.

A full-key spend binds the calldata hash and can authorize any call.
Only a scoped spend opens the calldata.

The escape path reveals the policy key.
A scoped key is refused on that path, so it cannot use the escape hatch to skip the scope or to publish the policy key.

## Role selection

`IsUpdate` and `PublicPath` are public inputs set by the calling contract.
`UseScoped` is private.

On a spend, `IsUpdate` is 0.
If `UseScoped` is 0, the circuit checks signatures against the full spend keys and does not apply the scope.
If `UseScoped` is 1, the circuit checks signatures against the scoped keys and applies the scope.
A scoped signature cannot count toward the full-spend threshold, because that path verifies against full keys, and the policy keys are disjoint.
A full-key signature cannot authorize a scoped spend, because that path verifies against scoped keys.

`UseScoped` cannot be 1 on an update, on recovery, or on the public escape path.
The account sets `IsUpdate` to 0 for `spend` and `escape`, and the store sets `IsUpdate` to 1 for `set`.
The prover cannot change those public inputs and still produce a proof the caller accepts.

## What it does not settle

The policy is a fixed encoding, not a program.
The nonce ceiling bounds scoped outflow without new contract state.
It is not a running balance.
Calldata opened by a scoped spend is at most 68 bytes.
The proof is Groth16 over BLS12-381.
It is hiding.
It is not post-quantum.

Measurements are in [MEASUREMENTS.md](MEASUREMENTS.md).
They are local numbers, not mainnet measurements.
