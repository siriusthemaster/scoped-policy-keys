# Test vectors

## Published draft vectors

Inputs:

- secret = `0x11` repeated 32 times
- defaultPolicy = `0x22` repeated 32 times, used as the program hash
- account = `0x3333333333333333333333333333333333333333`
- store = `0x4444444444444444444444444444444444444444`
- new commitment = `0x55` repeated 32 times
- chain id = 1
- index = 0
- nonce = 0

| Name | Value |
| --- | --- |
| policy key A | `0x3e92e0db88d6afea9edc4eedf62fffa4d92bcdfc310dccbe943747fe8302e871` |
| salt | `0x59a5b643735e132b874d80ed619eb63aabf593807d5ccdda04d6345b51cb92bb` |
| mapping slot | `0x3ad5cfc75c4df19813296ba029c81c375e8c97557d4fb1a78e3c4b57cdb639f3` |
| sender policy hash | `0x8a5bbcfd29a621ad256fdbee7d85a94157d3bd98eb24a8a45ba8dd6e4ec65cbb` |
| sender commitment | `0xfe62f05947d5bbb10f2a851d50c6df820af6b383a3abb6f7deb970ce22b150e8` |
| draft update sighash | `0x15fcc82244b919c68ace4389637c7177275d59c9b6a31de3dc87077a61ba49f3` |

The store uses this draft update sighash.

Independent packed-keccak values for salt and `sender_policy_hash` at index 0, index 1, and `uint64` max are in [protocol/test/vectors/draft-keccak.json](../test/vectors/draft-keccak.json).
Those values were computed outside the Solidity library.

| Index | Salt | Sender policy hash |
| --- | --- | --- |
| 0 | `0x59a5b643735e132b874d80ed619eb63aabf593807d5ccdda04d6345b51cb92bb` | `0x8a5bbcfd29a621ad256fdbee7d85a94157d3bd98eb24a8a45ba8dd6e4ec65cbb` |
| 1 | `0x6fa22b19959930f2cb6478de591af7e274e40e63f6c7db67f443efa2f6765fc2` | `0x3c14076754758fc15c00705329eb869fad4beff2a375c0bb0169b7764cc18a4a` |
| `uint64` max | `0xdcb29519596aae8aede6ea8ce854e38b9f4e177ff78ac6cb5eb0230e25b871c6` | `0x8a62f5883406219a3df9ccf149c6a9772e609fcf16c67e9b81a9155fb81bd83b` |

## Spend preimage

The packed spend preimage is 212 bytes.
Its keccak256 is the spend sighash.
`Encoding.spendPreimage` and `StealthAccount.spendPreimage` both return that packing.

## Poseidon2

| Input | Output |
| --- | --- |
| Compress(1, 2) | `0x23927976918cacff4850f47a852748216d73f6f4582093316723fc4481b6fb5f` |
| Compress(0, 0) | `0x0440d4ee8370b0cd0098bbc48e4b57cce27b1dbdc977f6c1b45c00064e29e374` |
| empty depth-16 indexed root | `0x5c7961c187c2ef9aa0954ec216dc72c076751b97bfb44d17217d9836633bd101` |

## Signature domain

The EdDSA message domain is ASCII `PPK_EDDSA_V1`, integer `0x50504b5f45444453415f5631`.

## Verifier identifier

The identifier is the runtime code hash of the generated verifier.
For the setup committed with this tree, the demo measured

`0x8582dd49e695162d279a1f6d9f63dc6933f38952ed35accdf4b980755fe91d9d`

The verifying key is 1552 bytes, SHA-256
`f57b33c541af4df529f51a5a2b8e2a02259feefead8d0966a9106b499d55086d`.

A clean checkout regenerates the local setup, and the identifier can change.
