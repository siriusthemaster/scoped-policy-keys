# Measurements

These numbers come from local runs on this machine.
They are not mainnet measurements.

The machine has 4 cores, 1 thread per core.

The unscoped baseline is the public keystore reference at
https://github.com/siriusthemaster/private-policy-keystore.
That circuit was set up earlier on this machine.
Its proving time was measured again in the same session as the scoped circuit.

## Circuit

| Item | Unscoped baseline | This scoped circuit |
| --- | --- | --- |
| Proof system | Groth16 over BLS12-381 | Groth16 over BLS12-381 |
| Constraints | 692506 | 1340920 |
| Public inputs | 17 | 17 |
| Secret variables | 615 | 1159 |
| Proof size | 576 bytes | 576 bytes |
| Circuit compile | 11.806 s | 23.586 s |
| Local setup | | 13 min 41.537 s |
| Setup wall time, including compile | | 853 s |
| Proving key | 209919837 bytes | 408620199 bytes |
| Constraint system | 64140300 bytes | 120627372 bytes |
| Verifying key | 1552 bytes | 1552 bytes |

gnark reports 18 public variables because it counts the constant one wire.
The verifier still takes the 17 public inputs.

The scoped compile time is the compile printed by the setup run.

## Proving time

Both circuits used a resident prover.
Each figure below is the median of five runs in the same session.

| Proof | Samples, ms | Median, ms |
| --- | --- | --- |
| Baseline private spend | 20852, 25715, 16547, 19215, 22581 | 20852 |
| Scoped full-key spend | 37284, 30530, 29760, 31810, 51901 | 31810 |
| Scoped native spend | 36549, 32297, 31988, 28612, 29309 | 31988 |

The main tradeoff is proving time.
In this comparison the baseline private spend median was 20852 ms and the scoped native spend median was 31988 ms.
The proof stays 576 bytes.

The demo recorded one earlier run of the same scoped circuit, before the median comparison:

| Proof | Prove ms | Wall s |
| --- | --- | --- |
| full spend | 40186 | 40.195 |
| scoped native spend | 33811 | 33.819 |
| rotation to the token scope | 33756 | 33.763 |
| scoped ERC-20 transfer | 29814 | 29.823 |

## Gas

Foundry call gas, with a real Groth16 proof, measured in the same session:

| Item | Unscoped baseline | This circuit |
| --- | --- | --- |
| Groth16 verification | 433300 | 433321 |
| Private or full-key account spend | 531866 | 532138 |
| Scoped native spend | | 536672 |
| Real recovery `set` insert | | 1942400 |

The verification gas is almost unchanged because the public input count stayed 17.

The scoped demo recorded transaction gas, which includes the 21000 base cost:

| Spend | Gas used |
| --- | --- |
| full spend | 506291 |
| scoped native spend with a relayer fee | 513510 |
| scoped ERC-20 transfer | 511068 |

## Demo outcome

The local demo created two accounts under one policy.
A full key spent.
A scoped key spent 40 ether to the allowed payee and paid a 1 ether relayer fee.
The same scoped key could not prove a fee that pushed amount plus fee over the 100 ether cap, a spend above the cap, a spend to another target, or an escape-path spend inside the cap.
A proof for account 1 was rejected by account 0.
One rotation changed the policy to an ERC-20 scope with a 5 ether native fee cap.
The scoped key then transferred 40 ether of the mock asset.
A transfer of 101 ether, an approve of 101 ether, and a transfer whose relayer fee was 6 ether did not prove.
One later rotation removed the scoped key, and that key could no longer prove a spend from the sibling account.
After 2001 further blocks, the two deployed accounts and one funded undeployed account were recovered from the secret, and a foreign secret did not recover them.

The demo verifier identifier was
`0x8582dd49e695162d279a1f6d9f63dc6933f38952ed35accdf4b980755fe91d9d`.

## Fork recovery

`protocol/scripts/recovery-fork.sh` repeated the key recovery on a fork of Ethereum mainnet from `https://ethereum.publicnode.com`, pinned at block 26739807.
After 2001 mined blocks, the three deployed accounts and one funded undeployed account were recovered from the secret, and a foreign secret recovered an address with no code.
