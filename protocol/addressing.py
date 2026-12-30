"""Local derivation of stealth account addresses.

Derivation is pure. It does not fetch, store, or publish an address.
A receive address is returned for display only after the chain id and the
deployment have been checked.
"""

from __future__ import annotations

from Crypto.Hash import keccak


def keccak256(data: bytes) -> bytes:
    digest = keccak.new(digest_bits=256)
    digest.update(data)
    return digest.digest()


def salt(secret: bytes, index: int) -> bytes:
    return keccak256(secret + index.to_bytes(8, "big"))


def policy_key(secret: bytes, policy: bytes) -> bytes:
    return keccak256(secret + keccak256(policy))


def sender_policy_hash(secret: bytes, index: int, location_key: bytes) -> bytes:
    return keccak256(salt(secret, index) + location_key)


def show_receive_address(
    address: str,
    *,
    chain_id: int,
    expected_chain_id: int,
    factory_code: str,
    account_code: str,
    deployed: bool,
) -> str:
    if chain_id != expected_chain_id:
        raise ValueError("chain is not verified")
    if factory_code in ("", "0x", "0x0"):
        raise ValueError("deployment is not verified")
    empty = account_code in ("", "0x", "0x0")
    if deployed and empty:
        raise ValueError("deployment is not verified")
    if not deployed and not empty:
        raise ValueError("deployment is not verified")
    return address
