#!/usr/bin/env python3
"""One-command local demo of scoped keys inside one shared private policy.

Starts anvil and a resident prover, spends with a full key and a scoped key,
rejects cap bypasses, rotates the scoped key away, and records proving time.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from Crypto.Hash import keccak

import addressing

ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "prover" / "keys"
PPK = Path("/tmp/ppk")
RPC = "http://127.0.0.1:8547"
PROVER = "127.0.0.1:8757"
CHAIN_ID = 31337

DEPLOYER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
DEPLOYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
RELAYER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
RELAYER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
PAYEE = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
CAP = 100 * 10**18


def k(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def run(cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw).strip()


def cast(*args):
    return run(["cast", *args, "--rpc-url", RPC])


def cast_int(text: str) -> int:
    token = text.strip().split()[0]
    return int(token, 0)


def send(frm_key, to, sig, *args):
    return run([
        "cast", "send", to, sig, *args,
        "--rpc-url", RPC, "--private-key", frm_key, "--json",
    ])


def send_receipt(frm_key, to, sig, *args):
    return json.loads(send(frm_key, to, sig, *args))


def gas_used(receipt: dict) -> int:
    return int(receipt["gasUsed"], 0)


def ppk_json(*args):
    env = os.environ.copy()
    env["PPK_KEYS"] = str(KEYS)
    out = subprocess.check_output([str(PPK), *args], env=env, text=True)
    line = [ln for ln in out.splitlines() if ln.startswith("{")][-1]
    return json.loads(line)


def policy_key_of(secret: bytes, policy: bytes) -> bytes:
    return addressing.policy_key(secret, policy)


def salt_of(secret: bytes, index: int) -> bytes:
    return addressing.salt(secret, index)


def sender_commitment_addr(addr: str) -> bytes:
    return k(CHAIN_ID.to_bytes(8, "big") + bytes.fromhex(addr[2:]))


def spend_sighash(account, recipient, amount, data, nonce, fee_recipient, fee_amount, expiry) -> bytes:
    return k(
        b"PPK_SPEND_V2".ljust(32, b"\x00")
        + CHAIN_ID.to_bytes(8, "big")
        + bytes.fromhex(account[2:])
        + bytes.fromhex(recipient[2:])
        + amount.to_bytes(32, "big")
        + k(data)
        + nonce.to_bytes(8, "big")
        + bytes.fromhex(fee_recipient[2:])
        + fee_amount.to_bytes(32, "big")
        + expiry.to_bytes(8, "big")
    )


def update_sighash(store, policy_key, nonce, new_commitment) -> bytes:
    return k(
        CHAIN_ID.to_bytes(8, "big")
        + bytes.fromhex(store[2:])
        + policy_key
        + nonce.to_bytes(8, "big")
        + new_commitment
    )


def word(n: int) -> str:
    return f"{n:064x}"


def addr_bytes(addr: str) -> bytes:
    return bytes.fromhex(addr[2:])


class Demo:
    def __init__(self):
        self.ops = []
        self.measurements = {}
        self.verifier_id = b""

    def keygen(self):
        return ppk_json("keygen")

    def sign(self, secret_hex, sender: bytes, sighash: bytes) -> str:
        path = Path("/tmp/ppk-sign.json")
        path.write_text(json.dumps({
            "secret": secret_hex,
            "sender": sender.hex(),
            "sighash": sighash.hex(),
        }))
        return ppk_json("sign", str(path))["signature"]

    def merkle(self, policy_key: bytes):
        req = {"ops": self.ops, "policyKey": policy_key.hex()}
        path = Path("/tmp/ppk-merkle.json")
        path.write_text(json.dumps(req))
        return ppk_json("merkle", str(path))

    def prove(self, req: dict) -> dict:
        payload = json.dumps(req).encode() + b"\n"
        started = time.time()
        host, port = PROVER.split(":")
        with socket.create_connection((host, int(port)), timeout=300) as sock:
            sock.sendall(payload)
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        wall = time.time() - started
        proof = json.loads(data)
        if "error" in proof:
            raise RuntimeError(proof["error"])
        proof["wallSeconds"] = wall
        return proof

    def encode_policy(self, full, update, guardians, scoped, scope):
        policy = bytearray(616)
        policy[0] = 3
        policy[1] = 1 if guardians else 0
        policy[2] = 2
        policy[3] = 2
        policy[4] = 2 if guardians else 0
        policy[5] = 1 if scoped else 0
        policy[6] = len(full)
        policy[7] = len(update)
        policy[8] = len(guardians)
        policy[9] = len(scoped)
        for i, key in enumerate(full):
            policy[10 + i * 32: 42 + i * 32] = bytes.fromhex(key["public"])
        for i, key in enumerate(update):
            policy[106 + i * 32: 138 + i * 32] = bytes.fromhex(key["public"])
        for i, key in enumerate(guardians):
            policy[202 + i * 32: 234 + i * 32] = bytes.fromhex(key["public"])
        for i, key in enumerate(scoped):
            policy[298 + i * 32: 330 + i * 32] = bytes.fromhex(key["public"])
        if scope:
            policy[394] = scope["mode"]
            targets = scope["targets"]
            policy[395] = len(targets)
            for i, target in enumerate(targets):
                policy[396 + i * 20: 416 + i * 20] = addr_bytes(target)
            policy[476:496] = addr_bytes(scope["payee"])
            policy[496:500] = scope.get("selector0", b"\x00" * 4)
            policy[500:504] = scope.get("selector1", b"\x00" * 4)
            policy[504:536] = int(scope["cap"]).to_bytes(32, "big")
            policy[536:568] = int(scope.get("feeCap", 0)).to_bytes(32, "big")
            policy[568:576] = int(scope.get("maxExpiry", 2**40)).to_bytes(8, "big")
            policy[576:584] = int(scope.get("maxNonce", 32)).to_bytes(8, "big")
        policy[584:616] = self.verifier_id
        return bytes(policy)

    def signatures(self, keys, used, sender, sighash):
        sigs, flags = [], []
        for i in range(3):
            if i < used:
                sigs.append(self.sign(keys[i]["secret"], sender, sighash))
                flags.append(1)
            else:
                sigs.append("")
                flags.append(0)
        return sigs, flags

    def request(self, secret, salt, policy_key, policy, stored, sender, sighash, root, sph,
                public_path, present, is_update, recovery, sigs, used, preimage=None, use_scoped=0):
        req = {
            "secret": secret.hex(),
            "salt": salt.hex(),
            "policyKey": policy_key.hex(),
            "policy": policy.hex(),
            "stored": stored.hex(),
            "senderCommitment": sender.hex(),
            "sighash": sighash.hex(),
            "root": f"{root:064x}" if isinstance(root, int) else root.hex(),
            "senderPolicyHash": sph.hex(),
            "policyKeyPublic": policy_key.hex() if public_path else "00" * 32,
            "policyHashPublic": stored.hex() if public_path else "00" * 32,
            "verifierId": self.verifier_id.hex(),
            "senderPolicyPresent": present,
            "publicPath": public_path,
            "isUpdate": is_update,
            "recovery": recovery,
            "useScoped": use_scoped,
            "authUsed": used,
            "authSig": sigs,
            "treeOps": self.ops,
        }
        if preimage:
            req.update(preimage)
        return req


def start_anvil():
    proc = subprocess.Popen(
        ["anvil", "--port", "8547", "--hardfork", "prague", "--chain-id", str(CHAIN_ID)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            cast("chain-id")
            return proc
        except subprocess.CalledProcessError:
            time.sleep(0.1)
    raise RuntimeError("anvil did not start")


def start_prover():
    env = os.environ.copy()
    env["PPK_KEYS"] = str(KEYS)
    proc = subprocess.Popen(
        [str(PPK), "serve", PROVER],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 300
    while time.time() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"prover exited: {err}")
        try:
            host, port = PROVER.split(":")
            with socket.create_connection((host, int(port)), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("prover did not start")


def deploy(name, *args):
    cmd = ["forge", "create", f"contracts/{name}", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--broadcast", "--json"]
    if args:
        cmd.extend(["--constructor-args", *args])
    out = json.loads(run(cmd, cwd=ROOT))
    return out["deployedTo"]


def expiry_now() -> int:
    return cast_int(cast("block", "--field", "timestamp")) + 3600


def preimage(account, recipient, amount, data, nonce, fee_recipient, fee_amount, expiry):
    return {
        "chainId": CHAIN_ID,
        "account": account[2:].lower(),
        "recipient": recipient[2:].lower(),
        "amount": word(amount),
        "calldata": data.hex(),
        "nonce": nonce,
        "feeRecipient": fee_recipient[2:].lower(),
        "feeAmount": word(fee_amount),
        "expiry": expiry,
    }


def expect_prove_fail(demo, req, label):
    try:
        demo.prove(req)
    except Exception:
        print(label)
        return
    raise SystemExit(f"{label} was accepted")


def main():
    if not PPK.exists():
        subprocess.check_call(["go", "build", "-o", str(PPK), "./cmd/ppk"], cwd=ROOT / "prover")
    if not (KEYS / "proving.key").exists():
        raise SystemExit("missing proving key; run protocol/demo.sh")

    anvil = start_anvil()
    prover = None
    demo = Demo()
    try:
        if cast_int(cast("chain-id")) != CHAIN_ID:
            raise SystemExit("unexpected chain id")
        print("loading prover")
        prover = start_prover()
        print("deploying")
        inner = deploy("verifier/Groth16Verifier.sol:Verifier")
        verifier = deploy("PolicyVerifier.sol:PolicyVerifier", inner)
        store = deploy("PolicyStore.sol:PolicyStore", verifier)
        factory = deploy("AccountFactory.sol:AccountFactory", store, verifier)
        token = deploy("mocks/MockERC20.sol:MockERC20")
        demo.verifier_id = bytes.fromhex(cast("call", verifier, "verifierId()(bytes32)")[2:])
        print("verifier id", demo.verifier_id.hex())

        secret = bytes([0x11]) * 32
        full = [demo.keygen() for _ in range(3)]
        update = [demo.keygen() for _ in range(3)]
        guardians = [demo.keygen() for _ in range(3)]
        scoped = [demo.keygen()]
        native_scope = {"mode": 0, "targets": [PAYEE], "payee": PAYEE, "cap": CAP}
        policy = demo.encode_policy(full, update, guardians, scoped, native_scope)
        policy_key = policy_key_of(secret, policy)

        accounts = []
        for index in range(2):
            salt = salt_of(secret, index)
            sph = addressing.sender_policy_hash(secret, index, policy_key)
            send(DEPLOYER_KEY, factory, "create(bytes32)", "0x" + sph.hex())
            predicted = cast("call", factory, "predict(bytes32)(address)", "0x" + sph.hex()).split()[0]
            shown = addressing.show_receive_address(
                predicted,
                chain_id=cast_int(cast("chain-id")),
                expected_chain_id=CHAIN_ID,
                factory_code=cast("code", factory),
                account_code=cast("code", predicted),
                deployed=True,
            )
            accounts.append({"index": index, "salt": salt, "sph": sph, "address": shown})
            run(["cast", "send", shown, "--value", "200ether", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY])
            print(f"account {index} {shown}")

        # Full spend key, unscoped action.
        acct = accounts[0]
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        amount = 10**18
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], PAYEE, amount, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sender = sender_commitment_addr(acct["address"])
        exposed = cast(
            "call", acct["address"],
            "spendPreimage(address,uint256,bytes,address,uint256,uint64)(bytes)",
            PAYEE, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry),
        )
        if k(bytes.fromhex(exposed[2:])) != sighash:
            raise SystemExit("exposed preimage does not hash to the spend sighash")
        sigs, used = demo.signatures(full, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], PAYEE, amount, b"", nonce, "0x" + "00" * 20, 0, expiry),
        )
        proof = demo.prove(req)
        demo.measurements["full_spend"] = proof
        receipt = send_receipt(
            DEPLOYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            PAYEE, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
        )
        demo.measurements["full_spend"]["gasUsed"] = gas_used(receipt)
        print(f"full spend ok, prove {proof['proveMillis']} ms, gas {gas_used(receipt)}")

        # Scoped native spend within the cap, including a relayer fee.
        acct = accounts[1]
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        amount = 40 * 10**18
        fee = 10**18
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], PAYEE, amount, b"", nonce, RELAYER, fee, expiry)
        sender = sender_commitment_addr(acct["address"])
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], PAYEE, amount, b"", nonce, RELAYER, fee, expiry),
            1,
        )
        proof = demo.prove(req)
        demo.measurements["scoped_spend"] = proof
        scoped_expiry = expiry
        scoped_root = root
        receipt = send_receipt(
            RELAYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            PAYEE, str(amount), "0x", RELAYER, str(fee), str(expiry), str(root), "0x" + proof["proofHex"],
        )
        demo.measurements["scoped_spend"]["gasUsed"] = gas_used(receipt)
        print(f"scoped spend ok, prove {proof['proveMillis']} ms, gas {gas_used(receipt)}")

        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], PAYEE, 80 * 10**18, b"", nonce, RELAYER, 30 * 10**18, expiry)
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], PAYEE, 80 * 10**18, b"", nonce, RELAYER, 30 * 10**18, expiry),
            1,
        ), "scoped fee bypass rejected")

        sighash = spend_sighash(acct["address"], PAYEE, 101 * 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], PAYEE, 101 * 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry),
            1,
        ), "scoped spend above the cap rejected")

        other = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
        sighash = spend_sighash(acct["address"], other, 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], other, 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry),
            1,
        ), "scoped spend to a target outside the scope rejected")

        # Sibling replay of the earlier scoped proof, with that proof's expiry and root.
        failed = False
        try:
            send(
                DEPLOYER_KEY, accounts[0]["address"],
                "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
                PAYEE, str(40 * 10**18), "0x", RELAYER, str(10**18), str(scoped_expiry), str(scoped_root),
                "0x" + demo.measurements["scoped_spend"]["proofHex"],
            )
        except subprocess.CalledProcessError:
            failed = True
        if not failed:
            raise SystemExit("sibling replay succeeded")
        print("sibling replay rejected")

        # The escape path reveals the policy key. A scoped key cannot take it,
        # even when the amount is inside the cap.
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], PAYEE, 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, 0, acct["sph"], 1, 1, 0, 0, sigs, used,
            preimage(acct["address"], PAYEE, 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry),
            1,
        ), "scoped key rejected on the escape path")

        # Rotate to an ERC-20 scope, then spend the token within the cap.
        token_scope = {
            "mode": 1,
            "targets": [token],
            "payee": PAYEE,
            "selector0": bytes.fromhex("a9059cbb"),
            "selector1": bytes.fromhex("095ea7b3"),
            "cap": CAP,
            "feeCap": 5 * 10**18,
        }
        new_policy = demo.encode_policy(full, update, guardians, scoped, token_scope)
        new_commitment = policy_key_of(secret, new_policy)
        store_nonce = cast_int(cast("call", store, "nonces(bytes32)(uint64)", "0x" + policy_key.hex()))
        update_hash = update_sighash(store, policy_key, store_nonce, new_commitment)
        store_sender = sender_commitment_addr(store)
        sigs, used = demo.signatures(update, 2, store_sender, update_hash)
        low = demo.merkle(policy_key)["lowIndex"]
        proof = demo.prove(demo.request(
            secret, b"\x00" * 32, policy_key, policy, b"\x00" * 32,
            store_sender, update_hash, 0, b"\x00" * 32, 1, 0, 1, 0, sigs, used,
        ))
        demo.measurements["rotate"] = proof
        send(
            DEPLOYER_KEY, store,
            "set(bytes32,bytes32,uint32,bytes)",
            "0x" + policy_key.hex(), "0x" + new_commitment.hex(), str(low), "0x" + proof["proofHex"],
        )
        demo.ops.append({"key": policy_key.hex(), "value": new_commitment.hex()})
        print("rotated to the token scope")

        send(DEPLOYER_KEY, token, "mint(address,uint256)", accounts[0]["address"], str(200 * 10**18))
        acct = accounts[0]
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        data = bytes.fromhex("a9059cbb") + (b"\x00" * 12) + addr_bytes(PAYEE) + (40 * 10**18).to_bytes(32, "big")
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], token, 0, data, nonce, "0x" + "00" * 20, 0, expiry)
        sender = sender_commitment_addr(acct["address"])
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        proof = demo.prove(demo.request(
            secret, acct["salt"], policy_key, new_policy, new_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], token, 0, data, nonce, "0x" + "00" * 20, 0, expiry),
            1,
        ))
        demo.measurements["scoped_erc20"] = proof
        receipt = send_receipt(
            DEPLOYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            token, "0", "0x" + data.hex(), "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
        )
        demo.measurements["scoped_erc20"]["gasUsed"] = gas_used(receipt)
        if cast_int(cast("call", token, "balanceOf(address)(uint256)", PAYEE)) != 40 * 10**18:
            raise SystemExit("scoped ERC-20 transfer did not pay the payee")
        print(f"scoped ERC-20 transfer ok, prove {proof['proveMillis']} ms, gas {gas_used(receipt)}")

        data_over = bytes.fromhex("a9059cbb") + (b"\x00" * 12) + addr_bytes(PAYEE) + (101 * 10**18).to_bytes(32, "big")
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        sighash = spend_sighash(acct["address"], token, 0, data_over, nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, acct["salt"], policy_key, new_policy, new_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], token, 0, data_over, nonce, "0x" + "00" * 20, 0, expiry),
            1,
        ), "scoped ERC-20 transfer above the cap rejected")

        approve_over = bytes.fromhex("095ea7b3") + (b"\x00" * 12) + addr_bytes(PAYEE) + (101 * 10**18).to_bytes(32, "big")
        sighash = spend_sighash(acct["address"], token, 0, approve_over, nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, acct["salt"], policy_key, new_policy, new_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], token, 0, approve_over, nonce, "0x" + "00" * 20, 0, expiry),
            1,
        ), "scoped ERC-20 approve above the cap rejected")

        data_fee = bytes.fromhex("a9059cbb") + (b"\x00" * 12) + addr_bytes(PAYEE) + (40 * 10**18).to_bytes(32, "big")
        sighash = spend_sighash(acct["address"], token, 0, data_fee, nonce, RELAYER, 6 * 10**18, expiry)
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, acct["salt"], policy_key, new_policy, new_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            preimage(acct["address"], token, 0, data_fee, nonce, RELAYER, 6 * 10**18, expiry),
            1,
        ), "scoped ERC-20 fee above the native fee cap rejected")

        # One rotation removes the scoped key for every account under the policy.
        removed = demo.encode_policy(full, update, guardians, [], None)
        removed_commitment = policy_key_of(secret, removed)
        store_nonce = cast_int(cast("call", store, "nonces(bytes32)(uint64)", "0x" + policy_key.hex()))
        update_hash = update_sighash(store, policy_key, store_nonce, removed_commitment)
        sigs, used = demo.signatures(update, 2, store_sender, update_hash)
        proof = demo.prove(demo.request(
            secret, b"\x00" * 32, policy_key, new_policy, new_commitment,
            store_sender, update_hash, 0, b"\x00" * 32, 1, 0, 1, 0, sigs, used,
        ))
        send(
            DEPLOYER_KEY, store,
            "set(bytes32,bytes32,uint32,bytes)",
            "0x" + policy_key.hex(), "0x" + removed_commitment.hex(), "0", "0x" + proof["proofHex"],
        )
        demo.ops[-1] = {"key": policy_key.hex(), "value": removed_commitment.hex()}
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        nonce = cast_int(cast("call", accounts[1]["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        sighash = spend_sighash(accounts[1]["address"], PAYEE, 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sender = sender_commitment_addr(accounts[1]["address"])
        sigs, used = demo.signatures(scoped, 1, sender, sighash)
        expect_prove_fail(demo, demo.request(
            secret, accounts[1]["salt"], policy_key, new_policy, removed_commitment,
            sender, sighash, root, accounts[1]["sph"], 0, 1, 0, 0, sigs, used,
            preimage(accounts[1]["address"], PAYEE, 10**18, b"", nonce, "0x" + "00" * 20, 0, expiry),
            1,
        ), "removed scoped key rejected after one rotation")

        # Recovery from the secret alone, after more than 2000 blocks.
        # The recovering process keeps only the secret, the factory, and the
        # original policy. It does not reuse the addresses printed earlier.
        pending_sph = addressing.sender_policy_hash(secret, 3, policy_key)
        pending = cast("call", factory, "predict(bytes32)(address)", "0x" + pending_sph.hex()).split()[0]
        run(["cast", "send", pending, "--value", "1ether", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY])
        run(["cast", "rpc", "anvil_mine", "2001", "--rpc-url", RPC])
        recovered = []
        for index in range(4):
            sph = addressing.sender_policy_hash(secret, index, policy_key)
            predicted = cast("call", factory, "predict(bytes32)(address)", "0x" + sph.hex()).split()[0]
            code = cast("code", predicted)
            balance = cast_int(cast("balance", predicted))
            if code not in ("0x", "0x0") or balance > 0:
                recovered.append(predicted)
        if len(recovered) != 3:
            raise SystemExit(f"recovery from keys found {len(recovered)} accounts, expected 3")
        if recovered[0].lower() != accounts[0]["address"].lower() or recovered[1].lower() != accounts[1]["address"].lower():
            raise SystemExit("recovery from keys missed a deployed account")
        if recovered[2].lower() != pending.lower() or cast("code", recovered[2]) not in ("0x", "0x0"):
            raise SystemExit("recovery missed the funded undeployed account")
        foreign = bytes([0x99]) * 32
        foreign_sph = addressing.sender_policy_hash(foreign, 0, policy_key_of(foreign, policy))
        foreign_addr = cast("call", factory, "predict(bytes32)(address)", "0x" + foreign_sph.hex()).split()[0]
        if cast("code", foreign_addr) not in ("0x", "0x0"):
            raise SystemExit("foreign key recovered an account")
        print("key recovery after 2000 blocks ok")

        report = {
            "proofBytes": demo.measurements["scoped_spend"]["proofBytes"],
            "proofs": {
                name: {
                    "proveMillis": item["proveMillis"],
                    "proofBytes": item["proofBytes"],
                    "wallSeconds": round(item["wallSeconds"], 3),
                    **({"gasUsed": item["gasUsed"]} if "gasUsed" in item else {}),
                }
                for name, item in demo.measurements.items()
            },
        }
        (ROOT / "docs" / "demo-measurements.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        print("demo complete")
    finally:
        if prover is not None:
            prover.send_signal(signal.SIGTERM)
            prover.wait(timeout=5)
        anvil.send_signal(signal.SIGTERM)
        anvil.wait(timeout=5)


if __name__ == "__main__":
    main()
