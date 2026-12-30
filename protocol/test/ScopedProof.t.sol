// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {PolicyVerifier} from "../contracts/PolicyVerifier.sol";
import {Verifier} from "../contracts/verifier/Groth16Verifier.sol";
import {AccountFactory} from "../contracts/AccountFactory.sol";
import {StealthAccount} from "../contracts/StealthAccount.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";
import {MockERC20} from "../contracts/mocks/MockERC20.sol";

/// @notice Real Groth16 proofs for scoped keys inside the shared policy.
contract ScopedProofTest is Test {
    PolicyStore store;
    PolicyVerifier verifierContract;
    AccountFactory factory;
    StealthAccount account;
    StealthAccount sibling;
    MockERC20 token;
    bytes32 policyKey;
    bytes32 verifierId;
    bytes32 secret = bytes32(uint256(0x11) * 0x0101010101010101010101010101010101010101010101010101010101010101);
    bytes[] fullSecrets;
    bytes[] updateSecrets;
    bytes[] guardianSecrets;
    bytes scopedSecret;
    bytes policy;
    uint64 expiry;
    address constant PAYEE = address(0xBEEF);
    uint256 constant CAP = 100 ether;

    function setUp() public {
        if (!vm.exists("prover/keys/proving.key")) vm.skip(true);
        verifierContract = new PolicyVerifier(new Verifier());
        store = new PolicyStore(verifierContract);
        factory = new AccountFactory(store, verifierContract);
        verifierId = verifierContract.verifierId();
        expiry = uint64(block.timestamp + 1 days);
        token = new MockERC20();
        _loadKeys();
        policy = _policy(address(token), PAYEE, CAP, false);
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        account = StealthAccount(payable(factory.create(_sph(0))));
        sibling = StealthAccount(payable(factory.create(_sph(1))));
        vm.deal(address(account), 1000 ether);
        vm.deal(address(sibling), 10 ether);
        token.mint(address(account), 1000 ether);
    }

    function test_scopedNativeSpendWithinCap() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        uint256 root = store.currentRoot();
        bytes memory proof = _proveScoped(PAYEE, 40 ether, "", address(0), 0, false);
        uint256 before = PAYEE.balance;
        uint256 gasBefore = gasleft();
        account.spend(PAYEE, 40 ether, "", address(0), 0, expiry, root, proof);
        emit log_named_uint("scoped native spend gas", gasBefore - gasleft());
        assertEq(PAYEE.balance - before, 40 ether);
    }

    function test_scopedSpendAboveCapDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.proveScoped(PAYEE, 101 ether, "", address(0), 0, false);
    }

    function test_scopedFeeCannotBypassCap() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.proveScoped(PAYEE, 80 ether, "", address(0xFEE), 30 ether, false);
    }

    function test_scopedWrongTargetDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.proveScoped(address(0xB0B), 1 ether, "", address(0), 0, false);
    }

    function test_scopedWrongSelectorDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.proveScoped(address(token), 0, hex"deadbeef", address(0), 0, false);
    }

    function test_scopedERC20TransferWithinCap() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        _useERC20Policy();
        bytes memory data = abi.encodeWithSelector(token.transfer.selector, PAYEE, 40 ether);
        uint256 root = store.currentRoot();
        bytes memory proof = _proveScoped(address(token), 0, data, address(0), 0, false);
        account.spend(address(token), 0, data, address(0), 0, expiry, root, proof);
        assertEq(token.balanceOf(PAYEE), 40 ether);
    }

    function test_scopedERC20TransferAboveCapDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        _useERC20Policy();
        bytes memory data = abi.encodeWithSelector(token.transfer.selector, PAYEE, 101 ether);
        vm.expectRevert();
        this.proveScoped(address(token), 0, data, address(0), 0, false);
    }

    function test_scopedERC20ApproveAboveCapDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        _useERC20Policy();
        bytes memory data = abi.encodeWithSelector(token.approve.selector, PAYEE, 101 ether);
        vm.expectRevert();
        this.proveScoped(address(token), 0, data, address(0), 0, false);
    }

    function test_scopedERC20FeeCannotBypassCap() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        _useERC20Policy();
        bytes memory data = abi.encodeWithSelector(token.transfer.selector, PAYEE, 40 ether);
        vm.expectRevert();
        this.proveScoped(address(token), 0, data, address(0xFEE), 101 ether, false);
    }

    function test_scopedERC20WrongSelectorDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        _useERC20Policy();
        bytes memory data = abi.encodeWithSelector(bytes4(0xdeadbeef), PAYEE, 1 ether);
        vm.expectRevert();
        this.proveScoped(address(token), 0, data, address(0), 0, false);
    }

    function _useERC20Policy() internal {
        policy = _policy(address(token), PAYEE, CAP, true);
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        account = StealthAccount(payable(factory.create(_sph(0))));
        sibling = StealthAccount(payable(factory.create(_sph(1))));
        vm.deal(address(account), 1000 ether);
        token.mint(address(account), 1000 ether);
    }

    function test_scopedEscapeCannotBypassCap() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.proveScoped(PAYEE, 1 ether, "", address(0), 0, true);
    }

    function test_scopedApprovalReplayedOnSiblingAccount() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        uint256 root = store.currentRoot();
        bytes memory proof = _proveScoped(PAYEE, 1 ether, "", address(0), 0, false);
        vm.expectRevert();
        sibling.spend(PAYEE, 1 ether, "", address(0), 0, expiry, root, proof);
    }

    function test_scopedERC20FeeCapRejectsNativeFee() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        _useERC20Policy();
        bytes memory data = abi.encodeWithSelector(token.transfer.selector, PAYEE, 40 ether);
        vm.expectRevert();
        this.proveScoped(address(token), 0, data, address(0xFEE), 6 ether, false);
    }

    function test_scopedERC20IncreaseAllowanceDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        _useERC20Policy();
        bytes memory data = abi.encodeWithSelector(bytes4(0x39509351), PAYEE, 1 ether);
        vm.expectRevert();
        this.proveScoped(address(token), 0, data, address(0), 0, false);
    }

    function test_scopedKeyRemovedByOneRotationAcrossTwoAccounts() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        bytes memory next = _policy(address(token), PAYEE, CAP, false);
        // Drop the scoped key. Full, update, and guardian keys stay.
        next[5] = 0x00;
        next[9] = 0x00;
        for (uint256 i = 0; i < 32; i++) next[298 + i] = 0;
        bytes32 nextCommitment = Encoding.policyKey(secret, keccak256(next));
        bytes32 storeSender = Encoding.senderCommitment(block.chainid, address(store));
        bytes32 updateHash = Encoding.updateSighash(block.chainid, address(store), policyKey, 0, nextCommitment);
        string memory sigs = _signRole(updateSecrets, storeSender, updateHash);
        string memory head = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(bytes32(0)),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '"'
        );
        string memory tail = string.concat(
            ',"senderCommitment":"', vm.toString(storeSender),
            '","sighash":"', vm.toString(updateHash),
            '","root":"', vm.toString(bytes32(0)),
            '","senderPolicyHash":"', vm.toString(bytes32(0)),
            '","policyKeyPublic":"', vm.toString(policyKey),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":0,"publicPath":1,"isUpdate":1,"recovery":0,"useScoped":0',
            ',"authUsed":[1,1,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        bytes memory updateProof = _prove(string.concat(head, tail));
        store.set(policyKey, nextCommitment, 0, updateProof);

        policy = next;
        bytes32 stored = nextCommitment;
        vm.expectRevert();
        this.proveScopedFrom(address(account), 0, stored);
        vm.expectRevert();
        this.proveScopedFrom(address(sibling), 1, stored);
    }

    function proveScopedFrom(address account_, uint64 index, bytes32 stored) external returns (bytes memory) {
        bytes32 sighash = Encoding.spendSighash(
            block.chainid, account_, PAYEE, 1 ether, keccak256(""), StealthAccount(payable(account_)).nonce(), address(0), 0, expiry
        );
        bytes32 salt = Encoding.salt(secret, index);
        bytes32 sender = Encoding.senderCommitment(block.chainid, account_);
        string memory sigs = _signOne(scopedSecret, sender, sighash);
        string memory head = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(salt),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(stored),
            '"'
        );
        string memory mid = string.concat(
            ',"senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(store.currentRoot())),
            '","senderPolicyHash":"', vm.toString(_sph(index)),
            '","policyKeyPublic":"', vm.toString(bytes32(0)),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":1,"publicPath":0,"isUpdate":0,"recovery":0,"useScoped":1',
            '"'
        );
        string memory tail = string.concat(
            ',"chainId":', vm.toString(block.chainid),
            ',"account":"', vm.toString(account_),
            '","recipient":"', vm.toString(PAYEE),
            '","amount":"', vm.toString(bytes32(uint256(1 ether))),
            '","calldata":"","nonce":', vm.toString(StealthAccount(payable(account_)).nonce()),
            ',"feeRecipient":"', vm.toString(address(0)),
            '","feeAmount":"', vm.toString(bytes32(0)),
            '","expiry":', vm.toString(uint256(expiry)),
            ',"authUsed":[1,0,0],"authSig":', sigs,
            ',"treeOps":[{"key":"', vm.toString(policyKey),
            '","value":"', vm.toString(stored), '"}]}'
        );
        return _prove(string.concat(head, mid, tail));
    }

    function _signRole(bytes[] storage keys, bytes32 sender, bytes32 sighash) internal returns (string memory) {
        string memory out = "[";
        for (uint256 i = 0; i < 3; i++) {
            if (i > 0) out = string.concat(out, ",");
            if (i < 2) out = string.concat(out, '"', _signOneRaw(keys[i], sender, sighash), '"');
            else out = string.concat(out, '""');
        }
        return string.concat(out, "]");
    }

    function _signOneRaw(bytes memory key, bytes32 sender, bytes32 sighash) internal returns (string memory) {
        string memory body = string.concat(
            '{"secret":"', vm.toString(key),
            '","sender":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '"}'
        );
        string memory path = string.concat("cache/sign-", vm.toString(keccak256(bytes(body))), ".json");
        vm.writeFile(path, body);
        string[] memory cmd = new string[](3);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "sign";
        cmd[2] = path;
        return vm.parseJsonString(string(vm.ffi(cmd)), ".signature");
    }

    function test_scopedKeyCombinedWithPartialFullKeyQuorumDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.provePartialQuorum();
    }

    function test_scopedExpiryPastBoundDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        bytes memory next = _policy(address(token), PAYEE, CAP, false);
        _put64(next, 568, expiry - 1);
        policy = next;
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        account = StealthAccount(payable(factory.create(_sph(0))));
        vm.deal(address(account), 10 ether);
        vm.expectRevert();
        this.proveScoped(PAYEE, 1 ether, "", address(0), 0, false);
    }

    function test_scopedNoncePastBoundDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.store(address(account), bytes32(0), bytes32(uint256(9)));
        vm.expectRevert();
        this.proveScoped(PAYEE, 1 ether, "", address(0), 0, false);
    }

    function test_nonCanonicalScopeDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        policy = _policy(address(token), PAYEE, CAP, false);
        policy[396 + 20 + 19] = 0x01;
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        vm.expectRevert();
        this.proveScoped(PAYEE, 1 ether, "", address(0), 0, false);
    }

    function test_outOfRangeScopeDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        policy = _policy(address(token), PAYEE, CAP, false);
        policy[395] = 0x05;
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        vm.expectRevert();
        this.proveScoped(PAYEE, 1 ether, "", address(0), 0, false);
    }

    function provePartialQuorum() external returns (bytes memory) {
        bytes32 sighash = _sighash(PAYEE, 1 ether, "", address(0), 0, account.nonce());
        bytes32 salt = Encoding.salt(secret, 0);
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(account));
        string memory sigs = string.concat(
            '["', _signOneRaw(fullSecrets[0], sender, sighash),
            '","', _signOneRaw(scopedSecret, sender, sighash),
            '",""]'
        );
        string memory head = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(salt),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '"'
        );
        string memory mid = string.concat(
            ',"senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(store.currentRoot())),
            '","senderPolicyHash":"', vm.toString(_sph(0)),
            '","policyKeyPublic":"', vm.toString(bytes32(0)),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":1,"publicPath":0,"isUpdate":0,"recovery":0,"useScoped":0',
            '"'
        );
        string memory tail = string.concat(
            ',"chainId":', vm.toString(block.chainid),
            ',"account":"', vm.toString(address(account)),
            '","recipient":"', vm.toString(PAYEE),
            '","amount":"', vm.toString(bytes32(uint256(1 ether))),
            '","calldata":"","nonce":', vm.toString(account.nonce()),
            ',"feeRecipient":"', vm.toString(address(0)),
            '","feeAmount":"', vm.toString(bytes32(0)),
            '","expiry":', vm.toString(uint256(expiry)),
            ',"authUsed":[1,1,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return _prove(string.concat(head, mid, tail));
    }

    function test_scopedKeyCannotUpdate() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.proveScopedUpdate(keccak256("next"));
    }

    function test_preimageMismatchDoesNotProve() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        vm.expectRevert();
        this.proveMismatchedPreimage();
    }

    function proveScoped(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        bool escape
    ) external returns (bytes memory) {
        return _proveScoped(recipient, amount, data, feeRecipient, feeAmount, escape);
    }

    function proveScopedUpdate(bytes32 next) external returns (bytes memory) {
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(store));
        bytes32 sighash = Encoding.updateSighash(block.chainid, address(store), policyKey, 0, next);
        string memory sigs = _signOne(scopedSecret, sender, sighash);
        string memory req = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(bytes32(0)),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(0)),
            '","senderPolicyHash":"', vm.toString(bytes32(0)),
            '","policyKeyPublic":"', vm.toString(policyKey),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":0,"publicPath":1,"isUpdate":1,"recovery":0,"useScoped":1',
            ',"authUsed":[1,0,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return _prove(req);
    }

    function proveMismatchedPreimage() external returns (bytes memory) {
        bytes32 sighash = _sighash(PAYEE, 1 ether, "", address(0), 0, account.nonce());
        string memory req = _scopedRequest(PAYEE, 2 ether, "", address(0), 0, sighash, false);
        return _prove(req);
    }

    function _proveScoped(
        address recipient,
        uint256 amount,
        bytes memory data,
        address feeRecipient,
        uint256 feeAmount,
        bool escape
    ) internal returns (bytes memory) {
        bytes32 sighash = _sighash(recipient, amount, data, feeRecipient, feeAmount, account.nonce());
        return _prove(_scopedRequest(recipient, amount, data, feeRecipient, feeAmount, sighash, escape));
    }

    function _scopedRequest(
        address recipient,
        uint256 amount,
        bytes memory data,
        address feeRecipient,
        uint256 feeAmount,
        bytes32 sighash,
        bool escape
    ) internal returns (string memory) {
        bytes32 salt = Encoding.salt(secret, 0);
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(account));
        string memory sigs = _signOne(scopedSecret, sender, sighash);
        string memory head = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(salt),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', escape ? vm.toString(bytes32(0)) : vm.toString(bytes32(store.currentRoot())),
            '","senderPolicyHash":"', vm.toString(_sph(0)),
            '"'
        );
        string memory mid = string.concat(
            ',"policyKeyPublic":"', escape ? vm.toString(policyKey) : vm.toString(bytes32(0)),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":1,"publicPath":', escape ? "1" : "0",
            ',"isUpdate":0,"recovery":0,"useScoped":1',
            ',"chainId":', vm.toString(block.chainid),
            ',"account":"', vm.toString(address(account)),
            '"'
        );
        string memory tail = string.concat(
            ',"recipient":"', vm.toString(recipient),
            '","amount":"', vm.toString(bytes32(amount)),
            '","calldata":"', vm.toString(data),
            '","nonce":', vm.toString(account.nonce()),
            ',"feeRecipient":"', vm.toString(feeRecipient),
            '","feeAmount":"', vm.toString(bytes32(feeAmount)),
            '","expiry":', vm.toString(uint256(expiry)),
            ',"authUsed":[1,0,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return string.concat(head, mid, tail);
    }

    function _sighash(
        address recipient,
        uint256 amount,
        bytes memory data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 nonce
    ) internal view returns (bytes32) {
        return Encoding.spendSighash(
            block.chainid, address(account), recipient, amount, keccak256(data), nonce, feeRecipient, feeAmount, expiry
        );
    }

    function _prove(string memory req) internal returns (bytes memory) {
        string memory path = string.concat("cache/prove-", vm.toString(keccak256(bytes(req))), ".json");
        vm.writeFile(path, req);
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/prove-ffi.sh";
        cmd[1] = path;
        return vm.parseJsonBytes(string(vm.ffi(cmd)), ".proofHex");
    }

    function _signOne(bytes memory key, bytes32 sender, bytes32 sighash) internal returns (string memory) {
        string memory body = string.concat(
            '{"secret":"', vm.toString(key),
            '","sender":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '"}'
        );
        string memory path = string.concat("cache/sign-", vm.toString(keccak256(bytes(body))), ".json");
        vm.writeFile(path, body);
        string[] memory cmd = new string[](3);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "sign";
        cmd[2] = path;
        string memory sig = vm.parseJsonString(string(vm.ffi(cmd)), ".signature");
        return string.concat('["', sig, '","",""]');
    }

    function _loadKeys() internal {
        for (uint256 i = 0; i < 3; i++) fullSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) updateSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) guardianSecrets.push(_keygen());
        scopedSecret = _keygen();
    }

    bytes[] _pubs;

    function _keygen() internal returns (bytes memory) {
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "keygen";
        string memory json = string(vm.ffi(cmd));
        _pubs.push(vm.parseJsonBytes(json, ".public"));
        return vm.parseJsonBytes(json, ".secret");
    }

    function _policy(address token_, address payee, uint256 cap, bool erc20) internal view returns (bytes memory out) {
        out = new bytes(616);
        out[0] = 0x03;
        out[1] = 0x01;
        out[2] = 0x02;
        out[3] = 0x02;
        out[4] = 0x02;
        out[5] = 0x01;
        out[6] = 0x03;
        out[7] = 0x03;
        out[8] = 0x03;
        out[9] = 0x01;
        for (uint256 i = 0; i < 9; i++) _put(out, 10 + i * 32, _pubs[i]);
        _put(out, 298, _pubs[9]);
        // Native spends use the payee as the allowed target. ERC-20 spends use
        // the token as the allowed target and the payee as the calldata address.
        // This fixture allows the token target and checks the payee in calldata
        // for token calls. Native tests call the payee, so the payee is also a target.
        out[394] = erc20 ? bytes1(0x01) : bytes1(0x00);
        out[395] = 0x01;
        _putAddr(out, 396, erc20 ? token_ : payee);
        _putAddr(out, 476, payee);
        if (erc20) {
            out[496] = 0xa9;
            out[497] = 0x05;
            out[498] = 0x9c;
            out[499] = 0xbb;
            out[500] = 0x09;
            out[501] = 0x5e;
            out[502] = 0xa7;
            out[503] = 0xb3;
        }
        _put32(out, 504, bytes32(cap));
        if (erc20) _put32(out, 536, bytes32(uint256(5 ether)));
        _put64(out, 568, type(uint64).max);
        _put64(out, 576, 8);
        _put32(out, 584, verifierId);
    }

    function _put(bytes memory policy_, uint256 offset, bytes memory key) internal pure {
        for (uint256 i = 0; i < 32; i++) policy_[offset + i] = key[i];
    }

    function _put32(bytes memory policy_, uint256 offset, bytes32 key) internal pure {
        for (uint256 i = 0; i < 32; i++) policy_[offset + i] = key[i];
    }

    function _put64(bytes memory policy_, uint256 offset, uint64 value) internal pure {
        for (uint256 i = 0; i < 8; i++) {
            policy_[offset + i] = bytes1(uint8(value >> (8 * (7 - i))));
        }
    }

    function _putAddr(bytes memory policy_, uint256 offset, address account_) internal pure {
        bytes20 raw = bytes20(account_);
        for (uint256 i = 0; i < 20; i++) policy_[offset + i] = raw[i];
    }

    function _sph(uint64 index) internal view returns (bytes32) {
        return Encoding.senderPolicyHash(Encoding.salt(secret, index), policyKey);
    }
}
