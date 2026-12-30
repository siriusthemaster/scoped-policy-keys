package host

import (
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/test"
	"scoped-policy-keys/prover/circuit"
)

func TestCircuitAcceptsFullSpendAndRejectsReuse(t *testing.T) {
	w := buildWitness(t, false)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("valid full spend rejected: %v", err)
	}

	reused := *w.circuit
	var other [32]byte
	other[31] = 9
	hi, lo := Split(other)
	reused.SighashHi = hi
	reused.SighashLo = lo
	if err := test.IsSolved(&circuit.Circuit{}, &reused, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("signatures for one sighash were accepted for another")
	}
}

func TestCircuitAcceptsScopedNativeSpend(t *testing.T) {
	w := buildWitness(t, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("valid scoped spend rejected: %v", err)
	}
}

func TestCircuitRejectsScopedSpendAboveCap(t *testing.T) {
	w := buildWitness(t, true)
	// Cap is 100. Amount 60 plus fee 50 exceeds it.
	fillAmount(w.circuit, 60, 50)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped spend above the cap was accepted")
	}
}

func TestCircuitRejectsScopedFeeBypass(t *testing.T) {
	w := buildWitness(t, true)
	// Amount alone is inside the cap. The relayer fee pushes the outflow over.
	fillAmount(w.circuit, 80, 30)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped spend bypassed the cap through the relayer fee")
	}
}

func TestCircuitRejectsScopedWrongTarget(t *testing.T) {
	w := buildWitness(t, true)
	w.circuit.Recipient[19] = uints.NewU8(0x99)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped spend to a target outside the scope was accepted")
	}
}

func TestCircuitRejectsScopedWrongSelector(t *testing.T) {
	w := buildWitness(t, true)
	// Native scope rejects a non-empty call, including another selector.
	w.circuit.CalldataLen = 4
	w.circuit.Calldata[0] = uints.NewU8(0xa9)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped spend with another selector was accepted")
	}
}

func TestCircuitAcceptsScopedERC20TransferAtCap(t *testing.T) {
	w := erc20Witness(t, 100, 0)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("scoped ERC-20 transfer at the cap rejected: %v", err)
	}
}

func TestCircuitRejectsScopedERC20TransferAboveCap(t *testing.T) {
	w := erc20Witness(t, 101, 0)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped ERC-20 transfer above the cap was accepted")
	}
}

func TestCircuitRejectsScopedERC20FeeBypass(t *testing.T) {
	w := erc20Witness(t, 40, 101)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped ERC-20 spend bypassed the cap through the relayer fee")
	}
}

func TestCircuitAcceptsScopedERC20FeeAtFeeCap(t *testing.T) {
	w := erc20Witness(t, 40, 5)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("scoped ERC-20 fee at the native fee cap rejected: %v", err)
	}
}

func TestCircuitRejectsFeeCapInTokenMode(t *testing.T) {
	// Token cap is 100 and fee cap is 5. A fee of 6 is inside the token cap
	// and outside the native fee cap.
	w := erc20Witness(t, 40, 6)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped ERC-20 fee above the native fee cap was accepted")
	}
}

func TestCircuitRejectsNativeFeeCapField(t *testing.T) {
	w := buildWitness(t, true)
	policy := u8bytes(w.circuit.Policy[:])
	policy[circuit.OffFeeCap+31] = 1
	copy(w.circuit.Policy[:], U8s(policy))
	rebindSpend(t, w)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("native scope accepted a nonzero fee-cap field")
	}
}

func TestCircuitAcceptsFullSpendWithLongCalldata(t *testing.T) {
	w := buildWitness(t, false)
	long := make([]byte, 100)
	for i := range long {
		long[i] = 0x11
	}
	w.preimage.Calldata = long
	hash := Keccak(long)
	Fill32(&w.circuit.CalldataHash, hash)
	sender := SenderCommitment(w.preimage.ChainID, w.preimage.Account)
	sighash := SpendSighash(w.preimage)
	assignPublic(w.circuit, sender, sighash)
	signRole(t, w.circuit, w.keys, 0, sender, sighash, 2)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("full-key spend with calldata longer than 68 bytes was rejected: %v", err)
	}
}

func TestCircuitRejectsScopedEscape(t *testing.T) {
	w := buildWitness(t, true)
	w.circuit.PublicPath = 1
	w.circuit.RootHi = 0
	w.circuit.RootLo = 0
	hi, lo := Split(w.policyKey)
	w.circuit.PolicyKeyPublicHi = hi
	w.circuit.PolicyKeyPublicLo = lo
	w.circuit.PolicyHashPublicHi = 0
	w.circuit.PolicyHashPublicLo = 0
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped key was accepted on the escape path")
	}
}

func TestCircuitRejectsScopedSignatureTowardFullQuorum(t *testing.T) {
	w := buildWitness(t, false)
	// Full threshold is 2. One full signature plus one scoped signature must
	// not satisfy the full role.
	sig := signRaw(t, w.keys[9], w.sender, w.sighash)
	if err := AssignSignature(&w.circuit.AuthSig[1], sig); err != nil {
		t.Fatal(err)
	}
	w.circuit.AuthUsed[0] = 1
	w.circuit.AuthUsed[1] = 1
	w.circuit.AuthUsed[2] = 0
	signRole(t, w.circuit, w.keys, 0, w.sender, w.sighash, 1)
	if err := AssignSignature(&w.circuit.AuthSig[1], sig); err != nil {
		t.Fatal(err)
	}
	w.circuit.AuthUsed[1] = 1
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped signature counted toward the full-spend threshold")
	}
}

func TestCircuitRejectsScopedExpiryPastBound(t *testing.T) {
	w := buildWitness(t, true)
	w.preimage.Expiry = 1_000_001
	fillCircuitPreimage(w.circuit, w.preimage)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped spend past the latest allowed expiry was accepted")
	}
}

func TestCircuitRejectsScopedNoncePastBound(t *testing.T) {
	w := buildWitness(t, true)
	w.preimage.Nonce = 9
	fillCircuitPreimage(w.circuit, w.preimage)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped spend past the maximum account nonce was accepted")
	}
}

func TestCircuitRejectsOutOfRangeScope(t *testing.T) {
	w := buildWitness(t, true)
	policy := u8bytes(w.circuit.Policy[:])
	policy[circuit.OffTargetCount] = 5
	copy(w.circuit.Policy[:], U8s(policy))
	rebindSpend(t, w)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("out-of-range target count was accepted")
	}
}

func TestCircuitRejectsNonCanonicalScope(t *testing.T) {
	w := buildWitness(t, true)
	policy := u8bytes(w.circuit.Policy[:])
	policy[circuit.OffTargets+20+19] = 0x01
	copy(w.circuit.Policy[:], U8s(policy))
	rebindSpend(t, w)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("unused target bytes were accepted")
	}
}

func TestCircuitRejectsERC20IncreaseAllowance(t *testing.T) {
	w := erc20Witness(t, 40, 0)
	// increaseAllowance(address,uint256)
	w.circuit.Calldata[0] = uints.NewU8(0x39)
	w.circuit.Calldata[1] = uints.NewU8(0x50)
	w.circuit.Calldata[2] = uints.NewU8(0x93)
	w.circuit.Calldata[3] = uints.NewU8(0x51)
	policy := u8bytes(w.circuit.Policy[:])
	copy(policy[circuit.OffSelector0:circuit.OffSelector0+4], []byte{0x39, 0x50, 0x93, 0x51})
	copy(w.circuit.Policy[:], U8s(policy))
	rebindSpend(t, w)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("increaseAllowance was accepted as a scoped ERC-20 call")
	}
}

func TestCircuitRejectsERC20SecondTokenTarget(t *testing.T) {
	w := erc20Witness(t, 40, 0)
	policy := u8bytes(w.circuit.Policy[:])
	policy[circuit.OffTargetCount] = 2
	policy[circuit.OffTargets+20+19] = 0xbd
	copy(w.circuit.Policy[:], U8s(policy))
	rebindSpend(t, w)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("ERC-20 scope with two token targets was accepted")
	}
}

func TestCircuitRejectsScopedERC20NativeAmount(t *testing.T) {
	w := erc20Witness(t, 40, 0)
	w.preimage.Amount = WordFromUint(1)
	fillCircuitPreimage(w.circuit, w.preimage)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped ERC-20 spend with a native amount was accepted")
	}
}

func TestCircuitRejectsScopedERC20WrongSelector(t *testing.T) {
	w := erc20Witness(t, 40, 0)
	w.circuit.Calldata[0] = uints.NewU8(0xde)
	w.circuit.Calldata[1] = uints.NewU8(0xad)
	w.circuit.Calldata[2] = uints.NewU8(0xbe)
	w.circuit.Calldata[3] = uints.NewU8(0xef)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped ERC-20 spend with another selector was accepted")
	}
}

func TestCircuitRejectsScopedERC20ApproveAboveCap(t *testing.T) {
	w := erc20Witness(t, 101, 0)
	// approve(address,uint256)
	w.circuit.CalldataLen = 68
	w.circuit.Calldata[0] = uints.NewU8(0x09)
	w.circuit.Calldata[1] = uints.NewU8(0x5e)
	w.circuit.Calldata[2] = uints.NewU8(0xa7)
	w.circuit.Calldata[3] = uints.NewU8(0xb3)
	policy := u8bytes(w.circuit.Policy[:])
	policy[circuit.OffSelector0] = 0x09
	policy[circuit.OffSelector0+1] = 0x5e
	policy[circuit.OffSelector0+2] = 0xa7
	policy[circuit.OffSelector0+3] = 0xb3
	policy[circuit.OffSelector1] = 0
	policy[circuit.OffSelector1+1] = 0
	policy[circuit.OffSelector1+2] = 0
	policy[circuit.OffSelector1+3] = 0
	copy(w.circuit.Policy[:], U8s(policy))
	rebindSpend(t, w)
	resignSpend(t, w, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped ERC-20 approve above the cap was accepted")
	}
}

func TestCircuitRejectsScopedUpdate(t *testing.T) {
	w := buildWitness(t, true)
	w.circuit.IsUpdate = 1
	w.circuit.SenderPolicyPresent = 0
	w.circuit.SenderPolicyHashHi = 0
	w.circuit.SenderPolicyHashLo = 0
	w.circuit.PublicPath = 1
	w.circuit.RootHi = 0
	w.circuit.RootLo = 0
	hi, lo := Split(w.policyKey)
	w.circuit.PolicyKeyPublicHi = hi
	w.circuit.PolicyKeyPublicLo = lo
	w.circuit.PolicyHashPublicHi = 0
	w.circuit.PolicyHashPublicLo = 0
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("scoped key authorized an update")
	}
}

func TestCircuitRejectsMismatchedPreimage(t *testing.T) {
	w := buildWitness(t, true)
	w.circuit.Amount[31] = uints.NewU8(0x01)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("preimage that does not match the sighash was accepted")
	}
}

func TestCircuitRejectsMixedOrderPolicyKey(t *testing.T) {
	w := buildWitness(t, false)
	c := w.circuit
	mixed := mixedOrderEncoding(t, policyKeyBytes(c, circuit.OffFullKeys+2*32))
	copy(c.Policy[circuit.OffFullKeys+2*32:circuit.OffFullKeys+3*32], U8s(mixed))
	c.PolicyPub[2].Assign(tedwards.BLS12_381, mixed)
	rebindSpend(t, w)
	err := test.IsSolved(&circuit.Circuit{}, c, ecc.BLS12_381.ScalarField())
	if err == nil {
		t.Fatal("mixed-order policy key was accepted")
	}
	if !strings.Contains(err.Error(), "rejectMixedOrderKeys") {
		t.Fatalf("mixed-order key failed outside the subgroup check: %v", err)
	}
}

func TestRebindSpendStillSolves(t *testing.T) {
	w := buildWitness(t, false)
	rebindSpend(t, w)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("rebound witness rejected: %v", err)
	}
}

func TestCircuitRejectsDuplicatePolicyKeys(t *testing.T) {
	w := buildWitness(t, false)
	copy(w.circuit.Policy[circuit.OffFullKeys+32:circuit.OffFullKeys+64], w.circuit.Policy[circuit.OffFullKeys:circuit.OffFullKeys+32])
	w.circuit.PolicyPub[1] = w.circuit.PolicyPub[0]
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("duplicate policy key was accepted")
	}
}

func TestCircuitRejectsWrongLocationSecret(t *testing.T) {
	w := buildWitness(t, false)
	var bad [32]byte
	bad[0] = 0x42
	Fill32(&w.circuit.Secret, bad)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("spend without the location secret was accepted")
	}
}

func TestCircuitGuardianRecoveryWithoutOwnerSigningKeys(t *testing.T) {
	w := recoveryWitness(t, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("guardian recovery rejected: %v", err)
	}
}

func TestCircuitRejectsSpendSignaturesOnRecovery(t *testing.T) {
	w := recoveryWitness(t, false)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("recovery accepted spend-key signatures")
	}
}

func TestCircuitRejectsWrongVerifierID(t *testing.T) {
	w := buildWitness(t, false)
	w.circuit.VerifierIDLo = 99
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("wrong verifier identifier was accepted")
	}
}

func TestCircuitRejectsThresholdShortfall(t *testing.T) {
	w := buildWitness(t, false)
	w.circuit.AuthUsed[1] = 0
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("spend below the threshold was accepted")
	}
}

func TestCircuitRejectsPublicRootOnPublicPath(t *testing.T) {
	w := buildWitness(t, false)
	w.circuit.PublicPath = 1
	w.circuit.RootLo = 1
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("public path accepted a nonzero root")
	}
}

func TestCircuitRejectsWrongLowLeaf(t *testing.T) {
	w := buildWitness(t, false)
	copy(w.circuit.LeafKey[:], w.circuit.PolicyKey[:])
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("non-membership accepted a leaf equal to the policy key")
	}
}

func TestCircuitRejectsMismatchedSenderHash(t *testing.T) {
	w := buildWitness(t, false)
	w.circuit.SenderPolicyHashLo = 1
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("sender policy hash that does not open was accepted")
	}
}

type testWitness struct {
	circuit   *circuit.Circuit
	keys      [][]byte
	sender    [32]byte
	sighash   [32]byte
	policyKey [32]byte
	preimage  SpendPreimage
}

func buildWitness(t *testing.T, scoped bool) testWitness {
	t.Helper()
	keys, pubs := genKeys(t, 12)
	var verifier [32]byte
	verifier[31] = 7
	policy := encodeTestPolicy(pubs, verifier, false)

	var secret [32]byte
	secret[0] = 0x11
	policyKey := PolicyHash(secret, policy)
	salt := Salt(secret, 0)
	sph := SenderPolicyHash(salt, policyKey)

	var account, recipient [20]byte
	account[19] = 0xaa
	recipient[19] = 0xbe
	pre := SpendPreimage{
		ChainID:   31337,
		Account:   account,
		Recipient: recipient,
		Amount:    WordFromUint(40),
		Nonce:     0,
		Expiry:    99,
	}
	sender := SenderCommitment(pre.ChainID, pre.Account)
	sighash := SpendSighash(pre)

	c := blankCircuit(t, secret, salt, policyKey, policy, sph, sender, sighash, verifier)
	used := 2
	if scoped {
		used = 1
		c.UseScoped = 1
	}
	fillCircuitPreimage(c, pre)
	signRole(t, c, keys, roleBase(scoped), sender, sighash, used)
	return testWitness{circuit: c, keys: keys, sender: sender, sighash: sighash, policyKey: policyKey, preimage: pre}
}

func erc20Witness(t *testing.T, tokenAmount, fee uint64) testWitness {
	t.Helper()
	w := buildWitness(t, true)
	policy := u8bytes(w.circuit.Policy[:])
	policy[circuit.OffScopeMode] = 1
	// transfer(address,uint256)
	policy[circuit.OffSelector0] = 0xa9
	policy[circuit.OffSelector0+1] = 0x05
	policy[circuit.OffSelector0+2] = 0x9c
	policy[circuit.OffSelector0+3] = 0xbb
	// approve as the optional second selector
	policy[circuit.OffSelector1] = 0x09
	policy[circuit.OffSelector1+1] = 0x5e
	policy[circuit.OffSelector1+2] = 0xa7
	policy[circuit.OffSelector1+3] = 0xb3
	// token is the allowed target already stored as the native payee 0xbe
	policy[circuit.OffPayee+19] = 0xca
	feeCap := WordFromUint(5)
	copy(policy[circuit.OffFeeCap:], feeCap[:])
	copy(w.circuit.Policy[:], U8s(policy))
	rebindSpend(t, w)

	calldata := make([]byte, 68)
	calldata[0], calldata[1], calldata[2], calldata[3] = 0xa9, 0x05, 0x9c, 0xbb
	calldata[35] = 0xca
	amt := WordFromUint(tokenAmount)
	copy(calldata[36:], amt[:])
	w.preimage.Calldata = calldata
	w.preimage.Amount = WordFromUint(0)
	w.preimage.FeeAmount = WordFromUint(fee)
	w.circuit.UseScoped = 1
	fillCircuitPreimage(w.circuit, w.preimage)
	resignSpend(t, w, true)
	return w
}

func recoveryWitness(t *testing.T, guardianKeys bool) testWitness {
	t.Helper()
	w := buildWitness(t, false)
	c := w.circuit
	c.SenderPolicyPresent = 0
	c.PublicPath = 1
	c.IsUpdate = 1
	c.Recovery = 1
	c.UseScoped = 0
	c.SenderPolicyHashHi = 0
	c.SenderPolicyHashLo = 0
	c.RootHi = 0
	c.RootLo = 0
	hi, lo := Split(w.policyKey)
	c.PolicyKeyPublicHi = hi
	c.PolicyKeyPublicLo = lo
	c.PolicyHashPublicHi = 0
	c.PolicyHashPublicLo = 0
	var sender, sighash [32]byte
	sender[31] = 1
	sighash[31] = 2
	assignPublic(c, sender, sighash)
	base := 0
	if guardianKeys {
		base = 6
	}
	signRole(t, c, w.keys, base, sender, sighash, 2)
	w.sender = sender
	w.sighash = sighash
	return w
}

func encodeTestPolicy(pubs [][32]byte, verifier [32]byte, erc20 bool) []byte {
	policy := make([]byte, circuit.PolicyBytes)
	policy[circuit.OffVersion] = 3
	policy[circuit.OffKind] = 1
	policy[circuit.OffFullT] = 2
	policy[circuit.OffUpdateT] = 2
	policy[circuit.OffGuardT] = 2
	policy[circuit.OffScopedT] = 1
	policy[circuit.OffFullN] = 3
	policy[circuit.OffUpdateN] = 3
	policy[circuit.OffGuardN] = 3
	policy[circuit.OffScopedN] = 1
	for i := 0; i < 9; i++ {
		copy(policy[circuit.OffFullKeys+i*32:], pubs[i][:])
	}
	copy(policy[circuit.OffScopedKeys:], pubs[9][:])
	policy[circuit.OffScopeMode] = 0
	if erc20 {
		policy[circuit.OffScopeMode] = 1
	}
	policy[circuit.OffTargetCount] = 1
	policy[circuit.OffTargets+19] = 0xbe
	policy[circuit.OffPayee+19] = 0xbe
	cap := WordFromUint(100)
	copy(policy[circuit.OffValueCap:], cap[:])
	if erc20 {
		feeCap := WordFromUint(5)
		copy(policy[circuit.OffFeeCap:], feeCap[:])
		policy[circuit.OffSelector0] = 0xa9
		policy[circuit.OffSelector0+1] = 0x05
		policy[circuit.OffSelector0+2] = 0x9c
		policy[circuit.OffSelector0+3] = 0xbb
		policy[circuit.OffSelector1] = 0x09
		policy[circuit.OffSelector1+1] = 0x5e
		policy[circuit.OffSelector1+2] = 0xa7
		policy[circuit.OffSelector1+3] = 0xb3
	}
	expiry := hostU64(1_000_000)
	nonce := hostU64(8)
	copy(policy[circuit.OffMaxExpiry:], expiry)
	copy(policy[circuit.OffMaxNonce:], nonce)
	copy(policy[circuit.OffVerifier:], verifier[:])
	return policy
}

func hostU64(v uint64) []byte {
	return U64Bytes(v)
}

func blankCircuit(t *testing.T, secret, salt, policyKey [32]byte, policy []byte, sph, sender, sighash, verifier [32]byte) *circuit.Circuit {
	t.Helper()
	tree := NewTree()
	opening := tree.Open(policyKey)
	c := &circuit.Circuit{}
	Fill32(&c.Secret, secret)
	Fill32(&c.Salt, salt)
	Fill32(&c.PolicyKey, policyKey)
	Fill32(&c.Stored, [32]byte{})
	copy(c.Policy[:], U8s(policy))
	assignPublic(c, sender, sighash)
	root := rootBytes(opening.Root.Bytes())
	rh, rl := Split(root)
	c.RootHi = rh
	c.RootLo = rl
	sh, sl := Split(sph)
	c.SenderPolicyHashHi = sh
	c.SenderPolicyHashLo = sl
	vh, vl := Split(verifier)
	c.VerifierIDHi = vh
	c.VerifierIDLo = vl
	c.PolicyKeyPublicHi = 0
	c.PolicyKeyPublicLo = 0
	c.PolicyHashPublicHi = 0
	c.PolicyHashPublicLo = 0
	c.SenderPolicyPresent = 1
	c.PublicPath = 0
	c.IsUpdate = 0
	c.Recovery = 0
	c.UseScoped = 0

	dummyPub, dummySig, err := DummyMaterial(sender, sighash)
	if err != nil {
		t.Fatal(err)
	}
	counts := []int{int(policy[circuit.OffFullN]), int(policy[circuit.OffUpdateN]), int(policy[circuit.OffGuardN]), int(policy[circuit.OffScopedN])}
	bases := []int{circuit.OffFullKeys, circuit.OffUpdateKeys, circuit.OffGuardKeys, circuit.OffScopedKeys}
	for role := 0; role < circuit.RoleCount; role++ {
		for slot := 0; slot < circuit.MaxKeys; slot++ {
			idx := role*circuit.MaxKeys + slot
			if slot < counts[role] {
				off := bases[role] + slot*32
				if err := AssignPublicKey(&c.PolicyPub[idx], policy[off:off+32]); err != nil {
					t.Fatal(err)
				}
			} else {
				c.PolicyPub[idx] = dummyPub
			}
		}
	}
	for i := 0; i < circuit.MaxKeys; i++ {
		c.DummyPub[i] = dummyPub
		c.DummySig[i] = dummySig
		c.AuthSig[i] = dummySig
		c.AuthUsed[i] = 0
	}
	c.LeafIndex = opening.Index
	Fill32(&c.LeafKey, opening.Leaf.Key)
	Fill32(&c.LeafNext, opening.Leaf.Next)
	Fill32(&c.LeafValue, opening.Leaf.Value)
	for i := 0; i < circuit.TreeDepth; i++ {
		c.Siblings[i] = opening.Siblings[i]
	}
	return c
}

func fillCircuitPreimage(c *circuit.Circuit, pre SpendPreimage) {
	copy(c.ChainID[:], U8s(U64Bytes(pre.ChainID)))
	copy(c.Account[:], U8s(pre.Account[:]))
	copy(c.Recipient[:], U8s(pre.Recipient[:]))
	Fill32(&c.Amount, pre.Amount)
	padded := make([]byte, circuit.MaxCalldata)
	hash := Keccak(pre.Calldata)
	Fill32(&c.CalldataHash, hash)
	if c.UseScoped == 1 {
		copy(padded, pre.Calldata)
		c.CalldataLen = len(pre.Calldata)
	} else {
		c.CalldataLen = 0
	}
	copy(c.Calldata[:], U8s(padded))
	copy(c.Nonce[:], U8s(U64Bytes(pre.Nonce)))
	copy(c.FeeRecipient[:], U8s(pre.FeeRecipient[:]))
	Fill32(&c.FeeAmount, pre.FeeAmount)
	copy(c.Expiry[:], U8s(U64Bytes(pre.Expiry)))
}

func fillAmount(c *circuit.Circuit, amount, fee uint64) {
	Fill32(&c.Amount, WordFromUint(amount))
	Fill32(&c.FeeAmount, WordFromUint(fee))
}

func resignSpend(t *testing.T, w testWitness, scoped bool) {
	t.Helper()
	pre := preimageFromCircuit(w.circuit)
	sender := SenderCommitment(pre.ChainID, pre.Account)
	sighash := SpendSighash(pre)
	assignPublic(w.circuit, sender, sighash)
	dummyPub, dummySig, err := DummyMaterial(sender, sighash)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < circuit.MaxKeys; i++ {
		w.circuit.DummyPub[i] = dummyPub
		w.circuit.DummySig[i] = dummySig
	}
	used := 2
	if scoped {
		used = 1
	}
	signRole(t, w.circuit, w.keys, roleBase(scoped), sender, sighash, used)
	w.sender = sender
	w.sighash = sighash
}

func preimageFromCircuit(c *circuit.Circuit) SpendPreimage {
	var pre SpendPreimage
	pre.ChainID = be64(u8bytes(c.ChainID[:]))
	copy(pre.Account[:], u8bytes(c.Account[:]))
	copy(pre.Recipient[:], u8bytes(c.Recipient[:]))
	copy(pre.Amount[:], u8bytes(c.Amount[:]))
	n := 0
	switch v := c.CalldataLen.(type) {
	case int:
		n = v
	case int64:
		n = int(v)
	default:
		n = 0
	}
	pre.Calldata = append([]byte{}, u8bytes(c.Calldata[:n])...)
	pre.Nonce = be64(u8bytes(c.Nonce[:]))
	copy(pre.FeeRecipient[:], u8bytes(c.FeeRecipient[:]))
	copy(pre.FeeAmount[:], u8bytes(c.FeeAmount[:]))
	pre.Expiry = be64(u8bytes(c.Expiry[:]))
	return pre
}

func signRole(t *testing.T, c *circuit.Circuit, keys [][]byte, base int, sender, sighash [32]byte, used int) {
	t.Helper()
	dummyPub, dummySig, err := DummyMaterial(sender, sighash)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < circuit.MaxKeys; i++ {
		c.DummyPub[i] = dummyPub
		c.DummySig[i] = dummySig
		if i < used {
			sig := signRaw(t, keys[base+i], sender, sighash)
			if err := AssignSignature(&c.AuthSig[i], sig); err != nil {
				t.Fatal(err)
			}
			c.AuthUsed[i] = 1
		} else {
			c.AuthSig[i] = dummySig
			c.AuthUsed[i] = 0
		}
	}
}

func roleBase(scoped bool) int {
	if scoped {
		return 9
	}
	return 0
}

func genKeys(t *testing.T, n int) ([][]byte, [][32]byte) {
	t.Helper()
	keys := make([][]byte, 0, n)
	pubs := make([][32]byte, 0, n)
	for i := 0; i < n; i++ {
		priv, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, priv.Bytes())
		pubs = append(pubs, PublicKeyBytes(priv))
	}
	return keys, pubs
}

func assignPublic(c *circuit.Circuit, sender, sighash [32]byte) {
	sh, sl := Split(sender)
	hh, hl := Split(sighash)
	c.SenderCommitmentHi = sh
	c.SenderCommitmentLo = sl
	c.SighashHi = hh
	c.SighashLo = hl
}

func signRaw(t *testing.T, secret []byte, sender, sighash [32]byte) []byte {
	t.Helper()
	priv, err := parsePriv(secret)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(priv, sender, sighash)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func policyKeyBytes(c *circuit.Circuit, off int) []byte {
	return u8bytes(c.Policy[off : off+32])
}

func u8bytes(in []uints.U8) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b.Val.(uint8)
	}
	return out
}

func mixedOrderEncoding(t *testing.T, compressed []byte) []byte {
	t.Helper()
	var point twistededwards.PointAffine
	if _, err := point.SetBytes(compressed); err != nil {
		t.Fatal(err)
	}
	var torsion twistededwards.PointAffine
	torsion.X.SetZero()
	torsion.Y.SetOne()
	torsion.Y.Neg(&torsion.Y)
	point.Add(&point, &torsion)
	if point.IsInSubGroup() {
		t.Fatal("torsion shift stayed in the subgroup")
	}
	encoded := point.Bytes()
	return encoded[:]
}

func rebindSpend(t *testing.T, w testWitness) {
	t.Helper()
	policy := u8bytes(w.circuit.Policy[:])
	var secret [32]byte
	secret[0] = 0x11
	policyKey := PolicyHash(secret, policy)
	salt := Salt(secret, 0)
	sph := SenderPolicyHash(salt, policyKey)
	Fill32(&w.circuit.PolicyKey, policyKey)
	Fill32(&w.circuit.Salt, salt)
	opening := NewTree().Open(policyKey)
	w.circuit.LeafIndex = opening.Index
	Fill32(&w.circuit.LeafKey, opening.Leaf.Key)
	Fill32(&w.circuit.LeafNext, opening.Leaf.Next)
	Fill32(&w.circuit.LeafValue, opening.Leaf.Value)
	for i := 0; i < circuit.TreeDepth; i++ {
		w.circuit.Siblings[i] = opening.Siblings[i]
	}
	hi, lo := Split(sph)
	w.circuit.SenderPolicyHashHi = hi
	w.circuit.SenderPolicyHashLo = lo
	root := rootBytes(opening.Root.Bytes())
	rh, rl := Split(root)
	w.circuit.RootHi = rh
	w.circuit.RootLo = rl
	w.policyKey = policyKey
}

func rootBytes(in []byte) [32]byte {
	var out [32]byte
	copy(out[32-len(in):], in)
	return out
}

func be64(in []byte) uint64 {
	var v uint64
	for _, b := range in {
		v = (v << 8) | uint64(b)
	}
	return v
}

var _ = frontend.Variable(0)
