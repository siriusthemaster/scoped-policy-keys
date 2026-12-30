package circuit

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/math/uints"
)

// bindSpendPreimage recomputes the sender commitment and the spend sighash
// from the private preimage. The check is enforced only on a spend. An update
// keeps the draft update sighash as a public input supplied by the store.
// A full-key spend takes the calldata hash directly, so the call can be any
// length. A scoped spend opens the calldata and hashes that opening.
func (c *Circuit) bindSpendPreimage(api frontend.API, bapi *uints.Bytes, isSpend, scopedSpend frontend.Variable) error {
	api.ToBinary(c.CalldataLen, 8)
	api.AssertIsEqual(api.Mul(scopedSpend, cmp.IsLess(api, MaxCalldata, c.CalldataLen)), 0)

	senderHash, err := keccak(api, concat(c.ChainID[:], c.Account[:]))
	if err != nil {
		return err
	}
	senderHi, senderLo := limbsOf(api, bapi, senderHash)
	api.AssertIsEqual(api.Mul(isSpend, api.Sub(c.SenderCommitmentHi, senderHi)), 0)
	api.AssertIsEqual(api.Mul(isSpend, api.Sub(c.SenderCommitmentLo, senderLo)), 0)

	openedHash, err := keccakPrefix(api, c.Calldata[:], c.CalldataLen)
	if err != nil {
		return err
	}
	calldataHash := make([]uints.U8, 32)
	for i := 0; i < 32; i++ {
		calldataHash[i] = bapi.Select(scopedSpend, openedHash[i], c.CalldataHash[i])
	}

	domain := make([]uints.U8, 32)
	for i := 0; i < 32; i++ {
		var b byte
		if i < len(SpendDomain) {
			b = SpendDomain[i]
		}
		domain[i] = uints.NewU8(b)
	}

	preimage := make([]uints.U8, 0, 212)
	preimage = append(preimage, domain...)
	preimage = append(preimage, c.ChainID[:]...)
	preimage = append(preimage, c.Account[:]...)
	preimage = append(preimage, c.Recipient[:]...)
	preimage = append(preimage, c.Amount[:]...)
	preimage = append(preimage, calldataHash...)
	preimage = append(preimage, c.Nonce[:]...)
	preimage = append(preimage, c.FeeRecipient[:]...)
	preimage = append(preimage, c.FeeAmount[:]...)
	preimage = append(preimage, c.Expiry[:]...)
	sighash, err := keccak(api, preimage)
	if err != nil {
		return err
	}
	sighashHi, sighashLo := limbsOf(api, bapi, sighash)
	api.AssertIsEqual(api.Mul(isSpend, api.Sub(c.SighashHi, sighashHi)), 0)
	api.AssertIsEqual(api.Mul(isSpend, api.Sub(c.SighashLo, sighashLo)), 0)
	return nil
}

// enforceScope checks a scoped spend against the private scope in the policy.
// Native spends compare recipient amount plus relayer fee with the value cap.
// ERC-20 transfer and approve spends compare the calldata amount with the
// token cap, require a zero native amount, one token target, and compare the
// native relayer fee with a separate fee cap. A scoped spend is also limited
// by a latest expiry and a maximum account nonce.
func (c *Circuit) enforceScope(api frontend.API, bapi *uints.Bytes, enforce frontend.Variable) {
	mode := bapi.Value(c.Policy[OffScopeMode])
	api.AssertIsBoolean(mode)
	targetCount := bapi.Value(c.Policy[OffTargetCount])
	api.ToBinary(targetCount, 8)
	api.AssertIsEqual(api.Mul(enforce, api.IsZero(targetCount)), 0)
	api.AssertIsEqual(api.Mul(enforce, cmp.IsLess(api, MaxTargets, targetCount)), 0)

	var targetHit frontend.Variable = 0
	for i := 0; i < MaxTargets; i++ {
		live := cmp.IsLess(api, i, targetCount)
		off := OffTargets + i*20
		eq := bytesEqual(api, bapi, c.Recipient[:], c.Policy[off:off+20])
		targetHit = api.Add(targetHit, api.Mul(live, eq))
		unused := api.Mul(enforce, api.Sub(1, live))
		api.AssertIsEqual(api.Mul(unused, api.Sub(1, isZero(api, bapi, c.Policy[off:off+20]))), 0)
	}
	api.AssertIsEqual(api.Mul(enforce, api.Sub(targetHit, 1)), 0)

	capHi, capLo := limbsOf(api, bapi, c.Policy[OffValueCap:OffValueCap+32])
	feeCapHi, feeCapLo := limbsOf(api, bapi, c.Policy[OffFeeCap:OffFeeCap+32])
	feeHi, feeLo := limbsOf(api, bapi, c.FeeAmount[:])
	amtHi, amtLo := limbsOf(api, bapi, c.Amount[:])

	native := api.Mul(enforce, api.Sub(1, mode))
	token := api.Mul(enforce, mode)

	nonce := u64Of(api, bapi, c.Nonce[:])
	maxNonce := u64Of(api, bapi, c.Policy[OffMaxNonce:OffMaxNonce+8])
	expiry := u64Of(api, bapi, c.Expiry[:])
	maxExpiry := u64Of(api, bapi, c.Policy[OffMaxExpiry:OffMaxExpiry+8])
	// Account nonce starts at 0 and rises on every successful spend.
	// Allowing nonce <= maxNonce lets a fresh account make maxNonce+1 scoped spends.
	api.AssertIsEqual(api.Mul(enforce, cmp.IsLess(api, maxNonce, nonce)), 0)
	api.AssertIsEqual(api.Mul(enforce, cmp.IsLess(api, maxExpiry, expiry)), 0)

	// Native scope: empty calldata, zero fee-cap field, and amount plus fee
	// stays within the value cap. Fee and amount use the same unit.
	api.AssertIsEqual(api.Mul(native, c.CalldataLen), 0)
	sumHi, sumLo, overflow := add256(api, amtHi, amtLo, feeHi, feeLo)
	api.AssertIsEqual(api.Mul(native, overflow), 0)
	api.AssertIsEqual(api.Mul(native, api.Sub(1, leq256(api, sumHi, sumLo, capHi, capLo))), 0)
	api.AssertIsEqual(api.Mul(native, api.Sub(1, isZero(api, bapi, c.Policy[OffSelector0:OffSelector0+4]))), 0)
	api.AssertIsEqual(api.Mul(native, api.Sub(1, isZero(api, bapi, c.Policy[OffSelector1:OffSelector1+4]))), 0)
	api.AssertIsEqual(api.Mul(native, api.Sub(1, isZero(api, bapi, c.Policy[OffFeeCap:OffFeeCap+32]))), 0)

	// ERC-20 scope: one token, transfer or approve only, decoded amount within
	// the token cap, zero native value, and fee within the native fee cap.
	api.AssertIsEqual(api.Mul(token, api.Sub(targetCount, 1)), 0)
	api.AssertIsEqual(api.Mul(token, api.Sub(c.CalldataLen, MaxCalldata)), 0)
	api.AssertIsEqual(api.Mul(token, api.Sub(1, isZero(api, bapi, c.Amount[:]))), 0)
	api.AssertIsEqual(api.Mul(token, api.Sub(1, leq256(api, feeHi, feeLo, feeCapHi, feeCapLo))), 0)

	callTransfer := selectorEq(api, bapi, c.Calldata[0:4], TransferSelector)
	callApprove := selectorEq(api, bapi, c.Calldata[0:4], ApproveSelector)
	api.AssertIsEqual(api.Mul(token, api.Sub(1, api.Or(callTransfer, callApprove))), 0)

	polTransfer := selectorEq(api, bapi, c.Policy[OffSelector0:OffSelector0+4], TransferSelector)
	polApprove := selectorEq(api, bapi, c.Policy[OffSelector0:OffSelector0+4], ApproveSelector)
	api.AssertIsEqual(api.Mul(token, api.Sub(1, api.Or(polTransfer, polApprove))), 0)
	sel1Zero := isZero(api, bapi, c.Policy[OffSelector1:OffSelector1+4])
	sel1Transfer := selectorEq(api, bapi, c.Policy[OffSelector1:OffSelector1+4], TransferSelector)
	sel1Approve := selectorEq(api, bapi, c.Policy[OffSelector1:OffSelector1+4], ApproveSelector)
	api.AssertIsEqual(api.Mul(token, api.Sub(1, api.Or(sel1Zero, api.Or(sel1Transfer, sel1Approve)))), 0)
	api.AssertIsEqual(api.Mul(token, api.Mul(api.Sub(1, sel1Zero), bytesEqual(api, bapi, c.Policy[OffSelector0:OffSelector0+4], c.Policy[OffSelector1:OffSelector1+4]))), 0)

	selMatch0 := bytesEqual(api, bapi, c.Calldata[0:4], c.Policy[OffSelector0:OffSelector0+4])
	selMatch1 := api.Mul(api.Sub(1, sel1Zero), bytesEqual(api, bapi, c.Calldata[0:4], c.Policy[OffSelector1:OffSelector1+4]))
	api.AssertIsEqual(api.Mul(token, api.Sub(1, api.Or(selMatch0, selMatch1))), 0)

	for i := 4; i < 16; i++ {
		api.AssertIsEqual(api.Mul(token, bapi.Value(c.Calldata[i])), 0)
	}
	api.AssertIsEqual(api.Mul(token, api.Sub(1, bytesEqual(api, bapi, c.Calldata[16:36], c.Policy[OffPayee:OffPayee+20]))), 0)

	tokHi, tokLo := limbsOf(api, bapi, c.Calldata[36:68])
	api.AssertIsEqual(api.Mul(token, api.Sub(1, leq256(api, tokHi, tokLo, capHi, capLo))), 0)
}

func selectorEq(api frontend.API, bapi *uints.Bytes, got []uints.U8, want []byte) frontend.Variable {
	same := frontend.Variable(1)
	for i := 0; i < 4; i++ {
		eq := api.IsZero(api.Sub(bapi.Value(got[i]), want[i]))
		same = api.Mul(same, eq)
	}
	return same
}

func u64Of(api frontend.API, bapi *uints.Bytes, in []uints.U8) frontend.Variable {
	var v frontend.Variable = 0
	for i := 0; i < 8; i++ {
		v = api.Add(api.Mul(v, 256), bapi.Value(in[i]))
	}
	return v
}

func keccakPrefix(api frontend.API, in []uints.U8, length frontend.Variable) ([]uints.U8, error) {
	h, err := sha3.NewLegacyKeccak256(api)
	if err != nil {
		return nil, err
	}
	h.Write(in)
	return h.FixedLengthSum(length), nil
}

func leq256(api frontend.API, aHi, aLo, bHi, bLo frontend.Variable) frontend.Variable {
	return api.Or(lessThan(api, aHi, aLo, bHi, bLo), api.And(api.IsZero(api.Sub(aHi, bHi)), api.IsZero(api.Sub(aLo, bLo))))
}

func add256(api frontend.API, aHi, aLo, bHi, bLo frontend.Variable) (frontend.Variable, frontend.Variable, frontend.Variable) {
	loSum := api.Add(aLo, bLo)
	loBits := api.ToBinary(loSum, 129)
	var lo frontend.Variable = 0
	for i := 0; i < 128; i++ {
		lo = api.Add(lo, api.Mul(loBits[i], new(big.Int).Lsh(big.NewInt(1), uint(i))))
	}
	hiSum := api.Add(api.Add(aHi, bHi), loBits[128])
	hiBits := api.ToBinary(hiSum, 129)
	var hi frontend.Variable = 0
	for i := 0; i < 128; i++ {
		hi = api.Add(hi, api.Mul(hiBits[i], new(big.Int).Lsh(big.NewInt(1), uint(i))))
	}
	return hi, lo, hiBits[128]
}
