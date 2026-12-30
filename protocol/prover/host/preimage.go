package host

import (
	"encoding/binary"
	"fmt"
)

// SpendPreimage is the private opening of a spend sighash.
type SpendPreimage struct {
	ChainID      uint64
	Account      [20]byte
	Recipient    [20]byte
	Amount       [32]byte
	Calldata     []byte
	Nonce        uint64
	FeeRecipient [20]byte
	FeeAmount    [32]byte
	Expiry       uint64
}

func u64be(v uint64) []byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], v)
	return out[:]
}

// SenderCommitment matches the account encoding keccak256(chainid || account).
func SenderCommitment(chainID uint64, account [20]byte) [32]byte {
	return Keccak(u64be(chainID), account[:])
}

// SpendSighash matches Encoding.spendSighash.
func SpendSighash(p SpendPreimage) [32]byte {
	calldataHash := Keccak(p.Calldata)
	domain := make([]byte, 32)
	copy(domain, []byte("PPK_SPEND_V2"))
	return Keccak(
		domain,
		u64be(p.ChainID),
		p.Account[:],
		p.Recipient[:],
		p.Amount[:],
		calldataHash[:],
		u64be(p.Nonce),
		p.FeeRecipient[:],
		p.FeeAmount[:],
		u64be(p.Expiry),
	)
}

// ParseAddress reads a 20-byte address.
func ParseAddress(s string) ([20]byte, error) {
	raw, err := ParseHex(s)
	if err != nil {
		return [20]byte{}, err
	}
	if len(raw) != 20 {
		return [20]byte{}, fmt.Errorf("expected 20 bytes, got %d", len(raw))
	}
	var out [20]byte
	copy(out[:], raw)
	return out, nil
}

// WordFromUint encodes v as a 32-byte big-endian word.
func WordFromUint(v uint64) [32]byte {
	var out [32]byte
	binary.BigEndian.PutUint64(out[24:], v)
	return out
}

// U64Bytes encodes v as 8 big-endian bytes.
func U64Bytes(v uint64) []byte {
	return u64be(v)
}
