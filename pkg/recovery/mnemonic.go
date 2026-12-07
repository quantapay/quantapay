package recovery

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"pqpay/pkg/pqcrypto"
)

var (
	wordToIndex   map[string]int
	prefixToIndex map[string]int
)

func init() {
	wordToIndex = make(map[string]int, len(WordList))
	prefixToIndex = make(map[string]int, len(WordList))
	for i, w := range WordList {
		wordToIndex[w] = i
		prefixToIndex[w[:4]] = i
	}
}

// EncodeMnemonic encodes a 32-byte QuantaPay master seed into a deterministic
// 24-word English recovery phrase with an 8-bit SHA3-256 checksum (264 bits = 24 x 11).
func EncodeMnemonic(seed [32]byte) string {
	chk := pqcrypto.HashDomain("pqpay.mnemonic.v1", seed[:])[0]
	var data [33]byte
	copy(data[:32], seed[:])
	data[32] = chk

	words := make([]string, 24)
	for i := range 24 {
		bitOff := i * 11
		var idx int
		for b := range 11 {
			pos := bitOff + b
			byteIdx := pos / 8
			bitIdx := 7 - (pos % 8)
			idx = (idx << 1) | int((data[byteIdx]>>bitIdx)&1)
		}
		words[i] = WordList[idx]
	}
	return strings.Join(words, " ")
}

// DecodeMnemonic validates and decodes a 24-word QuantaPay recovery phrase back
// into the exact 32-byte master seed. Accepts full words or unambiguous 4-letter prefixes.
func DecodeMnemonic(phrase string) ([32]byte, error) {
	var seed [32]byte
	cleaned := strings.NewReplacer(",", " ", "\n", " ", "\t", " ", "\r", " ").Replace(strings.ToLower(phrase))
	tokens := strings.Fields(cleaned)
	if len(tokens) != 24 {
		return seed, fmt.Errorf("expected 24 recovery words, got %d", len(tokens))
	}

	var data [33]byte
	for i, tok := range tokens {
		idx, ok := wordToIndex[tok]
		if !ok && len(tok) == 4 {
			idx, ok = prefixToIndex[tok]
		}
		if !ok {
			return seed, fmt.Errorf("word #%d (%q) is not in the QuantaPay wordlist", i+1, tok)
		}
		bitOff := i * 11
		for b := range 11 {
			pos := bitOff + b
			byteIdx := pos / 8
			bitIdx := 7 - (pos % 8)
			if (idx>>(10-b))&1 == 1 {
				data[byteIdx] |= 1 << bitIdx
			}
		}
	}

	copy(seed[:], data[:32])
	wantChk := pqcrypto.HashDomain("pqpay.mnemonic.v1", seed[:])[0]
	if subtle.ConstantTimeByteEq(data[32], wantChk) != 1 {
		return [32]byte{}, errors.New("mnemonic checksum mismatch (check word order or spelling)")
	}
	return seed, nil
}
