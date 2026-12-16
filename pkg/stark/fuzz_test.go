package stark

import "testing"

func FuzzUnmarshalAndVerifySTARKProof(f *testing.F) {
	// Seed with valid binary header patterns, empty, truncated, and non-canonical field edges.
	f.Add([]byte{})
	f.Add([]byte("STK\x04"))
	f.Add([]byte("STK\x05"))
	f.Add([]byte("STK\x04\x00\x01\x00\x00\x1b\x00\x00\x00"))
	f.Add([]byte("STK\x05\x00\x01\x00\x00\x1b\x00\x00\x00"))
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00})

	pub := ShieldedPublicInputs{
		AnchorRoots:    []Digest{DigestFromBytes("fuzz.anchor")},
		Nullifiers:     []Digest{DigestFromBytes("fuzz.nf")},
		OutCommitments: []Digest{DigestFromBytes("fuzz.out")},
		TotalFee:       10_000,
	}
	air, err := NewShieldedAIR(pub)
	if err != nil {
		f.Fatalf("NewShieldedAIR: %v", err)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := UnmarshalProofBinary(raw)
		if err != nil {
			return
		}
		// Any fuzzed/malformed proof MUST NEVER panic and MUST NEVER verify against an unrelated statement!
		if err := Verify(air, p); err == nil {
			t.Fatalf("SECURITY FAILURE: fuzzed proof verified against fixed ShieldedAIR statement!")
		}
	})
}

func FuzzVerifyBlockAggProof(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("STK\x04"))
	f.Add([]byte("STK\x05"))
	f.Add([]byte("STK\x04\x00\x01\x00\x00\x15\x00\x00\x00"))
	f.Add([]byte("STK\x05\x00\x01\x00\x00\x15\x00\x00\x00"))

	pub := BlockAggPublicInputs{
		BlockHeight:   1,
		TxCount:       2,
		TotalFees:     20_000,
		ParentRoot:    DigestFromBytes("fuzz.ba.parent"),
		NewRoot:       DigestFromBytes("fuzz.ba.new"),
		BlockStmtRoot: DigestFromBytes("fuzz.ba.stmt"),
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if err := VerifyBlockAgg(pub, raw); err == nil {
			t.Fatalf("SECURITY FAILURE: fuzzed bytes verified as valid BlockAggAIR STARK!")
		}
	})
}
