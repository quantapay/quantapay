package stark

import (
	"encoding/json"
	"testing"
)

// TestVerifyV6RejectsNilFRIWithoutPanic guards against P3-01 (JSON-decoded Proof with "fri": null).
func TestVerifyV6RejectsNilFRIWithoutPanic(t *testing.T) {
	pub := ShieldedPublicInputs{
		AnchorRoots:    []Digest{DigestFromBytes("p301.anchor")},
		Nullifiers:     []Digest{DigestFromBytes("p301.nf")},
		OutCommitments: []Digest{DigestFromBytes("p301.out")},
		TotalFee:       10_000,
	}
	air, err := NewShieldedAIR(pub)
	if err != nil {
		t.Fatalf("NewShieldedAIR: %v", err)
	}
	width := air.TraceWidth()
	height := air.TraceHeight()
	p := Proof{
		Version:     6,
		TraceWidth:  width,
		TraceHeight: height,
		OodCurr4:    make([]Ext4Elem, width),
		OodNext4:    make([]Ext4Elem, width),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded Proof
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.FRI != nil {
		t.Fatal("expected nil FRI after JSON round-trip")
	}
	if err := verifyV6(air, &decoded); err == nil {
		t.Fatal("expected error for nil FRI proof")
	}
}
