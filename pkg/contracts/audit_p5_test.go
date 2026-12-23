package contracts

import (
	"testing"

	"pqpay/pkg/pqcrypto"
)

// TestOpCheckSigMLDSARejectsOverflowIndex verifies P5-03 (uint64 -> int 32-bit truncation).
func TestOpCheckSigMLDSARejectsOverflowIndex(t *testing.T) {
	var pk pqcrypto.Hash
	prog := NewBuilder().
		PushU64(1 << 32).
		PushBytes(pk[:]).
		Op(OpCheckSigMLDSA).
		Program()
	res, _ := Execute(prog, &Witness{}, EvalContext{BlockHeight: 1})
	if res.Passed {
		t.Fatal("expected OpCheckSigMLDSA with overflow index 1<<32 to return false")
	}
}
