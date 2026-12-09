package subscription

import (
	"testing"

	"pqpay/pkg/zkpool"
)

func FuzzSubscriptionStateOpValidation(f *testing.F) {
	f.Add(uint8(zkpool.StateOpSubCreate), []byte(`{"plan_name":"x"}`), uint64(10), uint64(500_000_000), false)
	f.Add(uint8(zkpool.StateOpSubPull), []byte(`{}`), uint64(10), uint64(0), true)
	f.Add(uint8(zkpool.StateOpSubTopUp), []byte(`{"add_atomic":1}`), uint64(10), uint64(500_000_000), false)
	f.Add(uint8(zkpool.StateOpSubCancel), []byte(`bad-json`), uint64(10), uint64(500_000_000), false)

	reg := New()
	f.Fuzz(func(t *testing.T, kind uint8, payload []byte, height uint64, twap uint64, stale bool) {
		opKind := zkpool.StateOpSubCreate + zkpool.StateOpKind(kind%4)
		op := zkpool.StateOp{
			Kind:    opKind,
			Payload: payload,
		}
		if err := op.ValidateBasic(); err != nil {
			return
		}
		// Arbitrary unauthenticated fuzzed payloads MUST NEVER panic and MUST NEVER pass ML-DSA-87 validation!
		if err := reg.ValidateStateOp(op, height, twap, stale); err == nil {
			t.Fatalf("SECURITY FAILURE: fuzzed unauthenticated subscription StateOp passed ML-DSA-87 verification!")
		}
	})
}
