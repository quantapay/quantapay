package swap

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

func TestHashLockToGoldilocksDigestBijectiveAndDeterministic(t *testing.T) {
	var hl [32]byte
	for i := range hl {
		hl[i] = byte(i*17 + 3)
	}
	d1 := zkpool.HashLockToGoldilocksDigest(hl)
	d2 := zkpool.HashLockToGoldilocksDigest(hl)
	if d1 != d2 {
		t.Fatalf("HashLockToGoldilocksDigest not deterministic: %s vs %s", d1.Hex(), d2.Hex())
	}
	for i, el := range d1 {
		if uint64(el) >= stark.ModP {
			t.Fatalf("digest element %d out of Goldilocks field: %d", i, el)
		}
	}
	// Flipping 1 bit in the 256-bit hashLock MUST change the Poseidon digest (zero modular reduction collisions).
	hlFlip := hl
	hlFlip[31] ^= 0x01
	d3 := zkpool.HashLockToGoldilocksDigest(hlFlip)
	if d3 == d1 {
		t.Fatalf("collision detected after 1-bit flip in hashLock")
	}
	// Even flipping the MSBs of any 32-bit word (< 2^32 << ModP) must stay collision-free.
	hlMSB := hl
	hlMSB[0] ^= 0x80
	if d4 := zkpool.HashLockToGoldilocksDigest(hlMSB); d4 == d1 {
		t.Fatalf("collision detected after MSB flip in word 0")
	}
}

func TestValidateDirectedTimelocks(t *testing.T) {
	rec, _ := pqcrypto.GenerateIdentity()
	_, hl, _ := GenerateSecret()
	base := &CreateSwapRequest{
		Direction:       "QTP_TO_EVM",
		RecipientPKHash: rec.SpendPKHash,
		QTPAmountAtomic: 10 * monetary.AtomicUnitsPerCoin,
		HashLock:        hl,
		RefundBlocks:    MinStrictRefundBlocks, // 400 blocks = 1200s = 20m at 3s
	}

	// Mainnet (strict=true) rejects < 400 blocks or CounterpartyTimeoutSec == 0.
	if err := ValidateDirectedTimelocks(base, 3, true); err == nil {
		t.Fatal("expected strict validation to reject CounterpartyTimeoutSec == 0")
	}
	short := *base
	short.RefundBlocks = 100
	short.CounterpartyTimeoutSec = 3600
	short.SwapRole = RoleResponderSecond
	if err := ValidateDirectedTimelocks(&short, 3, true); err == nil {
		t.Fatal("expected strict validation to reject RefundBlocks < 400")
	}

	// Inverted INITIATOR_FIRST (QTP 1200s < ETH 3600s) MUST be rejected on both strict & non-strict.
	invertedFirst := *base
	invertedFirst.CounterpartyTimeoutSec = 3600
	invertedFirst.SwapRole = RoleInitiatorFirst
	if err := ValidateDirectedTimelocks(&invertedFirst, 3, true); err == nil {
		t.Fatal("expected INITIATOR_FIRST with QTP < counterparty+1800s to be rejected")
	}
	if err := ValidateDirectedTimelocks(&invertedFirst, 3, false); err == nil {
		t.Fatal("expected non-strict mode to also reject inverted directed INITIATOR_FIRST timelocks")
	}

	// Valid RESPONDER_SECOND: ETH maker locked 3600s, QTP responder locks 1200s (gap = 2400s >= 1800s).
	validSecond := *base
	validSecond.CounterpartyTimeoutSec = 3600
	validSecond.SwapRole = RoleResponderSecond
	if err := ValidateDirectedTimelocks(&validSecond, 3, true); err != nil {
		t.Fatalf("expected valid RESPONDER_SECOND timelock to pass: %v", err)
	}

	// Insufficient gap in RESPONDER_SECOND (ETH 2000s vs QTP 1200s -> gap 800s < 1800s) MUST fail.
	tightSecond := *base
	tightSecond.CounterpartyTimeoutSec = 2000
	tightSecond.SwapRole = RoleResponderSecond
	if err := ValidateDirectedTimelocks(&tightSecond, 3, true); err == nil {
		t.Fatal("expected insufficient directed gap (800s < 1800s) in RESPONDER_SECOND to be rejected")
	}
}
