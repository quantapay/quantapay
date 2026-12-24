package swap

import (
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestSwapRejectsRefundAndPunishHeightOverflow verifies R4-P5-1.
func TestSwapRejectsRefundAndPunishHeightOverflow(t *testing.T) {
	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	_, hashLock, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}

	// 1. ValidateDirectedTimelocks must reject huge RefundBlocks even when CounterpartyTimeoutSec == 0.
	if err := ValidateDirectedTimelocks(&CreateSwapRequest{
		RefundBlocks: ^uint64(0) - 5,
	}, 3, false); err == nil {
		t.Fatal("HIGH (R4-P5-1): expected ValidateDirectedTimelocks to reject overflow RefundBlocks")
	}
	// 2. ValidateDirectedTimelocks must reject huge PunishBlocks.
	if err := ValidateDirectedTimelocks(&CreateSwapRequest{
		RefundBlocks: 10,
		PunishBlocks: ^uint64(0),
	}, 3, false); err == nil {
		t.Fatal("HIGH (R4-P5-1): expected ValidateDirectedTimelocks to reject overflow PunishBlocks")
	}
	// 3. Create must reject height + RefundBlocks overflow.
	reg := NewRegistry()
	req, err := SignCreateSwap(alice, &CreateSwapRequest{
		Direction:        "QTP_TO_EVM",
		RecipientPKHash:  bob.SpendPKHash,
		RecipientAddress: zkpool.NewZKWallet(bob).Address().Encode(),
		QTPAmountAtomic:  1_000_000,
		HashLock:         hashLock,
		EVMChain:         "Base",
		EVMToken:         "USDC",
		EVMAmount:        "1.00",
		RefundBlocks:     100,
		Nonce:            1,
	})
	if err != nil {
		t.Fatalf("SignCreateSwap: %v", err)
	}
	if _, err := reg.Create(req, ^uint64(0)-10); err == nil {
		t.Fatal("HIGH (R4-P5-1): expected Create to reject refund_height overflow")
	}
	// 4. Create must reject RefundBlocks > MaxRefundBlocks.
	reqHuge, err := SignCreateSwap(alice, &CreateSwapRequest{
		Direction:        "QTP_TO_EVM",
		RecipientPKHash:  bob.SpendPKHash,
		RecipientAddress: zkpool.NewZKWallet(bob).Address().Encode(),
		QTPAmountAtomic:  1_000_000,
		HashLock:         hashLock,
		EVMChain:         "Base",
		EVMToken:         "USDC",
		EVMAmount:        "1.00",
		RefundBlocks:     MaxRefundBlocks + 1,
		Nonce:            2,
	})
	if err != nil {
		t.Fatalf("SignCreateSwap huge: %v", err)
	}
	if _, err := reg.Create(reqHuge, 100); err == nil {
		t.Fatal("HIGH (R4-P5-1): expected Create to reject RefundBlocks > MaxRefundBlocks")
	}
}
