package swap

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestCrossChainSHA256HTLCAtomicSwapClaimAndRefund(t *testing.T) {
	alice, _ := pqcrypto.GenerateIdentity() // QTP seller -> wants USDC on Base
	bob, _ := pqcrypto.GenerateIdentity()   // USDC market maker -> wants QTP
	eve, _ := pqcrypto.GenerateIdentity()

	preimage, hashLock, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	// Verify byte-for-byte parity with standard NIST SHA-256 (identical to Solidity sha256()).
	if want := sha256.Sum256(preimage[:]); pqcrypto.Hash(want) != hashLock {
		t.Fatalf("hashLock does not match standard NIST SHA-256")
	}

	reg := NewRegistry()

	// 1. Alice locks 50 QTP for 25.00 USDC on Base with 10-block refund timelock.
	createReq, err := SignCreateSwap(alice, &CreateSwapRequest{
		Direction:        "QTP_TO_EVM",
		RecipientPKHash:  bob.SpendPKHash,
		RecipientAddress: zkpool.NewZKWallet(bob).Address().Encode(),
		QTPAmountAtomic:  50 * monetary.AtomicUnitsPerCoin,
		HashLock:         hashLock,
		EVMChain:         "Base",
		EVMToken:         "USDC",
		EVMAmount:        "25.00",
		EVMTokenContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
		RefundBlocks:     10,
		Nonce:            1,
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := reg.Create(createReq, 100)
	if err != nil {
		t.Fatalf("Create swap failed: %v", err)
	}
	if s.Status != StatusLocked || s.RefundHeight != 110 || s.PredicateHash.IsZero() {
		t.Fatalf("unexpected swap state: %+v", s)
	}

	// 2. Wrong preimage MUST fail contracts VM OpSHA256 check!
	badPreimage := preimage
	badPreimage[0] ^= 0xff
	badClaim, _ := SignClaimSwap(bob, s.ID, badPreimage[:])
	if _, err := reg.Claim(badClaim, 102); err == nil {
		t.Fatalf("expected wrong preimage claim to fail")
	}

	// 3. Stranger Eve with correct preimage MUST fail ML-DSA-87 recipient check!
	eveClaim, _ := SignClaimSwap(eve, s.ID, preimage[:])
	if _, err := reg.Claim(eveClaim, 102); err == nil {
		t.Fatalf("expected unauthorized claimant Eve to fail")
	}

	// 4. Premature refund before block #110 MUST fail!
	earlyRefund, _ := SignRefundSwap(alice, s.ID, s.RefundHeight)
	if _, err := reg.Refund(earlyRefund, 109); err == nil {
		t.Fatalf("expected premature refund at #109 to fail")
	}

	// 5. Bob claims with real preimage -> VM passes & reveals exact 0x preimage for Alice to claim USDC on Base!
	goodClaim, _ := SignClaimSwap(bob, s.ID, preimage[:])
	claimed, err := reg.Claim(goodClaim, 103)
	if err != nil {
		t.Fatalf("Bob Claim failed: %v", err)
	}
	if claimed.Status != StatusClaimed || claimed.VMGasUsed == 0 {
		t.Fatalf("unexpected claimed state: %+v", claimed)
	}
	wantHex := "0x" + hex.EncodeToString(preimage[:])
	if !strings.EqualFold(claimed.RevealedPreimage, wantHex) {
		t.Fatalf("revealed preimage=%s, want %s", claimed.RevealedPreimage, wantHex)
	}

	// 6. Test expired swap refund branch (if counterparty ghosts, initiator reclaims at RefundHeight!).
	_, hashLock2, _ := GenerateSecret()
	createReq2, _ := SignCreateSwap(alice, &CreateSwapRequest{
		Direction:       "QTP_TO_EVM",
		RecipientPKHash: bob.SpendPKHash,
		QTPAmountAtomic: 20 * monetary.AtomicUnitsPerCoin,
		HashLock:        hashLock2,
		EVMChain:        "Arbitrum",
		EVMToken:        "USDT",
		EVMAmount:       "10.00",
		RefundBlocks:    5,
		Nonce:           2,
	})
	s2, err := reg.Create(createReq2, 200)
	if err != nil {
		t.Fatal(err)
	}
	refReq, _ := SignRefundSwap(alice, s2.ID, s2.RefundHeight)
	refunded, err := reg.Refund(refReq, 205)
	if err != nil {
		t.Fatalf("Refund at #205 failed: %v", err)
	}
	if refunded.Status != StatusRefunded {
		t.Fatalf("expected REFUNDED, got %s", refunded.Status)
	}

	// 7. Snapshot & Restore round-trip.
	restored := Restore(reg.Snapshot())
	if len(restored.List()) != 2 {
		t.Fatalf("expected 2 restored swaps, got %d", len(restored.List()))
	}
}
