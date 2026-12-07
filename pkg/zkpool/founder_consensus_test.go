package zkpool

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

func TestCanonicalFounderAddressParsesCleanly(t *testing.T) {
	addr, err := ParseZKAddress(CanonicalFounderAddress)
	if err != nil {
		t.Fatalf("ParseZKAddress(CanonicalFounderAddress) failed: %v", err)
	}
	if addr.Encode() != CanonicalFounderAddress {
		t.Fatalf("CanonicalFounderAddress round-trip mismatch")
	}
}

func TestConsensusEnforcesCanonicalFounderAndPreservesSpendPrivacy(t *testing.T) {
	pol := monetary.DevnetFullEconomicsPolicy()
	proposerID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	valWallet := NewZKWallet(proposerID)
	founderWallet, err := GenerateZKWallet()
	if err != nil {
		t.Fatal(err)
	}
	attackerWallet, err := GenerateZKWallet()
	if err != nil {
		t.Fatal(err)
	}
	bobWallet, err := GenerateZKWallet()
	if err != nil {
		t.Fatal(err)
	}

	// Honest verifier pool enforcing founderWallet as canonical Founder.
	honestPool := NewZKPool(pol, founderWallet.Address())

	// 1. Honest proposer builds a candidate block paying canonical Founder -> MUST PASS & BE SPENDABLE VIA STARK!
	honestBlk, err := honestPool.BuildCandidateBlock(proposerID, valWallet.Address(), nil, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlock honest failed: %v", err)
	}
	if err := honestPool.VerifyCandidateBlock(honestBlk); err != nil {
		t.Fatalf("VerifyCandidateBlock rejected honest founder block: %v", err)
	}
	if err := honestPool.ApplyReplicatedBlock(honestBlk); err != nil {
		t.Fatalf("ApplyReplicatedBlock rejected honest founder block: %v", err)
	}

	// Founder wallet must decrypt the deterministic-blinding note and privately spend it via Goldilocks zk-STARK!
	if n, err := founderWallet.Scan(honestPool); err != nil || n != 1 {
		t.Fatalf("founderWallet.Scan = (%d, %v), want (1, nil)", n, err)
	}
	if founderWallet.Balance() != honestBlk.FounderPay {
		t.Fatalf("founder balance = %d, want %d", founderWallet.Balance(), honestBlk.FounderPay)
	}
	spendTx, err := founderWallet.CreateZKPayment(honestPool, bobWallet.Address(), 1_000_000, 10_000, []byte("private-founder-spend"))
	if err != nil {
		t.Fatalf("Founder private zk-STARK spend failed: %v", err)
	}
	blk2, err := honestPool.ProduceBlock(proposerID, valWallet.Address(), []*ZKTransaction{spendTx})
	if err != nil {
		t.Fatalf("ProduceBlock with founder spend failed: %v", err)
	}
	if len(blk2.Txs) != 1 {
		t.Fatalf("expected 1 accepted founder zk-STARK tx, got %d", len(blk2.Txs))
	}

	// 2. ATTACK A: Malicious proposer tries to divert the 20% Founder Stream to attackerWallet!
	rogueSynced, err := RestoreFromSnapshot(pol, attackerWallet.Address(), honestPool.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	divertedBlk, err := rogueSynced.BuildCandidateBlock(proposerID, valWallet.Address(), nil, 0)
	if err != nil {
		t.Fatalf("rogue BuildCandidateBlock: %v", err)
	}
	if err := honestPool.VerifyCandidateBlock(divertedBlk); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifyCandidateBlock accepted diverted Founder output!")
	}
	if err := honestPool.ApplyReplicatedBlock(divertedBlk); err == nil {
		t.Fatalf("SECURITY FAILURE: ApplyReplicatedBlock accepted diverted Founder output!")
	}

	// 3. ATTACK B: Malicious proposer tries to SKIP paying the Founder (FounderPay=0, FounderOutput=nil)!
	skipPool, err := RestoreFromSnapshot(pol, nil, honestPool.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	skippedBlk, err := skipPool.BuildCandidateBlock(proposerID, valWallet.Address(), nil, 0)
	if err != nil {
		t.Fatalf("skip BuildCandidateBlock: %v", err)
	}
	if err := honestPool.VerifyCandidateBlock(skippedBlk); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifyCandidateBlock accepted skipped Founder output!")
	}
	if err := honestPool.ApplyReplicatedBlock(skippedBlk); err == nil {
		t.Fatalf("SECURITY FAILURE: ApplyReplicatedBlock accepted skipped Founder output!")
	}
}
