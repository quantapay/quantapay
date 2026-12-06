package ledger_test

import (
	"testing"

	"pqpay/pkg/contracts"
	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/wallet"
)

func TestGenesisTenPercentPreAllocationAndVesting(t *testing.T) {
	founder, _ := wallet.Generate()
	validator, _ := pqcrypto.GenerateIdentity()

	// 10% of 21,000,000 PQP = 2,100,000 PQP locked until height 3 via Timelock Predicate!
	policy := monetary.DevnetPolicy()
	founderAlloc := policy.MaxSupply / 10
	vestingProg := contracts.NewTimelockPredicate(founder.Identity().SpendPKHash, 3)

	l, err := ledger.NewWithGenesis(policy, nil, []ledger.GenesisAllocation{
		{
			Recipient:     founder.Address(),
			Amount:        founderAlloc,
			PredicateHash: vestingProg.Hash(),
			Memo:          []byte("10% founder genesis vesting"),
		},
	})
	if err != nil {
		t.Fatalf("NewWithGenesis: %v", err)
	}
	if l.TotalMinted() != founderAlloc {
		t.Fatalf("expected Genesis TotalMinted=%d, got %d", founderAlloc, l.TotalMinted())
	}

	if _, err := founder.Scan(l); err != nil {
		t.Fatalf("founder Scan: %v", err)
	}
	cNotes := founder.ContractNotes()
	if len(cNotes) != 1 || cNotes[0].Value != founderAlloc {
		t.Fatalf("founder did not discover vested genesis note: %+v", cNotes)
	}

	// Attempt to unlock vested genesis coins at height 1 (before unlock height 3) -> MUST FAIL!
	earlyTx, err := wallet.SpendContractNote(l, cNotes[0], vestingProg, founder.Address(), 1_000, pqcrypto.Hash{}, []byte("early"), nil, []*pqcrypto.Identity{founder.Identity()})
	if err != nil {
		t.Fatalf("SpendContractNote early: %v", err)
	}
	if err := l.VerifyTransaction(earlyTx); err == nil {
		t.Fatalf("expected timelocked founder vesting note to reject spend before height 3")
	}

	// Advance chain to height 2 so upcoming block is height 3.
	for h := 0; h < 2; h++ {
		b, err := l.BuildCandidateBlock(validator, validator.PublicAddress(), nil)
		if err != nil {
			t.Fatalf("BuildCandidateBlock %d: %v", h+1, err)
		}
		if _, err := l.ApplyBlock(b); err != nil {
			t.Fatalf("ApplyBlock %d: %v", h+1, err)
		}
	}

	// At next height 3, vested founder allocation unlocks cleanly!
	unlockTx, err := wallet.SpendContractNote(l, cNotes[0], vestingProg, founder.Address(), 1_000, pqcrypto.Hash{}, []byte("vested-unlock"), nil, []*pqcrypto.Identity{founder.Identity()})
	if err != nil {
		t.Fatalf("SpendContractNote unlock: %v", err)
	}
	b3, err := l.BuildCandidateBlock(validator, validator.PublicAddress(), []*ledger.Transaction{unlockTx})
	if err != nil {
		t.Fatalf("BuildCandidateBlock 3: %v", err)
	}
	if len(b3.Txs) != 1 {
		t.Fatalf("expected unlockTx included in block 3")
	}
	if _, err := l.ApplyBlock(b3); err != nil {
		t.Fatalf("ApplyBlock 3: %v", err)
	}
	_, _ = founder.Scan(l)
	if founder.Balance() != founderAlloc-1_000 {
		t.Fatalf("unexpected founder unlocked balance: got %d, want %d", founder.Balance(), founderAlloc-1_000)
	}
}

func TestConfidentialAssetCapEscrowAndHTLCAtomicSwap(t *testing.T) {
	buyer, _ := wallet.Generate()
	seller, _ := wallet.Generate()
	arbiter, _ := wallet.Generate()
	validator, _ := pqcrypto.GenerateIdentity()

	l := ledger.New(monetary.DevnetPolicy(), nil)
	// Fund buyer and seller with native PQP.
	b1, _ := l.BuildCandidateBlock(validator, buyer.Address(), nil)
	_, _ = l.ApplyBlock(b1)
	b2, _ := l.BuildCandidateBlock(validator, seller.Address(), nil)
	_, _ = l.ApplyBlock(b2)
	_, _ = buyer.Scan(l)
	_, _ = seller.Scan(l)

	// 1. Seller mints a hard-capped private stablecoin "pUSD" (cap = 1,000,000 units).
	var salt [16]byte
	copy(salt[:], "pusd-v1-salt-001")
	mintTx, pusdID, err := seller.MintConfidentialAsset(l, "pUSD", salt, 1_000_000, 1_000_000, seller.Address(), 1_000, []byte("mint pUSD"))
	if err != nil {
		t.Fatalf("MintConfidentialAsset: %v", err)
	}
	b3, _ := l.BuildCandidateBlock(validator, validator.PublicAddress(), []*ledger.Transaction{mintTx})
	if len(b3.Txs) != 1 {
		t.Fatalf("mintTx not included in block 3")
	}
	if _, err := l.ApplyBlock(b3); err != nil {
		t.Fatalf("ApplyBlock 3: %v", err)
	}
	_, _ = seller.Scan(l)
	if seller.AssetBalance(pusdID) != 1_000_000 {
		t.Fatalf("want 1,000,000 pUSD, got %d", seller.AssetBalance(pusdID))
	}

	// Adversarial: trying to mint 1 more pUSD over the 1,000,000 hard cap must be rejected!
	overMintTx, _, err := seller.MintConfidentialAsset(l, "pUSD", salt, 1_000_000, 1, seller.Address(), 1_000, nil)
	if err != nil {
		t.Fatalf("build overMintTx: %v", err)
	}
	if err := l.VerifyTransaction(overMintTx); err == nil {
		t.Fatalf("expected pUSD over-cap mint to be rejected")
	}

	// 2. Buyer locks 10 PQP in a 2-of-3 Post-Quantum Escrow (Buyer + Seller + Arbiter, timeout height 10).
	escrowProg := contracts.NewEscrowPredicate(
		buyer.Identity().SpendPKHash,
		seller.Identity().SpendPKHash,
		arbiter.Identity().SpendPKHash,
		10,
	)
	escrowAmt := uint64(10 * monetary.AtomicUnitsPerCoin)
	lockTx, err := buyer.CreateContractNote(l, seller.Address(), pqcrypto.NativeAssetID, escrowAmt, 1_000, escrowProg, pqcrypto.Hash{}, []byte("escrow #1"))
	if err != nil {
		t.Fatalf("CreateContractNote escrow: %v", err)
	}
	b4, _ := l.BuildCandidateBlock(validator, validator.PublicAddress(), []*ledger.Transaction{lockTx})
	if _, err := l.ApplyBlock(b4); err != nil {
		t.Fatalf("ApplyBlock 4: %v", err)
	}
	_, _ = seller.Scan(l)
	escrowNote := seller.ContractNotes()[0]

	// Adversarial: Seller alone (1-of-3) cannot steal escrow funds!
	badRelease, _ := wallet.SpendContractNote(l, escrowNote, escrowProg, seller.Address(), 1_000, pqcrypto.Hash{}, nil, [][]byte{{1}}, []*pqcrypto.Identity{seller.Identity()})
	if err := l.VerifyTransaction(badRelease); err == nil {
		t.Fatalf("expected 1-of-3 escrow release to be rejected")
	}

	// Happy path: Seller + Arbiter (2-of-3) release escrow to Seller!
	goodRelease, err := wallet.SpendContractNote(l, escrowNote, escrowProg, seller.Address(), 1_000, pqcrypto.Hash{}, []byte("escrow-released"), [][]byte{{1}}, []*pqcrypto.Identity{seller.Identity(), arbiter.Identity()})
	if err != nil {
		t.Fatalf("SpendContractNote escrow release: %v", err)
	}
	b5, _ := l.BuildCandidateBlock(validator, validator.PublicAddress(), []*ledger.Transaction{goodRelease})
	if len(b5.Txs) != 1 {
		t.Fatalf("escrow release not included in block 5")
	}
	if _, err := l.ApplyBlock(b5); err != nil {
		t.Fatalf("ApplyBlock 5: %v", err)
	}

	// Adversarial: Even after timeout height 10, Buyer cannot double-spend the settled escrow via refund branch!
	replayRefund, _ := wallet.SpendContractNote(l, escrowNote, escrowProg, buyer.Address(), 1_000, pqcrypto.Hash{}, nil, [][]byte{{0}}, []*pqcrypto.Identity{buyer.Identity()})
	if err := l.VerifyTransaction(replayRefund); err == nil {
		t.Fatalf("expected settled escrow nullifier to block timeout refund double-spend")
	}

	// 3. Post-Quantum HTLC Atomic Swap: Seller locks 250,000 pUSD for Buyer using SHA3-256 hashlock.
	preimage := []byte("swap-secret-998877")
	htlcProg := contracts.NewHTLCPredicate(contracts.HashLock(preimage), buyer.Identity().SpendPKHash, seller.Identity().SpendPKHash, 50)
	htlcLockTx, err := seller.CreateContractNote(l, buyer.Address(), pusdID, 250_000, 1_000, htlcProg, pqcrypto.Hash{}, []byte("htlc-pusd"))
	if err != nil {
		t.Fatalf("CreateContractNote HTLC: %v", err)
	}
	b6, _ := l.BuildCandidateBlock(validator, validator.PublicAddress(), []*ledger.Transaction{htlcLockTx})
	if _, err := l.ApplyBlock(b6); err != nil {
		t.Fatalf("ApplyBlock 6: %v", err)
	}
	_, _ = buyer.Scan(l)
	htlcNote := buyer.ContractNotes()[0]

	// Buyer claims 250,000 pUSD by revealing SHA3 preimage + ML-DSA-87 signature!
	claimTx, err := wallet.SpendContractNote(l, htlcNote, htlcProg, buyer.Address(), 0, pqcrypto.Hash{}, []byte("htlc-claimed"), [][]byte{{1}, preimage}, []*pqcrypto.Identity{buyer.Identity()})
	if err != nil {
		t.Fatalf("SpendContractNote HTLC claim: %v", err)
	}
	b7, _ := l.BuildCandidateBlock(validator, validator.PublicAddress(), []*ledger.Transaction{claimTx})
	if len(b7.Txs) != 1 {
		t.Fatalf("HTLC claim tx not included in block 7")
	}
	if _, err := l.ApplyBlock(b7); err != nil {
		t.Fatalf("ApplyBlock 7: %v", err)
	}
	_, _ = buyer.Scan(l)
	if buyer.AssetBalance(pusdID) != 250_000 {
		t.Fatalf("buyer expected 250,000 pUSD after HTLC claim, got %d", buyer.AssetBalance(pusdID))
	}
}

func TestZcashStreamingFoundersRewardEndToEnd(t *testing.T) {
	founder, _ := wallet.Generate()
	validatorWallet, _ := wallet.Generate()

	// Zero pre-mine, 20% of Epoch-0 subsidy (= 10% of total 10,000 cap), 0% in Epoch 1+.
	policy := monetary.Policy{
		MaxSupply:           10_000,
		InitialReward:       1_000,
		HalvingInterval:     5, // Epoch 0 = 5 blocks * 1,000 = 5,000 (50%); 20% = 1,000 (exact 10%!)
		FounderStreamEpochs: 1,
		FounderShareBps:     2_000,
		FounderMaxTotal:     1_000,
	}
	l := ledger.New(policy, nil)
	l.SetFounderStreamAddress(founder.Address())

	if l.TotalMinted() != 0 {
		t.Fatalf("expected 0 Genesis pre-mine, got %d", l.TotalMinted())
	}

	// Produce 8 blocks spanning Epoch 0 (heights 1..5) and Epoch 1 (heights 6..8).
	for h := 1; h <= 8; h++ {
		b, err := l.BuildCandidateBlock(validatorWallet.Identity(), validatorWallet.Address(), nil)
		if err != nil {
			t.Fatalf("BuildCandidateBlock %d: %v", h, err)
		}
		if _, err := l.ApplyBlock(b); err != nil {
			t.Fatalf("ApplyBlock %d: %v", h, err)
		}
		if h <= 5 && b.Coinbase.FounderValue != 200 {
			t.Fatalf("height %d (Epoch 0): expected 200 founder reward, got %d", h, b.Coinbase.FounderValue)
		}
		if h > 5 && b.Coinbase.FounderValue != 0 {
			t.Fatalf("height %d (Epoch 1): expected 0 founder reward, got %d", h, b.Coinbase.FounderValue)
		}
	}

	_, _ = founder.Scan(l)
	_, _ = validatorWallet.Scan(l)

	if l.FounderMinted() != 1_000 || founder.Balance() != 1_000 {
		t.Fatalf("expected founder balance = exact 10%% (1000), got ledger=%d wallet=%d", l.FounderMinted(), founder.Balance())
	}
	// Validator gets 5*800 (Epoch 0) + 3*500 (Epoch 1) = 5,500.
	if validatorWallet.Balance() != 5_500 {
		t.Fatalf("expected validator balance 5500, got %d", validatorWallet.Balance())
	}
}
