package monetary

import (
	"math"
	"testing"
)

func TestHardSupplyCapNeverExceeded(t *testing.T) {
	p := Policy{
		MaxSupply:       1_000,
		InitialReward:   300,
		HalvingInterval: 3,
	}

	var minted uint64
	for h := uint64(1); h <= 200; h++ {
		reward := p.BlockReward(h, minted)
		newlyMinted, err := p.ValidateCoinbase(h, minted, reward+50, 50)
		if err != nil {
			t.Fatalf("height %d: unexpected error: %v", h, err)
		}
		minted += newlyMinted
		if minted > p.MaxSupply {
			t.Fatalf("height %d: minted %d exceeded MaxSupply %d", h, minted, p.MaxSupply)
		}
	}
	if minted != p.MaxSupply {
		t.Fatalf("expected supply to saturate cleanly at %d, got %d", p.MaxSupply, minted)
	}

	// Post-cap: subsidy must be 0, but validators still collect recycled transaction fees.
	if got := p.BlockReward(201, minted); got != 0 {
		t.Fatalf("expected 0 post-cap block reward, got %d", got)
	}
	newly, err := p.ValidateCoinbase(201, minted, 1234, 1234)
	if err != nil || newly != 0 {
		t.Fatalf("post-cap fee recycling failed: newly=%d err=%v", newly, err)
	}
	// Attempting to mint even 1 extra unit after cap must fail.
	if _, err := p.ValidateCoinbase(201, minted, 1235, 1234); err == nil {
		t.Fatalf("expected inflation rejection when minting 1 unit over hard cap")
	}
}

func TestMainnetStreamingFoundersRewardHitsTenPercent(t *testing.T) {
	p := MainnetPolicy()
	var totalSupply uint64
	var totalFounder uint64

	for epoch := uint64(0); epoch < 64; epoch++ {
		r := p.InitialReward >> epoch
		if r == 0 {
			break
		}
		epochBlocks := p.HalvingInterval
		epochTotal := r * epochBlocks
		if totalSupply+epochTotal > p.MaxSupply {
			epochTotal = p.MaxSupply - totalSupply
		}
		if epoch == 0 {
			// Verify per-block split in Epoch 0 is exact 80/20.
			valSub, fndSub := p.BlockSubsidySplit(1, 0, 0)
			if valSub+fndSub != p.InitialReward {
				t.Fatalf("split does not sum to block reward: %d+%d != %d", valSub, fndSub, p.InitialReward)
			}
			if fndSub != (p.InitialReward*2000)/10_000 {
				t.Fatalf("unexpected Epoch-0 founder subsidy: got %d", fndSub)
			}
			totalFounder += fndSub * epochBlocks
		} else {
			// Verify Epoch 1+ founder stream is strictly 0 forever.
			_, fndSub := p.BlockSubsidySplit(epoch*p.HalvingInterval+1, totalSupply, totalFounder)
			if fndSub != 0 {
				t.Fatalf("expected 0 founder subsidy in epoch %d, got %d", epoch, fndSub)
			}
		}
		totalSupply += epochTotal
	}

	if totalSupply > p.MaxSupply {
		t.Fatalf("total supply %d exceeds hard cap %d", totalSupply, p.MaxSupply)
	}
	// Founder stream across Epoch 0 must be right at ~10% and strictly <= 10% (2,100,000 PQP).
	if totalFounder > p.MaxSupply/10 {
		t.Fatalf("founder total %d exceeded 10%% cap %d", totalFounder, p.MaxSupply/10)
	}
	pct := float64(totalFounder) / float64(p.MaxSupply) * 100.0
	if pct < 9.99 || pct > 10.0 {
		t.Fatalf("expected founder stream ~10.0%% of 21M, got %.4f%%", pct)
	}
}

func TestStreamingFounderSplitEnforcement(t *testing.T) {
	p := Policy{
		MaxSupply:           10_000,
		InitialReward:       500,
		HalvingInterval:     10, // Epoch 0 = 10 blocks * 500 = 5,000 (50%); 20% = 1,000 (exact 10%!)
		FounderStreamEpochs: 1,
		FounderShareBps:     2_000,
		FounderMaxTotal:     1_000,
	}

	var minted, founderMinted uint64
	for h := uint64(1); h <= 50; h++ {
		valSub, fndSub := p.BlockSubsidySplit(h, minted, founderMinted)
		const txFees = uint64(25)
		// Validators keep 80% subsidy + 100% of tx fees; founder gets 20% subsidy during Epoch 0 only.
		newly, fNewly, err := p.ValidateCoinbaseSplit(h, minted, founderMinted, valSub+txFees, fndSub, txFees)
		if err != nil {
			t.Fatalf("height %d: ValidateCoinbaseSplit: %v", h, err)
		}
		minted += newly
		founderMinted += fNewly
	}

	if founderMinted != 1_000 {
		t.Fatalf("expected exact 10%% founder reward (1000), got %d", founderMinted)
	}

	// Adversarial: trying to claim even 1 unit of founder reward in Epoch 1 (height 11) must fail!
	if _, _, err := p.ValidateCoinbaseSplit(11, 5_000, 1_000, 250, 1, 0); err == nil {
		t.Fatalf("expected rejection of founder reward after Epoch 0")
	}
	// Adversarial: validator trying to steal the founder's 20% share in Epoch 0 must fail!
	if _, _, err := p.ValidateCoinbaseSplit(1, 0, 0, 401, 100, 0); err == nil {
		t.Fatalf("expected rejection when validator claims >80%% subsidy in Epoch 0")
	}
}

func TestCoinbaseOverflowProtection(t *testing.T) {
	p := DevnetPolicy()
	if _, err := p.ValidateCoinbase(1, 0, math.MaxUint64, math.MaxUint64); err == nil {
		t.Fatalf("expected overflow protection to reject uint64 wrap")
	}
}

func TestFeeSmoothingVaultPostCapZeroInflation(t *testing.T) {
	// Combine BOTH: 88-year Mainnet halving curve + Fee Smoothing Vault (20% immediate + 0.05%/block).
	p := MainnetPolicy()
	if p.FeeImmediateBps != 2_000 || p.FeeVaultReleaseBps != 5 {
		t.Fatalf("expected mainnet fee smoothing enabled: %+v", p)
	}

	// Simulate post-cap era (alreadyMinted == MaxSupply -> block subsidy == 0):
	// Busy block pays 1,000,000 fees, followed by 50 quiet empty blocks (0 fees!).
	var vault uint64
	var totalPaid uint64
	var totalDeposited uint64

	// Busy block: 1,000,000 atomic units in user fees.
	pay, nextVault, err := p.ComputeFeeSmoothing(vault, 1_000_000)
	if err != nil {
		t.Fatalf("ComputeFeeSmoothing busy: %v", err)
	}
	if pay <= 200_000 || nextVault == 0 {
		t.Fatalf("expected immediate 20%% tip + vault release, got pay=%d vault=%d", pay, nextVault)
	}
	newly, fNewly, err := p.ValidateCoinbaseWithVault(999_999_999, p.MaxSupply, p.FounderMaxTotal, pay, 0, pay)
	if err != nil || newly != 0 || fNewly != 0 {
		t.Fatalf("post-cap vault payout must mint 0 new coins: newly=%d fNewly=%d err=%v", newly, fNewly, err)
	}
	vault = nextVault
	totalPaid += pay
	totalDeposited += 1_000_000

	// Next 50 quiet blocks (0 user fees!): validators STILL receive steady real yield from vault!
	for b := 0; b < 50; b++ {
		qPay, qVault, err := p.ComputeFeeSmoothing(vault, 0)
		if err != nil {
			t.Fatalf("quiet block %d: %v", b, err)
		}
		if qPay == 0 {
			t.Fatalf("expected steady post-cap vault reward on quiet block %d", b)
		}
		newly, _, err := p.ValidateCoinbaseWithVault(1_000_000_000+uint64(b), p.MaxSupply, p.FounderMaxTotal, qPay, 0, qPay)
		if err != nil || newly != 0 {
			t.Fatalf("quiet block %d minted coins unexpectedly: newly=%d err=%v", b, newly, err)
		}
		vault = qVault
		totalPaid += qPay
	}

	// Exact atomic conservation: totalPaid + remainingVault == totalDeposited (ZERO inflation, ZERO leak!).
	if totalPaid+vault != totalDeposited {
		t.Fatalf("fee conservation broken: paid(%d) + vault(%d) != deposited(%d)", totalPaid, vault, totalDeposited)
	}
}

func TestMainnetPolicyThreeSecondAlignment(t *testing.T) {
	p := MainnetPolicy()
	// 3s blocks -> 28,800 blocks/day -> 42,048,000 blocks per 4.00-year (1,460-day) halving epoch.
	if p.HalvingInterval != 42_048_000 {
		t.Fatalf("expected 3s 4-year HalvingInterval=42,048,000, got %d", p.HalvingInterval)
	}
	if p.HalvingInterval%28_800 != 0 || p.HalvingInterval%600 != 0 || p.HalvingInterval%200 != 0 {
		t.Fatalf("HalvingInterval=%d must divide cleanly by day(28800), reward epoch(600), and staking epoch(200)", p.HalvingInterval)
	}
	if p.InitialReward != 24_971_460 {
		t.Fatalf("expected InitialReward=24,971,460 atomic (0.24971460 QTP/3s blk), got %d", p.InitialReward)
	}
	if p.InitialReward%5 != 0 {
		t.Fatalf("InitialReward=%d must be divisible by 5 for exact zero-dust 80/20 Epoch-0 split", p.InitialReward)
	}
	valSub, fndSub := p.BlockSubsidySplit(1, 0, 0)
	if valSub != 19_977_168 || fndSub != 4_994_292 || valSub+fndSub != p.InitialReward {
		t.Fatalf("unexpected Epoch-0 split: val=%d founder=%d sum=%d", valSub, fndSub, valSub+fndSub)
	}
}
