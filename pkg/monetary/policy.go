// Package monetary enforces pqpay's strict 21M hard-capped supply schedule,
// Zcash-style Epoch-0 streaming founders' reward (20% of Epoch-0 subsidy = 10%
// of total supply over 4 years, 0% pre-mine, 0% after Epoch 0), and post-emission
// validator fee recycling with overflow-safe integer math.
package monetary

import (
	"errors"
	"fmt"
	"math/bits"
)

const (
	// Ticker is the canonical currency symbol for QuantaPay.
	Ticker = "QTP"

	// AtomicUnitsPerCoin defines 1 QTP = 10^8 atomic units.
	AtomicUnitsPerCoin uint64 = 100_000_000

	// DefaultMaxSupply is strictly capped at 21,000,000 QTP.
	DefaultMaxSupply uint64 = 21_000_000 * AtomicUnitsPerCoin

	// DefaultFounderShareBps routes 20% (2000 bps) of Epoch-0 block subsidy
	// (which emits 50% of total supply) to the founder/core-dev stream, yielding
	// exactly 10% of MaxSupply over 4 years with zero Genesis pre-mine.
	DefaultFounderShareBps uint64 = 2_000
)

// Policy defines deterministic coin issuance, Epoch-0 founder streaming,
// Fee Smoothing Vault rules (zero inflation, smooth post-cap validator yield),
// and optional protocol-level epoch-batched coinbase payout rules.
type Policy struct {
	MaxSupply                   uint64
	InitialReward               uint64 // Block reward in atomic units during Epoch 0
	HalvingInterval             uint64 // Number of blocks per halving epoch (~4 years on mainnet -> ~88y emission)
	FounderStreamEpochs         uint64 // Epochs with founder subsidy split (1 = Epoch 0 only; 0 = disabled)
	FounderShareBps             uint64 // Basis points (out of 10,000) of block subsidy routed to founder
	FounderMaxTotal             uint64 // Hard cap on cumulative founder reward (e.g., 10% of MaxSupply)
	FeeImmediateBps             uint64 // Basis points of tx fees paid immediately to block proposer (anti-empty-block incentive); 0 = 100% immediate when VaultReleaseBps==0
	FeeVaultReleaseBps          uint64 // Basis points of Fee Smoothing Vault released per block (0 = vault disabled, 100% immediate)
	RewardBatchEpochBlocks      uint64 // Blocks per epoch-batched shielded coinbase payout (0 or 1 = legacy per-block minting)
	RewardBatchActivationHeight uint64 // First block height >=1 at which epoch-batched payouts activate (0 defaults to 1 when RewardBatchEpochBlocks > 1)
	FounderVestingStartHeight   uint64 // Optional height before which Epoch-0 founder rewards accrue transparently without minting liquid notes (0 = immediate)
}

// MainnetPolicy targets canonical 3-second blocks with exact 4-year halvings
// (42,048,000 blocks/epoch = 1,460 days; ~100-year geometric emission tail across
// 25 halvings strictly capped at 21,000,000 QTP), 0% Genesis pre-mine, Zcash-style
// 20% Epoch-0 founders' stream (=10.00% lifetime cap, 0% forever from Year 4),
// a zero-inflation Fee Smoothing Vault (20% immediate proposer tip + 80% smoothed
// at 0.05%/block), and 600-block (~30 min) epoch-batched coinbase minting.
func MainnetPolicy() Policy {
	return Policy{
		MaxSupply:                   DefaultMaxSupply,
		InitialReward:               24_971_460, // 0.24971460 QTP per 3s block (divisible by 5 -> exact 80/20 split, zero rounding dust; ~7,191.78 QTP/day in Epoch 0)
		HalvingInterval:             42_048_000, // Exact 4.00 years (1,460 days * 28,800 blks/day); exact multiple of 600-blk reward & 200-blk staking epochs
		FounderStreamEpochs:         1,
		FounderShareBps:             DefaultFounderShareBps,
		FounderMaxTotal:             DefaultMaxSupply / 10, // Strictly <= 2,100,000 QTP (10%)
		FeeImmediateBps:             2_000,                 // 20% immediate proposer incentive
		FeeVaultReleaseBps:          5,                     // 0.05% smooth per-block vault release
		RewardBatchEpochBlocks:      600,                   // 1 consolidated coinbase note per validator/founder per 600-block (~30m) epoch
		RewardBatchActivationHeight: 1,                     // Active from Mainnet Block #1 Genesis
		FounderVestingStartHeight:   2_592_000,             // 90-day Day-0 founder vesting lock (0 liquid founder float during Days 0-90)
	}
}

// EffectiveRewardBatchActivationHeight returns the canonical activation height (min 1)
// when RewardBatchEpochBlocks > 1, or 0 when epoch batching is disabled.
func (p Policy) EffectiveRewardBatchActivationHeight() uint64 {
	if p.RewardBatchEpochBlocks <= 1 {
		return 0
	}
	if p.RewardBatchActivationHeight == 0 {
		return 1
	}
	return p.RewardBatchActivationHeight
}

// RewardBatchingActive reports whether protocol-level epoch-batched coinbase minting
// is active at block height h.
func (p Policy) RewardBatchingActive(height uint64) bool {
	act := p.EffectiveRewardBatchActivationHeight()
	return act > 0 && height >= act
}

// RewardPayoutEpoch returns the monotonic epoch counter that increments on every
// epoch boundary relative to EffectiveRewardBatchActivationHeight:
//   - rel = height - act + 1
//   - rel in [1 .. E-1] -> 0 (accrue only, no flush yet)
//   - rel in [E .. 2E-1] -> 1 (first payout epoch; founder flushes at rel == E, each validator flushes on first proposed block with payoutEpoch >= 1)
//   - rel in [k*E .. (k+1)*E-1] -> k
func (p Policy) RewardPayoutEpoch(height uint64) uint64 {
	if !p.RewardBatchingActive(height) {
		return 0
	}
	act := p.EffectiveRewardBatchActivationHeight()
	rel := height - act + 1
	return rel / p.RewardBatchEpochBlocks
}

// IsRewardEpochBoundary reports whether height h closes a reward batch epoch (founder flush block).
func (p Policy) IsRewardEpochBoundary(height uint64) bool {
	if !p.RewardBatchingActive(height) {
		return false
	}
	act := p.EffectiveRewardBatchActivationHeight()
	rel := height - act + 1
	return rel%p.RewardBatchEpochBlocks == 0
}

// NextRewardEpochBoundary returns the next block height > currentHeight where the founder
// epoch payout closes (0 if reward batching is disabled).
func (p Policy) NextRewardEpochBoundary(currentHeight uint64) uint64 {
	if p.RewardBatchEpochBlocks <= 1 {
		return 0
	}
	act := p.EffectiveRewardBatchActivationHeight()
	if currentHeight < act {
		return act + p.RewardBatchEpochBlocks - 1
	}
	rel := currentHeight - act + 1
	nextEpoch := (rel / p.RewardBatchEpochBlocks) + 1
	return act + nextEpoch*p.RewardBatchEpochBlocks - 1
}

// DevnetPolicy uses generous block rewards and fast halvings for local devnets/tests.
// Fee Smoothing Vault is off (100% immediate fees) so existing unit tests stay deterministic.
func DevnetPolicy() Policy {
	return Policy{
		MaxSupply:       DefaultMaxSupply,
		InitialReward:   50 * AtomicUnitsPerCoin,
		HalvingInterval: 210_000,
	}
}

// DevnetStreamingPolicy mirrors MainnetPolicy's 80/20 Epoch-0 founder stream on fast devnet parameters.
func DevnetStreamingPolicy() Policy {
	p := DevnetPolicy()
	p.FounderStreamEpochs = 1
	p.FounderShareBps = DefaultFounderShareBps
	p.FounderMaxTotal = p.MaxSupply / 10
	return p
}

// DevnetFullEconomicsPolicy enables BOTH the 80/20 Epoch-0 founder stream AND the
// Fee Smoothing Vault (20% immediate tip + 80% smoothed at 5% per block for fast devnet observation).
func DevnetFullEconomicsPolicy() Policy {
	p := DevnetStreamingPolicy()
	p.FeeImmediateBps = 2_000    // 20% immediate proposer tip
	p.FeeVaultReleaseBps = 500   // 5% smooth vault release per block on devnet
	return p
}

func mulDivU64(a, b, d uint64) uint64 {
	if d == 0 || a == 0 || b == 0 {
		return 0
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= d {
		return ^uint64(0)
	}
	q, _ := bits.Div64(hi, lo, d)
	return q
}

// ComputeFeeSmoothing calculates exact zero-inflation fee accounting for one block:
//   - immediateTip goes directly to the block proposer (prevents empty-block free-riding)
//   - remainder deposits into the Fee Smoothing Vault
//   - vaultRelease pays out smoothly every block (even on quiet/post-cap blocks!)
// Conservation invariant: immediateTip + vaultRelease + (newVault - oldVault) == totalFees.
func (p Policy) ComputeFeeSmoothing(oldVault, totalFees uint64) (validatorFeePayout, newVault uint64, err error) {
	if p.FeeVaultReleaseBps == 0 {
		// Vault disabled: 100% of fees go immediately to validator.
		return totalFees, oldVault, nil
	}
	immBps := p.FeeImmediateBps
	if immBps > 10_000 {
		immBps = 10_000
	}
	relBps := p.FeeVaultReleaseBps
	if relBps > 10_000 {
		relBps = 10_000
	}

	immediateTip := mulDivU64(totalFees, immBps, 10_000)
	deposit := totalFees - immediateTip
	vaultAfterDeposit, carry := bits.Add64(oldVault, deposit, 0)
	if carry != 0 {
		return 0, 0, errors.New("fee smoothing vault overflow")
	}

	var vaultRelease uint64
	if vaultAfterDeposit > 0 {
		vaultRelease = mulDivU64(vaultAfterDeposit, relBps, 10_000)
		if vaultRelease == 0 {
			vaultRelease = 1 // Drain sub-threshold dust cleanly without trapping units forever
		}
	}
	newVault = vaultAfterDeposit - vaultRelease
	validatorFeePayout, carry = bits.Add64(immediateTip, vaultRelease, 0)
	if carry != 0 {
		return 0, 0, errors.New("validator fee payout overflow")
	}
	return validatorFeePayout, newVault, nil
}

// BlockReward returns the exact maximum newly minted coins permitted at height,
// strictly clamped so total minted coins can NEVER exceed MaxSupply.
func (p Policy) BlockReward(height uint64, alreadyMinted uint64) uint64 {
	if height == 0 || alreadyMinted >= p.MaxSupply || p.HalvingInterval == 0 {
		return 0
	}
	epoch := (height - 1) / p.HalvingInterval
	if epoch >= 64 {
		return 0
	}
	scheduled := p.InitialReward >> epoch
	remaining := p.MaxSupply - alreadyMinted
	if scheduled > remaining {
		return remaining
	}
	return scheduled
}

// BlockSubsidySplit splits BlockReward(height, alreadyMinted) into validatorSubsidy
// and founderSubsidy under the Zcash-style Epoch-0 streaming rule.
// Validators always keep 100% of transaction fees (added outside this split).
func (p Policy) BlockSubsidySplit(height, alreadyMinted, founderAlreadyMinted uint64) (validatorSubsidy, founderSubsidy uint64) {
	total := p.BlockReward(height, alreadyMinted)
	if total == 0 || p.FounderStreamEpochs == 0 || p.FounderShareBps == 0 || p.HalvingInterval == 0 {
		return total, 0
	}
	epoch := (height - 1) / p.HalvingInterval
	if epoch >= p.FounderStreamEpochs {
		return total, 0
	}
	bps := p.FounderShareBps
	if bps > 10_000 {
		bps = 10_000
	}
	founderSubsidy = mulDivU64(total, bps, 10_000)
	if p.FounderMaxTotal > 0 {
		if founderAlreadyMinted >= p.FounderMaxTotal {
			founderSubsidy = 0
		} else if rem := p.FounderMaxTotal - founderAlreadyMinted; founderSubsidy > rem {
			founderSubsidy = rem
		}
	}
	return total - founderSubsidy, founderSubsidy
}

// MaxCoinbase returns total BlockReward + totalFees with overflow protection.
func (p Policy) MaxCoinbase(height, alreadyMinted, totalFees uint64) (uint64, error) {
	reward := p.BlockReward(height, alreadyMinted)
	sum, carry := bits.Add64(reward, totalFees, 0)
	if carry != 0 {
		return 0, errors.New("coinbase reward + fees overflow")
	}
	return sum, nil
}

// ValidateCoinbase checks a single-output coinbase payout against the hard cap.
func (p Policy) ValidateCoinbase(height, alreadyMinted, coinbaseValue, totalFees uint64) (newlyMinted uint64, err error) {
	totalNewly, _, err := p.ValidateCoinbaseSplit(height, alreadyMinted, 0, coinbaseValue, 0, totalFees)
	return totalNewly, err
}

// ValidateCoinbaseSplit enforces both the global 21M hard cap and the Epoch-0
// streaming founders' reward cap (without fee smoothing vault; feePayout == totalFees).
func (p Policy) ValidateCoinbaseSplit(
	height, alreadyMinted, founderAlreadyMinted,
	validatorCoinbase, founderCoinbase, totalFees uint64,
) (newlyMinted, founderMinted uint64, err error) {
	return p.ValidateCoinbaseWithVault(height, alreadyMinted, founderAlreadyMinted, validatorCoinbase, founderCoinbase, totalFees)
}

// ValidateCoinbaseWithVault enforces the global 21M hard cap and Epoch-0 founder split
// given the exact non-inflationary fee payout (immediateTip + vaultRelease) for this block.
func (p Policy) ValidateCoinbaseWithVault(
	height, alreadyMinted, founderAlreadyMinted,
	validatorCoinbase, founderCoinbase, validatorFeePayout uint64,
) (newlyMinted, founderMinted uint64, err error) {
	valSub, fndSub := p.BlockSubsidySplit(height, alreadyMinted, founderAlreadyMinted)

	if founderCoinbase > fndSub {
		return 0, 0, fmt.Errorf("founder reward violation at height %d: got %d, max allowed %d",
			height, founderCoinbase, fndSub)
	}
	maxValPayout, carry := bits.Add64(valSub, validatorFeePayout, 0)
	if carry != 0 {
		return 0, 0, errors.New("validator subsidy + fees overflow")
	}
	if validatorCoinbase > maxValPayout {
		return 0, 0, fmt.Errorf("validator coinbase violation at height %d: got %d, max allowed %d (subsidy %d + feePayout %d)",
			height, validatorCoinbase, maxValPayout, valSub, validatorFeePayout)
	}

	var valNewly uint64
	if validatorCoinbase > validatorFeePayout {
		valNewly = validatorCoinbase - validatorFeePayout
	}
	newlyMinted, carry = bits.Add64(valNewly, founderCoinbase, 0)
	if carry != 0 {
		return 0, 0, errors.New("total newly minted overflow")
	}
	newTotal, carry := bits.Add64(alreadyMinted, newlyMinted, 0)
	if carry != 0 || newTotal > p.MaxSupply {
		return 0, 0, fmt.Errorf("hard supply cap exceeded: %d > %d", newTotal, p.MaxSupply)
	}
	if p.FounderMaxTotal > 0 {
		newFounder, carry := bits.Add64(founderAlreadyMinted, founderCoinbase, 0)
		if carry != 0 || newFounder > p.FounderMaxTotal {
			return 0, 0, fmt.Errorf("founder cap exceeded: %d > %d", newFounder, p.FounderMaxTotal)
		}
	}
	return newlyMinted, founderCoinbase, nil
}

// FormatQTP formats atomic units as a fixed-precision decimal QTP string.
func FormatQTP(atomic uint64) string {
	whole := atomic / AtomicUnitsPerCoin
	frac := atomic % AtomicUnitsPerCoin
	return fmt.Sprintf("%d.%08d %s", whole, frac, Ticker)
}

// FormatPQP is an alias for FormatQTP preserved for compatibility.
func FormatPQP(atomic uint64) string {
	return FormatQTP(atomic)
}
