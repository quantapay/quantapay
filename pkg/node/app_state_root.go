package node

import (
	"encoding/binary"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/subscription"
	"pqpay/pkg/swap"
)

// binEnc writes canonical fixed-width big-endian consensus payloads with zero
// JSON formatting, floating-point coercion, or map-iteration ambiguity.
type binEnc struct {
	buf []byte
}

func newBinEnc(capHint int) *binEnc {
	return &binEnc{buf: make([]byte, 0, capHint)}
}

func (e *binEnc) u8(v uint8) {
	e.buf = append(e.buf, v)
}

func (e *binEnc) bool(v bool) {
	if v {
		e.buf = append(e.buf, 1)
	} else {
		e.buf = append(e.buf, 0)
	}
}

func (e *binEnc) u16(v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

func (e *binEnc) u32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

func (e *binEnc) u64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

func (e *binEnc) hash(h pqcrypto.Hash) {
	e.buf = append(e.buf, h[:]...)
}

func (e *binEnc) str(s string) {
	e.u32(uint32(len(s)))
	e.buf = append(e.buf, s...)
}

func encodeStakingBinary(ss *staking.Snapshot) []byte {
	e := newBinEnc(512)
	if ss == nil {
		e.bool(false)
		return e.buf
	}
	e.bool(true)
	pol := ss.Policy
	e.u64(pol.MinStakeAtomic)
	e.u64(pol.MinStakeBootstrapAtomic)
	e.u64(pol.MinStakeRampBlocks)
	e.u64(pol.EpochBlocks)
	e.u64(pol.UnbondDelayBlocks)
	e.u64(uint64(pol.MaxActivationsPerEpoch))
	e.u64(pol.BootstrapGuardBlocks)
	e.bool(pol.RequireOnChainBond)
	e.u64(pol.MaxDelegationMultiplier)
	e.u16(pol.SaturationCapBps)
	e.u64(uint64(pol.MinValidatorsForSaturation))
	e.u16(pol.GenesisAutoBondBps)
	e.u64(pol.GenesisAutoBondTargetAtomic)

	vals := make([]*staking.ValidatorRecord, 0, len(ss.Validators))
	for _, v := range ss.Validators {
		if v != nil {
			vals = append(vals, v)
		}
	}
	e.u32(uint32(len(vals)))
	for _, v := range vals {
		e.hash(v.ValidatorID)
		e.str(v.Moniker)
		e.str(v.RewardAddress)
		e.u64(v.StakeAtomic)
		e.u64(v.AutoBondedAtomic)
		e.u64(v.PendingAutoBondAtomic)
		e.hash(v.BondTxHash)
		e.bool(v.BondVerified)
		e.str(v.Status)
		e.bool(v.Genesis)
		e.u64(v.RegisteredHeight)
		e.u64(v.ActivationHeight)
		e.u64(v.UnbondCompleteHeight)
		e.u64(v.SlashedCount)
	}

	e.u32(uint32(len(ss.UsedBonds)))
	for _, h := range ss.UsedBonds {
		e.hash(h)
	}

	dels := make([]*staking.DelegationRecord, 0, len(ss.Delegations))
	for _, del := range ss.Delegations {
		if del != nil {
			dels = append(dels, del)
		}
	}
	e.u32(uint32(len(dels)))
	for _, del := range dels {
		e.hash(del.ID)
		e.hash(del.DelegatorPKHash)
		e.str(del.RewardAddress)
		e.hash(del.ValidatorID)
		e.u64(del.AmountAtomic)
		e.hash(del.BondTxHash)
		e.bool(del.BondVerified)
		e.str(del.Status)
		e.u64(del.DelegatedHeight)
		e.u64(del.UnbondCompleteHeight)
		e.u64(del.SlashedCount)
	}
	return e.buf
}

func encodeDirectoryBinary(ds *directory.Snapshot) []byte {
	e := newBinEnc(256)
	if ds == nil {
		e.bool(false)
		return e.buf
	}
	e.bool(true)
	recs := make([]*directory.Record, 0, len(ds.Records))
	for _, rec := range ds.Records {
		if rec != nil {
			recs = append(recs, rec)
		}
	}
	e.u32(uint32(len(recs)))
	for _, rec := range recs {
		e.str(rec.Pointer)
		e.str(rec.Handle)
		e.str(rec.Label)
		e.str(rec.Address)
		e.hash(rec.SpendPKHash)
		e.u64(rec.RegisteredHeight)
		e.u64(rec.UpdatedHeight)
		e.u64(rec.ExpiresHeight)
		e.u64(rec.FeePaidAtomic)
	}
	e.u32(uint32(len(ds.UsedFeeTxs)))
	for _, h := range ds.UsedFeeTxs {
		e.hash(h)
	}
	return e.buf
}

func encodeOracleBinary(osnap *oracle.Snapshot) []byte {
	e := newBinEnc(256)
	if osnap == nil {
		e.bool(false)
		return e.buf
	}
	e.bool(true)
	e.u64(osnap.EpochBlocks)
	e.u64(osnap.TargetFeeMicroUSD)
	e.u64(osnap.TWAPPriceMicroUSD)
	e.u64(osnap.LastMedianMicroUSD)
	e.u64(osnap.LastFinalizedEpoch)
	e.u32(uint32(len(osnap.EpochMedians)))
	for _, m := range osnap.EpochMedians {
		e.u64(m)
	}
	e.bool(osnap.CircuitBreakerClamped)
	e.bool(osnap.StaleFrozen)
	e.u32(uint32(len(osnap.PendingVotes)))
	for _, v := range osnap.PendingVotes {
		e.u64(v.Epoch)
		e.hash(v.ValidatorID)
		e.u64(v.PriceMicroUSD)
	}
	return e.buf
}

func encodeSubscriptionsBinary(ssnap *subscription.Snapshot) []byte {
	e := newBinEnc(256)
	if ssnap == nil {
		e.bool(false)
		return e.buf
	}
	e.bool(true)
	subs := make([]*subscription.Record, 0, len(ssnap.Subscriptions))
	for _, rec := range ssnap.Subscriptions {
		if rec != nil {
			subs = append(subs, rec)
		}
	}
	e.u32(uint32(len(subs)))
	for _, rec := range subs {
		e.hash(rec.ID)
		e.hash(rec.SubscriberPKHash)
		e.hash(rec.MerchantPKHash)
		e.str(rec.MerchantAddress)
		e.str(rec.MerchantLabel)
		e.str(rec.PlanName)
		e.str(rec.Denom)
		e.u64(rec.AmountMicroUSD)
		e.u64(rec.MaxQTPPerPullAtomic)
		e.u64(rec.PeriodBlocks)
		e.u64(rec.GracePeriodBlocks)
		e.str(rec.FundingMode)
		e.str(rec.SettlementAsset)
		e.u64(rec.BalanceAtomic)
		e.u64(rec.YieldBalanceAtomic)
		e.u64(rec.ReserveBalanceAtomic)
		e.u64(rec.YieldFundedAtomic)
		e.u64(rec.YieldSpentAtomic)
		e.u64(rec.ReserveSpentAtomic)
		e.u64(rec.TotalPulledAtomic)
		e.u64(rec.RefundedAtomic)
		e.u64(rec.PullCount)
		e.u64(rec.CreatedHeight)
		e.u64(rec.LastPullHeight)
		e.u64(rec.NextPullHeight)
		e.u64(rec.CanceledHeight)
		e.str(rec.Status)
		e.u64(rec.Nonce)
		e.bool(rec.HasTopUp)
		e.u64(rec.LastTopUpNonce)
		e.u32(uint32(len(rec.RecentPulls)))
		for _, p := range rec.RecentPulls {
			e.u64(p.CycleNumber)
			e.u64(p.BlockHeight)
			e.u64(p.PulledAtomic)
			e.u64(p.UsedYieldAtomic)
			e.u64(p.UsedReserveAtomic)
			e.str(p.PulledFormatted)
			e.u64(p.OracleTWAPMicro)
			e.u64(p.RemainingAtomic)
		}
	}
	return e.buf
}

func encodeMonetaryPolicyBinary(e *binEnc, pol monetary.Policy) {
	e.u64(pol.MaxSupply)
	e.u64(pol.InitialReward)
	e.u64(pol.HalvingInterval)
	e.u64(pol.FounderStreamEpochs)
	e.u64(pol.FounderShareBps)
	e.u64(pol.FounderMaxTotal)
	e.u64(pol.FeeImmediateBps)
	e.u64(pol.FeeVaultReleaseBps)
	e.u64(pol.RewardBatchEpochBlocks)
	e.u64(pol.RewardBatchActivationHeight)
}

func encodeRuntimeBinary(version uint32, minTxFee uint64, maxBlockGas uint64, zkMode bool, pol monetary.Policy, activeSTARK uint32) []byte {
	e := newBinEnc(128)
	e.bool(true)
	e.u32(version)
	e.u64(minTxFee)
	e.u64(maxBlockGas)
	e.bool(zkMode)
	encodeMonetaryPolicyBinary(e, pol)
	e.u32(activeSTARK)
	return e.buf
}

func encodeSwapsBinary(ss *swap.Snapshot) []byte {
	e := newBinEnc(256)
	if ss == nil {
		e.bool(false)
		return e.buf
	}
	e.bool(true)
	// Note: Snapshot().Swaps is already canonically sorted by ID.Hex()
	swaps := make([]*swap.Swap, 0, len(ss.Swaps))
	for _, s := range ss.Swaps {
		if s != nil {
			swaps = append(swaps, s)
		}
	}
	e.u32(uint32(len(swaps)))
	for _, s := range swaps {
		e.hash(s.ID)
		e.str(s.Direction)
		e.hash(s.InitiatorPKHash)
		e.hash(s.RecipientPKHash)
		e.str(s.RecipientAddress)
		e.str(s.RefundAddress)
		e.u64(s.QTPAmountAtomic)
		e.hash(s.HashLock)
		for i := 0; i < 4; i++ {
			e.u64(uint64(s.HashLockPoseidon[i]))
		}
		e.hash(s.XMRRefundPub)
		e.hash(s.PredicateHash)
		e.str(s.EVMChain)
		e.str(s.EVMToken)
		e.str(s.EVMAmount)
		e.str(s.EVMTokenContract)
		e.str(s.EVMHTLCContract)
		e.str(s.EVMMode)
		e.str(s.EVMSwapID)
		e.u64(s.CreatedHeight)
		e.u64(s.RefundHeight)
		e.u64(s.PunishHeight)
		e.u64(s.CounterpartyTimeoutSec)
		e.str(s.SwapRole)
		e.u64(s.Nonce)
		e.str(s.Status)
		e.bool(s.EscrowBacked)
		e.hash(s.FundingTxHash)
		for i := 0; i < 4; i++ {
			e.u64(uint64(s.ReleaseCommitment[i]))
		}
		for i := 0; i < 4; i++ {
			e.u64(uint64(s.ReleaseParentRoot[i]))
		}
		e.str(s.RevealedPreimage)
		e.str(s.RevealedRefundSecret)
		e.u64(s.ClaimedHeight)
		e.u64(s.RefundedHeight)
		e.u64(s.PunishedHeight)
	}
	e.u32(uint32(len(ss.UsedFundingTxs)))
	for _, h := range ss.UsedFundingTxs {
		e.hash(h)
	}
	e.u32(uint32(len(ss.UsedSwapIDs)))
	for _, h := range ss.UsedSwapIDs {
		e.hash(h)
	}
	e.u32(uint32(len(ss.UsedEscrowCommitments)))
	for _, cm := range ss.UsedEscrowCommitments {
		for i := 0; i < 4; i++ {
			e.u64(uint64(cm[i]))
		}
	}
	return e.buf
}

func computeAppStateRootFromParts(
	stakeSnap *staking.Snapshot,
	dirSnap *directory.Snapshot,
	oracleSnap *oracle.Snapshot,
	subSnap *subscription.Snapshot,
	swapSnap *swap.Snapshot,
	rtVersion uint32,
	rtMinTxFee uint64,
	rtMaxBlockGas uint64,
	rtZKMode bool,
	rtPolicy monetary.Policy,
	rtActiveSTARK uint32,
	hasRuntime bool,
) pqcrypto.Hash {
	stakeBytes := encodeStakingBinary(stakeSnap)
	if dirSnap == nil {
		dirSnap = &directory.Snapshot{}
	}
	dirBytes := encodeDirectoryBinary(dirSnap)
	if oracleSnap == nil {
		oracleSnap = &oracle.Snapshot{}
	}
	oracleBytes := encodeOracleBinary(oracleSnap)
	if subSnap == nil {
		subSnap = &subscription.Snapshot{}
	}
	subBytes := encodeSubscriptionsBinary(subSnap)
	if swapSnap == nil {
		swapSnap = &swap.Snapshot{}
	}
	swapBytes := encodeSwapsBinary(swapSnap)
	var rtBytes []byte
	if hasRuntime {
		rtBytes = encodeRuntimeBinary(rtVersion, rtMinTxFee, rtMaxBlockGas, rtZKMode, rtPolicy, rtActiveSTARK)
	} else {
		rtBytes = []byte{0}
	}
	return pqcrypto.HashDomain("pqpay.app_state_root.bin.v2", stakeBytes, dirBytes, oracleBytes, subBytes, swapBytes, rtBytes)
}

func computeAppStateRootFromAux(aux *poolAuxSnapshot) pqcrypto.Hash {
	if aux == nil {
		return computeAppStateRootFromParts(nil, nil, nil, nil, nil, 0, 0, 0, false, monetary.Policy{}, 0, false)
	}
	if aux.Runtime != nil {
		return computeAppStateRootFromParts(
			aux.Staking, aux.Directory, aux.Oracle, aux.Subscriptions, aux.Swaps,
			aux.Runtime.Version, aux.Runtime.MinTxFee, aux.Runtime.MaxBlockGas, aux.Runtime.ZeroKnowledgeMode,
			aux.Runtime.Policy, aux.Runtime.Crypto.ActiveSTARKVersion, true,
		)
	}
	return computeAppStateRootFromParts(
		aux.Staking, aux.Directory, aux.Oracle, aux.Subscriptions, aux.Swaps,
		0, 0, 0, false, monetary.Policy{}, 0, false,
	)
}

func (d *Daemon) captureAuxSnapshot(includeVaults bool) (*poolAuxSnapshot, pqcrypto.Hash) {
	if d == nil {
		return nil, pqcrypto.Hash{}
	}
	aux := &poolAuxSnapshot{}
	if d.staking != nil {
		aux.Staking = d.staking.Snapshot()
	}
	if d.directory != nil {
		aux.Directory = d.directory.Snapshot()
	}
	if d.oracle != nil {
		aux.Oracle = d.oracle.Snapshot()
	}
	if d.subscriptions != nil {
		aux.Subscriptions = d.subscriptions.Snapshot()
	}
	if d.swaps != nil {
		aux.Swaps = d.swaps.Snapshot()
	}
	if d.host != nil {
		aux.Runtime = d.host.ActiveRuntime()
	}
	if includeVaults && d.vaults != nil {
		aux.Vaults = d.vaults.Snapshot()
	}
	return aux, computeAppStateRootFromAux(aux)
}

// ComputeAppStateRoot deterministically hashes all consensus-relevant auxiliary application
// state (staking core, directory, oracle, subscriptions, swap escrow state, and runtime core)
// using a canonical fixed-width big-endian binary encoding (zero JSON / zero map iteration,
// excluding local-only reward claim counters) so honest replicas match bit-for-bit.
func (d *Daemon) ComputeAppStateRoot() pqcrypto.Hash {
	if d == nil {
		return pqcrypto.Hash{}
	}
	_, root := d.captureAuxSnapshot(false)
	return root
}
