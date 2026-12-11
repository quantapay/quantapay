package staking

import (
	"os"
	"path/filepath"
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestStakingDiskStorePersistenceTornTailAndUnboundedScale(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "staking_kv")
	valObj, _ := pqcrypto.GenerateIdentity()
	valID := consensus.ValidatorID(valObj)
	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()
	bobAddr := zkpool.NewZKWallet(bob).Address().Encode()

	pol := DefaultTestnetPolicy()
	pol.MaxDelegationMultiplier = 0 // disable multiplier for high-count scale test
	reg := NewRegistry(pol, []pqcrypto.Hash{valID})

	// Pre-populate 1 delegation + 1 used bond in RAM BEFORE attaching DiskKV to verify migration.
	preReq, _ := SignDelegate(alice, valID, aliceAddr, 50*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(preReq, 1); err != nil {
		t.Fatalf("pre-attach Delegate Alice: %v", err)
	}
	preBond := pqcrypto.HashDomain("test.pre.bond", []byte{1})
	reg.mu.Lock()
	reg.usedBonds[preBond] = true
	reg.mu.Unlock()

	ds, err := OpenDiskStore(dir)
	if err != nil {
		t.Fatalf("OpenDiskStore: %v", err)
	}
	if err := reg.AttachDiskStore(ds); err != nil {
		t.Fatalf("AttachDiskStore: %v", err)
	}

	if len(reg.delegations) != 0 {
		t.Fatalf("expected RAM delegation map cleared after AttachDiskStore, got %d", len(reg.delegations))
	}
	if reg.DelegationCount() != 1 || !reg.DiskStats().Enabled {
		t.Fatalf("unexpected disk stats after attach: %+v", reg.DiskStats())
	}

	// Prove scale past MaxDelegations (16,384) succeeds cleanly when DiskKV is attached!
	for i := 0; i < MaxDelegations; i++ {
		dummyDel := pqcrypto.HashDomain("dummy.delegator", []byte{byte(i), byte(i >> 8), byte(i >> 16)})
		rec := &DelegationRecord{
			ID:              DelegationID(dummyDel, valID),
			DelegatorPKHash: dummyDel,
			RewardAddress:   bobAddr,
			ValidatorID:     valID,
			AmountAtomic:    10 * monetary.AtomicUnitsPerCoin,
			Status:          StatusActive,
			DelegatedHeight: 2,
		}
		if err := ds.PutDelegation(rec); err != nil {
			t.Fatalf("PutDelegation(%d): %v", i, err)
		}
	}
	if got := reg.DelegationCount(); got != MaxDelegations+1 {
		t.Fatalf("expected %d delegations on disk, got %d", MaxDelegations+1, got)
	}

	// Now real ML-DSA-87 Delegate beyond MaxDelegations MUST succeed cleanly (no "registry at capacity" error)!
	bobReq, _ := SignDelegate(bob, valID, bobAddr, 100*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(bobReq, 3); err != nil {
		t.Fatalf("Delegate beyond MaxDelegations failed on DiskKV: %v", err)
	}

	// O(1) Overlay validation isolation must NOT mutate live Registry or DiskStore!
	overlay := reg.NewOverlay()
	carol, _ := pqcrypto.GenerateIdentity()
	carolAddr := zkpool.NewZKWallet(carol).Address().Encode()
	carolReq, _ := SignDelegate(carol, valID, carolAddr, 20*monetary.AtomicUnitsPerCoin, 1)
	if _, err := overlay.Delegate(carolReq, 4); err != nil {
		t.Fatalf("overlay Delegate Carol failed: %v", err)
	}
	if got := reg.ListDelegations(carol.SpendPKHash); len(got) != 0 {
		t.Fatalf("overlay mutated parent/disk registry unexpectedly")
	}

	// Accrue reward & verify Alice ClaimRewards persists on DiskKV.
	reg.AccrueBlockReward([]pqcrypto.Hash{valID}, 100*monetary.AtomicUnitsPerCoin)
	claimReq, _ := SignClaimRewards(alice, valID, 1)
	claimed, _, err := reg.ClaimRewards(claimReq, 5)
	if err != nil || claimed == 0 {
		t.Fatalf("ClaimRewards on DiskKV failed: claimed=%d err=%v", claimed, err)
	}

	// Bob undelegates -> persisted as StatusUnbonding.
	unReq, _ := SignUndelegate(bob, valID, 6)
	if _, err := reg.Undelegate(unReq, 6); err != nil {
		t.Fatalf("Undelegate on DiskKV failed: %v", err)
	}

	snap := reg.Snapshot()
	if err := reg.CloseDiskStore(); err != nil {
		t.Fatalf("CloseDiskStore: %v", err)
	}

	// Simulate torn-tail crash corruption by appending garbage bytes to delegations.dat!
	datPath := filepath.Join(dir, "delegations.dat")
	f, err := os.OpenFile(datPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open delegations.dat for corrupt append: %v", err)
	}
	_, _ = f.Write([]byte("CORRUPT_TORN_TAIL_BYTES_FROM_CRASH"))
	_ = f.Close()

	// Reopen DiskStore -> torn tail truncated cleanly, all records preserved!
	ds2, err := OpenDiskStore(dir)
	if err != nil {
		t.Fatalf("reopen DiskStore after torn tail: %v", err)
	}
	reg2 := Restore(pol, []pqcrypto.Hash{valID}, snap)
	if err := reg2.AttachDiskStore(ds2); err != nil {
		t.Fatalf("re-attach DiskStore: %v", err)
	}
	defer reg2.CloseDiskStore()

	if !ds2.HasUsedBond(preBond) {
		t.Fatalf("pre-attach used bond did not persist across reopen")
	}
	aliceAfter := reg2.ListDelegations(alice.SpendPKHash)
	if len(aliceAfter) != 1 || aliceAfter[0].TotalClaimedAtomic != claimed {
		t.Fatalf("Alice claimed rewards lost across reopen: %+v", aliceAfter)
	}
	bobAfter := reg2.ListDelegations(bob.SpendPKHash)
	if len(bobAfter) != 1 || bobAfter[0].Status != StatusUnbonding {
		t.Fatalf("Bob unbonding state lost across reopen: %+v", bobAfter)
	}

	// Byzantine slashing updates Alice's active disk delegation 50% and persists across reopen.
	origAliceAmt := aliceAfter[0].AmountAtomic
	slashed, _, ok := reg2.SlashEquivocation(valID, 10)
	if !ok || slashed == 0 {
		t.Fatalf("SlashEquivocation on DiskKV failed: ok=%v slashed=%d", ok, slashed)
	}
	aliceSlashed := reg2.ListDelegations(alice.SpendPKHash)
	if len(aliceSlashed) != 1 || aliceSlashed[0].AmountAtomic != origAliceAmt/2 || aliceSlashed[0].SlashedCount != 1 {
		t.Fatalf("Alice delegation not slashed cleanly on DiskKV: %+v", aliceSlashed)
	}
}
