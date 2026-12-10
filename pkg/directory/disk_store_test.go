package directory

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestDirectoryDiskStoreMigrationRecoveryAndOverlay(t *testing.T) {
	dir := t.TempDir()

	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	addr1 := zkpool.NewZKWallet(id1).Address().Encode()
	addr2 := zkpool.NewZKWallet(id2).Address().Encode()

	// 1. Seed RAM registry, then attach DiskStore (migrates existing records onto disk).
	reg := New()
	req1, err := SignRegisterRequest(id1, addr1, "@alice-shop", "Alice Shop")
	if err != nil {
		t.Fatalf("SignRegisterRequest 1: %v", err)
	}
	rec1, err := reg.ApplyRegister(req1, 10)
	if err != nil {
		t.Fatalf("ApplyRegister 1: %v", err)
	}

	ds, err := OpenDiskStore(dir)
	if err != nil {
		t.Fatalf("OpenDiskStore: %v", err)
	}
	if err := reg.AttachDiskStore(ds); err != nil {
		t.Fatalf("AttachDiskStore: %v", err)
	}

	// 2. Write a second record directly via DiskStore-backed Registry, then test O(1) Overlay isolation.
	req2, err := SignRegisterRequest(id2, addr2, "@bob-market", "Bob Market")
	if err != nil {
		t.Fatalf("SignRegisterRequest 2: %v", err)
	}
	rec2, err := reg.ApplyRegister(req2, 11)
	if err != nil {
		t.Fatalf("ApplyRegister 2: %v", err)
	}

	ov := reg.NewOverlay()
	req2Update, err := SignRegisterRequest(id2, addr2, "@bob-v2", "Bob V2")
	if err != nil {
		t.Fatalf("SignRegisterRequest ov: %v", err)
	}
	if _, err := ov.ApplyRegister(req2Update, 12); err != nil {
		t.Fatalf("overlay ApplyRegister: %v", err)
	}
	if _, ok := ov.Resolve("@bob-v2"); !ok {
		t.Fatal("overlay failed to resolve @bob-v2")
	}
	if _, ok := ov.Resolve("@bob-market"); ok {
		t.Fatal("overlay should hide superseded handle @bob-market")
	}
	if _, ok := reg.Resolve("@bob-v2"); ok {
		t.Fatal("overlay mutated parent disk registry")
	}
	if got, ok := reg.Resolve("@bob-market"); !ok || got.Pointer != rec2.Pointer {
		t.Fatal("parent lost @bob-market after overlay mutation")
	}

	if err := reg.CloseDiskStore(); err != nil {
		t.Fatalf("CloseDiskStore: %v", err)
	}

	// 3. Simulate torn-tail crash corruption by appending garbage bytes to records.dat.
	datPath := filepath.Join(dir, "records.dat")
	f, err := os.OpenFile(datPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open records.dat for torn tail test: %v", err)
	}
	_, _ = f.Write([]byte("QDR1\xff\x00\x00\x00corrupt-tail"))
	_ = f.Close()

	ds2, err := OpenDiskStore(dir)
	if err != nil {
		t.Fatalf("reopen DiskStore after torn tail: %v", err)
	}
	reg2 := New()
	if err := reg2.AttachDiskStore(ds2); err != nil {
		t.Fatalf("AttachDiskStore 2: %v", err)
	}
	defer reg2.CloseDiskStore()

	ptrs, handles := reg2.Count()
	if ptrs != 2 || handles != 2 {
		t.Fatalf("expected (2,2) after restart, got (%d,%d)", ptrs, handles)
	}
	if got1, ok := reg2.Resolve("@alice-shop"); !ok || got1.Pointer != rec1.Pointer {
		t.Fatalf("missing @alice-shop after restart: ok=%v", ok)
	}
	if got2, ok := reg2.Resolve(rec2.Pointer); !ok || got2.Handle != "bob-market" {
		t.Fatalf("missing rec2 by pointer after restart: ok=%v", ok)
	}
}

func TestMainnetHandleAntiSquattingTiersReplayRenewalAndExpiryReclaim(t *testing.T) {
	pol := DefaultMainnetPolicy()
	pol.RenewalPeriodBlocks = 20
	pol.GracePeriodBlocks = 5

	// 1. Verify canonical tiered pricing.
	const qtp = monetary.AtomicUnitsPerCoin
	if got := pol.HandleFeeAtomic("abc"); got != 500*qtp {
		t.Fatalf("3-char fee = %d, want %d", got, 500*qtp)
	}
	if got := pol.HandleFeeAtomic("abcd"); got != 100*qtp {
		t.Fatalf("4-char fee = %d, want %d", got, 100*qtp)
	}
	if got := pol.HandleFeeAtomic("abcde"); got != 25*qtp {
		t.Fatalf("5-char fee = %d, want %d", got, 25*qtp)
	}
	if got := pol.HandleFeeAtomic("shibuya"); got != 5*qtp {
		t.Fatalf("7-char fee = %d, want %d", got, 5*qtp)
	}
	if got := pol.HandleFeeAtomic("longshopname"); got != 1*qtp {
		t.Fatalf("12-char fee = %d, want %d", got, 1*qtp)
	}
	if got := pol.HandleFeeAtomic(""); got != 0 {
		t.Fatalf("pointer-only fee = %d, want 0", got)
	}

	founderID, _ := pqcrypto.GenerateIdentity()
	aliceID, _ := pqcrypto.GenerateIdentity()
	bobID, _ := pqcrypto.GenerateIdentity()
	founder := zkpool.NewZKWallet(founderID)
	alice := zkpool.NewZKWallet(aliceID)
	bob := zkpool.NewZKWallet(bobID)
	aliceAddr := alice.Address().Encode()
	bobAddr := bob.Address().Encode()

	pool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())
	// Mint 4 blocks (40 QTP/blk) -> Alice has 160 QTP, Bob has 120 QTP.
	for i := 0; i < 4; i++ {
		if _, _, err := pool.ApplyZKBlock(alice.Address(), nil); err != nil {
			t.Fatalf("mint alice blk %d: %v", i, err)
		}
	}
	for i := 0; i < 3; i++ {
		if _, _, err := pool.ApplyZKBlock(bob.Address(), nil); err != nil {
			t.Fatalf("mint bob blk %d: %v", i, err)
		}
	}
	if _, err := alice.Scan(pool); err != nil {
		t.Fatalf("alice scan: %v", err)
	}
	if _, err := bob.Scan(pool); err != nil {
		t.Fatalf("bob scan: %v", err)
	}

	ds, err := OpenDiskStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenDiskStore: %v", err)
	}
	reg := New()
	reg.SetPolicy(pol)
	if err := reg.AttachDiskStore(ds); err != nil {
		t.Fatalf("AttachDiskStore: %v", err)
	}
	defer reg.CloseDiskStore()

	// 2. Pointer-only qtp1s... registration MUST remain completely free!
	ptrReq, err := SignRegisterRequest(aliceID, aliceAddr, "", "Alice Cold Ptr")
	if err != nil {
		t.Fatalf("SignRegisterRequest ptr-only: %v", err)
	}
	if _, err := reg.ApplyRegisterWithPool(ptrReq, 10, pool); err != nil {
		t.Fatalf("pointer-only registration should be free on Mainnet: %v", err)
	}

	// 3. Free @cafe claim MUST be rejected; underpaid FeeTx (5 QTP for 4-char @cafe, needs 100 QTP) MUST be rejected.
	freeReq, _ := SignRegisterRequest(aliceID, aliceAddr, "@cafe", "Cafe Free")
	if err := reg.ValidateRegisterWithPool(freeReq, 10, pool); err == nil {
		t.Fatal("expected free @cafe to be rejected under Mainnet policy")
	}
	underTx, err := alice.CreateZKPayment(pool, alice.Address(), 1000, 5*qtp, []byte("QTP_HANDLE:@cafe"))
	if err != nil {
		t.Fatalf("create underpaid tx: %v", err)
	}
	underReq, _ := SignRegisterRequestWithFee(aliceID, aliceAddr, "@cafe", "Cafe Underpaid", underTx)
	if err := reg.ValidateRegisterWithPool(underReq, 10, pool); err == nil {
		t.Fatal("expected underpaid 5 QTP fee_tx for 4-char @cafe to be rejected")
	}

	// 4. Valid 100 QTP FeeTx succeeds!
	feeTx, err := alice.CreateZKPayment(pool, alice.Address(), 1000, 100*qtp, []byte("QTP_HANDLE:@cafe"))
	if err != nil {
		t.Fatalf("create 100 QTP fee_tx: %v", err)
	}
	cafeReq, _ := SignRegisterRequestWithFee(aliceID, aliceAddr, "@cafe", "Shibuya Cafe", feeTx)
	if err := reg.ValidateRegisterWithPool(cafeReq, 11, pool); err != nil {
		t.Fatalf("ValidateRegisterWithPool valid @cafe failed: %v", err)
	}
	rec, err := reg.ApplyRegisterWithPool(cafeReq, 11, pool)
	if err != nil {
		t.Fatalf("ApplyRegisterWithPool valid @cafe failed: %v", err)
	}
	if rec.ExpiresHeight != 31 || rec.FeePaidAtomic != 100*qtp {
		t.Fatalf("unexpected @cafe expiry/fee: %+v", rec)
	}

	// 5. Security: replaying exact same FeeTx for another handle MUST fail!
	replayReq, _ := SignRegisterRequestWithFee(aliceID, aliceAddr, "@beer", "Replay", feeTx)
	if err := reg.ValidateRegisterWithPool(replayReq, 12, pool); err == nil {
		t.Fatal("SECURITY FAILURE: FeeTx replay accepted for @beer")
	}

	// 6. Updating only label on active handle owned by Alice is FREE!
	labelReq, _ := SignRegisterRequest(aliceID, aliceAddr, "@cafe", "Shibuya Cafe Roastery")
	recLbl, err := reg.ApplyRegisterWithPool(labelReq, 15, pool)
	if err != nil {
		t.Fatalf("free label-only update failed: %v", err)
	}
	if recLbl.Label != "Shibuya Cafe Roastery" || recLbl.ExpiresHeight != 31 {
		t.Fatalf("unexpected label update record: %+v", recLbl)
	}

	// 7. Bob cannot hijack during active period (#20) or grace window (#34 <= 31+5).
	bobFeeTx, err := bob.CreateZKPayment(pool, bob.Address(), 1000, 100*qtp, []byte("QTP_HANDLE:@cafe"))
	if err != nil {
		t.Fatalf("bob CreateZKPayment: %v", err)
	}
	bobReq, _ := SignRegisterRequestWithFee(bobID, bobAddr, "@cafe", "Bob Cafe", bobFeeTx)
	if err := reg.ValidateRegisterWithPool(bobReq, 34, pool); err == nil {
		t.Fatal(fmt.Sprintf("expected Bob hijack inside grace window (height 34 <= %d) to fail", 31+pol.GracePeriodBlocks))
	}

	// 8. After grace window expires (height 37 > 36), Bob can legitimately reclaim @cafe!
	recBob, err := reg.ApplyRegisterWithPool(bobReq, 37, pool)
	if err != nil {
		t.Fatalf("expected Bob reclaim after grace period to succeed: %v", err)
	}
	if recBob.SpendPKHash != bobID.SpendPKHash || recBob.ExpiresHeight != 57 {
		t.Fatalf("unexpected reclaimed record: %+v", recBob)
	}
	if resolved, ok := reg.Resolve("@cafe"); !ok || resolved.Address != bobAddr {
		t.Fatalf("expected @cafe to resolve to Bob after reclaim")
	}
}
