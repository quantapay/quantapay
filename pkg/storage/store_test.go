package storage

import (
	"testing"

	"pqpay/pkg/monetary"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/zkpool"
)

func TestCrashSafePersistenceAndRestartRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// First boot creates deterministic PQ identity.
	id1, created, err := st.LoadOrCreateIdentity()
	if err != nil || !created {
		t.Fatalf("first LoadOrCreateIdentity: created=%v err=%v", created, err)
	}
	// Second load returns identical identity.
	id2, created2, err := st.LoadOrCreateIdentity()
	if err != nil || created2 || id1.SpendPKHash != id2.SpendPKHash {
		t.Fatalf("second LoadOrCreateIdentity mismatch")
	}

	founder, _ := zkpool.GenerateZKWallet()
	bob, _ := zkpool.GenerateZKWallet()
	alice := zkpool.NewZKWallet(id1)
	policy := monetary.DevnetStreamingPolicy()
	pool := zkpool.NewZKPool(policy, founder.Address())
	host, _ := pqruntime.NewHost(pqruntime.DefaultConstitution(4), nil)

	// Produce block 1 & block 2 with a real ZK-STARK payment.
	if _, err := pool.ProduceBlock(id1, alice.Address(), nil); err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}
	_, _ = alice.Scan(pool)
	tx, err := alice.CreateZKPayment(pool, bob.Address(), 12*monetary.AtomicUnitsPerCoin, 50_000, []byte("persisted"))
	if err != nil {
		t.Fatalf("CreateZKPayment: %v", err)
	}
	if _, err := pool.ProduceBlock(id1, alice.Address(), []*zkpool.ZKTransaction{tx}); err != nil {
		t.Fatalf("ProduceBlock 2: %v", err)
	}

	origRoot := pool.Root()
	if err := st.SaveState(&DiskState{
		Pool:    pool.Snapshot(),
		Runtime: host.ActiveRuntime(),
	}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	// Simulate full process restart from disk.
	loaded, err := st.LoadState()
	if err != nil || loaded == nil {
		t.Fatalf("LoadState: %v", err)
	}
	restoredPool, err := zkpool.RestoreFromSnapshot(policy, founder.Address(), loaded.Pool)
	if err != nil {
		t.Fatalf("RestoreFromSnapshot: %v", err)
	}
	if restoredPool.Height() != 2 || restoredPool.Root() != origRoot {
		t.Fatalf("restored pool mismatch: height=%d root=%s want=%s", restoredPool.Height(), restoredPool.Root().Short(), origRoot.Short())
	}

	// Spent nullifier MUST survive restart (blocks replay attack after node reboot!).
	if err := restoredPool.VerifyZKTransaction(tx); err == nil {
		t.Fatalf("expected pre-restart spent ZK tx to be rejected after reboot")
	}

	// Fresh Bob wallet scanning restored disk pool recovers exact 12 PQP balance!
	_, _ = bob.Scan(restoredPool)
	if bob.Balance() != 12*monetary.AtomicUnitsPerCoin {
		t.Fatalf("bob balance after restore: got %d, want 12 PQP", bob.Balance())
	}
}
