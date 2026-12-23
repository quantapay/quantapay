package scanserver

import (
	"context"
	"sync"
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestApplyCompactBatchConcurrentUnregisterNoPanic verifies Pass 6-1 and Pass 6-5.
func TestApplyCompactBatchConcurrentUnregisterNoPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		accounts:     make(map[string]*accountState),
		tokenToOwner: make(map[string]string),
		cancel:       cancel,
	}
	_ = ctx
	id, _ := pqcrypto.GenerateIdentity()
	vk := zkpool.NewZKWallet(id).ExportViewingKey()
	ownerHex := vk.OwnerPK.Hex()
	sub := &sseSub{ch: make(chan []byte, 4), done: make(chan struct{})}
	s.accounts[ownerHex] = &accountState{
		ownerHex:     ownerHex,
		authToken:    "tok-1",
		vkEncoded:    vk.Encode(),
		vk:           vk,
		scannedUntil: 10,
		matchedSet:   make(map[uint64]struct{}),
		subs:         map[*sseSub]struct{}{sub: {}},
	}
	s.tokenToOwner["tok-1"] = ownerHex
	s.indexedOutputs = 10

	// Pass 6-5: empty batch advancing nextSince past prevIndexed advances acc.scannedUntil.
	s.applyCompactBatch(10, "root", 10_000, 15, nil, nil)
	s.mu.RLock()
	gotCursor := s.accounts[ownerHex].scannedUntil
	s.mu.RUnlock()
	if gotCursor != 15 {
		t.Fatalf("expected empty batch cursor advance to 15 (Pass 6-5), got %d", gotCursor)
	}

	// Pass 6-1: concurrent applyCompactBatch + UnregisterByToken must not panic.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := uint64(0); i < 50; i++ {
			s.applyCompactBatch(10+i, "root", 10_000, 15+i, nil, nil)
		}
	}()
	go func() {
		defer wg.Done()
		s.UnregisterByToken("tok-1")
	}()
	wg.Wait()
}
