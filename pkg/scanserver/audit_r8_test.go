package scanserver

import (
	"sync"
	"testing"
)

// TestConcurrentSaveStateNoRaceOrENOENT verifies R8-P6-1.
func TestConcurrentSaveStateNoRaceOrENOENT(t *testing.T) {
	s := &Server{
		cfg:      Config{DataDir: t.TempDir()},
		accounts: make(map[string]*accountState),
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				s.mu.Lock()
				s.upstreamHeight = uint64(idx*100 + j)
				s.dirty = true
				s.mu.Unlock()
				if err := s.saveState(); err != nil {
					errs <- err
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("HIGH (R8-P6-1): concurrent saveState failed: %v", err)
	}
}
