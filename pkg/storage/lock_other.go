//go:build !unix

package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const keyLockFileName = "node.key.lock"

// AcquireExclusiveKeyLock acquires an exclusive lock file on non-Unix platforms.
func (s *Store) AcquireExclusiveKeyLock() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile != nil {
		return nil
	}
	lockPath := filepath.Join(s.dir, keyLockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("exclusive %s already held — refusing dual validator startup to prevent 50%% BFT double-sign slashing: %w", lockPath, err)
	}
	_, _ = fmt.Fprintf(f, "pid=%d\nstarted_utc=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	_ = f.Sync()
	s.lockFile = f
	return nil
}

func (s *Store) releaseExclusiveKeyLockLocked() error {
	if s.lockFile == nil {
		return nil
	}
	f := s.lockFile
	s.lockFile = nil
	name := f.Name()
	err := f.Close()
	_ = os.Remove(name)
	return err
}
