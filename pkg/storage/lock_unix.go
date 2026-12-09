//go:build unix

package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const keyLockFileName = "node.key.lock"

// AcquireExclusiveKeyLock acquires an OS-kernel non-blocking exclusive flock on
// <DataDir>/node.key.lock so two pqpayd validator instances can NEVER run simultaneously
// against the same ML-DSA-65 signing key (eliminating accidental 50% BFT double-sign slashing
// during automated rolling upgrades or container restarts).
func (s *Store) AcquireExclusiveKeyLock() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile != nil {
		return nil
	}
	lockPath := filepath.Join(s.dir, keyLockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("exclusive %s already held by another pqpayd process — refusing dual validator startup to prevent 50%% BFT double-sign slashing", lockPath)
		}
		return fmt.Errorf("flock %s: %w", lockPath, err)
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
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
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return f.Close()
}
