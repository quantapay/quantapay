package storage

import (
	"strings"
	"testing"
)

func TestExclusiveNodeKeyLockPreventsDualValidatorStartup(t *testing.T) {
	dir := t.TempDir()

	s1, err := Open(dir)
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	defer s1.Close()

	if err := s1.AcquireExclusiveKeyLock(); err != nil {
		t.Fatalf("s1 AcquireExclusiveKeyLock: %v", err)
	}
	// Re-acquiring on the same Store handle is idempotent.
	if err := s1.AcquireExclusiveKeyLock(); err != nil {
		t.Fatalf("s1 idempotent AcquireExclusiveKeyLock: %v", err)
	}

	// A second Store handle on the same DataDir MUST fail immediately to block 50% double-sign slashing!
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open s2: %v", err)
	}
	defer s2.Close()
	err = s2.AcquireExclusiveKeyLock()
	if err == nil {
		t.Fatalf("expected second AcquireExclusiveKeyLock on same DataDir to fail")
	}
	if !strings.Contains(err.Error(), "node.key.lock") {
		t.Fatalf("unexpected error text: %v", err)
	}

	// Once s1 cleanly closes (releasing flock), s2 MUST acquire cleanly!
	if err := s1.Close(); err != nil {
		t.Fatalf("s1.Close: %v", err)
	}
	if err := s2.AcquireExclusiveKeyLock(); err != nil {
		t.Fatalf("expected s2 AcquireExclusiveKeyLock to succeed after s1.Close: %v", err)
	}
}
