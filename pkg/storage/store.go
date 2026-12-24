// Package storage implements crash-safe atomic disk persistence for pqpayd nodes:
//   - 0600 post-quantum node master seed (node.key)
//   - Compact gzipped binary checkpoints (checkpoint.qtp) with SHA3-256 integrity trailers
//   - O(1) append-only SHA3-framed Write-Ahead Log (blocks.wal) for per-block & metadata deltas
//   - Seamless zero-reset auto-migration from legacy state.json
package storage

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"pqpay/pkg/directory"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/staking"
	"pqpay/pkg/subscription"
	"pqpay/pkg/swap"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

const (
	keyFileName         = "node.key"
	checkpointFileName  = "checkpoint.qtp"
	walFileName         = "blocks.wal"
	legacyStateFileName = "state.json"

	// DefaultCheckpointInterval compacts blocks.wal into a fresh checkpoint.qtp every 250 blocks.
	DefaultCheckpointInterval uint64 = 250
)

// DiskState holds the full persisted node checkpoint snapshot.
type DiskState struct {
	CheckpointGen   uint64                   `json:"checkpoint_gen,omitempty"`
	PreTipAuxJSON   []byte                   `json:"pre_tip_aux_json,omitempty"`
	PreTipAuxHeight uint64                   `json:"pre_tip_aux_height,omitempty"`
	Pool            *zkpool.PoolSnapshot     `json:"pool"`
	Runtime         *pqruntime.RuntimeBundle `json:"runtime"`
	Vaults          *vault.Snapshot          `json:"vaults,omitempty"`
	Staking         *staking.Snapshot        `json:"staking,omitempty"`
	Swaps           *swap.Snapshot           `json:"swaps,omitempty"`
	Directory       *directory.Snapshot      `json:"directory,omitempty"`
	Oracle          *oracle.Snapshot         `json:"oracle,omitempty"`
	Subscriptions   *subscription.Snapshot   `json:"subscriptions,omitempty"`
}

// MetaState holds compact non-pool operational metadata persisted via O(1) WAL records
// so RPC mutations (staking, vaults, swaps, directory, oracle, subscriptions, runtime) never rewrite the full shielded output tree.
type MetaState struct {
	CheckpointGen uint64
	Height        uint64
	Runtime       *pqruntime.RuntimeBundle
	Vaults        *vault.Snapshot
	Staking       *staking.Snapshot
	Swaps         *swap.Snapshot
	Directory     *directory.Snapshot
	Oracle        *oracle.Snapshot
	Subscriptions *subscription.Snapshot
}

// StoreStats reports live storage footprint & WAL compaction metrics for observability.
type StoreStats struct {
	Engine          string `json:"engine"`
	CheckpointBytes int64  `json:"checkpoint_bytes"`
	WALBytes        int64  `json:"wal_bytes"`
	WALEntries      uint64 `json:"wal_entries"`
}

// Store manages a node's persistent data directory on disk.
type Store struct {
	dir string

	mu              sync.Mutex
	lockFile        *os.File
	walFile         *os.File
	walBytes        int64
	walEntries      uint64
	checkpointBytes int64
	checkpointGen   uint64
}

// Open initializes (or opens) dataDir with restricted permissions (0700).
func Open(dataDir string) (*Store, error) {
	if dataDir == "" {
		return nil, errors.New("data directory required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir %s: %w", dataDir, err)
	}
	s := &Store{dir: dataDir}
	if fi, err := os.Stat(filepath.Join(dataDir, checkpointFileName)); err == nil {
		s.checkpointBytes = fi.Size()
	}
	if fi, err := os.Stat(filepath.Join(dataDir, walFileName)); err == nil {
		s.walBytes = fi.Size()
	}
	return s, nil
}

// Close flushes and closes any open WAL file handle and releases node.key.lock.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	if s.walFile != nil {
		if err := s.walFile.Close(); err != nil {
			firstErr = err
		}
		s.walFile = nil
	}
	if err := s.releaseExclusiveKeyLockLocked(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Stats returns live binary checkpoint and WAL sizes.
func (s *Store) Stats() StoreStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return StoreStats{
		Engine:          "binary-checkpoint+wal",
		CheckpointBytes: s.checkpointBytes,
		WALBytes:        s.walBytes,
		WALEntries:      s.walEntries,
	}
}

// LoadOrCreateIdentity loads the node's 32-byte master seed from node.key (0600),
// or generates and fsyncs a fresh post-quantum identity on first boot.
func (s *Store) LoadOrCreateIdentity() (*pqcrypto.Identity, bool, error) {
	keyPath := filepath.Join(s.dir, keyFileName)
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		decoded, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(decoded) != 32 {
			return nil, false, fmt.Errorf("corrupted node key file %s", keyPath)
		}
		var seed [32]byte
		copy(seed[:], decoded)
		id, err := pqcrypto.DeriveIdentityFromSeed(seed)
		return id, false, err
	}
	if !os.IsNotExist(err) {
		return nil, false, err
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, false, fmt.Errorf("generate node seed: %w", err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return nil, false, err
	}
	if err := atomicWriteFile(keyPath, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		return nil, false, fmt.Errorf("persist node key: %w", err)
	}
	return id, true, nil
}

// SaveState atomically writes a compact binary checkpoint (checkpoint.qtp) and resets blocks.wal.
func (s *Store) SaveState(st *DiskState) error {
	return s.SaveCheckpoint(st)
}

// LoadState reads the latest persisted base checkpoint (auto-migrating legacy state.json if present).
func (s *Store) LoadState() (*DiskState, error) {
	loaded, err := s.LoadStateWithWAL()
	if err != nil || loaded == nil {
		return nil, err
	}
	return loaded.Base, nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return SyncDir(filepath.Dir(path))
}
