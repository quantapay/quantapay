// Package storage implements crash-safe atomic disk persistence for pqpayd nodes
// (0600 post-quantum node seed + fsync'd atomic rename chain/runtime state snapshots).
package storage

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/staking"
	"pqpay/pkg/swap"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

const (
	keyFileName   = "node.key"
	stateFileName = "state.json"
)

// DiskState holds the full persisted node snapshot saved atomically on every finalized block.
type DiskState struct {
	Pool    *zkpool.PoolSnapshot     `json:"pool"`
	Runtime *pqruntime.RuntimeBundle `json:"runtime"`
	Vaults  *vault.Snapshot          `json:"vaults,omitempty"`
	Staking *staking.Snapshot        `json:"staking,omitempty"`
	Swaps   *swap.Snapshot           `json:"swaps,omitempty"`
}

// Store manages a node's persistent data directory on disk.
type Store struct {
	dir string
}

// Open initializes (or opens) dataDir with restricted permissions (0700).
func Open(dataDir string) (*Store, error) {
	if dataDir == "" {
		return nil, errors.New("data directory required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir %s: %w", dataDir, err)
	}
	return &Store{dir: dataDir}, nil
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

// SaveState atomically writes and fsyncs the full node state snapshot.
func (s *Store) SaveState(st *DiskState) error {
	if st == nil {
		return errors.New("nil DiskState")
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	return atomicWriteFile(filepath.Join(s.dir, stateFileName), raw, 0o600)
}

// LoadState reads the persisted snapshot from disk, returning (nil, nil) on fresh genesis boot.
func (s *Store) LoadState() (*DiskState, error) {
	p := filepath.Join(s.dir, stateFileName)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st DiskState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("decode state %s: %w", p, err)
	}
	return &st, nil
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
	return os.Rename(tmp, path)
}
