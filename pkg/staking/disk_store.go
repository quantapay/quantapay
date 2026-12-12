package staking

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/pqcrypto"
)

const (
	diskRecordMagic    = "QST1"
	diskFrameHeaderLen = 12      // 4B magic + 4B payload len + 4B CRC32 IEEE
	diskHotCacheMax    = 4096    // Bounded in-RAM LRU/FIFO cache of hot DelegationRecords
	maxDiskFrameBytes  = 1 << 20 // 1 MiB safety cap per staking DiskStore frame
)

type diskFrame struct {
	Type       string            `json:"type"` // "delegation" | "used_bond"
	Delegation *DelegationRecord `json:"delegation,omitempty"`
	UsedBond   pqcrypto.Hash     `json:"used_bond,omitempty"`
}

// DiskStats summarizes pure-Go disk-backed delegation storage usage.
type DiskStats struct {
	Enabled           bool  `json:"enabled"`
	TotalDelegations  int   `json:"total_delegations"`
	ActiveDelegations int   `json:"active_delegations"`
	HotCacheEntries   int   `json:"hot_cache_entries"`
	DiskBytes         int64 `json:"disk_bytes"`
	UsedBonds         int   `json:"used_bonds"`
}

// DiskStore persists delegation records and consumed bond hashes on disk using a
// crash-safe, CRC32-verified append-only log (delegations.dat) plus compact 32-byte
// indexes and a bounded hot cache so delegation scale is not bounded by RAM.
type DiskStore struct {
	mu              sync.Mutex
	dir             string
	f               *os.File
	fileSize        int64
	delOffset       map[pqcrypto.Hash]int64
	byDelegator     map[pqcrypto.Hash]map[pqcrypto.Hash]struct{}
	byValidator     map[pqcrypto.Hash]map[pqcrypto.Hash]struct{}
	activeAmount    map[pqcrypto.Hash]uint64
	activeValidator map[pqcrypto.Hash]pqcrypto.Hash
	valDelegated    map[pqcrypto.Hash]uint64
	valDelCount     map[pqcrypto.Hash]int
	usedBonds       map[pqcrypto.Hash]struct{}
	hotCache        map[pqcrypto.Hash]*DelegationRecord
	hotOrder        []pqcrypto.Hash
	closed          bool
}

// OpenDiskStore opens (or initializes) a crash-safe staking DiskStore inside dir,
// performing torn-tail CRC32 recovery if an ungraceful shutdown occurred mid-append.
func OpenDiskStore(dir string) (*DiskStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("staking disk store dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir staking_kv: %w", err)
	}
	path := filepath.Join(dir, "delegations.dat")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open staking delegations.dat: %w", err)
	}
	ds := &DiskStore{
		dir:             dir,
		f:               f,
		delOffset:       make(map[pqcrypto.Hash]int64),
		byDelegator:     make(map[pqcrypto.Hash]map[pqcrypto.Hash]struct{}),
		byValidator:     make(map[pqcrypto.Hash]map[pqcrypto.Hash]struct{}),
		activeAmount:    make(map[pqcrypto.Hash]uint64),
		activeValidator: make(map[pqcrypto.Hash]pqcrypto.Hash),
		valDelegated:    make(map[pqcrypto.Hash]uint64),
		valDelCount:     make(map[pqcrypto.Hash]int),
		usedBonds:       make(map[pqcrypto.Hash]struct{}),
		hotCache:        make(map[pqcrypto.Hash]*DelegationRecord),
	}
	if err := ds.recoverAndIndex(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return ds, nil
}

func (ds *DiskStore) recoverAndIndex() error {
	info, err := ds.f.Stat()
	if err != nil {
		return err
	}
	totalSize := info.Size()
	var off int64
	hdr := make([]byte, diskFrameHeaderLen)
	for off < totalSize {
		if _, err := ds.f.ReadAt(hdr, off); err != nil {
			break
		}
		if string(hdr[0:4]) != diskRecordMagic {
			break
		}
		n := binary.LittleEndian.Uint32(hdr[4:8])
		wantCRC := binary.LittleEndian.Uint32(hdr[8:12])
		if n == 0 || n > maxDiskFrameBytes || off+diskFrameHeaderLen+int64(n) > totalSize {
			break
		}
		payload := make([]byte, n)
		if _, err := ds.f.ReadAt(payload, off+diskFrameHeaderLen); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != wantCRC {
			break
		}
		var fr diskFrame
		if err := json.Unmarshal(payload, &fr); err != nil {
			break
		}
		ds.applyFrameIndexLocked(&fr, off)
		off += diskFrameHeaderLen + int64(n)
	}
	if off < totalSize {
		if err := ds.f.Truncate(off); err != nil {
			return fmt.Errorf("truncate torn staking tail: %w", err)
		}
		_ = ds.f.Sync()
	}
	ds.fileSize = off
	return nil
}

func (ds *DiskStore) applyFrameIndexLocked(fr *diskFrame, frameOffset int64) {
	switch fr.Type {
	case "delegation":
		if fr.Delegation == nil || fr.Delegation.ID.IsZero() {
			return
		}
		cp := *fr.Delegation
		cp.refreshFormatted()
		ds.indexDelegationLocked(&cp, frameOffset)
	case "used_bond":
		if !fr.UsedBond.IsZero() {
			ds.usedBonds[fr.UsedBond] = struct{}{}
		}
	}
}

func (ds *DiskStore) indexDelegationLocked(d *DelegationRecord, frameOffset int64) {
	ds.delOffset[d.ID] = frameOffset
	if !d.DelegatorPKHash.IsZero() {
		set, ok := ds.byDelegator[d.DelegatorPKHash]
		if !ok {
			set = make(map[pqcrypto.Hash]struct{})
			ds.byDelegator[d.DelegatorPKHash] = set
		}
		set[d.ID] = struct{}{}
	}
	if !d.ValidatorID.IsZero() {
		set, ok := ds.byValidator[d.ValidatorID]
		if !ok {
			set = make(map[pqcrypto.Hash]struct{})
			ds.byValidator[d.ValidatorID] = set
		}
		set[d.ID] = struct{}{}
	}

	// Subtract prior active contribution in O(1) before applying updated record.
	if prevAmt, wasActive := ds.activeAmount[d.ID]; wasActive {
		prevVal := ds.activeValidator[d.ID]
		if ds.valDelegated[prevVal] >= prevAmt {
			ds.valDelegated[prevVal] -= prevAmt
		} else {
			ds.valDelegated[prevVal] = 0
		}
		if ds.valDelCount[prevVal] > 0 {
			ds.valDelCount[prevVal]--
		}
		delete(ds.activeAmount, d.ID)
		delete(ds.activeValidator, d.ID)
	}
	if d.Status == StatusActive && d.AmountAtomic > 0 && !d.ValidatorID.IsZero() {
		ds.activeAmount[d.ID] = d.AmountAtomic
		ds.activeValidator[d.ID] = d.ValidatorID
		ds.valDelegated[d.ValidatorID] += d.AmountAtomic
		ds.valDelCount[d.ValidatorID]++
	}
	ds.putHotLocked(d.ID, d)
}

func (ds *DiskStore) putHotLocked(id pqcrypto.Hash, rec *DelegationRecord) {
	if rec == nil {
		return
	}
	cp := *rec
	if _, exists := ds.hotCache[id]; !exists {
		if len(ds.hotCache) >= diskHotCacheMax && len(ds.hotOrder) > 0 {
			evict := ds.hotOrder[0]
			ds.hotOrder = ds.hotOrder[1:]
			delete(ds.hotCache, evict)
		}
		ds.hotOrder = append(ds.hotOrder, id)
	}
	ds.hotCache[id] = &cp
}

func (ds *DiskStore) appendFrameLocked(fr *diskFrame) (int64, error) {
	if ds.closed || ds.f == nil {
		return 0, errors.New("staking disk store is closed")
	}
	payload, err := json.Marshal(fr)
	if err != nil {
		return 0, err
	}
	if len(payload) > maxDiskFrameBytes {
		return 0, errors.New("staking frame exceeds max size")
	}
	buf := make([]byte, diskFrameHeaderLen+len(payload))
	copy(buf[0:4], diskRecordMagic)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(payload)))
	binary.LittleEndian.PutUint32(buf[8:12], crc32.ChecksumIEEE(payload))
	copy(buf[diskFrameHeaderLen:], payload)

	off := ds.fileSize
	if _, err := ds.f.WriteAt(buf, off); err != nil {
		return 0, err
	}
	ds.fileSize = off + int64(len(buf))
	return off, nil
}

func (ds *DiskStore) readDelegationAtLocked(off int64) (*DelegationRecord, error) {
	hdr := make([]byte, diskFrameHeaderLen)
	if _, err := ds.f.ReadAt(hdr, off); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != diskRecordMagic {
		return nil, errors.New("invalid staking frame magic")
	}
	n := binary.LittleEndian.Uint32(hdr[4:8])
	wantCRC := binary.LittleEndian.Uint32(hdr[8:12])
	if n == 0 || n > maxDiskFrameBytes {
		return nil, errors.New("invalid staking frame length")
	}
	payload := make([]byte, n)
	if _, err := ds.f.ReadAt(payload, off+diskFrameHeaderLen); err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(payload) != wantCRC {
		return nil, errors.New("staking frame CRC32 mismatch")
	}
	var fr diskFrame
	if err := json.Unmarshal(payload, &fr); err != nil {
		return nil, err
	}
	if fr.Delegation == nil {
		return nil, errors.New("missing delegation in staking frame")
	}
	cp := *fr.Delegation
	cp.refreshFormatted()
	return &cp, nil
}

func (ds *DiskStore) getLocked(id pqcrypto.Hash) (*DelegationRecord, bool) {
	if rec, ok := ds.hotCache[id]; ok {
		cp := *rec
		cp.refreshFormatted()
		return &cp, true
	}
	off, ok := ds.delOffset[id]
	if !ok {
		return nil, false
	}
	rec, err := ds.readDelegationAtLocked(off)
	if err != nil {
		return nil, false
	}
	ds.putHotLocked(id, rec)
	cp := *rec
	return &cp, true
}

// PutDelegation atomically appends a DelegationRecord frame to delegations.dat and updates indexes.
func (ds *DiskStore) PutDelegation(rec *DelegationRecord) error {
	if rec == nil || rec.ID.IsZero() {
		return errors.New("valid delegation record required")
	}
	cp := *rec
	cp.refreshFormatted()
	fr := &diskFrame{
		Type:       "delegation",
		Delegation: &cp,
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	off, err := ds.appendFrameLocked(fr)
	if err != nil {
		return err
	}
	ds.indexDelegationLocked(&cp, off)
	return nil
}

// Get retrieves a DelegationRecord by its canonical DelegationID.
func (ds *DiskStore) Get(id pqcrypto.Hash) (*DelegationRecord, bool) {
	if id.IsZero() {
		return nil, false
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.getLocked(id)
}

// RecordUsedBond persists a consumed zk-STARK bond_tx hash for anti-replay across restarts.
func (ds *DiskStore) RecordUsedBond(h pqcrypto.Hash) error {
	if h.IsZero() {
		return nil
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if _, exists := ds.usedBonds[h]; exists {
		return nil
	}
	if _, err := ds.appendFrameLocked(&diskFrame{Type: "used_bond", UsedBond: h}); err != nil {
		return err
	}
	ds.usedBonds[h] = struct{}{}
	return nil
}

// HasUsedBond reports whether bond_tx hash h has already been consumed.
func (ds *DiskStore) HasUsedBond(h pqcrypto.Hash) bool {
	if h.IsZero() {
		return false
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	_, ok := ds.usedBonds[h]
	return ok
}

// ListByDelegator returns delegations belonging to delegatorFilter (or all if zero) in O(k).
func (ds *DiskStore) ListByDelegator(delegatorFilter pqcrypto.Hash) []*DelegationRecord {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if delegatorFilter.IsZero() {
		return ds.allDelegationsLocked()
	}
	ids := ds.byDelegator[delegatorFilter]
	out := make([]*DelegationRecord, 0, len(ids))
	for id := range ids {
		if rec, ok := ds.getLocked(id); ok {
			out = append(out, rec)
		}
	}
	return out
}

// ListByValidator returns all delegations associated with validatorID in O(k).
func (ds *DiskStore) ListByValidator(validatorID pqcrypto.Hash) []*DelegationRecord {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ids := ds.byValidator[validatorID]
	out := make([]*DelegationRecord, 0, len(ids))
	for id := range ids {
		if rec, ok := ds.getLocked(id); ok {
			out = append(out, rec)
		}
	}
	return out
}

func (ds *DiskStore) allDelegationsLocked() []*DelegationRecord {
	out := make([]*DelegationRecord, 0, len(ds.delOffset))
	for id := range ds.delOffset {
		if rec, ok := ds.getLocked(id); ok {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID.Hex() < out[j].ID.Hex()
	})
	return out
}

// AllDelegations returns all stored delegations deterministically sorted by ID.
func (ds *DiskStore) AllDelegations() []*DelegationRecord {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.allDelegationsLocked()
}

// AllUsedBonds returns all consumed bond hashes deterministically sorted by hex.
func (ds *DiskStore) AllUsedBonds() []pqcrypto.Hash {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	out := make([]pqcrypto.Hash, 0, len(ds.usedBonds))
	for h := range ds.usedBonds {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Hex() < out[j].Hex()
	})
	return out
}

// ValidatorTotals returns copies of active delegated totals and active delegator counts per validator.
func (ds *DiskStore) ValidatorTotals() (map[pqcrypto.Hash]uint64, map[pqcrypto.Hash]int) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	totals := make(map[pqcrypto.Hash]uint64, len(ds.valDelegated))
	counts := make(map[pqcrypto.Hash]int, len(ds.valDelCount))
	for k, v := range ds.valDelegated {
		totals[k] = v
	}
	for k, v := range ds.valDelCount {
		counts[k] = v
	}
	return totals, counts
}

// ReplaceAll atomically wipes delegations.dat and replaces all stored delegations and
// consumed bond hashes from a verified remote snapshot while keeping existing indexes clean.
func (ds *DiskStore) ReplaceAll(dels []*DelegationRecord, usedBonds []pqcrypto.Hash) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.closed || ds.f == nil {
		return errors.New("staking disk store is closed")
	}
	if err := ds.f.Truncate(0); err != nil {
		return fmt.Errorf("truncate staking delegations.dat: %w", err)
	}
	ds.fileSize = 0
	ds.delOffset = make(map[pqcrypto.Hash]int64, len(dels))
	ds.byDelegator = make(map[pqcrypto.Hash]map[pqcrypto.Hash]struct{})
	ds.byValidator = make(map[pqcrypto.Hash]map[pqcrypto.Hash]struct{})
	ds.activeAmount = make(map[pqcrypto.Hash]uint64)
	ds.activeValidator = make(map[pqcrypto.Hash]pqcrypto.Hash)
	ds.valDelegated = make(map[pqcrypto.Hash]uint64)
	ds.valDelCount = make(map[pqcrypto.Hash]int)
	ds.usedBonds = make(map[pqcrypto.Hash]struct{}, len(usedBonds))
	ds.hotCache = make(map[pqcrypto.Hash]*DelegationRecord)
	ds.hotOrder = nil

	for _, d := range dels {
		if d == nil || d.ID.IsZero() {
			continue
		}
		cp := *d
		cp.refreshFormatted()
		off, err := ds.appendFrameLocked(&diskFrame{
			Type:       "delegation",
			Delegation: &cp,
		})
		if err != nil {
			return err
		}
		ds.indexDelegationLocked(&cp, off)
	}
	for _, h := range usedBonds {
		if h.IsZero() {
			continue
		}
		if _, exists := ds.usedBonds[h]; exists {
			continue
		}
		if _, err := ds.appendFrameLocked(&diskFrame{Type: "used_bond", UsedBond: h}); err != nil {
			return err
		}
		ds.usedBonds[h] = struct{}{}
	}
	return ds.f.Sync()
}

// Count returns total persisted delegation records.
func (ds *DiskStore) Count() int {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return len(ds.delOffset)
}

// Stats returns live DiskStore metrics.
func (ds *DiskStore) Stats() DiskStats {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return DiskStats{
		Enabled:           !ds.closed,
		TotalDelegations:  len(ds.delOffset),
		ActiveDelegations: len(ds.activeAmount),
		HotCacheEntries:   len(ds.hotCache),
		DiskBytes:         ds.fileSize,
		UsedBonds:         len(ds.usedBonds),
	}
}

// Close flushes and closes delegations.dat cleanly.
func (ds *DiskStore) Close() error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.closed {
		return nil
	}
	ds.closed = true
	if ds.f != nil {
		_ = ds.f.Sync()
		err := ds.f.Close()
		ds.f = nil
		return err
	}
	return nil
}

func delegationEqual(a, b *DelegationRecord) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ID == b.ID &&
		a.DelegatorPKHash == b.DelegatorPKHash &&
		a.RewardAddress == b.RewardAddress &&
		a.ValidatorID == b.ValidatorID &&
		a.AmountAtomic == b.AmountAtomic &&
		a.BondTxHash == b.BondTxHash &&
		a.BondVerified == b.BondVerified &&
		a.RewardDebtE12 == b.RewardDebtE12 &&
		a.PendingRewardsAtomic == b.PendingRewardsAtomic &&
		a.TotalClaimedAtomic == b.TotalClaimedAtomic &&
		a.Status == b.Status &&
		a.DelegatedHeight == b.DelegatedHeight &&
		a.UnbondCompleteHeight == b.UnbondCompleteHeight &&
		a.SlashedCount == b.SlashedCount
}
