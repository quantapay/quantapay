package directory

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/pqcrypto"
)

const (
	diskRecordMagic    = "QDR1"
	diskFrameHeaderLen = 12 // 4B magic + 4B payload len + 4B CRC32
	diskHotCacheMax    = 4096
	maxDiskFrameBytes  = 1 << 20 // 1 MiB safety cap per directory frame
)

type diskFrame struct {
	Type      string        `json:"type"` // "record" | "fee_tx"
	Record    *Record       `json:"record,omitempty"`
	OldHandle string        `json:"old_handle,omitempty"`
	FeeTx     pqcrypto.Hash `json:"fee_tx,omitempty"`
}

// DiskStats summarizes pure-Go disk-backed directory storage usage.
type DiskStats struct {
	Enabled         bool  `json:"enabled"`
	TotalPointers   int   `json:"total_pointers"`
	TotalHandles    int   `json:"total_handles"`
	HotCacheEntries int   `json:"hot_cache_entries"`
	DiskBytes       int64 `json:"disk_bytes"`
	UsedFeeTxs      int   `json:"used_fee_txs"`
}

// DiskStore persists directory records on disk using a crash-safe, CRC32-verified
// append-only log (records.dat) plus compact 32-byte pointer offsets and a bounded hot cache.
type DiskStore struct {
	mu          sync.Mutex
	dir         string
	f           *os.File
	fileSize    int64
	ptrOffset   map[[32]byte]int64
	handleToPtr map[string][32]byte
	usedFeeTxs  map[pqcrypto.Hash]struct{}
	hotCache    map[[32]byte]*Record
	hotOrder    [][32]byte
	closed      bool
}

func ptrToDigest(ptr string) ([32]byte, error) {
	var d [32]byte
	s := strings.ToLower(strings.TrimSpace(ptr))
	if !IsShortPointer(s) {
		return d, errors.New("invalid qtp1s pointer")
	}
	raw, err := hex.DecodeString(s[len(ShortPointerPrefix):])
	if err != nil || len(raw) != 32 {
		return d, errors.New("invalid qtp1s hex payload")
	}
	copy(d[:], raw)
	return d, nil
}

// OpenDiskStore opens (or initializes) a crash-safe directory DiskStore inside dir,
// performing torn-tail CRC32 recovery if an ungraceful shutdown occurred mid-append.
func OpenDiskStore(dir string) (*DiskStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("directory disk store dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir directory_kv: %w", err)
	}
	path := filepath.Join(dir, "records.dat")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open directory records.dat: %w", err)
	}
	ds := &DiskStore{
		dir:         dir,
		f:           f,
		ptrOffset:   make(map[[32]byte]int64),
		handleToPtr: make(map[string][32]byte),
		usedFeeTxs:  make(map[pqcrypto.Hash]struct{}),
		hotCache:    make(map[[32]byte]*Record),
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
			return fmt.Errorf("truncate torn directory tail: %w", err)
		}
		_ = ds.f.Sync()
	}
	ds.fileSize = off
	return nil
}

func (ds *DiskStore) applyFrameIndexLocked(fr *diskFrame, frameOffset int64) {
	switch fr.Type {
	case "record":
		if fr.Record == nil {
			return
		}
		d, err := ptrToDigest(fr.Record.Pointer)
		if err != nil {
			return
		}
		if fr.OldHandle != "" && fr.OldHandle != fr.Record.Handle {
			if curD, ok := ds.handleToPtr[fr.OldHandle]; ok && curD == d {
				delete(ds.handleToPtr, fr.OldHandle)
			}
		}
		ds.ptrOffset[d] = frameOffset
		if fr.Record.Handle != "" {
			ds.handleToPtr[fr.Record.Handle] = d
		}
		ds.putHotLocked(d, fr.Record)
	case "fee_tx":
		if !fr.FeeTx.IsZero() {
			ds.usedFeeTxs[fr.FeeTx] = struct{}{}
		}
	}
}

func (ds *DiskStore) putHotLocked(d [32]byte, rec *Record) {
	if rec == nil {
		return
	}
	cp := *rec
	if _, exists := ds.hotCache[d]; !exists {
		if len(ds.hotCache) >= diskHotCacheMax && len(ds.hotOrder) > 0 {
			evict := ds.hotOrder[0]
			ds.hotOrder = ds.hotOrder[1:]
			delete(ds.hotCache, evict)
		}
		ds.hotOrder = append(ds.hotOrder, d)
	}
	ds.hotCache[d] = &cp
}

func (ds *DiskStore) appendFrameLocked(fr *diskFrame) (int64, error) {
	if ds.closed || ds.f == nil {
		return 0, errors.New("directory disk store is closed")
	}
	payload, err := json.Marshal(fr)
	if err != nil {
		return 0, err
	}
	if len(payload) > maxDiskFrameBytes {
		return 0, errors.New("directory frame exceeds max size")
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

func (ds *DiskStore) readRecordAtLocked(off int64) (*Record, error) {
	hdr := make([]byte, diskFrameHeaderLen)
	if _, err := ds.f.ReadAt(hdr, off); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != diskRecordMagic {
		return nil, errors.New("invalid directory frame magic")
	}
	n := binary.LittleEndian.Uint32(hdr[4:8])
	wantCRC := binary.LittleEndian.Uint32(hdr[8:12])
	if n == 0 || n > maxDiskFrameBytes {
		return nil, errors.New("invalid directory frame length")
	}
	payload := make([]byte, n)
	if _, err := ds.f.ReadAt(payload, off+diskFrameHeaderLen); err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(payload) != wantCRC {
		return nil, errors.New("directory frame CRC32 mismatch")
	}
	var fr diskFrame
	if err := json.Unmarshal(payload, &fr); err != nil {
		return nil, err
	}
	if fr.Record == nil {
		return nil, errors.New("missing record in directory frame")
	}
	return fr.Record, nil
}

func (ds *DiskStore) getByDigestLocked(d [32]byte) (*Record, bool) {
	if rec, ok := ds.hotCache[d]; ok {
		cp := *rec
		return &cp, true
	}
	off, ok := ds.ptrOffset[d]
	if !ok {
		return nil, false
	}
	rec, err := ds.readRecordAtLocked(off)
	if err != nil {
		return nil, false
	}
	ds.putHotLocked(d, rec)
	cp := *rec
	return &cp, true
}

// PutRecord atomically appends rec (and optional superseded handle link) to records.dat.
func (ds *DiskStore) PutRecord(rec *Record, oldHandle string) error {
	if rec == nil {
		return errors.New("nil record")
	}
	d, err := ptrToDigest(rec.Pointer)
	if err != nil {
		return err
	}
	cp := *rec
	fr := &diskFrame{
		Type:      "record",
		Record:    &cp,
		OldHandle: oldHandle,
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	off, err := ds.appendFrameLocked(fr)
	if err != nil {
		return err
	}
	if oldHandle != "" && oldHandle != cp.Handle {
		if curD, ok := ds.handleToPtr[oldHandle]; ok && curD == d {
			delete(ds.handleToPtr, oldHandle)
		}
	}
	ds.ptrOffset[d] = off
	if cp.Handle != "" {
		ds.handleToPtr[cp.Handle] = d
	}
	ds.putHotLocked(d, &cp)
	return nil
}

// RecordFeeTx persists a consumed FeeTx SigHash for replay protection across restarts.
func (ds *DiskStore) RecordFeeTx(h pqcrypto.Hash) error {
	if h.IsZero() {
		return nil
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if _, exists := ds.usedFeeTxs[h]; exists {
		return nil
	}
	if _, err := ds.appendFrameLocked(&diskFrame{Type: "fee_tx", FeeTx: h}); err != nil {
		return err
	}
	ds.usedFeeTxs[h] = struct{}{}
	return nil
}

// HasFeeTx reports whether a FeeTx SigHash has already been consumed on-chain.
func (ds *DiskStore) HasFeeTx(h pqcrypto.Hash) bool {
	if h.IsZero() {
		return false
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	_, ok := ds.usedFeeTxs[h]
	return ok
}

// GetByPointer resolves a 69-char qtp1s... pointer from hot cache or disk.
func (ds *DiskStore) GetByPointer(ptr string) (*Record, bool) {
	d, err := ptrToDigest(ptr)
	if err != nil {
		return nil, false
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.getByDigestLocked(d)
}

// GetByHandle resolves a normalized handle from disk-backed index.
func (ds *DiskStore) GetByHandle(handle string) (*Record, bool) {
	h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(handle)), "@")
	if h == "" {
		return nil, false
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	d, ok := ds.handleToPtr[h]
	if !ok {
		return nil, false
	}
	return ds.getByDigestLocked(d)
}

// ReplaceAll atomically wipes records.dat and replaces all stored pointers, handles, and
// consumed fee transaction hashes from a verified remote snapshot.
func (ds *DiskStore) ReplaceAll(recs []*Record, usedFeeTxs []pqcrypto.Hash) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.closed || ds.f == nil {
		return errors.New("directory disk store is closed")
	}
	if err := ds.f.Truncate(0); err != nil {
		return fmt.Errorf("truncate directory records.dat: %w", err)
	}
	ds.fileSize = 0
	ds.ptrOffset = make(map[[32]byte]int64, len(recs))
	ds.handleToPtr = make(map[string][32]byte, len(recs))
	ds.usedFeeTxs = make(map[pqcrypto.Hash]struct{}, len(usedFeeTxs))
	ds.hotCache = make(map[[32]byte]*Record)
	ds.hotOrder = nil

	for _, rec := range recs {
		if rec == nil || !IsShortPointer(rec.Pointer) {
			continue
		}
		if err := VerifyPointer(rec.Pointer, rec.Address); err != nil {
			continue
		}
		d, err := ptrToDigest(rec.Pointer)
		if err != nil {
			continue
		}
		cp := *rec
		off, err := ds.appendFrameLocked(&diskFrame{
			Type:   "record",
			Record: &cp,
		})
		if err != nil {
			return err
		}
		ds.ptrOffset[d] = off
		if cp.Handle != "" {
			ds.handleToPtr[cp.Handle] = d
		}
		ds.putHotLocked(d, &cp)
	}
	for _, h := range usedFeeTxs {
		if h.IsZero() {
			continue
		}
		if _, exists := ds.usedFeeTxs[h]; exists {
			continue
		}
		if _, err := ds.appendFrameLocked(&diskFrame{Type: "fee_tx", FeeTx: h}); err != nil {
			return err
		}
		ds.usedFeeTxs[h] = struct{}{}
	}
	return ds.f.Sync()
}

// Count returns total pointers and active handles stored on disk.
func (ds *DiskStore) Count() (ptrs, handles int) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return len(ds.ptrOffset), len(ds.handleToPtr)
}

// AllRecords returns up to limit records sorted with named @handles first.
func (ds *DiskStore) AllRecords(limit int) []*Record {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	out := make([]*Record, 0, len(ds.ptrOffset))
	for d := range ds.ptrOffset {
		if rec, ok := ds.getByDigestLocked(d); ok {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		hi, hj := out[i].Handle != "", out[j].Handle != ""
		if hi != hj {
			return hi
		}
		if out[i].Handle != out[j].Handle {
			return out[i].Handle < out[j].Handle
		}
		return out[i].RegisteredHeight > out[j].RegisteredHeight
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Snapshot exports all records and consumed FeeTx hashes from disk.
func (ds *DiskStore) Snapshot() *Snapshot {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	recs := make([]*Record, 0, len(ds.ptrOffset))
	for d := range ds.ptrOffset {
		if rec, ok := ds.getByDigestLocked(d); ok {
			recs = append(recs, rec)
		}
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].Pointer < recs[j].Pointer
	})
	fees := make([]pqcrypto.Hash, 0, len(ds.usedFeeTxs))
	for h := range ds.usedFeeTxs {
		fees = append(fees, h)
	}
	sort.Slice(fees, func(i, j int) bool {
		return fees[i].Hex() < fees[j].Hex()
	})
	return &Snapshot{
		Records:    recs,
		UsedFeeTxs: fees,
	}
}

// Stats returns live DiskStore telemetry.
func (ds *DiskStore) Stats() DiskStats {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return DiskStats{
		Enabled:         !ds.closed,
		TotalPointers:   len(ds.ptrOffset),
		TotalHandles:    len(ds.handleToPtr),
		HotCacheEntries: len(ds.hotCache),
		DiskBytes:       ds.fileSize,
		UsedFeeTxs:      len(ds.usedFeeTxs),
	}
}

// Close flushes and closes the underlying records.dat file handle cleanly.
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

var _ = io.EOF
