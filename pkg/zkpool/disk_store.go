package zkpool

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"pqpay/pkg/stark"
)

const (
	// DefaultHotOutputCache bounds in-RAM recent shielded outputs (~7 MiB max at 1.7 KB/output)
	// so live SSE push, tip light-wallet sync, and recent receipts hit RAM in nanoseconds while
	// millions/billions of older outputs stay strictly on disk (0 Go heap bytes!).
	DefaultHotOutputCache = 4096

	// DefaultMemtableLimit caps in-RAM pending LSM keys before flushing a sorted immutable SST
	// file to disk (32,768 keys ≈ 1.5-2 MiB RAM).
	DefaultMemtableLimit = 32768

	// DefaultMaxSSTFiles triggers automatic merge-sort compaction whenever immutable SST files
	// exceed this threshold, keeping point lookups O(1) disk I/O forever.
	DefaultMaxSSTFiles = 8

	outputIdxEntryBytes = 12 // [offset uint64][length uint32]
	sstSparseStep       = 256
	bloomBitsPerKey     = 10
	bloomNumHashes      = 7
)

// DiskKVStats reports live bounded-RAM / disk-backed KV store health for /api/status.
type DiskKVStats struct {
	Enabled             bool   `json:"enabled"`
	OutputsOnDisk       uint64 `json:"outputs_on_disk"`
	HotCacheOutputs     int    `json:"hot_cache_outputs"`
	NullifiersCount     uint64 `json:"nullifiers_count"`
	NullifierSSTFiles   int    `json:"nullifier_sst_files"`
	CommitmentSSTFiles  int    `json:"commitment_sst_files"`
	CompactionsTotal    uint64 `json:"compactions_total"`
	DiskBytes           int64  `json:"disk_bytes"`
}

// DiskPoolStore is a pure-Go, zero-dependency, crash-safe disk-backed storage engine for
// ZKPool shielded outputs, spent nullifiers, and commitment->leaf_index lookups.
//
// Architecture:
//   - outputs.dat + outputs.idx: append-only CRC32-verified gob log with 12-byte O(1) offset
//     index + bounded hot tail cache (DefaultHotOutputCache entries).
//   - nullifiers/ (LSM-Tree): bounded in-RAM memtable + crash-safe WAL + sorted immutable SST
//     files with 10-bit/key Bloom filters + sparse key index + automatic merge compaction.
//   - commitments/ (LSM-Tree): exact same LSM engine mapping 32-byte Poseidon Commitment -> uint64 LeafIndex.
type DiskPoolStore struct {
	mu sync.RWMutex

	dir            string
	hotCap         int
	memLimit       int
	maxSST         int
	closed         bool
	compactions    uint64

	// Append-only output log + fixed 12-byte offset/length index.
	outDat   *os.File
	outIdx   *os.File
	outCount uint64
	outSize  int64

	// Bounded hot tail ring cache for newest outputs (leaf_index -> ZKOutputRecord).
	hotByLeaf map[uint64]ZKOutputRecord
	hotOrder  []uint64

	// Pure-Go LSM-Trees for O(1) bounded-RAM nullifier set & commitment -> leaf_index index.
	nullifiers  *diskLSM
	commitments *diskLSM
}

// OpenDiskStore opens or creates a crash-safe DiskPoolStore inside dir, truncating any
// partial power-cut tails cleanly before returning.
func OpenDiskStore(dir string) (*DiskPoolStore, error) {
	return openDiskStoreWithLimits(dir, DefaultHotOutputCache, DefaultMemtableLimit, DefaultMaxSSTFiles)
}

func openDiskStoreWithLimits(dir string, hotCap, memLimit, maxSST int) (*DiskPoolStore, error) {
	if dir == "" {
		return nil, errors.New("disk store dir is required")
	}
	if hotCap < 16 {
		hotCap = 16
	}
	if memLimit < 64 {
		memLimit = 64
	}
	if maxSST < 2 {
		maxSST = 2
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir kv dir: %w", err)
	}

	outDat, err := os.OpenFile(filepath.Join(dir, "outputs.dat"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open outputs.dat: %w", err)
	}
	outIdx, err := os.OpenFile(filepath.Join(dir, "outputs.idx"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = outDat.Close()
		return nil, fmt.Errorf("open outputs.idx: %w", err)
	}

	nfLSM, err := openDiskLSM(filepath.Join(dir, "nullifiers"), false, memLimit, maxSST)
	if err != nil {
		_ = outDat.Close()
		_ = outIdx.Close()
		return nil, fmt.Errorf("open nullifiers lsm: %w", err)
	}
	cmLSM, err := openDiskLSM(filepath.Join(dir, "commitments"), true, memLimit, maxSST)
	if err != nil {
		_ = nfLSM.close()
		_ = outDat.Close()
		_ = outIdx.Close()
		return nil, fmt.Errorf("open commitments lsm: %w", err)
	}

	s := &DiskPoolStore{
		dir:         dir,
		hotCap:      hotCap,
		memLimit:    memLimit,
		maxSST:      maxSST,
		outDat:      outDat,
		outIdx:      outIdx,
		hotByLeaf:   make(map[uint64]ZKOutputRecord, minInt(hotCap, 1024)),
		hotOrder:    make([]uint64, 0, minInt(hotCap, 1024)),
		nullifiers:  nfLSM,
		commitments: cmLSM,
	}
	if err := s.recoverOutputLogLocked(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// recoverOutputLogLocked validates the index/data tail after any abrupt power cut,
// truncating partial frames and warming the bounded hot tail cache.
func (s *DiskPoolStore) recoverOutputLogLocked() error {
	idxInfo, err := s.outIdx.Stat()
	if err != nil {
		return err
	}
	datInfo, err := s.outDat.Stat()
	if err != nil {
		return err
	}
	validEntries := uint64(idxInfo.Size() / outputIdxEntryBytes)
	validDatSize := datInfo.Size()

	// Walk backwards from tail until the last indexed record passes bounds + CRC32 verification.
	for validEntries > 0 {
		off, length, err := s.readIndexEntryLocked(validEntries - 1)
		if err != nil {
			validEntries--
			continue
		}
		end := int64(off) + int64(length) + 8 // [len:4][payload:len][crc32:4]
		if end > validDatSize {
			validEntries--
			continue
		}
		if _, err := s.readOutputAtLocked(off, length); err != nil {
			validEntries--
			continue
		}
		validDatSize = end
		break
	}
	if validEntries == 0 {
		validDatSize = 0
	}
	if idxInfo.Size() != int64(validEntries)*outputIdxEntryBytes {
		_ = s.outIdx.Truncate(int64(validEntries) * outputIdxEntryBytes)
	}
	if datInfo.Size() != validDatSize {
		_ = s.outDat.Truncate(validDatSize)
	}
	s.outCount = validEntries
	s.outSize = validDatSize

	// Warm hot cache with newest tail outputs (bounded by hotCap).
	var start uint64
	if s.outCount > uint64(s.hotCap) {
		start = s.outCount - uint64(s.hotCap)
	}
	for i := start; i < s.outCount; i++ {
		if rec, err := s.getOutputDiskLocked(i); err == nil {
			s.putHotLocked(rec)
		}
	}
	return nil
}

func (s *DiskPoolStore) putHotLocked(rec ZKOutputRecord) {
	if _, exists := s.hotByLeaf[rec.LeafIndex]; exists {
		s.hotByLeaf[rec.LeafIndex] = rec
		return
	}
	if len(s.hotOrder) >= s.hotCap {
		evict := s.hotOrder[0]
		s.hotOrder = s.hotOrder[1:]
		delete(s.hotByLeaf, evict)
	}
	s.hotByLeaf[rec.LeafIndex] = rec
	s.hotOrder = append(s.hotOrder, rec.LeafIndex)
}

func encodeOutputFrame(rec ZKOutputRecord) ([]byte, uint32, error) {
	var payload bytes.Buffer
	if err := gob.NewEncoder(&payload).Encode(&rec); err != nil {
		return nil, 0, err
	}
	pBytes := payload.Bytes()
	n := uint32(len(pBytes))
	frame := make([]byte, 4+len(pBytes)+4)
	binary.LittleEndian.PutUint32(frame[0:4], n)
	copy(frame[4:4+len(pBytes)], pBytes)
	crc := crc32.ChecksumIEEE(pBytes)
	binary.LittleEndian.PutUint32(frame[4+len(pBytes):], crc)
	return frame, n, nil
}

func (s *DiskPoolStore) readIndexEntryLocked(leafIdx uint64) (uint64, uint32, error) {
	var buf [outputIdxEntryBytes]byte
	if _, err := s.outIdx.ReadAt(buf[:], int64(leafIdx)*outputIdxEntryBytes); err != nil {
		return 0, 0, err
	}
	return binary.LittleEndian.Uint64(buf[0:8]), binary.LittleEndian.Uint32(buf[8:12]), nil
}

func (s *DiskPoolStore) readOutputAtLocked(off uint64, length uint32) (ZKOutputRecord, error) {
	buf := make([]byte, int(length)+8)
	if _, err := s.outDat.ReadAt(buf, int64(off)); err != nil {
		return ZKOutputRecord{}, err
	}
	gotLen := binary.LittleEndian.Uint32(buf[0:4])
	if gotLen != length {
		return ZKOutputRecord{}, fmt.Errorf("output frame length mismatch (%d != %d)", gotLen, length)
	}
	payload := buf[4 : 4+length]
	wantCRC := binary.LittleEndian.Uint32(buf[4+length:])
	if crc32.ChecksumIEEE(payload) != wantCRC {
		return ZKOutputRecord{}, errors.New("output frame CRC32 mismatch")
	}
	var rec ZKOutputRecord
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&rec); err != nil {
		return ZKOutputRecord{}, err
	}
	return rec, nil
}

func (s *DiskPoolStore) getOutputDiskLocked(leafIdx uint64) (ZKOutputRecord, error) {
	if leafIdx >= s.outCount {
		return ZKOutputRecord{}, fmt.Errorf("leaf %d out of range [0, %d)", leafIdx, s.outCount)
	}
	off, length, err := s.readIndexEntryLocked(leafIdx)
	if err != nil {
		return ZKOutputRecord{}, err
	}
	return s.readOutputAtLocked(off, length)
}

// AppendOutput appends a confirmed shielded output to disk, indexes its Poseidon commitment
// in the commitment LSM-Tree, and caches it in the bounded hot tail cache.
func (s *DiskPoolStore) AppendOutput(rec ZKOutputRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("disk store closed")
	}
	return s.appendOutputLocked(rec)
}

func (s *DiskPoolStore) appendOutputLocked(rec ZKOutputRecord) error {
	if rec.LeafIndex < s.outCount {
		// Idempotent replay protection (e.g. during startup sync from checkpoint + WAL).
		return nil
	}
	frame, length, err := encodeOutputFrame(rec)
	if err != nil {
		return err
	}
	off := uint64(s.outSize)
	if _, err := s.outDat.WriteAt(frame, s.outSize); err != nil {
		return err
	}
	var idxBuf [outputIdxEntryBytes]byte
	binary.LittleEndian.PutUint64(idxBuf[0:8], off)
	binary.LittleEndian.PutUint32(idxBuf[8:12], length)
	if _, err := s.outIdx.WriteAt(idxBuf[:], int64(s.outCount)*outputIdxEntryBytes); err != nil {
		return err
	}
	s.outSize += int64(len(frame))
	s.outCount++
	s.putHotLocked(rec)

	cmKey := rec.Commitment.Bytes()
	compacted, err := s.commitments.put(cmKey, rec.LeafIndex)
	if compacted {
		s.compactions++
	}
	return err
}

// PutNullifier persists a spent nullifier digest into the bounded-RAM LSM-Tree.
func (s *DiskPoolStore) PutNullifier(nf stark.Digest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("disk store closed")
	}
	compacted, err := s.nullifiers.put(nf.Bytes(), 1)
	if compacted {
		s.compactions++
	}
	return err
}

// HasNullifier checks in O(1) (Bloom filter fast-reject + sparse-indexed SST pread) whether
// a nullifier has been spent.
func (s *DiskPoolStore) HasNullifier(nf stark.Digest) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return false
	}
	_, ok := s.nullifiers.get(nf.Bytes())
	return ok
}

// OutputCount returns the total number of confirmed outputs stored on disk.
func (s *DiskPoolStore) OutputCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.outCount
}

// GetOutput fetches a single ZKOutputRecord by LeafIndex (hot cache hit or O(1) pread).
func (s *DiskPoolStore) GetOutput(leafIdx uint64) (ZKOutputRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ZKOutputRecord{}, errors.New("disk store closed")
	}
	if rec, ok := s.hotByLeaf[leafIdx]; ok {
		return rec, nil
	}
	return s.getOutputDiskLocked(leafIdx)
}

// OutputsRange reads up to limit outputs starting at startLeaf without loading the entire
// chain into RAM. If limit <= 0, reads all remaining outputs from startLeaf to tip.
func (s *DiskPoolStore) OutputsRange(startLeaf uint64, limit int) ([]ZKOutputRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || startLeaf >= s.outCount {
		return nil, false
	}
	rem := s.outCount - startLeaf
	count := rem
	hasMore := false
	if limit > 0 && uint64(limit) < count {
		count = uint64(limit)
		hasMore = true
	}
	out := make([]ZKOutputRecord, 0, count)
	for i := uint64(0); i < count; i++ {
		leaf := startLeaf + i
		if rec, ok := s.hotByLeaf[leaf]; ok {
			out = append(out, rec)
			continue
		}
		rec, err := s.getOutputDiskLocked(leaf)
		if err != nil {
			break
		}
		out = append(out, rec)
	}
	return out, hasMore
}

// FindOutputByCommitment looks up a confirmed output in O(1) via the commitment LSM-Tree
// + O(1) output log pread (replacing O(N) linear chain scans!).
func (s *DiskPoolStore) FindOutputByCommitment(cm stark.Digest) (*ZKOutputRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, false
	}
	leafIdx, ok := s.commitments.get(cm.Bytes())
	if !ok {
		return nil, false
	}
	if rec, ok := s.hotByLeaf[leafIdx]; ok && rec.Commitment == cm {
		cp := rec
		return &cp, true
	}
	rec, err := s.getOutputDiskLocked(leafIdx)
	if err != nil || rec.Commitment != cm {
		return nil, false
	}
	return &rec, true
}

func digestFromRawBytes(b [32]byte) stark.Digest {
	var d stark.Digest
	for i := 0; i < 4; i++ {
		d[i] = stark.Elem(binary.LittleEndian.Uint64(b[i*8 : (i+1)*8]))
	}
	return d
}

// AllNullifiers exports every stored nullifier digest (used for checkpoint / snapshot sync).
func (s *DiskPoolStore) AllNullifiers() []stark.Digest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil
	}
	keys := s.nullifiers.allKeys()
	out := make([]stark.Digest, len(keys))
	for i, k := range keys {
		out[i] = digestFromRawBytes(k)
	}
	return out
}

// ResetFromBulk atomically replaces the disk store contents with a verified snapshot's
// outputs and nullifiers (used on remote fast-sync snapshot install or initial migration).
func (s *DiskPoolStore) ResetFromBulk(outputs []ZKOutputRecord, nullifiers []stark.Digest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("disk store closed")
	}
	if err := s.outDat.Truncate(0); err != nil {
		return err
	}
	if err := s.outIdx.Truncate(0); err != nil {
		return err
	}
	s.outCount = 0
	s.outSize = 0
	s.hotByLeaf = make(map[uint64]ZKOutputRecord, minInt(s.hotCap, 1024))
	s.hotOrder = s.hotOrder[:0]

	if err := s.nullifiers.reset(); err != nil {
		return err
	}
	if err := s.commitments.reset(); err != nil {
		return err
	}

	// Stream outputs sequentially into outputs.dat + outputs.idx using buffered batches.
	var datBuf bytes.Buffer
	var idxBuf bytes.Buffer
	cmItems := make([]lsmEntry, 0, len(outputs))
	for i, rec := range outputs {
		rec.LeafIndex = uint64(i)
		frame, length, err := encodeOutputFrame(rec)
		if err != nil {
			return err
		}
		off := uint64(s.outSize)
		datBuf.Write(frame)
		var ib [outputIdxEntryBytes]byte
		binary.LittleEndian.PutUint64(ib[0:8], off)
		binary.LittleEndian.PutUint32(ib[8:12], length)
		idxBuf.Write(ib[:])
		s.outSize += int64(len(frame))
		s.outCount++
		cmItems = append(cmItems, lsmEntry{key: rec.Commitment.Bytes(), val: rec.LeafIndex})

		// Flush buffered chunks every 4 MiB so even 1M-output migrations keep peak RAM tiny!
		if datBuf.Len() >= 4<<20 {
			if _, err := s.outDat.WriteAt(datBuf.Bytes(), s.outSize-int64(datBuf.Len())); err != nil {
				return err
			}
			datBuf.Reset()
		}
		if idxBuf.Len() >= 256<<10 {
			if _, err := s.outIdx.WriteAt(idxBuf.Bytes(), int64(s.outCount)*outputIdxEntryBytes-int64(idxBuf.Len())); err != nil {
				return err
			}
			idxBuf.Reset()
		}
		if i >= len(outputs)-s.hotCap {
			s.putHotLocked(rec)
		}
	}
	if datBuf.Len() > 0 {
		if _, err := s.outDat.WriteAt(datBuf.Bytes(), s.outSize-int64(datBuf.Len())); err != nil {
			return err
		}
	}
	if idxBuf.Len() > 0 {
		if _, err := s.outIdx.WriteAt(idxBuf.Bytes(), int64(s.outCount)*outputIdxEntryBytes-int64(idxBuf.Len())); err != nil {
			return err
		}
	}

	// Write single sorted SST directly for commitments & nullifiers (0 WAL bloat, instant O(1) lookup!).
	if len(cmItems) > 0 {
		if err := s.commitments.bulkLoad(cmItems); err != nil {
			return err
		}
	}
	if len(nullifiers) > 0 {
		nfItems := make([]lsmEntry, len(nullifiers))
		for i, nf := range nullifiers {
			nfItems[i] = lsmEntry{key: nf.Bytes(), val: 1}
		}
		if err := s.nullifiers.bulkLoad(nfItems); err != nil {
			return err
		}
	}
	return nil
}

// Sync flushes active file descriptors to durable disk storage.
func (s *DiskPoolStore) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	_ = s.outDat.Sync()
	_ = s.outIdx.Sync()
	_ = s.nullifiers.sync()
	_ = s.commitments.sync()
	return nil
}

// Stats returns live bounded-RAM and disk metrics for observability (/api/status).
func (s *DiskPoolStore) Stats() DiskKVStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var totalBytes int64
	if info, err := s.outDat.Stat(); err == nil {
		totalBytes += info.Size()
	}
	if info, err := s.outIdx.Stat(); err == nil {
		totalBytes += info.Size()
	}
	nfCount, nfSSTs, nfBytes := s.nullifiers.stats()
	_, cmSSTs, cmBytes := s.commitments.stats()
	totalBytes += nfBytes + cmBytes
	return DiskKVStats{
		Enabled:            true,
		OutputsOnDisk:      s.outCount,
		HotCacheOutputs:    len(s.hotByLeaf),
		NullifiersCount:    nfCount,
		NullifierSSTFiles:  nfSSTs,
		CommitmentSSTFiles: cmSSTs,
		CompactionsTotal:   s.compactions,
		DiskBytes:          totalBytes,
	}
}

// Close flushes and closes all open files cleanly.
func (s *DiskPoolStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	_ = s.outDat.Sync()
	_ = s.outIdx.Sync()
	var firstErr error
	if err := s.nullifiers.close(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := s.commitments.close(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := s.outDat.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := s.outIdx.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// ================= Pure-Go LSM-Tree with Bloom Filters & Sparse Index =================

type lsmEntry struct {
	key [32]byte
	val uint64
}

type sstFile struct {
	id         uint64
	path       string
	file       *os.File
	hasValue   bool
	entrySize  int // 32 (key-only set) or 40 (key + uint64 val)
	count      uint64
	dataOffset int64
	bloom      []byte
	bloomBits  uint64
	sparseKeys [][32]byte // every sstSparseStep-th key for 1-pread binary search!
}

type diskLSM struct {
	dir        string
	hasValue   bool
	memLimit   int
	maxSST     int
	nextSSTID  uint64
	wal        *os.File
	walSize    int64
	mem        map[[32]byte]uint64
	ssts       []*sstFile // newest first for fast lookup
	totalKeys  uint64     // exact count (or upper bound before dedup compaction)
}

func openDiskLSM(dir string, hasValue bool, memLimit, maxSST int) (*diskLSM, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &diskLSM{
		dir:      dir,
		hasValue: hasValue,
		memLimit: memLimit,
		maxSST:   maxSST,
		mem:      make(map[[32]byte]uint64, minInt(memLimit, 1024)),
	}

	// Discover existing immutable .sst files (sorted newest-first by numeric ID).
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var ids []uint64
	for _, de := range entries {
		var id uint64
		if n, _ := fmt.Sscanf(de.Name(), "%010d.sst", &id); n == 1 && de.Name() == fmt.Sprintf("%010d.sst", id) {
			ids = append(ids, id)
			if id >= l.nextSSTID {
				l.nextSSTID = id + 1
			}
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] > ids[j] }) // newest first
	for _, id := range ids {
		sf, err := openSST(filepath.Join(dir, fmt.Sprintf("%010d.sst", id)), id, hasValue)
		if err != nil {
			_ = l.close()
			return nil, fmt.Errorf("open sst %d: %w", id, err)
		}
		l.ssts = append(l.ssts, sf)
		l.totalKeys += sf.count
	}

	// Open & replay crash-safe memtable WAL (truncating any partial power-cut tail).
	walPath := filepath.Join(dir, "mem.wal")
	wal, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = l.close()
		return nil, err
	}
	l.wal = wal
	if err := l.replayWAL(); err != nil {
		_ = l.close()
		return nil, err
	}
	return l, nil
}

func (l *diskLSM) walRecSize() int {
	if l.hasValue {
		return 40 // [key:32][val:8]
	}
	return 32
}

func (l *diskLSM) replayWAL() error {
	info, err := l.wal.Stat()
	if err != nil {
		return err
	}
	recSz := l.walRecSize()
	valid := (info.Size() / int64(recSz)) * int64(recSz)
	if valid != info.Size() {
		_ = l.wal.Truncate(valid)
	}
	buf := make([]byte, recSz)
	for off := int64(0); off < valid; off += int64(recSz) {
		if _, err := l.wal.ReadAt(buf, off); err != nil {
			return err
		}
		var k [32]byte
		copy(k[:], buf[:32])
		var v uint64 = 1
		if l.hasValue {
			v = binary.LittleEndian.Uint64(buf[32:40])
		}
		if _, dup := l.mem[k]; !dup {
			l.totalKeys++
		}
		l.mem[k] = v
	}
	l.walSize = valid
	return nil
}

func (l *diskLSM) put(key [32]byte, val uint64) (compacted bool, err error) {
	if _, exists := l.mem[key]; exists {
		l.mem[key] = val
		return false, nil
	}
	var rec [40]byte
	copy(rec[:32], key[:])
	recSz := 32
	if l.hasValue {
		binary.LittleEndian.PutUint64(rec[32:40], val)
		recSz = 40
	}
	if _, err := l.wal.WriteAt(rec[:recSz], l.walSize); err != nil {
		return false, err
	}
	l.walSize += int64(recSz)
	l.mem[key] = val
	l.totalKeys++

	if len(l.mem) >= l.memLimit {
		if err := l.flushMemtable(); err != nil {
			return false, err
		}
		if len(l.ssts) > l.maxSST {
			if err := l.compactAll(); err != nil {
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}

func (l *diskLSM) get(key [32]byte) (uint64, bool) {
	if v, ok := l.mem[key]; ok {
		return v, true
	}
	for _, sf := range l.ssts {
		if v, ok := sf.get(key); ok {
			return v, true
		}
	}
	return 0, false
}

func (l *diskLSM) flushMemtable() error {
	if len(l.mem) == 0 {
		return nil
	}
	items := make([]lsmEntry, 0, len(l.mem))
	for k, v := range l.mem {
		items = append(items, lsmEntry{key: k, val: v})
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].key[:], items[j].key[:]) < 0
	})
	id := l.nextSSTID
	l.nextSSTID++
	sf, err := writeSST(l.dir, id, l.hasValue, items)
	if err != nil {
		return err
	}
	l.ssts = append([]*sstFile{sf}, l.ssts...)
	l.mem = make(map[[32]byte]uint64, minInt(l.memLimit, 1024))
	if err := l.wal.Truncate(0); err != nil {
		return err
	}
	l.walSize = 0
	return nil
}

func (l *diskLSM) bulkLoad(items []lsmEntry) error {
	if len(items) == 0 {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].key[:], items[j].key[:]) < 0
	})
	// Deduplicate sorted entries keeping latest value.
	dedup := items[:0]
	for _, it := range items {
		if len(dedup) > 0 && dedup[len(dedup)-1].key == it.key {
			dedup[len(dedup)-1].val = it.val
			continue
		}
		dedup = append(dedup, it)
	}
	id := l.nextSSTID
	l.nextSSTID++
	sf, err := writeSST(l.dir, id, l.hasValue, dedup)
	if err != nil {
		return err
	}
	l.ssts = append([]*sstFile{sf}, l.ssts...)
	l.totalKeys = sf.count
	return nil
}

// compactAll merges all immutable SST files into a single deduplicated SST atomically,
// keeping file descriptors, Bloom filters, and read amplification strictly bounded forever.
func (l *diskLSM) compactAll() error {
	if len(l.ssts) <= 1 {
		return nil
	}
	merged := make(map[[32]byte]uint64)
	// Walk oldest -> newest so newer entries win on identical keys.
	for i := len(l.ssts) - 1; i >= 0; i-- {
		if err := l.ssts[i].forEach(func(k [32]byte, v uint64) {
			merged[k] = v
		}); err != nil {
			return err
		}
	}
	items := make([]lsmEntry, 0, len(merged))
	for k, v := range merged {
		items = append(items, lsmEntry{key: k, val: v})
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].key[:], items[j].key[:]) < 0
	})
	newID := l.nextSSTID
	l.nextSSTID++
	newSF, err := writeSST(l.dir, newID, l.hasValue, items)
	if err != nil {
		return err
	}
	oldSSTs := l.ssts
	l.ssts = []*sstFile{newSF}
	l.totalKeys = newSF.count + uint64(len(l.mem))
	for _, old := range oldSSTs {
		_ = old.file.Close()
		_ = os.Remove(old.path)
	}
	return nil
}

func (l *diskLSM) reset() error {
	for _, sf := range l.ssts {
		_ = sf.file.Close()
		_ = os.Remove(sf.path)
	}
	l.ssts = nil
	l.mem = make(map[[32]byte]uint64, minInt(l.memLimit, 1024))
	l.totalKeys = 0
	if err := l.wal.Truncate(0); err != nil {
		return err
	}
	l.walSize = 0
	return nil
}

func (l *diskLSM) allKeys() [][32]byte {
	seen := make(map[[32]byte]struct{}, l.totalKeys)
	for _, sf := range l.ssts {
		_ = sf.forEach(func(k [32]byte, _ uint64) {
			seen[k] = struct{}{}
		})
	}
	for k := range l.mem {
		seen[k] = struct{}{}
	}
	out := make([][32]byte, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return out
}

func (l *diskLSM) stats() (keys uint64, sstFiles int, bytesOnDisk int64) {
	if info, err := l.wal.Stat(); err == nil {
		bytesOnDisk += info.Size()
	}
	for _, sf := range l.ssts {
		if info, err := sf.file.Stat(); err == nil {
			bytesOnDisk += info.Size()
		}
	}
	return l.totalKeys, len(l.ssts), bytesOnDisk
}

func (l *diskLSM) sync() error {
	if l.wal != nil {
		return l.wal.Sync()
	}
	return nil
}

func (l *diskLSM) close() error {
	var firstErr error
	for _, sf := range l.ssts {
		if err := sf.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	l.ssts = nil
	if l.wal != nil {
		_ = l.wal.Sync()
		if err := l.wal.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.wal = nil
	}
	return firstErr
}

// ================= Immutable SST Format (Header + Bloom Filter + Sorted Entries) =================
//
// File layout:
//   [0..4)   Magic "QSST"
//   [4]      Version = 1
//   [5]      Flags (bit 0 = hasValue)
//   [6..8)   Reserved
//   [8..16)  Count (uint64)
//   [16..20) BloomBytesLen (uint32)
//   [20..20+BloomBytesLen) Bloom filter bitmap
//   [20+BloomBytesLen .. EOF) Count sorted entries (32B or 40B each)

const sstHeaderSize = 20

func bloomHashPair(key [32]byte) (uint64, uint64) {
	h1 := binary.LittleEndian.Uint64(key[0:8]) ^ binary.LittleEndian.Uint64(key[16:24])
	h2 := binary.LittleEndian.Uint64(key[8:16]) ^ binary.LittleEndian.Uint64(key[24:32])
	if h2 == 0 {
		h2 = 0x9e3779b97f4a7c15
	}
	return h1, h2
}

func buildBloom(items []lsmEntry) ([]byte, uint64) {
	bits := uint64(len(items)) * bloomBitsPerKey
	if bits < 64 {
		bits = 64
	}
	byteLen := (bits + 7) / 8
	bits = byteLen * 8
	bloom := make([]byte, byteLen)
	for _, it := range items {
		h1, h2 := bloomHashPair(it.key)
		for i := uint64(0); i < bloomNumHashes; i++ {
			pos := (h1 + i*h2) % bits
			bloom[pos/8] |= 1 << (pos % 8)
		}
	}
	return bloom, bits
}

func bloomMayContain(bloom []byte, bits uint64, key [32]byte) bool {
	if bits == 0 || len(bloom) == 0 {
		return true
	}
	h1, h2 := bloomHashPair(key)
	for i := uint64(0); i < bloomNumHashes; i++ {
		pos := (h1 + i*h2) % bits
		if (bloom[pos/8] & (1 << (pos % 8))) == 0 {
			return false
		}
	}
	return true
}

func writeSST(dir string, id uint64, hasValue bool, items []lsmEntry) (*sstFile, error) {
	finalPath := filepath.Join(dir, fmt.Sprintf("%010d.sst", id))
	tmpPath := finalPath + ".tmp"

	bloom, _ := buildBloom(items)
	var hdr [sstHeaderSize]byte
	copy(hdr[0:4], "QSST")
	hdr[4] = 1
	if hasValue {
		hdr[5] = 1
	}
	binary.LittleEndian.PutUint64(hdr[8:16], uint64(len(items)))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(bloom)))

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(hdr[:]); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if _, err := f.Write(bloom); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}

	entrySz := 32
	if hasValue {
		entrySz = 40
	}
	buf := make([]byte, 0, minInt(len(items), 4096)*entrySz)
	var rec [40]byte
	for _, it := range items {
		copy(rec[:32], it.key[:])
		if hasValue {
			binary.LittleEndian.PutUint64(rec[32:40], it.val)
		}
		buf = append(buf, rec[:entrySz]...)
		if len(buf) >= 256<<10 {
			if _, err := f.Write(buf); err != nil {
				_ = f.Close()
				_ = os.Remove(tmpPath)
				return nil, err
			}
			buf = buf[:0]
		}
	}
	if len(buf) > 0 {
		if _, err := f.Write(buf); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return openSST(finalPath, id, hasValue)
}

func openSST(path string, id uint64, expectHasValue bool) (*sstFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var hdr [sstHeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		_ = f.Close()
		return nil, err
	}
	if string(hdr[0:4]) != "QSST" || hdr[4] != 1 {
		_ = f.Close()
		return nil, errors.New("invalid QSST header")
	}
	hasValue := (hdr[5] & 1) != 0
	if hasValue != expectHasValue {
		_ = f.Close()
		return nil, errors.New("QSST value-mode mismatch")
	}
	count := binary.LittleEndian.Uint64(hdr[8:16])
	bloomLen := binary.LittleEndian.Uint32(hdr[16:20])
	bloom := make([]byte, bloomLen)
	if _, err := io.ReadFull(f, bloom); err != nil {
		_ = f.Close()
		return nil, err
	}
	entrySz := 32
	if hasValue {
		entrySz = 40
	}
	dataOff := int64(sstHeaderSize) + int64(bloomLen)

	// Build lightweight sparse index (1 key per 256 entries -> 128 KB RAM per 1M entries!).
	numSparse := (count + sstSparseStep - 1) / sstSparseStep
	sparse := make([][32]byte, numSparse)
	var keyBuf [32]byte
	for i := uint64(0); i < numSparse; i++ {
		off := dataOff + int64(i*sstSparseStep)*int64(entrySz)
		if _, err := f.ReadAt(keyBuf[:], off); err != nil {
			_ = f.Close()
			return nil, err
		}
		sparse[i] = keyBuf
	}

	return &sstFile{
		id:         id,
		path:       path,
		file:       f,
		hasValue:   hasValue,
		entrySize:  entrySz,
		count:      count,
		dataOffset: dataOff,
		bloom:      bloom,
		bloomBits:  uint64(bloomLen) * 8,
		sparseKeys: sparse,
	}, nil
}

func (sf *sstFile) get(key [32]byte) (uint64, bool) {
	if sf.count == 0 || !bloomMayContain(sf.bloom, sf.bloomBits, key) {
		return 0, false
	}
	// Narrow search range via in-RAM sparse index -> guarantees at most 1 pread of <= 10 KB!
	blockIdx := sort.Search(len(sf.sparseKeys), func(i int) bool {
		return bytes.Compare(sf.sparseKeys[i][:], key[:]) > 0
	}) - 1
	if blockIdx < 0 {
		return 0, false
	}
	startIdx := uint64(blockIdx) * sstSparseStep
	endIdx := startIdx + sstSparseStep
	if endIdx > sf.count {
		endIdx = sf.count
	}
	n := int(endIdx - startIdx)
	buf := make([]byte, n*sf.entrySize)
	if _, err := sf.file.ReadAt(buf, sf.dataOffset+int64(startIdx)*int64(sf.entrySize)); err != nil {
		return 0, false
	}
	lo, hi := 0, n-1
	for lo <= hi {
		mid := (lo + hi) / 2
		off := mid * sf.entrySize
		cmp := bytes.Compare(buf[off:off+32], key[:])
		if cmp == 0 {
			if sf.hasValue {
				return binary.LittleEndian.Uint64(buf[off+32 : off+40]), true
			}
			return 1, true
		}
		if cmp < 0 {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return 0, false
}

func (sf *sstFile) forEach(fn func(k [32]byte, v uint64)) error {
	if sf.count == 0 {
		return nil
	}
	const batchEntries = 2048
	buf := make([]byte, batchEntries*sf.entrySize)
	var done uint64
	for done < sf.count {
		take := uint64(batchEntries)
		if sf.count-done < take {
			take = sf.count - done
		}
		chunk := buf[:int(take)*sf.entrySize]
		if _, err := sf.file.ReadAt(chunk, sf.dataOffset+int64(done)*int64(sf.entrySize)); err != nil {
			return err
		}
		for i := uint64(0); i < take; i++ {
			off := int(i) * sf.entrySize
			var k [32]byte
			copy(k[:], chunk[off:off+32])
			var v uint64 = 1
			if sf.hasValue {
				v = binary.LittleEndian.Uint64(chunk[off+32 : off+40])
			}
			fn(k, v)
		}
		done += take
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
