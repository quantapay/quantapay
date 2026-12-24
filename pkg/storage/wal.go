package storage

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha3"
	"encoding/binary"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	checkpointMagic    = "QTPCHK01"
	walMagic           = "QTPWAL01"
	maxWALRecordBytes  = 64 << 20 // 64 MiB ceiling per single WAL record
	maxCheckpointBytes = 2 << 30  // 2 GiB gunzip safety ceiling
)

// WALRecordType tags each record in blocks.wal.
type WALRecordType uint8

const (
	WALRecordBlock WALRecordType = 1
	WALRecordMeta  WALRecordType = 2
)

// WALEntry represents one verified sequential state delta replayed after the base checkpoint.
type WALEntry struct {
	Type  WALRecordType
	Block *zkpool.ZKBlock
	Meta  *MetaState
}

// LoadedState bundles the base checkpoint plus any trailing crash-recovered WAL entries.
type LoadedState struct {
	Base             *DiskState
	WAL              []WALEntry
	MigratedFromJSON bool
	TruncatedTornWAL bool
	CheckpointBytes  int64
	WALBytes         int64
}

// streamHashDomain computes the exact byte-identical digest as pqcrypto.HashDomain(domain, payload)
// by streaming payloadLen bytes from r without loading the full file into memory.
func streamHashDomain(domain string, r io.Reader, payloadLen int64) (pqcrypto.Hash, error) {
	var out pqcrypto.Hash
	if payloadLen < 0 || payloadLen > int64(^uint32(0)) {
		return out, fmt.Errorf("payload length out of uint32 range: %d", payloadLen)
	}
	h := sha3.New256()
	var lenBuf [4]byte
	binary.LittleEndian.PutUint16(lenBuf[:2], uint16(len(domain)))
	h.Write(lenBuf[:2])
	h.Write([]byte(domain))
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(payloadLen))
	h.Write(lenBuf[:])
	if _, err := io.CopyN(h, r, payloadLen); err != nil {
		return out, err
	}
	h.Sum(out[:0])
	return out, nil
}

// SaveCheckpoint writes st atomically as a streaming gzipped gob binary file with a SHA3-256
// trailer (using ~64 KB I/O buffers instead of duplicating multi-hundred-MB slices in RAM)
// and truncates blocks.wal so subsequent blocks append cleanly from an empty WAL.
func (s *Store) SaveCheckpoint(st *DiskState) error {
	if st == nil {
		return errors.New("nil DiskState")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.checkpointGen++
	st.CheckpointGen = s.checkpointGen

	chkPath := filepath.Join(s.dir, checkpointFileName)
	tmpPath := chkPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create checkpoint tmp: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	// Stream Frame: [8B magic "QTPCHK01"][gzipped gob body][32B SHA3-256(magic || body)]
	bw := bufio.NewWriterSize(f, 64<<10)
	if _, err := bw.WriteString(checkpointMagic); err != nil {
		return fmt.Errorf("write checkpoint magic: %w", err)
	}
	gz, err := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	if err != nil {
		return fmt.Errorf("checkpoint gzip init: %w", err)
	}
	if err := gob.NewEncoder(gz).Encode(st); err != nil {
		_ = gz.Close()
		return fmt.Errorf("checkpoint gob encode: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("checkpoint gzip close: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("checkpoint flush: %w", err)
	}

	dataLen, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("checkpoint tell: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("checkpoint rewind: %w", err)
	}
	sum, err := streamHashDomain("pqpay.storage.checkpoint.v1", bufio.NewReaderSize(f, 64<<10), dataLen)
	if err != nil {
		return fmt.Errorf("checkpoint hash: %w", err)
	}
	if _, err := f.Seek(dataLen, io.SeekStart); err != nil {
		return fmt.Errorf("checkpoint seek trailer: %w", err)
	}
	if _, err := f.Write(sum[:]); err != nil {
		return fmt.Errorf("checkpoint write trailer: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("checkpoint fsync: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("checkpoint close: %w", err)
	}
	if err := os.Rename(tmpPath, chkPath); err != nil {
		return fmt.Errorf("rename checkpoint: %w", err)
	}
	cleanup = false
	if err := SyncDir(s.dir); err != nil {
		return fmt.Errorf("sync checkpoint dir: %w", err)
	}
	s.checkpointBytes = dataLen + 32

	// Atomically reset blocks.wal after checkpoint is safely fsynced & renamed.
	if err := s.resetWALLocked(); err != nil {
		return fmt.Errorf("reset wal after checkpoint: %w", err)
	}
	return nil
}

// AppendBlock appends a single finalized ZKBlock to blocks.wal in O(1) disk I/O (~3 KB) with fsync.
func (s *Store) AppendBlock(b *zkpool.ZKBlock) error {
	if b == nil {
		return errors.New("nil ZKBlock")
	}
	var payload bytes.Buffer
	if err := gob.NewEncoder(&payload).Encode(b); err != nil {
		return fmt.Errorf("gob encode wal block: %w", err)
	}
	return s.appendWALRecord(WALRecordBlock, payload.Bytes())
}

// AppendMeta appends compact non-pool metadata (runtime/vaults/staking/swaps) to blocks.wal with fsync.
func (s *Store) AppendMeta(m *MetaState) error {
	if m == nil {
		return errors.New("nil MetaState")
	}
	s.mu.Lock()
	m.CheckpointGen = s.checkpointGen
	s.mu.Unlock()
	var payload bytes.Buffer
	if err := gob.NewEncoder(&payload).Encode(m); err != nil {
		return fmt.Errorf("gob encode wal meta: %w", err)
	}
	return s.appendWALRecord(WALRecordMeta, payload.Bytes())
}

func (s *Store) appendWALRecord(recType WALRecordType, payload []byte) error {
	if len(payload) == 0 || len(payload) > maxWALRecordBytes {
		return fmt.Errorf("invalid wal record size: %d", len(payload))
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ensureWALOpenLocked(); err != nil {
		return err
	}

	// Record frame: [4B payloadLen][1B recType][payload][32B SHA3-256(len || type || payload)]
	frame := make([]byte, 4+1+len(payload)+32)
	binary.LittleEndian.PutUint32(frame[0:4], uint32(len(payload)))
	frame[4] = byte(recType)
	copy(frame[5:5+len(payload)], payload)
	sum := pqcrypto.HashDomain("pqpay.storage.wal.rec.v1", frame[:5+len(payload)])
	copy(frame[5+len(payload):], sum[:])

	if _, err := s.walFile.Write(frame); err != nil {
		return fmt.Errorf("wal write: %w", err)
	}
	if err := s.walFile.Sync(); err != nil {
		return fmt.Errorf("wal fsync: %w", err)
	}
	s.walBytes += int64(len(frame))
	s.walEntries++
	return nil
}

func (s *Store) ensureWALOpenLocked() error {
	if s.walFile != nil {
		return nil
	}
	walPath := filepath.Join(s.dir, walFileName)
	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open wal: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if fi.Size() == 0 {
		if _, err := f.Write([]byte(walMagic)); err != nil {
			_ = f.Close()
			return fmt.Errorf("write wal magic: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("fsync wal magic: %w", err)
		}
		s.walBytes = int64(len(walMagic))
		s.walEntries = 0
	} else {
		s.walBytes = fi.Size()
	}
	s.walFile = f
	return nil
}

func (s *Store) resetWALLocked() error {
	if s.walFile != nil {
		_ = s.walFile.Close()
		s.walFile = nil
	}
	walPath := filepath.Join(s.dir, walFileName)
	if err := atomicWriteFile(walPath, []byte(walMagic), 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(walPath, os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	s.walFile = f
	s.walBytes = int64(len(walMagic))
	s.walEntries = 0
	return nil
}

// LoadStateWithWAL restores the binary checkpoint (auto-migrating legacy state.json if needed)
// and replays all SHA3-verified trailing WAL records, cleanly truncating any power-cut torn tail.
func (s *Store) LoadStateWithWAL() (*LoadedState, error) {
	s.mu.Lock()
	if s.walFile != nil {
		_ = s.walFile.Close()
		s.walFile = nil
	}
	s.mu.Unlock()

	chkPath := filepath.Join(s.dir, checkpointFileName)
	legacyPath := filepath.Join(s.dir, legacyStateFileName)

	var base *DiskState
	var migrated bool
	var chkBytes int64

	if st, size, err := decodeCheckpointFile(chkPath); err == nil {
		base = st
		chkBytes = size
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("decode checkpoint %s: %w", chkPath, err)
	} else {
		// Fall back to legacy state.json and migrate seamlessly in place.
		legacyRaw, lerr := os.ReadFile(legacyPath)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil, nil // Fresh genesis boot
			}
			return nil, lerr
		}
		var st DiskState
		if err := json.Unmarshal(legacyRaw, &st); err != nil {
			return nil, fmt.Errorf("decode legacy state %s: %w", legacyPath, err)
		}
		base = &st
		if err := s.SaveCheckpoint(base); err != nil {
			return nil, fmt.Errorf("migrate legacy state.json -> checkpoint.qtp: %w", err)
		}
		_ = os.Rename(legacyPath, legacyPath+".migrated")
		migrated = true
		s.mu.Lock()
		chkBytes = s.checkpointBytes
		s.mu.Unlock()
	}

	entries, validOffset, truncated, err := s.readAndRecoverWAL()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.checkpointBytes = chkBytes
	s.walBytes = validOffset
	s.walEntries = uint64(len(entries))
	if base != nil {
		s.checkpointGen = base.CheckpointGen
	}
	s.mu.Unlock()

	return &LoadedState{
		Base:             base,
		WAL:              entries,
		MigratedFromJSON: migrated,
		TruncatedTornWAL: truncated,
		CheckpointBytes:  chkBytes,
		WALBytes:         validOffset,
	}, nil
}

func decodeCheckpointFile(path string) (*DiskState, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := fi.Size()
	if size < int64(len(checkpointMagic)+32) {
		return nil, 0, errors.New("checkpoint truncated")
	}

	var magic [len(checkpointMagic)]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return nil, 0, fmt.Errorf("checkpoint magic read: %w", err)
	}
	if string(magic[:]) != checkpointMagic {
		return nil, 0, errors.New("invalid checkpoint magic header")
	}

	// Pass 1: streaming SHA3-256 verification over [magic || gzipped gob body] (~64 KB RAM).
	dataLen := size - 32
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, 0, err
	}
	wantSum, err := streamHashDomain("pqpay.storage.checkpoint.v1", bufio.NewReaderSize(f, 64<<10), dataLen)
	if err != nil {
		return nil, 0, fmt.Errorf("checkpoint stream hash: %w", err)
	}
	var gotSum [32]byte
	if _, err := f.Seek(dataLen, io.SeekStart); err != nil {
		return nil, 0, err
	}
	if _, err := io.ReadFull(f, gotSum[:]); err != nil {
		return nil, 0, fmt.Errorf("checkpoint trailer read: %w", err)
	}
	if !bytes.Equal(gotSum[:], wantSum[:]) {
		return nil, 0, errors.New("checkpoint SHA3-256 checksum mismatch (corrupted file)")
	}

	// Pass 2: streaming gzip -> gob decode directly into DiskState (zero full-file RAM buffer).
	if _, err := f.Seek(int64(len(checkpointMagic)), io.SeekStart); err != nil {
		return nil, 0, err
	}
	gzLimit := io.LimitReader(bufio.NewReaderSize(f, 64<<10), dataLen-int64(len(checkpointMagic)))
	gz, err := gzip.NewReader(gzLimit)
	if err != nil {
		return nil, 0, fmt.Errorf("checkpoint gzip open: %w", err)
	}
	defer gz.Close()

	limited := io.LimitReader(gz, maxCheckpointBytes+1)
	var st DiskState
	if err := gob.NewDecoder(limited).Decode(&st); err != nil {
		return nil, 0, fmt.Errorf("checkpoint gob decode: %w", err)
	}
	return &st, size, nil
}

func (s *Store) readAndRecoverWAL() (entries []WALEntry, validOffset int64, truncated bool, err error) {
	walPath := filepath.Join(s.dir, walFileName)
	raw, err := os.ReadFile(walPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}
	if len(raw) == 0 {
		return nil, 0, false, nil
	}
	if len(raw) < len(walMagic) || string(raw[:len(walMagic)]) != walMagic {
		return nil, 0, false, errors.New("invalid blocks.wal magic header")
	}

	pos := len(walMagic)
	for pos < len(raw) {
		if pos+5 > len(raw) {
			truncated = true
			break
		}
		recLen := int(binary.LittleEndian.Uint32(raw[pos : pos+4]))
		recType := WALRecordType(raw[pos+4])
		if recLen <= 0 || recLen > maxWALRecordBytes {
			truncated = true
			break
		}
		end := pos + 5 + recLen + 32
		if end > len(raw) {
			truncated = true
			break
		}
		wantSum := pqcrypto.HashDomain("pqpay.storage.wal.rec.v1", raw[pos:pos+5+recLen])
		gotSum := raw[pos+5+recLen : end]
		if !bytes.Equal(gotSum, wantSum[:]) {
			truncated = true
			break
		}
		payload := raw[pos+5 : pos+5+recLen]
		switch recType {
		case WALRecordBlock:
			var b zkpool.ZKBlock
			if derr := gob.NewDecoder(bytes.NewReader(payload)).Decode(&b); derr != nil {
				truncated = true
				break
			}
			entries = append(entries, WALEntry{Type: WALRecordBlock, Block: &b})
		case WALRecordMeta:
			var m MetaState
			if derr := gob.NewDecoder(bytes.NewReader(payload)).Decode(&m); derr != nil {
				truncated = true
				break
			}
			entries = append(entries, WALEntry{Type: WALRecordMeta, Meta: &m})
		default:
			truncated = true
		}
		if truncated {
			break
		}
		pos = end
	}

	if truncated {
		// Cleanly truncate torn power-cut tail back to exact last SHA3-verified boundary.
		if terr := os.Truncate(walPath, int64(pos)); terr != nil {
			return nil, 0, false, fmt.Errorf("truncate torn wal tail: %w", terr)
		}
		if wf, oerr := os.OpenFile(walPath, os.O_RDWR, 0o600); oerr == nil {
			_ = wf.Sync()
			_ = wf.Close()
		}
		_ = SyncDir(s.dir)
	}
	return entries, int64(pos), truncated, nil
}
