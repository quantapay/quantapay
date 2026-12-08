package storage

import (
	"bytes"
	"compress/gzip"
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

// SaveCheckpoint writes st atomically as a gzipped gob binary file with a SHA3-256 trailer
// and truncates blocks.wal so subsequent blocks append cleanly from an empty WAL.
func (s *Store) SaveCheckpoint(st *DiskState) error {
	if st == nil {
		return errors.New("nil DiskState")
	}

	var body bytes.Buffer
	gz, err := gzip.NewWriterLevel(&body, gzip.BestSpeed)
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

	// Frame: [8B magic "QTPCHK01"][gzipped gob body][32B SHA3-256(magic || body)]
	framed := make([]byte, 0, len(checkpointMagic)+body.Len()+32)
	framed = append(framed, checkpointMagic...)
	framed = append(framed, body.Bytes()...)
	sum := pqcrypto.HashDomain("pqpay.storage.checkpoint.v1", framed)
	framed = append(framed, sum[:]...)

	s.mu.Lock()
	defer s.mu.Unlock()

	chkPath := filepath.Join(s.dir, checkpointFileName)
	if err := atomicWriteFile(chkPath, framed, 0o600); err != nil {
		return fmt.Errorf("write checkpoint: %w", err)
	}
	s.checkpointBytes = int64(len(framed))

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

	if raw, err := os.ReadFile(chkPath); err == nil {
		st, err := decodeCheckpoint(raw)
		if err != nil {
			return nil, fmt.Errorf("decode checkpoint %s: %w", chkPath, err)
		}
		base = st
		chkBytes = int64(len(raw))
	} else if !os.IsNotExist(err) {
		return nil, err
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

func decodeCheckpoint(raw []byte) (*DiskState, error) {
	if len(raw) < len(checkpointMagic)+32 {
		return nil, errors.New("checkpoint truncated")
	}
	if string(raw[:len(checkpointMagic)]) != checkpointMagic {
		return nil, errors.New("invalid checkpoint magic header")
	}
	dataPart := raw[:len(raw)-32]
	gotSum := raw[len(raw)-32:]
	wantSum := pqcrypto.HashDomain("pqpay.storage.checkpoint.v1", dataPart)
	if !bytes.Equal(gotSum, wantSum[:]) {
		return nil, errors.New("checkpoint SHA3-256 checksum mismatch (corrupted file)")
	}

	gz, err := gzip.NewReader(bytes.NewReader(dataPart[len(checkpointMagic):]))
	if err != nil {
		return nil, fmt.Errorf("checkpoint gzip open: %w", err)
	}
	defer gz.Close()

	limited := io.LimitReader(gz, maxCheckpointBytes+1)
	decoded, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("checkpoint gzip read: %w", err)
	}
	if int64(len(decoded)) > maxCheckpointBytes {
		return nil, errors.New("checkpoint exceeds max uncompressed limit")
	}
	var st DiskState
	if err := gob.NewDecoder(bytes.NewReader(decoded)).Decode(&st); err != nil {
		return nil, fmt.Errorf("checkpoint gob decode: %w", err)
	}
	return &st, nil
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
	}
	return entries, int64(pos), truncated, nil
}
