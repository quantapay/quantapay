package p2p

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func FuzzDecodeEnvelopePayload(f *testing.F) {
	f.Add(uint8(wireFlagJSON), []byte(`{"height":1}`))
	f.Add(uint8(wireFlagGob), []byte{0x01, 0x02, 0x03})
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte("not-valid-gob"))
	_ = w.Close()
	f.Add(uint8(wireFlagGobGzip), gz.Bytes())

	f.Fuzz(func(t *testing.T, flags uint8, payload []byte) {
		env := &Envelope{
			Type:      MsgZKBlock,
			TTL:       1,
			Payload:   payload,
			wireFlags: flags % 3,
		}
		var blk zkpool.ZKBlock
		_ = decodeEnvelopePayload(env, &blk)

		var tx zkpool.ZKTransaction
		_ = decodeEnvelopePayload(env, &tx)

		var cb CompactZKBlock
		_ = decodeEnvelopePayload(env, &cb)

		var qc zkpool.ZKQuorumCert
		_ = decodeEnvelopePayload(env, &qc)
	})
}

func makeBinaryFrameSeed(mt MsgType, ttl, flags uint8, payload []byte) []byte {
	var buf bytes.Buffer
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], uint32(wireHeaderSz+len(payload)))
	buf.Write(lenHdr[:])
	buf.Write([]byte{wireMagic0, wireMagic1, wireVersion1, byte(mt), ttl, flags})
	buf.Write(payload)
	return buf.Bytes()
}

func makeJSONFrameSeed(raw []byte) []byte {
	var buf bytes.Buffer
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], uint32(len(raw)))
	buf.Write(lenHdr[:])
	buf.Write(raw)
	return buf.Bytes()
}

func FuzzReadEnvelopeMax(f *testing.F) {
	f.Add(makeBinaryFrameSeed(MsgZKBlock, 2, wireFlagJSON, []byte(`{"height":1}`)))
	f.Add(makeBinaryFrameSeed(MsgZKBlockVote, 0, wireFlagGob, []byte{0x01, 0x02, 0x03}))
	f.Add(makeBinaryFrameSeed(MsgZKQuorumCert, 1, wireFlagJSON, []byte(`{}`)))
	f.Add(makeJSONFrameSeed([]byte(`{"type":8,"ttl":1,"payload":{}}`)))
	f.Add(makeJSONFrameSeed([]byte("   \n\t{\"type\": 12, \"ttl\": 0, \"payload\": {}}")))
	// Large JSON with leading whitespace exceeding MaxVotePayloadBytes
	bigWS := append(bytes.Repeat([]byte(" \t\r\n"), 20), []byte(`{"type":8,"payload":"`)...)
	bigWS = append(bigWS, bytes.Repeat([]byte("A"), 2048)...)
	bigWS = append(bigWS, []byte(`"}`)...)
	f.Add(makeJSONFrameSeed(bigWS))
	// Truncated & oversized length prefixes
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x7f, 0xff, 0xff, 0xff})
	f.Add([]byte{0x00, 0x00, 0x00, 0x06, 'Q', 'P', 1})
	f.Add([]byte{})

	const maxFrame = 64 << 10
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128<<10 {
			return
		}
		_, _ = sniffJSONEnvelopeType(data)
		env, err := readEnvelopeMax(bytes.NewReader(data), maxFrame)
		if err == nil {
			if env == nil {
				t.Fatal("readEnvelopeMax returned nil envelope with nil error")
			}
			if len(env.Payload) > maxFrame {
				t.Fatalf("readEnvelopeMax returned payload length %d > maxFrame %d", len(env.Payload), maxFrame)
			}
		}
	})
}

func FuzzSnapshotChunkMerkleAndDecode(f *testing.F) {
	rawSnap := []byte(`{"height":1,"state_root":"0000000000000000000000000000000000000000000000000000000000000000"}`)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(rawSnap)
	_ = gz.Close()
	validGZ := gzBuf.Bytes()
	root, proofs := buildSnapshotChunkMerkle(validGZ, 32)
	var proofSeed []byte
	if len(proofs) > 0 {
		for _, h := range proofs[0] {
			proofSeed = append(proofSeed, h[:]...)
		}
	}
	f.Add(validGZ, root[:], proofSeed, uint32(0), uint32(len(proofs)), []byte{0x05, 0x01})
	f.Add([]byte(`{"snapshot_id":"00","height":5,"total_chunks":2,"chunk_index":0}`), make([]byte, 32), []byte{}, uint32(1), uint32(2), []byte{0xff})
	f.Add([]byte{}, []byte{}, []byte{}, uint32(0), uint32(0), []byte{})

	f.Fuzz(func(t *testing.T, data, rootBytes, proofBytes []byte, chunkIdx, totalChunks uint32, bitmap []byte) {
		if len(data) > 64<<10 || len(proofBytes) > 4096 || len(bitmap) > 256 {
			return
		}
		// 1. Merkle proof verifier
		var r pqcrypto.Hash
		copy(r[:], rootBytes)
		var proof []pqcrypto.Hash
		for i := 0; i+32 <= len(proofBytes); i += 32 {
			var h pqcrypto.Hash
			copy(h[:], proofBytes[i:i+32])
			proof = append(proof, h)
		}
		_ = verifySnapshotChunkMerkle(r, chunkIdx, totalChunks, data, proof)

		// 2. Chunk bitmap decode/encode invariants
		tc := totalChunks
		if tc > MaxSnapshotChunks {
			tc = MaxSnapshotChunks
		}
		idxs := decodeChunkBitmap(bitmap, tc)
		for i, idx := range idxs {
			if idx >= tc {
				t.Fatalf("decodeChunkBitmap returned index %d >= totalChunks %d", idx, tc)
			}
			if i > 0 && idx <= idxs[i-1] {
				t.Fatalf("decodeChunkBitmap not strictly sorted/deduped: %v", idxs)
			}
		}
		if len(idxs) > 0 {
			enc := encodeChunkBitmap(idxs)
			round := decodeChunkBitmap(enc, tc)
			if len(round) != len(idxs) {
				t.Fatalf("bitmap roundtrip length mismatch: got %d want %d", len(round), len(idxs))
			}
		}

		// 3. Decompress snapshot with bounded gunzip ceiling (real hash + mismatched hash)
		realID := pqcrypto.HashDomain("pqpay.p2p.snapshot.v1", data)
		_, _ = decompressSnapshot(data, realID, 64<<10)
		_, _ = decompressSnapshot(data, r, 64<<10)

		// 4. Untrusted ZKSyncSnapshotChunk JSON decode
		var chunk ZKSyncSnapshotChunk
		_ = json.Unmarshal(data, &chunk)
	})
}

func FuzzCompactBlockWireValidation(f *testing.F) {
	f.Add([]byte(`{"header_only":{"height":1,"txs":[null]},"tx_hashes":["0000000000000000000000000000000000000000000000000000000000000000"]}`))
	f.Add([]byte(`{"height":1,"txs":[null],"quorum_cert":{"height":1,"round":0,"phase":2,"votes":[null]}}`))
	f.Add([]byte(`{"block_digest":"00","indices":[0,999999],"txs":[null]}`))
	f.Add([]byte(`{}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		var blk zkpool.ZKBlock
		if json.Unmarshal(data, &blk) == nil {
			_ = validateZKBlockWire(&blk)
			_ = blk.HeaderDigest()
		}
		var cb CompactZKBlock
		if json.Unmarshal(data, &cb) == nil && cb.HeaderOnly != nil {
			_ = validateZKBlockWire(cb.HeaderOnly)
			_ = cb.HeaderOnly.HeaderDigestWithTxHashes(cb.TxHashes)
		}
		var resp CompactBlockTxResp
		_ = json.Unmarshal(data, &resp)
	})
}
