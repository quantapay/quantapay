package node

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

// writeJSONMaybeGzip writes JSON with gzip Content-Encoding when the client sends
// Accept-Encoding: gzip (standard in all modern browsers & light wallets).
func writeJSONMaybeGzip(w http.ResponseWriter, r *http.Request, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Vary", "Accept-Encoding")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(code)
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			_ = json.NewEncoder(w).Encode(v)
			return
		}
		_ = json.NewEncoder(gz).Encode(v)
		_ = gz.Close()
		return
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type compactOutputDTO struct {
	H   uint64       `json:"h"`            // BlockHeight
	I   uint64       `json:"i"`            // LeafIndex
	C   stark.Digest `json:"c"`            // Poseidon Commitment
	VT  uint8        `json:"vt"`           // 1-byte ML-KEM ViewTag (256x fast-reject)
	Alg uint8        `json:"a"`            // KEMAlg
	KEM []byte       `json:"k"`            // ML-KEM-1024 ciphertext
	N   [12]byte     `json:"n"`            // AES-256-GCM nonce
	CT  []byte       `json:"ct"`           // AES-256-GCM ciphertext
}

// handleCompactOutputs serves gzipped, compact-field paginated shielded outputs for
// lightweight mobile & browser wallets (up to 4,000 outputs per request).
func (d *Daemon) handleCompactOutputs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	var since uint64
	if s := r.URL.Query().Get("since"); s != "" {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid since parameter"})
			return
		}
		since = v
	}
	limit := 1000
	if l := r.URL.Query().Get("limit"); l != "" {
		v, err := strconv.Atoi(l)
		if err == nil && v > 0 {
			if v > 4000 {
				v = 4000
			}
			limit = v
		}
	}

	page, hasMore := d.pool.OutputsRange(since, limit)
	nextSince := since
	if len(page) > 0 {
		nextSince = page[len(page)-1].LeafIndex + 1
	}

	compact := make([]compactOutputDTO, 0, len(page))
	for _, rec := range page {
		if rec.Encrypted == nil {
			continue
		}
		compact = append(compact, compactOutputDTO{
			H:   rec.BlockHeight,
			I:   rec.LeafIndex,
			C:   rec.Commitment,
			VT:  rec.Encrypted.ViewTag,
			Alg: uint8(rec.Encrypted.KEMAlg),
			KEM: rec.Encrypted.KEMCiphertext,
			N:   rec.Encrypted.Nonce,
			CT:  rec.Encrypted.Ciphertext,
		})
	}

	writeJSONMaybeGzip(w, r, http.StatusOK, map[string]any{
		"chain_id":        d.pool.EffectiveChainID(),
		"height":          d.pool.Height(),
		"state_root":      d.pool.Root().Hex(),
		"min_tx_fee":      d.EffectiveMinFee(),
		"next_since":      nextSince,
		"has_more":        hasMore,
		"compact_outputs": compact,
	})
}

// handleMerklePath serves a single trustlessly verifiable 32-level Poseidon Merkle path
// for a leaf index so light clients can generate Depth-32 spend zk-STARKs without downloading
// or rebuilding the entire shielded note tree!
func (d *Daemon) handleMerklePath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	leafStr := strings.TrimSpace(r.URL.Query().Get("leaf"))
	if leafStr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "leaf query parameter required"})
		return
	}
	leafIdx, err := strconv.ParseUint(leafStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid leaf index"})
		return
	}
	path, err := d.pool.PathForLeaf(leafIdx)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"height":     d.pool.Height(),
		"state_root": path.Root.Hex(),
		"leaf_index": leafIdx,
		"path":       path,
	})
}

// MaxMerklePathBatch caps unique leaf indices requested via /api/merkle/paths (decoy-batched privacy).
const MaxMerklePathBatch = 32

// handleMerklePaths serves up to MaxMerklePathBatch 32-level Poseidon Merkle paths atomically
// against a single state_root so light wallets can blend real spent leaves with historical decoys.
func (d *Daemon) handleMerklePaths(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	raw := strings.TrimSpace(r.URL.Query().Get("leaves"))
	if raw == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "leaves query parameter required (comma-separated)"})
		return
	}
	parts := strings.Split(raw, ",")
	seen := make(map[uint64]struct{}, len(parts))
	leafIdxs := make([]uint64, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		idx, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid leaf index: " + part})
			return
		}
		if _, dup := seen[idx]; dup {
			continue
		}
		seen[idx] = struct{}{}
		leafIdxs = append(leafIdxs, idx)
		if len(leafIdxs) > MaxMerklePathBatch {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("batch exceeds MaxMerklePathBatch (%d)", MaxMerklePathBatch)})
			return
		}
	}
	if len(leafIdxs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one valid leaf index required"})
		return
	}
	root, pathsByLeaf, err := d.pool.PathBatchForLeaves(leafIdxs)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	paths := make(map[string]*stark.PoseidonMerklePath, len(pathsByLeaf))
	for idx, path := range pathsByLeaf {
		paths[strconv.FormatUint(idx, 10)] = path
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"height":     d.pool.Height(),
		"state_root": root.Hex(),
		"paths":      paths,
	})
}

// handleVerifyPaymentProof cryptographically verifies a selective-disclosure "qtppayproof1..."
// receipt against both Poseidon commitment math AND live confirmed on-chain state.
func (d *Daemon) handleVerifyPaymentProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		PaymentProof    string `json:"payment_proof"`
		ExpectedAddress string `json:"expected_address,omitempty"`
		Strict          bool   `json:"strict,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	pp, err := zkpool.ParsePaymentProof(req.PaymentProof)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	var expectedAddr *zkpool.ZKAddress
	if strings.TrimSpace(req.ExpectedAddress) != "" {
		expectedAddr, err = zkpool.ParseZKAddress(req.ExpectedAddress)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"valid": false,
				"error": "invalid expected_address: " + err.Error(),
			})
			return
		}
	} else if req.Strict {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"valid":              false,
			"recipient_verified": false,
			"error":              "expected_address is required when strict=true",
		})
		return
	}

	onChain, confirmed := d.pool.FindOutputByCommitment(pp.Commitment)
	var verifyErr error
	if req.Strict {
		verifyErr = zkpool.VerifyPaymentProofStrict(pp, onChain, expectedAddr)
	} else {
		verifyErr = zkpool.VerifyPaymentProof(pp, onChain, expectedAddr)
	}
	if verifyErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":              false,
			"confirmed_on_chain": confirmed,
			"recipient_verified": expectedAddr != nil,
			"error":              verifyErr.Error(),
		})
		return
	}

	resp := map[string]any{
		"valid":              true,
		"confirmed_on_chain": confirmed,
		"recipient_verified": expectedAddr != nil,
		"commitment":         pp.Commitment.Hex(),
		"recipient_owner_pk": pp.RecipientOwnerPK.Hex(),
		"value_atomic":       pp.Value,
		"value_qtp":          monetary.FormatQTP(pp.Value),
		"memo":               pp.Memo,
		"note_digest":        pqcrypto.Hash(pp.NoteDigest).Hex(),
	}
	if expectedAddr == nil {
		resp["warning"] = "No expected_address supplied — recipient identity was NOT verified against your wallet address."
	}
	if confirmed && onChain != nil {
		resp["block_height"] = onChain.BlockHeight
		resp["leaf_index"] = onChain.LeafIndex
	}
	writeJSON(w, http.StatusOK, resp)
}
