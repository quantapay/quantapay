package node

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

func TestLightClientCompactSyncMerklePathPaymentProofAndWAL(t *testing.T) {
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		BlockInterval: 5 * time.Second,
		Policy:        monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Start daemon: %v", err)
	}
	baseURL := "http://" + d.RPCAddr()

	// Produce 3 blocks (block 1 = initial checkpoint, blocks 2 & 3 = O(1) WAL appends!).
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 1: %v", err)
	}
	bob, _ := zkpool.GenerateZKWallet()
	_, _ = d.Wallet().Scan(d.pool)
	tx, receipt, err := d.Wallet().CreateZKPaymentWithReceipt(d.pool, bob.Address(), 12_5000_0000, 10_000, []byte("Light Receipt"))
	if err != nil {
		t.Fatalf("CreateZKPaymentWithReceipt: %v", err)
	}
	if err := d.SubmitRawZKTransaction(tx); err != nil {
		t.Fatalf("SubmitRawZKTransaction: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 2: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 3: %v", err)
	}

	// 1. Check /api/status telemetry (128-bit STARK, Constitutional lock, binary WAL engine).
	resp, err := http.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var st map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	_ = resp.Body.Close()
	if st["constitutional_lock"] != true {
		t.Fatalf("expected constitutional_lock=true, got %v", st["constitutional_lock"])
	}
	if bits, _ := st["stark_soundness_bits"].(float64); int(bits) < 128 {
		t.Fatalf("expected stark_soundness_bits >= 128, got %v", st["stark_soundness_bits"])
	}
	storageMap, _ := st["storage"].(map[string]any)
	if storageMap["engine"] != "binary-checkpoint+wal" {
		t.Fatalf("expected storage engine binary-checkpoint+wal, got %v", storageMap)
	}
	if walEntries, _ := storageMap["wal_entries"].(float64); walEntries < 2 {
		t.Fatalf("expected >= 2 WAL block entries appended since block-1 checkpoint, got %v", walEntries)
	}

	// 2. Check gzipped /api/outputs/compact endpoint.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/outputs/compact?since=0&limit=100", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	cResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/outputs/compact: %v", err)
	}
	if cResp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding on /api/outputs/compact, got %q", cResp.Header.Get("Content-Encoding"))
	}
	gz, err := gzip.NewReader(cResp.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	var compactPayload struct {
		Height         uint64             `json:"height"`
		CompactOutputs []compactOutputDTO `json:"compact_outputs"`
	}
	if err := json.NewDecoder(gz).Decode(&compactPayload); err != nil {
		t.Fatalf("decode compact outputs: %v", err)
	}
	_ = gz.Close()
	_ = cResp.Body.Close()
	if compactPayload.Height != 3 || len(compactPayload.CompactOutputs) < 6 {
		t.Fatalf("unexpected compact outputs payload: height=%d count=%d", compactPayload.Height, len(compactPayload.CompactOutputs))
	}

	// 3. Check trustless /api/merkle/path?leaf=0 verification.
	pResp, err := http.Get(baseURL + "/api/merkle/path?leaf=0")
	if err != nil {
		t.Fatalf("GET /api/merkle/path: %v", err)
	}
	var pathPayload struct {
		StateRoot string                   `json:"state_root"`
		Path      *stark.PoseidonMerklePath `json:"path"`
	}
	if err := json.NewDecoder(pResp.Body).Decode(&pathPayload); err != nil {
		t.Fatalf("decode merkle path: %v", err)
	}
	_ = pResp.Body.Close()
	if pathPayload.Path == nil || len(pathPayload.Path.Siblings) != stark.ZKTreeDepth {
		t.Fatalf("expected depth-%d Merkle path, got %+v", stark.ZKTreeDepth, pathPayload.Path)
	}
	if pathPayload.Path.Leaf != compactPayload.CompactOutputs[0].C || !pathPayload.Path.Verify() {
		t.Fatal("returned /api/merkle/path failed cryptographic Poseidon verification")
	}

	// 4. Check live /api/proof/verify on-chain selective payment proof verification.
	encodedProof, err := receipt.Encode()
	if err != nil {
		t.Fatalf("receipt.Encode: %v", err)
	}
	bodyBytes, _ := json.Marshal(map[string]string{
		"payment_proof":    encodedProof,
		"expected_address": bob.Address().Encode(),
	})
	vResp, err := http.Post(baseURL+"/api/proof/verify", "application/json", bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatalf("POST /api/proof/verify: %v", err)
	}
	var vRes map[string]any
	if err := json.NewDecoder(vResp.Body).Decode(&vRes); err != nil {
		t.Fatalf("decode verify response: %v", err)
	}
	_ = vResp.Body.Close()
	if vRes["valid"] != true || vRes["confirmed_on_chain"] != true || vRes["memo"] != "Light Receipt" {
		t.Fatalf("expected valid confirmed payment proof, got %+v", vRes)
	}

	// 5. Verify reboot recovery from binary checkpoint + WAL preserves exact root & height!
	wantRoot := d.pool.Root()
	d.Stop()

	d2, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		BlockInterval: 5 * time.Second,
		Policy:        monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Restart daemon: %v", err)
	}
	defer d2.Stop()
	if d2.pool.Height() != 3 || d2.pool.Root() != wantRoot {
		t.Fatalf("post-restart mismatch: h=%d root=%s want h=3 root=%s",
			d2.pool.Height(), d2.pool.Root().Short(), wantRoot.Short())
	}
}
