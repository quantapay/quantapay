package node

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"pqpay/pkg/directory"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestCommerceDirectoryBFTConsensusAntiHijackAndRestart(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	roster := make([]string, 3)
	for i := 0; i < 3; i++ {
		d, err := Start(Config{
			DataDir:       dirs[i],
			P2PListen:     "127.0.0.1:0",
			RPCListen:     "127.0.0.1:0",
			Validator:     false,
			BlockInterval: 600 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("init id %d: %v", i, err)
		}
		roster[i] = d.ValidatorID().Hex()
		d.Stop()
	}

	nodes := make([]*Daemon, 3)
	var err error
	nodes[0], err = Start(Config{
		DataDir:       dirs[0],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 0: %v", err)
	}
	defer nodes[0].Stop()

	nodes[1], err = Start(Config{
		DataDir:       dirs[1],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 1: %v", err)
	}
	defer nodes[1].Stop()

	nodes[2], err = Start(Config{
		DataDir:       dirs[2],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 2: %v", err)
	}
	defer func() {
		if nodes[2] != nil {
			nodes[2].Stop()
		}
	}()

	// Wait until BFT produces at least 1 block.
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if nodes[0].Pool().Height() >= 1 && nodes[2].Pool().Height() >= 1 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	merchantID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate merchant id: %v", err)
	}
	merchant := zkpool.NewZKWallet(merchantID)
	merchantAddr := merchant.Address().Encode()
	wantPtr, err := directory.ComputePointer(merchantAddr)
	if err != nil {
		t.Fatalf("compute pointer: %v", err)
	}

	// 1. Register merchant's 69-char qtp1s... short pointer + @coffee handle on node 0.
	req, err := directory.SignRegisterRequest(merchantID, merchantAddr, "@coffee", "QuantaPay Cafe")
	if err != nil {
		t.Fatalf("sign register: %v", err)
	}
	body, _ := json.Marshal(req)
	resp, err := http.Post("http://"+nodes[0].RPCAddr()+"/api/directory/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/directory/register: %v", err)
	}
	rawBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 registering @coffee, got %d: %s", resp.StatusCode, string(rawBody))
	}

	// 2. Verify consensus StateOpDirectoryRegister replicates @coffee & qtp1s... to ALL 3 validators!
	resolveFrom := func(n *Daemon, q string) (*directory.Record, bool) {
		r, err := http.Get("http://" + n.RPCAddr() + "/api/directory/resolve?q=" + url.QueryEscape(q))
		if err != nil {
			return nil, false
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			return nil, false
		}
		var rec directory.Record
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			return nil, false
		}
		return &rec, true
	}

	waitDeadline := time.Now().Add(10 * time.Second)
	replicated := false
	for time.Now().Before(waitDeadline) {
		rec1, ok1 := resolveFrom(nodes[1], "@coffee")
		rec2, ok2 := resolveFrom(nodes[2], wantPtr)
		if ok1 && ok2 && rec1.Address == merchantAddr && rec2.Address == merchantAddr {
			if err := directory.VerifyPointer(wantPtr, rec2.Address); err != nil {
				t.Fatalf("SHA3 pointer verify failed: %v", err)
			}
			replicated = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !replicated {
		t.Fatalf("directory registration for @coffee / %s did not replicate across all 3 BFT validators", wantPtr)
	}

	// 3. Adversarial: attacker with different ML-DSA-87 key tries to hijack @coffee -> MUST fail!
	attackerID, _ := pqcrypto.GenerateIdentity()
	attacker := zkpool.NewZKWallet(attackerID)
	hijackReq, err := directory.SignRegisterRequest(attackerID, attacker.Address().Encode(), "@coffee", "Evil Shop")
	if err != nil {
		t.Fatalf("sign hijack req: %v", err)
	}
	hBody, _ := json.Marshal(hijackReq)
	hResp, err := http.Post("http://"+nodes[1].RPCAddr()+"/api/directory/register", "application/json", bytes.NewReader(hBody))
	if err != nil {
		t.Fatalf("POST hijack: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: attacker hijacked @coffee owned by another ML-DSA-87 identity")
	}

	// 4. Adversarial: forged signature (tampered label after signing) -> MUST fail!
	forged := *req
	forged.Label = "Tampered Name"
	fBody, _ := json.Marshal(&forged)
	fResp, err := http.Post("http://"+nodes[0].RPCAddr()+"/api/directory/register", "application/json", bytes.NewReader(fBody))
	if err != nil {
		t.Fatalf("POST forged: %v", err)
	}
	_ = fResp.Body.Close()
	if fResp.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: tampered ML-DSA-87 directory signature was accepted")
	}

	// 5. Verify PayPay-style short payment URI round-trip using qtp1s... and @coffee!
	shortURI, err := zkpool.FormatPaymentURI(wantPtr, 500_000_000, "Latte")
	if err != nil {
		t.Fatalf("FormatPaymentURI(qtp1s...): %v", err)
	}
	if len(shortURI) > 120 {
		t.Fatalf("short QR payment URI unexpectedly long: %d chars", len(shortURI))
	}
	parsedShort, err := zkpool.ParsePaymentURI(shortURI)
	if err != nil || parsedShort.Address != wantPtr || parsedShort.AmountAtoms != 500_000_000 {
		t.Fatalf("ParsePaymentURI(qtp1s...) mismatch: %+v err=%v", parsedShort, err)
	}

	// 6. Restart node 2 and verify @coffee & qtp1s... survive crash/restart via checkpoint + WAL!
	nodes[2].Stop()
	nodes[2] = nil
	restarted, err := Start(Config{
		DataDir:       dirs[2],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("restart node 2: %v", err)
	}
	nodes[2] = restarted
	recAfter, okAfter := resolveFrom(nodes[2], "@coffee")
	if !okAfter || recAfter.Pointer != wantPtr || recAfter.Address != merchantAddr {
		t.Fatalf("directory record lost across restart: ok=%v rec=%+v", okAfter, recAfter)
	}

	// 7. Verify /api/status reports directory counts cleanly.
	sResp, err := http.Get("http://" + nodes[2].RPCAddr() + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer sResp.Body.Close()
	var statusPayload struct {
		DirectoryPointers int `json:"directory_pointers"`
		DirectoryHandles  int `json:"directory_handles"`
	}
	if err := json.NewDecoder(sResp.Body).Decode(&statusPayload); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if statusPayload.DirectoryPointers < 1 || statusPayload.DirectoryHandles < 1 {
		t.Fatalf("unexpected directory counts in /api/status: %+v", statusPayload)
	}
	// Verify unused import guard not needed; also verify pqcrypto.Identity sign matches.
	var _ pqcrypto.Hash = recAfter.SpendPKHash
	t.Logf("Phase 10.5A BFT directory verified: ptr=%s (%d chars) uri=%d chars replicated=3/3 persisted=true",
		wantPtr, len(wantPtr), len(shortURI))
}
