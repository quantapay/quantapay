package node

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestRealTimeSSEMempoolAndBlockPush(t *testing.T) {
	merchant, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("merchant wallet: %v", err)
	}
	customer, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("customer wallet: %v", err)
	}

	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		FounderAddr:   customer.Address().Encode(),
		Policy:        monetary.DevnetFullEconomicsPolicy(),
		BlockInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Start daemon: %v", err)
	}
	defer d.Stop()

	// Seed Block #1 so customer has spendable Founder stream funds.
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow #1: %v", err)
	}
	if _, err := customer.Scan(d.Pool()); err != nil {
		t.Fatalf("customer scan: %v", err)
	}

	// Open real HTTP SSE stream to GET /api/events.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+d.RPCAddr()+"/api/events", nil)
	if err != nil {
		t.Fatalf("new SSE req: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect /api/events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/events, got %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected Content-Type: %s", resp.Header.Get("Content-Type"))
	}

	type sseFrame struct {
		event string
		data  string
	}
	frames := make(chan sseFrame, 16)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		var curEvent string
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "event: ") {
				curEvent = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				frames <- sseFrame{event: curEvent, data: strings.TrimPrefix(line, "data: ")}
				curEvent = ""
			}
		}
	}()

	// 1. Expect immediate "connected" handshake event.
	select {
	case f := <-frames:
		if f.event != "connected" {
			t.Fatalf("expected connected event first, got %q", f.event)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE connected event")
	}

	// 2. Customer proves a 128-bit zk-STARK POS payment and submits to node.
	const posAmount = 3 * monetary.AtomicUnitsPerCoin
	const posMemo = "Espresso [POS-93A1]"
	tx, err := customer.CreateZKPayment(d.Pool(), merchant.Address(), posAmount, 10_000, []byte(posMemo))
	if err != nil {
		t.Fatalf("CreateZKPayment: %v", err)
	}
	if err := d.SubmitRawZKTransaction(tx); err != nil {
		t.Fatalf("SubmitRawZKTransaction: %v", err)
	}

	// 3. Expect immediate "mempool_tx" push containing the encrypted compact outputs!
	select {
	case f := <-frames:
		if f.event != "mempool_tx" {
			t.Fatalf("expected mempool_tx event, got %q", f.event)
		}
		var ev sseMempoolTxEvent
		if err := json.Unmarshal([]byte(f.data), &ev); err != nil {
			t.Fatalf("unmarshal mempool_tx: %v", err)
		}
		if !ev.Unconfirmed || len(ev.Outputs) == 0 {
			t.Fatalf("invalid mempool_tx event: %+v", ev)
		}
		// Merchant decrypts locally via read-only ViewingKey (zero server exposure!) to confirm instant detection.
		vk := merchant.ExportViewingKey()
		matched := false
		for _, out := range ev.Outputs {
			rec := zkpool.ZKOutputRecord{
				BlockHeight: out.H,
				LeafIndex:   out.I,
				Commitment:  out.C,
				Encrypted: &pqcrypto.EncryptedNote{
					ViewTag:       out.VT,
					KEMAlg:        pqcrypto.KEMAlgorithmID(out.Alg),
					KEMCiphertext: out.KEM,
					Nonce:         out.N,
					Ciphertext:    out.CT,
				},
			}
			note, ok, err := vk.DecryptOutput(rec)
			if err != nil || !ok || note == nil {
				continue
			}
			if note.Value == posAmount && note.Memo == posMemo {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("merchant could not locally decrypt POS payment from mempool_tx SSE push!")
		}
		t.Logf("SSE mempool_tx instant POS detection verified (%d outputs, sighash=%s)", len(ev.Outputs), ev.SigHash[:16])
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE mempool_tx event")
	}

	// 4. Finalize Block #2 and expect immediate "block" push with confirmed outputs + spent nullifier!
	blk, err := d.ProduceBlockNow()
	if err != nil {
		t.Fatalf("ProduceBlockNow #2: %v", err)
	}
	select {
	case f := <-frames:
		if f.event != "block" {
			t.Fatalf("expected block event, got %q", f.event)
		}
		var ev sseBlockEvent
		if err := json.Unmarshal([]byte(f.data), &ev); err != nil {
			t.Fatalf("unmarshal block event: %v", err)
		}
		if ev.Height != blk.Height || ev.TxCount != 1 || len(ev.SpentNullifiers) != len(tx.Nullifiers) {
			t.Fatalf("unexpected block SSE payload: h=%d txs=%d spent=%d", ev.Height, ev.TxCount, len(ev.SpentNullifiers))
		}
		vk := merchant.ExportViewingKey()
		matchedConfirmed := false
		for _, out := range ev.Outputs {
			rec := zkpool.ZKOutputRecord{
				BlockHeight: out.H,
				LeafIndex:   out.I,
				Commitment:  out.C,
				Encrypted: &pqcrypto.EncryptedNote{
					ViewTag:       out.VT,
					KEMAlg:        pqcrypto.KEMAlgorithmID(out.Alg),
					KEMCiphertext: out.KEM,
					Nonce:         out.N,
					Ciphertext:    out.CT,
				},
			}
			note, ok, err := vk.DecryptOutput(rec)
			if err != nil || !ok || note == nil {
				continue
			}
			if note.Value == posAmount && note.Memo == posMemo {
				matchedConfirmed = true
			}
		}
		if !matchedConfirmed {
			t.Fatalf("merchant could not decrypt confirmed POS payment from block SSE push!")
		}
		t.Logf("SSE finalized block #%d POS confirmation verified (%d outputs, %d spent nullifiers)",
			ev.Height, len(ev.Outputs), len(ev.SpentNullifiers))
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE block event")
	}
}
