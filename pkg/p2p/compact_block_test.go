package p2p

import (
	"encoding/json"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func buildTestZKBlockWithRealTx(t *testing.T) (*zkpool.ZKBlock, *zkpool.ZKTransaction) {
	t.Helper()
	alice, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("alice wallet: %v", err)
	}
	bob, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("bob wallet: %v", err)
	}
	propID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("proposer identity: %v", err)
	}

	pool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	if _, _, err := pool.ApplyZKBlock(alice.Address(), nil); err != nil {
		t.Fatalf("mine seed block: %v", err)
	}
	if _, err := alice.Scan(pool); err != nil {
		t.Fatalf("alice scan: %v", err)
	}
	tx, err := alice.CreateZKPayment(pool, bob.Address(), 5*monetary.AtomicUnitsPerCoin, 10_000, []byte("compact-block-test"))
	if err != nil {
		t.Fatalf("CreateZKPayment: %v", err)
	}
	blk, err := pool.BuildCandidateBlock(propID, alice.Address(), []*zkpool.ZKTransaction{tx}, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlock: %v", err)
	}
	return blk, tx
}

func TestBinaryWireSmallerThanJSONAndCompactBlockHit(t *testing.T) {
	blk, tx := buildTestZKBlockWithRealTx(t)
	txHash := pqcrypto.Hash(tx.SigHash())

	// Verify binary gob framing avoids JSON Base64 33% bloat on real 128-bit zk-STARK payloads.
	jsonRaw, err := json.Marshal(tx)
	if err != nil {
		t.Fatalf("json marshal tx: %v", err)
	}
	binRaw, _, err := encodeGobPayload(tx)
	if err != nil {
		t.Fatalf("gob encode tx: %v", err)
	}
	if len(binRaw) >= len(jsonRaw) {
		t.Fatalf("expected binary tx (%d B) strictly smaller than JSON (%d B)", len(binRaw), len(jsonRaw))
	}
	t.Logf("128-bit ZKTx wire size: JSON=%d B -> Binary=%d B (%.1f%% reduction)",
		len(jsonRaw), len(binRaw), 100.0*(1.0-float64(len(binRaw))/float64(len(jsonRaw))))

	idA, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("idB: %v", err)
	}

	gotBlk := make(chan *zkpool.ZKBlock, 1)
	nodeA, err := NewNode(idA, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("nodeA: %v", err)
	}
	defer nodeA.Close()

	nodeB, err := NewNode(idB, "127.0.0.1:0", Handlers{
		LookupZKTx: func(h pqcrypto.Hash) *zkpool.ZKTransaction {
			if h == txHash {
				return tx
			}
			return nil
		},
		OnZKBlock: func(b *zkpool.ZKBlock) {
			select {
			case gotBlk <- b:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("nodeB: %v", err)
	}
	defer nodeB.Close()

	if err := nodeA.Connect(nodeB.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}

	// Confirm both binary framing and Compact Blocks negotiated over PQ TLS 1.3 handshake.
	statsA := nodeA.WireStats()
	if statsA.BinaryPeers != 1 || statsA.CompactPeers != 1 {
		t.Fatalf("expected BinaryPeers=1 CompactPeers=1, got %+v", statsA)
	}

	if err := nodeA.BroadcastZKBlock(blk); err != nil {
		t.Fatalf("BroadcastZKBlock: %v", err)
	}

	select {
	case recv := <-gotBlk:
		if recv.HeaderDigest() != blk.HeaderDigest() {
			t.Fatalf("reconstructed block header digest mismatch")
		}
		if len(recv.Txs) != 1 || pqcrypto.Hash(recv.Txs[0].SigHash()) != txHash {
			t.Fatalf("reconstructed block missing expected tx")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Compact Block reconstruction")
	}

	statsA = nodeA.WireStats()
	statsB := nodeB.WireStats()
	// Phase 10.2 STARK v4 shrinks a full 128-bit ZK tx to ~89 KB, so Compact Block saves ~89 KB (>99%!).
	if statsA.CompactBlocksSent != 1 || statsA.CompactBytesSaved < 50_000 {
		t.Fatalf("expected CompactBlocksSent=1 and >50KB saved, got %+v", statsA)
	}
	if statsB.CompactBlockHits != 1 || statsB.CompactBlockMisses != 0 || statsB.BinaryFramesRecv == 0 {
		t.Fatalf("expected 1 compact hit, 0 misses, binary recv > 0, got %+v", statsB)
	}
	t.Logf("Compact Block HIT verified: saved=%d bytes, binary_recv=%d", statsA.CompactBytesSaved, statsB.BinaryFramesRecv)
}

func TestCompactBlockMissingTxRecovery(t *testing.T) {
	blk, tx := buildTestZKBlockWithRealTx(t)
	txHash := pqcrypto.Hash(tx.SigHash())

	idA, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("idB: %v", err)
	}

	gotProp := make(chan *zkpool.ZKBlock, 1)
	nodeA, err := NewNode(idA, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("nodeA: %v", err)
	}
	defer nodeA.Close()

	// nodeB has an EMPTY mempool -> must detect miss, request missing tx via MsgZKBlockTxReq,
	// verify SigHash on MsgZKBlockTxResp, and deliver the complete proposal!
	nodeB, err := NewNode(idB, "127.0.0.1:0", Handlers{
		LookupZKTx: func(pqcrypto.Hash) *zkpool.ZKTransaction { return nil },
		OnZKProposal: func(b *zkpool.ZKBlock) {
			select {
			case gotProp <- b:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("nodeB: %v", err)
	}
	defer nodeB.Close()

	if err := nodeA.Connect(nodeB.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}

	if err := nodeA.BroadcastZKProposal(blk); err != nil {
		t.Fatalf("BroadcastZKProposal: %v", err)
	}

	select {
	case recv := <-gotProp:
		if recv.HeaderDigest() != blk.HeaderDigest() {
			t.Fatalf("recovered proposal digest mismatch")
		}
		if len(recv.Txs) != 1 || pqcrypto.Hash(recv.Txs[0].SigHash()) != txHash {
			t.Fatalf("recovered proposal missing expected tx")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Compact Block missing-tx recovery")
	}

	statsB := nodeB.WireStats()
	if statsB.CompactBlockMisses != 1 {
		t.Fatalf("expected CompactBlockMisses=1, got %+v", statsB)
	}
	t.Logf("Compact Block missing-tx recovery verified (misses=%d, binary_recv=%d)", statsB.CompactBlockMisses, statsB.BinaryFramesRecv)
}
