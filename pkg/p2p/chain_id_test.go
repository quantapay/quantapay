package p2p

import (
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestChainIDNetworkIsolationAndReplayProtection(t *testing.T) {
	idMain1, _ := pqcrypto.GenerateIdentity()
	idMain2, _ := pqcrypto.GenerateIdentity()
	idTest, _ := pqcrypto.GenerateIdentity()

	main1, err := NewNode(idMain1, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("main1: %v", err)
	}
	defer main1.Close()
	main1.SetChainID(zkpool.MainnetChainID)

	main2, err := NewNode(idMain2, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("main2: %v", err)
	}
	defer main2.Close()
	main2.SetChainID(zkpool.MainnetChainID)

	testNode, err := NewNode(idTest, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("testNode: %v", err)
	}
	defer testNode.Close()
	testNode.SetChainID(zkpool.TestnetChainID)

	// 1. Mainnet <-> Mainnet MUST connect cleanly!
	if err := main2.Connect(main1.Addr()); err != nil {
		t.Fatalf("expected mainnet-to-mainnet connection to succeed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if main1.PeerCount() != 1 || main2.PeerCount() != 1 {
		t.Fatalf("expected 1 peer each on mainnet mesh, got %d/%d", main1.PeerCount(), main2.PeerCount())
	}

	// 2. Testnet -> Mainnet MUST BE REJECTED at PQ TLS 1.3 handshake!
	if err := testNode.Connect(main1.Addr()); err == nil {
		t.Fatal("SECURITY FAILURE: testnet node connected to mainnet peer")
	}
	// 3. Mainnet -> Testnet MUST BE REJECTED at PQ TLS 1.3 handshake!
	if err := main1.Connect(testNode.Addr()); err == nil {
		t.Fatal("SECURITY FAILURE: mainnet node connected to testnet peer")
	}

	// 4. Cross-network ZKTransaction replay protection (Testnet tx -> Mainnet pool & vice versa)!
	senderID, _ := pqcrypto.GenerateIdentity()
	recipID, _ := pqcrypto.GenerateIdentity()
	wTest := zkpool.NewZKWallet(senderID)
	wMain := zkpool.NewZKWallet(senderID)
	recip := zkpool.NewZKWallet(recipID)

	pol := monetary.DevnetPolicy()
	poolTest := zkpool.NewZKPool(pol, nil)
	poolTest.SetChainID(zkpool.TestnetChainID)
	poolMain := zkpool.NewZKPool(pol, nil)
	poolMain.SetChainID(zkpool.MainnetChainID)

	// Produce 1 block on each pool so both wallets have spendable funds.
	blkTest, err := poolTest.ProduceBlock(senderID, wTest.Address(), nil)
	if err != nil {
		t.Fatalf("produce testnet block: %v", err)
	}
	blkMain, err := poolMain.ProduceBlock(senderID, wMain.Address(), nil)
	if err != nil {
		t.Fatalf("produce mainnet block: %v", err)
	}
	if blkMain.ChainID != zkpool.MainnetChainID {
		t.Fatalf("mainnet block chain_id = %q, want %q", blkMain.ChainID, zkpool.MainnetChainID)
	}
	if blkTest.ChainID != "" {
		t.Fatalf("legacy testnet block should omit chain_id for rolling compat, got %q", blkTest.ChainID)
	}

	_, _ = wTest.Scan(poolTest)
	_, _ = wMain.Scan(poolMain)

	txTest, err := wTest.CreateZKPayment(poolTest, recip.Address(), 100_000_000, 10_000, []byte("test"))
	if err != nil {
		t.Fatalf("create testnet tx: %v", err)
	}
	txMain, err := wMain.CreateZKPayment(poolMain, recip.Address(), 100_000_000, 10_000, []byte("main"))
	if err != nil {
		t.Fatalf("create mainnet tx: %v", err)
	}
	if txMain.ChainID != zkpool.MainnetChainID {
		t.Fatalf("mainnet tx chain_id = %q, want %q", txMain.ChainID, zkpool.MainnetChainID)
	}
	if err := poolMain.VerifyZKTransaction(txMain); err != nil {
		t.Fatalf("valid mainnet tx failed verification: %v", err)
	}
	if err := poolMain.VerifyZKTransaction(txTest); err == nil {
		t.Fatal("SECURITY FAILURE: testnet tx accepted on mainnet pool")
	}
	if err := poolTest.VerifyZKTransaction(txMain); err == nil {
		t.Fatal("SECURITY FAILURE: mainnet tx accepted on testnet pool")
	}
	// Forging ChainID onto a Testnet tx MUST break the STARK SigHash binding!
	forged := *txTest
	forged.ChainID = zkpool.MainnetChainID
	if err := poolMain.VerifyZKTransaction(&forged); err == nil {
		t.Fatal("SECURITY FAILURE: re-stamped testnet tx bypassed STARK SigHash binding on mainnet")
	}
}
