package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

func TestPhase5FaucetVaultAndDynamicStakingRPC(t *testing.T) {
	pol := monetary.DevnetFullEconomicsPolicy()
	d, err := Start(Config{
		DataDir:         t.TempDir(),
		P2PListen:       "127.0.0.1:0",
		RPCListen:       "127.0.0.1:0",
		Policy:          pol,
		FaucetAmountQTP: 10,
		FaucetCooldown:  10 * time.Minute,
		StakingPolicy: staking.Policy{
			MinStakeAtomic:    100 * monetary.AtomicUnitsPerCoin,
			EpochBlocks:       4,
			UnbondDelayBlocks: 8,
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	// Mine 2 blocks so the faucet node has shielded validator earnings to dispense.
	for range 2 {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow: %v", err)
		}
	}

	base := "http://" + d.RPCAddr()
	client := &http.Client{Timeout: 10 * time.Second}

	// 1. Testnet Faucet: dispense 10 QTP to fresh web wallet, then verify immediate repeat is 429 rate-limited!
	userWallet, _ := zkpool.GenerateZKWallet()
	fReq, _ := json.Marshal(map[string]string{"address": userWallet.Address().Encode()})
	resp, err := client.Post(base+"/api/faucet", "application/json", bytes.NewReader(fReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("faucet first claim failed: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	resp2, err := client.Post(base+"/api/faucet", "application/json", bytes.NewReader(fReq))
	if err != nil || resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on immediate repeat faucet claim, got err=%v status=%v", err, resp2)
	}
	_ = resp2.Body.Close()

	// Seal the faucet transaction into Block #3 and verify userWallet receives exact 10 QTP!
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 3: %v", err)
	}
	if _, err := userWallet.Scan(d.Pool()); err != nil {
		t.Fatalf("userWallet.Scan: %v", err)
	}
	if userWallet.Balance() != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("userWallet balance = %d, want 10 QTP", userWallet.Balance())
	}

	// 2. Social Recovery Vault via RPC: Create -> 2-of-3 Guardian Approve -> Mine past Timelock -> Execute!
	owner, _ := pqcrypto.GenerateIdentity()
	newOwner, _ := pqcrypto.GenerateIdentity()
	g1, _ := pqcrypto.GenerateIdentity()
	g2, _ := pqcrypto.GenerateIdentity()
	g3, _ := pqcrypto.GenerateIdentity()

	createReq, err := vault.SignCreateVault(
		owner, "Testnet Treasury", zkpool.NewZKWallet(owner).Address().Encode(),
		[]pqcrypto.Hash{g1.SpendPKHash, g2.SpendPKHash, g3.SpendPKHash}, 2, 2, 42,
	)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := json.Marshal(createReq)
	vr, err := client.Post(base+"/api/vaults/create", "application/json", bytes.NewReader(cb))
	if err != nil || vr.StatusCode != http.StatusOK {
		t.Fatalf("create vault failed: err=%v status=%v", err, vr)
	}
	var createOut struct {
		Vault vault.Vault `json:"vault"`
	}
	_ = json.NewDecoder(vr.Body).Decode(&createOut)
	_ = vr.Body.Close()

	newAddr := zkpool.NewZKWallet(newOwner).Address().Encode()
	for _, g := range []*pqcrypto.Identity{g1, g2} {
		ap, _ := vault.SignApproveRecovery(g, createOut.Vault.ID, newOwner.SpendPKHash, newAddr)
		ab, _ := json.Marshal(ap)
		ar, err := client.Post(base+"/api/vaults/approve", "application/json", bytes.NewReader(ab))
		if err != nil || ar.StatusCode != http.StatusOK {
			t.Fatalf("approve recovery failed: err=%v status=%v", err, ar)
		}
		_ = ar.Body.Close()
	}

	// Mine 2 blocks to satisfy DelayBlocks=2.
	for range 2 {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatal(err)
		}
	}
	execBody, _ := json.Marshal(map[string]any{"vault_id": createOut.Vault.ID})
	er, err := client.Post(base+"/api/vaults/execute", "application/json", bytes.NewReader(execBody))
	if err != nil || er.StatusCode != http.StatusOK {
		t.Fatalf("execute recovery failed: err=%v status=%v", err, er)
	}
	var execOut struct {
		Vault vault.Vault `json:"vault"`
	}
	_ = json.NewDecoder(er.Body).Decode(&execOut)
	_ = er.Body.Close()
	if execOut.Vault.OwnerPKHash != newOwner.SpendPKHash {
		t.Fatalf("vault owner not rotated: got %s want %s", execOut.Vault.OwnerPKHash.Short(), newOwner.SpendPKHash.Short())
	}

	// 3. Permissionless Validator Registration via RPC + Epoch-Boundary Activation!
	newVal, _ := pqcrypto.GenerateIdentity()
	regReq, err := staking.SignRegister(newVal, "community-eu-1", "eu1.quantapay.org:9000", zkpool.NewZKWallet(newVal).Address().Encode(), 200*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := json.Marshal(regReq)
	rr, err := client.Post(base+"/api/validators/register", "application/json", bytes.NewReader(rb))
	if err != nil || rr.StatusCode != http.StatusOK {
		t.Fatalf("register validator failed: err=%v status=%v", err, rr)
	}
	_ = rr.Body.Close()

	// Mine to next epoch boundary (EpochBlocks=4 -> height 8) and confirm validator activates!
	for d.Pool().Height() < 8 {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatal(err)
		}
	}
	lr, err := client.Get(base + "/api/validators")
	if err != nil || lr.StatusCode != http.StatusOK {
		t.Fatalf("list validators failed: err=%v status=%v", err, lr)
	}
	var listOut struct {
		ActiveCount int `json:"active_count"`
	}
	_ = json.NewDecoder(lr.Body).Decode(&listOut)
	_ = lr.Body.Close()
	if listOut.ActiveCount < 1 {
		t.Fatalf("expected newly registered validator to activate at epoch boundary, active_count=%d", listOut.ActiveCount)
	}
}
