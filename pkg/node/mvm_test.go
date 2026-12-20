package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/zkpool"
)

func TestMVMScheduleMainnetFreezeAndTestnetOpen(t *testing.T) {
	mainSched := zkpool.MVMScheduleForChain(zkpool.MainnetChainID)
	testSched := zkpool.MVMScheduleForChain(zkpool.TestnetChainID)

	// 1. All 8 peripheral modules are frozen on Mainnet below Day 90 (2,592,000) and open at/after.
	modules := []string{"oracle", "subscription", "governance", "directory", "xmr_swap", "qusd", "contracts", "vault"}
	for _, mod := range modules {
		if mainSched.IsModuleEnabled(mod, 0) || mainSched.IsModuleEnabled(mod, zkpool.MainnetMVMActivationHeight-1) {
			t.Fatalf("Mainnet module %s should be frozen before height %d", mod, zkpool.MainnetMVMActivationHeight)
		}
		if !mainSched.IsModuleEnabled(mod, zkpool.MainnetMVMActivationHeight) {
			t.Fatalf("Mainnet module %s should be enabled at height %d", mod, zkpool.MainnetMVMActivationHeight)
		}
		if !testSched.IsModuleEnabled(mod, 0) {
			t.Fatalf("Testnet module %s should be enabled from height 0", mod)
		}
	}

	// 2. StateOp gating: staking and non-XMR HTLC remain open; peripheral ops frozen until Day 90.
	for _, k := range []zkpool.StateOpKind{
		zkpool.StateOpStakeRegister, zkpool.StateOpStakeUnbond, zkpool.StateOpStakeDelegate,
		zkpool.StateOpStakeUndelegate, zkpool.StateOpStakeClaim,
		zkpool.StateOpSwapLock, zkpool.StateOpSwapClaim, zkpool.StateOpSwapRefund,
	} {
		if !mainSched.IsStateOpEnabled(k, 1) {
			t.Fatalf("expected core StateOp %d enabled at Mainnet Genesis", k)
		}
	}
	for _, k := range []zkpool.StateOpKind{
		zkpool.StateOpDirectoryRegister, zkpool.StateOpOraclePriceVote,
		zkpool.StateOpSubCreate, zkpool.StateOpSubPull, zkpool.StateOpSubTopUp, zkpool.StateOpSubCancel,
		zkpool.StateOpSwapPunish,
	} {
		if mainSched.IsStateOpEnabled(k, 1) {
			t.Fatalf("expected peripheral StateOp %d frozen at Mainnet Genesis", k)
		}
		if !mainSched.IsStateOpEnabled(k, zkpool.MainnetMVMActivationHeight) {
			t.Fatalf("expected peripheral StateOp %d enabled at Mainnet activation height", k)
		}
	}

	// 3. Spin up a Mainnet-chained daemon and verify HTTP 403 freeze responses, static BaseMinTxFee,
	//    and XMR swap-lock StateOp rejection.
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		ChainID:       zkpool.MainnetChainID,
		Validator:     false,
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
		APIToken:      "test-token",
	})
	if err != nil {
		t.Fatalf("Start mainnet daemon: %v", err)
	}
	defer d.Stop()

	if got, want := d.BaseMinTxFee(), d.host.ActiveRuntime().MinTxFee; got != want {
		t.Fatalf("BaseMinTxFee while oracle frozen = %d, want static runtime ceiling %d", got, want)
	}

	// XMR swap lock MUST be rejected at height < 2,592,000, while non-XMR EVM swap lock passes MVM check.
	xmrPayload, _ := json.Marshal(map[string]any{"direction": "QTP_TO_XMR", "evm_token": "XMR"})
	if err := d.isStateOpAllowedAtHeight(zkpool.StateOp{Kind: zkpool.StateOpSwapLock, Payload: xmrPayload}, 10); err == nil {
		t.Fatal("expected XMR StateOpSwapLock rejected while xmr_swap is frozen")
	}
	evmPayload, _ := json.Marshal(map[string]any{"direction": "QTP_TO_EVM", "evm_token": "USDC"})
	if err := d.isStateOpAllowedAtHeight(zkpool.StateOp{Kind: zkpool.StateOpSwapLock, Payload: evmPayload}, 10); err != nil {
		t.Fatalf("expected non-XMR EVM StateOpSwapLock allowed at Genesis, got %v", err)
	}

	// RPC endpoints return HTTP 403 while frozen.
	cases := []struct {
		name    string
		handler http.HandlerFunc
		body    string
	}{
		{"oracle_vote", d.handleOracleVote, `{}`},
		{"vault_create", d.handleCreateVault, `{}`},
		{"sub_create", d.handleCreateSubscription, `{}`},
		{"gov_propose", d.handlePropose, `{"title":"test"}`},
		{"gov_vote", d.handleVote, `{"proposal_id":1,"choice":"yes"}`},
		{"gov_tally", d.handleTally, `{"proposal_id":1}`},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
		tc.handler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s returned HTTP %d (body=%s), want 403 Forbidden while MVM-frozen", tc.name, rec.Code, rec.Body.String())
		}
	}
}
