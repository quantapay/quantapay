package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

func fundTestWalletOnDaemon(t *testing.T, d *Daemon, w *zkpool.ZKWallet, minBalance uint64) {
	t.Helper()
	// Mine blocks with a temporary reward address override OR use node wallet to send to w.
	// Since Daemon pays block rewards to d.rewardAddr, transfer from d.wallet to w once funded.
	for i := 0; i < 6; i++ {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow funding block %d: %v", i, err)
		}
	}
	fee := d.EffectiveMinFee()
	if _, _, err := d.SendPrivatePayment(w.Address().Encode(), minBalance, []byte("fund-test-wallet")); err != nil {
		t.Fatalf("SendPrivatePayment to test wallet: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow confirm wallet funding: %v", err)
	}
	if _, err := w.Scan(d.pool); err != nil {
		t.Fatalf("wallet Scan after funding: %v", err)
	}
	if w.Balance() < minBalance {
		t.Fatalf("wallet balance = %d, want >= %d (fee=%d)", w.Balance(), minBalance, fee)
	}
}

func TestNativeL1ShieldedSwapEscrowEndToEndClaimZeroInflation(t *testing.T) {
	// Strict Mainnet network with EnableExperimentalSwaps=false:
	// Legacy unescrowed swaps are rejected (501), while Split-Boundary Native L1 Escrow
	// swaps work natively and release real spendable shielded QTP with 0% inflation.
	pol := monetary.MainnetPolicy()
	pol.InitialReward = 50 * monetary.AtomicUnitsPerCoin // generous test block subsidy
	pol.RewardBatchEpochBlocks = 0                       // immediate coinbase outputs for fast test
	pol.RewardBatchActivationHeight = 0

	d, err := Start(Config{
		DataDir:                 t.TempDir(),
		ChainID:                 zkpool.MainnetChainID,
		P2PListen:               "127.0.0.1:0",
		RPCListen:               "127.0.0.1:0",
		BlockInterval:           time.Hour,
		Policy:                  pol,
		EnableExperimentalSwaps: false,
	})
	if err != nil {
		t.Fatalf("start mainnet daemon: %v", err)
	}
	defer d.Stop()
	base := "http://" + d.RPCAddr()

	aliceID, _ := pqcrypto.GenerateIdentity()
	alice := zkpool.NewZKWallet(aliceID)
	bobID, _ := pqcrypto.GenerateIdentity()
	bob := zkpool.NewZKWallet(bobID)
	carolID, _ := pqcrypto.GenerateIdentity()
	carol := zkpool.NewZKWallet(carolID)

	swapAmt := 25 * monetary.AtomicUnitsPerCoin
	fundTestWalletOnDaemon(t, d, alice, 30*monetary.AtomicUnitsPerCoin)

	preimage, hashLock, err := swap.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}

	reqUnsigned := &swap.CreateSwapRequest{
		Direction:              "QTP_TO_EVM",
		RecipientPKHash:        bobID.SpendPKHash,
		RecipientAddress:       bob.Address().Encode(),
		RefundAddress:          alice.Address().Encode(),
		QTPAmountAtomic:        swapAmt,
		HashLock:               hashLock,
		EVMChain:               "Base",
		EVMToken:               "USDC",
		EVMAmount:              "50.00",
		RefundBlocks:           swap.MinStrictRefundBlocks, // 28,800 blocks (24h)
		CounterpartyTimeoutSec: 129_600,                    // 36h EVM maker lock -> 12h directed safety gap
		SwapRole:               swap.RoleResponderSecond,
		Nonce:                  9001,
	}
	signedReq, err := swap.SignCreateSwap(aliceID, reqUnsigned)
	if err != nil {
		t.Fatalf("SignCreateSwap: %v", err)
	}

	// Legacy unescrowed call (FundingTx == nil) MUST still return 501 on Mainnet!
	rawNoFund, _ := json.Marshal(signedReq)
	noFundResp, err := http.Post(base+"/api/swaps/create", "application/json", bytes.NewReader(rawNoFund))
	if err != nil {
		t.Fatalf("POST unescrowed swap: %v", err)
	}
	noFundResp.Body.Close()
	if noFundResp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("GHSA-w724-mmcx-95fc regression: unescrowed swap returned %d, want 501", noFundResp.StatusCode)
	}

	// Build real shielded STARK FundingTx locking 25 QTP into SwapEscrowAddress().
	swapID, _, escrowMemo, err := swap.ComputeEscrowBinding(aliceID.SpendPKHash, signedReq)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding: %v", err)
	}
	fee := d.EffectiveMinFee()
	fundingTx, err := zkpool.CreateSwapFundingTx(alice, d.pool, escrowMemo, swapAmt, fee)
	if err != nil {
		t.Fatalf("CreateSwapFundingTx: %v", err)
	}
	signedReq.FundingTx = fundingTx

	// Verify unmined-FundingTx spoof is REJECTED by consensus ApplyStateOp if FundingTx is neither on-chain nor in block.
	spoofLockOp, err := swap.EncodeLockStateOp(signedReq)
	if err != nil {
		t.Fatalf("EncodeLockStateOp: %v", err)
	}
	tmpSwapReg := swap.NewRegistry()
	if _, _, err := tmpSwapReg.ApplyStateOp(spoofLockOp, d.pool.Height()+1, d.pool.Root(), nil, d.pool, true); err == nil {
		t.Fatal("SECURITY FAILURE: ApplyStateOp accepted unmined FundingTx spoof")
	}

	// Submit real Split-Boundary L1 escrow swap over /api/swaps/create (enabled by default on Mainnet!).
	rawCreate, _ := json.Marshal(signedReq)
	resp, err := http.Post(base+"/api/swaps/create", "application/json", bytes.NewReader(rawCreate))
	if err != nil {
		t.Fatalf("POST L1 escrow /api/swaps/create: %v", err)
	}
	var createOut struct {
		Status           string `json:"status"`
		EscrowBacked     bool   `json:"escrow_backed"`
		SwapID           string `json:"swap_id"`
		HashLockPoseidon string `json:"hash_lock_poseidon"`
		Error            string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&createOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !createOut.EscrowBacked || createOut.SwapID != swapID.Hex() {
		t.Fatalf("escrow /api/swaps/create failed: code=%d err=%s out=%+v", resp.StatusCode, createOut.Error, createOut)
	}

	// Mine block locking the FundingTx & StateOpSwapLock atomically on-chain.
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow lock: %v", err)
	}
	locked, ok := d.swaps.Get(swapID)
	if !ok || !locked.EscrowBacked || locked.Status != swap.StatusEscrowLocked {
		t.Fatalf("expected LOCKED escrow-backed swap, got ok=%v swap=%+v", ok, locked)
	}

	// FundingTx replay into a second nonce MUST fail!
	replayUnsigned := *reqUnsigned
	replayUnsigned.Nonce = 9002
	replayReq, _ := swap.SignCreateSwap(aliceID, &replayUnsigned)
	replayReq.FundingTx = fundingTx
	rawReplay, _ := json.Marshal(replayReq)
	repResp, err := http.Post(base+"/api/swaps/create", "application/json", bytes.NewReader(rawReplay))
	if err != nil {
		t.Fatalf("POST replay create: %v", err)
	}
	repResp.Body.Close()
	if repResp.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: FundingTx replay into new swap nonce succeeded")
	}

	// Wrong preimage MUST fail via native OpSHA256 verification.
	badPre := make([]byte, 32)
	badPre[0] = 0x55
	badClaim, _ := swap.SignClaimSwap(bobID, swapID, badPre)
	badRaw, _ := json.Marshal(badClaim)
	badResp, err := http.Post(base+"/api/swaps/claim", "application/json", bytes.NewReader(badRaw))
	if err != nil {
		t.Fatalf("POST bad claim: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode == http.StatusOK {
		t.Fatal("expected wrong preimage claim to be rejected")
	}

	// Bob claims with real SHA-256 preimage!
	mintedBeforeClaim := d.pool.TotalMinted()
	claimReq, err := swap.SignClaimSwap(bobID, swapID, preimage[:])
	if err != nil {
		t.Fatalf("SignClaimSwap: %v", err)
	}
	rawClaim, _ := json.Marshal(claimReq)
	cResp, err := http.Post(base+"/api/swaps/claim", "application/json", bytes.NewReader(rawClaim))
	if err != nil {
		t.Fatalf("POST /api/swaps/claim: %v", err)
	}
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/swaps/claim failed: code=%d", cResp.StatusCode)
	}

	claimBlk, err := d.ProduceBlockNow()
	if err != nil {
		t.Fatalf("ProduceBlockNow claim: %v", err)
	}
	if len(claimBlk.EscrowReleases) != 1 {
		t.Fatalf("expected 1 deterministic EscrowRelease note in claim block, got %d", len(claimBlk.EscrowReleases))
	}
	// ZERO INFLATION invariant: TotalMinted increases strictly by block subsidy (50 QTP), NEVER by swapAmt!
	wantMinted := mintedBeforeClaim + pol.InitialReward
	if d.pool.TotalMinted() != wantMinted {
		t.Fatalf("INFLATION BUG: TotalMinted = %d, want exact %d (swapAmt must not mint new coins!)", d.pool.TotalMinted(), wantMinted)
	}

	claimed, _ := d.swaps.Get(swapID)
	wantPreHex := "0x" + hex.EncodeToString(preimage[:])
	if claimed.Status != swap.StatusEscrowClaimed || claimed.RevealedPreimage != wantPreHex {
		t.Fatalf("unexpected claimed swap state: %+v", claimed)
	}

	// Bob scans the L1 Poseidon Merkle tree and receives REAL spendable 25 QTP!
	if _, err := bob.Scan(d.pool); err != nil {
		t.Fatalf("bob.Scan: %v", err)
	}
	if bob.Balance() != swapAmt {
		t.Fatalf("Bob shielded balance after escrow claim = %d, want exact %d", bob.Balance(), swapAmt)
	}

	// Bob PROVES spending those released escrow coins to Carol in a fresh 128-bit Goldilocks zk-STARK tx!
	sendAmt := 10 * monetary.AtomicUnitsPerCoin
	bobTx, err := bob.CreateZKPayment(d.pool, carol.Address(), sendAmt, fee, []byte("spent-from-swap-escrow"))
	if err != nil {
		t.Fatalf("Bob CreateZKPayment from claimed swap escrow: %v", err)
	}
	if err := d.SubmitRawZKTransaction(bobTx); err != nil {
		t.Fatalf("SubmitRawZKTransaction from claimed escrow: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow confirm Bob->Carol: %v", err)
	}
	if _, err := carol.Scan(d.pool); err != nil {
		t.Fatalf("carol.Scan: %v", err)
	}
	if carol.Balance() != sendAmt {
		t.Fatalf("Carol balance = %d, want %d", carol.Balance(), sendAmt)
	}

	// Double-claim or refund after CLAIMED MUST fail!
	cResp2, _ := http.Post(base+"/api/swaps/claim", "application/json", bytes.NewReader(rawClaim))
	cResp2.Body.Close()
	if cResp2.StatusCode == http.StatusOK {
		t.Fatal("expected double-claim on already CLAIMED escrow to fail")
	}

	// Security check: Forging an unauthorized EscrowRelease note into a block without a matching Swap StateOp MUST fail!
	forgedRelease, err := zkpool.BuildSwapEscrowReleaseNote(
		d.pool.Height()+1, d.pool.Root(), swapID, zkpool.SwapReleaseBranchClaim, carol.Address(), 1_000_000,
	)
	if err != nil {
		t.Fatalf("BuildSwapEscrowReleaseNote: %v", err)
	}
	forgedBlk := &zkpool.ZKBlock{
		Height:         d.pool.Height() + 1,
		ParentRoot:     d.pool.Root(),
		EscrowReleases: []*zkpool.ZKOutputRecord{forgedRelease},
	}
	if err := d.validateBlockStateOps(forgedBlk); err == nil {
		t.Fatal("SECURITY FAILURE: validateBlockStateOps admitted forged EscrowReleases without matching Swap StateOp")
	}
}

func TestNativeL1SwapEscrowRefundAndXMRPunish(t *testing.T) {
	pol := monetary.DevnetStreamingPolicy()
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
		Policy:        pol,
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer d.Stop()
	base := "http://" + d.RPCAddr()

	aliceID, _ := pqcrypto.GenerateIdentity()
	alice := zkpool.NewZKWallet(aliceID)
	bobID, _ := pqcrypto.GenerateIdentity()
	bob := zkpool.NewZKWallet(bobID)
	fundTestWalletOnDaemon(t, d, alice, 40*monetary.AtomicUnitsPerCoin)
	fee := d.EffectiveMinFee()

	// 1. ETH Escrow Refund path (refund succeeds ONLY when Height >= RefundHeight, returning exact shielded QTP to Alice).
	_, hl, _ := swap.GenerateSecret()
	refAmt := 12 * monetary.AtomicUnitsPerCoin
	refUnsigned := &swap.CreateSwapRequest{
		Direction:              "QTP_TO_EVM",
		RecipientPKHash:        bobID.SpendPKHash,
		RecipientAddress:       bob.Address().Encode(),
		RefundAddress:          alice.Address().Encode(),
		QTPAmountAtomic:        refAmt,
		HashLock:               hl,
		EVMToken:               "USDC",
		RefundBlocks:           4,
		CounterpartyTimeoutSec: 86_400,
		SwapRole:               swap.RoleResponderSecond,
		Nonce:                  301,
	}
	refReq, _ := swap.SignCreateSwap(aliceID, refUnsigned)
	refID, _, refMemo, err := swap.ComputeEscrowBinding(aliceID.SpendPKHash, refReq)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding refund test: %v", err)
	}
	refFund, err := zkpool.CreateSwapFundingTx(alice, d.pool, refMemo, refAmt, fee)
	if err != nil {
		t.Fatalf("CreateSwapFundingTx refund: %v", err)
	}
	refReq.FundingTx = refFund
	if err := d.SubmitRawZKTransaction(refFund); err != nil {
		t.Fatalf("SubmitRawZKTransaction refFund: %v", err)
	}
	lockOp, _ := swap.EncodeLockStateOp(refReq)
	d.admitStateOp(lockOp)
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow ref lock: %v", err)
	}
	lockedRef, _ := d.swaps.Get(refID)

	// Premature refund before RefundHeight MUST be rejected.
	refundReq, _ := swap.SignRefundSwap(aliceID, refID, lockedRef.RefundHeight)
	rawRefund, _ := json.Marshal(refundReq)
	premResp, _ := http.Post(base+"/api/swaps/refund", "application/json", bytes.NewReader(rawRefund))
	premResp.Body.Close()
	if premResp.StatusCode == http.StatusOK {
		t.Fatal("expected premature refund before RefundHeight to be rejected")
	}

	// Advance to RefundHeight and scan Alice's balance right before refund.
	for d.pool.Height()+1 < lockedRef.RefundHeight {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow advance: %v", err)
		}
	}
	if _, err := alice.Scan(d.pool); err != nil {
		t.Fatalf("alice.Scan pre-refund: %v", err)
	}
	aliceBefore := alice.Balance()

	rResp, err := http.Post(base+"/api/swaps/refund", "application/json", bytes.NewReader(rawRefund))
	if err != nil {
		t.Fatalf("POST /api/swaps/refund: %v", err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/swaps/refund at RefundHeight failed: %d", rResp.StatusCode)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow ref settle: %v", err)
	}
	if _, err := alice.Scan(d.pool); err != nil {
		t.Fatalf("alice.Scan post-refund: %v", err)
	}
	if alice.Balance() != aliceBefore+refAmt {
		t.Fatalf("Alice balance after escrow refund = %d, want %d (+%d QTP)", alice.Balance(), aliceBefore+refAmt, refAmt)
	}

	// 2. Monero XMR_ED25519 Escrow Punish path (recipient claims shielded QTP after PunishHeight).
	bobXMR, err := swap.GenerateXMRKeyShare()
	if err != nil {
		t.Fatalf("GenerateXMRKeyShare bob: %v", err)
	}
	aliceXMR, err := swap.GenerateXMRKeyShare()
	if err != nil {
		t.Fatalf("GenerateXMRKeyShare alice: %v", err)
	}
	pAB, _ := hex.DecodeString(strings.TrimPrefix(bobXMR.PublicSpendHex, "0x"))
	pBB, _ := hex.DecodeString(strings.TrimPrefix(aliceXMR.PublicSpendHex, "0x"))
	var xmrClaimPub, xmrRefPub pqcrypto.Hash
	copy(xmrClaimPub[:], pAB)
	copy(xmrRefPub[:], pBB)

	xmrAmt := 8 * monetary.AtomicUnitsPerCoin
	xmrUnsigned := &swap.CreateSwapRequest{
		Direction:        "QTP_TO_XMR",
		RecipientPKHash:  bobID.SpendPKHash,
		RecipientAddress: bob.Address().Encode(),
		RefundAddress:    alice.Address().Encode(),
		QTPAmountAtomic:  xmrAmt,
		HashLock:         xmrClaimPub,
		XMRRefundPub:     xmrRefPub,
		EVMToken:         "XMR",
		EVMMode:          "XMR_ED25519",
		RefundBlocks:     4,
		PunishBlocks:     4,
		Nonce:            302,
	}
	xmrReq, _ := swap.SignCreateSwap(aliceID, xmrUnsigned)
	xmrID, _, xmrMemo, err := swap.ComputeEscrowBinding(aliceID.SpendPKHash, xmrReq)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding XMR: %v", err)
	}
	xmrFund, err := zkpool.CreateSwapFundingTx(alice, d.pool, xmrMemo, xmrAmt, fee)
	if err != nil {
		t.Fatalf("CreateSwapFundingTx XMR: %v", err)
	}
	xmrReq.FundingTx = xmrFund
	if err := d.SubmitRawZKTransaction(xmrFund); err != nil {
		t.Fatalf("SubmitRawZKTransaction xmrFund: %v", err)
	}
	xmrLockOp, _ := swap.EncodeLockStateOp(xmrReq)
	d.admitStateOp(xmrLockOp)
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow XMR lock: %v", err)
	}
	lockedXMR, _ := d.swaps.Get(xmrID)
	for d.pool.Height()+1 < lockedXMR.PunishHeight {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow advance XMR: %v", err)
		}
	}
	punishReq, _ := swap.SignPunishSwap(bobID, xmrID, lockedXMR.PunishHeight)
	rawPunish, _ := json.Marshal(punishReq)
	pResp, err := http.Post(base+"/api/swaps/punish", "application/json", bytes.NewReader(rawPunish))
	if err != nil {
		t.Fatalf("POST /api/swaps/punish: %v", err)
	}
	pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/swaps/punish failed: %d", pResp.StatusCode)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow XMR punish: %v", err)
	}
	if _, err := bob.Scan(d.pool); err != nil {
		t.Fatalf("bob.Scan post-punish: %v", err)
	}
	if bob.Balance() != xmrAmt {
		t.Fatalf("Bob balance after XMR Punish = %d, want %d", bob.Balance(), xmrAmt)
	}
	_ = stark.Digest{}
}

func TestSwapEscrowReleaseModeCImplicitRejectionRecovery(t *testing.T) {
	pol := monetary.DevnetStreamingPolicy()
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
		Policy:        pol,
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer d.Stop()

	aliceID, _ := pqcrypto.GenerateIdentity()
	alice := zkpool.NewZKWallet(aliceID)
	bobID, _ := pqcrypto.GenerateIdentity()
	bob := zkpool.NewZKWallet(bobID)
	carolID, _ := pqcrypto.GenerateIdentity()
	carol := zkpool.NewZKWallet(carolID)

	fundTestWalletOnDaemon(t, d, alice, 30*monetary.AtomicUnitsPerCoin)
	fee := d.EffectiveMinFee()

	preimage, hashLock, err := swap.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	swapAmt := 15 * monetary.AtomicUnitsPerCoin
	unsignedReq := &swap.CreateSwapRequest{
		Direction:              "QTP_TO_EVM",
		RecipientPKHash:        bobID.SpendPKHash,
		RecipientAddress:       bob.Address().Encode(),
		RefundAddress:          alice.Address().Encode(),
		QTPAmountAtomic:        swapAmt,
		HashLock:               hashLock,
		EVMToken:               "USDC",
		RefundBlocks:           12,
		CounterpartyTimeoutSec: 86_400,
		SwapRole:               swap.RoleResponderSecond,
		Nonce:                  777,
	}
	createReq, _ := swap.SignCreateSwap(aliceID, unsignedReq)
	swapID, _, memo, err := swap.ComputeEscrowBinding(aliceID.SpendPKHash, createReq)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding: %v", err)
	}
	fundingTx, err := zkpool.CreateSwapFundingTx(alice, d.pool, memo, swapAmt, fee)
	if err != nil {
		t.Fatalf("CreateSwapFundingTx: %v", err)
	}
	createReq.FundingTx = fundingTx
	if err := d.SubmitRawZKTransaction(fundingTx); err != nil {
		t.Fatalf("SubmitRawZKTransaction: %v", err)
	}
	lockOp, _ := swap.EncodeLockStateOp(createReq)
	d.admitStateOp(lockOp)
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow lock: %v", err)
	}

	claimReq, _ := swap.SignClaimSwap(bobID, swapID, preimage[:])
	claimOp, _ := swap.EncodeClaimStateOp(claimReq)
	d.admitStateOp(claimOp)

	parentRoot := d.pool.Root()
	nextH := d.pool.Height() + 1
	validTxs := d.pool.FilterValidCandidates(d.drainMempool())
	validOps, releases := d.planBlockStateOpsAndEscrowReleases(nextH, parentRoot, validTxs, d.drainStateOps())
	if len(releases) != 1 {
		t.Fatalf("expected 1 release note, got %d", len(releases))
	}

	// Simulate Byzantine Mode C block proposer: keep valid Commitment/Height, corrupt KEMCiphertext
	// so FIPS 203 implicit rejection returns a wrong shared secret and OpenZKNote fails!
	proposerID, _ := pqcrypto.GenerateIdentity()
	releases[0].Encrypted.KEMCiphertext[0] ^= 0x55
	cand, err := d.pool.BuildCandidateBlockWithOpsAndReleases(proposerID, alice.Address(), validTxs, validOps, releases, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlockWithOpsAndReleases: %v", err)
	}
	if err := d.pool.ApplyReplicatedBlock(cand); err != nil {
		t.Fatalf("ApplyReplicatedBlock: %v", err)
	}
	d.applyBlockStateOps(cand)

	// Confirm regular ML-KEM Scan misses the corrupted note (Mode C implicit rejection).
	if _, err := bob.Scan(d.pool); err != nil {
		t.Fatalf("bob.Scan: %v", err)
	}
	if bob.Balance() != 0 {
		t.Fatalf("expected ML-KEM Scan balance=0 under Mode C ciphertext corruption, got %d", bob.Balance())
	}

	// Recover deterministically using persisted Swap metadata (ClaimedHeight + ReleaseParentRoot)!
	claimedSwap, ok := d.swaps.Get(swapID)
	if !ok || claimedSwap.ReleaseParentRoot != parentRoot {
		t.Fatalf("expected persisted ReleaseParentRoot=%s, got %+v", parentRoot.Short(), claimedSwap)
	}
	recNote, err := zkpool.RecoverSwapEscrowReleaseNote(
		bob, d.pool, claimedSwap.ClaimedHeight, claimedSwap.ReleaseParentRoot,
		claimedSwap.ID, zkpool.SwapReleaseBranchClaim, claimedSwap.QTPAmountAtomic,
	)
	if err != nil {
		t.Fatalf("RecoverSwapEscrowReleaseNote: %v", err)
	}
	if recNote.Value != swapAmt || bob.Balance() != swapAmt {
		t.Fatalf("recovered note/balance mismatch: note=%d bal=%d want=%d", recNote.Value, bob.Balance(), swapAmt)
	}

	// Prove Bob can immediately spend the Mode-C-recovered note in a full zk-STARK transaction!
	spendAmt := 5 * monetary.AtomicUnitsPerCoin
	txOut, err := bob.CreateZKPayment(d.pool, carol.Address(), spendAmt, fee, []byte("recovered-from-mode-c"))
	if err != nil {
		t.Fatalf("Bob CreateZKPayment after Mode C recovery: %v", err)
	}
	if err := d.SubmitRawZKTransaction(txOut); err != nil {
		t.Fatalf("SubmitRawZKTransaction post Mode C recovery: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow confirm post-recovery spend: %v", err)
	}
	if _, err := carol.Scan(d.pool); err != nil {
		t.Fatalf("carol.Scan: %v", err)
	}
	if carol.Balance() != spendAmt {
		t.Fatalf("Carol balance = %d, want %d", carol.Balance(), spendAmt)
	}
}
