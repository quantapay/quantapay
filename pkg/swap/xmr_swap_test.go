package swap

import (
	"encoding/hex"
	"strings"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

func TestKeccak256StandardVectors(t *testing.T) {
	// Original Keccak-256 (0x01 pad, NOT NIST SHA3 0x06) used by Monero addresses & EVM.
	cases := []struct {
		in   string
		want string
	}{
		{"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
	}
	for _, tc := range cases {
		got := keccak256Sum([]byte(tc.in))
		if hex.EncodeToString(got[:]) != tc.want {
			t.Fatalf("Keccak256(%q) = %x, want %s", tc.in, got, tc.want)
		}
	}
}

func TestXMRSplitKeySharedAddressClaimRefundRevealAndPunish(t *testing.T) {
	// 1. Both parties generate independent Ed25519 Monero key shares.
	aliceXMR, err := GenerateXMRKeyShare() // XMR seller / QTP recipient (holds s_A)
	if err != nil {
		t.Fatalf("alice xmr keygen: %v", err)
	}
	bobXMR, err := GenerateXMRKeyShare() // QTP initiator / XMR buyer (holds s_B)
	if err != nil {
		t.Fatalf("bob xmr keygen: %v", err)
	}

	// Build 2-of-2 shared Monero deposit address using ONLY public spend keys (P_A + P_B)!
	shared, err := BuildSharedXMRAddress(
		aliceXMR.PublicSpendHex, bobXMR.PublicSpendHex,
		aliceXMR.PrivateViewHex, bobXMR.PrivateViewHex,
	)
	if err != nil {
		t.Fatalf("BuildSharedXMRAddress: %v", err)
	}
	if len(shared.MainnetAddress) != 95 || !strings.HasPrefix(shared.MainnetAddress, "4") {
		t.Fatalf("unexpected Monero mainnet address: len=%d addr=%s", len(shared.MainnetAddress), shared.MainnetAddress)
	}
	if len(shared.StagenetAddress) != 95 || !strings.HasPrefix(shared.StagenetAddress, "5") {
		t.Fatalf("unexpected Monero stagenet address: len=%d addr=%s", len(shared.StagenetAddress), shared.StagenetAddress)
	}

	// Setup QuantaPay ML-DSA-87 identities for Bob (QTP initiator) & Alice (XMR seller).
	bobQTP, _ := pqcrypto.GenerateIdentity()
	aliceQTP, _ := pqcrypto.GenerateIdentity()

	pABytes, _ := decodeHex32(aliceXMR.PublicSpendHex)
	pBBytes, _ := decodeHex32(bobXMR.PublicSpendHex)
	sABytes, _ := decodeHex32(aliceXMR.PrivateSpendHex)
	sBBytes, _ := decodeHex32(bobXMR.PrivateSpendHex)

	reg := NewRegistry()

	// === Scenario 1: Happy Path (Claim reveals s_A -> Bob sweeps exact 4... XMR wallet!) ===
	createReq, err := SignCreateSwap(bobQTP, &CreateSwapRequest{
		Direction:       "QTP_TO_XMR",
		RecipientPKHash: aliceQTP.SpendPKHash,
		QTPAmountAtomic: 50 * monetary.AtomicUnitsPerCoin,
		HashLock:        pqcrypto.Hash(pABytes),
		XMRRefundPub:    pqcrypto.Hash(pBBytes),
		EVMChain:        "Monero",
		EVMToken:        "XMR",
		EVMAmount:       "1.25",
		EVMMode:         "XMR_ED25519",
		RefundBlocks:    10,
		PunishBlocks:    10,
		Nonce:           1,
	})
	if err != nil {
		t.Fatalf("sign create swap 1: %v", err)
	}
	sw1, err := reg.Create(createReq, 100)
	if err != nil {
		t.Fatalf("create XMR swap 1: %v", err)
	}
	if sw1.RefundHeight != 110 || sw1.PunishHeight != 120 {
		t.Fatalf("unexpected XMR timelocks: refund=%d punish=%d", sw1.RefundHeight, sw1.PunishHeight)
	}

	// Wrong scalar must be rejected by OpEd25519PubCheck!
	badClaim, _ := SignClaimSwap(aliceQTP, sw1.ID, sBBytes[:])
	if _, err := reg.Claim(badClaim, 102); err == nil {
		t.Fatalf("expected wrong Ed25519 scalar to fail OpEd25519PubCheck claim!")
	}

	// Alice claims QTP by revealing s_A!
	goodClaim, _ := SignClaimSwap(aliceQTP, sw1.ID, sABytes[:])
	claimed, err := reg.Claim(goodClaim, 102)
	if err != nil {
		t.Fatalf("valid XMR claim failed: %v", err)
	}
	if claimed.Status != StatusClaimed || claimed.VMGasUsed == 0 {
		t.Fatalf("unexpected claimed swap: %+v", claimed)
	}
	// Bob reads revealed s_A from chain and combines with s_B -> exact matching 95-char Monero wallet!
	bobRecovered, err := CombineXMRSwapKeys(claimed.RevealedPreimage, bobXMR.PrivateSpendHex, aliceXMR.PrivateViewHex, bobXMR.PrivateViewHex)
	if err != nil {
		t.Fatalf("Bob combine XMR keys: %v", err)
	}
	if bobRecovered.MainnetAddress != shared.MainnetAddress {
		t.Fatalf("Bob recovered XMR address mismatch: got %s, want %s", bobRecovered.MainnetAddress, shared.MainnetAddress)
	}

	// === Scenario 2: Safe Abort (Refund-Reveal forces Bob to reveal s_B -> Alice recovers 100% XMR!) ===
	createReq2, _ := SignCreateSwap(bobQTP, &CreateSwapRequest{
		Direction:       "QTP_TO_XMR",
		RecipientPKHash: aliceQTP.SpendPKHash,
		QTPAmountAtomic: 25 * monetary.AtomicUnitsPerCoin,
		HashLock:        pqcrypto.Hash(pABytes),
		XMRRefundPub:    pqcrypto.Hash(pBBytes),
		EVMToken:        "XMR",
		EVMAmount:       "0.5",
		RefundBlocks:    10,
		PunishBlocks:    10,
		Nonce:           2,
	})
	sw2, err := reg.Create(createReq2, 200)
	if err != nil {
		t.Fatalf("create XMR swap 2: %v", err)
	}
	// Refund without s_B must fail!
	noSecRef, _ := SignRefundSwap(bobQTP, sw2.ID, sw2.RefundHeight)
	if _, err := reg.Refund(noSecRef, 210); err == nil {
		t.Fatalf("expected XMR refund without s_B secret to be rejected!")
	}
	// Refund before RefundHeight must fail!
	earlyRef, _ := SignRefundSwapWithSecret(bobQTP, sw2.ID, sw2.RefundHeight, sBBytes[:])
	if _, err := reg.Refund(earlyRef, 209); err == nil {
		t.Fatalf("expected early XMR refund before height 210 to fail!")
	}
	// Refund at height 210 WITH valid s_B passes & reveals s_B on-chain!
	refunded, err := reg.Refund(earlyRef, 210)
	if err != nil {
		t.Fatalf("valid XMR refund-reveal failed: %v", err)
	}
	aliceRecovered, err := CombineXMRSwapKeys(aliceXMR.PrivateSpendHex, refunded.RevealedRefundSecret, aliceXMR.PrivateViewHex, bobXMR.PrivateViewHex)
	if err != nil {
		t.Fatalf("Alice recover XMR keys from refunded swap: %v", err)
	}
	if aliceRecovered.MainnetAddress != shared.MainnetAddress {
		t.Fatalf("Alice recovered XMR address mismatch: got %s, want %s", aliceRecovered.MainnetAddress, shared.MainnetAddress)
	}

	// === Scenario 3: Anti-Grief Punish (Bob ghosts past PunishHeight -> Alice seizes QTP!) ===
	createReq3, _ := SignCreateSwap(bobQTP, &CreateSwapRequest{
		Direction:       "QTP_TO_XMR",
		RecipientPKHash: aliceQTP.SpendPKHash,
		QTPAmountAtomic: 30 * monetary.AtomicUnitsPerCoin,
		HashLock:        pqcrypto.Hash(pABytes),
		XMRRefundPub:    pqcrypto.Hash(pBBytes),
		EVMToken:        "XMR",
		EVMAmount:       "0.75",
		RefundBlocks:    10,
		PunishBlocks:    10,
		Nonce:           3,
	})
	sw3, err := reg.Create(createReq3, 300)
	if err != nil {
		t.Fatalf("create XMR swap 3: %v", err)
	}
	punishReq, _ := SignPunishSwap(aliceQTP, sw3.ID, sw3.PunishHeight)
	// Punish before PunishHeight (320) must fail!
	if _, err := reg.Punish(punishReq, 319); err == nil {
		t.Fatalf("expected early XMR punish before height 320 to fail!")
	}
	// Punish at height 320 passes -> Alice seizes locked QTP!
	punished, err := reg.Punish(punishReq, 320)
	if err != nil {
		t.Fatalf("valid XMR punish failed: %v", err)
	}
	if punished.Status != StatusPunished || punished.PunishedHeight != 320 {
		t.Fatalf("unexpected punished swap state: %+v", punished)
	}
}
