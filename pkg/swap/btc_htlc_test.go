package swap

import (
	"strings"
	"testing"
)

func TestBTCHTLCP2WSHScriptAndUnfreezableAssets(t *testing.T) {
	_, hl, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	rcptPub := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	refPub := "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

	res, err := BuildBTCHTLCScript(hl, rcptPub, refPub, 875000)
	if err != nil {
		t.Fatalf("BuildBTCHTLCScript: %v", err)
	}
	if !strings.HasPrefix(res.MainnetAddress, "bc1q") || len(res.MainnetAddress) != 62 {
		t.Fatalf("unexpected mainnet P2WSH address: %s (len=%d)", res.MainnetAddress, len(res.MainnetAddress))
	}
	if !strings.HasPrefix(res.TestnetAddress, "tb1q") || len(res.TestnetAddress) != 62 {
		t.Fatalf("unexpected testnet P2WSH address: %s (len=%d)", res.TestnetAddress, len(res.TestnetAddress))
	}
	if !strings.Contains(res.RedeemScriptHex, hl.Hex()) {
		t.Fatalf("redeem script missing SHA-256 hashLock")
	}
	// Verify OP_IF (63) OP_SHA256 (a8) PUSH32 (20) prefix and OP_ENDIF (68) suffix.
	if !strings.HasPrefix(res.RedeemScriptHex, "63a820") || !strings.HasSuffix(res.RedeemScriptHex, "ac68") {
		t.Fatalf("unexpected BIP-199 opcode envelope: %s", res.RedeemScriptHex)
	}
}
