package swap

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestRIPEMD160StandardVectors(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
		{"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"},
		{"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
		{"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"},
		{"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"},
	}
	for _, tc := range cases {
		got := ripemd160Sum([]byte(tc.in))
		if hex.EncodeToString(got[:]) != tc.want {
			t.Fatalf("RIPEMD-160(%q) = %x, want %s", tc.in, got, tc.want)
		}
	}
}

func TestZECHTLCP2SHScriptAndAddresses(t *testing.T) {
	_, hashLock, err := GenerateSecret()
	if err != nil {
		t.Fatalf("gen secret: %v", err)
	}
	rcptPub := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	refPub := "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

	zec, err := BuildZECHTLCScript(hashLock, rcptPub, refPub, 2800000)
	if err != nil {
		t.Fatalf("BuildZECHTLCScript: %v", err)
	}
	if !strings.HasPrefix(zec.MainnetAddress, "t3") {
		t.Fatalf("expected Zcash mainnet P2SH t3... address, got %s", zec.MainnetAddress)
	}
	if !strings.HasPrefix(zec.TestnetAddress, "t2") {
		t.Fatalf("expected Zcash testnet P2SH t2... address, got %s", zec.TestnetAddress)
	}
	if len(zec.ScriptHash160) != 40 {
		t.Fatalf("expected 40-hex HASH160, got %s", zec.ScriptHash160)
	}
}
