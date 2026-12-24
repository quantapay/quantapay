package swap

import (
	"math"
	"strings"
	"testing"

	"pqpay/pkg/pqcrypto"
)

func FuzzOrderbookCeilAndHTLCScripts(f *testing.F) {
	validPub1 := "02" + strings.Repeat("11", 32)
	validPub2 := "03" + strings.Repeat("22", 32)
	f.Add(float64(10.0), float64(0.5), uint32(16), validPub1, validPub2, []byte("secret-seed"))
	f.Add(math.NaN(), float64(1.0), uint32(0), validPub1, validPub2, []byte{})
	f.Add(math.Inf(1), float64(1.0), uint32(0x7fffffff), "", "", []byte{0xff})
	f.Add(float64(1e30), float64(1e-30), uint32(0xffffffff), "04abcd", "zzzz", []byte("x"))
	f.Add(float64(-5), float64(0.001), uint32(17), validPub1, validPub2, []byte("neg"))
	f.Add(float64(1e-12), float64(1e12), uint32(0x8000), validPub1, validPub2, []byte("tiny"))

	f.Fuzz(func(t *testing.T, targetOut, ratePerQTP float64, lockTime uint32, recipHex, refundHex string, hashSeed []byte) {
		res := ceilQTPAtomic(targetOut, ratePerQTP)
		if !(targetOut > 0) || !(ratePerQTP > 0) || math.IsNaN(targetOut) || math.IsNaN(ratePerQTP) || math.IsInf(targetOut, 0) || math.IsInf(ratePerQTP, 0) {
			if res != 0 {
				t.Fatalf("ceilQTPAtomic(%v, %v) = %d, want 0", targetOut, ratePerQTP, res)
			}
		}
		if res >= (uint64(1) << 56) {
			t.Fatalf("ceilQTPAtomic(%v, %v) = %d >= 2^56", targetOut, ratePerQTP, res)
		}

		hl := pqcrypto.HashDomain("fuzz.htlc.v1", hashSeed)
		if zec, err := BuildZECHTLCScript(hl, recipHex, refundHex, lockTime); err == nil {
			if zec == nil || zec.RedeemScriptHex == "" || zec.MainnetAddress == "" {
				t.Fatal("BuildZECHTLCScript returned empty fields on nil error")
			}
		}
		if btc, err := BuildBTCHTLCScript(hl, recipHex, refundHex, lockTime); err == nil {
			if btc == nil || btc.RedeemScriptHex == "" || btc.MainnetAddress == "" {
				t.Fatal("BuildBTCHTLCScript returned empty fields on nil error")
			}
		}
	})
}

func FuzzXMRSplitKeyAndSharedAddress(f *testing.F) {
	k1, err1 := GenerateXMRKeyShare()
	k2, err2 := GenerateXMRKeyShare()
	if err1 == nil && err2 == nil {
		f.Add(k1.PublicSpendHex, k2.PublicSpendHex, k1.PrivateViewHex, k2.PrivateViewHex, k1.PrivateSpendHex, k2.PrivateSpendHex)
	}
	f.Add(strings.Repeat("00", 32), strings.Repeat("00", 32), strings.Repeat("00", 32), strings.Repeat("00", 32), strings.Repeat("00", 32), strings.Repeat("00", 32))
	f.Add(strings.Repeat("ff", 32), "01"+strings.Repeat("00", 31), "abcd", "xyz", "", "")

	f.Fuzz(func(t *testing.T, pA, pB, vA, vB, sA, sB string) {
		if len(pA) > 256 || len(pB) > 256 || len(vA) > 256 || len(vB) > 256 || len(sA) > 256 || len(sB) > 256 {
			return
		}
		if shared, err := BuildSharedXMRAddress(pA, pB, vA, vB); err == nil {
			if len(shared.MainnetAddress) != 95 || shared.MainnetAddress[0] != '4' {
				t.Fatalf("unexpected mainnet XMR address format: len=%d addr=%q", len(shared.MainnetAddress), shared.MainnetAddress)
			}
			if len(shared.StagenetAddress) != 95 || shared.StagenetAddress[0] != '5' {
				t.Fatalf("unexpected stagenet XMR address format: len=%d addr=%q", len(shared.StagenetAddress), shared.StagenetAddress)
			}
		}
		if rec, err := CombineXMRSwapKeys(sA, sB, vA, vB); err == nil {
			if len(rec.MainnetAddress) != 95 || rec.MainnetAddress[0] != '4' {
				t.Fatalf("unexpected recovered mainnet XMR address format: len=%d", len(rec.MainnetAddress))
			}
		}
	})
}
