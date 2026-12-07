package recovery

import (
	"crypto/rand"
	"strings"
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestWordListInvariants(t *testing.T) {
	if len(WordList) != 2048 {
		t.Fatalf("expected 2048 words, got %d", len(WordList))
	}
	seenWord := make(map[string]bool, 2048)
	seenPref := make(map[string]bool, 2048)
	for i, w := range WordList {
		if len(w) < 4 || len(w) > 7 {
			t.Fatalf("word[%d]=%q length out of range 4..7", i, w)
		}
		for _, ch := range w {
			if ch < 'a' || ch > 'z' {
				t.Fatalf("word[%d]=%q contains non-lowercase ASCII char", i, w)
			}
		}
		if seenWord[w] {
			t.Fatalf("duplicate word %q", w)
		}
		seenWord[w] = true
		if seenPref[w[:4]] {
			t.Fatalf("duplicate 4-letter prefix %q (%q)", w[:4], w)
		}
		seenPref[w[:4]] = true
	}
}

func TestGF256Arithmetic(t *testing.T) {
	// Exhaustively check multiplicative inverse for all 255 nonzero field elements.
	for a := 1; a < 256; a++ {
		inv := gfInv(byte(a))
		if prod := gfMul(byte(a), inv); prod != 1 {
			t.Fatalf("gfMul(%d, gfInv(%d)=%d) = %d, want 1", a, a, inv, prod)
		}
	}
	if gfInv(0) != 0 {
		t.Fatalf("gfInv(0) = %d, want 0", gfInv(0))
	}
}

func TestMnemonicRoundTripAndValidation(t *testing.T) {
	for range 25 {
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil {
			t.Fatal(err)
		}
		phrase := EncodeMnemonic(seed)
		words := strings.Fields(phrase)
		if len(words) != 24 {
			t.Fatalf("expected 24 words, got %d", len(words))
		}
		got, err := DecodeMnemonic(phrase)
		if err != nil {
			t.Fatalf("DecodeMnemonic failed: %v", err)
		}
		if got != seed {
			t.Fatalf("mnemonic round-trip mismatch")
		}

		// Uppercase + extra commas/whitespace + 4-letter prefixes must also decode identically.
		prefs := make([]string, 24)
		for i, w := range words {
			prefs[i] = strings.ToUpper(w[:4])
		}
		gotPref, err := DecodeMnemonic(strings.Join(prefs, ", \n "))
		if err != nil {
			t.Fatalf("DecodeMnemonic 4-letter prefix failed: %v", err)
		}
		if gotPref != seed {
			t.Fatalf("4-letter prefix round-trip mismatch")
		}
	}

	// Flipping a bit in the final word's 8-bit checksum (keeping the 256-bit seed unchanged)
	// MUST deterministically fail checksum validation with 0% false-pass probability.
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	words := strings.Fields(EncodeMnemonic(seed))
	lastIdx := wordToIndex[words[23]]
	words[23] = WordList[lastIdx^1]
	if _, err := DecodeMnemonic(strings.Join(words, " ")); err == nil {
		t.Fatalf("expected checksum error on mutated mnemonic, got nil")
	}
}

func TestShamirSplitCombineAllSubsetsAndIdentityEquivalence(t *testing.T) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	origAddr := zkpool.NewZKWallet(id).Address().Encode()

	cases := []struct {
		k, n int
	}{
		{2, 2},
		{2, 3},
		{3, 5},
		{4, 7},
	}

	for _, tc := range cases {
		shares, err := SplitSeed(id.Seed, tc.k, tc.n)
		if err != nil {
			t.Fatalf("SplitSeed(%d,%d) failed: %v", tc.k, tc.n, err)
		}
		if len(shares) != tc.n {
			t.Fatalf("expected %d shares, got %d", tc.n, len(shares))
		}
		for i, sh := range shares {
			info, err := ParseShareInfo(sh)
			if err != nil {
				t.Fatalf("ParseShareInfo(%d) failed: %v", i, err)
			}
			if int(info.Threshold) != tc.k || int(info.Total) != tc.n || int(info.Index) != i+1 {
				t.Fatalf("unexpected share info: %+v", info)
			}
		}

		// Test recovery from first k shares, last k shares, and all n shares.
		subsets := [][]string{
			shares[:tc.k],
			shares[tc.n-tc.k:],
			shares,
		}
		for si, sub := range subsets {
			got, err := CombineShares(sub)
			if err != nil {
				t.Fatalf("%d-of-%d subset %d failed: %v", tc.k, tc.n, si, err)
			}
			if got != id.Seed {
				t.Fatalf("%d-of-%d subset %d seed mismatch", tc.k, tc.n, si)
			}
			recID, err := pqcrypto.DeriveIdentityFromSeed(got)
			if err != nil {
				t.Fatal(err)
			}
			if gotAddr := zkpool.NewZKWallet(recID).Address().Encode(); gotAddr != origAddr {
				t.Fatalf("recovered stealth address mismatch")
			}
		}

		// Fewer than k shares must fail.
		if tc.k > 2 {
			if _, err := CombineShares(shares[:tc.k-1]); err == nil {
				t.Fatalf("%d-of-%d succeeded with only %d shares", tc.k, tc.n, tc.k-1)
			}
		}
	}
}

func TestShamirRejectsCorruptionDuplicatesAndMixedGroups(t *testing.T) {
	var seed [32]byte
	_, _ = rand.Read(seed[:])

	sharesA, err := SplitSeed(seed, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	sharesB, err := SplitSeed(seed, 2, 3)
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate share must fail.
	if _, err := CombineShares([]string{sharesA[0], sharesA[0]}); err == nil {
		t.Fatalf("expected error on duplicate share")
	}
	// Mixing shares from two independent splits must fail.
	if _, err := CombineShares([]string{sharesA[0], sharesB[1]}); err == nil {
		t.Fatalf("expected error on mixed backup groups")
	}
	// Single-character flip in share payload must fail checksum.
	corrupted := []byte(sharesA[1])
	last := len(corrupted) - 1
	if corrupted[last] == 'a' {
		corrupted[last] = 'b'
	} else {
		corrupted[last] = 'a'
	}
	if _, err := CombineShares([]string{sharesA[0], string(corrupted)}); err == nil {
		t.Fatalf("expected checksum error on corrupted share")
	}
}
