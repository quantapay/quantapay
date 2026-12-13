package swap

import (
	"testing"

	"pqpay/pkg/pqcrypto"
)

func TestParseMakerSides(t *testing.T) {
	cases := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{"", []string{OfferSideSellQTP}, false},
		{"sell_qtp", []string{OfferSideSellQTP}, false},
		{"BUY_QTP", []string{OfferSideBuyQTP}, false},
		{"both", []string{OfferSideSellQTP, OfferSideBuyQTP}, false},
		{"INVALID", nil, true},
	}
	for _, tc := range cases {
		got, err := ParseMakerSides(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseMakerSides(%q) expected error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseMakerSides(%q) unexpected error: %v", tc.in, err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("ParseMakerSides(%q) = %v, want %v", tc.in, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("ParseMakerSides(%q)[%d] = %q, want %q", tc.in, i, got[i], tc.want[i])
			}
		}
	}
}

func TestComputeMakerQuotePrice(t *testing.T) {
	ask, err := ComputeMakerQuotePrice(10.0, OfferSideSellQTP, 50, "USDC")
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if ask != "10.05" {
		t.Fatalf("USDC 50bps ask = %q, want 10.05", ask)
	}

	bid, err := ComputeMakerQuotePrice(10.0, OfferSideBuyQTP, 50, "EURC")
	if err != nil {
		t.Fatalf("bid: %v", err)
	}
	if bid != "9.95" {
		t.Fatalf("EURC 50bps bid = %q, want 9.95", bid)
	}

	zeroSpread, err := ComputeMakerQuotePrice(0.0025, OfferSideSellQTP, 0, "XMR")
	if err != nil {
		t.Fatalf("zeroSpread: %v", err)
	}
	if zeroSpread != "0.0025" {
		t.Fatalf("XMR 0bps = %q, want 0.0025", zeroSpread)
	}

	btcAsk, err := ComputeMakerQuotePrice(0.0001, OfferSideSellQTP, 100, "BTC")
	if err != nil {
		t.Fatalf("btcAsk: %v", err)
	}
	if btcAsk != "0.000101" {
		t.Fatalf("BTC 100bps ask = %q, want 0.000101", btcAsk)
	}

	if _, err := ComputeMakerQuotePrice(-1, OfferSideSellQTP, 50, "USDC"); err == nil {
		t.Fatal("expected error for negative basePrice")
	}
	if _, err := ComputeMakerQuotePrice(10, OfferSideSellQTP, 2500, "USDC"); err == nil {
		t.Fatal("expected error for excessive spread-bps > 2000")
	}
}

func TestShouldRefreshOffer(t *testing.T) {
	if !ShouldRefreshOffer(100, 0, 60) {
		t.Fatal("expiresHeight=0 should always refresh")
	}
	if ShouldRefreshOffer(100, 200, 60) {
		t.Fatal("height=100, expires=200, margin=60 should not refresh yet")
	}
	if !ShouldRefreshOffer(140, 200, 60) {
		t.Fatal("height=140, expires=200, margin=60 should refresh at boundary")
	}
	if !ShouldRefreshOffer(250, 200, 60) {
		t.Fatal("expired height should refresh")
	}
}

func TestBoundedHashSetEvictsOldest(t *testing.T) {
	s := NewBoundedHashSet(3)
	h1 := pqcrypto.Hash{1}
	h2 := pqcrypto.Hash{2}
	h3 := pqcrypto.Hash{3}
	h4 := pqcrypto.Hash{4}

	s.Add(h1)
	s.Add(h2)
	s.Add(h3)
	s.Add(h2) // duplicate add must not evict
	if !s.Has(h1) || !s.Has(h2) || !s.Has(h3) {
		t.Fatal("expected first 3 hashes retained")
	}
	s.Add(h4)
	if s.Has(h1) {
		t.Fatal("expected oldest hash h1 evicted after inserting 4th unique entry")
	}
	if !s.Has(h2) || !s.Has(h3) || !s.Has(h4) {
		t.Fatal("expected h2, h3, h4 retained after FIFO eviction")
	}
}
