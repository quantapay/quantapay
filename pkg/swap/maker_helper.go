package swap

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"pqpay/pkg/pqcrypto"
)

// ParseMakerSides parses the maker --side flag ("SELL_QTP", "BUY_QTP", or "BOTH").
func ParseMakerSides(raw string) ([]string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", OfferSideSellQTP:
		return []string{OfferSideSellQTP}, nil
	case OfferSideBuyQTP:
		return []string{OfferSideBuyQTP}, nil
	case "BOTH":
		return []string{OfferSideSellQTP, OfferSideBuyQTP}, nil
	default:
		return nil, fmt.Errorf("invalid maker --side %q (want SELL_QTP, BUY_QTP, or BOTH)", raw)
	}
}

// AssetPriceDecimals returns canonical quote decimals for displaying QTP price in asset units.
func AssetPriceDecimals(asset string) int {
	switch strings.ToUpper(strings.TrimSpace(asset)) {
	case "USDC", "EURC", "USDT", "LUSD", "DAI":
		return 4
	case "BTC":
		return 8
	case "ETH", "XMR", "ZEC":
		return 6
	default:
		return 6
	}
}

// ComputeMakerQuotePrice computes ask/bid price adjusted by spreadBps around basePrice.
// SELL_QTP quotes slightly above mid (+spreadBps); BUY_QTP quotes slightly below mid (-spreadBps).
func ComputeMakerQuotePrice(basePrice float64, side string, spreadBps uint64, asset string) (string, error) {
	if !(basePrice > 0) || math.IsNaN(basePrice) || math.IsInf(basePrice, 0) {
		return "", errors.New("base price must be finite and > 0")
	}
	if spreadBps > 2000 {
		return "", fmt.Errorf("spread-bps %d exceeds 2000 bps (20%%) safety ceiling", spreadBps)
	}

	var quote float64
	switch strings.ToUpper(strings.TrimSpace(side)) {
	case OfferSideSellQTP:
		quote = basePrice * (1.0 + float64(spreadBps)/10000.0)
	case OfferSideBuyQTP:
		quote = basePrice * (1.0 - float64(spreadBps)/10000.0)
	default:
		return "", fmt.Errorf("unsupported quote side %q", side)
	}
	if !(quote > 0) || math.IsNaN(quote) || math.IsInf(quote, 0) {
		return "", errors.New("computed quote price must be > 0")
	}

	maxDec := AssetPriceDecimals(asset)
	formatted := strconv.FormatFloat(quote, 'f', maxDec, 64)
	if strings.Contains(formatted, ".") {
		minDec := 0
		if maxDec == 4 {
			minDec = 2
		}
		parts := strings.SplitN(formatted, ".", 2)
		frac := strings.TrimRight(parts[1], "0")
		for len(frac) < minDec {
			frac += "0"
		}
		if frac == "" {
			formatted = parts[0]
		} else {
			formatted = parts[0] + "." + frac
		}
	}
	return formatted, nil
}

// ShouldRefreshOffer returns true when an offer has expired or enters the auto-renew block window.
func ShouldRefreshOffer(currentHeight, expiresHeight, renewMargin uint64) bool {
	if expiresHeight == 0 {
		return true
	}
	return currentHeight+renewMargin >= expiresHeight
}

// BoundedHashSet maintains up to cap unique hashes with FIFO eviction so long-running maker daemons
// retain bounded memory across arbitrary uptime.
type BoundedHashSet struct {
	cap   int
	items map[pqcrypto.Hash]struct{}
	order []pqcrypto.Hash
}

// NewBoundedHashSet creates a FIFO-bounded hash set (defaults to 10,000 when cap <= 0).
func NewBoundedHashSet(cap int) *BoundedHashSet {
	if cap <= 0 {
		cap = 10000
	}
	return &BoundedHashSet{
		cap:   cap,
		items: make(map[pqcrypto.Hash]struct{}),
		order: make([]pqcrypto.Hash, 0, cap),
	}
}

func (s *BoundedHashSet) Has(h pqcrypto.Hash) bool {
	if s == nil {
		return false
	}
	_, ok := s.items[h]
	return ok
}

func (s *BoundedHashSet) Add(h pqcrypto.Hash) {
	if s == nil {
		return
	}
	if _, ok := s.items[h]; ok {
		return
	}
	if len(s.order) >= s.cap {
		evict := s.order[0]
		s.order = s.order[1:]
		delete(s.items, evict)
	}
	s.items[h] = struct{}{}
	s.order = append(s.order, h)
}
