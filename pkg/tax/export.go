package tax

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/zkpool"
)

const (
	CategoryValidatorReward = "VALIDATOR_REWARD"
	CategoryFounderStream   = "FOUNDER_STREAM"
	CategoryFaucetTestnet   = "FAUCET_TESTNET"
	CategoryShieldedIncome  = "SHIELDED_INCOME"
)

// RateEntry represents one historical valuation row from a --rates-file CSV.
type RateEntry struct {
	DateUTC  string
	Height   uint64
	Currency string
	Rate     float64
}

// RateBook resolves per-QTP fiat valuations across multiple currencies with zero jurisdiction bias.
type RateBook struct {
	ByHeight  map[uint64]map[string]float64
	ByDate    map[string]map[string]float64
	SpotRates map[string]float64
	OracleUSD float64
	FXFromUSD map[string]float64
}

// NewRateBook returns an initialized multi-currency valuation lookup table.
func NewRateBook() *RateBook {
	return &RateBook{
		ByHeight:  make(map[uint64]map[string]float64),
		ByDate:    make(map[string]map[string]float64),
		SpotRates: make(map[string]float64),
		FXFromUSD: make(map[string]float64),
	}
}

// AddEntry registers one validated historical height and/or UTC-date price entry.
func (rb *RateBook) AddEntry(e RateEntry) error {
	ccy := strings.ToUpper(strings.TrimSpace(e.Currency))
	if !isValidCurrencyCode(ccy) {
		return fmt.Errorf("invalid currency code %q", e.Currency)
	}
	if e.Rate <= 0 || math.IsNaN(e.Rate) || math.IsInf(e.Rate, 0) {
		return fmt.Errorf("invalid positive rate %v for %s", e.Rate, ccy)
	}
	dateUTC := strings.TrimSpace(e.DateUTC)
	if dateUTC != "" {
		if _, err := time.Parse("2006-01-02", dateUTC); err != nil {
			return fmt.Errorf("invalid date_utc %q (expected YYYY-MM-DD): %w", dateUTC, err)
		}
		if rb.ByDate[dateUTC] == nil {
			rb.ByDate[dateUTC] = make(map[string]float64)
		}
		rb.ByDate[dateUTC][ccy] = e.Rate
	}
	if e.Height > 0 {
		if rb.ByHeight[e.Height] == nil {
			rb.ByHeight[e.Height] = make(map[string]float64)
		}
		rb.ByHeight[e.Height][ccy] = e.Rate
	}
	if dateUTC == "" && e.Height == 0 {
		return errors.New("rate entry must specify date_utc, height, or both")
	}
	return nil
}

// LoadRatesCSV parses a valuation CSV with columns: date_utc,height,currency,rate.
// Blank lines and lines beginning with '#' are ignored; an optional header row is skipped.
func LoadRatesCSV(r io.Reader) (*RateBook, error) {
	rb := NewRateBook()
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.Comment = '#'
	cr.TrimLeadingSpace = true

	line := 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read rates CSV: %w", err)
		}
		line++
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(rec[0]), "date_utc") {
			continue
		}
		if len(rec) < 4 {
			return nil, fmt.Errorf("rates CSV row %d: expected 4 columns (date_utc,height,currency,rate), got %d", line, len(rec))
		}
		var height uint64
		if hStr := strings.TrimSpace(rec[1]); hStr != "" {
			h, perr := strconv.ParseUint(hStr, 10, 64)
			if perr != nil {
				return nil, fmt.Errorf("rates CSV row %d: invalid height %q: %w", line, hStr, perr)
			}
			height = h
		}
		rate, perr := strconv.ParseFloat(strings.TrimSpace(rec[3]), 64)
		if perr != nil {
			return nil, fmt.Errorf("rates CSV row %d: invalid rate %q: %w", line, rec[3], perr)
		}
		if err := rb.AddEntry(RateEntry{
			DateUTC:  rec[0],
			Height:   height,
			Currency: rec[2],
			Rate:     rate,
		}); err != nil {
			return nil, fmt.Errorf("rates CSV row %d: %w", line, err)
		}
	}
	return rb, nil
}

// Lookup resolves 1 QTP valuation in the requested ISO currency for a given block height and UTC timestamp.
func (rb *RateBook) Lookup(height uint64, tsUnix int64, currency string) (float64, string, bool) {
	if rb == nil {
		return 0, "missing", false
	}
	ccy := strings.ToUpper(strings.TrimSpace(currency))
	dateUTC := ""
	if tsUnix > 0 {
		dateUTC = time.Unix(tsUnix, 0).UTC().Format("2006-01-02")
	}

	if m := rb.ByHeight[height]; m != nil {
		if r, ok := m[ccy]; ok && r > 0 {
			return r, "rates_file_height", true
		}
	}
	if dateUTC != "" {
		if m := rb.ByDate[dateUTC]; m != nil {
			if r, ok := m[ccy]; ok && r > 0 {
				return r, "rates_file_date", true
			}
		}
	}
	if r, ok := rb.SpotRates[ccy]; ok && r > 0 {
		return r, "spot_override", true
	}
	if ccy == "USD" && rb.OracleUSD > 0 {
		return rb.OracleUSD, "oracle_usd", true
	}
	if fx, ok := rb.FXFromUSD[ccy]; ok && fx > 0 {
		if usd, _, uok := rb.lookupBaseUSD(height, dateUTC); uok {
			return usd * fx, "fx_derived", true
		}
	}
	return 0, "missing", false
}

func (rb *RateBook) lookupBaseUSD(height uint64, dateUTC string) (float64, string, bool) {
	if m := rb.ByHeight[height]; m != nil {
		if r, ok := m["USD"]; ok && r > 0 {
			return r, "rates_file_height", true
		}
	}
	if dateUTC != "" {
		if m := rb.ByDate[dateUTC]; m != nil {
			if r, ok := m["USD"]; ok && r > 0 {
				return r, "rates_file_date", true
			}
		}
	}
	if r, ok := rb.SpotRates["USD"]; ok && r > 0 {
		return r, "spot_override", true
	}
	if rb.OracleUSD > 0 {
		return rb.OracleUSD, "oracle_usd", true
	}
	return 0, "missing", false
}

// CurrencyValuation holds one currency column tuple for a tax line item.
type CurrencyValuation struct {
	Rate   float64
	Value  float64
	Source string
	Priced bool
}

// TaxRow is one deterministic, viewing-key-audited shielded receipt record.
type TaxRow struct {
	BlockHeight  uint64
	TimestampUTC string
	LeafIndex    uint64
	Category     string
	AmountQTP    string
	AmountAtomic uint64
	Memo         string
	Commitment   string
	Valuations   map[string]CurrencyValuation
}

// ExportConfig controls filtering and multi-currency pricing for BuildReport.
type ExportConfig struct {
	ChainID         string
	Currencies      []string
	FromHeight      uint64
	ToHeight        uint64
	YearUTC         int
	BlockTimestamps map[uint64]int64
	Rates           *RateBook
}

// ExportSummary summarizes audited totals across categories and requested fiat currencies.
type ExportSummary struct {
	ChainID              string
	OwnerPKHex           string
	ScannedOutputs       int
	ExportedRows         int
	TotalAtomic          uint64
	TotalQTP             string
	ByCategoryAtomic     map[string]uint64
	TotalsByCurrency     map[string]float64
	PricedRowsByCurrency map[string]int
	CSVSHA256            string
}

func isValidCurrencyCode(s string) bool {
	if len(s) < 3 || len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// ParseCurrencies parses a comma-separated list of ISO currency codes.
// When empty, it defaults neutrally to USD and EUR (multi-currency baseline).
func ParseCurrencies(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{"USD", "EUR"}, nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		ccy := strings.ToUpper(strings.TrimSpace(p))
		if ccy == "" {
			continue
		}
		if !isValidCurrencyCode(ccy) {
			return nil, fmt.Errorf("invalid currency code %q (expected 3-5 uppercase letters e.g. USD,EUR,GBP,CHF,JPY)", p)
		}
		if !seen[ccy] {
			seen[ccy] = true
			out = append(out, ccy)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid currencies specified")
	}
	return out, nil
}

// ParseRatePairs parses comma-separated CODE:VALUE pairs (e.g. "USD:4.60,EUR:4.25,GBP:3.65,CHF:4.05,JPY:710").
func ParseRatePairs(raw string) (map[string]float64, error) {
	out := make(map[string]float64)
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		kv := strings.SplitN(item, ":", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("invalid rate pair %q (expected CODE:VALUE)", item)
		}
		ccy := strings.ToUpper(strings.TrimSpace(kv[0]))
		if !isValidCurrencyCode(ccy) {
			return nil, fmt.Errorf("invalid currency code %q in %q", kv[0], item)
		}
		val, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64)
		if err != nil || val <= 0 || math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, fmt.Errorf("invalid positive numeric value %q in %q", kv[1], item)
		}
		out[ccy] = val
	}
	return out, nil
}

// ClassifyMemo assigns a deterministic accounting category from the decrypted shielded note memo.
func ClassifyMemo(memo string) string {
	low := strings.ToLower(strings.TrimSpace(memo))
	switch {
	case strings.Contains(low, "founder-reward") || strings.Contains(low, "founder-stream"):
		return CategoryFounderStream
	case strings.Contains(low, "validator-reward") ||
		strings.Contains(low, "epoch-reward") ||
		strings.Contains(low, "staking-reward") ||
		strings.Contains(low, "coinbase"):
		return CategoryValidatorReward
	case strings.Contains(low, "faucet"):
		return CategoryFaucetTestnet
	default:
		return CategoryShieldedIncome
	}
}

// FormatFiat formats fiat valuations with standard decimal precision (2 decimals for zero/small-unit currencies like JPY/KRW, 4 otherwise).
func FormatFiat(val float64, currency string) string {
	switch strings.ToUpper(currency) {
	case "JPY", "KRW", "VND", "IDR":
		return fmt.Sprintf("%.2f", val)
	default:
		return fmt.Sprintf("%.4f", val)
	}
}

// BuildReport audits encrypted chain outputs using ONLY a read-only ViewingKey (zero spend authority)
// and computes deterministic multi-currency cost-basis rows and summary statistics.
func BuildReport(vk *zkpool.ViewingKey, outputs []zkpool.ZKOutputRecord, cfg ExportConfig) ([]TaxRow, *ExportSummary, error) {
	if vk == nil {
		return nil, nil, errors.New("ViewingKey is required")
	}
	currencies := cfg.Currencies
	if len(currencies) == 0 {
		currencies = []string{"USD", "EUR"}
	}
	notes, _, err := vk.AuditOutputs(outputs)
	if err != nil {
		return nil, nil, fmt.Errorf("audit outputs: %w", err)
	}

	sort.Slice(notes, func(i, j int) bool {
		if notes[i].BlockHeight != notes[j].BlockHeight {
			return notes[i].BlockHeight < notes[j].BlockHeight
		}
		return notes[i].LeafIndex < notes[j].LeafIndex
	})

	summary := &ExportSummary{
		ChainID:              cfg.ChainID,
		OwnerPKHex:           vk.OwnerPK.Hex(),
		ScannedOutputs:       len(outputs),
		ByCategoryAtomic:     make(map[string]uint64),
		TotalsByCurrency:     make(map[string]float64),
		PricedRowsByCurrency: make(map[string]int),
	}

	rows := make([]TaxRow, 0, len(notes))
	for _, n := range notes {
		if n == nil {
			continue
		}
		if n.BlockHeight < cfg.FromHeight {
			continue
		}
		if cfg.ToHeight > 0 && n.BlockHeight > cfg.ToHeight {
			continue
		}
		var tsUnix int64
		if cfg.BlockTimestamps != nil {
			tsUnix = cfg.BlockTimestamps[n.BlockHeight]
		}
		if cfg.YearUTC > 0 {
			if tsUnix <= 0 || time.Unix(tsUnix, 0).UTC().Year() != cfg.YearUTC {
				continue
			}
		}

		tsUTC := ""
		if tsUnix > 0 {
			tsUTC = time.Unix(tsUnix, 0).UTC().Format(time.RFC3339)
		}
		cat := ClassifyMemo(n.Memo)
		qtpFloat := float64(n.Value) / float64(monetary.AtomicUnitsPerCoin)
		vals := make(map[string]CurrencyValuation, len(currencies))
		for _, ccy := range currencies {
			rate, src, ok := cfg.Rates.Lookup(n.BlockHeight, tsUnix, ccy)
			if ok {
				fiatVal := qtpFloat * rate
				vals[ccy] = CurrencyValuation{
					Rate:   rate,
					Value:  fiatVal,
					Source: src,
					Priced: true,
				}
				summary.TotalsByCurrency[ccy] += fiatVal
				summary.PricedRowsByCurrency[ccy]++
			} else {
				vals[ccy] = CurrencyValuation{
					Source: src,
					Priced: false,
				}
			}
		}

		summary.ExportedRows++
		summary.TotalAtomic += n.Value
		summary.ByCategoryAtomic[cat] += n.Value

		rows = append(rows, TaxRow{
			BlockHeight:  n.BlockHeight,
			TimestampUTC: tsUTC,
			LeafIndex:    n.LeafIndex,
			Category:     cat,
			AmountQTP:    strings.TrimSuffix(monetary.FormatQTP(n.Value), " QTP"),
			AmountAtomic: n.Value,
			Memo:         n.Memo,
			Commitment:   n.Commitment.Hex(),
			Valuations:   vals,
		})
	}
	summary.TotalQTP = monetary.FormatQTP(summary.TotalAtomic)
	return rows, summary, nil
}

// SanitizeCSVField neutralizes spreadsheet formula injection (CWE-1236) by prefixing
// values that begin (raw or after leading spaces/tabs) with '=', '+', '-', '@', '\t', or '\r'
// with a single apostrophe.
func SanitizeCSVField(s string) string {
	if s == "" {
		return s
	}
	first := s[0]
	if first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r' {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@', '\r':
			return "'" + s
		}
	}
	return s
}

// WriteCSV streams RFC-4180 tax rows to w and returns the lowercase hex SHA-256 checksum
// of the exact emitted CSV bytes for tamper-evident archival and CPA verification.
func WriteCSV(w io.Writer, rows []TaxRow, currencies []string) (string, error) {
	if len(currencies) == 0 {
		currencies = []string{"USD", "EUR"}
	}
	h := sha256.New()
	cw := csv.NewWriter(io.MultiWriter(w, h))

	header := []string{
		"block_height",
		"timestamp_utc",
		"leaf_index",
		"category",
		"amount_qtp",
		"amount_atomic",
		"memo",
		"commitment",
	}
	for _, ccy := range currencies {
		low := strings.ToLower(ccy)
		header = append(header, low+"_rate", low+"_value", low+"_source")
	}
	if err := cw.Write(header); err != nil {
		return "", err
	}

	for _, r := range rows {
		rec := make([]string, 0, len(header))
		rec = append(rec,
			strconv.FormatUint(r.BlockHeight, 10),
			r.TimestampUTC,
			strconv.FormatUint(r.LeafIndex, 10),
			SanitizeCSVField(r.Category),
			r.AmountQTP,
			strconv.FormatUint(r.AmountAtomic, 10),
			SanitizeCSVField(r.Memo),
			r.Commitment,
		)
		for _, ccy := range currencies {
			v := r.Valuations[ccy]
			if v.Priced {
				rec = append(rec,
					fmt.Sprintf("%.6f", v.Rate),
					FormatFiat(v.Value, ccy),
					SanitizeCSVField(v.Source),
				)
			} else {
				rec = append(rec, "", "", SanitizeCSVField(v.Source))
			}
		}
		if err := cw.Write(rec); err != nil {
			return "", err
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
