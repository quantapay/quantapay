package tax

import (
	"bytes"
	"encoding/csv"
	"math"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestTaxExportMultiCurrencyViewingKeyOnly(t *testing.T) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	w := zkpool.NewZKWallet(id)
	vk := w.ExportViewingKey()
	vkParsed, err := zkpool.ParseViewingKey(vk.Encode())
	if err != nil {
		t.Fatalf("ParseViewingKey: %v", err)
	}

	otherID, _ := pqcrypto.GenerateIdentity()
	otherAddr := zkpool.NewZKWallet(otherID).Address()

	makeOut := func(height, leaf, atomic uint64, memo string, toOther bool) zkpool.ZKOutputRecord {
		dest := w.Address()
		if toOther {
			dest = otherAddr
		}
		cm, _, enc, sealErr := zkpool.SealZKNote(dest, atomic, []byte(memo))
		if sealErr != nil {
			t.Fatalf("SealZKNote(%s): %v", memo, sealErr)
		}
		return zkpool.ZKOutputRecord{
			BlockHeight: height,
			LeafIndex:   leaf,
			Commitment:  cm,
			Encrypted:   enc,
		}
	}

	outputs := []zkpool.ZKOutputRecord{
		makeOut(10, 0, 8*monetary.AtomicUnitsPerCoin, "validator-reward: epoch #10", false),
		makeOut(10, 1, 2*monetary.AtomicUnitsPerCoin, "founder-reward: epoch #10", false),
		makeOut(15, 2, 10*monetary.AtomicUnitsPerCoin, "testnet-faucet", false),
		makeOut(20, 3, 5*monetary.AtomicUnitsPerCoin, "invoice #42 (client privacy)", false),
		makeOut(21, 4, 99*monetary.AtomicUnitsPerCoin, "third-party-output", true),
		makeOut(25, 5, 1*monetary.AtomicUnitsPerCoin, "next-year-note", false),
	}

	ratesCSV := strings.Join([]string{
		"# Historical valuation table",
		"date_utc,height,currency,rate",
		"2026-12-12,10,USD,4.00",
		"2026-12-12,10,EUR,3.60",
		"2026-12-13,,USD,5.00",
	}, "\n")
	rb, err := LoadRatesCSV(strings.NewReader(ratesCSV))
	if err != nil {
		t.Fatalf("LoadRatesCSV: %v", err)
	}
	fx, err := ParseRatePairs("EUR:0.92,GBP:0.80,CHF:0.88,JPY:150")
	if err != nil {
		t.Fatalf("ParseRatePairs: %v", err)
	}
	rb.FXFromUSD = fx
	rb.OracleUSD = 6.00

	ccys, err := ParseCurrencies("USD,EUR,GBP,CHF,JPY")
	if err != nil {
		t.Fatalf("ParseCurrencies: %v", err)
	}

	tsDec12 := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC).Unix()
	tsDec13 := time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC).Unix()
	ts2027 := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC).Unix()

	rows, summary, err := BuildReport(vkParsed, outputs, ExportConfig{
		ChainID:    "quantapay-testnet-1",
		Currencies: ccys,
		YearUTC:    2026,
		BlockTimestamps: map[uint64]int64{
			10: tsDec12,
			15: tsDec13,
			20: 0, // missing height timestamp -> falls back cleanly to OracleUSD + FX when YearUTC is checked? wait: YearUTC filters out unknown timestamps, so verify YearUTC=0 includes all 2026+untagged!
			25: ts2027,
		},
		Rates: rb,
	})
	if err != nil {
		t.Fatalf("BuildReport YearUTC=2026: %v", err)
	}
	if summary.ExportedRows != 3 {
		t.Fatalf("YearUTC=2026 filtered rows = %d, want 3 (2 at height 10 + 1 at height 15)", summary.ExportedRows)
	}

	// Re-run with YearUTC=0 so height 20 (OracleUSD fallback) and 25 are included cleanly, ToHeight=20 excludes 25.
	rows, summary, err = BuildReport(vkParsed, outputs, ExportConfig{
		ChainID:    "quantapay-testnet-1",
		Currencies: ccys,
		ToHeight:   20,
		BlockTimestamps: map[uint64]int64{
			10: tsDec12,
			15: tsDec13,
		},
		Rates: rb,
	})
	if err != nil {
		t.Fatalf("BuildReport: %v", err)
	}
	if summary.ExportedRows != 4 {
		t.Fatalf("ExportedRows = %d, want 4 (third-party output must be excluded)", summary.ExportedRows)
	}
	wantAtomic := uint64(25) * monetary.AtomicUnitsPerCoin
	if summary.TotalAtomic != wantAtomic {
		t.Fatalf("TotalAtomic = %d, want %d", summary.TotalAtomic, wantAtomic)
	}
	if summary.ByCategoryAtomic[CategoryValidatorReward] != 8*monetary.AtomicUnitsPerCoin {
		t.Fatalf("validator reward atomic = %d, want 8 QTP", summary.ByCategoryAtomic[CategoryValidatorReward])
	}
	if summary.ByCategoryAtomic[CategoryFounderStream] != 2*monetary.AtomicUnitsPerCoin {
		t.Fatalf("founder stream atomic = %d, want 2 QTP", summary.ByCategoryAtomic[CategoryFounderStream])
	}
	if summary.ByCategoryAtomic[CategoryFaucetTestnet] != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("faucet atomic = %d, want 10 QTP", summary.ByCategoryAtomic[CategoryFaucetTestnet])
	}
	if summary.ByCategoryAtomic[CategoryShieldedIncome] != 5*monetary.AtomicUnitsPerCoin {
		t.Fatalf("income atomic = %d, want 5 QTP", summary.ByCategoryAtomic[CategoryShieldedIncome])
	}

	// Height 10 (10 QTP total @ $4/QTP = $40 USD, €3.60/QTP = €36 EUR)
	// Height 15 (10 QTP @ $5/QTP date rate = $50 USD, €4.60/QTP FX = €46 EUR)
	// Height 20 (5 QTP @ $6/QTP oracle USD = $30 USD, €5.52/QTP FX = €27.60 EUR)
	wantUSD := 40.0 + 50.0 + 30.0
	wantEUR := 36.0 + 46.0 + 27.60
	wantJPY := (10.0*4.0*150 + 10.0*5.0*150 + 5.0*6.0*150)
	if math.Abs(summary.TotalsByCurrency["USD"]-wantUSD) > 1e-6 {
		t.Fatalf("USD total = %.4f, want %.4f", summary.TotalsByCurrency["USD"], wantUSD)
	}
	if math.Abs(summary.TotalsByCurrency["EUR"]-wantEUR) > 1e-6 {
		t.Fatalf("EUR total = %.4f, want %.4f", summary.TotalsByCurrency["EUR"], wantEUR)
	}
	if math.Abs(summary.TotalsByCurrency["JPY"]-wantJPY) > 1e-4 {
		t.Fatalf("JPY total = %.2f, want %.2f", summary.TotalsByCurrency["JPY"], wantJPY)
	}

	var buf1, buf2 bytes.Buffer
	sum1, err := WriteCSV(&buf1, rows, ccys)
	if err != nil {
		t.Fatalf("WriteCSV 1: %v", err)
	}
	sum2, err := WriteCSV(&buf2, rows, ccys)
	if err != nil {
		t.Fatalf("WriteCSV 2: %v", err)
	}
	if sum1 != sum2 || len(sum1) != 64 {
		t.Fatalf("expected deterministic 64-hex SHA256, got %q vs %q", sum1, sum2)
	}

	recs, err := csv.NewReader(&buf1).ReadAll()
	if err != nil {
		t.Fatalf("parse emitted CSV: %v", err)
	}
	if len(recs) != 5 {
		t.Fatalf("CSV rows = %d (header + 4 notes), want 5", len(recs))
	}
	// 8 base columns + 5 currencies * 3 columns = 23 columns
	if len(recs[0]) != 23 {
		t.Fatalf("CSV columns = %d, want 23: %v", len(recs[0]), recs[0])
	}
	// Check JPY 2-decimal formatting at height 10 row (8 QTP * 4.00 USD * 150 = 4800.00)
	jpyValCol := 8 + 4*3 + 1
	if recs[1][jpyValCol] != "4800.00" {
		t.Fatalf("row 1 JPY formatted value = %q, want 4800.00", recs[1][jpyValCol])
	}
}

func TestTaxCSVFormulaSanitization(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"=HYPERLINK(\"http://evil.example\")", "'=HYPERLINK(\"http://evil.example\")"},
		{"+cmd|'/C calc'!A0", "'+cmd|'/C calc'!A0"},
		{"-1+1", "'-1+1"},
		{"@SUM(A1:A10)", "'@SUM(A1:A10)"},
		{"\t=1+1", "'\t=1+1"},
		{"\r=1+1", "'\r=1+1"},
		{"  =1+1", "'  =1+1"},
		{"normal invoice memo", "normal invoice memo"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := SanitizeCSVField(tc.in); got != tc.want {
			t.Fatalf("SanitizeCSVField(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	var buf bytes.Buffer
	rows := []TaxRow{{
		BlockHeight: 1,
		Category:    CategoryShieldedIncome,
		AmountQTP:   "1.00000000",
		Memo:        "=1+1",
		Valuations:  map[string]CurrencyValuation{"USD": {Source: "+evil"}},
	}}
	if _, err := WriteCSV(&buf, rows, []string{"USD"}); err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	recs, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("parse sanitized CSV: %v", err)
	}
	if recs[1][6] != "'=1+1" || recs[1][10] != "'+evil" {
		t.Fatalf("CSV formula injection not sanitized: memo=%q source=%q", recs[1][6], recs[1][10])
	}
}
