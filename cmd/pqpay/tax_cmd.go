package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/tax"
	"pqpay/pkg/zkpool"
)

func runWalletTaxExport(args []string) {
	fs := flag.NewFlagSet("wallet tax-export", flag.ExitOnError)
	vkStr := fs.String("viewkey", "", "read-only qtpvk1... viewing key (recommended; zero spend keys)")
	filePath := fs.String("file", "", "wallet file path (used only if --viewkey is omitted)")
	currencyStr := fs.String("currency", "USD,EUR", "comma-separated ISO currency codes (e.g. USD,EUR,GBP,CHF,JPY)")
	outPath := fs.String("out", "", "optional output CSV path (written with mode 0600; defaults to stdout)")
	ratesFile := fs.String("rates-file", "", "optional CSV valuation table (date_utc,height,currency,rate)")
	spotStr := fs.String("rate", "", "optional per-QTP spot rates (e.g. USD:4.60,EUR:4.25,GBP:3.65,CHF:4.05,JPY:710)")
	fxStr := fs.String("fx", "", "optional FX multipliers from USD (e.g. EUR:0.92,GBP:0.79,CHF:0.88,JPY:154)")
	fromHeight := fs.Uint64("from-height", 0, "minimum block height (inclusive)")
	toHeight := fs.Uint64("to-height", 0, "maximum block height (inclusive, 0=unbounded)")
	fromLeaf := fs.Uint64("from-leaf", 0, "optional starting shielded leaf index (skips historical outputs before wallet birthday)")
	yearUTC := fs.Int("year", 0, "filter to one UTC calendar year (requires matching block timestamps)")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC / Explorer base URL")
	_ = fs.Parse(args)

	ccys, err := tax.ParseCurrencies(*currencyStr)
	if err != nil {
		fatal(err)
	}

	var vk *zkpool.ViewingKey
	if strings.TrimSpace(*vkStr) != "" {
		vk, err = zkpool.ParseViewingKey(*vkStr)
		if err != nil {
			fatal(err)
		}
	} else if strings.TrimSpace(*filePath) != "" {
		_, zw := loadColdWallet(*filePath)
		vk = zw.ExportViewingKey()
	} else {
		fatal(errors.New("either --viewkey=qtpvk1... or --file=wallet.json is required"))
	}

	rb := tax.NewRateBook()
	if strings.TrimSpace(*ratesFile) != "" {
		f, err := os.Open(*ratesFile)
		if err != nil {
			fatal(fmt.Errorf("open --rates-file: %w", err))
		}
		loaded, lerr := tax.LoadRatesCSV(f)
		_ = f.Close()
		if lerr != nil {
			fatal(lerr)
		}
		rb = loaded
	}
	spotMap, err := tax.ParseRatePairs(*spotStr)
	if err != nil {
		fatal(fmt.Errorf("--rate: %w", err))
	}
	for k, v := range spotMap {
		rb.SpotRates[k] = v
	}
	fxMap, err := tax.ParseRatePairs(*fxStr)
	if err != nil {
		fatal(fmt.Errorf("--fx: %w", err))
	}
	for k, v := range fxMap {
		rb.FXFromUSD[k] = v
	}

	outputs, _, err := fetchCompactOutputsSinceFromRPC(*rpc, *fromLeaf)
	if err != nil {
		fatal(err)
	}
	blockTimestamps, chainID := fetchRecentBlockTimestamps(*rpc)
	if oracleUSD := fetchOracleUSDPrice(*rpc); oracleUSD > 0 {
		rb.OracleUSD = oracleUSD
	}

	rows, summary, err := tax.BuildReport(vk, outputs, tax.ExportConfig{
		ChainID:         chainID,
		Currencies:      ccys,
		FromHeight:      *fromHeight,
		ToHeight:        *toHeight,
		YearUTC:         *yearUTC,
		BlockTimestamps: blockTimestamps,
		Rates:           rb,
	})
	if err != nil {
		fatal(err)
	}

	var out io.Writer = os.Stdout
	var outFile *os.File
	if strings.TrimSpace(*outPath) != "" {
		outFile, err = os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fatal(fmt.Errorf("open --out %s: %w", *outPath, err))
		}
		out = outFile
	}

	csvSHA, writeErr := tax.WriteCSV(out, rows, ccys)
	if outFile != nil {
		_ = outFile.Close()
	}
	if writeErr != nil {
		fatal(fmt.Errorf("write tax CSV: %w", writeErr))
	}

	reportOut := os.Stderr
	if outFile != nil {
		reportOut = os.Stdout
	}
	fmt.Fprintf(reportOut, "=== QuantaPay Multi-Currency Tax Export (Read-Only ViewingKey) ===\n")
	fmt.Fprintf(reportOut, "OwnerPK        : %s\n", summary.OwnerPKHex)
	fmt.Fprintf(reportOut, "ScannedOutputs : %d | ExportedRows : %d | Total : %s\n",
		summary.ScannedOutputs, summary.ExportedRows, summary.TotalQTP)
	for _, cat := range []string{tax.CategoryValidatorReward, tax.CategoryFounderStream, tax.CategoryFaucetTestnet, tax.CategoryShieldedIncome} {
		if amt := summary.ByCategoryAtomic[cat]; amt > 0 {
			fmt.Fprintf(reportOut, "  %-18s %s\n", cat+":", monetary.FormatQTP(amt))
		}
	}
	for _, ccy := range ccys {
		priced := summary.PricedRowsByCurrency[ccy]
		if priced > 0 {
			fmt.Fprintf(reportOut, "  Total (%s)   : %s (%d/%d priced rows)\n",
				ccy, tax.FormatFiat(summary.TotalsByCurrency[ccy], ccy), priced, summary.ExportedRows)
		} else {
			fmt.Fprintf(reportOut, "  Total (%s)   : unpriced (supply --rates-file, --rate, or --fx)\n", ccy)
		}
	}
	fmt.Fprintf(reportOut, "CSV SHA-256    : %s\n", csvSHA)
}

func fetchRecentBlockTimestamps(rpcBase string) (map[uint64]int64, string) {
	rpcBase = strings.TrimRight(strings.TrimSpace(rpcBase), "/")
	client := &http.Client{Timeout: 8 * time.Second}
	out := make(map[uint64]int64)
	var chainID string

	if sResp, err := client.Get(rpcBase + "/api/status"); err == nil {
		var st struct {
			ChainID string `json:"chain_id"`
		}
		if raw, rerr := io.ReadAll(io.LimitReader(sResp.Body, 1<<20)); rerr == nil {
			_ = json.Unmarshal(raw, &st)
			chainID = st.ChainID
		}
		_ = sResp.Body.Close()
	}

	bResp, err := client.Get(rpcBase + "/api/blocks")
	if err != nil {
		return out, chainID
	}
	defer bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK {
		return out, chainID
	}
	var payload struct {
		Blocks []struct {
			Height    uint64 `json:"height"`
			Timestamp string `json:"timestamp"`
		} `json:"blocks"`
	}
	raw, err := io.ReadAll(io.LimitReader(bResp.Body, 4<<20))
	if err != nil || json.Unmarshal(raw, &payload) != nil {
		return out, chainID
	}
	for _, b := range payload.Blocks {
		if t, perr := time.Parse(time.RFC3339, b.Timestamp); perr == nil {
			out[b.Height] = t.UTC().Unix()
		}
	}
	return out, chainID
}

func fetchOracleUSDPrice(rpcBase string) float64 {
	rpcBase = strings.TrimRight(strings.TrimSpace(rpcBase), "/")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(rpcBase + "/api/oracle/status")
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	var payload struct {
		Oracle struct {
			TWAPPriceMicroUSD uint64 `json:"twap_price_micro_usd"`
		} `json:"oracle"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil || json.Unmarshal(raw, &payload) != nil {
		return 0
	}
	if payload.Oracle.TWAPPriceMicroUSD == 0 {
		return 0
	}
	return float64(payload.Oracle.TWAPPriceMicroUSD) / 1_000_000.0
}
