package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/zkpool"
)

func runDirectoryCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage: pqpay directory <pointer|register|resolve> [flags]")
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "pointer":
		fs := flag.NewFlagSet("directory pointer", flag.ExitOnError)
		addr := fs.String("address", "", "full qtpzk1... stealth address")
		keyPath := fs.String("key", "", "optional wallet key file path (derives qtpzk1... automatically)")
		_ = fs.Parse(rest)
		target := strings.TrimSpace(*addr)
		if target == "" && *keyPath != "" {
			id := loadIdentityFlexible(*keyPath)
			target = zkpool.NewZKWallet(id).Address().Encode()
		}
		ptr, err := directory.ComputePointer(target)
		if err != nil {
			fatal(err)
		}
		fmt.Println(ptr)

	case "register":
		fs := flag.NewFlagSet("directory register", flag.ExitOnError)
		keyPath := fs.String("key", "", "wallet key file path (required)")
		handle := fs.String("handle", "", "optional @handle (e.g. @alice)")
		label := fs.String("label", "", "optional display label (<= 48 chars)")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		if *keyPath == "" {
			fatal(fmt.Errorf("--key is required"))
		}
		id := loadIdentityFlexible(*keyPath)
		addr := zkpool.NewZKWallet(id).Address().Encode()
		req, err := directory.SignRegisterRequest(id, addr, *handle, *label)
		if err != nil {
			fatal(err)
		}
		body, _ := json.Marshal(req)
		resp, err := http.Post(strings.TrimRight(*rpcURL, "/")+"/api/directory/register", "application/json", bytes.NewReader(body))
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			fatal(fmt.Errorf("RPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		fmt.Printf("Registered short PQ pointer: %v (handle=%v, consensus_sync=%v)\n", out["pointer"], out["handle"], out["consensus_sync"])

	case "resolve":
		fs := flag.NewFlagSet("directory resolve", flag.ExitOnError)
		query := fs.String("query", "", "qtp1s... pointer or @handle (required)")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		q := strings.TrimSpace(*query)
		if q == "" {
			fatal(fmt.Errorf("--query is required"))
		}
		endpoint := strings.TrimRight(*rpcURL, "/") + "/api/directory/resolve?q=" + url.QueryEscape(q)
		resp, err := http.Get(endpoint)
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			fatal(fmt.Errorf("RPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		}
		var rec directory.Record
		if err := json.Unmarshal(raw, &rec); err != nil {
			fatal(err)
		}
		if directory.IsShortPointer(q) {
			if err := directory.VerifyPointer(q, rec.Address); err != nil {
				fatal(fmt.Errorf("ZERO-TRUST VERIFICATION FAILED: %w", err))
			}
		} else if err := directory.VerifyPointer(rec.Pointer, rec.Address); err != nil {
			fatal(fmt.Errorf("ZERO-TRUST POINTER CHECK FAILED: %w", err))
		}
		fmt.Printf("Pointer  : %s (SHA3-256 VERIFIED)\n", rec.Pointer)
		if rec.Handle != "" {
			fmt.Printf("Handle   : @%s\n", rec.Handle)
		}
		if rec.Label != "" {
			fmt.Printf("Label    : %s\n", rec.Label)
		}
		fmt.Printf("Address  : %s\n", rec.Address)

	default:
		fatal(fmt.Errorf("unknown directory subcommand %q (expected pointer, register, resolve)", sub))
	}
}

func runInvoiceCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage: pqpay invoice <create|parse> [flags]")
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "create":
		fs := flag.NewFlagSet("invoice create", flag.ExitOnError)
		to := fs.String("to", "", "recipient qtp1s... pointer, @handle, or qtpzk1... address (required)")
		amountQTP := fs.Float64("amount", 0, "optional exact amount in QTP")
		title := fs.String("title", "", "item or service title (<= 80 chars)")
		desc := fs.String("desc", "", "optional description (<= 160 chars)")
		merchant := fs.String("merchant", "", "optional merchant display name")
		fiatCcy := fs.String("fiat-ccy", "", "optional fiat currency display ref (e.g. USD, JPY)")
		fiatAmt := fs.String("fiat-amt", "", "optional fiat display amount (e.g. 5.00)")
		splitWays := fs.Int("split", 0, "optional Split Bill divisor (2..100)")
		expiresSec := fs.Int64("expires-sec", 0, "optional expiration seconds from now")
		id := fs.String("id", "", "optional custom order/invoice ID")
		_ = fs.Parse(rest)
		var atoms uint64
		if *amountQTP > 0 {
			atoms = uint64(*amountQTP*float64(monetary.AtomicUnitsPerCoin) + 0.5)
		}
		var expUnix int64
		if *expiresSec > 0 {
			expUnix = time.Now().Unix() + *expiresSec
		}
		inv := &directory.Invoice{
			Version:      1,
			ID:           *id,
			To:           *to,
			Title:        *title,
			Description:  *desc,
			Merchant:     *merchant,
			AmountAtomic: atoms,
			FiatCurrency: *fiatCcy,
			FiatAmount:   *fiatAmt,
			SplitWays:    uint16(*splitWays),
			ExpiresUnix:  expUnix,
		}
		code, err := inv.Encode()
		if err != nil {
			fatal(err)
		}
		fmt.Println(code)
		fmt.Printf("Wallet URL: https://wallet.quantapay.org/#invoice=%s\n", code)

	case "parse":
		fs := flag.NewFlagSet("invoice parse", flag.ExitOnError)
		raw := fs.String("invoice", "", "qtpinv1... string or wallet #invoice= URL (required)")
		_ = fs.Parse(rest)
		inv, err := directory.ParseInvoice(*raw)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("Invoice ID : %s\n", inv.ID)
		fmt.Printf("Recipient  : %s\n", inv.To)
		if inv.Merchant != "" {
			fmt.Printf("Merchant   : %s\n", inv.Merchant)
		}
		if inv.Title != "" {
			fmt.Printf("Title      : %s\n", inv.Title)
		}
		if inv.AmountAtomic > 0 {
			fmt.Printf("Total      : %s\n", monetary.FormatQTP(inv.AmountAtomic))
			if inv.SplitWays > 1 {
				fmt.Printf("Split Bill : %d ways -> %s per person\n", inv.SplitWays, monetary.FormatQTP(inv.PerPersonAtomic()))
			}
		}
		if inv.FiatCurrency != "" && inv.FiatAmount != "" {
			fmt.Printf("Fiat Ref   : %s %s\n", inv.FiatAmount, inv.FiatCurrency)
		}
		if inv.ExpiresUnix > 0 {
			fmt.Printf("Expires    : %s (expired=%v)\n", time.Unix(inv.ExpiresUnix, 0).UTC().Format(time.RFC3339), inv.IsExpired(time.Now()))
		}

	default:
		fatal(fmt.Errorf("unknown invoice subcommand %q (expected create, parse)", sub))
	}
}
