package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

func runWalletViewKey(args []string) {
	fs := flag.NewFlagSet("wallet viewkey", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	_ = fs.Parse(args)
	_, zw := loadColdWallet(*path)
	vk := zw.ExportViewingKey()
	fmt.Println("=== QuantaPay (QTP) Read-Only Viewing Key (ZERO Spend Authority) ===")
	fmt.Printf("OwnerPK    : %s\n", vk.OwnerPK.Hex())
	fmt.Printf("ViewingKey :\n%s\n", vk.Encode())
	fmt.Println("Share ONLY with trusted auditors/watch-only apps — reveals incoming payments, NEVER allows spending.")
}

func runWalletAudit(args []string) {
	fs := flag.NewFlagSet("wallet audit", flag.ExitOnError)
	vkStr := fs.String("viewkey", "", "read-only qtpvk1... viewing key")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC / Explorer base URL")
	_ = fs.Parse(args)
	if strings.TrimSpace(*vkStr) == "" {
		fatal(errors.New("--viewkey=qtpvk1... is required"))
	}
	vk, err := zkpool.ParseViewingKey(*vkStr)
	if err != nil {
		fatal(err)
	}
	outputs, height, err := fetchCompactOutputsFromRPC(*rpc)
	if err != nil {
		fatal(err)
	}
	notes, total, err := vk.AuditOutputs(outputs)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("=== QuantaPay Read-Only Viewing Key Audit (Height #%d | Scanned %d outputs) ===\n", height, len(outputs))
	fmt.Printf("OwnerPK        : %s\n", vk.OwnerPK.Hex())
	fmt.Printf("Incoming Notes : %d\n", len(notes))
	fmt.Printf("Total Received : %s\n", monetary.FormatQTP(total))
	for _, n := range notes {
		fmt.Printf("  - Block #%-6d | Leaf #%-6d | %16s | Memo=%q | Cm=%s\n",
			n.BlockHeight, n.LeafIndex, n.ValueQTP, n.Memo, n.Commitment.Short())
	}
}

func fetchCompactOutputsFromRPC(rpcBase string) ([]zkpool.ZKOutputRecord, uint64, error) {
	return fetchCompactOutputsSinceFromRPC(rpcBase, 0)
}

func fetchCompactOutputsSinceFromRPC(rpcBase string, startLeaf uint64) ([]zkpool.ZKOutputRecord, uint64, error) {
	rpcBase = strings.TrimRight(strings.TrimSpace(rpcBase), "/")
	client := &http.Client{Timeout: 30 * time.Second}
	var all []zkpool.ZKOutputRecord
	since := startLeaf
	var height uint64

	type compactItem struct {
		H   uint64       `json:"h"`
		I   uint64       `json:"i"`
		C   stark.Digest `json:"c"`
		VT  uint8        `json:"vt"`
		Alg uint8        `json:"a"`
		KEM []byte       `json:"k"`
		N   [12]byte     `json:"n"`
		CT  []byte       `json:"ct"`
	}

	for {
		url := fmt.Sprintf("%s/api/outputs/compact?since=%d&limit=4000", rpcBase, since)
		resp, err := client.Get(url)
		if err != nil {
			return nil, 0, fmt.Errorf("fetch compact outputs: %w", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, 0, fmt.Errorf("compact outputs returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var page struct {
			Height         uint64        `json:"height"`
			NextSince      uint64        `json:"next_since"`
			HasMore        bool          `json:"has_more"`
			CompactOutputs []compactItem `json:"compact_outputs"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, 0, fmt.Errorf("decode compact outputs: %w", err)
		}
		height = page.Height
		for _, c := range page.CompactOutputs {
			all = append(all, zkpool.ZKOutputRecord{
				BlockHeight: c.H,
				LeafIndex:   c.I,
				Commitment:  c.C,
				Encrypted: &pqcrypto.EncryptedNote{
					KEMAlg:        pqcrypto.KEMAlgorithmID(c.Alg),
					ViewTag:       c.VT,
					KEMCiphertext: c.KEM,
					Nonce:         c.N,
					Ciphertext:    c.CT,
				},
			})
		}
		if !page.HasMore || len(page.CompactOutputs) == 0 || page.NextSince <= since {
			break
		}
		since = page.NextSince
	}
	return all, height, nil
}

func runProofCmd(args []string) {
	if len(args) < 1 || args[0] != "verify" {
		fmt.Println("Usage: pqpay proof verify --proof=qtppayproof1... [--to=qtpzk1...] [--rpc=https://explorer.quantapay.org] [--offline]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("proof verify", flag.ExitOnError)
	proofStr := fs.String("proof", "", "qtppayproof1... selective disclosure payment receipt")
	toStr := fs.String("to", "", "optional expected recipient qtpzk1... address")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC base URL for on-chain confirmation check")
	offline := fs.Bool("offline", false, "verify cryptographic Poseidon opening offline only")
	_ = fs.Parse(args[1:])

	if strings.TrimSpace(*proofStr) == "" {
		fatal(errors.New("--proof=qtppayproof1... is required"))
	}
	pp, err := zkpool.ParsePaymentProof(*proofStr)
	if err != nil {
		fatal(err)
	}
	var expectedAddr *zkpool.ZKAddress
	if strings.TrimSpace(*toStr) != "" {
		expectedAddr, err = zkpool.ParseZKAddress(*toStr)
		if err != nil {
			fatal(err)
		}
	}
	if err := zkpool.VerifyPaymentProof(pp, nil, expectedAddr); err != nil {
		fatal(fmt.Errorf("INVALID PAYMENT PROOF: %w", err))
	}
	if *offline || strings.TrimSpace(*rpc) == "" {
		fmt.Println("VALID PAYMENT PROOF (Offline Poseidon Opening Verified)")
		fmt.Printf("  Amount     : %s\n", monetary.FormatQTP(pp.Value))
		fmt.Printf("  Memo       : %q\n", pp.Memo)
		fmt.Printf("  Commitment : %s\n", pp.Commitment.Hex())
		fmt.Printf("  Recipient  : OwnerPK=%s\n", pp.RecipientOwnerPK.Hex())
		return
	}

	reqBody, _ := json.Marshal(map[string]string{
		"payment_proof":    strings.TrimSpace(*proofStr),
		"expected_address": strings.TrimSpace(*toStr),
	})
	respBytes, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/proof/verify", reqBody)
	if err != nil {
		fatal(err)
	}
	fmt.Println(string(respBytes))
}

func runURICmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage:")
		fmt.Println("  pqpay uri encode --to=qtpzk1... [--amount=12.5] [--memo=\"Coffee\"]")
		fmt.Println("  pqpay uri parse <quantapay:qtpzk1...?amount=...&memo=...>")
		os.Exit(2)
	}
	switch args[0] {
	case "encode":
		fs := flag.NewFlagSet("uri encode", flag.ExitOnError)
		toStr := fs.String("to", "", "recipient qtpzk1... address")
		amtQTP := fs.Float64("amount", 0, "optional requested QTP amount")
		memo := fs.String("memo", "", "optional payment memo (max 128 bytes)")
		_ = fs.Parse(args[1:])
		var atoms uint64
		if *amtQTP > 0 {
			atoms = uint64(math.Round(*amtQTP * float64(monetary.AtomicUnitsPerCoin)))
		}
		uri, err := zkpool.FormatPaymentURI(*toStr, atoms, *memo)
		if err != nil {
			fatal(err)
		}
		fmt.Println(uri)
	case "parse":
		if len(args) < 2 {
			fatal(errors.New("URI argument required"))
		}
		parsed, err := zkpool.ParsePaymentURI(args[1])
		if err != nil {
			fatal(err)
		}
		b, _ := json.MarshalIndent(parsed, "", "  ")
		fmt.Println(string(b))
	default:
		fatal(fmt.Errorf("unknown uri subcommand %q (use encode or parse)", args[0]))
	}
}
