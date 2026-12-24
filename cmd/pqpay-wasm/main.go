//go:build js && wasm

// Command pqpay-wasm compiles QuantaPay's post-quantum cryptography (ML-DSA-87,
// ML-KEM-1024, SHA-3), Goldilocks zk-STARK prover, 24-word recovery mnemonic,
// and GF(256) Shamir Secret Sharing into a 100% client-side WebAssembly module
// for https://wallet.quantapay.org.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"syscall/js"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/recovery"
	"pqpay/pkg/staking"
	"pqpay/pkg/stark"
	"pqpay/pkg/subscription"
	"pqpay/pkg/swap"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

func jsonOK(v map[string]any) string {
	v["ok"] = true
	b, _ := json.Marshal(v)
	return string(b)
}

func jsonErr(err error) string {
	b, _ := json.Marshal(map[string]any{
		"ok":    false,
		"error": err.Error(),
	})
	return string(b)
}

func parseSeedHex(s string) ([32]byte, error) {
	var seed [32]byte
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != 32 {
		clear(raw)
		return seed, errors.New("seed must be 64 hexadecimal characters (32 bytes)")
	}
	copy(seed[:], raw)
	clear(raw)
	return seed, nil
}

var (
	cachedSeedHex string
	cachedID      *pqcrypto.Identity
	cachedWallet  *zkpool.ZKWallet
)

func zeroizeCachedSecrets() {
	cachedSeedHex = ""
	if cachedWallet != nil {
		cachedWallet.Zeroize()
		cachedWallet = nil
	}
	if cachedID != nil {
		cachedID.Zeroize()
		cachedID = nil
	}
	runtime.GC()
}

func jsZeroizeMemory(_ js.Value, _ []js.Value) any {
	zeroizeCachedSecrets()
	return jsonOK(map[string]any{"zeroized": true})
}

func deriveFromSeedHex(s string) (*pqcrypto.Identity, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed != "" && trimmed == cachedSeedHex && cachedID != nil {
		return cachedID, nil
	}
	seed, err := parseSeedHex(trimmed)
	if err != nil {
		return nil, err
	}
	defer clear(seed[:])
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return nil, err
	}
	zeroizeCachedSecrets()
	cachedSeedHex = trimmed
	cachedID = id
	cachedWallet = zkpool.NewZKWallet(id)
	return id, nil
}

func walletFromSeedHex(s string) (*zkpool.ZKWallet, *pqcrypto.Identity, error) {
	id, err := deriveFromSeedHex(s)
	if err != nil {
		return nil, nil, err
	}
	return cachedWallet, id, nil
}

func identityPayload(id *pqcrypto.Identity) map[string]any {
	zw := zkpool.NewZKWallet(id)
	addr := zw.Address().Encode()
	ptr, _ := directory.ComputePointer(addr)
	return map[string]any{
		"seed_hex":      hex.EncodeToString(id.Seed[:]),
		"mnemonic":      recovery.EncodeMnemonic(id.Seed),
		"address":       addr,
		"short_pointer": ptr,
		"viewing_key":   zw.ExportViewingKey().Encode(),
		"spend_pk_hash": id.SpendPKHash.Hex(),
		"validator_id":  consensus.ValidatorID(id).Hex(),
	}
}

func jsGenerateWallet(_ js.Value, _ []js.Value) any {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(identityPayload(id))
}

func jsImportSeed(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("seedHex argument required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(identityPayload(id))
}

func jsImportMnemonic(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("mnemonic phrase argument required"))
	}
	seed, err := recovery.DecodeMnemonic(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(identityPayload(id))
}

func jsSplitShamir(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, threshold, total arguments required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	threshold := args[1].Int()
	total := args[2].Int()
	shares, err := recovery.SplitSeed(seed, threshold, total)
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{
		"threshold": threshold,
		"total":     total,
		"shares":    shares,
	})
}

func jsParseShareInfo(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("share string required"))
	}
	info, err := recovery.ParseShareInfo(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{
		"version":   info.Version,
		"threshold": info.Threshold,
		"total":     info.Total,
		"index":     info.Index,
		"group_id":  info.GroupID,
	})
}

func jsCombineShamir(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("shares JSON array required"))
	}
	var shares []string
	if err := json.Unmarshal([]byte(args[0].String()), &shares); err != nil {
		return jsonErr(fmt.Errorf("invalid shares JSON: %w", err))
	}
	seed, err := recovery.CombineShares(shares)
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(identityPayload(id))
}

func jsValidateAddress(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("address string required"))
	}
	if _, err := zkpool.ParseZKAddress(strings.TrimSpace(args[0].String())); err != nil {
		return jsonOK(map[string]any{"valid": false, "reason": err.Error()})
	}
	return jsonOK(map[string]any{"valid": true})
}

type scannedNoteDTO struct {
	BlockHeight  uint64       `json:"block_height"`
	LeafIndex    uint64       `json:"leaf_index"`
	Commitment   stark.Digest `json:"commitment"`
	ValueAtomic  uint64       `json:"value_atomic"`
	ValueQTP     string       `json:"value_qtp"`
	BlindingHex  [2]string    `json:"blinding_hex"`
	Memo         string       `json:"memo"`
	NullifierHex string       `json:"nullifier_hex"`
}

type compactOutputDTO struct {
	H   uint64       `json:"h"`
	I   uint64       `json:"i"`
	C   stark.Digest `json:"c"`
	VT  uint8        `json:"vt"`
	Alg uint8        `json:"a"`
	KEM []byte       `json:"k"`
	N   [12]byte     `json:"n"`
	CT  []byte       `json:"ct"`
}

func parseFlexibleOutputs(rawJSON string) ([]zkpool.ZKOutputRecord, error) {
	rawTrim := strings.TrimSpace(rawJSON)
	if rawTrim == "" || rawTrim == "[]" {
		return nil, nil
	}
	// Detect compact output format ("k" / "ct" keys) vs legacy full ZKOutputRecord format.
	if strings.Contains(rawTrim, `"ct"`) && strings.Contains(rawTrim, `"vt"`) && !strings.Contains(rawTrim, `"Encrypted"`) {
		var compact []compactOutputDTO
		if err := json.Unmarshal([]byte(rawTrim), &compact); err != nil {
			return nil, fmt.Errorf("parse compact outputs JSON: %w", err)
		}
		out := make([]zkpool.ZKOutputRecord, len(compact))
		for i, c := range compact {
			out[i] = zkpool.ZKOutputRecord{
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
			}
		}
		return out, nil
	}
	var outputs []zkpool.ZKOutputRecord
	if err := json.Unmarshal([]byte(rawTrim), &outputs); err != nil {
		return nil, fmt.Errorf("parse outputs JSON: %w", err)
	}
	return outputs, nil
}

func jsScanOutputs(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and outputsJSON arguments required"))
	}
	zw, _, err := walletFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	outputs, err := parseFlexibleOutputs(args[1].String())
	if err != nil {
		return jsonErr(err)
	}

	notes := make([]scannedNoteDTO, 0)
	nfs := make([]string, 0)
	for _, rec := range outputs {
		note, ok, err := zw.OpenZKNote(rec)
		if err != nil {
			return jsonErr(err)
		}
		if ok {
			nfHex := note.Nullifier.Hex()
			notes = append(notes, scannedNoteDTO{
				BlockHeight: rec.BlockHeight,
				LeafIndex:   note.LeafIndex,
				Commitment:  note.Commitment,
				ValueAtomic: note.Value,
				ValueQTP:    monetary.FormatQTP(note.Value),
				BlindingHex: [2]string{
					fmt.Sprintf("%016x", uint64(note.Blinding[0])),
					fmt.Sprintf("%016x", uint64(note.Blinding[1])),
				},
				Memo:         string(note.Memo),
				NullifierHex: nfHex,
			})
			nfs = append(nfs, nfHex)
		}
	}
	return jsonOK(map[string]any{
		"scanned_outputs":      len(outputs),
		"notes":                notes,
		"candidate_nullifiers": nfs,
	})
}

type lightSpendReqDTO struct {
	LeafIndex   uint64                    `json:"leaf_index"`
	Commitment  stark.Digest              `json:"commitment"`
	ValueAtomic uint64                    `json:"value_atomic"`
	BlindingHex [2]string                 `json:"blinding_hex"`
	Path        *stark.PoseidonMerklePath `json:"path"`
}

type provePaymentReq struct {
	ChainID         string                  `json:"chain_id,omitempty"`
	SeedHex         string                  `json:"seed_hex"`
	Height          uint64                  `json:"height"`
	StateRoot       stark.Digest            `json:"state_root"`
	Outputs         []zkpool.ZKOutputRecord `json:"outputs,omitempty"`
	LightInputs     []lightSpendReqDTO      `json:"light_inputs,omitempty"`
	SpentNullifiers []stark.Digest          `json:"spent_nullifiers,omitempty"`
	ToAddress       string                  `json:"to_address"`
	AmountAtomic    uint64                  `json:"amount_atomic"`
	FeeAtomic       uint64                  `json:"fee_atomic"`
	Memo            string                  `json:"memo"`
}

func jsBuildAndProvePayment(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("request JSON required"))
	}
	var req provePaymentReq
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		return jsonErr(fmt.Errorf("parse prove request: %w", err))
	}
	zw, _, err := walletFromSeedHex(req.SeedHex)
	if err != nil {
		return jsonErr(err)
	}
	recipient, err := zkpool.ParseZKAddress(strings.TrimSpace(req.ToAddress))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid recipient address: %w", err))
	}

	var (
		tx           *zkpool.ZKTransaction
		receipt      *zkpool.PaymentProof
		verifiedRoot stark.Digest
	)
	t0 := time.Now()
	if len(req.LightInputs) > 0 {
		// Light-Client Path Mode: trustlessly verify fetched 32-level Poseidon Merkle paths
		// without downloading or rebuilding the entire shielded note tree in browser memory!
		inputs := make([]zkpool.LightSpendInput, len(req.LightInputs))
		for i, li := range req.LightInputs {
			b0, err := strconv.ParseUint(strings.TrimSpace(li.BlindingHex[0]), 16, 64)
			if err != nil {
				return jsonErr(fmt.Errorf("invalid blinding_hex[0]: %w", err))
			}
			b1, err := strconv.ParseUint(strings.TrimSpace(li.BlindingHex[1]), 16, 64)
			if err != nil {
				return jsonErr(fmt.Errorf("invalid blinding_hex[1]: %w", err))
			}
			inputs[i] = zkpool.LightSpendInput{
				Note: &zkpool.ZKNote{
					LeafIndex:  li.LeafIndex,
					Commitment: li.Commitment,
					Value:      li.ValueAtomic,
					Blinding:   [2]stark.Elem{stark.Elem(b0), stark.Elem(b1)},
				},
				Path: li.Path,
			}
		}
		tx, receipt, err = zw.CreateLightZKPaymentForChain(req.ChainID, inputs, req.StateRoot, recipient, req.AmountAtomic, req.FeeAtomic, []byte(req.Memo))
		if err != nil {
			return jsonErr(err)
		}
		verifiedRoot = req.LightInputs[0].Path.Root
	} else {
		// Full-tree verification fallback mode.
		snap := &zkpool.PoolSnapshot{
			Height:     req.Height,
			StateRoot:  req.StateRoot,
			Outputs:    req.Outputs,
			Nullifiers: req.SpentNullifiers,
		}
		localPool, err := zkpool.RestoreFromSnapshot(monetary.DevnetFullEconomicsPolicy(), nil, snap)
		if err != nil {
			return jsonErr(fmt.Errorf("local Poseidon Merkle root verification failed: %w", err))
		}
		if req.ChainID != "" {
			localPool.SetChainID(req.ChainID)
		}
		if _, err := zw.Scan(localPool); err != nil {
			return jsonErr(fmt.Errorf("scan shielded notes: %w", err))
		}
		tx, receipt, err = zw.CreateZKPaymentWithReceipt(localPool, recipient, req.AmountAtomic, req.FeeAtomic, []byte(req.Memo))
		if err != nil {
			return jsonErr(err)
		}
		verifiedRoot = localPool.Root()
	}
	proveMs := time.Since(t0).Milliseconds()

	txBytes, err := json.Marshal(tx)
	if err != nil {
		return jsonErr(err)
	}
	proofReceiptStr := ""
	if receipt != nil {
		proofReceiptStr, _ = receipt.Encode()
	}
	sh := tx.SigHash()
	return jsonOK(map[string]any{
		"tx_json":        string(txBytes),
		"sighash":        hex.EncodeToString(sh[:]),
		"proof_bytes":    len(tx.ProofBytes),
		"prove_ms":       proveMs,
		"fee_atomic":     tx.Fee,
		"amount_atomic":  req.AmountAtomic,
		"verified_root":  verifiedRoot.Hex(),
		"payment_proof":  proofReceiptStr,
		"soundness_bits": stark.SoundnessBits(),
	})
}

func jsExportViewingKey(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("seedHex argument required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	vk := zkpool.NewZKWallet(id).ExportViewingKey()
	return jsonOK(map[string]any{
		"viewing_key": vk.Encode(),
		"owner_pk":    vk.OwnerPK.Hex(),
	})
}

func jsAuditWithViewingKey(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("viewingKey and outputsJSON arguments required"))
	}
	vk, err := zkpool.ParseViewingKey(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	outputs, err := parseFlexibleOutputs(args[1].String())
	if err != nil {
		return jsonErr(err)
	}
	notes, total, err := vk.AuditOutputs(outputs)
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{
		"scanned_outputs": len(outputs),
		"owner_pk":        vk.OwnerPK.Hex(),
		"total_atomic":    total,
		"total_qtp":       monetary.FormatQTP(total),
		"notes":           notes,
	})
}

func jsVerifyPaymentProof(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("paymentProof string required"))
	}
	pp, err := zkpool.ParsePaymentProof(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	var expectedAddr *zkpool.ZKAddress
	if len(args) >= 2 && strings.TrimSpace(args[1].String()) != "" {
		expectedAddr, err = zkpool.ParseZKAddress(args[1].String())
		if err != nil {
			return jsonErr(err)
		}
	}
	if err := zkpool.VerifyPaymentProof(pp, nil, expectedAddr); err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{
		"valid":              true,
		"commitment":         pp.Commitment.Hex(),
		"recipient_owner_pk": pp.RecipientOwnerPK.Hex(),
		"value_atomic":       pp.Value,
		"value_qtp":          monetary.FormatQTP(pp.Value),
		"memo":               pp.Memo,
	})
}

func jsFormatPaymentURI(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("address argument required"))
	}
	var amountAtoms uint64
	if len(args) >= 2 && strings.TrimSpace(args[1].String()) != "" {
		v, err := strconv.ParseUint(strings.TrimSpace(args[1].String()), 10, 64)
		if err != nil {
			return jsonErr(fmt.Errorf("invalid amount_atomic: %w", err))
		}
		amountAtoms = v
	}
	memo := ""
	if len(args) >= 3 {
		memo = args[2].String()
	}
	uri, err := zkpool.FormatPaymentURI(args[0].String(), amountAtoms, memo)
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{"uri": uri})
}

func jsParsePaymentURI(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("uri argument required"))
	}
	parsed, err := zkpool.ParsePaymentURI(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{
		"address":      parsed.Address,
		"amount_qtp":   parsed.AmountQTP,
		"amount_atoms": parsed.AmountAtoms,
		"memo":         parsed.Memo,
	})
}

func jsSignCreateVault(_ js.Value, args []js.Value) any {
	if len(args) < 6 {
		return jsonErr(errors.New("seedHex, label, guardiansJSON, threshold, delayBlocks, nonce required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	var guardHex []string
	if err := json.Unmarshal([]byte(args[2].String()), &guardHex); err != nil {
		return jsonErr(fmt.Errorf("parse guardians JSON: %w", err))
	}
	guardians := make([]pqcrypto.Hash, 0, len(guardHex))
	for _, gh := range guardHex {
		h, err := pqcrypto.ParseHash(strings.TrimSpace(gh))
		if err != nil {
			return jsonErr(fmt.Errorf("invalid guardian Spend PK hash %q: %w", gh, err))
		}
		guardians = append(guardians, h)
	}
	ownerAddr := zkpool.NewZKWallet(id).Address().Encode()
	req, err := vault.SignCreateVault(id, args[1].String(), ownerAddr, guardians, args[3].Int(), uint64(args[4].Int()), uint64(args[5].Int()))
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignApproveVaultRecovery(_ js.Value, args []js.Value) any {
	if len(args) < 4 {
		return jsonErr(errors.New("seedHex, vaultIDHex, newOwnerPKHashHex, newOwnerAddr required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	vaultID, err := pqcrypto.ParseHash(strings.TrimSpace(args[1].String()))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid vault_id: %w", err))
	}
	newOwnerPK, err := pqcrypto.ParseHash(strings.TrimSpace(args[2].String()))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid new_owner_pk_hash: %w", err))
	}
	req, err := vault.SignApproveRecovery(id, vaultID, newOwnerPK, args[3].String())
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignCancelVaultRecovery(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, vaultIDHex, initiatedHeight required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	vaultID, err := pqcrypto.ParseHash(strings.TrimSpace(args[1].String()))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid vault_id: %w", err))
	}
	req, err := vault.SignCancelRecovery(id, vaultID, uint64(args[2].Int()))
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func parseJSUint64(v js.Value) (uint64, error) {
	switch v.Type() {
	case js.TypeString:
		s := strings.TrimSpace(v.String())
		if s == "" {
			return 0, errors.New("empty uint64 string")
		}
		return strconv.ParseUint(s, 10, 64)
	case js.TypeNumber:
		f := v.Float()
		if f < 0 {
			return 0, errors.New("negative uint64 value")
		}
		return uint64(f), nil
	default:
		return 0, fmt.Errorf("expected uint64 string or number, got %s", v.Type().String())
	}
}

func jsSignRegisterValidator(_ js.Value, args []js.Value) any {
	if len(args) < 5 {
		return jsonErr(errors.New("seedHex, moniker, p2pAddr, rewardAddr, stakeAtomic required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	stakeAtomic, err := parseJSUint64(args[4])
	if err != nil {
		return jsonErr(fmt.Errorf("invalid stakeAtomic: %w", err))
	}
	req, err := staking.SignRegister(id, args[1].String(), args[2].String(), args[3].String(), stakeAtomic)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsGenerateSwapSecret(_ js.Value, _ []js.Value) any {
	preimage, hashLock, err := swap.GenerateSecret()
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{
		"preimage_hex":  "0x" + hex.EncodeToString(preimage[:]),
		"hash_lock_hex": "0x" + hashLock.Hex(),
		"hash_lock_raw": hashLock.Hex(),
	})
}

func jsSignCreateSwap(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and swapParamsJSON required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	var params struct {
		Direction        string `json:"direction"`
		RecipientPKHash  string `json:"recipient_pk_hash"`
		RecipientAddress string `json:"recipient_address"`
		QTPAmountAtomic  uint64 `json:"qtp_amount_atomic"`
		HashLockHex      string `json:"hash_lock_hex"`
		XMRRefundPubHex  string `json:"xmr_refund_pub_hex"`
		EVMChain         string `json:"evm_chain"`
		EVMToken         string `json:"evm_token"`
		EVMAmount        string `json:"evm_amount"`
		EVMTokenContract string `json:"evm_token_contract"`
		EVMHTLCContract  string `json:"evm_htlc_contract"`
		EVMMode          string `json:"evm_mode"`
		EVMSwapID        string `json:"evm_swap_id"`
		RefundBlocks     uint64 `json:"refund_blocks"`
		PunishBlocks     uint64 `json:"punish_blocks"`
		Nonce            uint64 `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(args[1].String()), &params); err != nil {
		return jsonErr(fmt.Errorf("parse swap params JSON: %w", err))
	}
	rcptPK, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(params.RecipientPKHash), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid recipient_pk_hash: %w", err))
	}
	hashLock, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(params.HashLockHex), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid hash_lock_hex: %w", err))
	}
	var xmrRefPub pqcrypto.Hash
	if s := strings.TrimPrefix(strings.TrimSpace(params.XMRRefundPubHex), "0x"); s != "" {
		xmrRefPub, err = pqcrypto.ParseHash(s)
		if err != nil {
			return jsonErr(fmt.Errorf("invalid xmr_refund_pub_hex: %w", err))
		}
	}
	req, err := swap.SignCreateSwap(id, &swap.CreateSwapRequest{
		Direction:        params.Direction,
		RecipientPKHash:  rcptPK,
		RecipientAddress: params.RecipientAddress,
		QTPAmountAtomic:  params.QTPAmountAtomic,
		HashLock:         hashLock,
		XMRRefundPub:     xmrRefPub,
		EVMChain:         params.EVMChain,
		EVMToken:         params.EVMToken,
		EVMAmount:        params.EVMAmount,
		EVMTokenContract: params.EVMTokenContract,
		EVMHTLCContract:  params.EVMHTLCContract,
		EVMMode:          params.EVMMode,
		EVMSwapID:        params.EVMSwapID,
		RefundBlocks:     params.RefundBlocks,
		PunishBlocks:     params.PunishBlocks,
		Nonce:            params.Nonce,
	})
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignClaimSwap(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, swapIDHex, preimageHex required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	swapID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid swap_id: %w", err))
	}
	preHex := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(args[2].String())), "0x")
	preBytes, err := hex.DecodeString(preHex)
	if err != nil || len(preBytes) != 32 {
		return jsonErr(errors.New("preimage must be 64 hex characters (32 bytes)"))
	}
	req, err := swap.SignClaimSwap(id, swapID, preBytes)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignRefundSwap(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, swapIDHex, refundHeight[, refundSecretHex] required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	swapID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid swap_id: %w", err))
	}
	var secBytes []byte
	if len(args) >= 4 {
		s := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(args[3].String())), "0x")
		if s != "" {
			secBytes, err = hex.DecodeString(s)
			if err != nil || len(secBytes) != 32 {
				return jsonErr(errors.New("refundSecretHex must be 64 hex chars (32 bytes)"))
			}
		}
	}
	req, err := swap.SignRefundSwapWithSecret(id, swapID, uint64(args[2].Int()), secBytes)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignPunishSwap(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, swapIDHex, punishHeight required"))
	}
	seed, err := parseSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		return jsonErr(err)
	}
	swapID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid swap_id: %w", err))
	}
	req, err := swap.SignPunishSwap(id, swapID, uint64(args[2].Int()))
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsonOKStruct(v any) string {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return jsonOK(m)
}

func jsGenerateXMRKeyShare(_ js.Value, _ []js.Value) any {
	share, err := swap.GenerateXMRKeyShare()
	if err != nil {
		return jsonErr(err)
	}
	return jsonOKStruct(share)
}

func jsBuildSharedXMRAddress(_ js.Value, args []js.Value) any {
	if len(args) < 4 {
		return jsonErr(errors.New("pubSpendA, pubSpendB, privViewA, privViewB required"))
	}
	addr, err := swap.BuildSharedXMRAddress(args[0].String(), args[1].String(), args[2].String(), args[3].String())
	if err != nil {
		return jsonErr(err)
	}
	return jsonOKStruct(addr)
}

func jsCombineXMRSwapKeys(_ js.Value, args []js.Value) any {
	if len(args) < 4 {
		return jsonErr(errors.New("privSpendA, privSpendB, privViewA, privViewB required"))
	}
	w, err := swap.CombineXMRSwapKeys(args[0].String(), args[1].String(), args[2].String(), args[3].String())
	if err != nil {
		return jsonErr(err)
	}
	return jsonOKStruct(w)
}

func jsBuildZECHTLCScript(_ js.Value, args []js.Value) any {
	if len(args) < 4 {
		return jsonErr(errors.New("hashLockHex, recipientPubHex, refundPubHex, locktime required"))
	}
	hl, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[0].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid hashLock: %w", err))
	}
	res, err := swap.BuildZECHTLCScript(hl, args[1].String(), args[2].String(), uint32(args[3].Int()))
	if err != nil {
		return jsonErr(err)
	}
	return jsonOKStruct(res)
}

func jsSignDelegate(_ js.Value, args []js.Value) any {
	if len(args) < 5 {
		return jsonErr(errors.New("seedHex, validatorIDHex, rewardAddr, amountAtomicStr, nonce required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	valID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid validator_id: %w", err))
	}
	amtAtomic, err := strconv.ParseUint(strings.TrimSpace(args[3].String()), 10, 64)
	if err != nil || amtAtomic == 0 {
		return jsonErr(errors.New("invalid amount_atomic"))
	}
	req, err := staking.SignDelegate(id, valID, args[2].String(), amtAtomic, uint64(args[4].Int()))
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignUndelegate(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, validatorIDHex, height required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	valID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid validator_id: %w", err))
	}
	req, err := staking.SignUndelegate(id, valID, uint64(args[2].Int()))
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignClaimRewards(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, validatorIDHex, nonce required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	valID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid validator_id: %w", err))
	}
	req, err := staking.SignClaimRewards(id, valID, uint64(args[2].Int()))
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignPostOffer(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and offerParamsJSON required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	var req swap.PostOfferRequest
	if err := json.Unmarshal([]byte(args[1].String()), &req); err != nil {
		return jsonErr(fmt.Errorf("parse offer params JSON: %w", err))
	}
	if strings.TrimSpace(req.MakerAddress) == "" {
		req.MakerAddress = zkpool.NewZKWallet(id).Address().Encode()
	}
	signed, err := swap.SignPostOffer(id, &req)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(signed)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignTakeOffer(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and takeParamsJSON required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	var params struct {
		OfferIDHex            string `json:"offer_id"`
		TakerAddress          string `json:"taker_address"`
		TakerCounterpartyAddr string `json:"taker_counterparty_addr"`
		QTPAmountAtomic       uint64 `json:"qtp_amount_atomic"`
		HashLockHex           string `json:"hash_lock_hex"`
		XMRRefundPubHex       string `json:"xmr_refund_pub_hex"`
		Nonce                 uint64 `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(args[1].String()), &params); err != nil {
		return jsonErr(fmt.Errorf("parse take params JSON: %w", err))
	}
	offerID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(params.OfferIDHex), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid offer_id: %w", err))
	}
	hl, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(params.HashLockHex), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid hash_lock_hex: %w", err))
	}
	var xmrRef pqcrypto.Hash
	if s := strings.TrimPrefix(strings.TrimSpace(params.XMRRefundPubHex), "0x"); s != "" {
		xmrRef, err = pqcrypto.ParseHash(s)
		if err != nil {
			return jsonErr(fmt.Errorf("invalid xmr_refund_pub_hex: %w", err))
		}
	}
	takerAddr := strings.TrimSpace(params.TakerAddress)
	if takerAddr == "" {
		takerAddr = zkpool.NewZKWallet(id).Address().Encode()
	}
	signed, err := swap.SignTakeOffer(id, &swap.TakeOfferRequest{
		OfferID:               offerID,
		TakerAddress:          takerAddr,
		TakerCounterpartyAddr: params.TakerCounterpartyAddr,
		QTPAmountAtomic:       params.QTPAmountAtomic,
		HashLock:              hl,
		XMRRefundPub:          xmrRef,
		Nonce:                 params.Nonce,
	})
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(signed)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignCancelOffer(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and offerIDHex required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	offerID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid offer_id: %w", err))
	}
	signed, err := swap.SignCancelOffer(id, offerID)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(signed)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsComputeShortPointer(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("address argument required"))
	}
	ptr, err := directory.ComputePointer(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{"pointer": ptr})
}

func jsVerifyShortPointer(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("pointer and address arguments required"))
	}
	ptr := strings.TrimSpace(args[0].String())
	addr := strings.TrimSpace(args[1].String())
	if err := directory.VerifyPointer(ptr, addr); err != nil {
		return jsonOK(map[string]any{"valid": false, "reason": err.Error()})
	}
	return jsonOK(map[string]any{"valid": true, "pointer": strings.ToLower(ptr)})
}

func jsSignDirectoryRegister(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("seedHex argument required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	handle := ""
	if len(args) >= 2 {
		handle = args[1].String()
	}
	label := ""
	if len(args) >= 3 {
		label = args[2].String()
	}
	addr := zkpool.NewZKWallet(id).Address().Encode()
	req, err := directory.SignRegisterRequest(id, addr, handle, label)
	if err != nil {
		return jsonErr(err)
	}
	ptr, err := directory.ComputePointer(addr)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(req)
	return jsonOK(map[string]any{
		"request_json": string(b),
		"pointer":      ptr,
		"handle":       req.Handle,
		"label":        req.Label,
	})
}

func jsSignDomainRecord(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and identifier required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	identifier := args[1].String()
	label := ""
	if len(args) >= 3 {
		label = args[2].String()
	}
	var expiresUnix int64
	if len(args) >= 4 {
		expiresUnix = int64(args[3].Int())
	}
	addr := zkpool.NewZKWallet(id).Address().Encode()
	rec, err := directory.SignDomainRecord(id, addr, identifier, label, expiresUnix)
	if err != nil {
		return jsonErr(err)
	}
	raw, _ := json.Marshal(rec)
	return jsonOK(map[string]any{
		"record_json": string(raw),
		"identifier":  rec.Identifier,
		"pointer":     rec.Pointer,
	})
}

func jsVerifyDomainRecord(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("recordJSON and expectedIdentifier required"))
	}
	var rec directory.DomainRecord
	if err := json.Unmarshal([]byte(args[0].String()), &rec); err != nil {
		return jsonOK(map[string]any{"valid": false, "reason": err.Error()})
	}
	if err := directory.VerifyDomainRecord(&rec, args[1].String(), time.Now()); err != nil {
		return jsonOK(map[string]any{"valid": false, "reason": err.Error()})
	}
	return jsonOK(map[string]any{
		"valid":      true,
		"identifier": rec.Identifier,
		"address":    rec.Address,
		"pointer":    rec.Pointer,
		"label":      rec.Label,
	})
}

func jsEncodeInvoice(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("invoice JSON argument required"))
	}
	var inv directory.Invoice
	if err := json.Unmarshal([]byte(args[0].String()), &inv); err != nil {
		return jsonErr(fmt.Errorf("parse invoice JSON: %w", err))
	}
	if inv.Version == 0 {
		inv.Version = 1
	}
	if strings.TrimSpace(inv.ID) == "" {
		inv.ID = directory.GenerateInvoiceID()
	}
	code, err := inv.Encode()
	if err != nil {
		return jsonErr(err)
	}
	perPerson := inv.PerPersonAtomic()
	return jsonOK(map[string]any{
		"invoice_code":      code,
		"id":                inv.ID,
		"to":                inv.To,
		"amount_atomic":     inv.AmountAtomic,
		"per_person_atomic": perPerson,
		"per_person_qtp":    monetary.FormatQTP(perPerson),
		"split_ways":        inv.SplitWays,
	})
}

func jsParseInvoice(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("invoice string required"))
	}
	inv, err := directory.ParseInvoice(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	perPerson := inv.PerPersonAtomic()
	return jsonOK(map[string]any{
		"invoice":           inv,
		"per_person_atomic": perPerson,
		"per_person_qtp":    monetary.FormatQTP(perPerson),
		"expired":           inv.IsExpired(time.Now()),
	})
}

func jsFormatRefundMemo(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("baseMemo and refundPointer required"))
	}
	memo, err := directory.FormatRefundMemo(args[0].String(), args[1].String())
	if err != nil {
		return jsonErr(err)
	}
	return jsonOK(map[string]any{
		"memo":     memo,
		"byte_len": len(memo),
	})
}

func jsExtractRefundPointer(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsonErr(errors.New("memo argument required"))
	}
	memo := args[0].String()
	ptr, ok := directory.ExtractRefundPointer(memo)
	clean := memo
	if ok {
		if idx := strings.LastIndex(memo, directory.RefundMemoTag); idx >= 0 {
			clean = strings.TrimSpace(memo[:idx])
		}
	}
	return jsonOK(map[string]any{
		"has_refund":     ok,
		"refund_pointer": ptr,
		"clean_memo":     clean,
	})
}

func jsSignCreateSubscription(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and paramsJSON required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	var params struct {
		MerchantPKHashHex   string `json:"merchant_pk_hash"`
		MerchantAddress     string `json:"merchant_address"`
		MerchantLabel       string `json:"merchant_label"`
		PlanName            string `json:"plan_name"`
		Denom               string `json:"denom"`
		AmountMicroUSD      uint64 `json:"amount_micro_usd"`
		MaxQTPPerPullAtomic uint64 `json:"max_qtp_per_pull_atomic"`
		PeriodBlocks        uint64 `json:"period_blocks"`
		GracePeriodBlocks   uint64 `json:"grace_period_blocks"`
		FundingMode         string `json:"funding_mode"`
		SettlementAsset     string `json:"settlement_asset"`
		InitialDeposit      uint64 `json:"initial_deposit"`
		Nonce               uint64 `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(args[1].String()), &params); err != nil {
		return jsonErr(fmt.Errorf("parse subscription params JSON: %w", err))
	}
	merchPK, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(params.MerchantPKHashHex), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid merchant_pk_hash: %w", err))
	}
	if params.Nonce == 0 {
		params.Nonce = uint64(time.Now().UnixNano())
	}
	signed, err := subscription.SignCreate(id, &subscription.CreateRequest{
		MerchantPKHash:      merchPK,
		MerchantAddress:     params.MerchantAddress,
		MerchantLabel:       params.MerchantLabel,
		PlanName:            params.PlanName,
		Denom:               params.Denom,
		AmountMicroUSD:      params.AmountMicroUSD,
		MaxQTPPerPullAtomic: params.MaxQTPPerPullAtomic,
		PeriodBlocks:        params.PeriodBlocks,
		GracePeriodBlocks:   params.GracePeriodBlocks,
		FundingMode:         params.FundingMode,
		SettlementAsset:     params.SettlementAsset,
		InitialDeposit:      params.InitialDeposit,
		Nonce:               params.Nonce,
	})
	if err != nil {
		return jsonErr(err)
	}
	subID := subscription.ComputeSubscriptionID(id.SpendPKHash, merchPK, signed.Nonce)
	b, _ := json.Marshal(signed)
	return jsonOK(map[string]any{
		"request_json":    string(b),
		"subscription_id": subID.Hex(),
	})
}

func jsSignPullSubscription(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonErr(errors.New("seedHex, subIDHex, cycleNumber required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	subID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid subscription_id: %w", err))
	}
	cycle := uint64(args[2].Float())
	signed, err := subscription.SignPull(id, subID, cycle)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(signed)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignTopUpSubscription(_ js.Value, args []js.Value) any {
	if len(args) < 5 {
		return jsonErr(errors.New("seedHex, subIDHex, addAtomic, fromYield, nonce required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	subID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid subscription_id: %w", err))
	}
	addAtomic, err := parseJSUint64(args[2])
	if err != nil {
		return jsonErr(fmt.Errorf("invalid addAtomic: %w", err))
	}
	fromYield := args[3].Bool()
	nonce, err := parseJSUint64(args[4])
	if err != nil {
		return jsonErr(fmt.Errorf("invalid nonce: %w", err))
	}
	if nonce == 0 {
		nonce = uint64(time.Now().UnixNano())
	}
	signed, err := subscription.SignTopUp(id, subID, addAtomic, fromYield, nonce)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(signed)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func jsSignCancelSubscription(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsonErr(errors.New("seedHex and subIDHex required"))
	}
	id, err := deriveFromSeedHex(args[0].String())
	if err != nil {
		return jsonErr(err)
	}
	subID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(args[1].String()), "0x"))
	if err != nil {
		return jsonErr(fmt.Errorf("invalid subscription_id: %w", err))
	}
	signed, err := subscription.SignCancel(id, subID)
	if err != nil {
		return jsonErr(err)
	}
	b, _ := json.Marshal(signed)
	return jsonOK(map[string]any{"request_json": string(b)})
}

func main() {
	api := js.Global().Get("Object").New()
	api.Set("version", "0.18.1-pq-128bit-subscriptions")
	api.Set("zeroizeMemory", js.FuncOf(jsZeroizeMemory))
	api.Set("generateWallet", js.FuncOf(jsGenerateWallet))
	api.Set("importSeed", js.FuncOf(jsImportSeed))
	api.Set("importMnemonic", js.FuncOf(jsImportMnemonic))
	api.Set("splitShamir", js.FuncOf(jsSplitShamir))
	api.Set("parseShareInfo", js.FuncOf(jsParseShareInfo))
	api.Set("combineShamir", js.FuncOf(jsCombineShamir))
	api.Set("validateAddress", js.FuncOf(jsValidateAddress))
	api.Set("computeShortPointer", js.FuncOf(jsComputeShortPointer))
	api.Set("verifyShortPointer", js.FuncOf(jsVerifyShortPointer))
	api.Set("signDirectoryRegister", js.FuncOf(jsSignDirectoryRegister))
	api.Set("signDomainRecord", js.FuncOf(jsSignDomainRecord))
	api.Set("verifyDomainRecord", js.FuncOf(jsVerifyDomainRecord))
	api.Set("encodeInvoice", js.FuncOf(jsEncodeInvoice))
	api.Set("parseInvoice", js.FuncOf(jsParseInvoice))
	api.Set("formatRefundMemo", js.FuncOf(jsFormatRefundMemo))
	api.Set("extractRefundPointer", js.FuncOf(jsExtractRefundPointer))
	api.Set("scanOutputs", js.FuncOf(jsScanOutputs))
	api.Set("buildAndProvePayment", js.FuncOf(jsBuildAndProvePayment))
	api.Set("exportViewingKey", js.FuncOf(jsExportViewingKey))
	api.Set("auditWithViewingKey", js.FuncOf(jsAuditWithViewingKey))
	api.Set("verifyPaymentProof", js.FuncOf(jsVerifyPaymentProof))
	api.Set("formatPaymentURI", js.FuncOf(jsFormatPaymentURI))
	api.Set("parsePaymentURI", js.FuncOf(jsParsePaymentURI))
	api.Set("signCreateVault", js.FuncOf(jsSignCreateVault))
	api.Set("signApproveVaultRecovery", js.FuncOf(jsSignApproveVaultRecovery))
	api.Set("signCancelVaultRecovery", js.FuncOf(jsSignCancelVaultRecovery))
	api.Set("signRegisterValidator", js.FuncOf(jsSignRegisterValidator))
	api.Set("signDelegate", js.FuncOf(jsSignDelegate))
	api.Set("signUndelegate", js.FuncOf(jsSignUndelegate))
	api.Set("signClaimRewards", js.FuncOf(jsSignClaimRewards))
	api.Set("generateSwapSecret", js.FuncOf(jsGenerateSwapSecret))
	api.Set("signCreateSwap", js.FuncOf(jsSignCreateSwap))
	api.Set("signClaimSwap", js.FuncOf(jsSignClaimSwap))
	api.Set("signRefundSwap", js.FuncOf(jsSignRefundSwap))
	api.Set("signPunishSwap", js.FuncOf(jsSignPunishSwap))
	api.Set("signPostOffer", js.FuncOf(jsSignPostOffer))
	api.Set("signTakeOffer", js.FuncOf(jsSignTakeOffer))
	api.Set("signCancelOffer", js.FuncOf(jsSignCancelOffer))
	api.Set("signCreateSubscription", js.FuncOf(jsSignCreateSubscription))
	api.Set("signPullSubscription", js.FuncOf(jsSignPullSubscription))
	api.Set("signTopUpSubscription", js.FuncOf(jsSignTopUpSubscription))
	api.Set("signCancelSubscription", js.FuncOf(jsSignCancelSubscription))
	api.Set("generateXMRKeyShare", js.FuncOf(jsGenerateXMRKeyShare))
	api.Set("buildSharedXMRAddress", js.FuncOf(jsBuildSharedXMRAddress))
	api.Set("combineXMRSwapKeys", js.FuncOf(jsCombineXMRSwapKeys))
	api.Set("buildZECHTLCScript", js.FuncOf(jsBuildZECHTLCScript))

	js.Global().Set("QuantaPayWASM", api)

	// Notify browser page if it registered a ready callback.
	cb := js.Global().Get("__onQuantaPayWASMReady")
	if cb.Type() == js.TypeFunction {
		cb.Invoke(api)
	}

	// Keep the Go-WASM runtime alive for the lifetime of the browser tab.
	select {}
}
