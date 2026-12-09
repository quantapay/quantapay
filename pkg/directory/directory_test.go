package directory

import (
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestShortPointerCryptographicVerificationAndHandleOwnership(t *testing.T) {
	aliceID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen alice: %v", err)
	}
	bobID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen bob: %v", err)
	}
	aliceAddr := zkpool.NewZKWallet(aliceID).Address().Encode()
	bobAddr := zkpool.NewZKWallet(bobID).Address().Encode()

	ptr, err := ComputePointer(aliceAddr)
	if err != nil {
		t.Fatalf("ComputePointer: %v", err)
	}
	if len(ptr) != ShortPointerLen || !IsShortPointer(ptr) {
		t.Fatalf("unexpected short pointer len=%d (%s)", len(ptr), ptr)
	}
	if err := VerifyPointer(ptr, aliceAddr); err != nil {
		t.Fatalf("VerifyPointer valid failed: %v", err)
	}
	// Hostile RPC trying to substitute Bob's address for Alice's qtp1s... MUST FAIL!
	if err := VerifyPointer(ptr, bobAddr); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifyPointer accepted substituted address!")
	}

	reg := New()
	reqAlice, err := SignRegisterRequest(aliceID, aliceAddr, "@Tokyo-Coffee", "Tokyo Pour-Over")
	if err != nil {
		t.Fatalf("SignRegisterRequest alice: %v", err)
	}
	rec, err := reg.ApplyRegister(reqAlice, 100)
	if err != nil {
		t.Fatalf("ApplyRegister alice: %v", err)
	}
	if rec.Pointer != ptr || rec.Handle != "tokyo-coffee" {
		t.Fatalf("unexpected record: %+v", rec)
	}

	// Resolve by both qtp1s... and @handle (case-insensitive)!
	r1, ok := reg.Resolve(ptr)
	if !ok || r1.Address != aliceAddr {
		t.Fatalf("resolve by pointer failed")
	}
	r2, ok := reg.Resolve("@TOKYO-COFFEE")
	if !ok || r2.Address != aliceAddr || r2.Pointer != ptr {
		t.Fatalf("resolve by @handle failed")
	}

	// Security: Bob MUST NOT be able to hijack @tokyo-coffee!
	reqHijack, err := SignRegisterRequest(bobID, bobAddr, "tokyo-coffee", "Fake Shop")
	if err != nil {
		t.Fatalf("SignRegisterRequest hijack: %v", err)
	}
	if _, err := reg.ApplyRegister(reqHijack, 101); err == nil {
		t.Fatalf("SECURITY FAILURE: Bob hijacked Alice's @handle!")
	}

	// Security: tampered signature MUST fail!
	reqTampered := *reqAlice
	reqTampered.Label = "Tampered"
	if _, err := reg.ApplyRegister(&reqTampered, 102); err == nil {
		t.Fatalf("SECURITY FAILURE: accepted tampered ML-DSA-87 directory signature!")
	}

	// Snapshot & Restore roundtrip.
	restored := Restore(reg.Snapshot())
	r3, ok := restored.Resolve("@tokyo-coffee")
	if !ok || r3.Address != aliceAddr || r3.Pointer != ptr {
		t.Fatalf("restored directory lookup failed")
	}
}

func TestInvoiceEncodeParseSplitBillAndRefundMemo(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	addr := zkpool.NewZKWallet(id).Address().Encode()
	ptr, err := ComputePointer(addr)
	if err != nil {
		t.Fatalf("ComputePointer: %v", err)
	}

	inv := &Invoice{
		Version:      1,
		ID:           "INV-CAFE01",
		To:           ptr,
		Title:        "Specialty Pour-Over + Croissant",
		Description:  "Table 4 Dinner Split",
		Merchant:     "QuantaPay Coffee",
		AmountAtomic: 1_000_000_000, // 10 QTP
		FiatCurrency: "USD",
		FiatAmount:   "12.50",
		SplitWays:    3,
		ExpiresUnix:  time.Now().Add(30 * time.Minute).Unix(),
		WebhookURL:   "https://shop.example/webhook",
	}
	encoded, err := inv.Encode()
	if err != nil {
		t.Fatalf("Encode invoice: %v", err)
	}
	parsed, err := ParseInvoice("https://wallet.quantapay.org/#invoice=" + encoded)
	if err != nil {
		t.Fatalf("ParseInvoice: %v", err)
	}
	if parsed.ID != inv.ID || parsed.To != ptr || parsed.Title != inv.Title || parsed.SplitWays != 3 {
		t.Fatalf("parsed invoice mismatch: %+v", parsed)
	}
	// 10 QTP / 3 = ceil(1_000_000_000 / 3) = 333_333_334 atomic units.
	if got := parsed.PerPersonAtomic(); got != 333_333_334 {
		t.Fatalf("PerPersonAtomic = %d, want 333333334", got)
	}
	if parsed.IsExpired(time.Now()) {
		t.Fatalf("invoice should not be expired")
	}
	if !parsed.IsExpired(time.Now().Add(time.Hour)) {
		t.Fatalf("invoice should be expired after 1 hour")
	}

	// Tampered invoice checksum MUST fail!
	tampered := encoded[:len(encoded)-1] + "0"
	if tampered == encoded {
		tampered = encoded[:len(encoded)-1] + "1"
	}
	if _, err := ParseInvoice(tampered); err == nil {
		t.Fatalf("expected checksum failure on tampered invoice")
	}

	// Zero-leak encrypted refund memo fits inside 128-byte ML-KEM-1024 memo!
	memo, err := FormatRefundMemo("INV-CAFE01 Specialty Pour-Over Coffee Order", ptr)
	if err != nil {
		t.Fatalf("FormatRefundMemo: %v", err)
	}
	if len(memo) > pqcrypto.MaxMemoSize {
		t.Fatalf("refund memo length %d exceeds MaxMemoSize %d", len(memo), pqcrypto.MaxMemoSize)
	}
	extracted, ok := ExtractRefundPointer(memo)
	if !ok || extracted != ptr {
		t.Fatalf("ExtractRefundPointer got (%q, %v), want %q", extracted, ok, ptr)
	}
}
