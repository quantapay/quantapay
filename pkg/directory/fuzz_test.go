package directory

import "testing"

func FuzzParseInvoicePointerAndRefundMemo(f *testing.F) {
	f.Add("qtpinv1invalid", "qtp1s0000", "coffee |r:qtp1s0000")
	f.Add("https://wallet.quantapay.org/#invoice=qtpinv1abc.00000000", "@alice", "hello")
	f.Add("", "", "")

	f.Fuzz(func(t *testing.T, rawInv, rawPtr, rawMemo string) {
		_, _ = ParseInvoice(rawInv)
		_, _, _, _ = ParseDomainAddress(rawInv)
		_, _ = ParseDNSTXT(rawMemo)
		_ = VerifyPointer(rawPtr, rawInv)
		_, _ = ComputePointer(rawPtr)
		_, _ = FormatRefundMemo(rawMemo, rawPtr)
		_, _ = ExtractRefundPointer(rawMemo)
		if len(rawMemo) > 0 && len(rawMemo) <= 256 {
			_, _ = EncodeQR(rawMemo)
		}
	})
}
