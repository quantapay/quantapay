package zkpool

import "testing"

func FuzzParseDisclosureAndAddresses(f *testing.F) {
	f.Add("qtpzk1invalid", "qtpvk1invalid", "qtppayproof1invalid", "quantapay:qtp1s00?amount=1", "100:aaaa")
	f.Add("", "", "", "", "")

	f.Fuzz(func(t *testing.T, addr, vk, proof, uri, ws string) {
		_, _ = ParseZKAddress(addr)
		_, _ = ParseViewingKey(vk)
		_, _ = ParsePaymentProof(proof)
		_, _ = ParsePaymentURI(uri)
		_, _ = ParseWeakSubjectivityCheckpoints(ws)
	})
}
