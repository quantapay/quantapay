package zkpool

import (
	"encoding/json"
	"testing"

	"pqpay/pkg/pqcrypto"
)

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

func FuzzVerifyZKQuorumCertStrict(f *testing.F) {
	f.Add([]byte(`{"height":1,"round":0,"phase":2,"votes":[null]}`), uint64(100), uint64(100), true)
	f.Add([]byte(`{"height":1,"round":0,"phase":99,"votes":[]}`), uint64(100), uint64(100), false)
	f.Add([]byte(`{"height":1,"round":0,"phase":1,"votes":[{"height":1,"round":0,"phase":1}]}`), ^uint64(0), uint64(1), true)
	f.Add([]byte(`{}`), uint64(0), uint64(0), false)

	f.Fuzz(func(t *testing.T, qcJSON []byte, w1, w2 uint64, strict bool) {
		if len(qcJSON) > 64<<10 {
			return
		}
		var qc ZKQuorumCert
		_ = json.Unmarshal(qcJSON, &qc)
		_ = qc.QCDigest()

		var id1, id2 pqcrypto.Hash
		id1[0] = 0x01
		id2[0] = 0x02
		weights := map[pqcrypto.Hash]uint64{
			id1: w1,
			id2: w2,
		}
		err := VerifyZKQuorumCertStrict(&qc, weights, strict)
		if qc.Phase != VotePhasePrevote && qc.Phase != VotePhaseCommit && err == nil {
			t.Fatalf("expected error for invalid QC phase %d", qc.Phase)
		}
		if w1+w2 < w1 && err == nil {
			t.Fatal("expected error for overflowing active validator weights")
		}

		// Explicit duplicate VoterID check (when first vote matches phase/height/round/digest and has non-nil Sig).
		var vSig pqcrypto.SignatureEnvelope
		v1 := &ZKVote{
			Height:      1,
			Round:       0,
			Phase:       VotePhaseCommit,
			BlockDigest: id1,
			VoterID:     id1,
			Sig:         &vSig,
		}
		dupQC := &ZKQuorumCert{
			Height:      1,
			Round:       0,
			Phase:       VotePhaseCommit,
			BlockDigest: id1,
			Votes:       []*ZKVote{v1, v1},
		}
		if dupErr := VerifyZKQuorumCertStrict(dupQC, map[pqcrypto.Hash]uint64{id1: 100}, strict); dupErr == nil {
			t.Fatal("expected error for duplicate VoterID in QC")
		}
	})
}

func FuzzStateOpValidateBasic(f *testing.F) {
	f.Add(uint8(0), []byte{})
	f.Add(uint8(StateOpStakeRegister), []byte{0x01})
	f.Add(uint8(StateOpStakeSlashEquivocation), []byte(`{"x":1}`))
	f.Add(uint8(255), []byte("bad"))

	f.Fuzz(func(t *testing.T, kind uint8, payload []byte) {
		if len(payload) > 64<<10 {
			return
		}
		op := StateOp{Kind: StateOpKind(kind), Payload: payload}
		_ = op.OpID()
		err := op.ValidateBasic()
		invalidKind := kind < uint8(StateOpStakeRegister) || kind > uint8(StateOpStakeSlashEquivocation)
		emptyPayload := len(payload) == 0
		if (invalidKind || emptyPayload) && err == nil {
			t.Fatalf("expected ValidateBasic error for kind=%d len=%d", kind, len(payload))
		}
		if !invalidKind && !emptyPayload && len(payload) <= MaxStateOpPayloadBytes && err != nil {
			t.Fatalf("unexpected ValidateBasic error for valid kind=%d len=%d: %v", kind, len(payload), err)
		}
	})
}
