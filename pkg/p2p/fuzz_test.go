package p2p

import (
	"bytes"
	"compress/gzip"
	"testing"

	"pqpay/pkg/zkpool"
)

func FuzzDecodeEnvelopePayload(f *testing.F) {
	f.Add(uint8(wireFlagJSON), []byte(`{"height":1}`))
	f.Add(uint8(wireFlagGob), []byte{0x01, 0x02, 0x03})
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte("not-valid-gob"))
	_ = w.Close()
	f.Add(uint8(wireFlagGobGzip), gz.Bytes())

	f.Fuzz(func(t *testing.T, flags uint8, payload []byte) {
		env := &Envelope{
			Type:      MsgZKBlock,
			TTL:       1,
			Payload:   payload,
			wireFlags: flags % 3,
		}
		var blk zkpool.ZKBlock
		_ = decodeEnvelopePayload(env, &blk)

		var tx zkpool.ZKTransaction
		_ = decodeEnvelopePayload(env, &tx)

		var cb CompactZKBlock
		_ = decodeEnvelopePayload(env, &cb)

		var qc zkpool.ZKQuorumCert
		_ = decodeEnvelopePayload(env, &qc)
	})
}
