package stark

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

func writeU32(w *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.Write(b[:])
}

func writeU64(w *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.Write(b[:])
}

func readU32(r *bytes.Reader) (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

func readU64(r *bytes.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

func readElem(r *bytes.Reader) (Elem, error) {
	v, err := readU64(r)
	if err != nil {
		return 0, err
	}
	if v >= ModP {
		return 0, errors.New("non-canonical Goldilocks field element")
	}
	return Elem(v), nil
}

func writeExt(w *bytes.Buffer, e ExtElem) {
	b := e.Bytes()
	w.Write(b[:])
}

func readExt(r *bytes.Reader) (ExtElem, error) {
	a, err := readElem(r)
	if err != nil {
		return ExtZero, err
	}
	b, err := readElem(r)
	if err != nil {
		return ExtZero, err
	}
	return ExtElem{A: a, B: b}, nil
}

func writeMerkleProof(w *bytes.Buffer, p VecMerkleProof) {
	writeU32(w, uint32(len(p.Siblings)))
	for _, s := range p.Siblings {
		w.Write(s[:])
	}
}

func readMerkleProof(r *bytes.Reader) (VecMerkleProof, error) {
	n, err := readU32(r)
	if err != nil || n > 32 {
		return VecMerkleProof{}, errors.New("invalid merkle proof depth")
	}
	sibs := make([][32]byte, n)
	for i := uint32(0); i < n; i++ {
		if _, err := io.ReadFull(r, sibs[i][:]); err != nil {
			return VecMerkleProof{}, err
		}
	}
	return VecMerkleProof{Siblings: sibs}, nil
}

// MarshalBinary encodes a STARK Proof into compact raw binary wire format (~4-5x smaller than JSON).
func (p *Proof) MarshalBinary() ([]byte, error) {
	if p == nil || p.FRI == nil {
		return nil, errors.New("nil STARK proof")
	}
	var buf bytes.Buffer
	writeU32(&buf, uint32(p.TraceHeight))
	writeU32(&buf, uint32(p.TraceWidth))
	buf.Write(p.TraceRoot[:])
	buf.Write(p.QuotientRoot[:])

	writeU32(&buf, uint32(len(p.OodCurr)))
	for _, e := range p.OodCurr {
		writeExt(&buf, e)
	}
	writeU32(&buf, uint32(len(p.OodNext)))
	for _, e := range p.OodNext {
		writeExt(&buf, e)
	}
	writeExt(&buf, p.OodQuot)

	writeU32(&buf, uint32(len(p.Openings)))
	for _, op := range p.Openings {
		writeU32(&buf, uint32(len(op.TraceRow)))
		for _, el := range op.TraceRow {
			writeU64(&buf, uint64(el))
		}
		writeMerkleProof(&buf, op.TraceProof)
		writeExt(&buf, op.QuotEval)
		writeMerkleProof(&buf, op.QuotProof)
	}

	// FRI section.
	writeU32(&buf, uint32(len(p.FRI.LayerRoots)))
	for _, lr := range p.FRI.LayerRoots {
		buf.Write(lr[:])
	}
	writeU32(&buf, uint32(len(p.FRI.RemainderPoly)))
	for _, rc := range p.FRI.RemainderPoly {
		writeExt(&buf, rc)
	}
	writeU64(&buf, p.FRI.PoWNonce)
	writeU32(&buf, uint32(len(p.FRI.Queries)))
	for _, q := range p.FRI.Queries {
		writeU32(&buf, uint32(len(q.Layers)))
		for _, lo := range q.Layers {
			writeExt(&buf, lo.Left)
			writeExt(&buf, lo.Right)
			writeMerkleProof(&buf, lo.Proof)
		}
	}
	return buf.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler so encoding/gob and binary storage
// engines automatically persist STARK proofs in compact raw binary format.
func (p *Proof) UnmarshalBinary(raw []byte) error {
	decoded, err := UnmarshalProofBinary(raw)
	if err != nil {
		return err
	}
	*p = *decoded
	return nil
}

// UnmarshalProofBinary decodes a compact binary wire STARK Proof with strict bounds checks.
func UnmarshalProofBinary(raw []byte) (*Proof, error) {
	r := bytes.NewReader(raw)
	th, err := readU32(r)
	if err != nil {
		return nil, err
	}
	tw, err := readU32(r)
	if err != nil {
		return nil, err
	}
	p := &Proof{
		TraceHeight: int(th),
		TraceWidth:  int(tw),
		FRI:         &FRIProof{},
	}
	if _, err := io.ReadFull(r, p.TraceRoot[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, p.QuotientRoot[:]); err != nil {
		return nil, err
	}

	nCurr, err := readU32(r)
	if err != nil || nCurr > 256 {
		return nil, errors.New("invalid ood_curr length")
	}
	p.OodCurr = make([]ExtElem, nCurr)
	for i := uint32(0); i < nCurr; i++ {
		if p.OodCurr[i], err = readExt(r); err != nil {
			return nil, err
		}
	}
	nNext, err := readU32(r)
	if err != nil || nNext > 256 {
		return nil, errors.New("invalid ood_next length")
	}
	p.OodNext = make([]ExtElem, nNext)
	for i := uint32(0); i < nNext; i++ {
		if p.OodNext[i], err = readExt(r); err != nil {
			return nil, err
		}
	}
	if p.OodQuot, err = readExt(r); err != nil {
		return nil, err
	}

	nOpen, err := readU32(r)
	if err != nil || nOpen > 256 {
		return nil, errors.New("invalid openings count")
	}
	p.Openings = make([]QueryOpening, nOpen)
	for i := uint32(0); i < nOpen; i++ {
		rowLen, err := readU32(r)
		if err != nil || rowLen > 256 {
			return nil, errors.New("invalid trace row width")
		}
		row := make([]Elem, rowLen)
		for c := uint32(0); c < rowLen; c++ {
			if row[c], err = readElem(r); err != nil {
				return nil, err
			}
		}
		tp, err := readMerkleProof(r)
		if err != nil {
			return nil, err
		}
		qe, err := readExt(r)
		if err != nil {
			return nil, err
		}
		qp, err := readMerkleProof(r)
		if err != nil {
			return nil, err
		}
		p.Openings[i] = QueryOpening{
			TraceRow:   row,
			TraceProof: tp,
			QuotEval:   qe,
			QuotProof:  qp,
		}
	}

	nRoots, err := readU32(r)
	if err != nil || nRoots > 32 {
		return nil, errors.New("invalid FRI layer roots count")
	}
	p.FRI.LayerRoots = make([][32]byte, nRoots)
	for i := uint32(0); i < nRoots; i++ {
		if _, err := io.ReadFull(r, p.FRI.LayerRoots[i][:]); err != nil {
			return nil, err
		}
	}
	nRem, err := readU32(r)
	if err != nil || nRem > 64 {
		return nil, errors.New("invalid FRI remainder length")
	}
	p.FRI.RemainderPoly = make([]ExtElem, nRem)
	for i := uint32(0); i < nRem; i++ {
		if p.FRI.RemainderPoly[i], err = readExt(r); err != nil {
			return nil, err
		}
	}
	if p.FRI.PoWNonce, err = readU64(r); err != nil {
		return nil, err
	}
	nQ, err := readU32(r)
	if err != nil || nQ > 256 {
		return nil, errors.New("invalid FRI query count")
	}
	p.FRI.Queries = make([]FRIQueryProof, nQ)
	for i := uint32(0); i < nQ; i++ {
		nL, err := readU32(r)
		if err != nil || nL > 32 {
			return nil, errors.New("invalid FRI query layer count")
		}
		layers := make([]FRILayerOpening, nL)
		for l := uint32(0); l < nL; l++ {
			left, err := readExt(r)
			if err != nil {
				return nil, err
			}
			right, err := readExt(r)
			if err != nil {
				return nil, err
			}
			mp, err := readMerkleProof(r)
			if err != nil {
				return nil, err
			}
			layers[l] = FRILayerOpening{Left: left, Right: right, Proof: mp}
		}
		p.FRI.Queries[i] = FRIQueryProof{Layers: layers}
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing garbage bytes in binary STARK proof")
	}
	return p, nil
}
