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

func writeExt4(w *bytes.Buffer, e Ext4Elem) {
	b := e.Bytes()
	w.Write(b[:])
}

func readExt4(r *bytes.Reader) (Ext4Elem, error) {
	lo, err := readExt(r)
	if err != nil {
		return Ext4Zero, err
	}
	hi, err := readExt(r)
	if err != nil {
		return Ext4Zero, err
	}
	return Ext4Elem{Lo: lo, Hi: hi}, nil
}

// starkBinaryV4Magic / starkBinaryV5Magic / starkBinaryV6Magic prefix compact binary STARK proofs.
// Legacy v3 proofs begin with uint32(TraceHeight) (a power of 2 <= 1<<24), so auto-detection has zero ambiguity.
var (
	starkBinaryV4Magic = [4]byte{'S', 'T', 'K', STARKProofVersionV4}
	starkBinaryV5Magic = [4]byte{'S', 'T', 'K', STARKProofVersionV5}
	starkBinaryV6Magic = [4]byte{'S', 'T', 'K', STARKProofVersionV6}
)

func writeBatchMerkleProof(w *bytes.Buffer, p VecMerkleBatchProof) {
	writeU32(w, uint32(len(p.Hashes)))
	for _, h := range p.Hashes {
		w.Write(h[:])
	}
}

func readBatchMerkleProof(r *bytes.Reader) (VecMerkleBatchProof, error) {
	n, err := readU32(r)
	if err != nil || n > 4096 {
		return VecMerkleBatchProof{}, errors.New("invalid batch merkle proof hash count")
	}
	hashes := make([][32]byte, n)
	for i := uint32(0); i < n; i++ {
		if _, err := io.ReadFull(r, hashes[i][:]); err != nil {
			return VecMerkleBatchProof{}, err
		}
	}
	return VecMerkleBatchProof{Hashes: hashes}, nil
}

// MarshalBinary encodes a STARK Proof into compact raw binary wire format.
// Phase 10.2 v4 proofs use the "STK\x04" header with deduplicated batch multi-proofs (~95 KB);
// legacy v3 proofs preserve their exact pre-10.2 wire format for full backward compatibility.
func (p *Proof) MarshalBinary() ([]byte, error) {
	if p == nil || p.FRI == nil {
		return nil, errors.New("nil STARK proof")
	}
	if p.Version == STARKProofVersionV6 {
		return p.marshalBinaryV6()
	}
	if p.Version == STARKProofVersionV5 || p.Version == STARKProofVersionV4 {
		return p.marshalBinaryCompact(p.Version)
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

// UnmarshalProofBinary decodes a compact binary wire STARK Proof (auto-detecting Phase 10.2 v4
// "STK\x04" vs legacy v3) with strict bounds checks.
func UnmarshalProofBinary(raw []byte) (*Proof, error) {
	if len(raw) >= 4 &&
		raw[0] == 'S' &&
		raw[1] == 'T' &&
		raw[2] == 'K' {
		if raw[3] == STARKProofVersionV6 {
			return unmarshalProofBinaryV6(raw[4:])
		}
		if raw[3] == STARKProofVersionV4 || raw[3] == STARKProofVersionV5 {
			return unmarshalProofBinaryCompact(raw[4:], raw[3])
		}
	}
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

func (p *Proof) marshalBinaryCompact(version uint8) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write([]byte{'S', 'T', 'K', version})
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

	// Deduplicated trace rows (each exactly TraceWidth elements) + single batch multi-proof.
	writeU32(&buf, uint32(len(p.UniqueTraceRows)))
	for _, row := range p.UniqueTraceRows {
		if len(row) != p.TraceWidth {
			return nil, errors.New("v4 trace row width mismatch during marshal")
		}
		for _, el := range row {
			writeU64(&buf, uint64(el))
		}
	}
	writeBatchMerkleProof(&buf, p.TraceBatchProof)

	// Deduplicated quotient evaluations + single batch multi-proof.
	writeU32(&buf, uint32(len(p.UniqueQuotEvals)))
	for _, qe := range p.UniqueQuotEvals {
		writeExt(&buf, qe)
	}
	writeBatchMerkleProof(&buf, p.QuotBatchProof)

	// FRI v4 section (4-to-1 coset batches + deduplicated batch multi-proofs).
	writeU32(&buf, uint32(len(p.FRI.LayerRoots)))
	for _, lr := range p.FRI.LayerRoots {
		buf.Write(lr[:])
	}
	writeU32(&buf, uint32(len(p.FRI.RemainderPoly)))
	for _, rc := range p.FRI.RemainderPoly {
		writeExt(&buf, rc)
	}
	writeU64(&buf, p.FRI.PoWNonce)
	writeU32(&buf, uint32(len(p.FRI.LayerBatches)))
	for _, lb := range p.FRI.LayerBatches {
		buf.WriteByte(lb.Arity)
		writeU32(&buf, uint32(len(lb.CosetVals)))
		for _, tup := range lb.CosetVals {
			if len(tup) != int(lb.Arity) {
				return nil, errors.New("v4 FRI coset arity mismatch during marshal")
			}
			for _, e := range tup {
				writeExt(&buf, e)
			}
		}
		writeBatchMerkleProof(&buf, lb.BatchProof)
	}
	return buf.Bytes(), nil
}

func unmarshalProofBinaryCompact(body []byte, version uint8) (*Proof, error) {
	r := bytes.NewReader(body)
	th, err := readU32(r)
	if err != nil {
		return nil, err
	}
	tw, err := readU32(r)
	if err != nil || tw == 0 || tw > 256 {
		return nil, errors.New("invalid compact STARK trace width")
	}
	p := &Proof{
		Version:     version,
		TraceHeight: int(th),
		TraceWidth:  int(tw),
		FRI:         &FRIProof{Version: version},
	}
	if _, err := io.ReadFull(r, p.TraceRoot[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, p.QuotientRoot[:]); err != nil {
		return nil, err
	}

	nCurr, err := readU32(r)
	if err != nil || nCurr > 256 {
		return nil, errors.New("invalid v4 ood_curr length")
	}
	p.OodCurr = make([]ExtElem, nCurr)
	for i := uint32(0); i < nCurr; i++ {
		if p.OodCurr[i], err = readExt(r); err != nil {
			return nil, err
		}
	}
	nNext, err := readU32(r)
	if err != nil || nNext > 256 {
		return nil, errors.New("invalid v4 ood_next length")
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

	nRows, err := readU32(r)
	if err != nil || nRows > 256 {
		return nil, errors.New("invalid v4 unique trace row count")
	}
	p.UniqueTraceRows = make([][]Elem, nRows)
	for i := uint32(0); i < nRows; i++ {
		row := make([]Elem, tw)
		for c := uint32(0); c < tw; c++ {
			if row[c], err = readElem(r); err != nil {
				return nil, err
			}
		}
		p.UniqueTraceRows[i] = row
	}
	if p.TraceBatchProof, err = readBatchMerkleProof(r); err != nil {
		return nil, err
	}

	nQuots, err := readU32(r)
	if err != nil || nQuots > 256 {
		return nil, errors.New("invalid v4 unique quot count")
	}
	p.UniqueQuotEvals = make([]ExtElem, nQuots)
	for i := uint32(0); i < nQuots; i++ {
		if p.UniqueQuotEvals[i], err = readExt(r); err != nil {
			return nil, err
		}
	}
	if p.QuotBatchProof, err = readBatchMerkleProof(r); err != nil {
		return nil, err
	}

	nRoots, err := readU32(r)
	if err != nil || nRoots > 32 {
		return nil, errors.New("invalid v4 FRI layer roots count")
	}
	p.FRI.LayerRoots = make([][32]byte, nRoots)
	for i := uint32(0); i < nRoots; i++ {
		if _, err := io.ReadFull(r, p.FRI.LayerRoots[i][:]); err != nil {
			return nil, err
		}
	}
	nRem, err := readU32(r)
	if err != nil || nRem > 64 {
		return nil, errors.New("invalid v4 FRI remainder length")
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
	nBatches, err := readU32(r)
	if err != nil || nBatches > 32 {
		return nil, errors.New("invalid v4 FRI batch count")
	}
	p.FRI.LayerBatches = make([]FRILayerBatch, nBatches)
	for i := uint32(0); i < nBatches; i++ {
		arity, err := r.ReadByte()
		if err != nil || (arity != 2 && arity != 4) {
			return nil, errors.New("invalid v4 FRI layer arity")
		}
		nCosets, err := readU32(r)
		if err != nil || nCosets > 256 {
			return nil, errors.New("invalid v4 FRI coset count")
		}
		cosetVals := make([][]ExtElem, nCosets)
		for u := uint32(0); u < nCosets; u++ {
			tup := make([]ExtElem, arity)
			for k := uint8(0); k < arity; k++ {
				if tup[k], err = readExt(r); err != nil {
					return nil, err
				}
			}
			cosetVals[u] = tup
		}
		bp, err := readBatchMerkleProof(r)
		if err != nil {
			return nil, err
		}
		p.FRI.LayerBatches[i] = FRILayerBatch{
			Arity:      arity,
			CosetVals:  cosetVals,
			BatchProof: bp,
		}
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing garbage bytes in binary STARK v4 proof")
	}
	return p, nil
}

func (p *Proof) marshalBinaryV6() ([]byte, error) {
	var buf bytes.Buffer
	buf.Write(starkBinaryV6Magic[:])
	writeU32(&buf, uint32(p.TraceHeight))
	writeU32(&buf, uint32(p.TraceWidth))
	buf.Write(p.TraceRoot[:])
	buf.Write(p.QuotientRoot[:])

	writeU32(&buf, uint32(len(p.OodCurr4)))
	for _, e := range p.OodCurr4 {
		writeExt4(&buf, e)
	}
	writeU32(&buf, uint32(len(p.OodNext4)))
	for _, e := range p.OodNext4 {
		writeExt4(&buf, e)
	}
	writeExt4(&buf, p.OodQuot4)

	writeU32(&buf, uint32(len(p.UniqueTraceRows)))
	for _, row := range p.UniqueTraceRows {
		if len(row) != p.TraceWidth {
			return nil, errors.New("v6 trace row width mismatch during marshal")
		}
		for _, el := range row {
			writeU64(&buf, uint64(el))
		}
	}
	writeBatchMerkleProof(&buf, p.TraceBatchProof)

	writeU32(&buf, uint32(len(p.UniqueQuotEvals4)))
	for _, qe := range p.UniqueQuotEvals4 {
		writeExt4(&buf, qe)
	}
	writeBatchMerkleProof(&buf, p.QuotBatchProof)

	writeU32(&buf, uint32(len(p.FRI.LayerRoots)))
	for _, lr := range p.FRI.LayerRoots {
		buf.Write(lr[:])
	}
	writeU32(&buf, uint32(len(p.FRI.RemainderPoly4)))
	for _, rc := range p.FRI.RemainderPoly4 {
		writeExt4(&buf, rc)
	}
	writeU64(&buf, p.FRI.PoWNonce)
	writeU32(&buf, uint32(len(p.FRI.LayerBatches4)))
	for _, lb := range p.FRI.LayerBatches4 {
		buf.WriteByte(lb.Arity)
		writeU32(&buf, uint32(len(lb.CosetVals)))
		for _, tup := range lb.CosetVals {
			if len(tup) != int(lb.Arity) {
				return nil, errors.New("v6 FRI coset arity mismatch during marshal")
			}
			for _, e := range tup {
				writeExt4(&buf, e)
			}
		}
		writeBatchMerkleProof(&buf, lb.BatchProof)
	}
	return buf.Bytes(), nil
}

func unmarshalProofBinaryV6(body []byte) (*Proof, error) {
	r := bytes.NewReader(body)
	th, err := readU32(r)
	if err != nil {
		return nil, err
	}
	tw, err := readU32(r)
	if err != nil || tw == 0 || tw > 256 {
		return nil, errors.New("invalid STARK v6 trace width")
	}
	p := &Proof{
		Version:     STARKProofVersionV6,
		TraceHeight: int(th),
		TraceWidth:  int(tw),
		FRI:         &FRIProof{Version: STARKProofVersionV6},
	}
	if _, err := io.ReadFull(r, p.TraceRoot[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, p.QuotientRoot[:]); err != nil {
		return nil, err
	}

	nCurr, err := readU32(r)
	if err != nil || nCurr > 256 {
		return nil, errors.New("invalid v6 ood_curr4 length")
	}
	p.OodCurr4 = make([]Ext4Elem, nCurr)
	for i := uint32(0); i < nCurr; i++ {
		if p.OodCurr4[i], err = readExt4(r); err != nil {
			return nil, err
		}
	}
	nNext, err := readU32(r)
	if err != nil || nNext > 256 {
		return nil, errors.New("invalid v6 ood_next4 length")
	}
	p.OodNext4 = make([]Ext4Elem, nNext)
	for i := uint32(0); i < nNext; i++ {
		if p.OodNext4[i], err = readExt4(r); err != nil {
			return nil, err
		}
	}
	if p.OodQuot4, err = readExt4(r); err != nil {
		return nil, err
	}

	nRows, err := readU32(r)
	if err != nil || nRows > 256 {
		return nil, errors.New("invalid v6 unique trace row count")
	}
	p.UniqueTraceRows = make([][]Elem, nRows)
	for i := uint32(0); i < nRows; i++ {
		row := make([]Elem, tw)
		for c := uint32(0); c < tw; c++ {
			if row[c], err = readElem(r); err != nil {
				return nil, err
			}
		}
		p.UniqueTraceRows[i] = row
	}
	if p.TraceBatchProof, err = readBatchMerkleProof(r); err != nil {
		return nil, err
	}

	nQuots, err := readU32(r)
	if err != nil || nQuots > 256 {
		return nil, errors.New("invalid v6 unique quot4 count")
	}
	p.UniqueQuotEvals4 = make([]Ext4Elem, nQuots)
	for i := uint32(0); i < nQuots; i++ {
		if p.UniqueQuotEvals4[i], err = readExt4(r); err != nil {
			return nil, err
		}
	}
	if p.QuotBatchProof, err = readBatchMerkleProof(r); err != nil {
		return nil, err
	}

	nRoots, err := readU32(r)
	if err != nil || nRoots > 32 {
		return nil, errors.New("invalid v6 FRI layer roots count")
	}
	p.FRI.LayerRoots = make([][32]byte, nRoots)
	for i := uint32(0); i < nRoots; i++ {
		if _, err := io.ReadFull(r, p.FRI.LayerRoots[i][:]); err != nil {
			return nil, err
		}
	}
	nRem, err := readU32(r)
	if err != nil || nRem > 64 {
		return nil, errors.New("invalid v6 FRI remainder4 length")
	}
	p.FRI.RemainderPoly4 = make([]Ext4Elem, nRem)
	for i := uint32(0); i < nRem; i++ {
		if p.FRI.RemainderPoly4[i], err = readExt4(r); err != nil {
			return nil, err
		}
	}
	if p.FRI.PoWNonce, err = readU64(r); err != nil {
		return nil, err
	}
	nBatches, err := readU32(r)
	if err != nil || nBatches > 32 {
		return nil, errors.New("invalid v6 FRI batch count")
	}
	p.FRI.LayerBatches4 = make([]FRILayerBatch4, nBatches)
	for i := uint32(0); i < nBatches; i++ {
		arity, err := r.ReadByte()
		if err != nil || (arity != 2 && arity != 4) {
			return nil, errors.New("invalid v6 FRI layer arity")
		}
		nCosets, err := readU32(r)
		if err != nil || nCosets > 256 {
			return nil, errors.New("invalid v6 FRI coset count")
		}
		cosetVals := make([][]Ext4Elem, nCosets)
		for u := uint32(0); u < nCosets; u++ {
			tup := make([]Ext4Elem, arity)
			for k := uint8(0); k < arity; k++ {
				if tup[k], err = readExt4(r); err != nil {
					return nil, err
				}
			}
			cosetVals[u] = tup
		}
		bp, err := readBatchMerkleProof(r)
		if err != nil {
			return nil, err
		}
		p.FRI.LayerBatches4[i] = FRILayerBatch4{
			Arity:      arity,
			CosetVals:  cosetVals,
			BatchProof: bp,
		}
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing garbage bytes in binary STARK v6 proof")
	}
	return p, nil
}
