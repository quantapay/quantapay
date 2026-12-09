package directory

import (
	"fmt"
	"strings"
	"testing"
)

// decodeAndVerifyQR independently extracts format/version info, unmasks, checks EVERY Reed-Solomon
// syndrome in GF(256) == 0, and decodes the Byte-mode UTF-8 payload back out of qr.Modules!
func decodeAndVerifyQR(t *testing.T, qr *QRCode) string {
	t.Helper()
	size := qr.Size
	ver := (size - 17) / 4
	if ver != qr.Version || size != 4*ver+17 {
		t.Fatalf("invalid QR dimensions: size=%d ver=%d", size, qr.Version)
	}

	// 1. Verify both copies of the 15-bit format strip match & pass BCH(15,5) syndrome == 0!
	var fmt1, fmt2 uint32
	for i := 0; i <= 5; i++ {
		if qr.Modules[8*size+i] {
			fmt1 |= 1 << uint(14-i)
		}
	}
	if qr.Modules[8*size+7] {
		fmt1 |= 1 << 8
	}
	if qr.Modules[8*size+8] {
		fmt1 |= 1 << 7
	}
	if qr.Modules[7*size+8] {
		fmt1 |= 1 << 6
	}
	for i := 0; i <= 5; i++ {
		if qr.Modules[(5-i)*size+8] {
			fmt1 |= 1 << uint(5-i)
		}
	}
	for i := 0; i < 7; i++ {
		if qr.Modules[(size-1-i)*size+8] {
			fmt2 |= 1 << uint(14-i)
		}
	}
	for i := 0; i < 8; i++ {
		if qr.Modules[8*size+(size-8+i)] {
			fmt2 |= 1 << uint(7-i)
		}
	}
	if fmt1 != fmt2 {
		t.Fatalf("format copies disagree: %015b vs %015b", fmt1, fmt2)
	}
	unmaskedFmt := fmt1 ^ 0x5412
	rem := unmaskedFmt
	for i := 14; i >= 10; i-- {
		if (rem & (1 << uint(i))) != 0 {
			rem ^= 0x537 << uint(i-10)
		}
	}
	if rem != 0 {
		t.Fatalf("format BCH(15,5) syndrome non-zero: 0x%x", rem)
	}
	eccBits := (unmaskedFmt >> 13) & 3
	mask := int((unmaskedFmt >> 10) & 7)
	ecc := byte('M')
	if eccBits == 1 {
		ecc = 'L'
	} else if eccBits != 0 {
		t.Fatalf("unexpected eccBits %d", eccBits)
	}

	// 2. Verify Version Info BCH(18,6) for versions >= 7.
	if ver >= 7 {
		var v1, v2 uint32
		for i := 0; i < 18; i++ {
			a := size - 11 + i%3
			b := i / 3
			if qr.Modules[b*size+a] {
				v1 |= 1 << uint(i)
			}
			if qr.Modules[a*size+b] {
				v2 |= 1 << uint(i)
			}
		}
		if v1 != v2 {
			t.Fatalf("version info copies disagree: %018b vs %018b", v1, v2)
		}
		if int(v1>>12) != ver {
			t.Fatalf("decoded version %d != %d", v1>>12, ver)
		}
		vrem := v1
		for i := 17; i >= 12; i-- {
			if (vrem & (1 << uint(i))) != 0 {
				vrem ^= 0x1F25 << uint(i-12)
			}
		}
		if vrem != 0 {
			t.Fatalf("version BCH(18,6) syndrome non-zero: 0x%x", vrem)
		}
	}

	// 3. Reconstruct function mask to extract unmasked zigzag bits.
	isFunc := make([]bool, size*size)
	mark := func(r, c int) {
		if r >= 0 && r < size && c >= 0 && c < size {
			isFunc[r*size+c] = true
		}
	}
	for _, orig := range [][2]int{{0, 0}, {0, size - 7}, {size - 7, 0}} {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				mark(orig[0]+dr, orig[1]+dc)
			}
		}
	}
	for i := 8; i < size-8; i++ {
		mark(6, i)
		mark(i, 6)
	}
	coords := qrAlignCoords[ver]
	lastCoord := 0
	if len(coords) > 0 {
		lastCoord = coords[len(coords)-1]
	}
	for _, r0 := range coords {
		for _, c0 := range coords {
			if (r0 == 6 && c0 == 6) || (r0 == 6 && c0 == lastCoord) || (r0 == lastCoord && c0 == 6) {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					mark(r0+dr, c0+dc)
				}
			}
		}
	}
	for i := 0; i <= 8; i++ {
		mark(8, i)
		mark(i, 8)
	}
	for i := 0; i < 8; i++ {
		mark(8, size-1-i)
	}
	for i := 0; i < 7; i++ {
		mark(size-1-i, 8)
	}
	mark(4*ver+9, 8)
	if ver >= 7 {
		for i := 0; i < 18; i++ {
			a := size - 11 + i%3
			b := i / 3
			mark(b, a)
			mark(a, b)
		}
	}

	// Verify exact module count matches qrTotalCodewords(ver).
	dataModules := 0
	for _, f := range isFunc {
		if !f {
			dataModules++
		}
	}
	totCW := qrTotalCodewords(ver)
	if dataModules/8 != totCW {
		t.Fatalf("v%d module count mismatch: dataModules/8=%d vs qrTotalCodewords=%d", ver, dataModules/8, totCW)
	}

	rawBits := make([]byte, 0, dataModules)
	upward := true
	for col := size - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5
		}
		for step := 0; step < size; step++ {
			r := step
			if upward {
				r = size - 1 - step
			}
			for dc := 0; dc < 2; dc++ {
				c := col - dc
				if isFunc[r*size+c] {
					continue
				}
				v := qr.Modules[r*size+c]
				if qrMaskBit(mask, r, c) {
					v = !v
				}
				if v {
					rawBits = append(rawBits, 1)
				} else {
					rawBits = append(rawBits, 0)
				}
			}
		}
		upward = !upward
	}

	cw := make([]byte, totCW)
	for i := 0; i < totCW; i++ {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | rawBits[i*8+j]
		}
		cw[i] = b
	}

	// 4. De-interleave RS blocks and verify ALL Reed-Solomon syndromes == 0!
	sp := qrSpecM[ver]
	if ecc == 'L' {
		sp = qrSpecL[ver]
	}
	totalDataCW := totCW - sp.ecPerBlock*sp.numBlocks
	shortLen := totalDataCW / sp.numBlocks
	longBlocks := totalDataCW % sp.numBlocks
	shortBlocks := sp.numBlocks - longBlocks

	dataBlocks := make([][]byte, sp.numBlocks)
	ecBlocks := make([][]byte, sp.numBlocks)
	for b := 0; b < sp.numBlocks; b++ {
		blen := shortLen
		if b >= shortBlocks {
			blen++
		}
		dataBlocks[b] = make([]byte, blen)
		ecBlocks[b] = make([]byte, sp.ecPerBlock)
	}
	idx := 0
	maxLen := shortLen
	if longBlocks > 0 {
		maxLen++
	}
	for i := 0; i < maxLen; i++ {
		for b := 0; b < sp.numBlocks; b++ {
			if i < len(dataBlocks[b]) {
				dataBlocks[b][i] = cw[idx]
				idx++
			}
		}
	}
	for i := 0; i < sp.ecPerBlock; i++ {
		for b := 0; b < sp.numBlocks; b++ {
			ecBlocks[b][i] = cw[idx]
			idx++
		}
	}

	// Check every RS syndrome S_k = P(alpha^k) == 0 for k = 0..ecPerBlock-1!
	stream := make([]byte, 0, totalDataCW)
	for b := 0; b < sp.numBlocks; b++ {
		poly := append(append([]byte(nil), dataBlocks[b]...), ecBlocks[b]...)
		for k := 0; k < sp.ecPerBlock; k++ {
			x := gfExp[k]
			var acc byte
			for _, coeff := range poly {
				acc = gfMul(acc, x) ^ coeff
			}
			if acc != 0 {
				t.Fatalf("v%d block %d RS syndrome S_%d = 0x%02x != 0", ver, b, k, acc)
			}
		}
		stream = append(stream, dataBlocks[b]...)
	}

	// 5. Decode Byte-mode bit stream back into UTF-8 string.
	bitPos := 0
	readBits := func(n int) int {
		v := 0
		for i := 0; i < n; i++ {
			b := (stream[bitPos>>3] >> uint(7-(bitPos&7))) & 1
			v = (v << 1) | int(b)
			bitPos++
		}
		return v
	}
	mode := readBits(4)
	if mode != 0b0100 {
		t.Fatalf("expected Byte mode 0100, got %04b", mode)
	}
	ccBits := 8
	if ver >= 10 {
		ccBits = 16
	}
	nBytes := readBits(ccBits)
	out := make([]byte, nBytes)
	for i := 0; i < nBytes; i++ {
		out[i] = byte(readBits(8))
	}
	return string(out)
}

func TestQREncodeISO18004RoundTripAndReedSolomonSyndromes(t *testing.T) {
	// Verify every ISO/IEC 18004 Version 1..20 codeword geometry matches spec table exactly.
	wantTotalCW := []int{
		0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346,
		404, 466, 532, 581, 655, 733, 815, 901, 991, 1085,
	}
	for v := 1; v <= 20; v++ {
		if got := qrTotalCodewords(v); got != wantTotalCW[v] {
			t.Fatalf("ISO 18004 v%d total codewords mismatch: got %d want %d", v, got, wantTotalCW[v])
		}
	}

	samples := []string{
		"hello",
		"quantapay:@coffee?amount=10",
		"qtp1s" + strings.Repeat("a1", 32),
		"quantapay:qtp1s" + strings.Repeat("4f", 32) + "?amount=12.5&memo=Latte+%5BPOS-ABCD%5D",
		"https://wallet.quantapay.org/#invoice=qtpinv1" + strings.Repeat("AbCdEf0123", 26) + ".1234abcd",
		strings.Repeat("QuantaPay-PostQuantum-QR-V15-", 15),
		strings.Repeat("X", 700), // exercises Level L fallback (v18-L)!
	}

	for _, s := range samples {
		qr, err := EncodeQR(s)
		if err != nil {
			t.Fatalf("EncodeQR(len=%d): %v", len(s), err)
		}
		decoded := decodeAndVerifyQR(t, qr)
		if decoded != s {
			t.Fatalf("QR round-trip mismatch (len=%d, v%d-%c): got %q want %q", len(s), qr.Version, qr.ECC, decoded, s)
		}
		svg := qr.ToSVG(240)
		if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
			t.Fatalf("invalid SVG output for len=%d", len(s))
		}
		t.Logf("ISO/IEC 18004 QR VERIFIED: payload=%d bytes -> v%d-%c (%dx%d, mask=%d, RS syndromes=0)",
			len(s), qr.Version, qr.ECC, qr.Size, qr.Size, qr.Mask)
	}
	_ = fmt.Sprint
}
