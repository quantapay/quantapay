package directory

import (
	"errors"
	"fmt"
	"strings"
)

// QRCode holds an ISO/IEC 18004 compliant binary QR matrix (Versions 1..20, Byte mode).
type QRCode struct {
	Version int
	Size    int
	ECC     byte // 'M' or 'L'
	Mask    int
	Modules []bool // row-major Size*Size (true = dark)
}

type qrECCSpec struct {
	ecPerBlock int
	numBlocks  int
}

// ISO/IEC 18004 Table 9 exact [ecPerBlock, numBlocks] for Versions 1..20.
var qrSpecM = [21]qrECCSpec{
	{},
	{10, 1}, {16, 1}, {26, 1}, {18, 2}, {24, 2},
	{16, 4}, {18, 4}, {22, 4}, {22, 5}, {26, 5},
	{30, 5}, {22, 8}, {22, 9}, {24, 9}, {24, 10},
	{28, 10}, {28, 11}, {26, 13}, {26, 14}, {26, 16},
}

var qrSpecL = [21]qrECCSpec{
	{},
	{7, 1}, {10, 1}, {15, 1}, {20, 1}, {26, 1},
	{18, 2}, {20, 2}, {24, 2}, {30, 2}, {18, 4},
	{20, 4}, {24, 4}, {26, 4}, {30, 4}, {22, 6},
	{24, 6}, {28, 6}, {30, 6}, {28, 7}, {28, 8},
}

// ISO/IEC 18004 Annex E alignment pattern center coordinates (Versions 1..20).
var qrAlignCoords = [21][]int{
	nil,
	nil,
	{6, 18},
	{6, 22},
	{6, 26},
	{6, 30},
	{6, 34},
	{6, 22, 38},
	{6, 24, 42},
	{6, 26, 46},
	{6, 28, 50},
	{6, 30, 54},
	{6, 32, 58},
	{6, 34, 62},
	{6, 26, 46, 66},
	{6, 26, 48, 70},
	{6, 26, 50, 74},
	{6, 30, 54, 78},
	{6, 30, 56, 82},
	{6, 30, 58, 86},
	{6, 34, 62, 90},
}

var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x >= 256 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	g := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(g)+1)
		root := gfExp[i]
		for j, c := range g {
			next[j] ^= c
			next[j+1] ^= gfMul(c, root)
		}
		g = next
	}
	return g
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for j := 0; j < ecLen; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

func qrTotalCodewords(ver int) int {
	size := 4*ver + 17
	total := size*size - 3*64 - 2*(size-16) - 31
	if ver >= 7 {
		total -= 36
	}
	coords := qrAlignCoords[ver]
	if len(coords) > 0 {
		n := len(coords)
		// Total alignment patterns minus the 3 corners overlapping finder patterns.
		patterns := n*n - 3
		// Patterns along timing strips (first row/col of alignment grid, excluding corners) overlap timing by 5 modules each.
		timingOverlaps := 2 * (n - 2)
		total -= patterns*25 - timingOverlaps*5
	}
	return total / 8
}

// EncodeQR encodes UTF-8 text into an ISO/IEC 18004 QR code (prefers ECC Level M; falls back to L for >666 bytes).
func EncodeQR(text string) (*QRCode, error) {
	data := []byte(text)
	if len(data) == 0 {
		return nil, errors.New("empty QR payload")
	}
	ecc := byte('M')
	ver := 0
	var spec qrECCSpec
	var totalDataCW int

	pick := func(level byte, table [21]qrECCSpec) bool {
		for v := 1; v <= 20; v++ {
			sp := table[v]
			tot := qrTotalCodewords(v)
			dataCW := tot - sp.ecPerBlock*sp.numBlocks
			ccBits := 8
			if v >= 10 {
				ccBits = 16
			}
			neededBits := 4 + ccBits + len(data)*8
			if neededBits <= dataCW*8 {
				ecc = level
				ver = v
				spec = sp
				totalDataCW = dataCW
				return true
			}
		}
		return false
	}

	if !pick('M', qrSpecM) && !pick('L', qrSpecL) {
		return nil, fmt.Errorf("QR payload too large (%d bytes, max 858 bytes)", len(data))
	}

	// 1. Build Byte-mode bit stream (Mode 0100 + length + payload + terminator + 0xEC/0x11 pads).
	bits := make([]byte, 0, totalDataCW*8)
	appendBits := func(val uint32, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>uint(i))&1))
		}
	}
	appendBits(0b0100, 4)
	if ver < 10 {
		appendBits(uint32(len(data)), 8)
	} else {
		appendBits(uint32(len(data)), 16)
	}
	for _, b := range data {
		appendBits(uint32(b), 8)
	}
	remBits := totalDataCW*8 - len(bits)
	term := 4
	if remBits < term {
		term = remBits
	}
	appendBits(0, term)
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	codewords := make([]byte, 0, totalDataCW)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		codewords = append(codewords, b)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(codewords) < totalDataCW; i++ {
		codewords = append(codewords, padBytes[i&1])
	}

	// 2. Split into ISO/IEC 18004 RS blocks and interleave data + EC codewords.
	numBlocks := spec.numBlocks
	shortLen := totalDataCW / numBlocks
	longBlocks := totalDataCW % numBlocks
	shortBlocks := numBlocks - longBlocks

	dataBlocks := make([][]byte, numBlocks)
	ecBlocks := make([][]byte, numBlocks)
	off := 0
	for b := 0; b < numBlocks; b++ {
		blen := shortLen
		if b >= shortBlocks {
			blen++
		}
		dataBlocks[b] = codewords[off : off+blen]
		ecBlocks[b] = rsRemainder(dataBlocks[b], spec.ecPerBlock)
		off += blen
	}

	finalCW := make([]byte, 0, totalDataCW+numBlocks*spec.ecPerBlock)
	maxDataLen := shortLen
	if longBlocks > 0 {
		maxDataLen++
	}
	for i := 0; i < maxDataLen; i++ {
		for b := 0; b < numBlocks; b++ {
			if i < len(dataBlocks[b]) {
				finalCW = append(finalCW, dataBlocks[b][i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for b := 0; b < numBlocks; b++ {
			finalCW = append(finalCW, ecBlocks[b][i])
		}
	}

	// 3. Place function patterns and track reserved modules.
	size := 4*ver + 17
	base := make([]bool, size*size)
	isFunc := make([]bool, size*size)
	setFunc := func(r, c int, dark bool) {
		if r >= 0 && r < size && c >= 0 && c < size {
			base[r*size+c] = dark
			isFunc[r*size+c] = true
		}
	}

	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= size || c < 0 || c >= size {
					continue
				}
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					if dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) {
						dark = true
					}
				}
				setFunc(r, c, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(0, size-7)
	drawFinder(size-7, 0)

	// Timing strips.
	for i := 8; i < size-8; i++ {
		setFunc(6, i, i%2 == 0)
		setFunc(i, 6, i%2 == 0)
	}

	// Alignment patterns (skip ONLY the 3 corners that overlap finder patterns; draw all others including those on row/col 6 timing strips!).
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
					dist := dr
					if dist < 0 {
						dist = -dist
					}
					if dc > dist {
						dist = dc
					}
					if -dc > dist {
						dist = -dc
					}
					setFunc(r0+dr, c0+dc, dist != 1)
				}
			}
		}
	}

	// Reserve format info strips + fixed dark module.
	for i := 0; i <= 8; i++ {
		if i != 6 {
			setFunc(8, i, false)
			setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(8, size-1-i, false)
	}
	for i := 0; i < 7; i++ {
		setFunc(size-1-i, 8, false)
	}
	setFunc(4*ver+9, 8, true)

	// Version info for versions >= 7 (BCH(18,6)).
	if ver >= 7 {
		vBits := qrVersionBits(ver)
		for i := 0; i < 18; i++ {
			dark := ((vBits >> uint(i)) & 1) != 0
			a := size - 11 + i%3
			b := i / 3
			setFunc(b, a, dark)
			setFunc(a, b, dark)
		}
	}

	// 4. Zigzag data placement (skipping column 6).
	bitIdx := 0
	totalBits := len(finalCW) * 8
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
				dark := false
				if bitIdx < totalBits {
					dark = ((finalCW[bitIdx>>3] >> uint(7-(bitIdx&7))) & 1) != 0
				}
				base[r*size+c] = dark
				bitIdx++
			}
		}
		upward = !upward
	}

	// 5. Evaluate all 8 ISO/IEC 18004 mask patterns and pick lowest penalty.
	bestMask := 0
	bestPenalty := 1 << 30
	var bestGrid []bool
	for mask := 0; mask < 8; mask++ {
		grid := make([]bool, len(base))
		copy(grid, base)
		for r := 0; r < size; r++ {
			for c := 0; c < size; c++ {
				if !isFunc[r*size+c] && qrMaskBit(mask, r, c) {
					grid[r*size+c] = !grid[r*size+c]
				}
			}
		}
		drawFormatBits(grid, size, ecc, mask)
		pen := qrPenalty(grid, size)
		if pen < bestPenalty {
			bestPenalty = pen
			bestMask = mask
			bestGrid = grid
		}
	}

	return &QRCode{
		Version: ver,
		Size:    size,
		ECC:     ecc,
		Mask:    bestMask,
		Modules: bestGrid,
	}, nil
}

func qrMaskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return ((r/2)+(c/3))%2 == 0
	case 5:
		return ((r*c)%2)+((r*c)%3) == 0
	case 6:
		return (((r*c)%2)+((r*c)%3))%2 == 0
	default:
		return (((r+c)%2)+((r*c)%3))%2 == 0
	}
}

func qrFormatBits(ecc byte, mask int) uint32 {
	// ISO/IEC 18004 format indicator: L=01, M=00, Q=11, H=10.
	eccBits := uint32(0) // M
	if ecc == 'L' {
		eccBits = 1
	}
	data := (eccBits << 3) | uint32(mask&7)
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem & (1 << uint(i))) != 0 {
			rem ^= 0x537 << uint(i-10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func qrVersionBits(ver int) uint32 {
	rem := uint32(ver) << 12
	for i := 17; i >= 12; i-- {
		if (rem & (1 << uint(i))) != 0 {
			rem ^= 0x1F25 << uint(i-12)
		}
	}
	return (uint32(ver) << 12) | rem
}

func drawFormatBits(grid []bool, size int, ecc byte, mask int) {
	bits := qrFormatBits(ecc, mask)
	// First copy: around top-left finder (bit 0 at (8,0) .. bit 14 at (0,8)? Wait: MSB bit 14 at (8,0)!)
	// ISO/IEC 18004 Fig. 25: bit 14 is at (8,0) and (size-1,8); bit 0 is at (0,8) and (8,size-1).
	for i := 0; i <= 5; i++ {
		grid[8*size+i] = ((bits >> uint(14-i)) & 1) != 0
	}
	grid[8*size+7] = ((bits >> 8) & 1) != 0
	grid[8*size+8] = ((bits >> 7) & 1) != 0
	grid[7*size+8] = ((bits >> 6) & 1) != 0
	for i := 0; i <= 5; i++ {
		grid[(5-i)*size+8] = ((bits >> uint(5-i)) & 1) != 0
	}
	// Second copy: bottom-left vertical (bits 14..8) + top-right horizontal (bits 7..0).
	for i := 0; i < 7; i++ {
		grid[(size-1-i)*size+8] = ((bits >> uint(14-i)) & 1) != 0
	}
	for i := 0; i < 8; i++ {
		grid[8*size+(size-8+i)] = ((bits >> uint(7-i)) & 1) != 0
	}
}

func qrPenalty(grid []bool, size int) int {
	pen := 0
	// Rule 1: 5+ adjacent same-color modules in row/col.
	for r := 0; r < size; r++ {
		runColor := grid[r*size]
		runLen := 1
		for c := 1; c < size; c++ {
			if grid[r*size+c] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					pen += 3 + (runLen - 5)
				}
				runColor = grid[r*size+c]
				runLen = 1
			}
		}
		if runLen >= 5 {
			pen += 3 + (runLen - 5)
		}
	}
	for c := 0; c < size; c++ {
		runColor := grid[c]
		runLen := 1
		for r := 1; r < size; r++ {
			if grid[r*size+c] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					pen += 3 + (runLen - 5)
				}
				runColor = grid[r*size+c]
				runLen = 1
			}
		}
		if runLen >= 5 {
			pen += 3 + (runLen - 5)
		}
	}
	// Rule 2: 2x2 same-color blocks.
	for r := 0; r < size-1; r++ {
		for c := 0; c < size-1; c++ {
			v := grid[r*size+c]
			if v == grid[r*size+c+1] && v == grid[(r+1)*size+c] && v == grid[(r+1)*size+c+1] {
				pen += 3
			}
		}
	}
	// Rule 4: dark/light balance.
	dark := 0
	for _, m := range grid {
		if m {
			dark++
		}
	}
	total := size * size
	pct := (dark * 100) / total
	diff := pct - 50
	if diff < 0 {
		diff = -diff
	}
	pen += (diff / 5) * 10
	return pen
}

// ToSVG renders a crisp vector SVG QR code with a 4-module ISO quiet zone.
func (q *QRCode) ToSVG(pixelSize int) string {
	const quiet = 4
	dim := q.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges">`, dim, dim, pixelSize, pixelSize)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, dim, dim)
	b.WriteString(`<path fill="#0a0e1a" d="`)
	for r := 0; r < q.Size; r++ {
		for c := 0; c < q.Size; c++ {
			if q.Modules[r*q.Size+c] {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", c+quiet, r+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}
