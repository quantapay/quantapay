package pqcrypto

import (
	"crypto/rand"
	"errors"
	"math/big"
)

// Pure-Go Ed25519 twisted Edwards curve arithmetic (-x^2 + y^2 = 1 + d*x^2*y^2 mod p)
// with zero external dependencies, supporting unclamped Monero scalars mod L for
// trustless QTP <-> XMR split-key atomic swaps (OpEd25519PubCheck).
//
// QuantaPay's own ledger, wallets, and consensus remain 100% Post-Quantum (FIPS 202/203/204
// + Goldilocks zk-STARKs); Ed25519 is isolated strictly to short-lived XMR bridge escrows.

var (
	edP       *big.Int // 2^255 - 19
	edL       *big.Int // 2^252 + 27742317777372353535851937790883648493
	edD       *big.Int // -121665 / 121666 mod p
	ed2D      *big.Int // 2 * d mod p
	edSqrtM1  *big.Int // 2^((p-1)/4) mod p (sqrt(-1) mod p)
	edPPlus3D *big.Int // (p + 3) / 8
	edBasePt  edExtPoint
)

// edExtPoint represents a point in extended homogeneous coordinates (X:Y:Z:T) where
// x = X/Z, y = Y/Z, x*y = T/Z on -x^2 + y^2 = 1 + d*x^2*y^2.
type edExtPoint struct {
	X, Y, Z, T *big.Int
}

func init() {
	one := big.NewInt(1)
	edP = new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	edL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

	// d = -121665 * inv(121666) mod p
	num := new(big.Int).Mod(big.NewInt(-121665), edP)
	denInv := new(big.Int).ModInverse(big.NewInt(121666), edP)
	edD = new(big.Int).Mod(new(big.Int).Mul(num, denInv), edP)
	ed2D = new(big.Int).Mod(new(big.Int).Lsh(edD, 1), edP)

	// sqrt(-1) = 2^((p-1)/4) mod p
	expM1 := new(big.Int).Rsh(new(big.Int).Sub(edP, one), 2)
	edSqrtM1 = new(big.Int).Exp(big.NewInt(2), expM1, edP)
	edPPlus3D = new(big.Int).Rsh(new(big.Int).Add(edP, big.NewInt(3)), 3)

	// Standard RFC 8032 / Monero basepoint B:
	// By = 4 * inv(5) mod p; Bx = positive (even) root.
	bx, _ := new(big.Int).SetString("15112221349535400772501151409588531511454012693041857206046113283949847762202", 10)
	by, _ := new(big.Int).SetString("46316835694926478169428394003475163141307993866256225615783033603165251855960", 10)
	edBasePt = edExtPoint{
		X: bx,
		Y: by,
		Z: big.NewInt(1),
		T: edMul(bx, by),
	}
}

func edIdentity() edExtPoint {
	return edExtPoint{
		X: big.NewInt(0),
		Y: big.NewInt(1),
		Z: big.NewInt(1),
		T: big.NewInt(0),
	}
}

func edMod(x *big.Int) *big.Int {
	r := new(big.Int).Mod(x, edP)
	if r.Sign() < 0 {
		r.Add(r, edP)
	}
	return r
}

func edAdd(a, b *big.Int) *big.Int { return edMod(new(big.Int).Add(a, b)) }
func edSub(a, b *big.Int) *big.Int { return edMod(new(big.Int).Sub(a, b)) }
func edMul(a, b *big.Int) *big.Int { return edMod(new(big.Int).Mul(a, b)) }

// Complete unified twisted Edwards point addition (a = -1, Hisil-Wong-Carter-Dawson 2008).
func edPointAdd(p, q edExtPoint) edExtPoint {
	a := edMul(edSub(p.Y, p.X), edSub(q.Y, q.X))
	b := edMul(edAdd(p.Y, p.X), edAdd(q.Y, q.X))
	c := edMul(edMul(p.T, ed2D), q.T)
	d := edMul(edMul(p.Z, big.NewInt(2)), q.Z)
	e := edSub(b, a)
	f := edSub(d, c)
	g := edAdd(d, c)
	h := edAdd(b, a)
	return edExtPoint{
		X: edMul(e, f),
		Y: edMul(g, h),
		Z: edMul(f, g),
		T: edMul(e, h),
	}
}

func edScalarMult(p edExtPoint, s *big.Int) edExtPoint {
	res := edIdentity()
	addend := p
	for i := 0; i < s.BitLen(); i++ {
		if s.Bit(i) == 1 {
			res = edPointAdd(res, addend)
		}
		addend = edPointAdd(addend, addend)
	}
	return res
}

func bigFromLE(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

func le32FromBig(x *big.Int) [32]byte {
	var out [32]byte
	be := x.Bytes()
	for i := 0; i < len(be) && i < 32; i++ {
		out[i] = be[len(be)-1-i]
	}
	return out
}

func edEncodePoint(p edExtPoint) [32]byte {
	zInv := new(big.Int).ModInverse(p.Z, edP)
	x := edMul(p.X, zInv)
	y := edMul(p.Y, zInv)
	out := le32FromBig(y)
	if x.Bit(0) == 1 {
		out[31] |= 0x80
	}
	return out
}

func edDecodePoint(in []byte) (edExtPoint, error) {
	if len(in) != 32 {
		return edExtPoint{}, errors.New("ed25519 point must be 32 bytes")
	}
	var cp [32]byte
	copy(cp[:], in)
	signX := (cp[31] >> 7) & 1
	cp[31] &^= 0x80
	y := bigFromLE(cp[:])
	if y.Cmp(edP) >= 0 {
		return edExtPoint{}, errors.New("non-canonical ed25519 y coordinate")
	}

	// x^2 = (y^2 - 1) / (d*y^2 + 1) mod p
	y2 := edMul(y, y)
	u := edSub(y2, big.NewInt(1))
	v := edAdd(edMul(edD, y2), big.NewInt(1))
	vInv := new(big.Int).ModInverse(v, edP)
	if vInv == nil {
		return edExtPoint{}, errors.New("singular ed25519 point")
	}
	x2 := edMul(u, vInv)

	var x *big.Int
	if x2.Sign() == 0 {
		if signX == 1 {
			return edExtPoint{}, errors.New("non-canonical zero x sign bit")
		}
		x = big.NewInt(0)
	} else {
		x = new(big.Int).Exp(x2, edPPlus3D, edP)
		if edMul(x, x).Cmp(x2) != 0 {
			x = edMul(x, edSqrtM1)
		}
		if edMul(x, x).Cmp(x2) != 0 {
			return edExtPoint{}, errors.New("bytes do not represent a valid ed25519 curve point")
		}
		if uint(x.Bit(0)) != uint(signX) {
			x = edSub(edP, x)
		}
	}

	// Verify point equation -x^2 + y^2 == 1 + d*x^2*y^2 mod p
	lhs := edSub(y2, edMul(x, x))
	rhs := edAdd(big.NewInt(1), edMul(edD, edMul(edMul(x, x), y2)))
	if lhs.Cmp(rhs) != 0 {
		return edExtPoint{}, errors.New("ed25519 curve equation check failed")
	}
	return edExtPoint{
		X: x,
		Y: y,
		Z: big.NewInt(1),
		T: edMul(x, y),
	}, nil
}

// Ed25519ReduceScalar reduces any little-endian byte slice modulo the Ed25519 subgroup
// order L (equivalent to Monero sc_reduce32 / sc_reduce).
func Ed25519ReduceScalar(raw []byte) [32]byte {
	s := new(big.Int).Mod(bigFromLE(raw), edL)
	return le32FromBig(s)
}

// Ed25519GenerateScalar returns a fresh cryptographically random canonical non-zero
// unclamped Monero/Ed25519 scalar in [1, L-1].
func Ed25519GenerateScalar() ([32]byte, error) {
	var buf [64]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return [32]byte{}, err
		}
		s := Ed25519ReduceScalar(buf[:])
		if bigFromLE(s[:]).Sign() > 0 {
			return s, nil
		}
	}
}

// Ed25519ScalarBaseMult computes P = s * B on Ed25519 for a canonical 32-byte
// little-endian scalar 0 < s < L (equivalent to Monero ge_scalarmult_base).
func Ed25519ScalarBaseMult(scalar32 []byte) ([32]byte, error) {
	if len(scalar32) != 32 {
		return [32]byte{}, errors.New("ed25519 scalar must be 32 bytes")
	}
	s := bigFromLE(scalar32)
	if s.Sign() <= 0 || s.Cmp(edL) >= 0 {
		return [32]byte{}, errors.New("ed25519 scalar must be canonical (0 < s < L)")
	}
	return edEncodePoint(edScalarMult(edBasePt, s)), nil
}

// Ed25519AddScalars returns (sA + sB) mod L in canonical 32-byte little-endian format
// (used to combine Monero split spend keys S = s_A + s_B mod L).
func Ed25519AddScalars(sA, sB []byte) ([32]byte, error) {
	if len(sA) != 32 || len(sB) != 32 {
		return [32]byte{}, errors.New("ed25519 scalars must be 32 bytes")
	}
	a := bigFromLE(sA)
	b := bigFromLE(sB)
	if a.Sign() <= 0 || a.Cmp(edL) >= 0 || b.Sign() <= 0 || b.Cmp(edL) >= 0 {
		return [32]byte{}, errors.New("non-canonical ed25519 scalar")
	}
	sum := new(big.Int).Mod(new(big.Int).Add(a, b), edL)
	if sum.Sign() == 0 {
		return [32]byte{}, errors.New("combined ed25519 scalar is zero")
	}
	return le32FromBig(sum), nil
}

// Ed25519AddPoints computes P = pA + pB on Ed25519 (used to construct the 2-of-2 shared
// Monero public spend key P = P_A + P_B without revealing either private scalar).
func Ed25519AddPoints(pA, pB []byte) ([32]byte, error) {
	ptA, err := edDecodePoint(pA)
	if err != nil {
		return [32]byte{}, err
	}
	ptB, err := edDecodePoint(pB)
	if err != nil {
		return [32]byte{}, err
	}
	return edEncodePoint(edPointAdd(ptA, ptB)), nil
}

func edIsIdentity(p edExtPoint) bool {
	if p.X == nil || p.Y == nil || p.Z == nil {
		return false
	}
	return edMod(p.X).Sign() == 0 && edMod(p.Y).Cmp(edMod(p.Z)) == 0
}

// Ed25519ValidatePoint checks that p32 is a valid canonically encoded, non-identity
// Ed25519 point strictly inside the prime-order subgroup (rejects all 8-torsion points).
func Ed25519ValidatePoint(p32 []byte) error {
	pt, err := edDecodePoint(p32)
	if err != nil {
		return err
	}
	if edIsIdentity(pt) {
		return errors.New("ed25519 identity point rejected")
	}
	if !edIsIdentity(edScalarMult(pt, edL)) {
		return errors.New("ed25519 point has non-trivial cofactor/torsion component")
	}
	return nil
}
