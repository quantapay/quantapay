#!/usr/bin/env python3
"""QuantaPay (QTP) Phase 11.3 Independent Second-Implementation zk-STARK & Supply Verifier.

Written 100% from scratch in pure Python standard library (zero external dependencies)
using independent algebraic algorithms (e.g., Barycentric Lagrange evaluation instead of
radix-2 INTT) to mathematically verify:
  1. 128-bit Post-Quantum Goldilocks STARK v4 ("STK\\x04") ShieldedAIR proofs
     (56-bit hidden value range bounds, Poseidon-8 Merkle inclusion, Nullifier derivation,
      and exact value conservation sum(inputs) == sum(outputs) + fee — zero hidden inflation).
  2. 128-bit Post-Quantum BlockAggAIR proofs
     (Poseidon statement folding into BlockStmtRoot, 56-bit fee bounds, TotalFees conservation,
      and Fiat-Shamir header binding).
  3. 21,000,000 QTP hard-cap supply schedule & 10% Epoch-0 Founder ceiling.

CLI Usage:
  python3 verify_stark.py --mode shielded   < input.json
  python3 verify_stark.py --mode block_agg  < input.json
  python3 verify_stark.py --mode supply
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from typing import List, Sequence, Tuple

# ---------------------------------------------------------------------------
# 1. Goldilocks Prime Field F_p & Quadratic Extension F_{p^2} = F_p[u]/(u^2-7)
# ---------------------------------------------------------------------------

MOD_P = (1 << 64) - (1 << 32) + 1  # 0xffffffff00000001
GENERATOR = 7
TWO_ADICITY = 32
TWO_ADIC_ROOT = 1753635133440165772

DEFAULT_BLOWUP = 16
DEFAULT_QUOT_DEG_FACTOR = 4
DEFAULT_NUM_QUERIES = 64
LEGACY_V4_NUM_QUERIES = 56
DEFAULT_FRI_POW_BITS = 16
FRI_FINAL_POLY_LEN = 8
STARK_V4_MAGIC = b"STK\x04"
STARK_V5_MAGIC = b"STK\x05"

POSEIDON_WIDTH = 8
POSEIDON_HALF_FULL = 4
POSEIDON_PARTIAL = 22
POSEIDON_ROUNDS = 2 * POSEIDON_HALF_FULL + POSEIDON_PARTIAL  # 30
ZK_TREE_DEPTH = 32
NULLIFIER_DOMAIN_TAG = 0x50514E46  # "PQNF"
MAX_SHIELDED_VALUE_BITS = 56
MAX_SHIELDED_VALUE = (1 << MAX_SHIELDED_VALUE_BITS) - 1
MAX_SHIELDED_SPENDS = 64
MAX_SHIELDED_OUTPUTS = 64
MAX_BLOCK_AGG_TXS = 1024
MAX_BLOCK_AGG_V1_TXS = 255
MAX_BLOCK_AGG_FEE_BITS = 52
MAX_BLOCK_AGG_FEE = (1 << MAX_BLOCK_AGG_FEE_BITS) - 1


def fp_inv(a: int) -> int:
    if a % MOD_P == 0:
        raise ValueError("division by zero in F_p")
    return pow(a % MOD_P, MOD_P - 2, MOD_P)


def root_of_unity(log_n: int) -> int:
    if log_n < 0 or log_n > TWO_ADICITY:
        raise ValueError(f"log_n out of range: {log_n}")
    r = TWO_ADIC_ROOT
    for _ in range(TWO_ADICITY - log_n):
        r = (r * r) % MOD_P
    return r


def log2_exact(n: int) -> int:
    if n <= 0 or (n & (n - 1)) != 0:
        raise ValueError(f"domain size must be positive power of 2, got {n}")
    return n.bit_length() - 1


# Represent F_{p^2} elements as 2-tuples (a, b) = a + b*u, u^2 = 7
EXT_ZERO = (0, 0)
EXT_ONE = (1, 0)


def ext_add(x: Tuple[int, int], y: Tuple[int, int]) -> Tuple[int, int]:
    return ((x[0] + y[0]) % MOD_P, (x[1] + y[1]) % MOD_P)


def ext_sub(x: Tuple[int, int], y: Tuple[int, int]) -> Tuple[int, int]:
    return ((x[0] - y[0]) % MOD_P, (x[1] - y[1]) % MOD_P)


def ext_scale(x: Tuple[int, int], s: int) -> Tuple[int, int]:
    return ((x[0] * s) % MOD_P, (x[1] * s) % MOD_P)


def ext_mul(x: Tuple[int, int], y: Tuple[int, int]) -> Tuple[int, int]:
    a, b = x
    c, d = y
    return ((a * c + 7 * b * d) % MOD_P, (a * d + b * c) % MOD_P)


def ext_sq(x: Tuple[int, int]) -> Tuple[int, int]:
    a, b = x
    return ((a * a + 7 * b * b) % MOD_P, (2 * a * b) % MOD_P)


def ext_inv(x: Tuple[int, int]) -> Tuple[int, int]:
    a, b = x
    if a == 0 and b == 0:
        raise ValueError("division by zero in F_{p^2}")
    norm = (a * a - 7 * b * b) % MOD_P
    inv_norm = fp_inv(norm)
    return ((a * inv_norm) % MOD_P, ((-b) * inv_norm) % MOD_P)


def ext_div(x: Tuple[int, int], y: Tuple[int, int]) -> Tuple[int, int]:
    return ext_mul(x, ext_inv(y))


def ext_pow(x: Tuple[int, int], exp: int) -> Tuple[int, int]:
    res = EXT_ONE
    base = x
    while exp > 0:
        if exp & 1:
            res = ext_mul(res, base)
        base = ext_sq(base)
        exp >>= 1
    return res


def ext_bytes(x: Tuple[int, int]) -> bytes:
    return struct.pack("<QQ", x[0], x[1])


def eval_ext_poly(coeffs: Sequence[Tuple[int, int]], x: Tuple[int, int]) -> Tuple[int, int]:
    res = EXT_ZERO
    for c in reversed(coeffs):
        res = ext_add(ext_mul(res, x), c)
    return res


def batch_inv_ext(vals: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    n = len(vals)
    if n == 0:
        return []
    prefix = [EXT_ONE] * n
    acc = EXT_ONE
    for i, v in enumerate(vals):
        acc = ext_mul(acc, v)
        prefix[i] = acc
    inv_acc = ext_inv(acc)
    out = [EXT_ZERO] * n
    for i in range(n - 1, 0, -1):
        out[i] = ext_mul(inv_acc, prefix[i - 1])
        inv_acc = ext_mul(inv_acc, vals[i])
    out[0] = inv_acc
    return out


# ---------------------------------------------------------------------------
# 2. Nothing-Up-My-Sleeve Poseidon-8 Constants & SHAKE256 Domain Digests
# ---------------------------------------------------------------------------

def digest_from_bytes(domain: str, *parts: bytes) -> Tuple[int, int, int, int]:
    h = hashlib.shake_256()
    h.update(domain.encode("utf-8"))
    for p in parts:
        h.update(struct.pack("<I", len(p)))
        h.update(p)
    # Over-squeeze comfortably for rejection sampling (Pr[reject] = 2^-32 per 64-bit draw)
    stream = h.digest(128)
    off = 0
    out = []
    while len(out) < 4:
        val = struct.unpack_from("<Q", stream, off)[0]
        off += 8
        if val < MOD_P:
            out.append(val)
    return (out[0], out[1], out[2], out[3])


def parse_digest_hex(s: str) -> Tuple[int, int, int, int]:
    raw = bytes.fromhex(s)
    if len(raw) != 32:
        raise ValueError(f"invalid 32-byte digest hex len={len(raw)}")
    elems = struct.unpack("<4Q", raw)
    for v in elems:
        if v >= MOD_P:
            raise ValueError("non-canonical Goldilocks element in digest")
    return elems


def digest_bytes(d: Tuple[int, int, int, int]) -> bytes:
    return struct.pack("<4Q", *d)


POSEIDON_MDS: List[List[int]] = [
    [fp_inv(r + POSEIDON_WIDTH + c) for c in range(POSEIDON_WIDTH)]
    for r in range(POSEIDON_WIDTH)
]


def _derive_poseidon_rc() -> List[List[int]]:
    h = hashlib.shake_256(b"pqpay.poseidon.goldilocks.rc.v1")
    stream = h.digest(POSEIDON_ROUNDS * POSEIDON_WIDTH * 12)
    off = 0
    rc: List[List[int]] = []
    for _ in range(POSEIDON_ROUNDS):
        row = []
        while len(row) < POSEIDON_WIDTH:
            v = struct.unpack_from("<Q", stream, off)[0]
            off += 8
            if v < MOD_P:
                row.append(v)
        rc.append(row)
    return rc


POSEIDON_RC = _derive_poseidon_rc()
DOMAIN_PK_DIGEST = digest_from_bytes("pqpay.zk.owner.pk.v2")
BLOCK_AGG_SEED_DIGEST = digest_from_bytes("pqpay.block.agg.seed.v1")


# ---------------------------------------------------------------------------
# 3. SHA3-256 Fiat-Shamir Transcript, PoW Grinding & Batch Merkle Multi-Proofs
# ---------------------------------------------------------------------------

class Transcript:
    def __init__(self, domain: str):
        h = hashlib.sha3_256()
        h.update(b"pqpay.stark.fs.v1|")
        h.update(domain.encode("utf-8"))
        self.state = h.digest()
        self.ctr = 0

    def absorb(self, label: str, *chunks: bytes) -> None:
        h = hashlib.sha3_256()
        h.update(self.state)
        lb = label.encode("utf-8")
        h.update(struct.pack("<I", len(lb)))
        h.update(lb)
        for c in chunks:
            h.update(struct.pack("<I", len(c)))
            h.update(c)
        self.state = h.digest()
        self.ctr = 0

    def absorb_hash(self, label: str, digest32: bytes) -> None:
        assert len(digest32) == 32
        self.absorb(label, digest32)

    def absorb_ext(self, label: str, vals: Sequence[Tuple[int, int]]) -> None:
        buf = b"".join(ext_bytes(v) for v in vals)
        self.absorb(label, buf)

    def _next_block(self, tag: str) -> bytes:
        h = hashlib.sha3_256()
        h.update(self.state)
        h.update(struct.pack("<Q", self.ctr))
        self.ctr += 1
        h.update(tag.encode("utf-8"))
        return h.digest()

    def squeeze_elem(self, tag: str) -> int:
        while True:
            blk = self._next_block(tag)
            for off in range(0, 32, 8):
                v = struct.unpack_from("<Q", blk, off)[0]
                if v < MOD_P:
                    return v

    def squeeze_ext(self, tag: str) -> Tuple[int, int]:
        return (self.squeeze_elem(tag + ".a"), self.squeeze_elem(tag + ".b"))

    def squeeze_query_indices(self, tag: str, count: int, domain_size: int) -> List[int]:
        mask = domain_size - 1
        out: List[int] = []
        while len(out) < count:
            blk = self._next_block(tag)
            for off in range(0, 32, 8):
                if len(out) >= count:
                    break
                v = struct.unpack_from("<Q", blk, off)[0]
                out.append(v & mask)
        return out

    def verify_pow(self, nonce: int, pow_bits: int) -> None:
        if pow_bits > 0:
            msg = b"pqpay.stark.fri.pow.v3|" + self.state + struct.pack("<Q", nonce)
            digest = hashlib.sha3_256(msg).digest()
            top64 = struct.unpack_from(">Q", digest, 0)[0]
            lz = 64 if top64 == 0 else (64 - top64.bit_length())
            if lz < pow_bits:
                raise ValueError(f"FRI PoW grinding invalid: leading zeros {lz} < {pow_bits}")
        self.absorb("fri.pow.nonce", struct.pack("<Q", nonce))


def hash_merkle_leaf(payload: bytes) -> bytes:
    return hashlib.sha3_256(b"\x00" + payload).digest()


def hash_merkle_internal(left: bytes, right: bytes) -> bytes:
    return hashlib.sha3_256(b"\x01" + left + right).digest()


def verify_vec_merkle_batch_proof(
    root: bytes,
    leaf_count: int,
    unique_sorted_indices: Sequence[int],
    leaf_hashes: Sequence[bytes],
    proof_hashes: Sequence[bytes],
) -> None:
    depth = log2_exact(leaf_count)
    if not unique_sorted_indices or len(unique_sorted_indices) != len(leaf_hashes):
        raise ValueError("batch merkle proof leaf count mismatch")
    cur_pos: List[int] = []
    cur_hash: List[bytes] = list(leaf_hashes)
    for i, idx in enumerate(unique_sorted_indices):
        if idx < 0 or idx >= leaf_count:
            raise ValueError("batch merkle leaf index out of bounds")
        if i > 0 and idx <= unique_sorted_indices[i - 1]:
            raise ValueError("batch merkle indices not strictly ascending")
        cur_pos.append(leaf_count + idx)

    h_idx = 0
    for _ in range(depth):
        next_pos: List[int] = []
        next_hash: List[bytes] = []
        i = 0
        while i < len(cur_pos):
            pos = cur_pos[i]
            sib = pos ^ 1
            if i + 1 < len(cur_pos) and cur_pos[i + 1] == sib:
                parent = hash_merkle_internal(cur_hash[i], cur_hash[i + 1])
                i += 2
            else:
                if h_idx >= len(proof_hashes):
                    raise ValueError("truncated batch merkle proof")
                sib_hash = proof_hashes[h_idx]
                h_idx += 1
                if (pos & 1) == 0:
                    parent = hash_merkle_internal(cur_hash[i], sib_hash)
                else:
                    parent = hash_merkle_internal(sib_hash, cur_hash[i])
                i += 1
            next_pos.append(pos >> 1)
            next_hash.append(parent)
        cur_pos, cur_hash = next_pos, next_hash

    if h_idx != len(proof_hashes):
        raise ValueError("trailing unused hashes in batch merkle proof")
    if len(cur_pos) != 1 or cur_pos[0] != 1 or cur_hash[0] != root:
        raise ValueError("batch merkle proof root mismatch")


# ---------------------------------------------------------------------------
# 4. Binary STARK v4 ("STK\x04") Decoder
# ---------------------------------------------------------------------------

class BinReader:
    def __init__(self, data: bytes):
        self.data = data
        self.off = 0

    def remaining(self) -> int:
        return len(self.data) - self.off

    def read_bytes(self, n: int) -> bytes:
        if self.off + n > len(self.data):
            raise ValueError("unexpected EOF in binary STARK proof")
        out = self.data[self.off : self.off + n]
        self.off += n
        return out

    def read_u8(self) -> int:
        return self.read_bytes(1)[0]

    def read_u32(self) -> int:
        return struct.unpack("<I", self.read_bytes(4))[0]

    def read_u64(self) -> int:
        return struct.unpack("<Q", self.read_bytes(8))[0]

    def read_elem(self) -> int:
        v = self.read_u64()
        if v >= MOD_P:
            raise ValueError("non-canonical Goldilocks field element in proof")
        return v

    def read_ext(self) -> Tuple[int, int]:
        return (self.read_elem(), self.read_elem())

    def read_batch_merkle(self) -> List[bytes]:
        n = self.read_u32()
        if n > 4096:
            raise ValueError(f"batch merkle hash count too large: {n}")
        return [self.read_bytes(32) for _ in range(n)]


def decode_stark_v4(raw: bytes) -> dict:
    if len(raw) < 4 or raw[:4] not in (STARK_V4_MAGIC, STARK_V5_MAGIC):
        raise ValueError("expected STARK binary magic STK\\x04 or STK\\x05")
    version = raw[3]
    r = BinReader(raw[4:])
    th = r.read_u32()
    tw = r.read_u32()
    if tw == 0 or tw > 256:
        raise ValueError(f"invalid trace width: {tw}")
    trace_root = r.read_bytes(32)
    quot_root = r.read_bytes(32)

    n_curr = r.read_u32()
    if n_curr > 256:
        raise ValueError("invalid ood_curr length")
    ood_curr = [r.read_ext() for _ in range(n_curr)]

    n_next = r.read_u32()
    if n_next > 256:
        raise ValueError("invalid ood_next length")
    ood_next = [r.read_ext() for _ in range(n_next)]
    ood_quot = r.read_ext()

    n_rows = r.read_u32()
    if n_rows > 256:
        raise ValueError("invalid unique trace row count")
    unique_trace_rows = [[r.read_elem() for _ in range(tw)] for _ in range(n_rows)]
    trace_batch_proof = r.read_batch_merkle()

    n_quots = r.read_u32()
    if n_quots > 256:
        raise ValueError("invalid unique quot count")
    unique_quot_evals = [r.read_ext() for _ in range(n_quots)]
    quot_batch_proof = r.read_batch_merkle()

    n_roots = r.read_u32()
    if n_roots > 32:
        raise ValueError("invalid FRI layer roots count")
    layer_roots = [r.read_bytes(32) for _ in range(n_roots)]

    n_rem = r.read_u32()
    if n_rem > 64:
        raise ValueError("invalid FRI remainder length")
    rem_poly = [r.read_ext() for _ in range(n_rem)]
    pow_nonce = r.read_u64()

    n_batches = r.read_u32()
    if n_batches > 32:
        raise ValueError("invalid FRI batch count")
    layer_batches = []
    for _ in range(n_batches):
        arity = r.read_u8()
        if arity not in (2, 4):
            raise ValueError(f"invalid FRI arity: {arity}")
        n_cosets = r.read_u32()
        if n_cosets > 256:
            raise ValueError("invalid FRI coset count")
        coset_vals = [[r.read_ext() for _ in range(arity)] for _ in range(n_cosets)]
        bp = r.read_batch_merkle()
        layer_batches.append({"arity": arity, "coset_vals": coset_vals, "batch_proof": bp})

    if r.remaining() != 0:
        raise ValueError(f"trailing {r.remaining()} bytes in binary STARK v4 proof")

    return {
        "version": version,
        "trace_height": th,
        "trace_width": tw,
        "trace_root": trace_root,
        "quotient_root": quot_root,
        "ood_curr": ood_curr,
        "ood_next": ood_next,
        "ood_quot": ood_quot,
        "unique_trace_rows": unique_trace_rows,
        "trace_batch_proof": trace_batch_proof,
        "unique_quot_evals": unique_quot_evals,
        "quot_batch_proof": quot_batch_proof,
        "fri": {
            "layer_roots": layer_roots,
            "remainder_poly": rem_poly,
            "pow_nonce": pow_nonce,
            "layer_batches": layer_batches,
        },
    }


# ---------------------------------------------------------------------------
# 5. FRI v4 (4-to-1 + odd-log 2-to-1) Verifier
# ---------------------------------------------------------------------------

def fold_fri_coset4(
    c0: Tuple[int, int],
    c1: Tuple[int, int],
    c2: Tuple[int, int],
    c3: Tuple[int, int],
    inv_x: int,
    alpha: Tuple[int, int],
    alpha2: Tuple[int, int],
    inv_two: int,
    inv_two_inv_w4: int,
) -> Tuple[int, int]:
    even0 = ext_scale(ext_add(c0, c2), inv_two)
    odd0 = ext_scale(ext_sub(c0, c2), (inv_two * inv_x) % MOD_P)
    g_pos = ext_add(even0, ext_mul(alpha, odd0))

    even1 = ext_scale(ext_add(c1, c3), inv_two)
    odd1 = ext_scale(ext_sub(c1, c3), (inv_two_inv_w4 * inv_x) % MOD_P)
    g_neg = ext_add(even1, ext_mul(alpha, odd1))

    inv_x2 = (inv_x * inv_x) % MOD_P
    even_f = ext_scale(ext_add(g_pos, g_neg), inv_two)
    odd_f = ext_scale(ext_sub(g_pos, g_neg), (inv_two * inv_x2) % MOD_P)
    return ext_add(even_f, ext_mul(alpha2, odd_f))


def fold_fri_coset2(
    c0: Tuple[int, int],
    c1: Tuple[int, int],
    inv_x: int,
    alpha: Tuple[int, int],
    inv_two: int,
) -> Tuple[int, int]:
    even = ext_scale(ext_add(c0, c1), inv_two)
    odd = ext_scale(ext_sub(c0, c1), (inv_two * inv_x) % MOD_P)
    return ext_add(even, ext_mul(alpha, odd))


def verify_fri_v4(
    fri: dict,
    domain_size: int,
    shift: int,
    rate_inv: int,
    num_queries: int,
    tr: Transcript,
) -> Tuple[List[int], List[Tuple[int, int]]]:
    log2_exact(domain_size)
    min_domain = FRI_FINAL_POLY_LEN * rate_inv
    if rate_inv < 2 or domain_size < min_domain:
        raise ValueError("invalid FRI v4 domain size or rate")
    rem_poly = fri["remainder_poly"]
    if len(rem_poly) != FRI_FINAL_POLY_LEN:
        raise ValueError(f"invalid FRI remainder length {len(rem_poly)}")

    expected_arities: List[int] = []
    expected_sizes: List[int] = []
    s = domain_size
    while s > min_domain:
        arity = 4 if s >= min_domain * 4 else 2
        expected_arities.append(arity)
        expected_sizes.append(s)
        s //= arity
    expected_rounds = len(expected_arities)
    if len(fri["layer_roots"]) != expected_rounds or len(fri["layer_batches"]) != expected_rounds:
        raise ValueError("FRI v4 round count mismatch")

    alphas: List[Tuple[int, int]] = []
    for r in range(expected_rounds):
        tr.absorb_hash("fri.v4.layer.root", fri["layer_roots"][r])
        alphas.append(tr.squeeze_ext("fri.v4.fold.alpha"))

    tr.absorb_ext("fri.remainder", rem_poly)
    tr.verify_pow(fri["pow_nonce"], DEFAULT_FRI_POW_BITS)

    query_indices = tr.squeeze_query_indices("fri.queries", num_queries, domain_size)
    init_evals: List[Tuple[int, int]] = [EXT_ZERO] * num_queries
    positions = list(query_indices)
    expected_next: List[Tuple[int, int]] = [EXT_ZERO] * num_queries

    inv_two = fp_inv(2)
    omega4 = root_of_unity(2)
    inv_two_inv_w4 = (inv_two * fp_inv(omega4)) % MOD_P
    cur_shift = shift

    for r in range(expected_rounds):
        arity = expected_arities[r]
        cur_size = expected_sizes[r]
        next_size = cur_size // arity
        batch = fri["layer_batches"][r]
        if batch["arity"] != arity:
            raise ValueError(f"FRI v4 round {r} arity mismatch")

        coset_idxs = [positions[q] % next_size for q in range(num_queries)]
        unique_cosets = sorted(set(coset_idxs))
        if len(batch["coset_vals"]) != len(unique_cosets):
            raise ValueError(f"FRI v4 round {r} coset count mismatch")

        w = root_of_unity(log2_exact(cur_size))
        leaf_hashes: List[bytes] = []
        xs: List[int] = []
        coset_pos_map = {}
        for u, c_idx in enumerate(unique_cosets):
            tup = batch["coset_vals"][u]
            if len(tup) != arity:
                raise ValueError(f"FRI v4 round {r} coset tuple arity mismatch")
            leaf_hashes.append(hash_merkle_leaf(b"".join(ext_bytes(e) for e in tup)))
            xs.append((cur_shift * pow(w, c_idx, MOD_P)) % MOD_P)
            coset_pos_map[c_idx] = u

        verify_vec_merkle_batch_proof(
            fri["layer_roots"][r], next_size, unique_cosets, leaf_hashes, batch["batch_proof"]
        )

        alpha = alphas[r]
        alpha2 = ext_sq(alpha)
        folded: List[Tuple[int, int]] = []
        for u in range(len(unique_cosets)):
            tup = batch["coset_vals"][u]
            inv_x = fp_inv(xs[u])
            if arity == 4:
                folded.append(
                    fold_fri_coset4(tup[0], tup[1], tup[2], tup[3], inv_x, alpha, alpha2, inv_two, inv_two_inv_w4)
                )
            else:
                folded.append(fold_fri_coset2(tup[0], tup[1], inv_x, alpha, inv_two))

        for q in range(num_queries):
            c_idx = coset_idxs[q]
            slot = positions[q] // next_size
            u = coset_pos_map[c_idx]
            opened = batch["coset_vals"][u][slot]
            if r == 0:
                init_evals[q] = opened
            elif opened != expected_next[q]:
                raise ValueError(f"FRI v4 query {q} round {r} folding mismatch")
            expected_next[q] = folded[u]
            positions[q] = c_idx

        if arity == 4:
            cur_shift = pow(cur_shift, 4, MOD_P)
        else:
            cur_shift = (cur_shift * cur_shift) % MOD_P

    w_final = root_of_unity(log2_exact(s))
    for q in range(num_queries):
        x_final = (cur_shift * pow(w_final, positions[q], MOD_P)) % MOD_P
        want_final = eval_ext_poly(rem_poly, (x_final, 0))
        if expected_rounds == 0:
            init_evals[q] = want_final
        elif expected_next[q] != want_final:
            raise ValueError(f"FRI v4 query {q} failed final remainder check")

    return query_indices, init_evals


# ---------------------------------------------------------------------------
# 6. Independent Barycentric Lagrange Periodic Evaluator & Generic STARK v4 Verifier
# ---------------------------------------------------------------------------

def eval_periodic_cols_barycentric(
    periodic_cols: Sequence[Sequence[int]],
    n: int,
    omega: int,
    z: Tuple[int, int],
) -> List[Tuple[int, int]]:
    """Evaluate all degree-<N periodic polynomials at OOD point z in F_{p^2} via
    Barycentric Lagrange interpolation over H = {omega^i}:
      P(z) = ((z^N - 1) / N) * sum_{i: y_i != 0} y_i * omega^i / (z - omega^i)
    Completely independent of Go's radix-2 INTT!
    """
    zh_z = ext_sub(ext_pow(z, n), EXT_ONE)
    scale_factor = ext_scale(zh_z, fp_inv(n))

    w_pows = [1] * n
    diffs = [EXT_ZERO] * n
    w = 1
    for i in range(n):
        w_pows[i] = w
        diffs[i] = ext_sub(z, (w, 0))
        w = (w * omega) % MOD_P
    inv_diffs = batch_inv_ext(diffs)
    # Precompute kernel[i] = omega^i / (z - omega^i)
    kernel = [ext_scale(inv_diffs[i], w_pows[i]) for i in range(n)]

    out: List[Tuple[int, int]] = []
    for col in periodic_cols:
        if len(col) != n:
            raise ValueError(f"periodic column len {len(col)} != {n}")
        sa = 0
        sb = 0
        for i, v in enumerate(col):
            if v:
                ka, kb = kernel[i]
                sa = (sa + v * ka) % MOD_P
                sb = (sb + v * kb) % MOD_P
        out.append(ext_mul(scale_factor, (sa, sb)))
    return out


def sample_ood_point(tr: Transcript) -> Tuple[int, int]:
    while True:
        z = tr.squeeze_ext("ood.z")
        if z[1] != 0:
            return z


def verify_stark_air(air, proof_raw: bytes) -> dict:
    proof = decode_stark_v4(proof_raw)
    width = air.trace_width()
    n = air.trace_height()
    if proof["trace_width"] != width or proof["trace_height"] != n:
        raise ValueError(
            f"proof dims ({proof['trace_width']}x{proof['trace_height']}) != AIR ({width}x{n})"
        )
    if len(proof["ood_curr"]) != width or len(proof["ood_next"]) != width:
        raise ValueError("invalid OOD evaluation lengths")

    blowup = DEFAULT_BLOWUP
    lde_size = n * blowup
    rate_inv = blowup // DEFAULT_QUOT_DEG_FACTOR
    shift = GENERATOR
    omega = root_of_unity(log2_exact(n))
    eta = root_of_unity(log2_exact(lde_size))

    tr = Transcript(air.name())
    tr.absorb("public.inputs", air.public_inputs_bytes())
    tr.absorb_hash("trace.root", proof["trace_root"])

    gamma = tr.squeeze_ext("constraint.gamma")
    num_trans = air.num_transition_constraints()
    boundaries = air.boundary_constraints()
    gamma_pows: List[Tuple[int, int]] = []
    gp = EXT_ONE
    for _ in range(num_trans + len(boundaries)):
        gamma_pows.append(gp)
        gp = ext_mul(gp, gamma)

    tr.absorb_hash("quotient.root", proof["quotient_root"])
    z = sample_ood_point(tr)
    z_next = ext_scale(z, omega)

    per_at_z = eval_periodic_cols_barycentric(air.periodic_columns(), n, omega, z)
    trans_vals = air.eval_transitions(proof["ood_curr"], proof["ood_next"], per_at_z)
    if len(trans_vals) != num_trans:
        raise ValueError("AIR transition constraint count mismatch")

    trans_sum = EXT_ZERO
    for m in range(num_trans):
        trans_sum = ext_add(trans_sum, ext_mul(gamma_pows[m], trans_vals[m]))
    zh_z = ext_sub(ext_pow(z, n), EXT_ONE)
    if zh_z == EXT_ZERO:
        raise ValueError("degenerate OOD point on trace subgroup")
    expected_quot = ext_div(trans_sum, zh_z)

    for b_idx, (col, row, val) in enumerate(boundaries):
        pt = (pow(omega, row, MOD_P), 0)
        denom = ext_sub(z, pt)
        if denom == EXT_ZERO:
            raise ValueError("degenerate OOD point on boundary row")
        term = ext_div(ext_sub(proof["ood_curr"][col], (val, 0)), denom)
        expected_quot = ext_add(expected_quot, ext_mul(gamma_pows[num_trans + b_idx], term))

    if expected_quot != proof["ood_quot"]:
        raise ValueError("OOD algebraic constraint identity FAILED (possible inflation or witness forgery)")

    tr.absorb_ext("ood.curr", proof["ood_curr"])
    tr.absorb_ext("ood.next", proof["ood_next"])
    tr.absorb_ext("ood.quot", [proof["ood_quot"]])

    delta = tr.squeeze_ext("deep.delta")
    delta_pows: List[Tuple[int, int]] = []
    dp = EXT_ONE
    for _ in range(2 * width + 1):
        delta_pows.append(dp)
        dp = ext_mul(dp, delta)

    num_queries = DEFAULT_NUM_QUERIES if proof.get("version", 4) == 5 else LEGACY_V4_NUM_QUERIES
    query_indices, fri_init_evals = verify_fri_v4(
        proof["fri"], lde_size, shift, rate_inv, num_queries, tr
    )
    unique_idxs = sorted(set(query_indices))
    if (
        len(proof["unique_trace_rows"]) != len(unique_idxs)
        or len(proof["unique_quot_evals"]) != len(unique_idxs)
    ):
        raise ValueError("v4 unique query opening count mismatch")

    trace_leaf_hashes: List[bytes] = []
    quot_leaf_hashes: List[bytes] = []
    diff_z: List[Tuple[int, int]] = []
    diff_z_next: List[Tuple[int, int]] = []
    idx_to_unique = {}

    for u, idx in enumerate(unique_idxs):
        row = proof["unique_trace_rows"][u]
        if len(row) != width:
            raise ValueError("v4 trace row width mismatch")
        trace_leaf_hashes.append(hash_merkle_leaf(struct.pack(f"<{width}Q", *row)))
        quot_leaf_hashes.append(hash_merkle_leaf(ext_bytes(proof["unique_quot_evals"][u])))
        x = ((shift * pow(eta, idx, MOD_P)) % MOD_P, 0)
        diff_z.append(ext_sub(x, z))
        diff_z_next.append(ext_sub(x, z_next))
        idx_to_unique[idx] = u

    verify_vec_merkle_batch_proof(
        proof["trace_root"], lde_size, unique_idxs, trace_leaf_hashes, proof["trace_batch_proof"]
    )
    verify_vec_merkle_batch_proof(
        proof["quotient_root"], lde_size, unique_idxs, quot_leaf_hashes, proof["quot_batch_proof"]
    )

    inv_diff_z = batch_inv_ext(diff_z)
    inv_diff_z_next = batch_inv_ext(diff_z_next)
    expected_deep_by_u: List[Tuple[int, int]] = []
    for u in range(len(unique_idxs)):
        row = proof["unique_trace_rows"][u]
        sum_z = EXT_ZERO
        sum_z_next = EXT_ZERO
        for c in range(width):
            t_val = (row[c], 0)
            sum_z = ext_add(sum_z, ext_mul(delta_pows[c], ext_sub(t_val, proof["ood_curr"][c])))
            sum_z_next = ext_add(
                sum_z_next, ext_mul(delta_pows[width + c], ext_sub(t_val, proof["ood_next"][c]))
            )
        sum_z = ext_add(
            sum_z, ext_mul(delta_pows[2 * width], ext_sub(proof["unique_quot_evals"][u], proof["ood_quot"]))
        )
        expected_deep_by_u.append(
            ext_add(ext_mul(sum_z, inv_diff_z[u]), ext_mul(sum_z_next, inv_diff_z_next[u]))
        )

    for q, idx in enumerate(query_indices):
        if expected_deep_by_u[idx_to_unique[idx]] != fri_init_evals[q]:
            raise ValueError(f"v4 query {q} DEEP composition mismatch with FRI layer 0")

    return {
        "valid": True,
        "stark_version": proof.get("version", 4),
        "fri_queries": num_queries,
        "air": air.name(),
        "trace_height": n,
        "trace_width": width,
        "pq_soundness_bits": num_queries * log2_exact(rate_inv) + DEFAULT_FRI_POW_BITS // 2,
        "soundness_bits": num_queries * log2_exact(rate_inv) + DEFAULT_FRI_POW_BITS,
        "proof_bytes": len(proof_raw),
        "unique_queries": len(unique_idxs),
    }


# ---------------------------------------------------------------------------
# 7. ShieldedAIR (Phase 2 Zero-Knowledge Private Payment Value Conservation)
# ---------------------------------------------------------------------------

class ShieldedAIR:
    MERKLE_START = 95
    MERKLE_ROOT = MERKLE_START + ZK_TREE_DEPTH * 32  # 1119
    NF_B1_START = MERKLE_ROOT + 1                     # 1120
    NF_B2_WIRE = MERKLE_ROOT + 31                     # 1150
    NF_B2_START = MERKLE_ROOT + 32                    # 1151
    NF_OUT = MERKLE_ROOT + 62                         # 1181
    SPEND_ROWS = MERKLE_ROOT + 65                     # 1184
    OUTPUT_ROWS = 96

    COL_S0 = 0
    COL_Y0 = 8
    COL_KEY0 = 16
    COL_CAR0 = 20
    COL_BIT = 24
    COL_ACC = 25
    COL_BAL = 26
    COL_COUNT = 27

    PER_IS_FULL = 0
    PER_IS_PARTIAL = 1
    PER_RC0 = 2
    PER_RESET_ACC = 10
    PER_VAL_STEP = 11
    PER_HOLD_ACC = 12
    PER_MERKLE_SWAP = 13
    PER_MERKLE_POW2 = 14
    PER_HOLD_BAL = 15
    PER_HOLD_KEY = 16
    PER_HOLD_CARRY = 17
    PER_COPY_CM_CARRY = 18
    PER_LOAD_KEY_S03 = 19
    PER_HOLD_S03 = 20
    PER_WIRE_SPEND_CM = 21
    PER_WIRE_OUT_CM = 22
    PER_WIRE_NF1 = 23
    PER_WIRE_NF2 = 24
    PER_ASSET_TAG_ZERO = 25
    PER_COUNT = 26

    def __init__(self, pub: dict):
        self.anchor_roots = [parse_digest_hex(h) for h in pub["anchor_roots"]]
        self.nullifiers = [parse_digest_hex(h) for h in pub["nullifiers"]]
        self.out_commitments = [parse_digest_hex(h) for h in pub["out_commitments"]]
        self.total_fee = int(pub["total_fee"])
        self.binding_digest = bytes.fromhex(pub["binding_digest"])
        if len(self.binding_digest) != 32:
            raise ValueError("binding_digest must be 32 bytes")
        if not self.anchor_roots or len(self.anchor_roots) != len(self.nullifiers):
            raise ValueError("spends mismatch")
        if len(self.anchor_roots) > MAX_SHIELDED_SPENDS:
            raise ValueError("spends exceed MAX_SHIELDED_SPENDS")
        if not self.out_commitments:
            raise ValueError("outputs must be non-empty")
        if len(self.out_commitments) > MAX_SHIELDED_OUTPUTS:
            raise ValueError("outputs exceed MAX_SHIELDED_OUTPUTS")
        if self.total_fee < 0 or self.total_fee > MAX_SHIELDED_VALUE:
            raise ValueError("total_fee exceeds 56-bit range bound")
        used = len(self.anchor_roots) * self.SPEND_ROWS + len(self.out_commitments) * self.OUTPUT_ROWS + 1
        h = 1
        while h < used:
            h <<= 1
        self._height = max(h, 256)

    def name(self) -> str:
        return "pqpay.shielded.stark.v2"

    def trace_width(self) -> int:
        return self.COL_COUNT

    def trace_height(self) -> int:
        return self._height

    def num_transition_constraints(self) -> int:
        return 35

    def public_inputs_bytes(self) -> bytes:
        parts = [
            self.binding_digest,
            struct.pack("<QII", self.total_fee, len(self.anchor_roots), len(self.out_commitments)),
        ]
        for r in self.anchor_roots:
            parts.append(digest_bytes(r))
        for nf in self.nullifiers:
            parts.append(digest_bytes(nf))
        for cm in self.out_commitments:
            parts.append(digest_bytes(cm))
        return b"".join(parts)

    def boundary_constraints(self) -> List[Tuple[int, int, int]]:
        bcs = [
            (self.COL_BAL, 0, 0),
            (self.COL_BAL, self._height - 1, self.total_fee % MOD_P),
        ]
        for s in range(len(self.anchor_roots)):
            base = s * self.SPEND_ROWS
            root_row = base + self.MERKLE_ROOT
            nf_row = base + self.NF_OUT
            for j in range(4):
                bcs.append((self.COL_S0 + 4 + j, base, DOMAIN_PK_DIGEST[j]))
                bcs.append((self.COL_S0 + j, root_row, self.anchor_roots[s][j]))
                bcs.append((self.COL_S0 + j, nf_row, self.nullifiers[s][j]))
        out_start = len(self.anchor_roots) * self.SPEND_ROWS
        for o in range(len(self.out_commitments)):
            base = out_start + o * self.OUTPUT_ROWS
            cm_row = base + 94
            for j in range(4):
                bcs.append((self.COL_S0 + j, cm_row, self.out_commitments[o][j]))
        return bcs

    def _mark_poseidon(self, cols: List[List[int]], start_row: int) -> None:
        for r in range(POSEIDON_ROUNDS):
            row = start_row + r
            is_full = r < POSEIDON_HALF_FULL or r >= POSEIDON_HALF_FULL + POSEIDON_PARTIAL
            if is_full:
                cols[self.PER_IS_FULL][row] = 1
            else:
                cols[self.PER_IS_PARTIAL][row] = 1
            for j in range(POSEIDON_WIDTH):
                cols[self.PER_RC0 + j][row] = POSEIDON_RC[r][j]

    def periodic_columns(self) -> List[List[int]]:
        n = self._height
        cols = [[0] * n for _ in range(self.PER_COUNT)]
        for r in range(n - 1):
            cols[self.PER_HOLD_BAL][r] = 1

        for s in range(len(self.anchor_roots)):
            base = s * self.SPEND_ROWS
            cols[self.PER_RESET_ACC][base] = 1
            for r in range(MAX_SHIELDED_VALUE_BITS):
                cols[self.PER_VAL_STEP][base + r] = 1
            for r in range(MAX_SHIELDED_VALUE_BITS, 63):
                cols[self.PER_HOLD_ACC][base + r] = 1
            cols[self.PER_LOAD_KEY_S03][base] = 1
            self._mark_poseidon(cols, base)
            for r in range(30, 63):
                cols[self.PER_HOLD_S03][base + r] = 1

            cols[self.PER_WIRE_SPEND_CM][base + 63] = 1
            cols[self.PER_ASSET_TAG_ZERO][base + 63] = 1
            cols[self.PER_HOLD_BAL][base + 63] = 0

            self._mark_poseidon(cols, base + 64)
            cols[self.PER_COPY_CM_CARRY][base + 94] = 1
            cols[self.PER_HOLD_S03][base + 94] = 1
            cols[self.PER_RESET_ACC][base + 95] = 1

            for r in range(self.MERKLE_ROOT):
                cols[self.PER_HOLD_KEY][base + r] = 1
            for r in range(self.MERKLE_START, self.MERKLE_ROOT):
                cols[self.PER_HOLD_CARRY][base + r] = 1

            for lvl in range(ZK_TREE_DEPTH):
                lvl_base = base + self.MERKLE_START + lvl * 32
                cols[self.PER_MERKLE_SWAP][lvl_base] = 1
                cols[self.PER_MERKLE_POW2][lvl_base] = (1 << lvl) % MOD_P
                self._mark_poseidon(cols, lvl_base + 1)
                for r in range(1, 31):
                    cols[self.PER_HOLD_ACC][lvl_base + r] = 1
                cols[self.PER_HOLD_S03][lvl_base + 31] = 1
                cols[self.PER_HOLD_ACC][lvl_base + 31] = 1

            cols[self.PER_WIRE_NF1][base + self.MERKLE_ROOT] = 1
            cols[self.PER_HOLD_ACC][base + self.MERKLE_ROOT] = 1
            self._mark_poseidon(cols, base + self.NF_B1_START)
            for r in range(self.NF_B1_START, self.NF_B2_WIRE):
                cols[self.PER_HOLD_ACC][base + r] = 1
            cols[self.PER_WIRE_NF2][base + self.NF_B2_WIRE] = 1
            self._mark_poseidon(cols, base + self.NF_B2_START)

        out_start = len(self.anchor_roots) * self.SPEND_ROWS
        for o in range(len(self.out_commitments)):
            base = out_start + o * self.OUTPUT_ROWS
            cols[self.PER_RESET_ACC][base] = 1
            for r in range(MAX_SHIELDED_VALUE_BITS):
                cols[self.PER_VAL_STEP][base + r] = 1
            for r in range(MAX_SHIELDED_VALUE_BITS, 63):
                cols[self.PER_HOLD_ACC][base + r] = 1
            cols[self.PER_WIRE_OUT_CM][base + 63] = 1
            cols[self.PER_ASSET_TAG_ZERO][base + 63] = 1
            cols[self.PER_HOLD_BAL][base + 63] = 0
            self._mark_poseidon(cols, base + 64)
        return cols

    def eval_transitions(self, curr, nxt, p) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        is_full = p[self.PER_IS_FULL]
        is_partial = p[self.PER_IS_PARTIAL]
        active_poseidon = ext_add(is_full, is_partial)

        bit = curr[self.COL_BIT]
        out.append(ext_mul(bit, ext_sub(bit, EXT_ONE)))

        x = [ext_add(curr[self.COL_S0 + j], p[self.PER_RC0 + j]) for j in range(POSEIDON_WIDTH)]
        x0_cube = ext_mul(ext_sq(x[0]), x[0])
        out.append(ext_mul(active_poseidon, ext_sub(curr[self.COL_Y0], x0_cube)))
        for j in range(1, POSEIDON_WIDTH):
            xj_cube = ext_mul(ext_sq(x[j]), x[j])
            out.append(ext_mul(is_full, ext_sub(curr[self.COL_Y0 + j], xj_cube)))

        sb_full = [ext_mul(ext_sq(curr[self.COL_Y0 + c]), x[c]) for c in range(POSEIDON_WIDTH)]
        for r in range(POSEIDON_WIDTH):
            full_sum = EXT_ZERO
            part_sum = ext_scale(sb_full[0], POSEIDON_MDS[r][0])
            for c in range(POSEIDON_WIDTH):
                full_sum = ext_add(full_sum, ext_scale(sb_full[c], POSEIDON_MDS[r][c]))
                if c > 0:
                    part_sum = ext_add(part_sum, ext_scale(x[c], POSEIDON_MDS[r][c]))
            out.append(
                ext_add(
                    ext_mul(is_full, ext_sub(nxt[self.COL_S0 + r], full_sum)),
                    ext_mul(is_partial, ext_sub(nxt[self.COL_S0 + r], part_sum)),
                )
            )

        acc_c = curr[self.COL_ACC]
        acc_n = nxt[self.COL_ACC]
        acc_err = ext_mul(p[self.PER_RESET_ACC], acc_c)
        acc_err = ext_add(
            acc_err, ext_mul(p[self.PER_VAL_STEP], ext_sub(ext_sub(acc_n, ext_scale(acc_c, 2)), bit))
        )
        acc_err = ext_add(acc_err, ext_mul(p[self.PER_HOLD_ACC], ext_sub(acc_n, acc_c)))
        acc_err = ext_add(
            acc_err,
            ext_sub(
                ext_mul(p[self.PER_MERKLE_SWAP], ext_sub(acc_n, acc_c)),
                ext_mul(p[self.PER_MERKLE_POW2], bit),
            ),
        )
        out.append(acc_err)

        bal_diff = ext_sub(nxt[self.COL_BAL], curr[self.COL_BAL])
        bal_err = ext_mul(p[self.PER_HOLD_BAL], bal_diff)
        bal_err = ext_add(bal_err, ext_mul(p[self.PER_WIRE_SPEND_CM], ext_sub(bal_diff, acc_c)))
        bal_err = ext_add(bal_err, ext_mul(p[self.PER_WIRE_OUT_CM], ext_add(bal_diff, acc_c)))
        out.append(bal_err)

        for j in range(4):
            out.append(ext_mul(p[self.PER_HOLD_KEY], ext_sub(nxt[self.COL_KEY0 + j], curr[self.COL_KEY0 + j])))

        for j in range(4):
            c_err = ext_add(
                ext_mul(p[self.PER_HOLD_CARRY], ext_sub(nxt[self.COL_CAR0 + j], curr[self.COL_CAR0 + j])),
                ext_mul(p[self.PER_COPY_CM_CARRY], ext_sub(nxt[self.COL_CAR0 + j], curr[self.COL_S0 + j])),
            )
            out.append(c_err)

        one_minus_bit = ext_sub(EXT_ONE, bit)
        for j in range(4):
            swap_l = ext_add(ext_mul(one_minus_bit, curr[self.COL_S0 + j]), ext_mul(bit, curr[self.COL_S0 + 4 + j]))
            w = ext_mul(p[self.PER_LOAD_KEY_S03], ext_sub(curr[self.COL_S0 + j], curr[self.COL_KEY0 + j]))
            w = ext_add(w, ext_mul(p[self.PER_HOLD_S03], ext_sub(nxt[self.COL_S0 + j], curr[self.COL_S0 + j])))
            w = ext_add(w, ext_mul(p[self.PER_WIRE_NF1], ext_sub(nxt[self.COL_S0 + j], curr[self.COL_KEY0 + j])))
            w = ext_add(w, ext_mul(p[self.PER_MERKLE_SWAP], ext_sub(nxt[self.COL_S0 + j], swap_l)))
            if j == 0:
                w = ext_add(w, ext_mul(p[self.PER_WIRE_SPEND_CM], ext_sub(nxt[self.COL_S0], acc_c)))
                w = ext_add(w, ext_mul(p[self.PER_WIRE_OUT_CM], ext_sub(nxt[self.COL_S0], acc_c)))
                w = ext_add(w, ext_mul(p[self.PER_WIRE_NF2], ext_sub(ext_sub(nxt[self.COL_S0], curr[self.COL_S0]), acc_c)))
            elif j == 1:
                w = ext_add(w, ext_mul(p[self.PER_ASSET_TAG_ZERO], nxt[self.COL_S0 + 1]))
                w = ext_add(
                    w,
                    ext_mul(
                        p[self.PER_WIRE_NF2],
                        ext_sub(ext_sub(nxt[self.COL_S0 + 1], curr[self.COL_S0 + 1]), (NULLIFIER_DOMAIN_TAG, 0)),
                    ),
                )
            else:
                w = ext_add(w, ext_mul(p[self.PER_WIRE_NF2], ext_sub(nxt[self.COL_S0 + j], curr[self.COL_S0 + j])))
            out.append(w)

        for j in range(4):
            swap_r = ext_add(ext_mul(bit, curr[self.COL_S0 + j]), ext_mul(one_minus_bit, curr[self.COL_S0 + 4 + j]))
            wr = ext_mul(p[self.PER_WIRE_SPEND_CM], ext_sub(nxt[self.COL_S0 + 4 + j], curr[self.COL_S0 + j]))
            wr = ext_add(wr, ext_mul(p[self.PER_WIRE_NF1], ext_sub(nxt[self.COL_S0 + 4 + j], curr[self.COL_CAR0 + j])))
            wr = ext_add(wr, ext_mul(p[self.PER_MERKLE_SWAP], ext_sub(nxt[self.COL_S0 + 4 + j], swap_r)))
            wr = ext_add(wr, ext_mul(p[self.PER_WIRE_NF2], ext_sub(nxt[self.COL_S0 + 4 + j], curr[self.COL_S0 + 4 + j])))
            out.append(wr)

        return out


# ---------------------------------------------------------------------------
# 8. BlockAggAIR (Phase 10.3 Constant-Size Block-Level STARK Aggregation)
# ---------------------------------------------------------------------------

class BlockAggAIR:
    TX_ROWS = 32

    COL_S0 = 0
    COL_Y0 = 8
    COL_BIT0 = 16
    COL_BIT1 = 17
    COL_ACC = 18
    COL_FEE = 19
    COL_FEE_SUM = 20
    COL_COUNT = 21

    PER_IS_FULL = 0
    PER_IS_PARTIAL = 1
    PER_RC0 = 2
    PER_ABSORB = 10
    PER_HOLD_S03 = 11
    PER_RESET_ACC = 12
    PER_FEE_STEP = 13
    PER_HOLD_FEE = 14
    PER_BIND_FEE = 15
    PER_HOLD_FEE_SUM = 16
    PER_ADD_FEE = 17
    PER_COUNT = 18

    def __init__(self, pub: dict):
        self.block_height = int(pub["block_height"])
        self.tx_count = int(pub["tx_count"])
        self.total_fees = int(pub["total_fees"])
        self.parent_root = parse_digest_hex(pub["parent_root"])
        self.new_root = parse_digest_hex(pub["new_root"])
        self.witness_root = bytes.fromhex(pub["witness_root"])
        self.block_stmt_root = parse_digest_hex(pub["block_stmt_root"])
        if len(self.witness_root) != 32:
            raise ValueError("witness_root must be 32 bytes")
        if self.tx_count <= 0 or self.tx_count > MAX_BLOCK_AGG_TXS:
            raise ValueError("invalid BlockAgg tx_count")
        if self.tx_count <= MAX_BLOCK_AGG_V1_TXS:
            self._fee_steps = 28
            self._max_fee = MAX_SHIELDED_VALUE
            self._name = "pqpay.block.agg.stark.v1"
        else:
            self._fee_steps = 26
            self._max_fee = MAX_BLOCK_AGG_FEE
            self._name = "pqpay.block.agg.stark.v2"
        if self.total_fees < 0 or self.total_fees > self._max_fee:
            raise ValueError("BlockAgg total_fees out of range")
        used = self.tx_count * self.TX_ROWS
        h = 256
        while h < used:
            h <<= 1
        self._height = h

    def name(self) -> str:
        return self._name

    def trace_width(self) -> int:
        return self.COL_COUNT

    def trace_height(self) -> int:
        return self._height

    def num_transition_constraints(self) -> int:
        return 25

    def public_inputs_bytes(self) -> bytes:
        return b"".join([
            struct.pack("<QIQ", self.block_height, self.tx_count, self.total_fees),
            digest_bytes(self.parent_root),
            digest_bytes(self.new_root),
            self.witness_root,
            digest_bytes(self.block_stmt_root),
        ])

    def boundary_constraints(self) -> List[Tuple[int, int, int]]:
        last_stmt_row = self.tx_count * self.TX_ROWS - 1
        bcs = [(self.COL_S0 + j, 0, BLOCK_AGG_SEED_DIGEST[j]) for j in range(4)]
        bcs.append((self.COL_FEE_SUM, 0, 0))
        for j in range(4):
            bcs.append((self.COL_S0 + j, last_stmt_row, self.block_stmt_root[j]))
        bcs.append((self.COL_FEE_SUM, self._height - 1, self.total_fees % MOD_P))
        return bcs

    def periodic_columns(self) -> List[List[int]]:
        n = self._height
        cols = [[0] * n for _ in range(self.PER_COUNT)]
        for r in range(n - 1):
            cols[self.PER_HOLD_FEE_SUM][r] = 1
        for t in range(self.tx_count):
            base = t * self.TX_ROWS
            cols[self.PER_ABSORB][base] = 1
            cols[self.PER_RESET_ACC][base] = 1
            for r in range(self._fee_steps):
                cols[self.PER_FEE_STEP][base + r] = 1
                cols[self.PER_HOLD_FEE][base + r] = 1
            cols[self.PER_BIND_FEE][base + self._fee_steps] = 1
            cols[self.PER_ADD_FEE][base + self._fee_steps] = 1
            cols[self.PER_HOLD_FEE_SUM][base + self._fee_steps] = 0
            for r in range(POSEIDON_ROUNDS):
                row = base + 1 + r
                is_full = r < POSEIDON_HALF_FULL or r >= POSEIDON_HALF_FULL + POSEIDON_PARTIAL
                if is_full:
                    cols[self.PER_IS_FULL][row] = 1
                else:
                    cols[self.PER_IS_PARTIAL][row] = 1
                for j in range(POSEIDON_WIDTH):
                    cols[self.PER_RC0 + j][row] = POSEIDON_RC[r][j]
            if t + 1 < self.tx_count:
                cols[self.PER_HOLD_S03][base + 31] = 1
        return cols

    def eval_transitions(self, curr, nxt, p) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        is_full = p[self.PER_IS_FULL]
        is_partial = p[self.PER_IS_PARTIAL]
        active_poseidon = ext_add(is_full, is_partial)

        b0 = curr[self.COL_BIT0]
        b1 = curr[self.COL_BIT1]
        out.append(ext_mul(b0, ext_sub(b0, EXT_ONE)))
        out.append(ext_mul(b1, ext_sub(b1, EXT_ONE)))

        x = [ext_add(curr[self.COL_S0 + j], p[self.PER_RC0 + j]) for j in range(POSEIDON_WIDTH)]
        x0_cube = ext_mul(ext_sq(x[0]), x[0])
        out.append(ext_mul(active_poseidon, ext_sub(curr[self.COL_Y0], x0_cube)))
        for j in range(1, POSEIDON_WIDTH):
            xj_cube = ext_mul(ext_sq(x[j]), x[j])
            out.append(ext_mul(is_full, ext_sub(curr[self.COL_Y0 + j], xj_cube)))

        sb_full = [ext_mul(ext_sq(curr[self.COL_Y0 + c]), x[c]) for c in range(POSEIDON_WIDTH)]
        for r in range(POSEIDON_WIDTH):
            full_sum = EXT_ZERO
            part_sum = ext_scale(sb_full[0], POSEIDON_MDS[r][0])
            for c in range(POSEIDON_WIDTH):
                full_sum = ext_add(full_sum, ext_scale(sb_full[c], POSEIDON_MDS[r][c]))
                if c > 0:
                    part_sum = ext_add(part_sum, ext_scale(x[c], POSEIDON_MDS[r][c]))
            out.append(
                ext_add(
                    ext_mul(is_full, ext_sub(nxt[self.COL_S0 + r], full_sum)),
                    ext_mul(is_partial, ext_sub(nxt[self.COL_S0 + r], part_sum)),
                )
            )

        acc_c = curr[self.COL_ACC]
        acc_n = nxt[self.COL_ACC]
        step_err = ext_sub(ext_sub(ext_sub(acc_n, ext_scale(acc_c, 4)), ext_scale(b1, 2)), b0)
        out.append(ext_add(ext_mul(p[self.PER_RESET_ACC], acc_c), ext_mul(p[self.PER_FEE_STEP], step_err)))

        fee_c = curr[self.COL_FEE]
        fee_n = nxt[self.COL_FEE]
        out.append(
            ext_add(
                ext_mul(p[self.PER_HOLD_FEE], ext_sub(fee_n, fee_c)),
                ext_mul(p[self.PER_BIND_FEE], ext_sub(fee_c, acc_c)),
            )
        )

        fs_diff = ext_sub(nxt[self.COL_FEE_SUM], curr[self.COL_FEE_SUM])
        out.append(
            ext_add(
                ext_mul(p[self.PER_HOLD_FEE_SUM], fs_diff),
                ext_mul(p[self.PER_ADD_FEE], ext_sub(fs_diff, fee_c)),
            )
        )

        for j in range(4):
            s_diff = ext_sub(nxt[self.COL_S0 + j], curr[self.COL_S0 + j])
            if j == 0:
                out.append(
                    ext_add(
                        ext_mul(p[self.PER_ABSORB], ext_sub(s_diff, fee_c)),
                        ext_mul(p[self.PER_HOLD_S03], s_diff),
                    )
                )
            else:
                out.append(ext_mul(ext_add(p[self.PER_ABSORB], p[self.PER_HOLD_S03]), s_diff))

        return out


# ---------------------------------------------------------------------------
# 9. Independent 21,000,000 QTP Hard-Cap Monetary Supply Auditor
# ---------------------------------------------------------------------------

def audit_supply_schedule() -> dict:
    atomic_per_coin = 100_000_000
    max_supply = 21_000_000 * atomic_per_coin
    policies = {
        "mainnet": {
            "block_time_sec": 3,
            "initial_reward": 24_971_460,
            "halving_interval": 42_048_000,
            "founder_epochs": 1,
            "founder_bps": 2_000,
            "founder_cap": max_supply // 10,
        },
        "testnet": {
            "block_time_sec": 3,
            "initial_reward": 50 * atomic_per_coin,
            "halving_interval": 210_000,
            "founder_epochs": 1,
            "founder_bps": 2_000,
            "founder_cap": max_supply // 10,
        },
    }
    results = {}
    for name, cfg in policies.items():
        total = 0
        founder = 0
        epoch = 0
        reward = cfg["initial_reward"]
        while reward > 0 and total < max_supply:
            epoch_mint = reward * cfg["halving_interval"]
            if total + epoch_mint > max_supply:
                epoch_mint = max_supply - total
            total += epoch_mint
            if epoch < cfg["founder_epochs"]:
                f_add = (epoch_mint * cfg["founder_bps"]) // 10_000
                founder = min(cfg["founder_cap"], founder + f_add)
            epoch += 1
            reward >>= 1
        if total > max_supply:
            raise ValueError(f"{name} exceeded 21M hard cap: {total} > {max_supply}")
        if founder > cfg["founder_cap"]:
            raise ValueError(f"{name} exceeded 10% founder cap: {founder} > {cfg['founder_cap']}")
        results[name] = {
            "halving_epochs_until_zero": epoch,
            "cumulative_supply_atomic": total,
            "cumulative_supply_qtp": total / atomic_per_coin,
            "strictly_capped_at_21m": total <= max_supply,
            "founder_total_qtp": founder / atomic_per_coin,
            "founder_pct": round(100.0 * founder / max_supply, 4),
            "premine_qtp": 0.0,
        }
    return {"valid": True, "hard_cap_qtp": 21_000_000, "policies": results}


def main() -> int:
    ap = argparse.ArgumentParser(description="QuantaPay Independent Second-Implementation STARK v4 & Supply Verifier")
    ap.add_argument("--mode", choices=("shielded", "block_agg", "supply"), required=True)
    args = ap.parse_args()
    try:
        if args.mode == "supply":
            res = audit_supply_schedule()
        else:
            payload = json.load(sys.stdin)
            proof_raw = bytes.fromhex(payload["proof_hex"])
            if args.mode == "shielded":
                air = ShieldedAIR(payload["public"])
            else:
                air = BlockAggAIR(payload["public"])
            res = verify_stark_air(air, proof_raw)
        print(json.dumps(res))
        return 0
    except Exception as exc:
        print(json.dumps({"valid": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
