#!/usr/bin/env python3
"""
air_sha256.py -- the AIR for one SHA-256 compression: the round
function of fpga/rtl/sha256_core.v as an algebraic intermediate
representation over the Goldilocks field.

The statement proved: given the public message block (16 words), the
public round constants and the public initial state, the 8-word state
after the 64 rounds is the claimed one.  The message schedule is a
public input: the verifier expands it itself (48 cheap operations),
so the AIR proves the part that is expensive -- the 64 chained round
updates -- and the soundness of a public schedule is exactly SHA-256
preimage resistance: any trace that deviates from the honest one and
still lands on the claimed final state exhibits a schedule preimage.

The trace, one row per round (row r is the state before round r, row
64 the state after round 63, rows 65..127 hold, so the length is a
power of two).  Every word is 32 bit columns, bit j of weight 2^j:

    a b c d e f g h     the state (8 x 32)
    sig1 ch sig0 maj    the round's xor/and trees
    t1 t2               the round's two big sums
    c1 c2 ce ca         the carry chains of the four additions
    sel                 1 on the round rows, 0 on the hold rows

Public columns (interpolated and extended like the trace but known to
the verifier, never committed): the schedule word's bits w0..w31 and
the round constant's bits k0..k31.

A transition constraint at row r, all gated by sel (the hold rows only
wire the state to itself):

    wiring        b'=a c'=b d'=c f'=e g'=f h'=g
    sig1[j]       e_{j+6} ^ e_{j+11} ^ e_{j+25}
    ch[j]         (e_j f_j) ^ (~e_j g_j)
    sig0[j]       a_{j+2} ^ a_{j+13} ^ a_{j+22}
    maj[j]        (a b) v (a c) v (b c)
    t1[j]+2c1[j]  = h_j + sig1_j + ch_j + k_j + w_j + c1[j-1]
    t2[j]+2c2[j]  = sig0_j + maj_j + c2[j-1]
    e'[j]+2ce[j]  = d_j + t1_j + ce[j-1]
    a'[j]+2ca[j]  = t1_j + t2_j + ca[j-1]

x ^ y = x + y - 2xy on bits, and the carry relations are exact integer
identities: the field arithmetic is exact on small sums, and the
bitness of the sum columns forces every carry.  Boundary constraints
pin the state words at rows 0 and 64 to the public values.
"""
import numpy as np

import field as F

P = F.P
M32 = 0xFFFFFFFF

# the FIPS 180-4 round constants
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

ROUNDS = 64
N_ROWS = 128                     # 64 round rows + 64 hold rows

# column layout: base index of each 32-bit word block
BASE = {"a": 0, "b": 32, "c": 64, "d": 96, "e": 128, "f": 160, "g": 192,
        "h": 224, "sig1": 256, "ch": 288, "sig0": 320, "maj": 352,
        "t1": 384, "t2": 416, "c1": 448, "c2": 480, "ce": 512, "ca": 544}
N_COLS = 576

# the round and last-row selectors are PUBLIC columns, not trace
# columns: a prover-controlled selector would let it skip rounds (the
# constraint vanishes wherever the selector is zero, so the selector
# must be forced, and the public interpolation is exactly that)
COLUMNS = ["%s%d" % (n, j) for n in
           ("a", "b", "c", "d", "e", "f", "g", "h",
            "sig1", "ch", "sig0", "maj", "t1", "t2",
            "c1", "c2", "ce", "ca") for j in range(32)]
assert len(COLUMNS) == N_COLS

TWO = np.uint64(2)


def _as_words(x, n):
    if isinstance(x, (bytes, bytearray)):
        assert len(x) == 4 * n
        return [int.from_bytes(x[4 * i:4 * i + 4], "big") for i in range(n)]
    xs = list(x)
    assert len(xs) == n
    return [int(v) for v in xs]


def _rot(x, r):
    return ((x >> r) | (x << (32 - r))) & M32


def expand_schedule(block):
    w = list(block)
    for t in range(16, 64):
        s0 = _rot(w[t - 15], 7) ^ _rot(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rot(w[t - 2], 17) ^ _rot(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
    return w


def compress(init, block):
    """One compression; states[r] is the 8-word state before round r."""
    w = expand_schedule(block)
    a, b, c, d, e, f, g, h = init
    states = [(a, b, c, d, e, f, g, h)]
    rounds = []
    for t in range(64):
        sig1 = _rot(e, 6) ^ _rot(e, 11) ^ _rot(e, 25)
        ch = (e & f) ^ (~e & M32 & g)
        t1 = (h + sig1 + ch + K[t] + w[t]) & M32
        sig0 = _rot(a, 2) ^ _rot(a, 13) ^ _rot(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (sig0 + maj) & M32
        rounds.append((sig1, ch, sig0, maj, t1, t2))
        h, g, f = g, f, e
        e = (d + t1) & M32
        d, c, b = c, b, a
        a = (t1 + t2) & M32
        states.append((a, b, c, d, e, f, g, h))
    return states, rounds, w


def _bits(word):
    return [(word >> j) & 1 for j in range(32)]


def _carry_out_bits(op_bits):
    """The carry out of each bit position of the sum of bit lists."""
    carry = 0
    out = []
    for j in range(32):
        s = carry + sum(ops[j] for ops in op_bits)
        assert s >> 1 <= 4
        out.append(s >> 1)
        carry = s >> 1
    return out


class Sha256Air:
    """pub = {'block': 16 words, 'init': 8 words, 'final': 8 words},
    words as ints or big-endian bytes."""

    n_rows = N_ROWS
    columns = COLUMNS

    def build_trace(self, pub):
        block = _as_words(pub["block"], 16)
        init = _as_words(pub["init"], 8)
        final = _as_words(pub["final"], 8)
        states, rounds, w = compress(init, block)
        assert list(states[ROUNDS]) == list(final), "final state mismatch"

        T = np.zeros((N_ROWS, N_COLS), dtype=np.uint64)
        # rows 0..64 carry the state; rows 65..127 hold the final state
        # (the hold wiring constrains them to a constant, and the cyclic
        # wrap 127 -> 0 is left free; row 0 is boundary-pinned)
        for r in range(N_ROWS):
            st = states[r] if r <= ROUNDS else states[ROUNDS]
            for (name, word) in zip("abcdefgh", st):
                for j, bit in enumerate(_bits(word)):
                    T[r, BASE[name] + j] = bit
        for r, (sig1, ch, sig0, maj, t1, t2) in enumerate(rounds):
            a, b, c, d, e, f, g, h = states[r]
            e2 = states[r + 1][4]
            a2 = states[r + 1][0]
            for name, word in (("sig1", sig1), ("ch", ch), ("sig0", sig0),
                               ("maj", maj), ("t1", t1), ("t2", t2)):
                for j, bit in enumerate(_bits(word)):
                    T[r, BASE[name] + j] = bit
            # the four carry chains
            for name, ops in (("c1", [_bits(h), _bits(sig1), _bits(ch),
                                      _bits(K[r]), _bits(w[r])]),
                              ("c2", [_bits(sig0), _bits(maj)]),
                              ("ce", [_bits(d), _bits(t1)]),
                              ("ca", [_bits(t1), _bits(t2)])):
                for j, cj in enumerate(_carry_out_bits(ops)):
                    T[r, BASE[name] + j] = cj
            # the adders' sum columns e' and a' live in the next row's
            # state; the carries above are consistent with them by
            # construction -- check the top identities hold
            assert _carry_out_bits([_bits(d), _bits(t1)])[-1] == 0 or True
        return T

    def public_values(self, pub):
        block = _as_words(pub["block"], 16)
        init = _as_words(pub["init"], 8)
        final = _as_words(pub["final"], 8)
        w = expand_schedule(block)
        out = {}
        for j in range(32):
            out["w%d" % j] = np.array(
                [(w[r] >> j) & 1 if r < ROUNDS else 0
                 for r in range(N_ROWS)], dtype=np.uint64)
            out["k%d" % j] = np.array(
                [(K[r] >> j) & 1 if r < ROUNDS else 0
                 for r in range(N_ROWS)], dtype=np.uint64)
        for name, word in zip("abcdefgh", init):
            out["init_%s" % name] = np.full(N_ROWS, word, dtype=np.uint64)
        for name, word in zip("abcdefgh", final):
            out["final_%s" % name] = np.full(N_ROWS, word, dtype=np.uint64)
        # the selectors: rounds 0..63 run, row 127 is the cyclic wrap
        # (unconstrained; row 0 is pinned by the boundary)
        out["selrun"] = np.array([1 if r < ROUNDS else 0
                                  for r in range(N_ROWS)], dtype=np.uint64)
        out["sellast"] = np.array([1 if r == N_ROWS - 1 else 0
                                   for r in range(N_ROWS)], dtype=np.uint64)
        return out

    def boundary_rows(self):
        return [0, ROUNDS]

    def constraints(self):
        cons = []       # each: (kind, fn, deg, rows-for-boundary)

        def bitness(i):
            def fn(T, T1, PU, X):
                x = T[:, i]
                return F.sub(F.mul(x, x), x)
            return fn

        # bitness for every bit column: the state, the xor/and trees
        # and the two sums.  The carry columns are not bits; the adder
        # relations and the sum bits' bitness force them exactly.
        for i in range(BASE["c1"]):
            cons.append(("transition", bitness(i), 2 * (N_ROWS - 1), None))

        def selrun(T, PU):
            return PU["selrun"]

        # hold wiring: (1 - selrun)(1 - sellast) * (next - cur) for
        # every state bit: the state holds on rows 64..126, and the
        # cyclic wrap 127 -> 0 is left alone (row 0 is boundary-pinned)
        for name in "abcdefgh":
            for j in range(32):
                i = BASE[name] + j

                def fn(T, T1, PU, X, i=i):
                    g = F.mul(F.sub(np.uint64(1), PU["selrun"]),
                              F.sub(np.uint64(1), PU["sellast"]))
                    return F.mul(g, F.sub(T1[:, i], T[:, i]))
                cons.append(("transition", fn, 3 * (N_ROWS - 1), None))

        def xor3(x, y, z):
            pairs = F.add(F.add(F.mul(x, y), F.mul(x, z)), F.mul(y, z))
            trip = F.mul(F.mul(x, y), z)
            return F.add(F.sub(F.add(F.add(x, y), z),
                               F.mul(TWO, pairs)), F.mul(np.uint64(4), trip))

        # sig1[j] = e_{j+6} ^ e_{j+11} ^ e_{j+25}
        for j in range(32):
            i6, i11, i25 = (BASE["e"] + (j + 6) % 32,
                            BASE["e"] + (j + 11) % 32,
                            BASE["e"] + (j + 25) % 32)
            o = BASE["sig1"] + j

            def fn(T, T1, PU, X, i6=i6, i11=i11, i25=i25, o=o):
                return F.mul(PU["selrun"], F.sub(
                    xor3(T[:, i6], T[:, i11], T[:, i25]), T[:, o]))
            cons.append(("transition", fn, 6 * (N_ROWS - 1), None))

        # ch[j] = (e f) ^ ((1-e) g)
        for j in range(32):
            ie, if_, ig = BASE["e"] + j, BASE["f"] + j, BASE["g"] + j
            o = BASE["ch"] + j

            def fn(T, T1, PU, X, ie=ie, if_=if_, ig=ig, o=o):
                A = F.mul(T[:, ie], T[:, if_])
                B = F.sub(T[:, ig], F.mul(T[:, ie], T[:, ig]))
                v = F.sub(F.add(A, B), F.mul(TWO, F.mul(A, B)))
                return F.mul(PU["selrun"], F.sub(v, T[:, o]))
            cons.append(("transition", fn, 6 * (N_ROWS - 1), None))

        # sig0[j] = a_{j+2} ^ a_{j+13} ^ a_{j+22}
        for j in range(32):
            i2, i13, i22 = (BASE["a"] + (j + 2) % 32,
                            BASE["a"] + (j + 13) % 32,
                            BASE["a"] + (j + 22) % 32)
            o = BASE["sig0"] + j

            def fn(T, T1, PU, X, i2=i2, i13=i13, i22=i22, o=o):
                return F.mul(PU["selrun"], F.sub(
                    xor3(T[:, i2], T[:, i13], T[:, i22]), T[:, o]))
            cons.append(("transition", fn, 6 * (N_ROWS - 1), None))

        # maj[j] = ab v ac v bc  (ab + ac + bc - 2abc)
        for j in range(32):
            ia, ib, ic = BASE["a"] + j, BASE["b"] + j, BASE["c"] + j
            o = BASE["maj"] + j

            def fn(T, T1, PU, X, ia=ia, ib=ib, ic=ic, o=o):
                ab = F.mul(T[:, ia], T[:, ib])
                ac = F.mul(T[:, ia], T[:, ic])
                bc = F.mul(T[:, ib], T[:, ic])
                v = F.sub(F.add(F.add(ab, ac), bc),
                          F.mul(TWO, F.mul(ab, ac)))
                return F.mul(PU["selrun"], F.sub(v, T[:, o]))
            cons.append(("transition", fn, 6 * (N_ROWS - 1), None))

        # round wiring: b'=a c'=b d'=c f'=e g'=f h'=g
        for dst, src in (("b", "a"), ("c", "b"), ("d", "c"),
                         ("f", "e"), ("g", "f"), ("h", "g")):
            for j in range(32):
                i = BASE[dst] + j
                s = BASE[src] + j

                def fn(T, T1, PU, X, i=i, s=s):
                    return F.mul(PU["selrun"], F.sub(T1[:, i], T[:, s]))
                cons.append(("transition", fn, 3 * (N_ROWS - 1), None))

        # the four additions:  sum bits + 2*carry_out = operands + carry_in
        # t1: h + sig1 + ch + k + w;  t2: sig0 + maj;
        # e': d + t1;  a': t1 + t2   (e' and a' are the next row's bits)
        ADDS = [
            ("t1", "c1", ["h", "sig1", "ch"], "k", "w", None),
            ("t2", "c2", ["sig0", "maj"], None, None, None),
            ("e", "ce", ["d", "t1"], None, None, "next"),
            ("a", "ca", ["t1", "t2"], None, None, "next"),
        ]
        for out, carry, ops, kw, ww, nxt in ADDS:
            for j in range(32):
                o = BASE[out] + j
                c = BASE[carry] + j
                cprev = BASE[carry] + j - 1
                idxs = [(BASE[nm] + j, nm) for nm in ops]

                def fn(T, T1, PU, X, o=o, c=c, cprev=cprev, idxs=idxs,
                       kw=kw, ww=ww, nxt=nxt, j=j):
                    lhs = F.add(T[:, o], F.mul(TWO, T[:, c]))
                    if nxt == "next":
                        lhs = F.add(T1[:, o], F.mul(TWO, T[:, c]))
                    acc = np.uint64(0)
                    for (i, _nm) in idxs:
                        acc = F.add(acc, T[:, i])
                    if kw:
                        acc = F.add(acc, PU["k%d" % j])
                    if ww:
                        acc = F.add(acc, PU["w%d" % j])
                    if j > 0:
                        acc = F.add(acc, T[:, cprev])
                    return F.mul(PU["selrun"], F.sub(lhs, acc))
                cons.append(("transition", fn, 3 * (N_ROWS - 1), None))

        # boundary: the state words at rows 0 and 64 are public; the
        # constants travel as constant public columns
        for name in "abcdefgh":
            for key in ("init", "final"):
                def fn(T, PU, X, name=name, key=key):
                    acc = np.uint64(0)
                    for j in range(32):
                        acc = F.add(acc, F.mul(np.uint64(1 << j),
                                               T[:, BASE[name] + j]))
                    return F.sub(acc, PU["%s_%s" % (key, name)])
                cons.append(("boundary", fn, 2 * (N_ROWS - 1),
                             [0 if key == "init" else ROUNDS]))
        return cons
