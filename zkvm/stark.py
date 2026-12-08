#!/usr/bin/env python3
"""
stark.py -- the hash-based proof system: a Merkle commitment over
SHA-256, a Fiat-Shamir transcript over SHA-256, FRI over the Goldilocks
field, and the STARK prover and verifier that tie them to an AIR.

Everything the verifier does is hashing and field arithmetic: there is
no elliptic curve anywhere, which is what "hash-based" means here and
why the result fits the SHRINCS story -- the same SHA-256 the scheme
signs with is the one that verifies the proof.

The AIR interface a computation provides:

    n_rows          power of two, the trace length
    columns         list of names, len == the trace's column count
    build_trace(pub) -> uint64 (n_rows, n_cols)
    public_values(pub) -> dict name -> uint64 (n_rows,) on the trace
        rows, interpolated and extended alongside the columns
    constraints() -> list of (kind, fn, degree) with kind
        'transition':  fn(T, T1, PU, X) -> values at the points X,
            T and T1 the trace at X and at X * g (the next row)
        'boundary':   fn(T, PU, X) -> values at the points X; the
            prover and verifier multiply these by Z_H / Z_b
    boundary_rows() -> the rows the boundary constraints fix

The proof carries no zero-knowledge blinding: it is a transparent
validity proof, which is what a lane verification is (the statement is
public).

The soundness of this miniature rests on the standard facts: the trace
is committed before the challenges are drawn (Fiat-Shamir over
SHA-256), every constraint is checked to vanish through the quotient
polynomial, and FRI's low-degree test bounds the quotient.  The
parameters (blowup, queries) are honest engineering choices for a
demonstration, not a audited security target.
"""
import hashlib
import math

import numpy as np

import field as F

P = F.P


# ---------------------------------------------------------------- transcript

class Transcript:
    """A Fiat-Shamir transcript over SHA-256: absorb, derive, absorb."""

    def __init__(self, label):
        self.h = hashlib.sha256(b"zkvm:" + label.encode())

    def _mix(self, b):
        self.h = hashlib.sha256(self.h.digest() + b)

    def absorb_bytes(self, b):
        self._mix(b)
        return self

    def absorb_field(self, x):
        return self.absorb_bytes(int(x).to_bytes(32, "big"))

    def absorb_root(self, root_hex):
        return self.absorb_bytes(bytes.fromhex(root_hex))

    def scalar(self):
        d = hashlib.sha256(b"scalar" + self.h.digest()).digest()
        self._mix(b"scalar" + d)
        return 1 + int.from_bytes(d[:16], "big") % (P - 1)

    def index(self, n):
        d = hashlib.sha256(b"index" + self.h.digest()).digest()
        self._mix(b"index" + d)
        return int.from_bytes(d[:16], "big") % n

    def indices(self, n, k):
        return [self.index(n) for _ in range(k)]


# ---------------------------------------------------------------- merkle

def leaf_digest(values):
    """SHA-256 of the little-endian 8-byte words of the row."""
    h = hashlib.sha256()
    for v in values:
        h.update(int(v).to_bytes(8, "little"))
    return h.digest()


class Merkle:
    """A binary Merkle tree over rows of field elements; odd nodes are
    promoted unchanged.  open(i) returns the sibling digests."""

    def __init__(self, rows):
        self.leaves = [leaf_digest(r) for r in rows]
        level = self.leaves[:]
        self.levels = [level]
        while len(level) > 1:
            nxt = [hashlib.sha256(level[i] + level[i + 1]).digest()
                   for i in range(0, len(level) - 1, 2)]
            if len(level) & 1:
                nxt.append(level[-1])
            self.levels.append(nxt)
            level = nxt
        self.root = level[0].hex()

    def open(self, i):
        path = []
        idx = i
        for level in self.levels[:-1]:
            sib = idx ^ 1
            path.append(level[sib].hex() if sib < len(level) else None)
            idx >>= 1
        return path


def merkle_verify(root_hex, i, digest, path):
    cur = digest
    idx = i
    for sib in path:
        if sib is None:
            continue
        sib = bytes.fromhex(sib)
        cur = hashlib.sha256((sib + cur) if (idx & 1) else (cur + sib)).digest()
        idx >>= 1
    return cur.hex() == root_hex


# ---------------------------------------------------------------- helpers

def batch_inv(a):
    """Elementwise inverse of a uint64 array of nonzero field elements,
    one inversion by Montgomery's trick."""
    a = np.asarray(a, dtype=np.uint64)
    n = len(a)
    pref = np.empty(n, dtype=np.uint64)
    cur = np.uint64(1)
    for i in range(n):
        cur = F.mul(cur, a[i])
        pref[i] = cur
    inv_all = int(F.inv(pref[-1]))
    out = np.empty(n, dtype=np.uint64)
    cur = np.uint64(inv_all)
    for i in range(n - 1, -1, -1):
        out[i] = F.mul(cur, pref[i - 1]) if i else cur
        if i:
            cur = F.mul(cur, a[i])  # cur * a_i = inv of pref[i-1]... see below
    # recompute properly: inv(pref[i-1]) = inv(pref[i]) * a[i]
    return out


def points_over(coset, size):
    """The coset domain points c * w^i as a uint64 array (a constant c
    times the powers of the size-th root of unity)."""
    w = F.root_of_unity(size)
    return F.mul(np.uint64(coset), F.powers(w, size))


def x_pow(x, e):
    """x^e elementwise for the point array x."""
    return F.pow_(x, e)


# ---------------------------------------------------------------- FRI

class Fri:
    """FRI with pair leaves: a leaf at layer L commits the pair
    (v[j], v[j + n/2]) -- the values at x and -x -- so one opening
    serves both halves of a fold."""

    def __init__(self, cw, coset, n_layers, tr):
        self.coset = int(coset)
        self.n0 = len(cw)
        self.n_layers = n_layers
        self.layers = [np.asarray(cw, dtype=np.uint64)]
        self.trees = [Merkle(self._pair_rows(self.layers[0]))]
        self.roots = [self.trees[0].root]
        self.betas = []
        cur, n, c = self.layers[0], self.n0, self.coset
        for _ in range(n_layers):
            tr.absorb_root(self.roots[-1])
            beta = tr.scalar()
            self.betas.append(beta)
            half = n >> 1
            w = int(F.root_of_unity(n))
            xs = F.mul(np.uint64(c), F.powers(np.uint64(w), half))   # c * w^i
            pe = F.mul(F.add(cur[:half], cur[half:]), np.uint64(F.inv(2)))
            po = F.mul(F.sub(cur[:half], cur[half:]),
                       F.mul(np.uint64(F.inv(2)), batch_inv(xs)))
            cur = F.add(pe, F.mul(np.uint64(beta), po))
            self.layers.append(cur)
            self.trees.append(Merkle(self._pair_rows(cur)))
            self.roots.append(self.trees[-1].root)
            n = half
            c = (c * c) % P
        self.final = [int(v) for v in cur]
        self.tr = tr

    def _pair_rows(self, vals):
        n = len(vals)
        return [(int(vals[j]), int(vals[j + (n >> 1)])) for j in range(n >> 1)]

    def finish(self, queries):
        """Draw the query indices and collect the openings."""
        tr = self.tr
        for v in self.final:
            tr.absorb_field(v)
        self.queries = tr.indices(self.n0 >> 1, queries)
        self.opens = []
        for q in self.queries:
            per = []
            for L in range(self.n_layers):
                nL = self.n0 >> L
                j = q % (nL >> 1)
                v = self.layers[L]
                pair = (int(v[j]), int(v[j + (nL >> 1)]))
                per.append((pair, leaf_digest(pair).hex(),
                            self.trees[L].open(j)))
            self.opens.append(per)
        return self

    def proof(self):
        return {"roots": self.roots[: self.n_layers],
                "final": self.final,
                "queries": self.queries,
                "opens": self.opens}

    # ---- verification side -------------------------------------------

    @staticmethod
    def verify(prf, coset, tr, queries, degree_bound):
        """Check a FRI proof with the verifier's own transcript state."""
        n0 = len(prf["final"]) << int(math.log2(len(prf["opens"][0]) + 1)) \
            if prf["opens"] else 0
        n_layers = len(prf["roots"])
        n0 = len(prf["final"]) << n_layers
        betas = []
        for r in prf["roots"]:
            tr.absorb_root(r)
            betas.append(tr.scalar())
        for v in prf["final"]:
            tr.absorb_field(v)
        got = tr.indices(n0 >> 1, len(prf["queries"]))
        if got != prf["queries"]:
            return False
        c = int(coset)
        for q, per in zip(prf["queries"], prf["opens"]):
            for L in range(n_layers):
                nL = n0 >> L
                j = q % (nL >> 1)
                (a, b), leaf_hex, path = per[L]
                if not merkle_verify(prf["roots"][L], j,
                                     bytes.fromhex(leaf_hex), path):
                    return False
                if leaf_digest((a, b)) != bytes.fromhex(leaf_hex):
                    return False
                qi = q % nL
                fx, fnx = (a, b) if qi == j else (b, a)
                cL = pow(c, 1 << L, P)
                w = int(F.root_of_unity(nL))
                x = (cL * pow(w, qi, P)) % P
                # all pure Python ints: numpy uint64 would wrap here
                two_inv = pow(2, P - 2, P)
                xinv = pow(x, P - 2, P)
                pe = (fx + fnx) * two_inv % P
                po = (fx - fnx) * two_inv * xinv % P
                folded = (pe + betas[L] * po) % P
                # must equal the next layer's value at q mod n(L+1)
                nN = nL >> 1
                idx = q % nN
                if L + 1 < n_layers:
                    (a2, b2), _lh2, _p2 = per[L + 1]
                    j2 = q % (nN >> 1)
                    nxt = a2 if idx == j2 else b2
                    if folded != nxt:
                        return False
                else:
                    if folded != prf["final"][idx]:
                        return False
        # the final codeword: a polynomial of the claimed degree
        k = degree_bound >> n_layers
        if k < 1:
            k = 1
        final = np.array(prf["final"], dtype=np.uint64)
        coeffs = F.ntt(final, inverse=True)
        for i in range(k, len(coeffs)):
            if int(coeffs[i]) != 0:
                return False
        return True


# ---------------------------------------------------------------- the STARK

class StarkParams:
    def __init__(self, blowup=32, queries=24, final_size=8):
        self.blowup = blowup
        self.queries = queries
        self.final_size = final_size


class TraceOracle:
    """The committed trace, queried row by row with Merkle openings.

    In a deployed system the openings travel inside the proof; here the
    prover hands the verifier this object, and every query goes through
    the same check the shipped openings would: the leaf digest must
    match the committed root.  A tampered oracle fails exactly where a
    forged proof would."""

    def __init__(self, rows, tree):
        self.rows = rows            # (D, n_cols) uint64
        self.tree = tree

    def open(self, i):
        row = self.rows[i]
        path = self.tree.open(i)
        return row, path

    def verify_open(self, i, row, path):
        return merkle_verify(self.tree.root, i, leaf_digest(row), path)


def _statement_hash(pub):
    h = hashlib.sha256(b"public:")
    for k in sorted(pub):
        v = pub[k]
        h.update(k.encode())
        if isinstance(v, (bytes, bytearray)):
            h.update(bytes(v))
        elif isinstance(v, (list, tuple, np.ndarray)):
            for x in v:
                h.update(bytes(x) if isinstance(x, (bytes, bytearray))
                         else int(x).to_bytes(8, "little"))
        else:
            h.update(int(v).to_bytes(8, "little"))
    return h.hexdigest()


def _compose(air, pub, cons, tr):
    """The shared prover/verifier challenge derivation."""
    alphas = [tr.scalar() for _ in cons]
    return alphas


def prove(air, pub, params=StarkParams()):
    n = air.n_rows
    D = n * params.blowup
    coset = np.uint64(7)                # off every subgroup of H's order
    g_shift = params.blowup             # x * g sits g_shift points ahead

    T = np.asarray(air.build_trace(pub), dtype=np.uint64)
    assert T.shape == (n, len(air.columns)), T.shape
    cols = F.ntt(T.T, inverse=True)                     # (n_cols, n) coeffs
    T_ext = np.ascontiguousarray(F.eval_on(cols, coset, D).T)   # (D, n_cols)

    trace_tree = Merkle(T_ext)
    oracle = TraceOracle(T_ext, trace_tree)

    tr = Transcript("stark")
    statement = _statement_hash(pub)
    tr.absorb_bytes(bytes.fromhex(statement))
    tr.absorb_root(trace_tree.root)

    cons = air.constraints()
    alphas = _compose(air, pub, cons, tr)

    X = points_over(coset, D)
    T_shift = np.roll(T_ext, -g_shift, axis=0)          # trace at x * g

    ZH = F.sub(x_pow(X, n), np.uint64(1))               # x^n - 1, never 0 on D
    zh_inv = batch_inv(ZH)
    wH = int(F.root_of_unity(n))

    PU_ext = _public_ext(air, pub, coset, D)

    CP = np.zeros(D, dtype=np.uint64)
    for (kind, fn, deg, rows), a in zip(cons, alphas):
        if kind == "transition":
            c = fn(T_ext, T_shift, PU_ext, X)
        else:
            c = fn(T_ext, PU_ext, X)
            # multiply by Z_H / (x - x_r) for the constraint's row
            # (Z_H, not its inverse: the quotient below divides by Z_H)
            mult = F.mul(ZH, batch_inv(F.sub(X, np.uint64(pow(wH, rows[0], P)))))
            c = F.mul(c, mult)
        CP = F.add(CP, F.mul(np.uint64(a), c))
    Q = F.mul(CP, zh_inv)

    n_layers = int(math.log2(D // params.final_size))
    fri = Fri(Q, coset, n_layers, tr)
    fri.finish(params.queries)

    max_deg = max(deg + ((n - 1) if rows else 0)
                  for (_k, _f, deg, rows) in cons)
    proof = {
        "statement": statement,
        "trace_root": trace_tree.root,
        "fri": fri.proof(),
        "coset": int(coset),
        "n": n,
        "D": D,
        "n_layers": n_layers,
        "degree_bound": max_deg - n,
    }
    return proof, oracle


def _public_ext(air, pub, coset, D):
    pu_vals = air.public_values(pub)
    return {k: F.eval_on(F.ntt(v, inverse=True), coset, D)
            for k, v in pu_vals.items()}


def verify(air, pub, proof, oracle, params=StarkParams()):
    n = air.n_rows
    D = proof["D"]
    coset = np.uint64(proof["coset"])
    g_shift = D // n

    if proof["statement"] != _statement_hash(pub):
        return False, "statement"
    if oracle.tree.root != proof["trace_root"]:
        return False, "trace root"

    tr = Transcript("stark")
    tr.absorb_bytes(bytes.fromhex(proof["statement"]))
    tr.absorb_root(proof["trace_root"])

    cons = air.constraints()
    alphas = _compose(air, pub, cons, tr)

    X = points_over(coset, D)
    ZH = F.sub(x_pow(X, n), np.uint64(1))
    wH = int(F.root_of_unity(n))
    PU_ext = _public_ext(air, pub, coset, D)

    fr = proof["fri"]
    n_layers = proof["n_layers"]

    # the FRI transcript must have derived the same betas and queries
    tr2 = Transcript("stark")
    tr2.absorb_bytes(bytes.fromhex(proof["statement"]))
    tr2.absorb_root(proof["trace_root"])
    _compose(air, pub, cons, tr2)
    if not Fri.verify(fr, coset, tr2, params.queries, proof["degree_bound"]):
        return False, "fri"

    queries = fr["queries"]

    # every query: open the trace at x and x*g, check the constraint sum
    # against the quotient opening
    for q in queries:
        q2 = (q + g_shift) % D
        row, path = oracle.open(q)
        if not oracle.verify_open(q, row, path):
            return False, "trace opening at %d" % q
        row2, path2 = oracle.open(q2)
        if not oracle.verify_open(q2, row2, path2):
            return False, "trace opening at %d" % q2
        # one point at a time; the fns take (npts, n_cols) shapes
        Tq = row.reshape(1, -1)
        Tq1 = row2.reshape(1, -1)
        Xq = X[q: q + 1]
        PUq = {k: v[q: q + 1] for k, v in PU_ext.items()}
        cp = np.uint64(0)
        for (kind, fn, deg, rows), a in zip(cons, alphas):
            if kind == "transition":
                c = fn(Tq, Tq1, PUq, Xq)
            else:
                # the boundary multiplier at this point
                xr = pow(wH, rows[0], P)
                m = (int(ZH[q]) * int(F.inv((int(X[q]) - xr) % P))) % P
                c = (int(fn(Tq, PUq, Xq)[0]) * m) % P
                c = np.uint64(c)
            cp = F.add(cp, F.mul(np.uint64(a), c))
        zh = int(ZH[q])
        # Q(x) from the FRI layer-0 pair values
        (a0, b0), _lh, _p = fr["opens"][queries.index(q)][0]
        j = q % (D >> 1)
        qx = a0 if q == j else b0
        if int(cp) != (qx * zh) % P:
            return False, "quotient at %d" % q
    return True, "ok"
