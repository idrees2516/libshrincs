#!/usr/bin/env python3
"""
field.py -- the Goldilocks prime field, p = 2^64 - 2^32 + 1, with the
vectorized arithmetic a STARK needs (numpy uint64 with the wraparound
corrections Goldilocks allows), the roots of unity for every power of
two up to 2^24, and the number-theoretic transform for interpolation
and evaluation.

Goldilocks is chosen for exactly the properties a hash-based proof
wants:

- 2^32 divides p - 1, so every transform size this project uses is
  covered;
- the values fit uint64, so the arithmetic is the machine's own;
- 7 generates the multiplicative group.

Conventions used by the transform helpers:

- `ntt(a)` is the forward transform: out[i] = sum_j a[j] * w^(i*j),
  that is, the values of the polynomial with coefficients a at the
  points w^i;
- `ntt(a, inverse=True)` is the interpolation: the coefficients of the
  polynomial hitting a[i] at w^i.
- All operations accept scalars and arrays alike.
"""
import numpy as np

P = 2**64 - 2**32 + 1          # a Python int; np.uint64(P) is valid
G = 7                          # a generator of F_p^*


def _u64(x):
    return np.uint64(x % P if isinstance(x, int) else x)


def add(a, b):
    """(a + b) mod p for any uint64 inputs, correcting the uint64 wrap."""
    a, b = _u64(a), _u64(b)
    with np.errstate(over="ignore"):
        t = a + b
        t = np.where(t < a, t + np.uint64(2**32 - 1), t)   # wrapped: + (2^64 - p)
        return np.where(t >= np.uint64(P), t - np.uint64(P), t)


def sub(a, b):
    """(a - b) mod p for any uint64 inputs, correcting the uint64 wrap."""
    a, b = _u64(a), _u64(b)
    with np.errstate(over="ignore"):
        t = a - b
        t = np.where(a < b, t - np.uint64(2**32 - 1), t)   # wrapped: + p = -(2^32-1)
        return t


def mul(a, b):
    """(a * b) mod p.  The 128-bit product is split into four 32-bit limb
    products (each fits uint64) and reassembled with 2^64 = 2^32 - 1 and
    2^96 = -1 (mod p)."""
    a, b = _u64(a), _u64(b)
    S32 = np.uint64(32)
    M32 = np.uint64(0xFFFFFFFF)
    T = np.uint64(2**32 - 1)
    with np.errstate(over="ignore"):
        a_hi, a_lo = a >> S32, a & M32
        b_hi, b_lo = b >> S32, b & M32
        hi = a_hi * b_hi              # < 2^64
        m1 = a_hi * b_lo
        m2 = a_lo * b_hi
        lo = a_lo * b_lo
        mid = add(m1, m2)             # (m1 + m2) mod p
        # hi * (2^32 - 1) mod p:  with hi = h_hi*2^32 + h_lo,
        #   hi*(2^32-1) = h_hi*(2^64 - 2^32) + h_lo*(2^32-1) = -h_hi + h_lo*(2^32-1)
        h_hi, h_lo = hi >> S32, hi & M32
        t_hi = sub(h_lo * T, h_hi)
        # mid * 2^32 mod p:  with mid = d_hi*2^32 + d_lo,
        #   mid*2^32 = d_hi*2^64 + d_lo*2^32 = d_hi*(2^32-1) + d_lo*2^32
        d_hi, d_lo = mid >> S32, mid & M32
        t_mid = add(d_hi * T, d_lo << S32)
        return add(add(t_hi, t_mid), lo)


def pow_(a, e):
    """a**e mod p for a nonnegative Python integer e."""
    r = _u64(1)
    b = _u64(a)
    while e:
        if e & 1:
            r = mul(r, b)
        b = mul(b, b)
        e >>= 1
    return r


def inv(a):
    """a**-1 mod p; a must be nonzero."""
    return pow_(a, P - 2)


def powers(base, n):
    """[base**0, base**1, ..., base**(n-1)] mod p, by repeated doubling."""
    out = np.array([_u64(1)])
    b = _u64(base)
    while len(out) < n:
        nxt = mul(out, b)      # out[i]*b^L for b == base^L
        b = mul(b, b)          # b -> b^(2L)
        out = np.concatenate([out, nxt])
    return out[:n]


# ---- roots of unity -------------------------------------------------------

_root_cache = {0: 1}


def root_of_unity(n):
    """A primitive n-th root of unity, n a power of two (as np.uint64)."""
    k = n.bit_length() - 1
    if k not in _root_cache:
        e = (P - 1) >> k
        _root_cache[k] = pow(G, e, P)
    return np.uint64(_root_cache[k])


# ---- the transform --------------------------------------------------------

def ntt(a, inverse=False):
    """The transform over the group of order len(a), a power of two.
    Vectorized over any leading axes: the last axis is transformed.

    forward:  out[..., i] = sum_j a[..., j] * w^(i*j)  (evaluate a poly)
    inverse:  the interpolating coefficients              (scaled by 1/n)
    """
    a = np.asarray(a, dtype=np.uint64)
    n = a.shape[-1]
    assert n & (n - 1) == 0, "size must be a power of two"
    if n == 1:
        return a.copy()
    w = int(root_of_unity(n))
    if inverse:
        w = pow(w, P - 2, P)
    # bit-reverse the last axis
    rev = _bit_reverse(n)
    a = a[..., rev]
    # vectorized Cooley-Tukey stages
    m = 2
    while m <= n:
        tw = powers(np.uint64(pow(w, n // m, P)), m // 2)   # (m/2,) twiddles
        v = a.reshape(-1, m)
        u = v[..., : m // 2].copy()         # a copy: the writes below alias v
        x = mul(v[..., m // 2:], tw)        # tw broadcasts
        v[..., : m // 2] = add(u, x)
        v[..., m // 2:] = sub(u, x)
        a = v.reshape(a.shape)
        m <<= 1
    if inverse:
        ninv = pow(n, P - 2, P)
        a = mul(a, _u64(ninv))
    return a


def _bit_reverse(n):
    rev = np.zeros(n, dtype=np.intp)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j |= bit
        rev[i] = j
    return rev


# ---- the helpers the STARK uses -------------------------------------------

def interpolate(values):
    """Coefficients of the polynomial hitting values[i] at w^i, where w
    has order len(values)."""
    return ntt(values, inverse=True)


def eval_on(coeffs, coset, size):
    """Values of coefficient-form polynomial(s) at the coset points
    coset * w^i (i = 0..size-1, w of order size).  The last axis holds
    the coefficients (any leading axes are columns); it is zero-padded
    to `size` first."""
    coeffs = np.asarray(coeffs, dtype=np.uint64)
    c = np.zeros(coeffs.shape[:-1] + (size,), dtype=np.uint64)
    c[..., : coeffs.shape[-1]] = coeffs
    twisted = mul(c, powers(coset, size))
    return ntt(twisted)          # forward: the values at w^i
