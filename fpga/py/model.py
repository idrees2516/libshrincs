#!/usr/bin/env python3
"""
A Python reference for SHRINCS verification, transcribed from the FPGA
lanes (rtl/sf_lane.v and rtl/sl_lane.v) so that records can be checked and
made before they are given to the RTL.

The lanes feed SHA-256 directly.  Every tweakable hash is the padded
pk_seed block followed by an address and a payload, so

    H(pk_seed, rest) = sha256(pk_seed + 48 zero bytes + rest)[:16]

and the message digest on each path is two plain SHA-256 calls whose
inputs the lanes splice together a byte at a time.  The 22-byte address is
a height (or layer), an 8-byte index, a type byte, and three payload
words, in that order.

The record layouts are the lanes' own, in 32-bit words, first byte of a
field in the top byte of its first word.

Stateful record (sf_lane.v):

    0..3     R            the signature's randomizer
    4..7     pk_seed      \\
    8..11    sf_root       > the public key
   12..15    sl_root      /
   16..23    message      32 bytes
   24        {leaf_height[7:0], 8'd0, counter[15:0]}
   25..26    leaf_index   64 bits
   27        unused
   28..155   the 32 chain values, 4 words each
   156..     the authentication path, 4 words per level

Stateless record (sl_lane.v), 1,464 words:

    0..3      R
    4..7      pk_seed
    8..11     sl_root
   12..15     sf_root
   16..23     message
   24..583    10 FORS trees: a value and 13 siblings each
   584..1463  5 hypertree layers: 35 chain values and 9 siblings each
"""
import hashlib

# ---------------------------------------------------------------- primitives


def sha(m):
    return hashlib.sha256(m).digest()


def u8(x):
    return bytes([x & 0xFF])


def u16(x):
    return (x & 0xFFFF).to_bytes(2, "big")


def u32(x):
    return (x & 0xFFFFFFFF).to_bytes(4, "big")


def u64(x):
    return (x & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")


def pad_pk_seed(pk_seed):
    """pk_seed padded with zero bytes to 64: the block the lanes precompute."""
    return pk_seed + b"\x00" * 48


def th(pk_seed, rest):
    """A full tweakable-hash call: 32 bytes out."""
    return sha(pad_pk_seed(pk_seed) + rest)


def th16(pk_seed, rest):
    """The value the lanes keep: the first 16 bytes."""
    return th(pk_seed, rest)[:16]


def adrs(height, index, typ, w1=0, w2=0, w3=0):
    """The 22-byte ADRS: height/layer, 8-byte index, type, three words."""
    return u8(height) + u64(index) + u8(typ) + u32(w1) + u32(w2) + u32(w3)


def nibbles16(b):
    """The 32 nibbles of a 16-byte value, most significant first."""
    out = []
    for x in b:
        out.append(x >> 4)
        out.append(x & 15)
    return out


def words_to_bytes(words):
    return b"".join(w.to_bytes(4, "big") for w in words)


def bytes_to_words(b):
    assert len(b) % 4 == 0
    return [int.from_bytes(b[4 * k:4 * k + 4], "big") for k in range(len(b) // 4)]


def crc32_words(words):
    """zlib's CRC-32 of the words, each most significant byte first, as the
    lane group computes it (started at all ones, finished by complement)."""
    crc = 0xFFFFFFFF
    for w in words:
        for byte in w.to_bytes(4, "big"):
            crc ^= byte
            for _ in range(8):
                crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


# ---------------------------------------------------------------- parameters

# stateless ADRS types
T_WOTS, T_LEAF, T_XMSS, T_FORS, T_ROOTS = 0, 1, 2, 3, 4
# stateful ADRS types (the two paths number their types separately)
T_CHAIN, T_PK, T_TREE, T_GRIND = 16, 17, 18, 22

CHAIN_TOP = 15                 # WOTS chain positions run 0..15
SF_CONSTANT_SUM = 240          # the stateful chains' positions must sum to this
SF_FIXED_WORDS = 156           # stateful record words before the path
SF_XMSS_HEIGHT = 255
SL_RECORD_WORDS = 1464
SL_FORS_TREES, SL_FORS_HEIGHT = 10, 13
SL_LAYERS, SL_XMSS_HEIGHT = 5, 9
SL_CHAINS, SL_MSG_CHAINS = 35, 32
SL_CHECKSUM_MAX = 480


# ---------------------------------------------------------------- stateful

def sf_verify(words):
    """Verify a stateful record as sf_lane does.  Returns (verdict,
    compressions): 1 accepted, 0 refused, 2 malformed."""
    C = 1                                   # the per-key midstate
    h = (words[24] >> 24) & 0xFF if len(words) > 24 else 0xFF
    depth = SF_XMSS_HEIGHT - h
    if (len(words) > 2047 or h == SF_XMSS_HEIGHT
            or len(words) != SF_FIXED_WORDS + 4 * depth):
        return 2, C

    R = words_to_bytes(words[0:4])
    pk_seed = words_to_bytes(words[4:8])
    sf_root = words_to_bytes(words[8:12])
    sl_root = words_to_bytes(words[12:16])
    msg = words_to_bytes(words[16:24])
    counter = words[24] & 0xFFFF
    idx = (words[25] << 32) | words[26]
    chains = [words_to_bytes(words[28 + 4 * i:32 + 4 * i]) for i in range(32)]
    path = [words_to_bytes(words[156 + 4 * i:160 + 4 * i]) for i in range(depth)]

    # message digest: K_D1 (inner) then K_D2 (outer), plain SHA-256
    leaf = u8(h) + u64(idx)
    d1 = sha(R + pk_seed + sf_root + leaf + b"\x00\x00" + sl_root + msg)
    digest = sha(R + pk_seed + d1 + leaf)
    C += 4

    # the grinding hash: 10-byte address, digest, 8 zero bytes, the counter
    ground = th16(pk_seed, u8(h) + u64(idx) + u8(T_GRIND) + digest
                  + b"\x00" * 8 + u16(counter))
    C += 1
    p = nibbles16(ground)
    if sum(p) != SF_CONSTANT_SUM:
        return 0, C

    # the 32 chains, from the signature's value to the top
    tips = []
    for i in range(32):
        v = chains[i]
        for j in range(p[i], CHAIN_TOP):
            v = th16(pk_seed, adrs(h, idx, T_CHAIN, 0, i, j) + v)
            C += 1
        tips.append(v)

    # the leaf: T_sf over the 512 bytes of tips
    node = th16(pk_seed, adrs(h, idx, T_PK) + b"".join(tips))
    C += 9

    # up the tree: H with FxmssTree(parent height, parent index)
    a = idx
    for level in range(depth):
        sib = path[level]
        pair = node + sib if (a & 1) == 0 else sib + node
        a >>= 1
        node = th16(pk_seed, adrs(h + level + 1, a, T_TREE) + pair)
        C += 1

    # the root against sf_root, and the leaf index must be in range
    ok = node == sf_root and (idx >> depth) == 0
    return (1 if ok else 0), C


def sf_make(rng, depth, idx=None, out_of_range=False):
    """Make a valid stateful record for a leaf at `depth` (255 - height).
    The chain secrets are drawn from `rng`; the public key root is derived
    from them, as a signer's would be.  With `out_of_range` the leaf index
    is too large for the depth: every hash is right, and only the final
    range rule refuses it."""
    h = SF_XMSS_HEIGHT - depth
    if idx is None:
        span = 1 << (depth if depth < 63 else 63)
        idx = rng.randrange(span)
    if out_of_range:
        idx |= (1 << min(depth, 63)) | (1 << min(depth, 62))
        idx &= (1 << 64) - 1
    pk_seed = rng.randbytes(16)
    R = rng.randbytes(16)
    sl_root = rng.randbytes(16)
    msg = rng.randbytes(32)

    # the chain tips: 15 hashes each, from random secrets
    secrets = [rng.randbytes(16) for _ in range(32)]
    tips = []
    for i in range(32):
        v = secrets[i]
        for j in range(CHAIN_TOP):
            v = th16(pk_seed, adrs(h, idx, T_CHAIN, 0, i, j) + v)
        tips.append(v)

    # the leaf, then the tree up to the root
    node = th16(pk_seed, adrs(h, idx, T_PK) + b"".join(tips))
    siblings = [rng.randbytes(16) for _ in range(depth)]
    a = idx
    for level in range(depth):
        sib = siblings[level]
        pair = node + sib if (a & 1) == 0 else sib + node
        a >>= 1
        node = th16(pk_seed, adrs(h + level + 1, a, T_TREE) + pair)
    sf_root = node

    # the message digest, then grind the counter to the constant sum
    leaf = u8(h) + u64(idx)
    d1 = sha(R + pk_seed + sf_root + leaf + b"\x00\x00" + sl_root + msg)
    digest = sha(R + pk_seed + d1 + leaf)
    counter = None
    for cand in range(1 << 16):
        ground = th16(pk_seed, u8(h) + u64(idx) + u8(T_GRIND) + digest
                      + b"\x00" * 8 + u16(cand))
        if sum(nibbles16(ground)) == SF_CONSTANT_SUM:
            counter = cand
            p = nibbles16(ground)
            break
    if counter is None:
        raise RuntimeError("grinding exhausted (practically impossible)")

    # the signature values: the secrets chained to each position
    sigs = []
    for i in range(32):
        v = secrets[i]
        for j in range(p[i]):
            v = th16(pk_seed, adrs(h, idx, T_CHAIN, 0, i, j) + v)
        sigs.append(v)

    words = (bytes_to_words(R) + bytes_to_words(pk_seed) + bytes_to_words(sf_root)
             + bytes_to_words(sl_root) + bytes_to_words(msg)
             + [(h << 24) | counter, idx >> 32, idx & 0xFFFFFFFF, 0]
             + [w for v in sigs for w in bytes_to_words(v)]
             + [w for v in siblings for w in bytes_to_words(v)])
    assert len(words) == SF_FIXED_WORDS + 4 * depth
    return words


# ---------------------------------------------------------------- stateless

def sl_verify(words):
    """Verify a stateless record as sl_lane does.  Returns (verdict,
    compressions)."""
    C = 1                                   # the per-key midstate
    if len(words) != SL_RECORD_WORDS:
        return 2, C
    R = words_to_bytes(words[0:4])
    pk_seed = words_to_bytes(words[4:8])
    sl_root = words_to_bytes(words[8:12])
    sf_root = words_to_bytes(words[12:16])
    msg = words_to_bytes(words[16:24])
    fors = [[words_to_bytes(words[24 + 56 * i + 4 * j:28 + 56 * i + 4 * j])
             for j in range(14)] for i in range(SL_FORS_TREES)]
    layers = [[words_to_bytes(words[584 + 176 * L + 4 * k:588 + 176 * L + 4 * k])
               for k in range(44)] for L in range(SL_LAYERS)]

    # message digest: K_D1 (inner) then K_D2 (outer)
    d1 = sha(R + pk_seed + sl_root + b"\x00\x00" + sf_root + msg)
    digest = sha(R + pk_seed + d1 + b"\x00" * 4)
    C += 4
    bits = int.from_bytes(digest, "big")
    fsr = bits >> 126                       # ten 13-bit FORS indexes, top first
    tree = (bits >> 80) & ((1 << 36) - 1)   # 36 of the next 40 bits
    leaf = (bits >> 64) & 0x1FF             # 9 of the 16 after

    # FORS: ten trees, a leaf and thirteen levels each
    roots = []
    for i in range(SL_FORS_TREES):
        idx13 = (fsr >> (117 - 13 * i)) & 0x1FFF
        tix = (i << 13) | idx13
        node = th16(pk_seed, adrs(0, tree, T_FORS, leaf, 0, tix) + fors[i][0])
        C += 1
        for level in range(1, SL_FORS_HEIGHT + 1):
            sib = fors[i][level]
            pair = sib + node if (tix & 1) else node + sib
            tix >>= 1
            node = th16(pk_seed, adrs(0, tree, T_FORS, leaf, level, tix) + pair)
            C += 1
        roots.append(node)

    # the ten roots to one value; that value is what layer 0 signs
    posval = th16(pk_seed, adrs(0, tree, T_ROOTS, leaf) + b"".join(roots))
    C += 3

    # five hypertree layers
    tr, lf = tree, leaf
    for layer in range(SL_LAYERS):
        lay = layers[layer]
        positions = nibbles16(posval)
        checksum = SL_CHECKSUM_MAX - sum(positions)
        positions += [(checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15]

        tips = []
        for ci in range(SL_CHAINS):
            v = lay[ci]
            for j in range(positions[ci], CHAIN_TOP):
                v = th16(pk_seed, adrs(layer, tr, T_WOTS, lf, ci, j) + v)
                C += 1
            tips.append(v)

        node = th16(pk_seed, adrs(layer, tr, T_LEAF, lf) + b"".join(tips))
        C += 10
        kx = lf
        for k in range(SL_XMSS_HEIGHT):
            sib = lay[35 + k]
            pair = sib + node if (kx & 1) else node + sib
            kx >>= 1
            node = th16(pk_seed, adrs(layer, tr, T_XMSS, 0, k + 1, kx) + pair)
            C += 1

        if layer == SL_LAYERS - 1:
            return (1 if node == sl_root else 0), C
        posval = node                        # the next layer signs this root
        lf = tr & 0x1FF
        tr >>= 9

    raise AssertionError("unreachable")
