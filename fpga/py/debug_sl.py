#!/usr/bin/env python3
"""Debug helper: run the stateless verification with tracing, and compare
the compression count with the 1,578 the built-in record needs."""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from model import (sha, th16, adrs, nibbles16, words_to_bytes,
                   T_WOTS, T_LEAF, T_XMSS, T_FORS, T_ROOTS,
                   SL_FORS_TREES, SL_FORS_HEIGHT, SL_LAYERS, SL_XMSS_HEIGHT,
                   SL_CHAINS, SL_CHECKSUM_MAX, CHAIN_TOP)

ROM = os.path.join(os.path.dirname(HERE), "rtl", "record_rom_sl.v")


def parse():
    text = open(ROM).read()
    words = {}
    for m in re.finditer(r"11'd(\d+)\s*:\s*data\s*=\s*32'h([0-9a-fA-F]+)", text):
        words[int(m.group(1))] = int(m.group(2), 16)
    last = int(re.search(r"assign last = \(addr == 11'd(\d+)\)", text).group(1))
    return [words[k] for k in range(last + 1)]


def trace(words):
    C = 1
    R = words_to_bytes(words[0:4])
    pk_seed = words_to_bytes(words[4:8])
    sl_root = words_to_bytes(words[8:12])
    sf_root = words_to_bytes(words[12:16])
    msg = words_to_bytes(words[16:24])
    fors = [[words_to_bytes(words[24 + 56 * i + 4 * j:28 + 56 * i + 4 * j])
             for j in range(14)] for i in range(SL_FORS_TREES)]
    layers = [[words_to_bytes(words[584 + 176 * L + 4 * k:588 + 176 * L + 4 * k])
               for k in range(44)] for L in range(SL_LAYERS)]

    d1 = sha(R + pk_seed + sl_root + b"\x00\x00" + sf_root + msg)
    digest = sha(R + pk_seed + d1 + b"\x00" * 4)
    C += 4
    print("d1     ", " ".join(d1[i:i + 4].hex() for i in range(0, 32, 4)))
    print("digest ", " ".join(digest[i:i + 4].hex() for i in range(0, 32, 4)))
    bits = int.from_bytes(digest, "big")
    fsr = bits >> 126
    tree = (bits >> 80) & ((1 << 36) - 1)
    leaf = (bits >> 64) & 0x1FF
    print(f"fsr {fsr:033x} tree {tree:09x} leaf {leaf:03x}")
    print("tree by  BIP slices:", hex(int.from_bytes(digest[17:22], "big") % (1 << 36)))
    print("leaf by  BIP slices:", hex(int.from_bytes(digest[22:24], "big") % 512))
    print("fors indexes:", [(fsr >> (117 - 13 * i)) & 0x1FFF for i in range(SL_FORS_TREES)])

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
    for i, r in enumerate(roots):
        print(f"fors root {i}: {r.hex()}")

    posval = th16(pk_seed, adrs(0, tree, T_ROOTS, leaf) + b"".join(roots))
    C += 3
    print("fors value:", posval.hex())

    tr, lf = tree, leaf
    for layer in range(SL_LAYERS):
        lay = layers[layer]
        positions = nibbles16(posval)
        checksum = SL_CHECKSUM_MAX - sum(positions)
        positions += [(checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15]
        chains_here = sum(CHAIN_TOP - p for p in positions)
        C += chains_here
        tips = []
        for ci in range(SL_CHAINS):
            v = lay[ci]
            for j in range(positions[ci], CHAIN_TOP):
                v = th16(pk_seed, adrs(layer, tr, T_WOTS, lf, ci, j) + v)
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
        print(f"layer {layer}: sum(pos)={sum(positions[:-3])} cs={checksum:03x} "
              f"chain hashes={chains_here} tree={tr:09x} leaf={lf:03x} "
              f"root={node.hex()}")
        if layer == SL_LAYERS - 1:
            print("final vs sl_root:", node.hex(), sl_root.hex(),
                  "MATCH" if node == sl_root else "MISMATCH")
            return C
        posval = node
        lf = tr & 0x1FF
        tr >>= 9
    return C


if __name__ == "__main__":
    words = parse()
    C = trace(words)
    print(f"total compressions: {C} (the record needs 1578)")
