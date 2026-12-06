#!/usr/bin/env python3
"""Trace the stateful verification of a record hash by hash, in the order
the lane computes them, for diffing against the RTL probe output."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from model import (sha, th16, adrs, nibbles16, words_to_bytes,
                   T_CHAIN, T_TREE, T_GRIND, T_PK, CHAIN_TOP)

PROJ = os.path.dirname(HERE)


def load_hex(path):
    with open(path) as fh:
        return [int(line, 16) for line in fh if line.strip()]


def trace(words):
    R = words_to_bytes(words[0:4])
    pk_seed = words_to_bytes(words[4:8])
    sf_root = words_to_bytes(words[8:12])
    sl_root = words_to_bytes(words[12:16])
    msg = words_to_bytes(words[16:24])
    hdr = words[24]
    h = (hdr >> 24) & 0xFF
    counter = hdr & 0xFFFF
    idx = (words[25] << 32) | words[26]
    depth = 255 - h
    chains = [words_to_bytes(words[28 + 4 * i:32 + 4 * i]) for i in range(32)]
    path = [words_to_bytes(words[156 + 4 * i:160 + 4 * i]) for i in range(depth)]

    mid = sha(pk_seed + b"\x00" * 48)
    print(f"hash kind=0 (midstate)                      {mid.hex()}")
    leaf = h.to_bytes(1) + idx.to_bytes(8)
    d1 = sha(R + pk_seed + sf_root + leaf + b"\x00\x00" + sl_root + msg)
    print(f"hash kind=1 (D1)                            {d1.hex()}")
    digest = sha(R + pk_seed + d1 + leaf)
    print(f"hash kind=2 (D2)                            {digest.hex()}")
    ground = th16(pk_seed, leaf + bytes([T_GRIND]) + digest + b"\x00" * 8
                  + counter.to_bytes(2))
    print(f"hash kind=3 (grind)                         {ground.hex()}")
    p = nibbles16(ground)
    assert sum(p) == 240, sum(p)

    tips = []
    for i in range(32):
        v = chains[i]
        for j in range(p[i], CHAIN_TOP):
            v = th16(pk_seed, adrs(h, idx, T_CHAIN, 0, i, j) + v)
            print(f"hash kind=4 ci={i} cj={j}                    {v.hex()}")
        tips.append(v)
    node = th16(pk_seed, adrs(h, idx, T_PK) + b"".join(tips))
    print(f"hash kind=5 (leaf, T_sf)                    {node.hex()}")
    a = idx
    for level in range(depth):
        sib = path[level]
        pair = node + sib if (a & 1) == 0 else sib + node
        a >>= 1
        node = th16(pk_seed, adrs(h + level + 1, a, T_TREE) + pair)
        print(f"hash kind=6 (tree, level {level})           {node.hex()}")
    print(f"root {node.hex()} sf_root {sf_root.hex()} "
          f"{'MATCH' if node == sf_root else 'MISMATCH'}")


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "sf_d1"
    trace(load_hex(os.path.join(PROJ, "records", f"{name}.hex")))
