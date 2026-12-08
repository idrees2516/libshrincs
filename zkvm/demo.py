#!/usr/bin/env python3
"""
demo.py -- prove one SHA-256 compression inside the hash-based zkVM,
and check that a cheated trace is rejected.

The statement: for the public 55-byte message (padded to one block),
the public round constants and the standard initial value, the state
after the 64 rounds of SHA-256 is the claimed one -- i.e. the first
compression of hashlib.sha256(msg) was computed correctly.  The
message schedule is public (the verifier expands it itself); what the
proof proves is the expensive part, the 64 chained round updates.

    python3 demo.py
"""
import hashlib
import time

import air_sha256 as A
import stark


def public_for(msg):
    block = msg + b"\x80" + (len(msg) * 8).to_bytes(8, "big")
    assert len(block) == 64
    words = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(16)]
    states, _, _ = A.compress(A.IV, words)
    return {"block": block, "init": A.IV, "final": list(states[64])}, states


def main():
    msg = (b"zkvm: a hash-based proof of one SHA-256 compression" + b"....")[:55]
    assert len(msg) == 55
    digest = hashlib.sha256(msg).digest()
    print("statement: SHA-256 of a 55-byte message, first compression")
    print("digest: %s" % digest.hex())

    pub, states = public_for(msg)
    # the claim checks out against hashlib itself
    for i in range(8):
        assert (A.IV[i] + pub["final"][i]) & 0xFFFFFFFF == \
            int.from_bytes(digest[4 * i:4 * i + 4], "big")

    air = A.Sha256Air()
    params = stark.StarkParams(blowup=32, queries=24, final_size=32)

    print("\n== the honest proof ==")
    t0 = time.time()
    proof, oracle = stark.prove(air, pub, params)
    t_prove = time.time() - t0
    t1 = time.time()
    ok, why = stark.verify(air, pub, proof, oracle, params)
    t_verify = time.time() - t1
    print("prove %.1fs, verify %.1fs -> %s (%s)"
          % (t_prove, t_verify, ok, why))
    assert ok

    print("\n== a cheated trace: one state bit flipped before proving ==")
    # the cheating prover flips a bit of the state at a middle round and
    # runs the whole protocol on the tampered trace: the constraints it
    # breaks spread through the interpolation, and the random queries
    # land on them with overwhelming probability
    import numpy as np

    class CheatingAir(A.Sha256Air):
        def build_trace(self, pub):
            T = super().build_trace(pub).copy()
            T[33, A.BASE["e"] + 7] ^= 1      # round 33's e word, one bit
            return T

    cheat = CheatingAir()
    cproof, coracle = stark.prove(cheat, pub, params)
    ok2, why2 = stark.verify(cheat, pub, cproof, coracle, params)
    print("cheating proof -> %s (%s)" % (ok2, why2))
    assert not ok2

    print("\n== the same proof against a different claim ==")
    pub2 = dict(pub)
    pub2["final"] = list(pub["final"])
    pub2["final"][3] ^= 1
    ok3, why3 = stark.verify(air, pub2, proof, oracle, params)
    print("wrong claim -> %s (%s)" % (ok3, why3))
    assert not ok3

    print("\nZKVM PASS: the honest proof verifies, the cheats do not")


if __name__ == "__main__":
    main()
