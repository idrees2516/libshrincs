#!/usr/bin/env python3
"""
gen_vectors.py -- the Ethereum test vectors, made from the same Python
model the FPGA lanes are checked against (fpga/py/model.py), so the
contract, the lanes and the model all answer the same questions.

Each case is a stateful signature split the way an integrator holds it:
the public key (pk_seed, sf_root, sl_root), the 32-byte message, and the
signature proper (the grinding counter, the leaf index and height, the
32 chain values, the authentication path).  `valid` is what the contract
must answer; the forged and malformed cases are refused by the same
computation that refuses them on the lanes.

Output: contracts/test/vectors.json
"""
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpga" / "py"))
import model

OUT = Path(__file__).resolve().parent / "test" / "vectors.json"


def hex16(b):
    assert len(b) == 16
    return "0x" + b.hex()


def hex32(b):
    assert len(b) == 32
    return "0x" + b.hex()


def case_from_words(words, valid, note):
    h = (words[24] >> 24) & 0xFF
    return {
        "note": note,
        "valid": valid,
        "pkSeed": hex16(model.words_to_bytes(words[4:8])),
        "sfRoot": hex16(model.words_to_bytes(words[8:12])),
        "slRoot": hex16(model.words_to_bytes(words[12:16])),
        "R": hex16(model.words_to_bytes(words[0:4])),
        "message": hex32(model.words_to_bytes(words[16:24])),
        "counter": words[24] & 0xFFFF,
        "leafIndex": "0x%016x" % ((words[25] << 32) | words[26]),
        "leafHeight": h,
        "chains": [hex16(model.words_to_bytes(words[28 + 4 * i:32 + 4 * i]))
                   for i in range(32)],
        "path": [hex16(model.words_to_bytes(words[156 + 4 * i:160 + 4 * i]))
                 for i in range(255 - h)],
    }


def main():
    rng = random.Random(20261208)
    cases = []

    # valid signatures at several leaf depths (the path length varies)
    for depth in (1, 2, 5, 8):
        words = model.sf_make(rng, depth)
        verdict, _ = model.sf_verify(words)
        assert verdict == 1
        cases.append(case_from_words(words, True,
                                     "valid signature, leaf depth %d" % depth))

    # an index too large for the depth: every hash right, only the final
    # range rule refuses it
    words = model.sf_make(rng, 3, out_of_range=True)
    verdict, _ = model.sf_verify(words)
    assert verdict == 0
    cases.append(case_from_words(words, False, "leaf index out of range"))

    # a forged chain value: refused after the full work
    words = model.sf_make(rng, 2)
    words[33] ^= 1 << 9
    verdict, _ = model.sf_verify(words)
    assert verdict == 0
    cases.append(case_from_words(words, False, "one bit of a chain value"))

    # the grinding counter off by one: refused before the work
    words = model.sf_make(rng, 2)
    words[24] = (words[24] & 0xFF00FFFF) | (((words[24] & 0xFFFF) + 1) & 0xFFFF)
    verdict, _ = model.sf_verify(words)
    assert verdict == 0
    cases.append(case_from_words(words, False, "the grinding counter off by one"))

    # the public key root: refused at the very end
    words = model.sf_make(rng, 2)
    words[9] ^= 1 << 7
    verdict, _ = model.sf_verify(words)
    assert verdict == 0
    cases.append(case_from_words(words, False, "the wrong public key root"))

    # a path one entry short: malformed for this leaf height
    words = model.sf_make(rng, 5)
    short = case_from_words(words, False, "the path one entry short")
    short["path"] = short["path"][:-1]
    cases.append(short)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(cases, indent=2) + "\n")
    print("wrote %d cases to %s" % (len(cases), OUT))


if __name__ == "__main__":
    main()
