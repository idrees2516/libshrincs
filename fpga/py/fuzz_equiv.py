#!/usr/bin/env python3
"""
fuzz_equiv.py -- randomized equivalence check between the FPGA lanes and
the Python reference (model.py), one bench run per lane kind and slot
count.

For every case the model both builds the record and says what the lanes
must answer: valid records (made by the model's signer, which is how the
bench records were made), forgeries (one to three bits of a chain value,
a sibling, the message, the public key or the counter), malformed
records (the wrong length for their leaf height), and -- for the
stateless kind -- bit flips of the built-in record, which the model
verifies end to end.  The bench (sim/tb_fuzz.v) loads each record into
the lane group by the host path, lets every lane run it, and prints the
group's published counts; this script checks them against the model's
verdict, with ld_expect set to the same verdict so a disagreement also
shows up in n_bad, and against the CRC-32 of the words the lanes were
given.

Verdicts are compared, not clock counts: the slots a lane has change
only when the work is done, never what it computes.
"""
import argparse
import os
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model

HERE = Path(__file__).resolve().parent
FPGA = HERE.parent
IVERILOG = os.environ.get("IVERILOG", "iverilog")
VVP = os.environ.get("VVP", "vvp")

V_REJECT, V_PASS, V_FORMAT = 0, 1, 2


def write_words(path, words):
    with open(path, "w") as f:
        for w in words:
            f.write("%08x\n" % w)


def sf_cases(rng, n):
    """Random stateful cases: (words, model verdict) pairs."""
    out = []
    for _ in range(n):
        kind = rng.random()
        depth = rng.choice([1, 1, 2, 3, 5, 8, 12])
        if kind < 0.55:
            words = model.sf_make(rng, depth)                     # valid
            if rng.random() < 0.06:                               # index out of range
                words = model.sf_make(rng, depth, out_of_range=True)
        else:
            words = model.sf_make(rng, depth)
            if kind < 0.75:                                       # a forgery
                nbits = rng.randint(1, 3)
                for _ in range(nbits):
                    w = rng.randrange(28, len(words))             # chains or path
                    words[w] ^= 1 << rng.randrange(32)
            elif kind < 0.85:                                     # the public key or header
                w = rng.randrange(0, 28)
                words[w] ^= 1 << rng.randrange(32)
            elif kind < 0.95:                                     # the wrong length
                words = words[:-4 * rng.randint(1, 2)]
            else:                                                 # leaf height 255
                words[24] = (255 << 24) | (words[24] & 0xFFFF)
        verdict, _c = model.sf_verify(words)
        out.append((words, verdict))
    return out


def sl_cases(rng, n):
    """Random stateless cases: bit flips of the built-in record."""
    base = [int(x, 16) for x in
            (FPGA / "records" / "sl_record.hex").read_text().split()]
    assert model.sl_verify(base)[0] == V_PASS
    out = []
    for _ in range(n):
        words = list(base)
        if rng.random() < 0.25:
            out.append((words, V_PASS))
            continue
        for _ in range(rng.randint(1, 3)):
            words[rng.randrange(len(words))] ^= 1 << rng.randrange(32)
        verdict, _c = model.sl_verify(words)
        out.append((words, verdict))
    return out


def run_bench(stateless, nslot, cases):
    """One iverilog + vvp run.  Returns the parsed CASE lines."""
    build = FPGA / "build"
    build.mkdir(exist_ok=True)
    # two words a case: the record's last word, and the verdict the model
    # expects (also given to the group as ld_expect, so a disagreement
    # shows up in n_bad as well as in the verdict counts)
    write_words(build / "fuzz_meta.hex",
                [x for words, v in cases for x in (len(words) - 1, v)])
    for i, (words, _v) in enumerate(cases):
        write_words(build / ("fuzz_rec_%d.hex" % i), words)

    top = "tb_fuzz"
    vvp = build / "fuzz.vvp"
    subprocess.run([IVERILOG, "-g2012", "-Isim", "-o", str(vvp),
                    "-P", "%s.STATELESS=%d" % (top, 1 if stateless else 0),
                    "-P", "%s.NSLOT=%d" % (top, nslot),
                    "-P", "%s.CASES=%d" % (top, len(cases)),
                    "sim/tb_fuzz.v", "rtl/crc32_word.v", "rtl/lane_group.v",
                    "rtl/sf_lane.v", "rtl/sl_lane.v", "rtl/sha256_core.v",
                    "rtl/sf_ram.v", "rtl/record_rom.v", "rtl/record_rom_sl.v"],
                   check=True, cwd=FPGA)
    out = subprocess.run([str(VVP), str(vvp)], capture_output=True,
                         text=True, timeout=3600, cwd=FPGA)
    print(out.stdout)
    return out.stdout


def check(cases, log):
    """Compare the bench's CASE lines with the model's verdicts and CRC."""
    lines = [x for x in log.splitlines() if x.startswith("CASE ")]
    errors = 0
    if len(lines) != len(cases):
        print("FAIL: %d CASE lines for %d cases" % (len(lines), len(cases)))
        return 1
    for i, (words, verdict) in enumerate(cases):
        want = {V_PASS: (2, 0, 0), V_REJECT: (0, 2, 0),
                V_FORMAT: (0, 0, 2)}[verdict]
        parts = lines[i].split()
        # CASE i: pass=P rej=R mal=M bad=B sum=CCCCCCCC
        # ("CASE" and "i:" are two tokens)
        got = (int(parts[2].split("=")[1]), int(parts[3].split("=")[1]),
               int(parts[4].split("=")[1]))
        bad = int(parts[5].split("=")[1])
        crc = int(parts[6].split("=")[1], 16)
        if got != want or bad != 0:
            errors += 1
            print("FAIL case %d: lanes %s, model verdict %d (bad %d)"
                  % (i, got, verdict, bad))
        if crc != model.crc32_words(words):
            errors += 1
            print("FAIL case %d: crc %08x, model %08x"
                  % (i, crc, model.crc32_words(words)))
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=24,
                    help="cases per lane kind (default 24)")
    ap.add_argument("--nslot", type=int, nargs="+", default=[2, 4],
                    help="slot counts to test (default 2 and 4)")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--stateful-only", action="store_true",
                    help="skip the stateless lanes (for quick runs)")
    args = ap.parse_args()
    rng = random.Random(args.seed if args.seed is not None
                        else random.SystemRandom().randrange(1 << 30))

    errors = 0
    for stateless in ([False] if args.stateful_only else [False, True]):
        cases = (sl_cases(rng, args.cases) if stateless
                 else sf_cases(rng, args.cases))
        # one valid case first, whatever the draw, so a broken bench shows
        # up as a wrong verdict rather than an all-reject run
        base = ([int(x, 16) for x in
                 (FPGA / "records" / "sl_record.hex").read_text().split()]
                if stateless else model.sf_make(rng, 1))
        verdict = (model.sl_verify(base)[0] if stateless
                   else model.sf_verify(base)[0])
        cases[0] = (base, verdict)
        for nslot in args.nslot:
            print("== %s lanes, %0d slots, %0d cases =="
                  % ("stateless" if stateless else "stateful", nslot,
                     len(cases)))
            log = run_bench(stateless, nslot, cases)
            e = check(cases, log)
            errors += e
            print("   %d mismatches" % e)

    if errors == 0:
        print("FUZZ PASS: every case matched the model")
        return 0
    print("FUZZ FAIL: %d mismatches" % errors)
    return 1


if __name__ == "__main__":
    sys.exit(main())
