# The FPGA lanes and the proofs

This file says exactly what is known about the correctness of `rtl/`, how
that knowledge connects to the machine-checked proofs of the C library,
and what remains open. It is the FPGA half of the assurance story; the C
half is [proof/README.md](../proof/README.md).

## What is checked where

There are four artifacts and three links between them:

```
   BIP draft (shrincs-bip)
        |  transcription            machine-checked (Rocq: proof/spec.v)
        v
   the specification  <------------- proof/theorem.v: the C computes the
        |  transcription               specification (VST), and the scheme's
        |  (hand, line by line)         one-time security is bounded (SSProve)
        v
   the Python model (py/model.py)
        |  randomized equivalence    tested only (sim/tb_fuzz.v + py/fuzz_equiv.py)
        v
   the RTL (rtl/)
```

The two lower links are what this directory owns. The upper link and the
C proofs are the Rocq tree's; nothing here strengthens or weakens them.

## The Python model

`py/model.py` is a transcription of the lanes, not of the specification:
it was written from `rtl/sf_lane.v` and `rtl/sl_lane.v`, hash by hash,
with the record layout and the word placements taken from the RTL's own
comments. It was then cross-checked against the BIP draft's reference
implementation: the built-in stateless record verifies end to end with
exactly the 1577 compressions the ROM header claims, and the stateful
records it makes are accepted by the lanes. The midstate is the one
place the two views differ by construction (see the note at the end of
[README.md](README.md)), and the model sidesteps it by hashing whole
messages.

The model is executable, so it is the oracle for everything below.

## The equivalence check

`py/fuzz_equiv.py` generates random records with the model's signer --
valid ones at random leaf depths and indexes, forgeries (one to three
bits of a chain value, a sibling, the message, the public key, the
grinding counter), malformed ones (the wrong length, leaf height 255),
and, for the stateless kind, bit flips of the built-in record -- and
runs every one through `sim/tb_fuzz.v`: the record is loaded into the
lane group by the host path, every lane verifies it, and the group's
published counts come back. The check compares three things per case:

* the verdict counts against the model's verdict,
* `n_bad` against zero (the group was told the model's verdict through
  `ld_expect`, so a disagreement is counted twice),
* the group's CRC-32 of the words the lanes were given against the
  model's CRC of the record -- the same integrity rule the board's host
  checks.

The same case set runs at every slot count, because the point of the
check is: the number of SHA-256 slots changes when the work is done,
never what it computes. The correctness benches (`sim/tb_sf.v`,
`sim/tb_sl.v`) cover the structured cases the fuzzer does not draw:
whole-round replay, the 3:1 pattern of the built-in record, one lane at
a time made to differ, wrong shapes at the memory's edges.

This is testing, not proof: it samples the record space, it does not
enumerate it. What makes it worth much more than its case count is that
both sides were written independently of each other (the model from the
RTL, the verdicts from the algorithm), so a systematic error in the
RTL's sequencing has to hide from both.

## The slot scheduling argument

The part of the RTL no test can cover is the argument, so it is written
here. Three facts, one per layer:

**The core.** `sha256_core.v` is deterministic and self-contained: a
compression is a pure function of `init` and the sixteen `w_in` words,
whatever else the lane is doing. `fin` presents `init + round result`,
and a slot that starts a new hash the clock after `fin` reads a
`w_in`/`init` pair that its own driver has already set up. Two cores in
a lane never share state; interleaving them cannot change a digest.

**The pool.** A chain (or a FORS tree, or a tree level) is a unit of
work whose every input is fixed when the unit is handed to a slot: the
16 bytes of record memory it starts from are copied into the slot's
buffer before its first hash, and every later step hashes the previous
result alone. The units of a round are independent of one another --
chain i's hashes never read chain j's values, FORS tree i never reads
tree j's -- so the multiset of hashes a round computes is exactly the
serial sequence, whatever order the slots take them in, and the round
ends only when every unit has ended (`pool_done` is "all 32 handed out
and every slot idle"). The one shared resource, the record memory's
single read port and single write port, is served one slot at a time
(the lowest-numbered asking), and a slot only reads while filling a
buffer and only writes after its unit's last hash: no hash ever reads a
word in flight, and a finished tip is written back before the leaf hash
that consumes the tips begins (the pool phase is over first).

**The sequence.** The lane's FSM runs the phases in the algorithm's
dependency order -- midstate, digest, grinding, the position sum, the
pool, the leaf, the path, the root compare -- and each phase's inputs
are the previous phase's outputs. The slot count appears nowhere in that
order; it only decides how many pool units run at once. So at NSLOT = 2
the lane is the two-slot design the benches measured, and the same
argument covers NSLOT = 1 and NSLOT = 4: the correctness benches and
the fuzzer run both and compare verdicts, not clock counts.

The counter-argument this file owes the reader: the facts above are
claims about code, and code has no obligation to agree with prose. That
is what the tests are for, and what the open items below would retire.

## Open items, in order of value

1. **A golden-cycle equivalence, bounded but exhaustive.** The fuzzer
   samples records; a bounded model check over the lane's FSM would
   enumerate schedules. The natural form: assert in SymbiYosys that a
   one-slot lane and an N-slot lane given the same record publish the
   same verdict and the same total compressions, for a record short
   enough to unfold, then argue the schedule freedom is the only
   difference between the builds.
2. **The model against the specification, machine-checked.** The
   top link of the chain is prose today. Extracting `py/model.py`'s
   algorithms into the existing Rocq tree (they are already the
   specification's shape: `th16`, `adrs`, the chain and tree recurrences)
   and proving the identification would make the chain
   BIP-draft -> spec -> model machine-checked end to end, leaving the
   RTL as the only tested link.
3. **The digest stream, not just the verdict.** The equivalence check
   compares verdicts; a debug tap that hashes every `fin` into a running
   transcript (the way `py/trace_sf.py` prints a verification hash by
   hash) would compare the whole digest stream, which is strictly
   stronger and catches errors that leave the verdict right.
