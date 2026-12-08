# The hash-based zkVM

This directory holds the design for proving lane verifications inside
a proof system whose verifier only uses hash functions -- a STARK over
the Goldilocks field with SHA-256 Merkle commitments and FRI, no
elliptic curves anywhere -- together with a working miniature of the
whole pipeline that proves real SHA-256 compressions end to end.

The point, for SHRINCS, is the economics of verification.  A lane does
1,578 compressions for one stateless signature; on Ethereum that is
300,000 gas (see `contracts/`).  Inside this proof system the same
computation is verified with a few hundred hashes: the SHA-256 that
the scheme already trusts is the only machinery the verifier needs,
which is what makes the combination a *hash-based* zkVM.

## What runs today

* `field.py` -- the Goldilocks prime field (p = 2^64 - 2^32 + 1) with
  vectorized arithmetic and the number-theoretic transform, tested
  against exact integer arithmetic.
* `stark.py` -- the proof system: a SHA-256 Fiat-Shamir transcript,
  SHA-256 Merkle commitments, FRI with pair leaves, and the STARK
  prover and verifier that tie them to an AIR.  The trace is committed
  before any challenge is drawn; every constraint is checked through
  the quotient polynomial at random query points; FRI bounds the
  quotient's degree.
* `air_sha256.py` -- the AIR for one SHA-256 compression: 128 rows
  (64 round rows + hold rows) x 576 bit columns, 1,168 constraints of
  degree at most 6, all verified to vanish on the honest trace.  The
  round function is exactly `fpga/rtl/sha256_core.v`'s: the message
  schedule is a public input the verifier expands itself (48 cheap
  operations), the 64 chained round updates are the proven part.
* `demo.py` -- the end to end check: an honest proof verifies (prove
  12 s, verify 7 s in pure Python), a one-bit-cheated trace is
  rejected, a wrong claim is rejected.

```
python3 demo.py
```

The AIR is honest about what it proves: *given the public schedule,
the state evolves by the SHA-256 round function from the public
initial value to the claimed final one*.  Deviating from the honest
trace while still landing on the claim means finding an alternative
schedule reaching the same state -- a SHA-256 preimage -- so the
statement's soundness reduces to the hash's own.  The round constants
and the run selectors are public columns, not prover columns, for
exactly this reason: a prover-controlled selector could skip rounds
and the constraint would vanish wherever the selector is zero.

The miniature is a demonstration, not an audited target: 24 queries,
blowup 32, no zero-knowledge blinding (a lane verification is a public
statement; nothing needs hiding).  The parameters are engineering
choices; the composition, the field arithmetic and the constraint
system are the real ones.

## The design, from here to the lane

**Chained compressions.**  A WOTS chain step is a tweakable hash:
SHA-256 of a 102-byte block, two compressions with a midstate.  The
single-compression AIR extends to a chain the way the lane runs one:
stack N compressions as N consecutive 128-row segments, with the
boundary constraints of segment k+1 reading the final state of
segment k (`sum = init'`, exactly the lane's `dig` handoff).  The
trace stays a power of two by padding the last segment with hold
rows, as the single compression already does.  A full stateless
verification is 1,578 compressions = 202,000 rows: large but the same
constraint system, and the prover is embarrassingly parallel over
segments.

**The lane itself as an AIR.**  The lane is a finite state machine
around the hash core, and each of its states is a row family the
constraint system already knows how to express: the load counter, the
record memory with its read and write pointers (memory values as
witness columns, addressed reads constrained by index-equality
selectors -- the standard unsorted-lookup shape), the slot pool's
fetch/run/drain handshake, the verdicts.  The design adds columns
families, not new machinery; the arithmetic is the same degree-2-and-3
bit algebra as the round function.  The record ROM replay becomes
public input, and the theorem is the one the benches check: the lane
publishes verdict V on record R.

**Batching and recursion.**  One proof per signature does not yet beat
native verification; the economics come from batching.  FRI folds a
codeword of N queries into one of N/2, and the same fold composes
independent traces: prove K verifications in one trace (K lane
segments), or prove the verifier of K proofs (recursion -- the FRI
verifier is itself hash-and-field arithmetic, fits the same AIR
style, and each level costs K -> 1).  The verifier stays at a few
hundred hashes for any K.

**On Ethereum.**  The FRI verifier is `sha256` precompile calls plus
field arithmetic in Goldilocks (a small Solidity library: add, sub,
mul with the four-limb product split -- the same identities
`field.py` documents).  A rough count for the miniature's shape: 24
queries x 7 layers x a handful of hashes and muls each, about 50k gas
-- against 300k for the native verification of one signature, and
flat for a batch of K.  `contracts/README.md` covers the native
contract; the recursive one is the same shape with the FRI checks in
place of the chain loop.

## Files

```
field.py        the Goldilocks field, NTT, interpolation, coset evals
stark.py        transcript, Merkle, FRI, the STARK prover and verifier
air_sha256.py   the SHA-256 compression AIR (columns, constraints, trace)
demo.py         the end to end proof, and the two rejected cheats
```
