# Changelog

All notable changes to this project are dated commits; this file
summarizes them in release terms. The format follows the usual
keep-a-changelog shape, one section per push to main.

## 2026-12-08 -- the upper bound, production readiness, and the two extensions

### FPGA verification rate: the slot count becomes a parameter

The lanes had two interleaved SHA-256 slots each; now any count is a
build parameter (`NSLOT` on `sf_lane`, `sl_lane`, `lane_group` and the
benches), with the two-slot build bit-identical to the previous design
(the stateful correctness bench passes unchanged at NSLOT = 2, and
again at NSLOT = 4 with the same 44 checks and verdicts).

This answers the "most upper bound in performance" question with
measurements rather than a single number: with the round function at
one round a clock, no device verifies faster than its SHA-256 cores
hash -- the ceiling is cores x clock / (66 x compressions per
verification).  528 two-slot stateful lanes measure 10,720,203
verifications a second, 82.4% of that ceiling, and the rate scales
linearly with the lane count.  Three builds at the same 1,056 cores
(528 x 2, 264 x 4, 132 x 8 slots) measure the trade directly: at a
fixed core count two slots a lane is the best split (only slot 0 can
run the serial phases, so wider pools idle through them), while at a
fixed lane count -- a memory-bound device, one block RAM a lane
either way -- four slots verify 1.7x faster a lane stateful and the
1600-lane stateless rate goes 5,505,092 -> 8,880,837.  See
fpga/README.md for the tables and the derivation.

### Assurance: the FPGA half of the proof story

`fpga/PROOF.md` states what is known about the RTL, how it connects to
the Rocq proofs of the C library (through the Python model), and the
written argument for the slot scheduling. `py/fuzz_equiv.py` with
`sim/tb_fuzz.v` is a new randomized equivalence check between the
lanes and the model: valid records, forgeries, malformed records and
bit flips, every case run at every slot count, verdicts, the bad-count
and the CRC-32 of the words the lanes were given all compared.

### Production readiness

- CI (`.github/workflows/ci.yml`): Verilator lint of the RTL; the C
  library and its full test matrix under gcc `-Werror` and under
  AddressSanitizer and UndefinedBehaviorSanitizer; the stateful
  correctness benches and a fuzz round on every push and pull request;
  the stateless benches and every rate bench on pushes to main.
- `fpga/run_benches_upper.sh`: the bench sequence the CI runs, every
  log checked for PASS.
- `CHANGELOG.md`: this file.

### The extensions

- `contracts/StatefulVerifier.sol`: the stateful signature verified
  on Ethereum, with the SHA-256 precompile doing the hashing, a gas
  model, and test vectors made from the same model the lanes are
  checked against. See `contracts/README.md`.
- `zkvm/`: the design for proving lane verifications inside a
  hash-based zkVM -- an AIR for the SHA-256 round and the lane's state
  machine, FRI over hash commitments -- with a working miniature of
  the proof system (`zkvm/stark.py`, `zkvm/demo.py`) that proves real
  SHA-256 compressions end to end. See `zkvm/README.md`.

## 2026-12-06 -- five million a second

Two interleaved SHA-256 slots a lane: 264 stateful lanes verify
5,501,650 signatures a second (9,997 clocks each, was 17,527) and 1600
stateless lanes 5,505,092 (60,550 clocks each, was 108,469). The
development kit's own 88+4 lanes come to about 1.88 million a second,
was 1.07. Both correctness benches pass unchanged: 29 and 44 checks.

## 2026-12-06 -- the lanes brought up in simulation

The lane part of the SHRINCS-on-FPGA project: the RTL as pasted into
the chat, completed with `crc32_word.v` and `record_rom.v`, the Python
reference, the self-checking correctness benches and the rate bench.
Everything runs without a board.
