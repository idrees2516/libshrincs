# SHRINCS verification lanes

This is the lane part of the SHRINCS-on-FPGA project, taken to the
upper bound of its rate: the slots a lane has are a parameter, and the
rate is measured at several points so the bound is a number with a
derivation, not a claim.  Around it:

* `rtl/` -- the lanes themselves: `sf_lane.v` and `sl_lane.v` verify one
  signature at a time with NSLOT interleaved SHA-256 slots (two by
  default, one to sixteen), `sha256_core.v` runs one round a clock,
  `lane_group.v` feeds LANES of them the same record and counts the
  verdicts.
* `py/` -- a Python reference for the verification the lanes do,
  transcribed from the RTL and cross-checked against the BIP draft
  (`model.py`), the record and ROM maker (`make_records.py`), and the
  randomized equivalence check between the lanes and the model
  (`fuzz_equiv.py`, with `sim/tb_fuzz.v`).
* `sim/` -- the correctness benches (both lane kinds at two and four
  slots), the equivalence bench the fuzzer drives, and the rate benches.
  All are self-checking: every check prints an `ok` or a `FAIL` line,
  and each log ends with `PASS` or `FAIL` and the error counts.
* `PROOF.md` -- what is known about the correctness of the RTL and how
  it connects to the machine-checked proofs of the C library.

Everything here runs without a board.  The benches replay what
`read_bench.py` and `sweep_bench.py` check on the development kit:
whole rounds, the 3:1 accepted/refused pattern of the built-in record,
the checksum of the words the lanes were given, records loaded by the
host, forgeries, wrong shapes, and one lane at a time made to differ.

## The slots

A lane used to verify with one SHA-256 core: 66 clocks per compression,
every hash in the record's order, one at a time.  Almost all of a
stateful verification is its 32 WOTS chains and almost all of a
stateless one is its FORS trees and each layer's 35 chains -- and those
are independent of one another.  So each lane interleaves NSLOT slots:
slot 0, which runs everything that has to be in order (the midstate,
the digest, the grinding hash, the leaf, the tree path, the roots), and
slots 1..NSLOT-1, which only ever hash chains and trees.  The next unit
of work goes to whichever slot is free, so the work cannot finish more
than one unit apart.  At NSLOT = 2 this is exactly the two-slot lane
that reached five million verifications a second: the stateful
correctness bench passes unchanged at NSLOT = 2 and again at NSLOT = 4
with the same 44 checks and verdicts, and the stateless one the same
29.

The slots never read the record memory in the middle of a hash.  A
chain's first step, a FORS leaf, and every tree level's sibling read
their 16 bytes into the slot's buffer before the hash starts; every
later step hashes the previous result.  The memory's single read port
and single write port are each served one slot at a time (the
lowest-numbered one asking), and each finished chain tip or FORS root
is written back four words at a time before the hash that consumes it.
The record memory itself, its layout, the record ROMs, the lane group
and everything it counts, and the verdicts are unchanged by NSLOT: a
lane verifies a signature in the same number of compressions whatever
NSLOT is, it just spreads them over more cores.

The cost of a slot is a second core and a second word mux; the record
memory is not duplicated (one block RAM a lane either way), and the
round function is one round a clock as before, so the critical path per
clock is what it has always been.  A lane's area is roughly the one-slot
lane's plus half again per extra slot.

## The upper bound, measured

Clock: **208,333,333 Hz**, the development kit's.  One SHA-256
compression is 66 clocks; a stateful verification of the depth-1
benchmark record is 256 compressions, the built-in stateless one 1,578.

With the round function at one round a clock, no device can verify
faster than its SHA-256 cores can hash: the ceiling is

    cores x 208,333,333 / (66 x compressions per verification)

-- 12,323 verifications a second per core for the stateful record,
2,002 for the stateless one.  Everything the architecture can do is
spend cores well enough to approach that, and the measurements say how
close it comes.

### Correctness

| bench | lanes | slots | checks | result |
|:--|:--|:--|:--|:--|
| `sim/tb_sf.v` -- stateful | 4 | 2 | 44 | PASS, 0 errors |
| `sim/tb_sf4.v` -- stateful | 4 | 4 | 44 | PASS, 0 errors |
| `sim/tb_sl.v` -- stateless | 4 | 2 | 29 | PASS, 0 errors |
| `sim/tb_sl4.v` -- stateless | 4 | 4 | 29 | PASS, 0 errors |
| `py/fuzz_equiv.py` -- both kinds | 2 | 2 and 4 | 48 records x 2 | PASS (see `logs/fuzz.log`) |

What they cover, per lane kind: the built-in record replayed for five
rounds (three accepted, the fourth refused with one bit flipped, the
fifth accepted -- and the CRC-32 of the words the lanes were given,
flipped and unflipped, both matching); the same record loaded by the
host; a forgery sent with the right and with the wrong expectation;
records of the wrong shape; a wrong grinding counter refused at once; a
leaf index out of range refused after the full work; signatures at leaf
depths 5..255 all accepted; every lane in turn made to receive one bit
flipped, refusing alone; and, for the fuzzer, random valid records from
the model's signer, one- to three-bit forgeries, malformed lengths, and
bit flips of the stateless record, every case run at every slot count
with the verdicts and the CRC checked against the model.

### Rate: the stateful lanes at a fixed core count

The three runs below spend the same 1,056 SHA-256 cores in the three
ways the slot parameter allows (the fourth line is the five-million
build for reference).  `logs/rate_sf*.log`:

| build | cores | clocks a verification | verifications/s | per core | of the ceiling |
|:--|:--|:--|:--|:--|:--|
| 264 lanes x 2 slots | 528 | 9,997 | 5,501,650 | 10,420 | 84.6% |
| 528 lanes x 2 slots | 1,056 | 10,261 | **10,720,203** | 10,152 | 82.4% |
| 264 lanes x 4 slots | 1,056 | 5,926 | 9,281,134 | 8,789 | 71.3% |
| 132 lanes x 8 slots | 1,056 | 3,952 | 6,958,502 | 6,590 | 53.5% |

Read as: the most this machine elaborates, 528 two-slot lanes, is
**10.7 million verifications a second** at the kit's clock, and the
rate scales linearly with the lane count beyond it (the round grows by
one tally clock a lane; the 264- and 528-lane rounds differ by exactly
the 264 tally clocks).  The trade the table measures: at a fixed number
of cores, two slots a lane is the best split, because only slot 0 can
run the serial phases of a verification -- every slot past the second
idles through them, while the lane it costs could have been hashing
chains of another record.  The two-slot lane keeps 82-85% of the hard
ceiling; the rest is the serial phases, the fetch and drain handshakes
and the round's tally, none of which a second slot can touch.

### Rate: what more slots a lane buy

At a fixed number of *lanes* -- the build a device whose block RAMs are
the binding resource wants, one record memory a lane either way --
wider pools are strictly faster:

| build | clocks a verification | speedup |
|:--|:--|:--|
| stateful, 1 slot (by simulation, 17,527) | 17,527 | 1.00 |
| stateful, 2 slots | 9,997 | 1.75 |
| stateful, 4 slots | 5,926 | 2.96 |
| stateful, 8 slots | 3,952 | 4.44 |

and the stateless record, run at 200 and 400 lanes with the rate
claimed at 1600 lanes by the tally rule:

| build | clocks a verification at 1600 lanes | verifications/s at 1600 lanes |
|:--|:--|:--|
| 1600 lanes x 2 slots (400 run) | 60,550 | 5,505,092 |
| 1600 lanes x 4 slots (200 run) | 37,534 | 8,880,837 |

So the same 1600 stateless lanes with four slots a lane verify 61%
faster than with two, and the development kit's own 88 stateful and 4
stateless lanes would come to about 3.2 million a second as four-slot
lanes, against 1.88 million as two-slot ones.

### How the rate depends on the leaf depth

Clocks per round at 4 lanes (the depth-1 row is the rate bench's),
with the rate at the 528-lane two-slot build the same rule scales to:

| depth | 2 slots | 4 slots | verifications/s at 528 x 2 |
|:--|:--|:--|:--|
| 1 | 9,737 | 5,857 | 10,720,203 |
| 5 | 9,681 | 5,844 | 10,732,003 |
| 9 | 10,107 | 6,148 | 10,279,110 |
| 25 | 11,167 | 7,264 | 9,303,972 |
| 26 | 11,441 | 7,421 | 9,081,307 |
| 64 | 14,007 | 10,322 | 7,420,783 |
| 128 | 18,430 | 14,654 | 5,641,760 |
| 255 | 27,385 | 23,736 | 3,801,455 |

Deep signatures are mostly serial path: at depth 255 the path is 255
compressions only slot 0 can run, so extra slots stop helping (23,736
clocks at 4 slots against 27,385 at 2) and the ceiling per core falls
with the compression count the same table's last column follows.

## Running it

```
./run_all.sh          # everything: records, all four correctness benches,
                      # the fuzz, then every rate bench (about an hour)
```

or step by step:

```
python3 py/make_records.py                       # records, ROMs, checksums
iverilog -g2012 -Isim -o build/tb_sf.vvp sim/tb_sf.v rtl/*.v && vvp build/tb_sf.vvp
iverilog -g2012 -Isim -o build/tb_sf4.vvp sim/tb_sf.v sim/tb_sf4.v rtl/*.v && vvp build/tb_sf4.vvp
iverilog -g2012 -Isim -o build/tb_sl.vvp sim/tb_sl.v rtl/*.v && vvp build/tb_sl.vvp
iverilog -g2012 -Isim -o build/tb_sl4.vvp sim/tb_sl.v sim/tb_sl4.v rtl/*.v && vvp build/tb_sl4.vvp
python3 py/fuzz_equiv.py                         # the model equivalence fuzz
./run_benches_upper.sh                           # every rate bench
```

`run_all.sh` and `run_benches_upper.sh` take the tools from `PATH`, or
from `IVERILOG`, `VVP` and `VERILATOR`.  Every rate build compiles with
`--output-split`: the single translation unit that `--binary` emits
runs out of memory from 528 two-slot lanes up.  The stateless benches
are most of the time: the correctness bench about ten minutes under
Icarus at two slots and less at four, the rate build and run about six
under Verilator.

## Files

```
rtl/    lane_group.v, sf_lane.v, sl_lane.v, sha256_core.v, sf_ram.v,
        record_rom_sl.v   as given in the chat, the lanes now with
                          NSLOT interleaved SHA-256 slots each
        crc32_word.v      written for the bring-up: zlib CRC-32 of one word
        record_rom.v      generated: a depth-1 stateful signature
py/     model.py          the Python reference (verifies/makes records)
        make_records.py   makes the records, the ROMs, and sim/tb_consts_*.vh
        fuzz_equiv.py     randomized equivalence against the model
        trace_sf.py       prints a stateful verification hash by hash
        debug_sl.py       the same for the stateless record
sim/    tb_sf.v, tb_sl.v   correctness benches (self-checking)
        tb_sf4.v, tb_sl4.v the same benches on four-slot lanes
        tb_fuzz.v         the equivalence bench the fuzzer drives
        tb_rate.v + wrap_rate_sf.v, wrap_rate_sf_ub.v, wrap_rate_sf4.v,
                    wrap_rate_sf8.v, wrap_rate_sl.v, wrap_rate_sl4.v
                          the rate benches
records/  the records the benches load, as hex
logs/     what every run printed
```

## Notes from the bring-up

Three things had to be settled before the lanes would run, all worth
recording.  The lane group's commit and fault inputs are meant to be
seen by one rising edge: the benches change inputs on the falling edge,
so a one-edge commit is registered exactly once.  The per-key midstate
is not a digest: the lane's first hash leaves SHA-256 mid-way through
the padded `pk_seed` block, so its result differs from
`sha256(pk_seed || 48 zero bytes)` by the missing padding -- the Python
model hashes the whole message and never needs the midstate, which is
why the two agree everywhere else.  And the rate a lane count gets is
its lanes' round plus one tally clock per lane, nothing else: the
4-lane and the 400-lane stateless rounds differ by exactly 396 clocks,
which is how the 1600-lane rate is claimed from the 400-lane one the
machines available here can run.
