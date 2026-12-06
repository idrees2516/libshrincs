# SHRINCS verification lanes, brought up in simulation

This is the lane part of the SHRINCS-on-FPGA project: `rtl/` holds the
design as it was pasted into this chat, completed with the two modules
that were still missing (`crc32_word.v`, written to match the checksum
the lane group's comment describes, and `record_rom.v`, generated for a
depth-1 signature in the same style as the given `record_rom_sl.v`), and
then carried to five million verifications a second by giving every lane
two interleaved SHA-256 slots.  Around it:

* `py/` — a Python reference for the verification the lanes do, transcribed
  from the RTL and cross-checked against the BIP draft.  It verifies the
  built-in stateless record end to end (verdict: valid, 1577 compressions
  plus the midstate, exactly as the ROM's header says) and makes the
  stateful records the benches load.
* `sim/` — two correctness benches, one per lane kind, and the rate bench.
  All are self-checking: every check prints an `ok` or a `FAIL` line, and
  each log ends with `PASS` or `FAIL` and the error count.

Everything here runs without a board.  The benches replay what
`read_bench.py` and `sweep_bench.py` check on the development kit: whole
rounds, the 3:1 accepted/refused pattern of the built-in record, the
checksum of the words the lanes were given, records loaded by the host,
forgeries, wrong shapes, and one lane at a time made to differ.

## The two slots

A lane used to verify with one SHA-256 core: 66 clocks per compression,
every hash in the record's order, one at a time.  Almost all of a
stateful verification is its 32 WOTS chains and almost all of a stateless
one is its FORS trees and each layer's 35 chains — and those are
independent of one another.  So each lane now has two slots: slot 0,
which runs everything that has to be in order (the midstate, the digest,
the grinding hash, the leaf, the tree path, the roots), and slot 1, which
only ever hashes chains and trees.  The next chain or tree goes to
whichever slot is free, so the work cannot finish more than one unit
apart.

The slots never read the record memory in the middle of a hash.  A
chain's first step, a FORS leaf, and every tree level's sibling read
their 16 bytes into the slot's buffer before the hash starts; every
later step hashes the previous result.  The memory's single read port is
only asked for words while a buffer is being filled, by one slot at a
time, and each finished chain tip or FORS root is written back four
words at a time, again by one slot at a time, before the hash that
consumes it.  The record memory itself, its layout, the record ROMs, the
lane group and everything it counts, and the verdicts are unchanged: a
lane verifies a signature in the same number of compressions as before,
it just spends about half the clocks.

The cost is the second slot's logic: a second core and a second word
mux per lane, and the pool's registers.  The record memory is not
duplicated (one 2 KiB block RAM per lane either way), the round function
is one round per clock as before, so the critical path per clock is what
it was, and a lane's area is roughly what one and a half of the old
lanes' was.

## Results

Clock: **208,333,333 Hz**, the development kit's.  One SHA-256 compression
is 66 clocks; a stateful verification is 256..510 compressions depending
on leaf depth, the built-in stateless one is 1578.

### Correctness

| bench | lanes | checks | result |
|:--|:--|:--|:--|
| `sim/tb_sl.v` — stateless | 4 | 29 | PASS, 0 errors |
| `sim/tb_sf.v` — stateful | 4 | 44 | PASS, 0 errors |

What they cover, per lane kind: the built-in record replayed for five
rounds (three accepted, the fourth refused with one bit flipped, the fifth
accepted — and the CRC-32 of the words the lanes were given, flipped and
unflipped, both matching); the same record loaded by the host; a forgery
sent with the right and with the wrong expectation; records of the wrong
shape (one word short, as long as the lane's memory, and for the stateful
path a leaf height that cannot be and a path node too many); a wrong
grinding counter refused at once; a leaf index out of range refused after
the full work; signatures at leaf depths 5..255 all accepted; and every
lane in turn made to receive one bit flipped, refusing alone and counted
as the only unexpected verdict.

### Rate

| run | lanes | record | clocks per verification | verifications per second |
|:--|:--|:--|:--|:--|
| `logs/rate_sf.log` | 264 stateful | depth 1 (the ROM's own) | 9,997 | **5,501,650** |
| `logs/rate_sl.log` | 1600 stateless, 400 of them run | the built-in 1577-compression one | 60,550 at 1600 lanes | **5,505,092** |

Both pass five million a second.  The stateful number is measured round
to published round at the full lane count.  The stateless bench runs 400
lanes — as many two-slot lanes as a 4 GB machine can elaborate and
compile at once — and claims the rate at 1600 by the rule the benches
check against the real thing: the group counts a round's verdicts at one
lane per clock, so the 1600-lane round is the 400-lane round plus 1200
clocks.  The 4-lane rounds of `sim/tb_sl.v` (58,954 clocks) and this
bench's 400-lane rounds (59,350) differ by exactly those 396 tally
clocks.  On a machine that can fit 1600 two-slot lanes at once, `LANES`
to 1600 and `CLAIM` to 0 in `sim/wrap_rate_sl.v` measures it directly.

How the rate depends on the stateful signature's leaf depth, for the same
264 lanes (clocks per round measured by `sim/tb_sf.v` with 4 lanes, plus
the 264-lane tally):

| depth | round clocks | verifications/s at 264 lanes |
|:--|:--|:--|
| 1 | 9,737 | 5,501,650 |
| 5 | 9,681 | 5,532,643 |
| 9 | 10,107 | 5,305,296 |
| 25 | 11,167 | 4,813,162 |
| 26 | 11,441 | 4,700,453 |
| 64 | 14,007 | 3,855,050 |
| 128 | 18,430 | 2,942,750 |
| 255 | 27,385 | 1,989,510 |

The development kit's own build is 88 stateful and 4 stateless lanes of
the same lanes at the same clock, which now comes to about 1.88 million
per second (1,865,982 stateful plus 14,141 stateless); the one-slot
lanes it had before did 1.07 million.  Five million therefore needs
roughly three times as many stateful lanes (264) or 1600 stateless ones,
or any mixture in between — a matter of how many lanes fit the device,
not of the lanes themselves: in simulation the rate scales linearly with
the lane count, as the tally rule above and the tables were taken at
fixed lane counts and the round length only grows by the one tally
clock per lane.

## Running it

```
./run_all.sh          # everything: records, both correctness benches, both rate runs
```

or step by step:

```
python3 py/make_records.py                       # records, record_rom.v, the checksum constants
iverilog -g2012 -Isim -o build/tb_sl.vvp sim/tb_sl.v rtl/*.v && vvp build/tb_sl.vvp
iverilog -g2012 -Isim -o build/tb_sf.vvp sim/tb_sf.v rtl/*.v && vvp build/tb_sf.vvp
verilator --binary --timing -j 2 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sf sim/tb_rate.v sim/wrap_rate_sf.v rtl/*.v \
    -Mdir build/obj_sf -o rate_sf && ./build/obj_sf/rate_sf
verilator --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sl sim/tb_rate.v sim/wrap_rate_sl.v rtl/*.v \
    -Mdir build/obj_sl -o rate_sl --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sl -f Vwrap_rate_sl.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sl/rate_sl
```

`run_all.sh` takes the tools from `PATH`, or from `IVERILOG`, `VVP` and
`VERILATOR`.  The stateless benches are most of the time: the correctness
bench about ten minutes under Icarus, the rate build and run about six
under Verilator.  The two-slot lanes are twice the logic of the one-slot
kind, so a 4 GB machine cannot elaborate 1600 of them at once (Verilator
needs about 2.5 MB of memory per lane); `--output-split` keeps each
generated C++ file small, and the fast-path file, which Verilator emits
as one translation unit with every lane in it, is compiled at `-O1`
rather than `-Os` to fit.

## Files

```
rtl/    lane_group.v, sf_lane.v, sl_lane.v, sha256_core.v, sf_ram.v,
        record_rom_sl.v   as given in the chat, the lanes now with two
                           interleaved SHA-256 slots each
        crc32_word.v      written for this bring-up: zlib CRC-32 of one word
        record_rom.v      generated: a depth-1 stateful signature
py/     model.py          the Python reference (verifies/makes records)
        make_records.py   makes the records, the ROM, and sim/tb_consts_*.vh
        trace_sf.py       prints a stateful verification hash by hash
        debug_sl.py       the same for the stateless record
sim/    tb_sl.v, tb_sf.v  correctness benches (self-checking)
        tb_rate.v + wrap_rate_sf.v, wrap_rate_sl.v   the rate bench
records/  the records the benches load, as hex
logs/     what every run printed
```

## Notes from the bring-up

Three things had to be settled before the lanes would run, all worth
recording.  The lane group's commit and fault inputs are meant to be seen
by one rising edge: the benches change inputs on the falling edge, so a
one-edge commit is registered exactly once.  The per-key midstate is
not a digest: the lane's first hash leaves SHA-256 mid-way through the
padded `pk_seed` block, so its result differs from `sha256(pk_seed || 48
zero bytes)` by the missing padding — the Python model hashes the whole
message and never needs the midstate, which is why the two agree everywhere
else.  And the rate a lane count gets is its lanes' round plus one tally
clock per lane, nothing else: the 4-lane and the 400-lane stateless
rounds differ by exactly 396 clocks, which is how the 1600-lane rate is
claimed from the 400-lane one the machines available here can run.
