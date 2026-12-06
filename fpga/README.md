# SHRINCS verification lanes, brought up in simulation

This is the lane part of the SHRINCS-on-FPGA project: `rtl/` holds the
design as it was pasted into this chat, completed with the two modules that
were still missing (`crc32_word.v`, written to match the checksum the lane
group's comment describes, and `record_rom.v`, generated for a depth-1
signature in the same style as the given `record_rom_sl.v`).  Around it:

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

## Results

Clock: **208,333,333 Hz**, the development kit's.  One SHA-256 compression
is 66 clocks; a stateful verification is 256..510 compressions depending on
leaf depth, the built-in stateless one is 1578.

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
| `logs/rate_sf.log` | 264 stateful | depth 1 (the ROM's own) | 17,527 | **3,138,016** |
| `logs/rate_sl.log` | 1600 stateless | the built-in 1577-compression one | 108,469 | **3,073,075** |

Both pass three million a second.  The measurement is from published round
to published round, 40 rounds (stateful) and 4 rounds (stateless) of every
lane accepting, with the per-round checksum checked each time.  A lane
cannot be faster than its compressions: 17,527 > 66 x 256 and
108,469 > 66 x 1578, as the benches also check.

How the rate depends on the stateful signature's leaf depth, for the same
264 lanes (clocks per round measured by `sim/tb_sf.v` with 4 lanes, plus
the 264-lane tally):

| depth | round clocks | verifications/s at 264 lanes |
|:--|:--|:--|
| 1 | 17,527 | 3,138,016 |
| 5 | 17,807 | 3,088,673 |
| 9 | 18,091 | 3,040,186 |
| 25 | 19,227 | 2,860,561 |
| 26 | 19,302 | 2,849,446 |
| 64 | 22,004 | 2,499,546 |
| 128 | 26,540 | 2,072,344 |
| 255 | 35,549 | 1,547,160 |

The development kit's own build is 88 stateful and 4 stateless lanes of the
same lanes at the same clock, which comes to about 1.07 million per second
(1,062,617 stateful plus 7,683 stateless).  Three million therefore needs
roughly three times as many stateful lanes (264), or 1600 stateless ones,
or any mixture in between — a matter of how many lanes fit the device, not
of the lanes themselves: in simulation the rate scales linearly with the
lane count, as the tables above were taken at fixed lane counts and the
round length only grows by the one tally clock per lane.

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
verilator --binary --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sl sim/tb_rate.v sim/wrap_rate_sl.v rtl/*.v \
    -Mdir build/obj_sl -o rate_sl --output-split 8000 --output-split-cfuncs 400 \
    && ./build/obj_sl/rate_sl
```

`run_all.sh` takes the tools from `PATH`, or from `IVERILOG`, `VVP` and
`VERILATOR`.  The stateless rate run takes about ten minutes; everything
else together about fifteen.  The stateless rate build needs
`--output-split` on a small machine, to keep each generated C++ file within
memory while compiling 1600 lanes.

## Files

```
rtl/    lane_group.v, sf_lane.v, sl_lane.v, sha256_core.v, sf_ram.v,
        record_rom_sl.v   as given in the chat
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

Two things had to be settled before the lanes would run, both worth
recording.  The lane group's commit and fault inputs are meant to be seen
by one rising edge: the benches change inputs on the falling edge, so a
one-edge commit is registered exactly once.  And the per-key midstate is
not a digest: the lane's first hash leaves SHA-256 mid-way through the
padded `pk_seed` block, so its result differs from `sha256(pk_seed || 48
zero bytes)` by the missing padding — the Python model hashes the whole
message and never needs the midstate, which is why the two agree everywhere
else.
