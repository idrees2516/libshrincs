#!/bin/sh
# run_all.sh -- run every bench in this project: the two correctness benches
# under Icarus Verilog, then the two rate benches under Verilator.  About
# half an hour in all; the stateless benches are most of it.
#
# The tools are taken from PATH unless overridden:
#   IVERILOG=... VVP=... VERILATOR=... ./run_all.sh
set -e
cd "$(dirname "$0")"
mkdir -p build logs

IVERILOG="${IVERILOG:-iverilog}"
VVP="${VVP:-vvp}"
VERILATOR="${VERILATOR:-verilator}"

echo "== make the records and the ROM =="
python3 py/make_records.py

echo
echo "== stateless lanes, correctness (Icarus) =="
"$IVERILOG" -g2012 -Isim -o build/tb_sl.vvp sim/tb_sl.v rtl/*.v
"$VVP" build/tb_sl.vvp | tee logs/tb_sl.log

echo
echo "== stateful lanes, correctness (Icarus) =="
"$IVERILOG" -g2012 -Isim -o build/tb_sf.vvp sim/tb_sf.v rtl/*.v
"$VVP" build/tb_sf.vvp | tee logs/tb_sf.log

echo
echo "== stateful lanes, rate: 264 lanes, 40 rounds (Verilator) =="
"$VERILATOR" --binary --timing -j 2 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sf sim/tb_rate.v sim/wrap_rate_sf.v rtl/*.v \
    -Mdir build/obj_sf -o rate_sf
./build/obj_sf/rate_sf | tee logs/rate_sf.log

echo
echo "== stateless lanes, rate: 400 lanes run, the rate at 1600 (Verilator, about 6 minutes) =="
# The lanes are two-slot ones, twice the logic of the one-slot kind, and
# 400 of them are as much as a 4 GB machine can elaborate and compile at
# once; the bench claims the rate at 1600 by the tally rule the 4-lane
# and 400-lane rounds check. --output-split keeps each generated C++ file
# small, and the fast-path file is compiled at -O1 to fit.
"$VERILATOR" --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sl sim/tb_rate.v sim/wrap_rate_sl.v rtl/*.v \
    -Mdir build/obj_sl -o rate_sl --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sl -f Vwrap_rate_sl.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sl/rate_sl | tee logs/rate_sl.log

echo
echo "done: every log is in logs/, and every one should end in PASS"
