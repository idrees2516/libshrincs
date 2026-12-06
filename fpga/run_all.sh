#!/bin/sh
# run_all.sh -- run every bench in this project: the two correctness benches
# under Icarus Verilog, then the two rate benches under Verilator.  About
# half an hour in all; the stateless rate run is most of it.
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
echo "== stateless lanes, rate: 1600 lanes, 4 rounds (Verilator, about 10 minutes) =="
# --output-split keeps each C++ file small enough for a small machine.
"$VERILATOR" --binary --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sl sim/tb_rate.v sim/wrap_rate_sl.v rtl/*.v \
    -Mdir build/obj_sl -o rate_sl --output-split 8000 --output-split-cfuncs 400
./build/obj_sl/rate_sl | tee logs/rate_sl.log

echo
echo "done: every log is in logs/, and every one should end in PASS"
