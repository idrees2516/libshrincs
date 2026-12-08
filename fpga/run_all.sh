#!/bin/sh
# run_all.sh -- run every bench in this project: the two correctness benches
# per lane kind (two-slot and four-slot lanes), the randomized equivalence
# fuzz against the Python model, then every rate bench, including the
# upper-bound ones.  About an hour in all; the stateless benches are most
# of it.
#
# The tools are taken from PATH unless overridden:
#   IVERILOG=... VVP=... VERILATOR=... ./run_all.sh
set -e
cd "$(dirname "$0")"
mkdir -p build logs

IVERILOG="${IVERILOG:-iverilog}"
VVP="${VVP:-vvp}"
VERILATOR="${VERILATOR:-verilator}"
export IVERILOG VVP VERILATOR

echo "== make the records and the ROM =="
python3 py/make_records.py

echo
echo "== stateful lanes, correctness, 2 and 4 slots (Icarus) =="
"$IVERILOG" -g2012 -Isim -o build/tb_sf.vvp sim/tb_sf.v rtl/*.v
"$VVP" build/tb_sf.vvp | tee logs/tb_sf.log
"$IVERILOG" -g2012 -Isim -o build/tb_sf4.vvp sim/tb_sf.v sim/tb_sf4.v rtl/*.v
"$VVP" build/tb_sf4.vvp | tee logs/tb_sf4.log

echo
echo "== randomized equivalence against the Python model =="
python3 py/fuzz_equiv.py | tee logs/fuzz.log

echo
echo "== stateless lanes and every rate bench =="
./run_benches_upper.sh

echo
echo "done: every log is in logs/, and every one should end in PASS"
