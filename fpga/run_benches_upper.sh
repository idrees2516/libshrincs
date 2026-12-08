#!/bin/sh
# run_benches_upper.sh -- the bench sequence for the upper-bound runs:
# the two stateless correctness benches under Icarus, then every rate
# bench under Verilator: the two regression builds (two-slot lanes), the
# three stateful upper-bound points at 1,056 cores (528x2, 264x4, 132x8)
# and the stateless four-slot one.  Logs land in logs/.
#
# Every rate build uses --output-split: the single translation unit that
# --binary emits runs out of memory from 528 two-slot lanes up.
#
# The tools are taken from PATH unless overridden:
#   IVERILOG=... VVP=... VERILATOR=... ./run_benches_upper.sh
set -e
cd "$(dirname "$0")"
mkdir -p build logs

IVERILOG="${IVERILOG:-iverilog}"
VVP="${VVP:-vvp}"
VERILATOR="${VERILATOR:-verilator}"

echo "== stateless lanes, correctness, 2 slots (Icarus, about 10 min) =="
"$IVERILOG" -g2012 -Isim -o build/tb_sl.vvp sim/tb_sl.v rtl/*.v
"$VVP" build/tb_sl.vvp | tee logs/tb_sl.log

echo
echo "== stateless lanes, correctness, 4 slots (Icarus) =="
"$IVERILOG" -g2012 -Isim -o build/tb_sl4.vvp sim/tb_sl.v sim/tb_sl4.v rtl/*.v
"$VVP" build/tb_sl4.vvp | tee logs/tb_sl4.log

echo
echo "== stateful rate: 264 lanes x 2 slots, 528 cores (regression) =="
"$VERILATOR" --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sf sim/tb_rate.v sim/wrap_rate_sf.v rtl/*.v \
    -Mdir build/obj_sf -o rate_sf --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sf -f Vwrap_rate_sf.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sf/rate_sf | tee logs/rate_sf.log

echo
echo "== stateful rate: 528 lanes x 2 slots, 1,056 cores =="
"$VERILATOR" --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sf_ub sim/tb_rate.v sim/wrap_rate_sf_ub.v rtl/*.v \
    -Mdir build/obj_sf_ub -o rate_sf_ub --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sf_ub -f Vwrap_rate_sf_ub.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sf_ub/rate_sf_ub | tee logs/rate_sf_ub.log

echo
echo "== stateful rate: 264 lanes x 4 slots, 1,056 cores =="
"$VERILATOR" --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sf4 sim/tb_rate.v sim/wrap_rate_sf4.v rtl/*.v \
    -Mdir build/obj_sf4 -o rate_sf4 --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sf4 -f Vwrap_rate_sf4.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sf4/rate_sf4 | tee logs/rate_sf4.log

echo
echo "== stateful rate: 132 lanes x 8 slots, 1,056 cores =="
"$VERILATOR" --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sf8 sim/tb_rate.v sim/wrap_rate_sf8.v rtl/*.v \
    -Mdir build/obj_sf8 -o rate_sf8 --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sf8 -f Vwrap_rate_sf8.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sf8/rate_sf8 | tee logs/rate_sf8.log

echo
echo "== stateless rate: 200 lanes x 4 slots run, rate claimed at 1600 (800 cores) =="
"$VERILATOR" --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sl4 sim/tb_rate.v sim/wrap_rate_sl4.v rtl/*.v \
    -Mdir build/obj_sl4 -o rate_sl4 --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sl4 -f Vwrap_rate_sl4.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sl4/rate_sl4 | tee logs/rate_sl4.log

echo
echo "== stateless rate: 400 lanes x 2 slots run, rate claimed at 1600 (regression) =="
"$VERILATOR" --cc --exe --main --timing -j 1 -Isim --timescale 1ns/1ps \
    --top-module wrap_rate_sl sim/tb_rate.v sim/wrap_rate_sl.v rtl/*.v \
    -Mdir build/obj_sl -o rate_sl --output-split 8000 --output-split-cfuncs 400
make -C build/obj_sl -f Vwrap_rate_sl.mk -j 1 VM_OPT_FAST=-O1
./build/obj_sl/rate_sl | tee logs/rate_sl.log

echo
echo "done: every log is in logs/, and every one should end in PASS"
