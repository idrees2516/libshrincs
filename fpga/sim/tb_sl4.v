// tb_sl4.v -- the stateless correctness bench of sim/tb_sl.v on
// four-slot lanes: the same 29 checks, the same verdicts, fewer clocks a
// round.
`timescale 1ns/1ps
module tb_sl4;
    tb_sl #(.NSLOT(4)) u ();
endmodule
