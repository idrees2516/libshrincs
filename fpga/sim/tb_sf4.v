// tb_sf4.v -- the stateful correctness bench of sim/tb_sf.v on four-slot
// lanes: the same 44 checks, the same verdicts, fewer clocks a round.
`timescale 1ns/1ps
module tb_sf4;
    tb_sf #(.NSLOT(4)) u ();
endmodule
