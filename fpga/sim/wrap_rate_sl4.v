// wrap_rate_sl4.v -- the stateless rate bench on four-slot lanes:
// 200 lanes run, the rate claimed at 1600, the same core count as the
// 400 two-slot lanes of wrap_rate_sl.v (800 SHA-256 cores) so the two
// runs measure what a wider pool buys at a fixed core count and what it
// costs.  The claim rule is the one the 4- and 400-lane rounds check
// against the real thing: the group counts a round's verdicts at one
// lane per clock, so the 1600-lane round is the 200-lane round plus
// 1400 clocks.
`timescale 1ns/1ps
module wrap_rate_sl4;
    `include "tb_consts_sl.vh"
    tb_rate #(
        .LANES(200),
        .STATELESS(1),
        .NSLOT(4),
        .CLAIM(1600),
        .LAST(1463),
        .ROUNDS(4),
        .COMP(1578),                   // the built-in record, midstate included
        .ROM_CRC(TB_CRC_SL),
        .REC_CRC(TB_CRC_SL),
        .IDLE(130000),
        .TIMEOUT(150000),
        .REC_HEX("records/sl_record.hex")
    ) tb ();
endmodule
