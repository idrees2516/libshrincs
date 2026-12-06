// wrap_rate_sl.v -- the rate bench for the stateless lanes: enough of them
// to pass five million verifications a second at the bench's clock, on
// the record the bitstream itself replays.
//
// The lanes are the two-slot kind, so the round is about half as long as
// the one-slot one at 1600 lanes was. 1600 of them verify at over five
// million a second; this bench runs 400 of them (as many as this machine
// can elaborate and compile at once) and claims the rate at 1600 by the
// rule it is checked against: the group counts a round's verdicts at one
// lane per clock, so the 1600-lane round is the 400-lane round plus 1200
// clocks. The 4-lane rounds of sim/tb_sl.v and this bench's 400-lane
// rounds differ by just that tally: 58,954 and 59,350 clocks. On a
// machine that can fit 1600 two-slot lanes at once, set LANES to 1600
// and CLAIM to 0 and the same bench measures it directly.
`timescale 1ns/1ps
module wrap_rate_sl;
    `include "tb_consts_sl.vh"
    tb_rate #(
        .LANES(400),
        .STATELESS(1),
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
