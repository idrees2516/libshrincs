// wrap_rate_sl.v -- the rate bench for the stateless lanes: enough of them
// to pass three million verifications a second at the bench's clock, on
// the record the bitstream itself replays.
`timescale 1ns/1ps
module wrap_rate_sl;
    `include "tb_consts_sl.vh"
    tb_rate #(
        .LANES(1600),
        .STATELESS(1),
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
