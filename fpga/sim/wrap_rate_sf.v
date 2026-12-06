// wrap_rate_sf.v -- the rate bench for the stateful lanes: enough of them
// to pass three million verifications a second at the bench's clock.
`timescale 1ns/1ps
module wrap_rate_sf;
    `include "tb_consts_sf.vh"
    tb_rate #(
        .LANES(264),
        .STATELESS(0),
        .LAST(159),
        .ROUNDS(40),
        .COMP(256),                    // the depth-1 record, midstate included
        .ROM_CRC(TB_CRC_SF_ROM),
        .REC_CRC(TB_CRC_SF_ROM),
        .IDLE(25000),
        .TIMEOUT(40000),
        .REC_HEX("records/sf_d1.hex")
    ) tb ();
endmodule
