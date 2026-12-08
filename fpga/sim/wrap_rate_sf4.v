// wrap_rate_sf4.v -- the stateful rate bench on four-slot lanes: the
// same 264 lanes, twice the SHA-256 cores a lane, so the round is
// shorter and the rate higher at the cost of the area of the extra
// cores.  For the 4-slot/2-slot comparison at equal core counts see
// wrap_rate_sf.v (264 two-slot lanes = 528 cores) and
// wrap_rate_sf_ub.v (528 two-slot lanes = 1,056 cores, the same as
// this build's 264 x 4).
`timescale 1ns/1ps
module wrap_rate_sf4;
    `include "tb_consts_sf.vh"
    tb_rate #(
        .LANES(264),
        .STATELESS(0),
        .NSLOT(4),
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
