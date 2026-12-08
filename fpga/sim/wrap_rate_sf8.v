// wrap_rate_sf8.v -- the stateful rate bench on eight-slot lanes:
// 132 lanes, 1,056 SHA-256 cores, the same core count as 264 two-slot
// lanes (wrap_rate_sf.v) and 264 four-slot lanes (wrap_rate_sf4.v), so
// the three runs measure how the rate per core falls as the slots a
// lane has rise and the lane count falls.
`timescale 1ns/1ps
module wrap_rate_sf8;
    `include "tb_consts_sf.vh"
    tb_rate #(
        .LANES(132),
        .STATELESS(0),
        .NSLOT(8),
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
