// wrap_rate_sf_ub.v -- the stateful rate bench at the efficiency point:
// 528 two-slot lanes, 1,056 SHA-256 cores -- twice the lanes of the
// five-million-a-second build (wrap_rate_sf.v) at the same slots a lane,
// the build that measures the most this machine elaborates and the
// upper bound of the rate at a fixed core count, since two slots a lane
// is the split that keeps the most cores hashing (the serial phases of
// a verification can only ever use slot 0, so every slot past the
// second idles through them while the lane count it costs could have
// hashed chains elsewhere).  wrap_rate_sf4.v and wrap_rate_sf8.v run
// the same 1,056 cores as four-slot and eight-slot lanes for the
// comparison.
`timescale 1ns/1ps
module wrap_rate_sf_ub;
    `include "tb_consts_sf.vh"
    tb_rate #(
        .LANES(528),
        .STATELESS(0),
        .NSLOT(2),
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
