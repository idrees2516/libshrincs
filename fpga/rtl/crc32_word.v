// crc32_word.v -- the CRC-32 of one more 32-bit word, zlib's polynomial,
// each word most significant byte first. Combinational: `c` is the
// running value (started at 32'hffff_ffff by the caller, finished by the
// caller complementing it).
module crc32_word (
    input  wire [31:0] c,
    input  wire [31:0] d,
    output wire [31:0] n
);
    function [31:0] step;
        input [31:0] crc;
        input [7:0]  b;
        integer i;
        reg [31:0] x;
        begin
            x = crc ^ {24'd0, b};
            for (i = 0; i < 8; i = i + 1)
                x = x[0] ? {1'b0, x[31:1]} ^ 32'hEDB8_8320 : {1'b0, x[31:1]};
            step = x;
        end
    endfunction

    assign n = step(step(step(step(c, d[31:24]), d[23:16]), d[15:8]), d[7:0]);
endmodule
