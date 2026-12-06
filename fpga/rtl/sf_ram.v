// sf_ram.v -- the lane's record memory: 32 bits wide, one write port, one
// registered read port. Written so that it maps to block RAM: one write
// statement, one read statement, all address and data selection outside.
// Contents are never assumed at power-up; every word is written before it
// is read.
module sf_ram #(
    parameter AW = 11
) (
    input  wire          clk,
    input  wire          we,
    input  wire [AW-1:0] waddr,
    input  wire [31:0]   wdata,
    input  wire [AW-1:0] raddr,
    output reg  [31:0]   q
);
    reg [31:0] mem [0:(1 << AW) - 1];

    always @(posedge clk) begin
        q <= mem[raddr];
        if (we) mem[waddr] <= wdata;
    end
endmodule
