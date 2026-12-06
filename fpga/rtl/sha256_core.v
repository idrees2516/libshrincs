// sha256_core.v -- one SHA-256 compression, one round per clock.
//
// The caller supplies the chaining value `init` and the 16 message words
// one at a time; the core returns `init` plus the result of the 64 rounds.
// A compression takes 66 clocks: one to load, 64 rounds, one for the
// final addition. A new `start` may follow in the clock after `fin`.
//
//   start   taken when `idle`: the working state loads `init` and word 0
//           is captured from `w_in` in the same clock.
//   feed    `w_in` is being captured this clock; `fidx` says which of the
//           16 message words it is. Word 0 goes with `start`, words 1..15
//           in the fifteen clocks after it.
//   init    must hold from `start` until `fin` has passed.
//   fin     `sum` is the finished chaining value this clock.
//
// No padding and no length handling: the caller builds the blocks.
module sha256_core (
    input  wire         clk,
    input  wire         rst,
    input  wire         start,
    input  wire [255:0] init,
    input  wire [31:0]  w_in,
    output wire         idle,
    output wire         feed,
    output wire [3:0]   fidx,
    output wire         fin,
    output wire [255:0] sum
);
    localparam [1:0] ST_IDLE = 2'd0, ST_RUN = 2'd1, ST_FIN = 2'd2;

    reg [1:0]   state;
    reg [5:0]   t;                      // round being executed
    reg [31:0]  a, b, c, d, e, f, g, h; // working state
    reg [31:0]  wt;                     // message-schedule word for round t
    reg [479:0] wsh;                    // the 15 words before it, oldest on top

    // Round constants (FIPS 180-4, 4.2.2). A case ROM, not an initialised memory.
    function [31:0] kconst;
        input [5:0] i;
        begin
            case (i)
            6'd0 : kconst = 32'h428a2f98; 6'd1 : kconst = 32'h71374491; 6'd2 : kconst = 32'hb5c0fbcf; 6'd3 : kconst = 32'he9b5dba5;
            6'd4 : kconst = 32'h3956c25b; 6'd5 : kconst = 32'h59f111f1; 6'd6 : kconst = 32'h923f82a4; 6'd7 : kconst = 32'hab1c5ed5;
            6'd8 : kconst = 32'hd807aa98; 6'd9 : kconst = 32'h12835b01; 6'd10: kconst = 32'h243185be; 6'd11: kconst = 32'h550c7dc3;
            6'd12: kconst = 32'h72be5d74; 6'd13: kconst = 32'h80deb1fe; 6'd14: kconst = 32'h9bdc06a7; 6'd15: kconst = 32'hc19bf174;
            6'd16: kconst = 32'he49b69c1; 6'd17: kconst = 32'hefbe4786; 6'd18: kconst = 32'h0fc19dc6; 6'd19: kconst = 32'h240ca1cc;
            6'd20: kconst = 32'h2de92c6f; 6'd21: kconst = 32'h4a7484aa; 6'd22: kconst = 32'h5cb0a9dc; 6'd23: kconst = 32'h76f988da;
            6'd24: kconst = 32'h983e5152; 6'd25: kconst = 32'ha831c66d; 6'd26: kconst = 32'hb00327c8; 6'd27: kconst = 32'hbf597fc7;
            6'd28: kconst = 32'hc6e00bf3; 6'd29: kconst = 32'hd5a79147; 6'd30: kconst = 32'h06ca6351; 6'd31: kconst = 32'h14292967;
            6'd32: kconst = 32'h27b70a85; 6'd33: kconst = 32'h2e1b2138; 6'd34: kconst = 32'h4d2c6dfc; 6'd35: kconst = 32'h53380d13;
            6'd36: kconst = 32'h650a7354; 6'd37: kconst = 32'h766a0abb; 6'd38: kconst = 32'h81c2c92e; 6'd39: kconst = 32'h92722c85;
            6'd40: kconst = 32'ha2bfe8a1; 6'd41: kconst = 32'ha81a664b; 6'd42: kconst = 32'hc24b8b70; 6'd43: kconst = 32'hc76c51a3;
            6'd44: kconst = 32'hd192e819; 6'd45: kconst = 32'hd6990624; 6'd46: kconst = 32'hf40e3585; 6'd47: kconst = 32'h106aa070;
            6'd48: kconst = 32'h19a4c116; 6'd49: kconst = 32'h1e376c08; 6'd50: kconst = 32'h2748774c; 6'd51: kconst = 32'h34b0bcb5;
            6'd52: kconst = 32'h391c0cb3; 6'd53: kconst = 32'h4ed8aa4a; 6'd54: kconst = 32'h5b9cca4f; 6'd55: kconst = 32'h682e6ff3;
            6'd56: kconst = 32'h748f82ee; 6'd57: kconst = 32'h78a5636f; 6'd58: kconst = 32'h84c87814; 6'd59: kconst = 32'h8cc70208;
            6'd60: kconst = 32'h90befffa; 6'd61: kconst = 32'ha4506ceb; 6'd62: kconst = 32'hbef9a3f7; 6'd63: kconst = 32'hc67178f2;
            endcase
        end
    endfunction

    // ---- one round ---------------------------------------------------------
    wire [31:0] big1 = {e[5:0], e[31:6]} ^ {e[10:0], e[31:11]} ^ {e[24:0], e[31:25]};
    wire [31:0] ch   = (e & f) ^ (~e & g);
    wire [31:0] big0 = {a[1:0], a[31:2]} ^ {a[12:0], a[31:13]} ^ {a[21:0], a[31:22]};
    wire [31:0] maj  = (a & b) ^ (a & c) ^ (b & c);
    wire [31:0] t1   = h + big1 + ch + kconst(t) + wt;
    wire [31:0] t2   = big0 + maj;

    // ---- message schedule: the word for round t+1, from rounds t-15..t-1 ----
    wire [31:0] wm15 = wsh[479:448];
    wire [31:0] wm14 = wsh[447:416];
    wire [31:0] wm6  = wsh[191:160];
    wire [31:0] wm1  = wsh[31:0];
    wire [31:0] sml0 = {wm14[6:0], wm14[31:7]} ^ {wm14[17:0], wm14[31:18]} ^ {3'b000, wm14[31:3]};
    wire [31:0] sml1 = {wm1[16:0], wm1[31:17]} ^ {wm1[18:0], wm1[31:19]} ^ {10'b0, wm1[31:10]};
    wire [31:0] wnext = sml1 + wm6 + sml0 + wm15;

    wire run  = (state == ST_RUN);
    wire take = (state == ST_IDLE) & start;

    assign idle = (state == ST_IDLE);
    assign fin  = (state == ST_FIN);
    assign feed = take | (run & (t < 6'd15));
    assign fidx = take ? 4'd0 : (t[3:0] + 4'd1);
    assign sum  = {init[255:224] + a, init[223:192] + b, init[191:160] + c, init[159:128] + d,
                   init[127:96]  + e, init[95:64]   + f, init[63:32]   + g, init[31:0]    + h};

    always @(posedge clk) begin
        if (rst) begin
            state <= ST_IDLE;
            t     <= 6'd0;
        end else begin
            case (state)
                ST_IDLE: if (start) begin
                    state <= ST_RUN;
                    t     <= 6'd0;
                end
                ST_RUN: begin
                    t <= t + 6'd1;
                    if (t == 6'd63) state <= ST_FIN;
                end
                default: state <= ST_IDLE;
            endcase
        end
    end

    // Datapath: no reset, every register is loaded before it is used.
    always @(posedge clk) begin
        if (take) begin
            {a, b, c, d, e, f, g, h} <= init;
            wt <= w_in;
        end else if (run) begin
            a <= t1 + t2;
            b <= a;
            c <= b;
            d <= c;
            e <= d + t1;
            f <= e;
            g <= f;
            h <= g;
            wsh <= {wsh[447:0], wt};
            wt  <= (t < 6'd15) ? w_in : wnext;
        end
    end
endmodule
