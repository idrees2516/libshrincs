// sf_lane.v -- verifies one stateful SHRINCS signature at a time with one
// SHA-256 core.
//
// A record is streamed in as 32-bit words (first byte of each field in the
// top byte of its first word), then the lane runs the whole verification
// and reports a verdict. Fixed in this version: a 32-byte message and an
// empty context.
//
// Record layout, in words:
//
//     0..3     R            the signature's randomizer
//     4..7     pk_seed      \
//     8..11    sf_root       > the public key
//    12..15    sl_root      /
//    16..23    message      32 bytes
//    24        {leaf_height[7:0], 8'd0, counter[15:0]}
//    25..26    leaf_index   64 bits
//    27        unused
//    28..155   the 32 chain values, 4 words each
//    156..     the authentication path, 4 words per level,
//              255 - leaf_height levels
//
// The order is the order the first hash reads it in, so the read pointer
// only ever jumps at the start of a hash.
//
// Work, in compressions (66 clocks each): the per-key midstate (1), the
// message digest (4), the grinding hash (1), the chain steps (240 for a
// valid signature), the leaf (9), one per path level.
//
// Verdict codes: 1 = valid, 0 = not valid, 2 = record malformed (length
// does not match the leaf height, leaf height 255, or longer than this
// build's memory).
module sf_lane #(
    parameter AW = 11                  // record memory holds 2**AW words
) (
    input  wire        clk,
    input  wire        rst,
    input  wire        s_valid,
    output wire        s_ready,
    input  wire [31:0] s_data,
    input  wire        s_last,
    output reg         v_valid,        // one clock
    output reg  [1:0]  v_code
);
    localparam [1:0] V_REJECT = 2'd0, V_PASS = 2'd1, V_FORMAT = 2'd2;

    // Scheme parameters.
    localparam [8:0] CONSTANT_SUM = 9'd240;
    localparam [3:0] CHAIN_TOP    = 4'd15;
    localparam [7:0] FXMSS_HEIGHT = 8'd255;
    localparam [7:0] T_CHAIN = 8'd16, T_LEAF = 8'd17, T_TREE = 8'd18, T_GRIND = 8'd22;

    // Record addresses.
    localparam [AW-1:0] A_R      = 0;
    localparam [AW-1:0] A_PKSEED = 4;
    localparam [AW-1:0] A_SFROOT = 8;
    localparam [AW-1:0] A_HDR    = 24;
    localparam [AW-1:0] A_CHAIN  = 28;
    localparam [10:0]   FIXED_WORDS = 11'd156;

    localparam [255:0] IV =
        256'h6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19;

    localparam [3:0] S_LOAD = 4'd0, S_CHECK = 4'd1, S_HASH = 4'd2, S_SUM = 4'd3,
                     S_CHAIN = 4'd4, S_WB = 4'd5, S_PATH = 4'd6, S_CMP = 4'd7,
                     S_OUT = 4'd8;

    // Which hash the core is doing.
    localparam [2:0] K_MID = 3'd0,     // per-key midstate: one raw block
                     K_D1  = 3'd1,     // message digest, inner hash (2 blocks)
                     K_D2  = 3'd2,     // message digest, outer hash (2 blocks)
                     K_G   = 3'd3,     // grinding hash
                     K_F   = 3'd4,     // one chain step
                     K_T   = 3'd5,     // chain tips to leaf (9 blocks)
                     K_H   = 3'd6;     // one tree level

    // How a source word is placed in the block. Everything after a 22-byte
    // address sits 16 bits off the word grid; the tail of the inner digest
    // sits 8 bits off.
    localparam [1:0] G_RAW = 2'd0, G_16 = 2'd1, G_8 = 2'd2;

    reg [3:0]    state;
    reg [2:0]    kind;
    reg [3:0]    blk;
    reg [5:0]    ci;                   // chain number, 32 = all done
    reg [3:0]    cj;                   // position of the current step in its chain
    reg          srcram;               // this step starts from the signature's value
    reg          par;                  // the node being combined is a right child
    reg [7:0]    ah;                   // address: height
    reg [63:0]   aidx;                 // address: index
    reg [15:0]   counter;
    reg [127:0]  pos;                  // chain positions, current chain on top
    reg [8:0]    acc;
    reg [5:0]    cnt;
    reg          mism;
    reg          ovf;
    reg [AW:0]   nwords;
    reg [AW-1:0] rp;
    reg [AW-1:0] wp;
    reg [23:0]   carry;
    reg [255:0]  mid;                  // per-key midstate
    reg [255:0]  dig;                  // last hash result; rotates a word at a time

    wire         core_idle;
    wire         core_feed;
    wire [3:0]   fidx;
    wire         core_fin;
    wire [255:0] core_sum;
    wire [31:0]  q;                    // record memory: always the word at rp

    // ---- chaining value for the block in progress ---------------------------
    wire plain   = (kind == K_MID) || (kind == K_D1) || (kind == K_D2);
    wire blk0    = (blk == 4'd0);
    wire [255:0] core_init = (plain && blk0) ? IV :
                             ((plain || kind == K_T) && !blk0) ? dig : mid;

    wire core_start = (state == S_HASH) && core_idle;

    // ---- message words --------------------------------------------------------
    // For each of the 16 words of the block: where it comes from and how it
    // is aligned. Memory words are taken in address order, result words by
    // rotating `dig`.
    reg [31:0] cur;
    reg [1:0]  gmode;
    reg        use_ram;
    reg        use_dig;
    reg        hdr;                    // the bits ahead of this word come from the address
    reg        lenw;                   // this word is the message length
    reg [15:0] len;
    reg [7:0]  tbyte;

    wire f_lo = (fidx >= 4'd5) && (fidx <= 4'd8);     // first 16-byte slot after an address
    wire f_hi = (fidx >= 4'd9) && (fidx <= 4'd12);    // second 16-byte slot

    always @* begin
        cur     = 32'd0;
        gmode   = G_16;
        use_ram = 1'b0;
        use_dig = 1'b0;
        hdr     = 1'b0;
        lenw    = 1'b0;
        len     = 16'd0;
        tbyte   = 8'd0;
        case (kind)
            K_MID: begin                                  // pk_seed, then 48 zero bytes
                gmode   = G_RAW;
                use_ram = (fidx < 4'd4);
            end
            K_D1: begin
                // R, pk_seed, sf_root, leaf (9 bytes), 0, 0, sl_root, message
                if (blk0) begin
                    gmode = G_RAW;
                    if (fidx < 4'd12)       use_ram = 1'b1;
                    else if (fidx == 4'd12) cur = {ah, aidx[63:40]};
                    else if (fidx == 4'd13) cur = aidx[39:8];
                    else begin
                        gmode   = G_8;
                        use_ram = 1'b1;
                        hdr     = (fidx == 4'd14);
                    end
                end else begin
                    gmode = G_8;
                    if (fidx < 4'd10)       use_ram = 1'b1;
                    else if (fidx == 4'd10) cur = 32'h8000_0000;
                    else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h0358; end
                end
            end
            K_D2: begin
                // R, pk_seed, inner digest, leaf (9 bytes)
                if (blk0) begin
                    gmode   = G_RAW;
                    use_ram = (fidx < 4'd8);
                    use_dig = (fidx >= 4'd8);
                end else begin
                    tbyte = 8'h80;                        // the padding byte follows the leaf
                    hdr   = (fidx == 4'd0);
                    if (fidx == 4'd0)       cur = aidx[55:24];
                    else if (fidx == 4'd1)  cur = {aidx[23:0], tbyte};
                    else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h0248; end
                end
            end
            K_G: begin
                // address (10 bytes), digest, 8 zero bytes, counter
                tbyte = T_GRIND;
                hdr   = (fidx == 4'd0);
                if (fidx == 4'd0)       cur = aidx[55:24];
                else if (fidx == 4'd1)  cur = {aidx[23:0], tbyte};
                else if (fidx <= 4'd9)  use_dig = 1'b1;
                else if (fidx == 4'd12) cur = {counter, 16'h8000};
                else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h03a0; end
            end
            K_F: begin
                // address (chain number, step), 16-byte value
                tbyte = T_CHAIN;
                hdr   = (fidx == 4'd0);
                if (fidx == 4'd0)       cur = aidx[55:24];
                else if (fidx == 4'd1)  cur = {aidx[23:0], tbyte};
                else if (fidx == 4'd3)  cur = {26'd0, ci};
                else if (fidx == 4'd4)  cur = {28'd0, cj};
                else if (f_lo) begin
                    use_ram = srcram;
                    use_dig = !srcram;
                end
                else if (fidx == 4'd9)  cur = 32'h8000_0000;
                else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h0330; end
            end
            K_T: begin
                // address, then the 32 chain tips: 9 blocks
                tbyte = T_LEAF;
                if (blk0) begin
                    hdr = (fidx == 4'd0);
                    if (fidx == 4'd0)      cur = aidx[55:24];
                    else if (fidx == 4'd1) cur = {aidx[23:0], tbyte};
                    else if (fidx >= 4'd5) use_ram = 1'b1;
                end else if (blk != 4'd8) begin
                    use_ram = 1'b1;
                end else begin
                    if (fidx < 4'd5)        use_ram = 1'b1;
                    else if (fidx == 4'd5)  cur = 32'h8000_0000;
                    else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h12b0; end
                end
            end
            K_H: begin
                // parent address, left child, right child
                tbyte = T_TREE;
                hdr   = (fidx == 4'd0);
                if (fidx == 4'd0)       cur = aidx[55:24];
                else if (fidx == 4'd1)  cur = {aidx[23:0], tbyte};
                else if (f_lo) begin
                    use_ram = par;
                    use_dig = !par;
                end
                else if (f_hi) begin
                    use_ram = !par;
                    use_dig = par;
                end
                else if (fidx == 4'd13) cur = 32'h8000_0000;
                else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h03b0; end
            end
            default: ;
        endcase
    end

    wire [31:0] src   = use_ram ? q : (use_dig ? dig[255:224] : cur);
    wire [31:0] w_g16 = {hdr ? {ah, aidx[63:56]} : carry[15:0], src[31:16]};
    wire [31:0] w_g8  = {hdr ? {aidx[7:0], 16'd0} : carry, src[31:24]};
    wire [31:0] core_w = lenw ? {16'd0, len} :
                         (gmode == G_16) ? w_g16 :
                         (gmode == G_8)  ? w_g8  : src;

    // ---- record memory ----------------------------------------------------------
    wire [AW-1:0] chain_addr = A_CHAIN + {{(AW-7){1'b0}}, ci[4:0], 2'b00};
    wire          loading    = (state == S_LOAD);
    wire          full       = nwords[AW];
    wire          s_take     = s_valid && s_ready;

    assign s_ready = loading;

    reg           rp_ld;
    reg [AW-1:0]  rp_val;
    always @* begin
        rp_ld  = 1'b0;
        rp_val = A_R;
        case (state)
            S_CHECK: begin rp_ld = 1'b1; rp_val = A_PKSEED; end
            S_HASH:  rp_ld = core_fin && (kind == K_MID || (kind == K_D1 && !blk0));
            S_CHAIN: begin rp_ld = 1'b1; rp_val = (ci == 6'd32) ? A_CHAIN : chain_addr; end
            S_PATH:  begin rp_ld = (ah == FXMSS_HEIGHT); rp_val = A_SFROOT; end
            default: ;
        endcase
    end

    wire          rp_inc = (core_feed && use_ram) || (state == S_CMP);
    wire [AW-1:0] rp_nxt = rp_ld ? rp_val : (rp_inc ? rp + {{(AW-1){1'b0}}, 1'b1} : rp);

    wire          ram_we    = (s_take && !full) || (state == S_WB);
    wire [AW-1:0] ram_waddr = loading ? nwords[AW-1:0] : wp;
    wire [31:0]   ram_wdata = loading ? s_data : dig[255:224];

    sf_ram #(.AW(AW)) u_ram (
        .clk(clk), .we(ram_we), .waddr(ram_waddr), .wdata(ram_wdata),
        .raddr(rp_nxt), .q(q));

    sha256_core u_core (
        .clk(clk), .rst(rst), .start(core_start), .init(core_init), .w_in(core_w),
        .idle(core_idle), .feed(core_feed), .fidx(fidx), .fin(core_fin), .sum(core_sum));

    // ---- sequencing ---------------------------------------------------------------
    wire [3:0]   p        = pos[127:124];
    wire [127:0] pos_rot  = {pos[123:0], pos[127:124]};
    wire [8:0]   acc_n    = acc + {5'd0, p};
    wire [10:0]  expected = FIXED_WORDS + {1'b0, ~ah, 2'b00};   // 156 + 4 * (255 - height)
    wire         dig_rot  = (core_feed && use_dig) || (state == S_WB) || (state == S_CMP);
    wire         word_eq  = (q == dig[255:224]);

    always @(posedge clk) begin
        rp <= rp_nxt;

        if (core_fin)     dig <= core_sum;
        else if (dig_rot) dig <= {dig[223:0], dig[255:224]};

        if (core_fin && kind == K_MID) mid <= core_sum;

        if (core_feed) begin
            if (gmode == G_16)     carry[15:0] <= src[15:0];
            else if (gmode == G_8) carry       <= src[23:0];
        end

        v_valid <= 1'b0;

        if (rst) begin
            state  <= S_LOAD;
            nwords <= {(AW+1){1'b0}};
            ovf    <= 1'b0;
        end else begin
            case (state)
                S_LOAD: if (s_take) begin
                    if (full) ovf <= 1'b1;
                    else      nwords <= nwords + {{AW{1'b0}}, 1'b1};
                    if (nwords[AW-1:0] == A_HDR && !full) begin
                        ah      <= s_data[31:24];
                        counter <= s_data[15:0];
                    end
                    if (nwords[AW-1:0] == A_HDR + {{(AW-1){1'b0}}, 1'b1} && !full)
                        aidx[63:32] <= s_data;
                    if (nwords[AW-1:0] == A_HDR + {{(AW-2){1'b0}}, 2'd2} && !full)
                        aidx[31:0] <= s_data;
                    if (s_last) state <= S_CHECK;
                end

                S_CHECK: begin
                    if (ovf || ah == FXMSS_HEIGHT
                            || {{(31-AW){1'b0}}, nwords} != {21'd0, expected}) begin
                        v_code <= V_FORMAT;
                        state  <= S_OUT;
                    end else begin
                        kind  <= K_MID;
                        blk   <= 4'd0;
                        state <= S_HASH;
                    end
                end

                // A hash is under way. Everything here happens in the clock
                // of the final addition, so the next block can start at once.
                S_HASH: if (core_fin) begin
                    case (kind)
                        K_MID: begin kind <= K_D1; blk <= 4'd0; end
                        K_D1:  if (blk0) blk <= 4'd1;
                               else begin kind <= K_D2; blk <= 4'd0; end
                        K_D2:  if (blk0) blk <= 4'd1;
                               else begin kind <= K_G; blk <= 4'd0; end
                        K_G: begin
                            pos   <= core_sum[255:128];
                            acc   <= 9'd0;
                            cnt   <= 6'd0;
                            state <= S_SUM;
                        end
                        K_F: begin
                            if (cj == CHAIN_TOP - 4'd1) begin
                                cnt   <= 6'd0;
                                state <= S_WB;
                            end else begin
                                cj     <= cj + 4'd1;
                                srcram <= 1'b0;
                            end
                        end
                        K_T:  if (blk == 4'd8) state <= S_PATH;
                              else blk <= blk + 4'd1;
                        default: state <= S_PATH;            // K_H
                    endcase
                end

                // The 32 positions must sum to the constant.
                S_SUM: begin
                    acc <= acc_n;
                    pos <= pos_rot;
                    cnt <= cnt + 6'd1;
                    if (cnt == 6'd31) begin
                        if (acc_n == CONSTANT_SUM) begin
                            ci    <= 6'd0;
                            state <= S_CHAIN;
                        end else begin
                            v_code <= V_REJECT;
                            state  <= S_OUT;
                        end
                    end
                end

                // Start the next chain, or the leaf hash once all are done.
                S_CHAIN: begin
                    if (ci == 6'd32) begin
                        kind  <= K_T;
                        blk   <= 4'd0;
                        state <= S_HASH;
                    end else if (p == CHAIN_TOP) begin       // already at the top
                        ci  <= ci + 6'd1;
                        pos <= pos_rot;
                    end else begin
                        cj     <= p;
                        srcram <= 1'b1;
                        wp     <= chain_addr;
                        kind   <= K_F;
                        blk    <= 4'd0;
                        state  <= S_HASH;
                    end
                end

                // Put the chain's tip where its signature value was.
                S_WB: begin
                    wp  <= wp + {{(AW-1){1'b0}}, 1'b1};
                    cnt <= cnt + 6'd1;
                    if (cnt == 6'd3) begin
                        ci    <= ci + 6'd1;
                        pos   <= pos_rot;
                        state <= S_CHAIN;
                    end
                end

                // One tree level, or the final comparison at the root.
                S_PATH: begin
                    if (ah == FXMSS_HEIGHT) begin
                        cnt   <= 6'd0;
                        mism  <= 1'b0;
                        state <= S_CMP;
                    end else begin
                        par   <= aidx[0];
                        ah    <= ah + 8'd1;
                        aidx  <= {1'b0, aidx[63:1]};
                        kind  <= K_H;
                        blk   <= 4'd0;
                        state <= S_HASH;
                    end
                end

                // Root against sf_root, a word at a time. The index must have
                // shifted down to zero: that is the leaf-index range check.
                S_CMP: begin
                    if (!word_eq) mism <= 1'b1;
                    cnt <= cnt + 6'd1;
                    if (cnt == 6'd3) begin
                        v_code <= (!mism && word_eq && aidx == 64'd0) ? V_PASS : V_REJECT;
                        state  <= S_OUT;
                    end
                end

                default: begin                               // S_OUT
                    v_valid <= 1'b1;
                    nwords  <= {(AW+1){1'b0}};
                    ovf     <= 1'b0;
                    state   <= S_LOAD;
                end
            endcase
        end
    end
endmodule
