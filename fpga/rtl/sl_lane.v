// sl_lane.v -- verifies one stateless SHRINCS signature at a time with one
// SHA-256 core. The stateful path has its own lane, sf_lane.v; this one
// follows the same plan (record in a block RAM laid out in hash order,
// message words fed to the core one per clock, the last result rotating a
// word at a time) with a longer sequence.
//
// Fixed in this version: a 32-byte message and an empty context.
//
// Record layout, in 32-bit words (first byte of a field in the top byte of
// its first word), 1,464 words:
//
//     0..3      R            the signature's randomizer
//     4..7      pk_seed      \
//     8..11     sl_root       > the public key
//    12..15     sf_root      /
//    16..23     message      32 bytes
//    24..583    10 FORS trees: a value and 13 siblings each, 4 words apiece
//   584..1463   5 hypertree layers: 35 chain values and 9 siblings each
//
// Words 1464..1503 of the memory are scratch for the ten FORS roots.
//
// Work, in compressions (66 clocks each): the per-key midstate (1), the
// message digest (4), FORS (140, then 3 to combine the roots), and per
// layer 0 to 510 chain steps, 10 for the leaf and 9 for the path. Nothing
// is checked before the end: the only test is the root against sl_root.
//
// Verdict codes: 1 = valid, 0 = not valid, 2 = record malformed (not
// exactly 1,464 words).
module sl_lane #(
    parameter AW = 11                  // record memory holds 2**AW words; at least 11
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
    localparam [3:0] CHAIN_TOP    = 4'd15;
    localparam [5:0] MSG_CHAINS   = 6'd32;
    localparam [5:0] CHAINS       = 6'd35;          // 32 and 3 checksum digits
    localparam [8:0] CHECKSUM_MAX = 9'd480;
    localparam [2:0] LAST_LAYER   = 3'd4;
    localparam [3:0] XMSS_HEIGHT  = 4'd9;
    localparam [3:0] FORS_TREES   = 4'd10;
    localparam [3:0] FORS_HEIGHT  = 4'd13;
    localparam [7:0] T_WOTS = 8'd0, T_LEAF = 8'd1, T_XMSS = 8'd2, T_FORS = 8'd3, T_ROOTS = 8'd4;

    // Record addresses.
    localparam [AW-1:0] A_R       = 0;
    localparam [AW-1:0] A_PKSEED  = 4;
    localparam [AW-1:0] A_SLROOT  = 8;
    localparam [AW-1:0] A_FORS    = 24;
    localparam [AW-1:0] A_LAYERS  = 584;
    localparam [AW-1:0] A_SCRATCH = 1464;
    localparam [AW-1:0] LAYER_WORDS = 176;          // (35 + 9) * 4
    localparam [11:0]   RECORD_WORDS = 12'd1464;

    localparam [255:0] IV =
        256'h6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19;

    localparam [3:0] S_LOAD = 4'd0, S_CHECK = 4'd1, S_HASH = 4'd2, S_FORS = 4'd3,
                     S_FNODE = 4'd4, S_WB = 4'd5, S_SUM = 4'd6, S_CHAIN = 4'd7,
                     S_PATH = 4'd8, S_CMP = 4'd9, S_OUT = 4'd10;

    // Which hash the core is doing.
    localparam [3:0] K_MID = 4'd0,     // per-key midstate: one raw block
                     K_D1  = 4'd1,     // message digest, inner hash (2 blocks)
                     K_D2  = 4'd2,     // message digest, outer hash (2 blocks)
                     K_FL  = 4'd3,     // FORS leaf
                     K_FH  = 4'd4,     // FORS tree level
                     K_TK  = 4'd5,     // FORS roots to one value (3 blocks)
                     K_F   = 4'd6,     // one chain step
                     K_T   = 4'd7,     // chain tips to leaf (10 blocks)
                     K_H   = 4'd8;     // one tree level of a layer

    // Alignment of a source word in the block: on the word grid, or 16 bits
    // off it (everything after a 22-byte address, and the tail of the
    // inner digest after its two zero bytes).
    localparam G_RAW = 1'b0, G_16 = 1'b1;

    reg [3:0]    state;
    reg [3:0]    kind;
    reg [3:0]    blk;
    reg [3:0]    fi;                   // FORS tree, 10 = all done
    reg [3:0]    fh;                   // height of the FORS node being made
    reg [16:0]   tix;                  // its index
    reg [129:0]  fsr;                  // FORS indexes still to use, current on top
    reg [35:0]   tree;                 // address: tree within the layer
    reg [8:0]    leaf;                 // address: key pair within the tree
    reg [2:0]    layer;
    reg [8:0]    kx;                   // index of the layer-tree node being made
    reg [3:0]    kh;                   // its height
    reg [AW-1:0] lbase;                // where the current layer's words start
    reg [5:0]    ci;                   // chain number, 35 = all done
    reg [3:0]    cj;                   // position of the current step in its chain
    reg          srcram;               // this step starts from the signature's value
    reg          par;                  // the node being combined is a right child
    reg          wb_fors;              // the write-back in progress is a FORS root
    reg [127:0]  pos;                  // message chain positions, current on top
    reg [11:0]   cs;                   // checksum digits, current on top
    reg [8:0]    acc;
    reg [5:0]    cnt;
    reg          mism;
    reg          ovf;
    reg [AW:0]   nwords;
    reg [AW-1:0] rp;
    reg [AW-1:0] wp;
    reg [15:0]   carry;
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
    wire multi   = plain || (kind == K_TK) || (kind == K_T);
    wire blk0    = (blk == 4'd0);
    wire [255:0] core_init = (plain && blk0) ? IV : ((multi && !blk0) ? dig : mid);

    wire core_start = (state == S_HASH) && core_idle;

    // ---- message words --------------------------------------------------------
    reg [31:0] cur;
    reg        gmode;
    reg        use_ram;
    reg        use_dig;
    reg        hdr;                    // the 16 bits ahead of this word are given, not carried
    reg [15:0] hdr_bits;
    reg        lenw;                   // this word is the message length
    reg [15:0] len;
    reg [7:0]  tbyte;
    reg [31:0] word1, word2, word3;    // the three payload words of the address

    wire f_lo = (fidx >= 4'd5) && (fidx <= 4'd8);     // first 16-byte slot after an address
    wire f_hi = (fidx >= 4'd9) && (fidx <= 4'd12);    // second 16-byte slot

    always @* begin
        cur      = 32'd0;
        gmode    = G_16;
        use_ram  = 1'b0;
        use_dig  = 1'b0;
        hdr      = 1'b0;
        hdr_bits = {5'd0, layer, 8'd0};               // layer, then the top byte of the tree index
        lenw     = 1'b0;
        len      = 16'd0;
        tbyte    = 8'd0;
        word1    = {23'd0, leaf};
        word2    = 32'd0;
        word3    = 32'd0;

        case (kind)
            K_FL:    begin tbyte = T_FORS;  word3 = {15'd0, tix}; end
            K_FH:    begin tbyte = T_FORS;  word2 = {28'd0, fh}; word3 = {15'd0, tix}; end
            K_TK:    tbyte = T_ROOTS;
            K_F:     begin tbyte = T_WOTS;  word2 = {26'd0, ci}; word3 = {28'd0, cj}; end
            K_T:     tbyte = T_LEAF;
            K_H:     begin tbyte = T_XMSS;  word1 = 32'd0; word2 = {28'd0, kh}; word3 = {23'd0, kx}; end
            default: ;
        endcase

        if (plain) begin
            case (kind)
                K_MID: begin                              // pk_seed, then 48 zero bytes
                    gmode   = G_RAW;
                    use_ram = (fidx < 4'd4);
                end
                K_D1: begin
                    // R, pk_seed, sl_root, 0, 0, sf_root, message
                    if (blk0) begin
                        use_ram = 1'b1;
                        if (fidx < 4'd12) gmode = G_RAW;
                        else begin
                            hdr      = (fidx == 4'd12);
                            hdr_bits = 16'd0;             // the two zero bytes
                        end
                    end else begin
                        if (fidx < 4'd8)        use_ram = 1'b1;
                        else if (fidx == 4'd8)  cur = 32'h8000_0000;
                        else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h0310; end
                    end
                end
                default: begin                            // K_D2
                    // R, pk_seed, inner digest, four zero bytes
                    gmode = G_RAW;
                    if (blk0) begin
                        use_ram = (fidx < 4'd8);
                        use_dig = (fidx >= 4'd8);
                    end else begin
                        if (fidx == 4'd1)       cur = 32'h8000_0000;
                        else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h0220; end
                    end
                end
            endcase
        end else if (blk0 && fidx <= 4'd4) begin
            // The 22-byte address that starts every other hash.
            hdr = (fidx == 4'd0);
            case (fidx)
                4'd0:    cur = {20'd0, tree[35:24]};
                4'd1:    cur = {tree[23:0], tbyte};
                4'd2:    cur = word1;
                4'd3:    cur = word2;
                default: cur = word3;
            endcase
        end else begin
            case (kind)
                K_FL, K_F: begin                          // one 16-byte value
                    if (f_lo) begin
                        use_ram = (kind == K_FL) || srcram;
                        use_dig = !use_ram;
                    end
                    else if (fidx == 4'd9)  cur = 32'h8000_0000;
                    else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h0330; end
                end
                K_FH, K_H: begin                          // left child, right child
                    if (f_lo) begin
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
                K_TK: begin                               // the ten FORS roots: 3 blocks
                    if (blk != 4'd2)        use_ram = 1'b1;
                    else if (fidx < 4'd13)  use_ram = 1'b1;
                    else if (fidx == 4'd13) cur = 32'h8000_0000;
                    else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h07b0; end
                end
                default: begin                            // K_T: the 35 chain tips, 10 blocks
                    if (blk != 4'd9)        use_ram = 1'b1;
                    else if (fidx == 4'd0)  use_ram = 1'b1;
                    else if (fidx == 4'd1)  cur = 32'h8000_0000;
                    else if (fidx == 4'd15) begin lenw = 1'b1; len = 16'h1430; end
                end
            endcase
        end
    end

    wire [31:0] src    = use_ram ? q : (use_dig ? dig[255:224] : cur);
    wire [31:0] w_g16  = {hdr ? hdr_bits : carry, src[31:16]};
    wire [31:0] core_w = lenw ? {16'd0, len} : ((gmode == G_16) ? w_g16 : src);

    // ---- record memory ----------------------------------------------------------
    wire [AW-1:0] chain_addr = lbase + {{(AW-8){1'b0}}, ci, 2'b00};
    wire [AW-1:0] root_addr  = A_SCRATCH + {{(AW-6){1'b0}}, fi, 2'b00};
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
            S_FORS:  begin
                rp_ld  = (fi == 4'd0) || (fi == FORS_TREES);
                rp_val = (fi == 4'd0) ? A_FORS : A_SCRATCH;
            end
            S_CHAIN: begin rp_ld = 1'b1; rp_val = (ci == CHAINS) ? lbase : chain_addr; end
            S_PATH:  begin rp_ld = (kh == XMSS_HEIGHT) && (layer == LAST_LAYER); rp_val = A_SLROOT; end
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
    wire         msg_chain = (ci < MSG_CHAINS);
    wire [3:0]   p         = msg_chain ? pos[127:124] : cs[11:8];
    wire [127:0] pos_rot   = {pos[123:0], pos[127:124]};
    wire [8:0]   acc_n     = acc + {5'd0, pos[127:124]};
    wire         dig_rot   = (core_feed && use_dig) || (state == S_WB) || (state == S_CMP);
    wire         word_eq   = (q == dig[255:224]);

    always @(posedge clk) begin
        rp <= rp_nxt;

        if (core_fin)     dig <= core_sum;
        else if (dig_rot) dig <= {dig[223:0], dig[255:224]};

        if (core_fin && kind == K_MID) mid <= core_sum;

        if (core_feed && gmode == G_16) carry <= src[15:0];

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
                    if (s_last) state <= S_CHECK;
                end

                S_CHECK: begin
                    if (ovf || {{(31-AW){1'b0}}, nwords} != {20'd0, RECORD_WORDS}) begin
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
                               else begin
                                   // The digest: ten 13-bit FORS indexes, then
                                   // 36 of the next 40 bits and 9 of the 16 after.
                                   fsr   <= core_sum[255:126];
                                   tree  <= core_sum[115:80];
                                   leaf  <= core_sum[72:64];
                                   layer <= 3'd0;
                                   fi    <= 4'd0;
                                   state <= S_FORS;
                               end
                        K_FL, K_FH: state <= S_FNODE;
                        K_TK:  if (blk != 4'd2) blk <= blk + 4'd1;
                               else begin
                                   // The combined FORS value is what layer 0 signs.
                                   pos   <= core_sum[255:128];
                                   acc   <= 9'd0;
                                   cnt   <= 6'd0;
                                   lbase <= A_LAYERS;
                                   state <= S_SUM;
                               end
                        K_F: begin
                            if (cj == CHAIN_TOP - 4'd1) begin
                                cnt     <= 6'd0;
                                wb_fors <= 1'b0;
                                state   <= S_WB;
                            end else begin
                                cj     <= cj + 4'd1;
                                srcram <= 1'b0;
                            end
                        end
                        K_T:   if (blk != 4'd9) blk <= blk + 4'd1;
                               else begin
                                   kx    <= leaf;
                                   kh    <= 4'd0;
                                   state <= S_PATH;
                               end
                        default: state <= S_PATH;            // K_H
                    endcase
                end

                // Start the next FORS tree, or combine the roots once all are done.
                S_FORS: begin
                    blk <= 4'd0;
                    if (fi == FORS_TREES) begin
                        kind  <= K_TK;
                        state <= S_HASH;
                    end else begin
                        tix   <= {fi, fsr[129:117]};
                        fh    <= 4'd0;
                        wp    <= root_addr;
                        kind  <= K_FL;
                        state <= S_HASH;
                    end
                end

                // One level up a FORS tree, or keep its root.
                S_FNODE: begin
                    if (fh == FORS_HEIGHT) begin
                        cnt     <= 6'd0;
                        wb_fors <= 1'b1;
                        state   <= S_WB;
                    end else begin
                        par   <= tix[0];
                        tix   <= {1'b0, tix[16:1]};
                        fh    <= fh + 4'd1;
                        kind  <= K_FH;
                        state <= S_HASH;
                    end
                end

                // Store four words of the last result: a FORS root in the
                // scratch area, or a chain's tip where its signature value was.
                S_WB: begin
                    wp  <= wp + {{(AW-1){1'b0}}, 1'b1};
                    cnt <= cnt + 6'd1;
                    if (cnt == 6'd3) begin
                        if (wb_fors) begin
                            fi    <= fi + 4'd1;
                            fsr   <= {fsr[116:0], 13'd0};
                            state <= S_FORS;
                        end else begin
                            ci <= ci + 6'd1;
                            if (msg_chain) pos <= pos_rot;
                            else           cs  <= {cs[7:0], 4'd0};
                            state <= S_CHAIN;
                        end
                    end
                end

                // Sum the 32 message positions; the checksum digits follow from it.
                S_SUM: begin
                    acc <= acc_n;
                    pos <= pos_rot;
                    cnt <= cnt + 6'd1;
                    if (cnt == 6'd31) begin
                        cs    <= {3'd0, CHECKSUM_MAX - acc_n};
                        ci    <= 6'd0;
                        state <= S_CHAIN;
                    end
                end

                // Start the next chain, or the leaf hash once all are done.
                S_CHAIN: begin
                    blk <= 4'd0;
                    if (ci == CHAINS) begin
                        kind  <= K_T;
                        state <= S_HASH;
                    end else if (p == CHAIN_TOP) begin       // already at the top
                        ci <= ci + 6'd1;
                        if (msg_chain) pos <= pos_rot;
                        else           cs  <= {cs[7:0], 4'd0};
                    end else begin
                        cj     <= p;
                        srcram <= 1'b1;
                        wp     <= chain_addr;
                        kind   <= K_F;
                        state  <= S_HASH;
                    end
                end

                // One level up the layer's tree; at its root, the next layer
                // signs that root, and after the last layer it is compared.
                S_PATH: begin
                    blk <= 4'd0;
                    if (kh != XMSS_HEIGHT) begin
                        par   <= kx[0];
                        kx    <= {1'b0, kx[8:1]};
                        kh    <= kh + 4'd1;
                        kind  <= K_H;
                        state <= S_HASH;
                    end else if (layer == LAST_LAYER) begin
                        cnt   <= 6'd0;
                        mism  <= 1'b0;
                        state <= S_CMP;
                    end else begin
                        leaf  <= tree[8:0];
                        tree  <= {9'd0, tree[35:9]};
                        layer <= layer + 3'd1;
                        lbase <= lbase + LAYER_WORDS;
                        pos   <= dig[255:128];
                        acc   <= 9'd0;
                        cnt   <= 6'd0;
                        state <= S_SUM;
                    end
                end

                // Root against sl_root, a word at a time.
                S_CMP: begin
                    if (!word_eq) mism <= 1'b1;
                    cnt <= cnt + 6'd1;
                    if (cnt == 6'd3) begin
                        v_code <= (!mism && word_eq) ? V_PASS : V_REJECT;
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
