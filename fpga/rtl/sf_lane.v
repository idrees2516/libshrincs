// sf_lane.v -- verifies one stateful SHRINCS signature at a time with two
// interleaved SHA-256 slots.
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
// valid signature), the leaf (9), one per path level.  Everything but the
// chain steps has to be in order, and the 32 chains are independent of
// one another, so they are handed to two slots: slot 0, which also runs
// everything that has to be in order, and slot 1, which only ever hashes
// chains.  The next chain is taken by whichever slot is free, so the work
// cannot finish more than one chain apart.
//
// The slots never read the record memory mid-hash: a chain's first step
// reads its 16 bytes into the slot's buffer before that hash starts, and
// every later step hashes the previous result, so the memory's single
// read port is only asked for words while a buffer is being filled, by
// one slot at a time.  A finished chain's tip is written back over its
// signature value, four words at a time by whichever slot finished it,
// before the leaf hash reads the tips.  The lane verifies a signature in
// the same number of compressions as before; it just spends about half
// the clocks, because the chains are the bulk of the work.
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
                     S_POOL = 4'd4, S_PATH = 4'd5, S_CMP = 4'd6, S_OUT = 4'd7;

    // Which hash slot 0 is doing. Slot 1 only ever does chain steps.
    localparam [2:0] K_MID = 3'd0,     // per-key midstate: one raw block
                     K_D1  = 3'd1,     // message digest, inner hash (2 blocks)
                     K_D2  = 3'd2,     // message digest, outer hash (2 blocks)
                     K_G   = 3'd3,     // grinding hash
                     K_T   = 3'd5,     // chain tips to leaf (9 blocks)
                     K_H   = 3'd6;     // one tree level

    // How a source word is placed in the block. Everything after a 22-byte
    // address sits 16 bits off the word grid; the tail of the inner digest
    // sits 8 bits off.
    localparam [1:0] G_RAW = 2'd0, G_16 = 2'd1, G_8 = 2'd2;

    // A slot's share of the chain pool.
    localparam [1:0] T_IDLE = 2'd0,     // waiting for a chain
                     T_FETCH = 2'd1,    // filling the buffer with 4 words
                     T_RUN = 2'd2,      // hashing the chain's steps
                     T_DRAIN = 2'd3;    // writing the tip back

    reg [3:0]    state;
    reg [2:0]    kind;
    reg [3:0]    blk;
    reg          par;                  // the node being combined is a right child
    reg [7:0]    ah;                   // address: height
    reg [63:0]   aidx;                 // address: index
    reg [15:0]   counter;
    reg [127:0]  pos;                  // chain positions, chain 0 on top
    reg [8:0]    acc;
    reg [5:0]    cnt;
    reg          mism;
    reg          ovf;
    reg [AW:0]   nwords;
    reg [AW-1:0] rp;
    reg [23:0]   carry;
    reg [255:0]  mid;                  // per-key midstate
    reg [255:0]  dig;                  // last hash result; rotates a word at a time

    // The chain pool. next_chain is the first chain not yet handed out.
    reg [1:0]    t_st   [0:1];
    reg [2:0]    t_cnt  [0:1];         // word of the fetch or the drain
    reg [5:0]    t_ci   [0:1];         // the chain this slot is running
    reg [3:0]    t_cj   [0:1];         // position of the current step
    reg          t_src  [0:1];         // this step hashes the fetched value
    reg [255:0]  t_dig  [0:1];
    reg [15:0]   t_carry[0:1];
    reg [127:0]  t_buf  [0:1];         // the fetched 16 bytes
    reg [AW-1:0] t_wp   [0:1];         // where they came from and the tip goes
    reg [5:0]    next_chain;

    // The two hash slots, seen from the sequencing.
    wire         slot_start [0:1];
    wire [31:0]  slot_w     [0:1];
    wire         slot_idle  [0:1];
    wire         slot_feed  [0:1];
    wire [3:0]   slot_fidx  [0:1];
    wire         slot_fin   [0:1];
    wire [255:0] slot_sum   [0:1];
    wire         t_udig     [0:1];     // this slot's word comes from its result
    wire [31:0]  t_srcw     [0:1];

    wire [31:0]  q;                    // record memory: always the word at rp
    wire         pool_run  = (state == S_POOL);
    wire         pool_done = (next_chain == 6'd32)
                             && (t_st[0] == T_IDLE) && (t_st[1] == T_IDLE);

    // ---- chaining value for slot 0's serial block in progress ----------------
    wire plain   = (kind == K_MID) || (kind == K_D1) || (kind == K_D2);
    wire blk0    = (blk == 4'd0);
    wire [255:0] core_init = (plain && blk0) ? IV :
                             ((plain || kind == K_T) && !blk0) ? dig : mid;

    wire ser_start = (state == S_HASH) && slot_idle[0];

    // ---- slot 0's serial message words ----------------------------------------
    reg [31:0] cur;
    reg [1:0]  gmode;
    reg        use_ram;
    reg        use_dig;
    reg        hdr;                    // the bits ahead of this word come from the address
    reg        lenw;                   // this word is the message length
    reg [15:0] len;
    reg [7:0]  tbyte;

    wire f_lo = (slot_fidx[0] >= 4'd5) && (slot_fidx[0] <= 4'd8);   // first 16-byte slot after an address
    wire f_hi = (slot_fidx[0] >= 4'd9) && (slot_fidx[0] <= 4'd12);  // second 16-byte slot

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
                use_ram = (slot_fidx[0] < 4'd4);
            end
            K_D1: begin
                // R, pk_seed, sf_root, leaf (9 bytes), 0, 0, sl_root, message
                if (blk0) begin
                    gmode = G_RAW;
                    if (slot_fidx[0] < 4'd12)       use_ram = 1'b1;
                    else if (slot_fidx[0] == 4'd12) cur = {ah, aidx[63:40]};
                    else if (slot_fidx[0] == 4'd13) cur = aidx[39:8];
                    else begin
                        gmode   = G_8;
                        use_ram = 1'b1;
                        hdr     = (slot_fidx[0] == 4'd14);
                    end
                end else begin
                    gmode = G_8;
                    if (slot_fidx[0] < 4'd10)       use_ram = 1'b1;
                    else if (slot_fidx[0] == 4'd10) cur = 32'h8000_0000;
                    else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h0358; end
                end
            end
            K_D2: begin
                // R, pk_seed, inner digest, leaf (9 bytes)
                if (blk0) begin
                    gmode   = G_RAW;
                    use_ram = (slot_fidx[0] < 4'd8);
                    use_dig = (slot_fidx[0] >= 4'd8);
                end else begin
                    tbyte = 8'h80;                        // the padding byte follows the leaf
                    hdr   = (slot_fidx[0] == 4'd0);
                    if (slot_fidx[0] == 4'd0)       cur = aidx[55:24];
                    else if (slot_fidx[0] == 4'd1)  cur = {aidx[23:0], tbyte};
                    else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h0248; end
                end
            end
            K_G: begin
                // address (10 bytes), digest, 8 zero bytes, counter
                tbyte = T_GRIND;
                hdr   = (slot_fidx[0] == 4'd0);
                if (slot_fidx[0] == 4'd0)       cur = aidx[55:24];
                else if (slot_fidx[0] == 4'd1)  cur = {aidx[23:0], tbyte};
                else if (slot_fidx[0] <= 4'd9)  use_dig = 1'b1;
                else if (slot_fidx[0] == 4'd12) cur = {counter, 16'h8000};
                else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h03a0; end
            end
            K_T: begin
                // address, then the 32 chain tips: 9 blocks
                tbyte = T_LEAF;
                if (blk0) begin
                    hdr = (slot_fidx[0] == 4'd0);
                    if (slot_fidx[0] == 4'd0)      cur = aidx[55:24];
                    else if (slot_fidx[0] == 4'd1) cur = {aidx[23:0], tbyte};
                    else if (slot_fidx[0] >= 4'd5) use_ram = 1'b1;
                end else if (blk != 4'd8) begin
                    use_ram = 1'b1;
                end else begin
                    if (slot_fidx[0] < 4'd5)        use_ram = 1'b1;
                    else if (slot_fidx[0] == 4'd5)  cur = 32'h8000_0000;
                    else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h12b0; end
                end
            end
            K_H: begin
                // parent address, left child, right child
                tbyte = T_TREE;
                hdr   = (slot_fidx[0] == 4'd0);
                if (slot_fidx[0] == 4'd0)       cur = aidx[55:24];
                else if (slot_fidx[0] == 4'd1)  cur = {aidx[23:0], tbyte};
                else if (f_lo) begin
                    use_ram = par;
                    use_dig = !par;
                end
                else if (f_hi) begin
                    use_ram = !par;
                    use_dig = par;
                end
                else if (slot_fidx[0] == 4'd13) cur = 32'h8000_0000;
                else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h03b0; end
            end
            default: ;
        endcase
    end

    wire [31:0] src   = use_ram ? q : (use_dig ? dig[255:224] : cur);
    wire [31:0] w_g16 = {hdr ? {ah, aidx[63:56]} : carry[15:0], src[31:16]};
    wire [31:0] w_g8  = {hdr ? {aidx[7:0], 16'd0} : carry, src[31:24]};
    wire [31:0] ser_w = lenw ? {16'd0, len} :
                        (gmode == G_16) ? w_g16 :
                        (gmode == G_8)  ? w_g8  : src;

    // ---- the two slots ----------------------------------------------------------
    genvar t;
    generate
        for (t = 0; t < 2; t = t + 1) begin : thr
            localparam SLOT = t;

            // The word this slot is given while it runs chains: one chain
            // step, in the same shape the serial path used to build.
            wire [3:0] fidx   = slot_fidx[SLOT];
            wire       tf_lo = (fidx >= 4'd5) && (fidx <= 4'd8);
            wire       t_ubuf = tf_lo & t_src[SLOT];
            wire       t_udg  = tf_lo & ~t_src[SLOT];
            wire       thdr   = (fidx == 4'd0);

            reg [31:0] bufw, tcur;
            always @* begin
                tcur = 32'd0;
                case (fidx)
                    4'd0:    tcur = aidx[55:24];
                    4'd1:    tcur = {aidx[23:0], T_CHAIN};
                    4'd3:    tcur = {26'd0, t_ci[SLOT]};
                    4'd4:    tcur = {28'd0, t_cj[SLOT]};
                    4'd9:    tcur = 32'h8000_0000;
                    default: ;
                endcase
                case (fidx)
                    4'd5:    bufw = t_buf[SLOT][31:0];
                    4'd6:    bufw = t_buf[SLOT][63:32];
                    4'd7:    bufw = t_buf[SLOT][95:64];
                    4'd8:    bufw = t_buf[SLOT][127:96];
                    default: bufw = 32'd0;
                endcase
            end

            wire [31:0] srcw = t_ubuf ? bufw :
                               t_udg  ? t_dig[SLOT][255:224] : tcur;
            wire [31:0] wg16 = {thdr ? {ah, aidx[63:56]} : t_carry[SLOT], srcw[31:16]};
            wire [31:0] pool_word = (fidx == 4'd15) ? {16'd0, 16'h0330} : wg16;

            wire thr_start = (t_st[SLOT] == T_RUN) && slot_idle[SLOT];

            assign t_udig[SLOT] = t_udg;
            assign t_srcw[SLOT] = srcw;
            assign slot_w[SLOT]     = (SLOT == 0) ? (pool_run ? pool_word : ser_w)
                                                  : pool_word;
            assign slot_start[SLOT] = (SLOT == 0) ? (pool_run ? thr_start : ser_start)
                                                  : thr_start;

            sha256_core u_core (
                .clk(clk), .rst(rst), .start(slot_start[SLOT]),
                .init((SLOT == 0) ? (pool_run ? mid : core_init) : mid),
                .w_in(slot_w[SLOT]),
                .idle(slot_idle[SLOT]), .feed(slot_feed[SLOT]), .fidx(slot_fidx[SLOT]),
                .fin(slot_fin[SLOT]), .sum(slot_sum[SLOT]));
        end
    endgenerate

    // ---- record memory ----------------------------------------------------------
    wire [AW-1:0] pool_chain_addr = A_CHAIN + {{(AW-8){1'b0}}, next_chain, 2'b00};
    wire [127:0]  pos_sh          = pos << (4 * next_chain);
    wire [3:0]    next_p          = pos_sh[127:124];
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
            S_HASH:  rp_ld = slot_fin[0] && (kind == K_MID || (kind == K_D1 && !blk0));
            S_POOL:  begin rp_ld = pool_done; rp_val = A_CHAIN; end
            S_PATH:  begin rp_ld = (ah == FXMSS_HEIGHT); rp_val = A_SFROOT; end
            default: ;
        endcase
    end

    wire          rp_inc = (state == S_HASH) && slot_feed[0] && use_ram
                           || (state == S_CMP);
    wire [AW-1:0] rp_nxt = rp_ld ? rp_val : (rp_inc ? rp + {{(AW-1){1'b0}}, 1'b1} : rp);

    // ---- one slot at a time fills its buffer; one at a time drains a tip ------
    wire f0 = (t_st[0] == T_FETCH), f1 = (t_st[1] == T_FETCH);
    wire d0 = (t_st[0] == T_DRAIN), d1 = (t_st[1] == T_DRAIN);
    wire g0 = f0,                    g1 = f1 && !f0;
    wire e0 = d0,                    e1 = d1 && !d0;

    wire [AW-1:0] ram_raddr = pool_run ? (g0 ? t_wp[0] + {{(AW-3){1'b0}}, t_cnt[0]} :
                                             (g1 ? t_wp[1] + {{(AW-3){1'b0}}, t_cnt[1]} : rp))
                                       : rp_nxt;
    wire          ram_we    = (s_take && !full) || e0 || e1;
    wire [AW-1:0] ram_waddr = loading ? nwords[AW-1:0] :
                              e0 ? (t_wp[0] + {{(AW-3){1'b0}}, t_cnt[0]}) :
                              e1 ? (t_wp[1] + {{(AW-3){1'b0}}, t_cnt[1]}) : A_R;
    wire [31:0]   ram_wdata = loading ? s_data :
                              e0 ? t_dig[0][255:224] : t_dig[1][255:224];

    sf_ram #(.AW(AW)) u_ram (
        .clk(clk), .we(ram_we), .waddr(ram_waddr), .wdata(ram_wdata),
        .raddr(ram_raddr), .q(q));

    // ---- sequencing ---------------------------------------------------------------
    wire [3:0]   p        = pos[127:124];
    wire [127:0] pos_rot  = {pos[123:0], pos[127:124]};
    wire [8:0]   acc_n    = acc + {5'd0, p};
    wire [10:0]  expected = FIXED_WORDS + {1'b0, ~ah, 2'b00};   // 156 + 4 * (255 - height)
    wire         dig_rot  = (state == S_HASH) && slot_feed[0] && use_dig
                            || (state == S_CMP);
    wire         word_eq  = (q == dig[255:224]);

    integer ti;
    always @(posedge clk) begin
        rp <= rp_nxt;

        if (state != S_POOL) begin
            if (slot_fin[0]) dig <= slot_sum[0];
            else if (dig_rot) dig <= {dig[223:0], dig[255:224]};

            if (slot_fin[0] && kind == K_MID) mid <= slot_sum[0];

            if ((state == S_HASH) && slot_feed[0]) begin
                if (gmode == G_16) carry[15:0] <= src[15:0];
                else if (gmode == G_8) carry <= src[23:0];
            end
        end

        // The two slots: fill a buffer, run a chain, write the tip back.
        for (ti = 0; ti < 2; ti = ti + 1) begin
            if (rst) begin
                t_st[ti] <= T_IDLE;
            end else begin
                case (t_st[ti])
                    T_FETCH: if (g0 || g1) begin
                        if ((ti == 0) ? g0 : g1) begin
                            if (t_cnt[ti] == 3'd4) begin
                                t_buf[ti] <= {q, t_buf[ti][127:32]};
                                t_st[ti]  <= T_RUN;
                            end else begin
                                if (t_cnt[ti] != 3'd0)
                                    t_buf[ti] <= {q, t_buf[ti][127:32]};
                                t_cnt[ti] <= t_cnt[ti] + 3'd1;
                            end
                        end
                    end
                    T_RUN: begin
                        if (slot_fin[ti]) begin
                            t_dig[ti] <= slot_sum[ti];
                            if (t_cj[ti] == CHAIN_TOP - 4'd1) begin
                                t_cnt[ti] <= 3'd0;
                                t_st[ti]  <= T_DRAIN;
                            end else begin
                                t_cj[ti]  <= t_cj[ti] + 4'd1;
                                t_src[ti] <= 1'b0;
                            end
                        end else if (slot_feed[ti]) begin
                            t_carry[ti] <= t_srcw[ti][15:0];
                            if (t_udig[ti])
                                t_dig[ti] <= {t_dig[ti][223:0], t_dig[ti][255:224]};
                        end
                    end
                    T_DRAIN: if ((ti == 0) ? e0 : e1) begin
                        t_dig[ti] <= {t_dig[ti][223:0], t_dig[ti][255:224]};
                        t_cnt[ti] <= t_cnt[ti] + 3'd1;
                        if (t_cnt[ti] == 3'd3) t_st[ti] <= T_IDLE;
                    end
                    default: ;                   // T_IDLE: the pool hands work out below
                endcase
            end
        end

        v_valid <= 1'b0;

        if (rst) begin
            state      <= S_LOAD;
            nwords     <= {(AW+1){1'b0}};
            ovf        <= 1'b0;
            next_chain <= 6'd0;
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
                S_HASH: if (slot_fin[0]) begin
                    case (kind)
                        K_MID: begin kind <= K_D1; blk <= 4'd0; end
                        K_D1:  if (blk0) blk <= 4'd1;
                               else begin kind <= K_D2; blk <= 4'd0; end
                        K_D2:  if (blk0) blk <= 4'd1;
                               else begin kind <= K_G; blk <= 4'd0; end
                        K_G: begin
                            pos   <= slot_sum[0][255:128];
                            acc   <= 9'd0;
                            cnt   <= 6'd0;
                            state <= S_SUM;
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
                            next_chain <= 6'd0;
                            state      <= S_POOL;
                        end else begin
                            v_code <= V_REJECT;
                            state  <= S_OUT;
                        end
                    end
                end

                // The chains, in the two slots. The next chain goes to
                // whichever slot is free; a chain already at its top is
                // left where it stands.
                S_POOL: begin
                    if (pool_done) begin
                        kind  <= K_T;
                        blk   <= 4'd0;
                        state <= S_HASH;
                    end else if (next_chain != 6'd32) begin
                        if (next_p == CHAIN_TOP) begin
                            next_chain <= next_chain + 6'd1;
                        end else if (t_st[0] == T_IDLE) begin
                            t_ci[0]    <= next_chain;
                            t_cj[0]    <= next_p;
                            t_src[0]   <= 1'b1;
                            t_wp[0]    <= pool_chain_addr;
                            t_cnt[0]   <= 3'd0;
                            t_st[0]    <= T_FETCH;
                            next_chain <= next_chain + 6'd1;
                        end else if (t_st[1] == T_IDLE) begin
                            t_ci[1]    <= next_chain;
                            t_cj[1]    <= next_p;
                            t_src[1]   <= 1'b1;
                            t_wp[1]    <= pool_chain_addr;
                            t_cnt[1]   <= 3'd0;
                            t_st[1]    <= T_FETCH;
                            next_chain <= next_chain + 6'd1;
                        end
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
