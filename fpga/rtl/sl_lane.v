// sl_lane.v -- verifies one stateless SHRINCS signature at a time with
// NSLOT interleaved SHA-256 slots (two by default). The stateful path has
// its own lane, sf_lane.v; this one follows the same plan (record in a
// block RAM laid out in hash order, message words fed to the core one per
// clock, the last result rotating a word at a time) with a longer sequence.
//
// Fixed in this version: a 32-byte message and an empty context.
//
// Record layout, in 32-bit words (first byte of a field in the top byte
// of its first word), 1,464 words:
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
// layer 0 to 510 chain steps, 10 for the leaf and 9 for the path.  Nothing
// is checked before the end: the only test is the root against sl_root.
//
// The FORS trees are independent of one another, and so are the 35 chains
// of each layer, so both are handed to the slots: slot 0, which also runs
// everything that has to be in order (midstate, digest, the roots, the
// leaf, the path), and slots 1..NSLOT-1, which only ever hash trees and
// chains.  The next tree or chain is taken by whichever slot is free, so
// the work cannot finish more than one tree apart.  With NSLOT slots a
// verification approaches serial + 1475/NSLOT compressions of lane time,
// against 1578 hashes in all: the parallel work is the bulk of it and
// every slot past the first only speeds that up.
//
// The slots never read the record memory mid-hash: whatever 16 bytes a
// hash needs beyond its address -- a tree's value, a level's sibling, a
// chain's first value -- are read into the slot's buffer before that hash
// starts, and every later step hashes the previous result.  The memory's
// single read port is only asked for words while a buffer is being
// filled, by one slot at a time (the lowest-numbered one asking first);
// each FORS root and each chain tip is written back four words at a time,
// one slot at a time.  The lane verifies a record in the same number of
// compressions as before; it just spreads them over NSLOT cores.
//
// At NSLOT = 2 this module is the two-slot lane that was measured at
// 5.5 million verifications a second on 1600 lanes; the slot count is a
// parameter, so the same design covers one core a lane (NSLOT = 1) and
// the wider pools of the upper-bound runs.
//
// Verdict codes: 1 = valid, 0 = not valid, 2 = record malformed (not
// exactly 1,464 words).
module sl_lane #(
    parameter AW = 11,                  // record memory holds 2**AW words; at least 11
    parameter NSLOT = 2                 // SHA-256 slots, 1 and up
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

    localparam [3:0] S_LOAD = 4'd0, S_CHECK = 4'd1, S_HASH = 4'd2, S_SUM = 4'd3,
                     S_POOL = 4'd4, S_PATH = 4'd5, S_CMP = 4'd6, S_OUT = 4'd7;

    // Which hash slot 0 is doing. The other slots only ever do FORS trees
    // and chain steps.
    localparam [3:0] K_MID = 4'd0,     // per-key midstate: one raw block
                     K_D1  = 4'd1,     // message digest, inner hash (2 blocks)
                     K_D2  = 4'd2,     // message digest, outer hash (2 blocks)
                     K_TK  = 4'd5,     // FORS roots to one value (3 blocks)
                     K_T   = 4'd7,     // chain tips to leaf (10 blocks)
                     K_H   = 4'd8;     // one tree level of a layer

    // Alignment of a source word in the block: on the word grid, or 16 bits
    // off it (everything after a 22-byte address, and the tail of the
    // inner digest after its two zero bytes).
    localparam G_RAW = 1'b0, G_16 = 1'b1;

    // A slot's share of the pool: a FORS tree or one of a layer's chains.
    localparam [1:0] T_IDLE = 2'd0,     // waiting for work
                     T_FETCH = 2'd1,    // filling the buffer with 4 words
                     T_RUN = 2'd2,      // hashing
                     T_DRAIN = 2'd3;    // writing a root or a tip back

    reg [3:0]    state;
    reg [3:0]    kind;
    reg [3:0]    blk;
    reg [35:0]   tree;                  // address: tree within the layer
    reg [8:0]    leaf;                  // address: key pair within the tree
    reg [2:0]    layer;
    reg [8:0]    kx;                    // index of the layer-tree node being made
    reg [3:0]    kh;                    // its height
    reg [AW-1:0] lbase;                 // where the current layer's words start
    reg          par;                   // the node being combined is a right child
    reg [129:0]  fsr;                   // FORS indexes still to use
    reg [127:0]  pos;                   // message chain positions, chain 0 on top
    reg [11:0]   cs;                    // checksum digits, top digit first
    reg [8:0]    acc;
    reg [5:0]    cnt;
    reg          mism;
    reg          ovf;
    reg [AW:0]   nwords;
    reg [AW-1:0] rp;
    reg [15:0]   carry;
    reg [255:0]  mid;                   // per-key midstate
    reg [255:0]  dig;                   // last hash result; rotates a word at a time

    // The pool: the FORS trees, then each layer's chains. next_tree and
    // next_chain are the first units not yet handed out.
    reg          pool_fors;             // the pool is doing the FORS trees
    reg [3:0]    next_tree;
    reg [5:0]    next_chain;
    reg [1:0]    t_st   [0:NSLOT-1];
    reg [2:0]    t_cnt  [0:NSLOT-1];    // word of the fetch or the drain
    reg [3:0]    t_fi   [0:NSLOT-1];    // the FORS tree this slot is running
    reg [3:0]    t_fh   [0:NSLOT-1];    // the height it is combining at
    reg [16:0]   t_tix  [0:NSLOT-1];    // its node index
    reg          t_par  [0:NSLOT-1];    // it is combining a right child
    reg [5:0]    t_ci   [0:NSLOT-1];    // the chain this slot is running
    reg [3:0]    t_cj   [0:NSLOT-1];    // position of the current step
    reg          t_src  [0:NSLOT-1];    // this step hashes the fetched value
    reg [255:0]  t_dig  [0:NSLOT-1];
    reg [15:0]   t_carry[0:NSLOT-1];
    reg [127:0]  t_buf  [0:NSLOT-1];    // the fetched 16 bytes
    reg [AW-1:0] t_fa   [0:NSLOT-1];    // where they came from and the result goes

    // The hash slots, seen from the sequencing.
    wire         slot_start [0:NSLOT-1];
    wire [31:0]  slot_w     [0:NSLOT-1];
    wire         slot_idle  [0:NSLOT-1];
    wire         slot_feed  [0:NSLOT-1];
    wire [3:0]   slot_fidx  [0:NSLOT-1];
    wire         slot_fin   [0:NSLOT-1];
    wire [255:0] slot_sum   [0:NSLOT-1];
    wire         t_udig     [0:NSLOT-1]; // this slot's word comes from its result
    wire [31:0]  t_srcw     [0:NSLOT-1];
    wire [AW-1:0] t_sib     [0:NSLOT-1]; // where this slot's next sibling is

    wire [31:0]  q;                     // record memory: always the word at rp
    wire         pool_run  = (state == S_POOL);

    // ---- which slot the memory serves, and which gets the next unit -------
    // One slot at a time fills a buffer and one at a time drains a result;
    // both are the lowest-numbered slot asking, which for two slots is
    // exactly the arbitration the first two-slot design used.
    integer ai;
    reg        fsv, dsv;               // a fetcher / a drainer is asking
    integer    fs, ds;                 // the one the memory serves
    reg        pool_idle;              // every slot is idle
    reg        any_idle;               // some slot is idle
    integer    islot;                  // the lowest-numbered one

    always @* begin
        fsv = 1'b0; fs = 0;
        dsv = 1'b0; ds = 0;
        pool_idle = 1'b1;
        any_idle = 1'b0; islot = 0;
        for (ai = 0; ai < NSLOT; ai = ai + 1) begin
            if (!fsv && (t_st[ai] == T_FETCH)) begin fsv = 1'b1; fs = ai; end
            if (!dsv && (t_st[ai] == T_DRAIN)) begin dsv = 1'b1; ds = ai; end
            if (t_st[ai] != T_IDLE) pool_idle = 1'b0;
            if (!any_idle && (t_st[ai] == T_IDLE)) begin any_idle = 1'b1; islot = ai; end
        end
    end

    wire pool_done = pool_fors ? ((next_tree == FORS_TREES) && pool_idle)
                               : ((next_chain == CHAINS) && pool_idle);

    // ---- chaining value for slot 0's serial block in progress --------------
    wire plain   = (kind == K_MID) || (kind == K_D1) || (kind == K_D2);
    wire multi   = plain || (kind == K_TK) || (kind == K_T);
    wire blk0    = (blk == 4'd0);
    wire [255:0] core_init = (plain && blk0) ? IV : ((multi && !blk0) ? dig : mid);

    wire ser_start = (state == S_HASH) && slot_idle[0];

    // ---- slot 0's serial message words ----------------------------------------
    reg [31:0] cur;
    reg        gmode;
    reg        use_ram;
    reg        use_dig;
    reg        hdr;                     // the 16 bits ahead of this word are given, not carried
    reg [15:0] hdr_bits;
    reg        lenw;                    // this word is the message length
    reg [15:0] len;
    reg [7:0]  tbyte;
    reg [31:0] word1, word2, word3;     // the three payload words of the address

    wire f_lo = (slot_fidx[0] >= 4'd5) && (slot_fidx[0] <= 4'd8);     // first 16-byte slot after an address
    wire f_hi = (slot_fidx[0] >= 4'd9) && (slot_fidx[0] <= 4'd12);    // second 16-byte slot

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
            K_TK:    tbyte = T_ROOTS;
            K_T:     tbyte = T_LEAF;
            K_H:     begin tbyte = T_XMSS;  word1 = 32'd0; word2 = {28'd0, kh}; word3 = {23'd0, kx}; end
            default: ;                                 // K_MID, K_D1, K_D2
        endcase

        if (plain) begin
            case (kind)
                K_MID: begin                              // pk_seed, then 48 zero bytes
                    gmode   = G_RAW;
                    use_ram = (slot_fidx[0] < 4'd4);
                end
                K_D1: begin
                    // R, pk_seed, sl_root, 0, 0, sf_root, message
                    if (blk0) begin
                        use_ram = 1'b1;
                        if (slot_fidx[0] < 4'd12) gmode = G_RAW;
                        else begin
                            hdr      = (slot_fidx[0] == 4'd12);
                            hdr_bits = 16'd0;             // the two zero bytes
                        end
                    end else begin
                        if (slot_fidx[0] < 4'd8)        use_ram = 1'b1;
                        else if (slot_fidx[0] == 4'd8)  cur = 32'h8000_0000;
                        else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h0310; end
                    end
                end
                default: begin                            // K_D2
                    // R, pk_seed, inner digest, four zero bytes
                    gmode = G_RAW;
                    if (blk0) begin
                        use_ram = (slot_fidx[0] < 4'd8);
                        use_dig = (slot_fidx[0] >= 4'd8);
                    end else begin
                        if (slot_fidx[0] == 4'd1)       cur = 32'h8000_0000;
                        else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h0220; end
                    end
                end
            endcase
        end else if (blk0 && slot_fidx[0] <= 4'd4) begin
            // The 22-byte address that starts every other hash.
            hdr = (slot_fidx[0] == 4'd0);
            case (slot_fidx[0])
                4'd0:    cur = {20'd0, tree[35:24]};
                4'd1:    cur = {tree[23:0], tbyte};
                4'd2:    cur = word1;
                4'd3:    cur = word2;
                default: cur = word3;
            endcase
        end else begin
            case (kind)
                K_TK: begin                               // the ten FORS roots: 3 blocks
                    if (blk != 4'd2)        use_ram = 1'b1;
                    else if (slot_fidx[0] < 4'd13)  use_ram = 1'b1;
                    else if (slot_fidx[0] == 4'd13) cur = 32'h8000_0000;
                    else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h07b0; end
                end
                K_H: begin                               // left child, right child
                    if (f_lo) begin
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
                default: begin                            // K_T: the 35 chain tips, 10 blocks
                    if (blk != 4'd9)        use_ram = 1'b1;
                    else if (slot_fidx[0] == 4'd0)  use_ram = 1'b1;
                    else if (slot_fidx[0] == 4'd1)  cur = 32'h8000_0000;
                    else if (slot_fidx[0] == 4'd15) begin lenw = 1'b1; len = 16'h1430; end
                end
            endcase
        end
    end

    wire [31:0] src    = use_ram ? q : (use_dig ? dig[255:224] : cur);
    wire [31:0] w_g16  = {hdr ? hdr_bits : carry, src[31:16]};
    wire [31:0] ser_w = lenw ? {16'd0, len} : ((gmode == G_16) ? w_g16 : src);

    // ---- the hash slots ----------------------------------------------------------
    genvar t;
    generate
        for (t = 0; t < NSLOT; t = t + 1) begin : thr
            localparam SLOT = t;

            // The word this slot is given while it runs the pool: a FORS
            // leaf, a FORS tree level, or a chain step, in the shapes the
            // serial path used to build.
            wire [3:0] fidx  = slot_fidx[SLOT];
            wire tf_lo = (fidx >= 4'd5) && (fidx <= 4'd8);
            wire tf_hi = (fidx >= 4'd9) && (fidx <= 4'd12);

            wire t_kfl = pool_fors && (t_fh[SLOT] == 4'd0);   // the tree's leaf
            wire t_kfh = pool_fors && (t_fh[SLOT] != 4'd0);   // one level up
            wire t_kf  = !pool_fors;                          // a chain step

            wire [7:0] ttbyte = t_kf ? T_WOTS : T_FORS;
            wire [31:0] tw1 = {23'd0, leaf};
            wire [31:0] tw2 = t_kfh ? {28'd0, t_fh[SLOT]}
                           : (t_kf  ? {26'd0, t_ci[SLOT]} : 32'd0);
            wire [31:0] tw3 = t_kf ? {28'd0, t_cj[SLOT]} : {15'd0, t_tix[SLOT]};

            reg [31:0] bufw, tcur;
            reg        tlenw;
            reg [15:0] tlen;
            always @* begin
                tcur  = 32'd0;
                tlenw = 1'b0;
                tlen  = 16'd0;
                if (t_kf || t_kfl) begin                  // one 16-byte value
                    if (fidx == 4'd9)  tcur = 32'h8000_0000;
                    if (fidx == 4'd15) begin tlenw = 1'b1; tlen = 16'h0330; end
                end else begin                            // two 16-byte slots
                    if (fidx == 4'd13) tcur = 32'h8000_0000;
                    if (fidx == 4'd15) begin tlenw = 1'b1; tlen = 16'h03b0; end
                end
                case (fidx)
                    4'd0:    tcur = {20'd0, tree[35:24]};
                    4'd1:    tcur = {tree[23:0], ttbyte};
                    4'd2:    tcur = tw1;
                    4'd3:    tcur = tw2;
                    4'd4:    tcur = tw3;
                    default: ;
                endcase
                case (fidx)
                    4'd5, 4'd9:   bufw = t_buf[SLOT][31:0];
                    4'd6, 4'd10:  bufw = t_buf[SLOT][63:32];
                    4'd7, 4'd11:  bufw = t_buf[SLOT][95:64];
                    4'd8, 4'd12:  bufw = t_buf[SLOT][127:96];
                    default:      bufw = 32'd0;
                endcase
            end

            wire t_ubuf = t_kfh ? (tf_lo ?  t_par[SLOT] : (tf_hi ? ~t_par[SLOT] : 1'b0))
                          : (t_kfl ? tf_lo
                                   : (tf_lo & t_src[SLOT]));
            wire t_udg  = t_kfh ? (tf_lo ? ~t_par[SLOT] : (tf_hi ?  t_par[SLOT] : 1'b0))
                          : (t_kfl ? 1'b0
                                   : (tf_lo & ~t_src[SLOT]));
            wire thdr   = (fidx == 4'd0);

            wire [31:0] srcw = t_ubuf ? bufw :
                               t_udg  ? t_dig[SLOT][255:224] : tcur;
            wire [31:0] wg16 = {thdr ? {5'd0, layer, 8'd0} : t_carry[SLOT], srcw[31:16]};
            wire [31:0] pool_word = tlenw ? {16'd0, tlen} : wg16;

            wire thr_start = (t_st[SLOT] == T_RUN) && slot_idle[SLOT];

            assign t_udig[SLOT] = t_udg;
            assign t_srcw[SLOT] = srcw;
            assign t_sib[SLOT]  = A_FORS + 56 * t_fi[SLOT] + 4 * t_fh[SLOT] + 4;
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
    wire [129:0] fsr_sh  = fsr << (13 * next_tree);
    wire [12:0]  next_tix = fsr_sh[129:117];
    wire [127:0] pos_sh  = pos << (4 * next_chain);
    wire [11:0]  cs_sh   = cs  << (4 * (next_chain - 6'd32));
    wire [3:0]   next_p  = (next_chain < 6'd32) ? pos_sh[127:124] : cs_sh[11:8];
    wire         loading    = (state == S_LOAD);
    wire         full       = nwords[AW];
    wire         s_take     = s_valid && s_ready;

    assign s_ready = loading;

    reg           rp_ld;
    reg [AW-1:0]  rp_val;
    always @* begin
        rp_ld  = 1'b0;
        rp_val = A_R;
        case (state)
            S_CHECK: begin rp_ld = 1'b1; rp_val = A_PKSEED; end
            S_HASH:  rp_ld = slot_fin[0] && (kind == K_MID || (kind == K_D1 && !blk0));
            S_POOL:  begin rp_ld = pool_done; rp_val = pool_fors ? A_SCRATCH : lbase; end
            S_PATH:  begin rp_ld = (kh == XMSS_HEIGHT) && (layer == LAST_LAYER);
                           rp_val = A_SLROOT; end
            default: ;
        endcase
    end

    wire          rp_inc = (state == S_HASH) && slot_feed[0] && use_ram
                           || (state == S_CMP);
    wire [AW-1:0] rp_nxt = rp_ld ? rp_val : (rp_inc ? rp + {{(AW-1){1'b0}}, 1'b1} : rp);

    // The one read port: the fetching slot's words, else the read pointer.
    // The one write port: the incoming record, else the draining slot's
    // root or tip.
    reg [AW-1:0] ram_raddr;
    reg [AW-1:0] ram_waddr;
    reg [31:0]   ram_wdata;
    reg          ram_we;
    always @* begin
        if (pool_run) begin
            ram_raddr = fsv ? (t_fa[fs] + {{(AW-3){1'b0}}, t_cnt[fs]}) : rp;
        end else begin
            ram_raddr = rp_nxt;
        end
        ram_we    = (s_take && !full) || dsv;
        ram_waddr = loading ? nwords[AW-1:0]
                  : dsv ? (t_fa[ds] + {{(AW-3){1'b0}}, t_cnt[ds]}) : A_R;
        ram_wdata = loading ? s_data : t_dig[ds][255:224];
    end

    sf_ram #(.AW(AW)) u_ram (
        .clk(clk), .we(ram_we), .waddr(ram_waddr), .wdata(ram_wdata),
        .raddr(ram_raddr), .q(q));

    // ---- sequencing ---------------------------------------------------------------
    wire [3:0]   p        = pos[127:124];
    wire [127:0] pos_rot  = {pos[123:0], pos[127:124]};
    wire [8:0]   acc_n    = acc + {5'd0, p};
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

            if ((state == S_HASH) && slot_feed[0] && gmode == G_16)
                carry <= src[15:0];
        end

        // The slots: fill a buffer, hash, write the result back.
        for (ti = 0; ti < NSLOT; ti = ti + 1) begin
            if (rst) begin
                t_st[ti] <= T_IDLE;
            end else begin
                case (t_st[ti])
                    T_FETCH: if (fsv && (fs == ti)) begin
                        if (t_cnt[ti] == 3'd4) begin
                            t_buf[ti] <= {q, t_buf[ti][127:32]};
                            t_st[ti]  <= T_RUN;
                        end else begin
                            if (t_cnt[ti] != 3'd0)
                                t_buf[ti] <= {q, t_buf[ti][127:32]};
                            t_cnt[ti] <= t_cnt[ti] + 3'd1;
                        end
                    end
                    T_RUN: begin
                        if (slot_fin[ti]) begin
                            t_dig[ti] <= slot_sum[ti];
                            if (pool_fors) begin
                                if (t_fh[ti] == FORS_HEIGHT) begin
                                    // the root, to the scratch area
                                    t_fa[ti]  <= A_SCRATCH + {{(AW-6){1'b0}}, t_fi[ti], 2'b00};
                                    t_cnt[ti] <= 3'd0;
                                    t_st[ti]  <= T_DRAIN;
                                end else begin
                                    // up one level: fetch this level's
                                    // sibling, then hash the parent
                                    t_par[ti] <= t_tix[ti][0];
                                    t_tix[ti] <= {1'b0, t_tix[ti][16:1]};
                                    t_fh[ti]  <= t_fh[ti] + 4'd1;
                                    t_fa[ti]  <= t_sib[ti];
                                    t_cnt[ti] <= 3'd0;
                                    t_st[ti]  <= T_FETCH;
                                end
                            end else begin
                                // a chain step
                                if (t_cj[ti] == CHAIN_TOP - 4'd1) begin
                                    t_cnt[ti] <= 3'd0;
                                    t_st[ti]  <= T_DRAIN;    // t_fa is the chain's slot
                                end else begin
                                    t_cj[ti]  <= t_cj[ti] + 4'd1;
                                    t_src[ti] <= 1'b0;
                                end
                            end
                        end else if (slot_feed[ti]) begin
                            t_carry[ti] <= t_srcw[ti][15:0];
                            if (t_udig[ti])
                                t_dig[ti] <= {t_dig[ti][223:0], t_dig[ti][255:224]};
                        end
                    end
                    T_DRAIN: if (dsv && (ds == ti)) begin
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
            pool_fors  <= 1'b0;
            next_tree  <= 4'd0;
            next_chain <= 6'd0;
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
                S_HASH: if (slot_fin[0]) begin
                    case (kind)
                        K_MID: begin kind <= K_D1; blk <= 4'd0; end
                        K_D1:  if (blk0) blk <= 4'd1;
                               else begin kind <= K_D2; blk <= 4'd0; end
                        K_D2:  if (blk0) blk <= 4'd1;
                               else begin
                                   // The digest: ten 13-bit FORS indexes, then
                                   // 36 of the next 40 bits and 9 of the 16 after.
                                   fsr      <= slot_sum[0][255:126];
                                   tree     <= slot_sum[0][115:80];
                                   leaf     <= slot_sum[0][72:64];
                                   layer    <= 3'd0;
                                   pool_fors <= 1'b1;
                                   next_tree <= 4'd0;
                                   state     <= S_POOL;
                               end
                        K_TK:  if (blk != 4'd2) blk <= blk + 4'd1;
                               else begin
                                   // The combined FORS value is what layer 0 signs.
                                   pos   <= slot_sum[0][255:128];
                                   acc   <= 9'd0;
                                   cnt   <= 6'd0;
                                   lbase <= A_LAYERS;
                                   state <= S_SUM;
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

                // Sum the 32 message positions; the checksum digits follow from it.
                S_SUM: begin
                    acc <= acc_n;
                    pos <= pos_rot;
                    cnt <= cnt + 6'd1;
                    if (cnt == 6'd31) begin
                        cs          <= {3'd0, CHECKSUM_MAX - acc_n};
                        pool_fors   <= 1'b0;
                        next_chain  <= 6'd0;
                        state       <= S_POOL;
                    end
                end

                // The pool: the FORS trees before the roots are combined,
                // each layer's chains before its leaf. The next unit goes
                // to whichever slot is free; a chain already at its top is
                // left where it stands.
                S_POOL: begin
                    if (pool_done) begin
                        blk   <= 4'd0;
                        if (pool_fors) begin
                            kind  <= K_TK;
                            state <= S_HASH;
                        end else begin
                            kind  <= K_T;
                            state <= S_HASH;
                        end
                    end else if (pool_fors) begin
                        if (next_tree != FORS_TREES && any_idle) begin
                            t_fi[islot]   <= next_tree;
                            t_fh[islot]   <= 4'd0;
                            t_tix[islot]  <= {next_tree[3:0], next_tix};
                            t_src[islot]  <= 1'b1;
                            t_fa[islot]   <= A_FORS + 56 * next_tree;
                            t_cnt[islot]  <= 3'd0;
                            t_st[islot]   <= T_FETCH;
                            next_tree     <= next_tree + 4'd1;
                        end
                    end else begin
                        if (next_chain != CHAINS) begin
                            if (next_p == CHAIN_TOP) begin
                                next_chain <= next_chain + 6'd1;
                            end else if (any_idle) begin
                                t_ci[islot]    <= next_chain;
                                t_cj[islot]    <= next_p;
                                t_src[islot]   <= 1'b1;
                                t_fa[islot]    <= lbase + 4 * next_chain;
                                t_cnt[islot]   <= 3'd0;
                                t_st[islot]    <= T_FETCH;
                                next_chain     <= next_chain + 6'd1;
                            end
                        end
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
                        leaf      <= tree[8:0];
                        tree      <= {9'd0, tree[35:9]};
                        layer     <= layer + 3'd1;
                        lbase     <= lbase + LAYER_WORDS;
                        pos       <= dig[255:128];
                        acc       <= 9'd0;
                        cnt       <= 6'd0;
                        state     <= S_SUM;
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
