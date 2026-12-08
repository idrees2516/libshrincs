// lane_group.v -- LANES lanes of one kind, all fed the same record over
// and over, with the verdicts counted.
//
// The record comes from one of two places:
//
//   the built-in record (a ROM), until the host sends one. Every fourth
//   round it is sent with one bit flipped in a word (CORRUPT_WORD) chosen
//   so that the lanes do the full work and refuse only at the root. The
//   lanes must accept the three unmodified rounds and refuse the fourth.
//
//   the record memory, once the host has loaded it (`ld_*`). It is sent
//   as it stands every round, and the host says with it which verdict
//   the lanes are expected to give.
//
// Either way every lane's verdict is looked at once per round and counted
// as accepted, refused or malformed; every verdict that is not the
// expected one is also counted in `n_bad`.
//
// STATELESS = 0: stateful lanes (sf_lane) and the stateful record.
// STATELESS = 1: stateless lanes (sl_lane) and the stateless record.
//
// The counts change only at the end of a round, all together, so a reader
// always sees whole rounds. `sum` is the CRC-32 of the words sent to the
// lanes in the last counted round (zlib's, each word most significant
// byte first), so the host can tell that the lanes were given the record
// it loaded.
//
// Loading. The record memory is read only while a record is being sent to
// the lanes, which takes a few microseconds; `streaming` is high then.
// `ld_hold` stops new rounds from starting (a round under way finishes
// from the lanes' own copies), after which the memory may be written.
// `ld_commit` makes the group change over when the round under way has
// been counted: to the memory (`ld_last` its last word, `ld_expect` the
// expected verdict) or, with `ld_rom`, back to the built-in record. The
// counts start again from zero at the change and `gen` goes up by one.
//
// One lane made to differ. All lanes are sent the same words, so a lane
// that is wrong by itself never happens unless it is made to: a commit
// with `ld_fault` keeps the record and (with `ld_fen`) has the lane
// numbered `ld_flane` receive word CORRUPT_WORD with one bit flipped
// from then on. That lane must then refuse what the others accept, and
// the counts must show exactly its verdicts as different. Any change of
// record ends it. Two commits arriving within one round count as one
// change, the later one's. Lanes are numbered in 8 bits: up to 255.
//
// `run_en` low holds the lanes idle: no new round is started. A round
// already under way finishes.
module lane_group #(
    parameter LANES        = 1,
    parameter GROUP        = 8,         // lanes per branch of the distribution tree
    parameter STATELESS    = 0,
    parameter NSLOT        = 2,         // SHA-256 slots in each lane
    parameter AW           = 11,        // lane record memory, 2**AW words
    parameter CORRUPT_WORD = 33
) (
    input  wire        clk,
    input  wire        rst,
    input  wire        run_en,
    input  wire        ld_hold,
    input  wire        ld_we,
    input  wire [10:0] ld_addr,
    input  wire [31:0] ld_data,
    input  wire        ld_commit,
    input  wire        ld_rom,
    input  wire [10:0] ld_last,
    input  wire [1:0]  ld_expect,
    input  wire        ld_fault,
    input  wire        ld_fen,
    input  wire [7:0]  ld_flane,
    output wire        streaming,
    output reg         fault_en,
    output reg         use_ram,
    output reg  [1:0]  exp_ram,
    output reg  [7:0]  gen,
    output reg  [31:0] n_pass,
    output reg  [31:0] n_rej,
    output reg  [31:0] n_mal,
    output reg  [31:0] n_bad,
    output reg  [31:0] sum,
    output reg         seen_pass,
    output reg         seen_bad
);
    localparam [1:0] V_REJECT = 2'd0, V_PASS = 2'd1, V_FORMAT = 2'd2;

    // ---- the record --------------------------------------------------------------
    reg  [10:0] ra;
    wire [31:0] rom_d;
    wire        rom_last;
    wire [31:0] ram_q;
    generate
        if (STATELESS != 0) begin : rom_sl
            record_rom_sl u_rom (.addr(ra), .data(rom_d), .last(rom_last));
        end else begin : rom_sf
            record_rom u_rom (.addr(ra[7:0]), .data(rom_d), .last(rom_last));
        end
    endgenerate

    sf_ram #(.AW(11)) u_store (
        .clk(clk), .we(ld_we), .waddr(ld_addr), .wdata(ld_data), .raddr(ra), .q(ram_q));

    // ---- feed all lanes at once ---------------------------------------------------
    localparam [1:0] F_WAIT = 2'd0, F_STREAM = 2'd1, F_RUN = 2'd2, F_TALLY = 2'd3;

    reg  [1:0]         fstate;
    reg  [1:0]         seq;                      // round number mod 4
    reg  [10:0]        ram_last;
    reg                swap;                     // a change of record is waiting for the round to end
    reg                p_rom;
    reg  [10:0]        p_last;
    reg  [1:0]         p_expect;
    reg                p_fault, p_fen;
    reg  [7:0]         p_flane;
    reg  [7:0]         fault_lane;
    reg                rd_mark, s_mark;          // the word arriving now is word CORRUPT_WORD
    reg  [31:0]        rom_q;                    // the ROM's word, one clock later like the memory's
    reg                rd_v, rd_last, rd_flip;   // what the word arriving now is
    reg                s_valid;
    reg  [31:0]        s_data;
    reg                s_last;
    wire [LANES-1:0]   s_ready;
    wire [LANES-1:0]   v_valid;
    wire [2*LANES-1:0] v_code;
    reg  [LANES-1:0]   got;
    reg  [2*LANES+1:0] codes;                    // two spare bits keep the shift legal for one lane
    reg  [15:0]        tally;
    reg  [31:0]        w_pass, w_rej, w_mal, w_bad;      // counts being added up for this round
    reg  [31:0]        w_sum;
    wire [31:0]        w_sum_n;

    wire        corrupt  = !use_ram && (seq == 2'd3);
    wire [1:0]  expected = use_ram ? exp_ram : (corrupt ? V_REJECT : V_PASS);
    wire        last_now = use_ram ? (ra == ram_last) : rom_last;
    wire [31:0] word     = (use_ram ? ram_q : rom_q) ^ {23'd0, rd_flip, 8'd0};

    assign streaming = (fstate == F_STREAM) || rd_v;

    crc32_word u_crc (.c(w_sum), .d(s_data), .n(w_sum_n));

    // The stream and reset reach the lanes through a two-level tree of
    // registers (one copy per group of lanes, then one per lane), and "all
    // ready" and "all done" come back through the same two levels. No net
    // has to cross the device in one clock; on a filling device a single
    // level was the slowest path in the design. The lanes are all waiting
    // when a record is sent, so the stream needs no back-pressure and the
    // extra clocks of latency cost nothing.
    localparam NGROUPS = (LANES + GROUP - 1) / GROUP;

    reg [LANES-1:0]   l_ready;
    reg [NGROUPS-1:0] g_ready;
    reg [NGROUPS-1:0] g_got;
    reg               all_ready, all_got;

    genvar gg, gi;
    generate
        for (gg = 0; gg < NGROUPS; gg = gg + 1) begin : grp
            localparam LO = gg * GROUP;
            localparam N  = (LANES - LO < GROUP) ? (LANES - LO) : GROUP;
            (* syn_preserve = "true" *) reg        g_rst;
            (* syn_preserve = "true" *) reg        g_valid;
            (* syn_preserve = "true" *) reg        g_last;
            (* syn_preserve = "true" *) reg [31:0] g_data;
            (* syn_preserve = "true" *) reg        g_mark;
            (* syn_preserve = "true" *) reg        g_fen;
            (* syn_preserve = "true" *) reg [7:0]  g_flane;
            always @(posedge clk) begin
                g_rst       <= rst;
                g_valid     <= s_valid;
                g_last      <= s_last;
                g_data      <= s_data;
                g_mark      <= s_mark;
                g_fen       <= fault_en;
                g_flane     <= fault_lane;
                g_ready[gg] <= &l_ready[LO +: N];
                g_got[gg]   <= &got[LO +: N];
            end
            for (gi = 0; gi < N; gi = gi + 1) begin : lane
                localparam ID = LO + gi;
                (* syn_preserve = "true" *) reg        l_hit;        // this is the lane made to differ
                (* syn_preserve = "true" *) reg        l_rst;
                (* syn_preserve = "true" *) reg        l_valid;
                (* syn_preserve = "true" *) reg        l_last;
                (* syn_preserve = "true" *) reg [31:0] l_data;
                always @(posedge clk) begin
                    l_rst            <= g_rst;
                    l_valid          <= g_valid;
                    l_last           <= g_last;
                    l_hit            <= g_fen && (g_flane == ID[7:0]);
                    l_data           <= g_data ^ {23'd0, g_mark && l_hit, 8'd0};
                    l_ready[LO + gi] <= s_ready[LO + gi];
                end
                if (STATELESS != 0) begin : sl
                    sl_lane #(.AW(AW), .NSLOT(NSLOT)) u_lane (
                        .clk(clk), .rst(l_rst),
                        .s_valid(l_valid), .s_ready(s_ready[LO + gi]), .s_data(l_data), .s_last(l_last),
                        .v_valid(v_valid[LO + gi]), .v_code(v_code[2*(LO + gi) +: 2]));
                end else begin : sf
                    sf_lane #(.AW(AW), .NSLOT(NSLOT)) u_lane (
                        .clk(clk), .rst(l_rst),
                        .s_valid(l_valid), .s_ready(s_ready[LO + gi]), .s_data(l_data), .s_last(l_last),
                        .v_valid(v_valid[LO + gi]), .v_code(v_code[2*(LO + gi) +: 2]));
                end
            end
        end
    endgenerate

    always @(posedge clk) begin
        all_ready <= &g_ready;
        all_got   <= &g_got;
    end

    // Nothing is sent until reset has had time to reach every lane.
    reg [5:0] warm;
    always @(posedge clk) begin
        if (rst)           warm <= 6'd0;
        else if (!warm[5]) warm <= warm + 6'd1;
    end

    integer li;
    always @(posedge clk) begin
        // A word read from the record arrives one clock after its address.
        rom_q   <= rom_d;
        rd_v    <= (fstate == F_STREAM);
        rd_last <= last_now;
        rd_flip <= corrupt && (ra == CORRUPT_WORD[10:0]);
        rd_mark <= (ra == CORRUPT_WORD[10:0]);
        s_valid <= rd_v;
        s_mark  <= rd_v && rd_mark;
        s_last  <= rd_v && rd_last;
        if (rd_v) s_data <= word;
        if (s_valid) w_sum <= w_sum_n;

        // Verdicts arrive whenever each lane is done.
        for (li = 0; li < LANES; li = li + 1) begin
            if (v_valid[li]) begin
                got[li]         <= 1'b1;
                codes[2*li]     <= v_code[2*li];
                codes[2*li + 1] <= v_code[2*li + 1];
            end
        end

        if (rst) begin
            fstate    <= F_WAIT;
            seq       <= 2'd0;
            ra        <= 11'd0;
            got       <= {LANES{1'b0}};
            use_ram   <= 1'b0;
            exp_ram   <= 2'd0;
            fault_en  <= 1'b0;
            gen       <= 8'd0;
            swap      <= 1'b0;
            n_pass    <= 32'd0;
            n_rej     <= 32'd0;
            n_mal     <= 32'd0;
            n_bad     <= 32'd0;
            sum       <= 32'd0;
            w_pass    <= 32'd0;
            w_rej     <= 32'd0;
            w_mal     <= 32'd0;
            w_bad     <= 32'd0;
            seen_pass <= 1'b0;
            seen_bad  <= 1'b0;
        end else begin
            case (fstate)
                F_WAIT: if (swap) begin                  // between rounds: change the record
                    swap      <= 1'b0;
                    if (p_fault) begin                   // same record, one lane made to differ
                        fault_en   <= p_fen;
                        fault_lane <= p_flane;
                    end else begin
                        use_ram  <= !p_rom;
                        ram_last <= p_last;
                        exp_ram  <= p_expect;
                        fault_en <= 1'b0;
                    end
                    gen       <= gen + 8'd1;
                    seq       <= 2'd0;
                    n_pass    <= 32'd0;
                    n_rej     <= 32'd0;
                    n_mal     <= 32'd0;
                    n_bad     <= 32'd0;
                    sum       <= 32'd0;
                    w_pass    <= 32'd0;
                    w_rej     <= 32'd0;
                    w_mal     <= 32'd0;
                    w_bad     <= 32'd0;
                    seen_pass <= 1'b0;
                    seen_bad  <= 1'b0;
                end else if (all_ready && warm[5] && !s_valid && !rd_v && run_en
                             && !ld_hold && !ld_commit) begin
                    ra     <= 11'd0;
                    w_sum  <= 32'hffff_ffff;
                    fstate <= F_STREAM;
                end
                F_STREAM: begin
                    ra <= ra + 11'd1;
                    if (last_now) fstate <= F_RUN;
                end
                F_RUN: if (all_got) begin
                    tally  <= 16'd0;
                    fstate <= F_TALLY;
                end
                default: begin                           // F_TALLY: one lane per clock
                    if (tally != LANES[15:0]) begin
                        if (codes[1:0] == V_PASS)   w_pass <= w_pass + 32'd1;
                        if (codes[1:0] == V_REJECT) w_rej  <= w_rej + 32'd1;
                        if (codes[1:0] == V_FORMAT) w_mal  <= w_mal + 32'd1;
                        if (codes[1:0] != expected) w_bad  <= w_bad + 32'd1;
                        codes <= {2'b00, codes[2*LANES+1:2]};
                        tally <= tally + 16'd1;
                    end else begin                       // the round is counted: publish it
                        n_pass    <= w_pass;
                        n_rej     <= w_rej;
                        n_mal     <= w_mal;
                        n_bad     <= w_bad;
                        sum       <= ~w_sum;
                        seen_pass <= (w_pass != 32'd0);
                        seen_bad  <= (w_bad != 32'd0);
                        got       <= {LANES{1'b0}};
                        seq       <= seq + 2'd1;
                        fstate    <= F_WAIT;
                    end
                end
            endcase

            // Last, so that a change asked for in the clock an earlier one
            // is carried out is not lost.
            if (ld_commit) begin
                swap     <= 1'b1;
                p_rom    <= ld_rom;
                p_last   <= ld_last;
                p_expect <= ld_expect;
                p_fault  <= ld_fault;
                p_fen    <= ld_fen;
                p_flane  <= ld_flane;
            end
        end
    end
endmodule
