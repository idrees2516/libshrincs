// tb_rate.v -- one lane_group of LANES lanes replaying one record, with the
// verification rate measured from published round to published round: the
// clocks between two rounds, the lanes in each round, and the clock rate.
//
// The bench starts on the group's built-in record (one round checked as a
// sanity test), then the host loads the benchmark record and every round
// after that must be accepted by every lane with the checksum of the words
// the lanes were given.
//
// Every input to the group is changed on the falling edge.
`timescale 1ns/1ps

module tb_rate #(
    parameter integer LANES = 264,
    parameter integer STATELESS = 0,
    parameter integer NSLOT = 2,             // SHA-256 slots in each lane
    parameter integer LAST = 159,              // words in the record, minus one
    parameter integer ROUNDS = 40,
    parameter integer COMP = 256,              // compressions incl. the midstate
    parameter integer PART_COMP = (COMP + NSLOT - 1) / NSLOT, // per slot, rounded up
    parameter [31:0] ROM_CRC = 32'h0,
    parameter [31:0] REC_CRC = 32'h0,
    parameter integer IDLE = 25000,            // clocks for an in-flight round
    parameter integer TIMEOUT = 40000,
    parameter integer CLAIM = 0,               // lanes the rate is claimed at
                                                // (0: the lanes actually run)
    parameter string REC_HEX = "records/sf_d1.hex"
);
    localparam integer CLK_HZ = 208333333;
    localparam integer EXTRA = (CLAIM > LANES) ? (CLAIM - LANES) : 0;
    localparam integer NAT  = (CLAIM > LANES) ? CLAIM : LANES;

    reg [31:0] rec [0:2047];

    reg clk, rst, run_en;
    reg ld_hold = 0, ld_we = 0, ld_commit = 0, ld_rom = 0, ld_fault = 0, ld_fen = 0;
    reg [10:0] ld_addr = 0, ld_last = 0;
    reg [31:0] ld_data = 0;
    reg [1:0] ld_expect = 0;
    reg [7:0] ld_flane = 0;
    wire streaming, fault_en, use_ram, seen_pass, seen_bad;
    wire [1:0] exp_ram;
    wire [7:0] gen;
    wire [31:0] n_pass, n_rej, n_mal, n_bad, sum;

    lane_group #(.LANES(LANES), .STATELESS(STATELESS), .NSLOT(NSLOT)) u_grp (
        .clk(clk), .rst(rst), .run_en(run_en),
        .ld_hold(ld_hold), .ld_we(ld_we), .ld_addr(ld_addr), .ld_data(ld_data),
        .ld_commit(ld_commit), .ld_rom(ld_rom), .ld_last(ld_last), .ld_expect(ld_expect),
        .ld_fault(ld_fault), .ld_fen(ld_fen), .ld_flane(ld_flane),
        .streaming(streaming), .fault_en(fault_en), .use_ram(use_ram), .exp_ram(exp_ram),
        .gen(gen), .n_pass(n_pass), .n_rej(n_rej), .n_mal(n_mal), .n_bad(n_bad), .sum(sum),
        .seen_pass(seen_pass), .seen_bad(seen_bad));

    initial clk = 1'b0;
    always #2.4 clk = ~clk;                     // 208 1/3 MHz

    reg [63:0] clk_count = 0;
    always @(posedge clk) clk_count <= clk_count + 64'd1;

    integer errors = 0;
    integer checks = 0;
    integer k, r;
    reg [63:0] t0, t1, cpr, cpc;
    real rate;
    string what;

    // ---- snapshots of the published counters ------------------------------
    reg [31:0] s_pass = 0, s_rej = 0, s_mal = 0, s_bad = 0, s_sum = 0;
    reg [7:0] s_gen = 0;

    task snap; begin
        s_pass = n_pass; s_rej = n_rej; s_mal = n_mal; s_bad = n_bad;
        s_sum = sum; s_gen = gen;
    end endtask

    task wait_change;
        integer guard;
        begin
            guard = 0;
            while (n_pass === s_pass && n_rej === s_rej && n_mal === s_mal
                   && n_bad === s_bad && gen === s_gen && guard < TIMEOUT) begin
                @(posedge clk);
                guard = guard + 1;
            end
            if (guard >= TIMEOUT) begin
                errors = errors + 1;
                $display("[%0t] FAIL: nothing changed within %0d clocks", $time, TIMEOUT);
            end
        end
    endtask

    task check_round(input [31:0] want_sum);
        begin
            checks = checks + 1;
            if (n_pass - s_pass !== LANES || n_rej - s_rej !== 32'd0
                    || n_mal - s_mal !== 32'd0 || n_bad - s_bad !== 32'd0
                    || gen !== s_gen || sum !== want_sum) begin
                errors = errors + 1;
                $display("[%0t] FAIL %0s: pass +%0d (want %0d) rej +%0d mal +%0d bad +%0d sum %08x (%08x)",
                         $time, what, n_pass - s_pass, LANES, n_rej - s_rej,
                         n_mal - s_mal, n_bad - s_bad, sum, want_sum);
            end
            snap;
        end
    endtask

    // Load rec[0..LAST]: hold, let the stream end and any round in flight
    // finish, write, commit.
    task load_record;
        integer i;
        begin
            ld_hold = 1'b1;
            i = 0;
            while (streaming === 1'b1 && i < TIMEOUT) begin
                @(posedge clk); i = i + 1;
            end
            for (i = 0; i < IDLE; i = i + 1) begin
                @(posedge clk);
                if (n_pass !== s_pass || n_rej !== s_rej || n_mal !== s_mal || n_bad !== s_bad)
                    snap;                       // a round in flight, published
            end
            @(negedge clk);
            for (i = 0; i <= LAST; i = i + 1) begin
                ld_we = 1'b1; ld_addr = i[10:0]; ld_data = rec[i];
                @(posedge clk);
                @(negedge clk);
            end
            ld_we = 1'b0;
            ld_rom = 1'b0; ld_last = LAST[10:0]; ld_expect = 2'd1;
            ld_fault = 1'b0; ld_fen = 1'b0; ld_flane = 8'd0;
            ld_commit = 1'b1;                 // one rising edge sees this
            @(posedge clk);
            @(negedge clk);
            ld_commit = 1'b0;
            ld_hold = 1'b0;
            wait_change;
            if (gen !== s_gen + 8'd1 || n_pass !== 32'd0 || n_rej !== 32'd0
                    || n_mal !== 32'd0 || n_bad !== 32'd0) begin
                errors = errors + 1;
                $display("[%0t] FAIL: not a clean change (gen %0d)", $time, gen);
            end
            checks = checks + 1;
            snap;
        end
    endtask

    initial begin
        for (k = 0; k < 2048; k = k + 1) rec[k] = 32'd0;
        $readmemh(REC_HEX, rec);
        run_en = 1'b1;
        rst = 1'b1;
        repeat (16) @(posedge clk);
        @(negedge clk);
        rst = 1'b0;
        @(posedge clk);
        snap;

        $display("TB_RATE: %0d %0s lanes, %0s, %0d rounds",
                 LANES, (STATELESS != 0) ? "stateless" : "stateful", REC_HEX, ROUNDS);

        // ---- one round of the built-in record as a sanity check -----------
        what = "built-in record round";
        wait_change; check_round(ROM_CRC);

        // ---- the benchmark record, by the host ----------------------------
        what = "benchmark record loaded";
        load_record;

        // ---- warm up, then measure round to round --------------------------
        what = "warm-up round";
        wait_change; check_round(REC_CRC);
        t0 = clk_count;
        for (r = 0; r < ROUNDS; r = r + 1) begin
            what = "measured round";
            wait_change; check_round(REC_CRC);
        end
        t1 = clk_count;

        cpr = (t1 - t0) / (64'(ROUNDS));
        // The group counts a round's verdicts at one lane per clock, so
        // each lane beyond the ones run here makes the round one clock
        // longer: the claimed count's round is the measured round plus its
        // extra tally clocks (the 4-lane and 400-lane stateless rounds
        // check this against the real thing).
        cpc = cpr + 64'(EXTRA);
        rate = NAT * (CLK_HZ / (cpc * 1.0));
        $display("RATE: %0d %0s lanes with %0d SHA-256 slots each at %0d Hz",
                 LANES, (STATELESS != 0) ? "stateless" : "stateful", NSLOT, CLK_HZ);
        $display("RATE: %0d clocks per round, %0d clocks per verification per lane",
                 cpr, cpr);
        if (CLAIM > LANES)
            $display("RATE: %0d lanes, one tally clock more each: %0d clocks per round",
                     CLAIM, cpc);
        $display("RATE: %0d compressions per verification, so at least %0d clocks each",
                 COMP, 66 * PART_COMP);
        if (CLAIM > LANES)
            $display("RATE: %0d verifications over %0d rounds at %0d lanes: %.0f per second at %0d lanes",
                     ROUNDS * LANES, ROUNDS, LANES, rate, CLAIM);
        else
            $display("RATE: %0d verifications over %0d rounds: %.0f per second",
                     ROUNDS * LANES, ROUNDS, rate);
        // NSLOT interleaved slots: a lane cannot be faster than its
        // compressions, a ceil of them per slot.
        if (cpr < 66 * PART_COMP) begin
            errors = errors + 1;
            $display("RATE: FAIL: a lane cannot be faster than its compressions");
        end
        if (rate >= 5000000.0)
            $display("RATE: PASS: at least 5,000,000 verifications per second");
        else begin
            errors = errors + 1;
            $display("RATE: FAIL: below 5,000,000 verifications per second");
        end

        if (errors == 0)
            $display("TB_RATE PASS: %0d checks, %0d errors", checks, errors);
        else
            $display("TB_RATE FAIL: %0d errors", errors);
        $finish;
    end

    initial begin
        #(200_000_000.0 / 2.4 * 4.8);          // far beyond any run
        $display("TB_RATE FAIL: global timeout");
        $finish;
    end
endmodule
