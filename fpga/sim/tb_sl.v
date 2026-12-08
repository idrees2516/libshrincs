// tb_sl.v -- a small stateless lane_group, checked the way the bench on the
// board is checked: the built-in record replayed (three rounds accepted and
// one refused, in whole rounds), records loaded by the host (valid, forged,
// wrong shape), and every lane in turn made to differ.
//
// Every input to the group is changed on the falling edge, so the group
// always samples settled values; the counters are read on the rising edge.
`timescale 1ns/1ps

module tb_sl #(
    parameter integer NSLOT = 2           // SHA-256 slots in each lane
);
    `include "tb_consts_sl.vh"

    localparam LANES = 4;
    localparam [10:0] LAST = 11'd1463;
    localparam [31:0] FLIP = 32'h0000_0100;     // bit 8 of word 33
    localparam integer IDLE = 260000;           // clocks for an in-flight round to finish
    localparam integer TIMEOUT = 300000;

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

    lane_group #(.LANES(LANES), .STATELESS(1), .NSLOT(NSLOT)) u_grp (
        .clk(clk), .rst(rst), .run_en(run_en),
        .ld_hold(ld_hold), .ld_we(ld_we), .ld_addr(ld_addr), .ld_data(ld_data),
        .ld_commit(ld_commit), .ld_rom(ld_rom), .ld_last(ld_last), .ld_expect(ld_expect),
        .ld_fault(ld_fault), .ld_fen(ld_fen), .ld_flane(ld_flane),
        .streaming(streaming), .fault_en(fault_en), .use_ram(use_ram), .exp_ram(exp_ram),
        .gen(gen), .n_pass(n_pass), .n_rej(n_rej), .n_mal(n_mal), .n_bad(n_bad), .sum(sum),
        .seen_pass(seen_pass), .seen_bad(seen_bad));

    initial clk = 1'b0;
    always #2.4 clk = ~clk;                     // 208 1/3 MHz

    integer errors = 0;
    integer checks = 0;
    integer k, li;
    reg [31:0] dp, dr, db;                      // verdicts left behind by a change
    string what;                                // label of the check under way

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

    task check_round(input [31:0] d_pass, input [31:0] d_rej, input [31:0] d_mal,
                     input [31:0] d_bad, input [31:0] want_sum);
        begin
            checks = checks + 1;
            if (n_pass - s_pass !== d_pass || n_rej - s_rej !== d_rej
                    || n_mal - s_mal !== d_mal || n_bad - s_bad !== d_bad
                    || gen !== s_gen || sum !== want_sum) begin
                errors = errors + 1;
                $display("[%0t] FAIL %0s: pass +%0d (want %0d) rej +%0d (%0d) mal +%0d (%0d) bad +%0d (%0d) sum %08x (%08x)",
                         $time, what, n_pass - s_pass, d_pass, n_rej - s_rej, d_rej,
                         n_mal - s_mal, d_mal, n_bad - s_bad, d_bad, sum, want_sum);
            end else begin
                $display("[%0t]   ok %0s", $time, what);
            end
            snap;
        end
    endtask

    // Load rec[0..n-1] (word 33 XORed with `flip`): hold, let the stream end
    // and any round in flight finish, write, commit, and check the change.
    task load(input [10:0] last, input [1:0] exp, input integer n,
              input [31:0] flip);
        integer i;
        begin
            $display("[%0t] load: %0s (%0d words, expect %0d)", $time, what, n, exp);
            ld_hold = 1'b1;
            i = 0;
            while (streaming === 1'b1 && i < TIMEOUT) begin
                @(posedge clk); i = i + 1;
            end
            if (i >= TIMEOUT) begin
                errors = errors + 1;
                $display("FAIL: the stream did not end");
            end
            for (i = 0; i < IDLE; i = i + 1) begin
                @(posedge clk);
                if (n_pass !== s_pass || n_rej !== s_rej || n_mal !== s_mal || n_bad !== s_bad)
                    snap;                       // a round in flight, published
            end
            @(negedge clk);
            for (i = 0; i < n; i = i + 1) begin
                ld_we = 1'b1; ld_addr = i[10:0];
                ld_data = rec[i] ^ ((i == 33) ? flip : 32'd0);
                @(posedge clk);
                @(negedge clk);
            end
            ld_we = 1'b0;
            ld_rom = 1'b0; ld_last = last; ld_expect = exp;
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
                $display("[%0t] FAIL %0s: not a clean change (gen %0d, pass %0d rej %0d)",
                         $time, what, gen, n_pass, n_rej);
            end else begin
                checks = checks + 1;
                $display("[%0t]   ok record changed over, generation %0d", $time, gen);
            end
            snap;
        end
    endtask

    // Wait out a commit that does not change the record: any round published
    // before the change carries the previous setting's verdicts (dp, dr, db).
    task wait_gen_bump;
        begin
            while (gen === s_gen) begin
                wait_change;
                if (gen === s_gen) begin
                    what = "round published before the change";
                    check_round(dp, dr, 32'd0, db, TB_CRC_SL);
                end
            end
            if (n_pass !== 32'd0 || n_rej !== 32'd0 || n_mal !== 32'd0 || n_bad !== 32'd0) begin
                errors = errors + 1;
                $display("[%0t] FAIL %0s: the change did not reset the counts", $time, what);
            end
            snap;
        end
    endtask

    // A commit that keeps the record and flips one bit for one lane.
    task differ(input integer lane);
        begin
            @(negedge clk);
            ld_commit = 1'b1; ld_fault = 1'b1;
            ld_fen = (lane < LANES); ld_flane = lane[7:0];
            @(posedge clk);
            @(negedge clk);
            ld_commit = 1'b0;
        end
    endtask

    initial begin
        for (k = 0; k < 2048; k = k + 1) rec[k] = 32'd0;
        $readmemh("records/sl_record.hex", rec);
        run_en = 1'b1;
        rst = 1'b1;
        repeat (16) @(posedge clk);
        @(negedge clk);
        rst = 1'b0;
        @(posedge clk);
        snap;

        $display("TB_SL: %0d stateless lanes, the built-in record", LANES);

        // ---- the built-in record, as the bench replays it -----------------
        what = "ROM round 1: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SL);
        what = "ROM round 2: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SL);
        what = "ROM round 3: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SL);
        what = "ROM round 4: one bit flipped, refused";
        wait_change; check_round(0, LANES, 0, 0, TB_CRC_SL_BAD);
        what = "ROM round 5: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SL);

        // ---- the host's records -------------------------------------------
        what = "the same record by the host, expect accept";
        load(LAST, 2'd1, 1464, 32'd0);
        what = "host record round 1: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SL);
        what = "host record round 2: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SL);

        what = "a forgery, expect accept";
        load(LAST, 2'd1, 1464, FLIP);
        what = "forgery: refused, all unexpected";
        wait_change; check_round(0, LANES, 0, LANES, TB_CRC_SL_BAD);

        what = "the same forgery, expect refuse";
        load(LAST, 2'd0, 1464, FLIP);
        what = "forgery: refused, nothing unexpected";
        wait_change; check_round(0, LANES, 0, 0, TB_CRC_SL_BAD);

        what = "one word short, expect malformed";
        load(11'd1462, 2'd2, 1463, 32'd0);
        what = "short: every lane calls it malformed";
        wait_change; check_round(0, 0, LANES, 0, TB_CRC_SL_SHORT);

        what = "as long as the lane's memory, expect malformed";
        load(11'd2047, 2'd2, 2048, 32'd0);
        what = "overlong: every lane calls it malformed";
        wait_change; check_round(0, 0, LANES, 0, TB_CRC_SL_LONG);

        // ---- one lane at a time made to differ -----------------------------
        what = "the valid record again";
        load(LAST, 2'd1, 1464, 32'd0);
        dp = LANES; dr = 0; db = 0;
        for (li = 0; li <= LANES; li = li + 1) begin
            what = "change of the lane made to differ";
            differ(li);
            wait_gen_bump;
            wait_change;
            if (li < LANES) begin
                what = "one lane made to differ: it alone refuses";
                check_round(LANES - 1, 1, 0, 1, TB_CRC_SL);
            end else begin
                what = "no lane made to differ: nothing unexpected";
                check_round(LANES, 0, 0, 0, TB_CRC_SL);
            end
            dp = (li < LANES) ? LANES - 1 : LANES;
            dr = (li < LANES) ? 1 : 0;
            db = (li < LANES) ? 1 : 0;
        end

        // ---- back to the built-in record -----------------------------------
        what = "back to the built-in record";
        @(negedge clk);
        ld_commit = 1'b1; ld_rom = 1'b1; ld_fault = 1'b0; ld_fen = 1'b0;
        @(posedge clk);
        @(negedge clk);
        ld_commit = 1'b0;
        wait_gen_bump;
        what = "ROM: accepted again";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SL);

        if (errors == 0)
            $display("TB_SL PASS: %0d checks, %0d errors", checks, errors);
        else
            $display("TB_SL FAIL: %0d errors", errors);
        $finish;
    end

    initial begin
        #80_000_000;
        $display("TB_SL FAIL: global timeout");
        $finish;
    end
endmodule
