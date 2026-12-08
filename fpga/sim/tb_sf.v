// tb_sf.v -- a small stateful lane_group, checked the way the bench on the
// board is checked: the built-in record replayed (three rounds accepted and
// one refused), records loaded by the host at many leaf depths, forgeries
// (a bit of a chain value, a wrong grinding counter, a leaf index out of
// range), wrong shapes, and every lane in turn made to differ.
//
// Every input to the group is changed on the falling edge, so the group
// always samples settled values; the counters are read on the rising edge.
`timescale 1ns/1ps

module tb_sf #(
    parameter integer NSLOT = 2           // SHA-256 slots in each lane
);
    `include "tb_consts_sf.vh"

    localparam LANES = 4;
    localparam [31:0] FLIP = 32'h0000_0100;     // bit 8 of word 33
    localparam integer IDLE = 60000;            // clocks for an in-flight round to finish
    localparam integer TIMEOUT = 80000;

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

    lane_group #(.LANES(LANES), .STATELESS(0), .NSLOT(NSLOT)) u_grp (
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
    integer k, li, d;
    reg [63:0] t0, t1;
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

    // Choose the record to load: 0 the depth-1 ROM record, then depths
    // 5, 9, 25, 26, 64, 128, 255, and 8 the wrong-counter, 9 the out-of-range.
    task use_rec(input integer idx);
        integer i;
        begin
            for (i = 0; i < 2048; i = i + 1) rec[i] = 32'd0;
            case (idx)
                0: $readmemh("records/sf_d1.hex", rec);
                1: $readmemh("records/sf_d5.hex", rec);
                2: $readmemh("records/sf_d9.hex", rec);
                3: $readmemh("records/sf_d25.hex", rec);
                4: $readmemh("records/sf_d26.hex", rec);
                5: $readmemh("records/sf_d64.hex", rec);
                6: $readmemh("records/sf_d128.hex", rec);
                7: $readmemh("records/sf_d255.hex", rec);
                8: $readmemh("records/sf_ctr.hex", rec);
                9: $readmemh("records/sf_oor.hex", rec);
            endcase
        end
    endtask

    // Load rec[0..n-1] (word `fw` XORed with `fm`): hold, let the stream end
    // and any round in flight finish, write, commit, and check the change.
    task load(input [10:0] last, input [1:0] exp, input integer n,
              input integer fw, input [31:0] fm);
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
                ld_data = rec[i] ^ ((i == fw) ? fm : 32'd0);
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
                    check_round(dp, dr, 32'd0, db, TB_CRC_SF_ROM);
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
        run_en = 1'b1;
        rst = 1'b1;
        repeat (16) @(posedge clk);
        @(negedge clk);
        rst = 1'b0;
        @(posedge clk);
        snap;

        $display("TB_SF: %0d stateful lanes, the built-in depth-1 record", LANES);

        // ---- the built-in record, as the bench replays it -----------------
        what = "ROM round 1: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SF_ROM);
        what = "ROM round 2: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SF_ROM);
        what = "ROM round 3: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SF_ROM);
        what = "ROM round 4: one bit flipped, refused";
        wait_change; check_round(0, LANES, 0, 0, TB_CRC_SF_ROM_BAD);
        what = "ROM round 5: accepted";
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SF_ROM);

        // ---- records at many leaf depths, made by the signer --------------
        for (k = 0; k < 7; k = k + 1) begin
            case (k)
                0: begin d = 5;   use_rec(1); end
                1: begin d = 9;   use_rec(2); end
                2: begin d = 25;  use_rec(3); end
                3: begin d = 26;  use_rec(4); end
                4: begin d = 64;  use_rec(5); end
                5: begin d = 128; use_rec(6); end
                6: begin d = 255; use_rec(7); end
            endcase
            what = $sformatf("a signature at depth %0d", d);
            load(156 + 4 * d - 1, 2'd1, 156 + 4 * d, 33, 32'd0);
            what = $sformatf("depth %0d: accepted", d);
            t0 = clk_count;
            wait_change;
            t1 = clk_count;
            check_round(LANES, 0, 0, 0, tb_crc_sf(d[7:0]));
            $display("[%0t]   depth %0d: %0d clocks per round, %0d compressions per lane",
                     $time, d, t1 - t0, tb_comp_sf(d[7:0]));
        end

        // ---- forgeries ------------------------------------------------------
        use_rec(0);
        what = "a forged record (one bit of a chain value), expect accept";
        load(11'd159, 2'd1, 160, 33, FLIP);
        what = "forgery: refused, all unexpected";
        wait_change; check_round(0, LANES, 0, LANES, TB_CRC_SF_ROM_BAD);

        use_rec(8);
        what = "a record with the grinding counter off by one, expect accept";
        load(11'd175, 2'd1, 176, 33, 32'd0);
        what = "wrong counter: refused at once, all unexpected";
        wait_change; check_round(0, LANES, 0, LANES, TB_CRC_SF_CTR);

        use_rec(9);
        what = "every hash right, leaf index out of range, expect accept";
        load(11'd167, 2'd1, 168, 33, 32'd0);
        what = "out of range: refused, all unexpected";
        wait_change; check_round(0, LANES, 0, LANES, TB_CRC_SF_OOR);

        // ---- wrong shapes ---------------------------------------------------
        use_rec(1);
        what = "one path node short, expect malformed";
        load(11'd171, 2'd2, 172, 33, 32'd0);
        what = "short: every lane calls it malformed";
        wait_change; check_round(0, 0, LANES, 0, TB_CRC_SF_SHORT);

        use_rec(0);
        what = "a leaf height of 255, expect malformed";
        load(11'd159, 2'd2, 160, 24, 32'h0100_0000);   // 0xFE | 0xFF == 0xFE ^ 0x01
        what = "height 255: every lane calls it malformed";
        wait_change; check_round(0, 0, LANES, 0, TB_CRC_SF_H255);

        use_rec(7);
        what = "one path node too many, expect malformed";
        load(11'd1179, 2'd2, 1180, 33, 32'd0);
        what = "overlong: every lane calls it malformed";
        wait_change; check_round(0, 0, LANES, 0, TB_CRC_SF_LONG);

        // ---- one lane at a time made to differ -----------------------------
        use_rec(0);
        what = "the built-in record by the host, expect accept";
        load(11'd159, 2'd1, 160, 33, 32'd0);
        dp = LANES; dr = 0; db = 0;
        for (li = 0; li <= LANES; li = li + 1) begin
            what = "change of the lane made to differ";
            differ(li);
            wait_gen_bump;
            wait_change;
            if (li < LANES) begin
                what = "one lane made to differ: it alone refuses";
                check_round(LANES - 1, 1, 0, 1, TB_CRC_SF_ROM);
            end else begin
                what = "no lane made to differ: nothing unexpected";
                check_round(LANES, 0, 0, 0, TB_CRC_SF_ROM);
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
        wait_change; check_round(LANES, 0, 0, 0, TB_CRC_SF_ROM);

        if (errors == 0)
            $display("TB_SF PASS: %0d checks, %0d errors", checks, errors);
        else
            $display("TB_SF FAIL: %0d errors", errors);
        $finish;
    end

    initial begin
        #40_000_000;
        $display("TB_SF FAIL: global timeout");
        $finish;
    end
endmodule
