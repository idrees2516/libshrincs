// tb_fuzz.v -- the equivalence bench the Python fuzzer drives: CASES
// records made by py/model.py (valid, corrupted and malformed), each
// loaded by the host and run for one round, with the group's published
// counts printed for the fuzzer to compare against the model's
// verdicts and the model's CRC-32 of the words.
//
// The records and what to expect of them are not in this file: the
// fuzzer writes build/fuzz_rec_<n>.hex and build/fuzz_meta.hex (two
// words a case: the record's last word and the verdict the model
// expects) and runs this bench once per lane kind and slot count.
// ld_expect is set to the model's verdict, so a round in which the
// lanes disagree with the model also shows up in n_bad.
//
// Every input to the group is changed on the falling edge.
`timescale 1ns/1ps

module tb_fuzz #(
    parameter integer LANES = 2,
    parameter integer STATELESS = 0,
    parameter integer NSLOT = 2,
    parameter integer CASES = 8,
    // clocks to let an in-flight round finish before the memory is
    // written: a stateless round is about sixty thousand clocks
    parameter integer IDLE = (STATELESS != 0) ? 130000 : 40000,
    parameter integer TIMEOUT = 300000
);
    reg [31:0] rec [0:2047];
    reg [31:0] meta [0:2 * CASES - 1];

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

    integer errors = 0;
    integer k, c, i;
    reg [31:0] s_pass = 0, s_rej = 0, s_mal = 0, s_bad = 0, s_sum = 0;
    reg [7:0] s_gen = 0;
    string fname;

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
                $display("FAIL: nothing changed within %0d clocks (case %0d)",
                         TIMEOUT, c);
            end
        end
    endtask

    // Load rec[0..last] and run exactly one round on it.  Two changes are
    // waited for: the swap to the new record (gen), then the round's
    // published counts.
    task one_case(input [10:0] last, input [1:0] exp_code);
        begin
            ld_hold = 1'b1;
            i = 0;
            while (streaming === 1'b1 && i < TIMEOUT) begin
                @(posedge clk); i = i + 1;
            end
            for (i = 0; i < IDLE; i = i + 1) begin
                @(posedge clk);
                if (n_pass !== s_pass || n_rej !== s_rej
                        || n_mal !== s_mal || n_bad !== s_bad)
                    snap;                       // a round in flight, published
            end
            @(negedge clk);
            for (i = 0; i <= last; i = i + 1) begin
                ld_we = 1'b1; ld_addr = i[10:0]; ld_data = rec[i];
                @(posedge clk);
                @(negedge clk);
            end
            ld_we = 1'b0;
            ld_rom = 1'b0; ld_last = last; ld_expect = exp_code;
            ld_fault = 1'b0; ld_fen = 1'b0; ld_flane = 8'd0;
            ld_commit = 1'b1;
            @(posedge clk);
            @(negedge clk);
            ld_commit = 1'b0;
            ld_hold = 1'b0;
            wait_change;                        // the swap
            if (gen !== s_gen + 8'd1 || n_pass !== 32'd0 || n_rej !== 32'd0
                    || n_mal !== 32'd0 || n_bad !== 32'd0) begin
                errors = errors + 1;
                $display("FAIL: not a clean change at case %0d (gen %0d)",
                         c, gen);
            end
            snap;
            wait_change;                        // the round on the new record
            $display("CASE %0d: pass=%0d rej=%0d mal=%0d bad=%0d sum=%08x",
                     c, n_pass - s_pass, n_rej - s_rej, n_mal - s_mal,
                     n_bad - s_bad, sum);
            snap;
        end
    endtask

    initial begin
        for (k = 0; k < 2048; k = k + 1) rec[k] = 32'd0;
        for (k = 0; k < 2 * CASES; k = k + 1) meta[k] = 32'd0;
        $readmemh("build/fuzz_meta.hex", meta);
        run_en = 1'b1;
        rst = 1'b1;
        repeat (16) @(posedge clk);
        @(negedge clk);
        rst = 1'b0;
        @(posedge clk);
        snap;

        $display("TB_FUZZ: %0d %0s lanes, %0d slots, %0d cases",
                 LANES, (STATELESS != 0) ? "stateless" : "stateful", NSLOT, CASES);

        for (c = 0; c < CASES; c = c + 1) begin
            for (k = 0; k < 2048; k = k + 1) rec[k] = 32'd0;
            fname = $sformatf("build/fuzz_rec_%0d.hex", c);
            $readmemh(fname, rec);
            one_case(meta[2 * c][10:0], meta[2 * c + 1][1:0]);
        end

        if (errors == 0)
            $display("TB_FUZZ PASS: %0d cases, %0d errors", CASES, errors);
        else
            $display("TB_FUZZ FAIL: %0d errors", errors);
        $finish;
    end

    initial begin
        #(200_000_000.0 / 2.4 * 400.0);         // far beyond any run
        $display("TB_FUZZ FAIL: global timeout at case %0d", c);
        $finish;
    end
endmodule
