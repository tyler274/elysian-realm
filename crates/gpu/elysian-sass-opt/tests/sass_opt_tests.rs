//! Integration and algebraic-equivalence tests for `elysian-sass-opt`.

use elysian_sass_ir::{
    ControlWord, MAX_GPR_INDEX, NO_BARRIER, PredGuard, SassArch, SassInstruction, SassOpcode,
    SassOperand,
};
use elysian_sass_opt::{
    AtomicSassOptLatch, MAX_OPT_INSTRS, SassOptError, WARP_REDUCE_STEP_COUNT, WARP_REDUCE_WIDTH,
    detect_warp_reductions, eval_pred_pair, eval_warp_reduce_seq_i32, eval_warp_reduce_tree_i32,
    fold_imad_and_addrs, optimize_program, simplify_pred_to_select, strip_dead_barriers_mask,
    strip_dead_scoreboards,
};

fn inst(
    opcode: SassOpcode,
    dst: Option<SassOperand>,
    src: [Option<SassOperand>; 3],
) -> SassInstruction {
    SassInstruction {
        arch: SassArch::Sm89,
        guard: PredGuard::ALWAYS,
        opcode,
        dst,
        src,
        ctrl: ControlWord::default(),
    }
}

fn make_warp_reduction(op: SassOpcode, accum: u8, scratch: u8) -> Vec<SassInstruction> {
    let mut seq = Vec::with_capacity(WARP_REDUCE_STEP_COUNT * 2);
    for stride in [16i32, 8, 4, 2, 1] {
        seq.push(inst(
            SassOpcode::Shfl,
            Some(SassOperand::Gpr(scratch)),
            [
                Some(SassOperand::Gpr(accum)),
                Some(SassOperand::Imm32(stride)),
                None,
            ],
        ));
        let third = if op == SassOpcode::Iadd3 {
            Some(SassOperand::Gpr(MAX_GPR_INDEX))
        } else {
            None
        };
        seq.push(inst(
            op,
            Some(SassOperand::Gpr(accum)),
            [
                Some(SassOperand::Gpr(accum)),
                Some(SassOperand::Gpr(scratch)),
                third,
            ],
        ));
    }
    seq
}

#[test]
fn dead_scoreboard_strips_only_unpaired_barriers() {
    let mut prod_dead = inst(
        SassOpcode::Ldg,
        Some(SassOperand::Gpr(1)),
        [None, None, None],
    );
    prod_dead.ctrl.write_barrier = 2; // never waited
    let mut prod_live = inst(
        SassOpcode::Ldg,
        Some(SassOperand::Gpr(2)),
        [None, None, None],
    );
    prod_live.ctrl.write_barrier = 1; // waited by consumer
    let mut consumer = inst(
        SassOpcode::Fadd,
        Some(SassOperand::Gpr(3)),
        [Some(SassOperand::Gpr(2)), Some(SassOperand::Gpr(2)), None],
    );
    consumer.ctrl.wait_mask = (1 << 1) | (1 << 4); // bit 1 live, bit 4 unwritten

    let mut prog = vec![prod_dead, prod_live, consumer];
    let stripped = strip_dead_scoreboards(&mut prog);
    assert_eq!(stripped, 2);
    assert_eq!(prog[0].ctrl.write_barrier, NO_BARRIER);
    assert_eq!(prog[1].ctrl.write_barrier, 1);
    assert_eq!(prog[2].ctrl.wait_mask, 1 << 1);
    assert_eq!(strip_dead_barriers_mask(0b00_0110, 0b01_0010), 0b00_0010);
}

#[test]
fn imad_fold_and_strength_reduction_preserve_guards() {
    let mut prog = vec![
        // Constant-folded IMAD: 4 * 12 + 7 = 55
        inst(
            SassOpcode::Imad,
            Some(SassOperand::Gpr(4)),
            [
                Some(SassOperand::Imm32(4)),
                Some(SassOperand::Imm32(12)),
                Some(SassOperand::Imm32(7)),
            ],
        ),
        // Multiply by zero -> MOV Rc
        inst(
            SassOpcode::Imad,
            Some(SassOperand::Gpr(5)),
            [
                Some(SassOperand::Gpr(1)),
                Some(SassOperand::Imm32(0)),
                Some(SassOperand::Gpr(9)),
            ],
        ),
        // Multiply by one -> IADD3
        inst(
            SassOpcode::Imad,
            Some(SassOperand::Gpr(6)),
            [
                Some(SassOperand::Gpr(1)),
                Some(SassOperand::Imm32(1)),
                Some(SassOperand::Gpr(2)),
            ],
        ),
        // Multiply by one + zero -> MOV
        inst(
            SassOpcode::Imad,
            Some(SassOperand::Gpr(7)),
            [
                Some(SassOperand::Gpr(3)),
                Some(SassOperand::Imm32(1)),
                Some(SassOperand::Gpr(MAX_GPR_INDEX)),
            ],
        ),
        // Predicated IMAD MUST NOT fold
        SassInstruction {
            guard: PredGuard {
                index: 0,
                negated: false,
                uniform: false,
            },
            ..inst(
                SassOpcode::Imad,
                Some(SassOperand::Gpr(8)),
                [
                    Some(SassOperand::Imm32(2)),
                    Some(SassOperand::Imm32(3)),
                    Some(SassOperand::Imm32(4)),
                ],
            )
        },
        // Constant IADD3: 10 + 20 + (-5) = 25
        inst(
            SassOpcode::Iadd3,
            Some(SassOperand::Gpr(10)),
            [
                Some(SassOperand::Imm32(10)),
                Some(SassOperand::Imm32(20)),
                Some(SassOperand::Imm32(-5)),
            ],
        ),
    ];

    let folded = fold_imad_and_addrs(&mut prog);
    assert_eq!(folded, 5);
    assert_eq!(prog[0].opcode, SassOpcode::Mov);
    assert_eq!(prog[0].src[0], Some(SassOperand::Imm32(55)));
    assert_eq!(prog[1].opcode, SassOpcode::Mov);
    assert_eq!(prog[1].src[0], Some(SassOperand::Gpr(9)));
    assert_eq!(prog[2].opcode, SassOpcode::Iadd3);
    assert_eq!(prog[3].opcode, SassOpcode::Mov);
    assert_eq!(prog[3].src[0], Some(SassOperand::Gpr(3)));
    assert_eq!(prog[4].opcode, SassOpcode::Imad); // untouched predicated
    assert_eq!(prog[5].opcode, SassOpcode::Mov);
    assert_eq!(prog[5].src[0], Some(SassOperand::Imm32(25)));
}

#[test]
fn pred_to_select_fuses_and_checks_polarity() {
    let p0 = PredGuard {
        index: 0,
        negated: false,
        uniform: false,
    };
    let np0 = PredGuard {
        index: 0,
        negated: true,
        uniform: false,
    };
    let prog = vec![
        // Inverted order (@!P0 then @P0) -> must swap src0/src1 in SEL!
        SassInstruction {
            guard: np0,
            ..inst(
                SassOpcode::Mov,
                Some(SassOperand::Gpr(1)),
                [Some(SassOperand::Imm32(20)), None, None],
            )
        },
        SassInstruction {
            guard: p0,
            ..inst(
                SassOpcode::Mov,
                Some(SassOperand::Gpr(1)),
                [Some(SassOperand::Imm32(10)), None, None],
            )
        },
        // Identical-arm SEL -> MOV
        inst(
            SassOpcode::Sel,
            Some(SassOperand::Gpr(2)),
            [
                Some(SassOperand::Gpr(7)),
                Some(SassOperand::Gpr(7)),
                Some(SassOperand::Pred(1)),
            ],
        ),
        // Mismatched predicates -> MUST NOT fuse
        SassInstruction {
            guard: p0,
            ..inst(
                SassOpcode::Mov,
                Some(SassOperand::Gpr(3)),
                [Some(SassOperand::Imm32(1)), None, None],
            )
        },
        SassInstruction {
            guard: PredGuard {
                index: 1,
                negated: true,
                uniform: false,
            },
            ..inst(
                SassOpcode::Mov,
                Some(SassOperand::Gpr(3)),
                [Some(SassOperand::Imm32(2)), None, None],
            )
        },
    ];

    let (out, cnt) = simplify_pred_to_select(&prog);
    assert_eq!(cnt, 2);
    assert_eq!(out.len(), 4);
    assert_eq!(out[0].opcode, SassOpcode::Sel);
    assert_eq!(out[0].src[0], Some(SassOperand::Imm32(10)));
    assert_eq!(out[0].src[1], Some(SassOperand::Imm32(20)));
    assert_eq!(out[0].src[2], Some(SassOperand::Pred(0)));
    assert_eq!(eval_pred_pair(true, 10, 20), 10);
    assert_eq!(eval_pred_pair(false, 10, 20), 20);
    assert_eq!(out[1].opcode, SassOpcode::Mov);
    assert_eq!(out[2].opcode, SassOpcode::Mov);
    assert_eq!(out[3].opcode, SassOpcode::Mov);
}

#[test]
fn warp_reduction_recovery_and_algebraic_equivalence() {
    let mut prog = make_warp_reduction(SassOpcode::Iadd3, 4, 5);
    prog.extend(make_warp_reduction(SassOpcode::Fadd, 8, 9));
    let matches = detect_warp_reductions(&prog);
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].op, SassOpcode::Iadd3);
    assert_eq!(matches[0].accum_reg, 4);
    assert_eq!(matches[0].scratch_reg, 5);
    assert_eq!(matches[0].start_index, 0);
    assert_eq!(matches[0].instr_count, 10);
    assert_eq!(matches[1].op, SassOpcode::Fadd);
    assert_eq!(matches[1].start_index, 10);

    // Wrong stride must NOT match.
    let mut broken = make_warp_reduction(SassOpcode::Iadd3, 4, 5);
    broken[2].src[1] = Some(SassOperand::Imm32(4)); // expected 8
    assert!(detect_warp_reductions(&broken).is_empty());

    // Algebraic equivalence across 32 lanes (including wrapping negatives).
    let mut lanes = [0i32; WARP_REDUCE_WIDTH];
    for (i, slot) in lanes.iter_mut().enumerate() {
        *slot = (i as i32) * 17 - 200;
    }
    assert_eq!(
        eval_warp_reduce_tree_i32(&lanes),
        eval_warp_reduce_seq_i32(&lanes)
    );
}

#[test]
fn optimize_program_is_idempotent_and_bounded() {
    let mut prog = vec![inst(
        SassOpcode::Imad,
        Some(SassOperand::Gpr(2)),
        [
            Some(SassOperand::Imm32(3)),
            Some(SassOperand::Imm32(7)),
            Some(SassOperand::Imm32(1)),
        ],
    )];
    prog.extend(make_warp_reduction(SassOpcode::Fadd, 4, 5));
    let (once, rep1) = optimize_program(&prog).expect("opt 1");
    assert_eq!(rep1.imad_folded, 1);
    assert_eq!(rep1.warp_reductions.len(), 1);

    let (twice, rep2) = optimize_program(&once).expect("opt 2");
    assert_eq!(once, twice);
    assert_eq!(rep2.dead_scoreboards_stripped, 0);
    assert_eq!(rep2.imad_folded, 0);
    assert_eq!(rep2.pred_select_simplified, 0);

    let huge = vec![
        inst(
            SassOpcode::Mov,
            Some(SassOperand::Gpr(0)),
            [Some(SassOperand::Imm32(0)), None, None]
        );
        MAX_OPT_INSTRS + 1
    ];
    assert_eq!(optimize_program(&huge), Err(SassOptError::ProgramTooLarge));
}

#[test]
fn opt_latch_fault_is_absorbing() {
    let latch = AtomicSassOptLatch::new();
    assert_eq!(latch.snapshot(), (false, 0));
    latch.record_pass();
    latch.latch_fault();
    latch.record_pass();
    assert_eq!(latch.snapshot(), (true, 2));
}
