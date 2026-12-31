//! Integration tests for automated differential trace verification
//! (`elysian-simpipe-oracle::trace`, `DAB-3465`, Milestone `M56.2`).

use elysian_riscv64_model::{
    INSN_ECALL, INSN_FENCE_RW_RW, Rv64Reg, encode_add, encode_addi, encode_sub,
};
use elysian_simpipe_oracle::{
    MAX_TRACE_STEPS, OracleError, SimpipePreset, TRACE_SCHEMA_VERSION, TraceInsnKind,
    TraceMismatch, TraceRecord, TraceStep, WorkloadArch, parse_trace_json, trace_digest_fnv1a64,
    trace_step_header_valid, user_initial_state, verify_rv64_trace,
};

fn build_valid_rv64_trace() -> TraceRecord {
    let x0 = Rv64Reg::new(0).expect("x0");
    let x1 = Rv64Reg::new(1).expect("x1");
    let x2 = Rv64Reg::new(2).expect("x2");
    let x3 = Rv64Reg::new(3).expect("x3");

    let mut steps = [None; MAX_TRACE_STEPS];
    // 0: addi x1, x0, 42
    steps[0] = Some(TraceStep {
        seq: 0,
        pc: 0x1000,
        insn_word: encode_addi(x1, x0, 42).expect("addi x1"),
        kind: TraceInsnKind::Addi,
        rd: 1,
        rs1: 0,
        rs2: 0,
        imm: 42,
        next_pc: 0x1004,
        rd_value: 42,
        sp: 0x8000,
        ecall_raised: false,
    });
    // 1: addi x2, x0, 8
    steps[1] = Some(TraceStep {
        seq: 1,
        pc: 0x1004,
        insn_word: encode_addi(x2, x0, 8).expect("addi x2"),
        kind: TraceInsnKind::Addi,
        rd: 2,
        rs1: 0,
        rs2: 0,
        imm: 8,
        next_pc: 0x1008,
        rd_value: 8,
        sp: 0x8000,
        ecall_raised: false,
    });
    // 2: add x3, x1, x2 -> 50
    steps[2] = Some(TraceStep {
        seq: 2,
        pc: 0x1008,
        insn_word: encode_add(x3, x1, x2),
        kind: TraceInsnKind::Add,
        rd: 3,
        rs1: 1,
        rs2: 2,
        imm: 0,
        next_pc: 0x100c,
        rd_value: 50,
        sp: 0x8000,
        ecall_raised: false,
    });
    // 3: sub x0, x3, x1 -> discarded, x0 stays 0
    steps[3] = Some(TraceStep {
        seq: 3,
        pc: 0x100c,
        insn_word: encode_sub(x0, x3, x1),
        kind: TraceInsnKind::Sub,
        rd: 0,
        rs1: 3,
        rs2: 1,
        imm: 0,
        next_pc: 0x1010,
        rd_value: 0,
        sp: 0x8000,
        ecall_raised: false,
    });
    // 4: fence rw, rw
    steps[4] = Some(TraceStep {
        seq: 4,
        pc: 0x1010,
        insn_word: INSN_FENCE_RW_RW,
        kind: TraceInsnKind::Fence,
        rd: 0,
        rs1: 0,
        rs2: 0,
        imm: 0,
        next_pc: 0x1014,
        rd_value: 0,
        sp: 0x8000,
        ecall_raised: false,
    });
    // 5: ecall (pc stays 0x1014, trap raised)
    steps[5] = Some(TraceStep {
        seq: 5,
        pc: 0x1014,
        insn_word: INSN_ECALL,
        kind: TraceInsnKind::Ecall,
        rd: 0,
        rs1: 0,
        rs2: 0,
        imm: 0,
        next_pc: 0x1014,
        rd_value: 0,
        sp: 0x8000,
        ecall_raised: true,
    });

    TraceRecord {
        schema_version: TRACE_SCHEMA_VERSION,
        preset: SimpipePreset::Teaching5Stage,
        arch: WorkloadArch::Riscv64gc,
        steps,
        len: 6,
    }
}

#[test]
fn valid_rv64_trace_verifies_and_digest_is_stable() {
    let trace = build_valid_rv64_trace();
    let init = user_initial_state(0x1000).expect("init");
    let r1 = verify_rv64_trace(&trace, init).expect("verify 1");
    let r2 = verify_rv64_trace(&trace, init).expect("verify 2");
    assert!(r1.passed);
    assert_eq!(r1.steps_checked, 6);
    assert_eq!(r1.first_mismatch_step, None);
    assert_eq!(r1.mismatch, TraceMismatch::None);
    assert_eq!(r1.expected_pc, 0x1014);
    assert_ne!(r1.digest_fnv1a64, 0);
    assert_eq!(r1.digest_fnv1a64, r2.digest_fnv1a64);
    assert!(trace_step_header_valid(0, 0, 0x8000));
    assert!(!trace_step_header_valid(1, 0, 0x8000));
    assert!(!trace_step_header_valid(0, 0, 0x8008));
    assert_ne!(
        trace_digest_fnv1a64(
            SimpipePreset::Teaching5Stage,
            WorkloadArch::Riscv64gc,
            0,
            &init
        ),
        r1.digest_fnv1a64
    );
}

#[test]
fn differential_verifier_catches_every_mismatch_class() {
    let init = user_initial_state(0x1000).expect("init");

    // Empty trace.
    let mut empty = build_valid_rv64_trace();
    empty.len = 0;
    let rep = verify_rv64_trace(&empty, init).expect("empty");
    assert!(!rep.passed);
    assert_eq!(rep.mismatch, TraceMismatch::EmptyTrace);

    // Non-monotonic seq.
    let mut bad_seq = build_valid_rv64_trace();
    bad_seq.steps[2].as_mut().expect("s2").seq = 9;
    let rep = verify_rv64_trace(&bad_seq, init).expect("bad seq");
    assert_eq!(rep.first_mismatch_step, Some(2));
    assert_eq!(rep.mismatch, TraceMismatch::NonMonotonicSeq);

    // Unaligned stack pointer.
    let mut bad_sp = build_valid_rv64_trace();
    bad_sp.steps[1].as_mut().expect("s1").sp = 0x8008;
    let rep = verify_rv64_trace(&bad_sp, init).expect("bad sp");
    assert_eq!(rep.first_mismatch_step, Some(1));
    assert_eq!(rep.mismatch, TraceMismatch::UnalignedSp);

    // Pre-step PC mismatch.
    let mut bad_pc = build_valid_rv64_trace();
    bad_pc.steps[1].as_mut().expect("s1").pc = 0x2000;
    let rep = verify_rv64_trace(&bad_pc, init).expect("bad pc");
    assert_eq!(rep.first_mismatch_step, Some(1));
    assert_eq!(rep.mismatch, TraceMismatch::PcMismatch);

    // Encoding class mismatch.
    let mut bad_cls = build_valid_rv64_trace();
    bad_cls.steps[0].as_mut().expect("s0").insn_word = INSN_ECALL;
    let rep = verify_rv64_trace(&bad_cls, init).expect("bad cls");
    assert_eq!(rep.first_mismatch_step, Some(0));
    assert_eq!(rep.mismatch, TraceMismatch::InsnClassMismatch);

    // Invalid immediate encoding.
    let mut bad_enc = build_valid_rv64_trace();
    let s0 = bad_enc.steps[0].as_mut().expect("s0");
    s0.insn_word = 0;
    s0.imm = 4096;
    let rep = verify_rv64_trace(&bad_enc, init).expect("bad enc");
    assert_eq!(rep.first_mismatch_step, Some(0));
    assert_eq!(rep.mismatch, TraceMismatch::InvalidEncoding);

    // Trap outcome mismatch.
    let mut bad_trap = build_valid_rv64_trace();
    bad_trap.steps[5].as_mut().expect("s5").ecall_raised = false;
    let rep = verify_rv64_trace(&bad_trap, init).expect("bad trap");
    assert_eq!(rep.first_mismatch_step, Some(5));
    assert_eq!(rep.mismatch, TraceMismatch::OutcomeMismatch);

    // Post-step next_pc mismatch.
    let mut bad_next = build_valid_rv64_trace();
    bad_next.steps[2].as_mut().expect("s2").next_pc = 0x1010;
    let rep = verify_rv64_trace(&bad_next, init).expect("bad next");
    assert_eq!(rep.first_mismatch_step, Some(2));
    assert_eq!(rep.mismatch, TraceMismatch::NextPcMismatch);

    // rd_value mismatch (including x0 != 0).
    let mut bad_rd = build_valid_rv64_trace();
    bad_rd.steps[3].as_mut().expect("s3").rd_value = 42;
    let rep = verify_rv64_trace(&bad_rd, init).expect("bad rd");
    assert_eq!(rep.first_mismatch_step, Some(3));
    assert_eq!(rep.mismatch, TraceMismatch::RdValueMismatch);
    assert_eq!(rep.expected_rd_value, 0);
    assert_eq!(rep.observed_rd_value, 42);

    // Unsupported arch.
    let mut x86 = build_valid_rv64_trace();
    x86.arch = WorkloadArch::X86_64;
    assert_eq!(
        verify_rv64_trace(&x86, init),
        Err(OracleError::InvalidWorkloadArch)
    );
}

#[test]
fn trace_json_parser_roundtrips_and_fails_closed() {
    let json = br#"{"schema_version":1,"preset":"teaching-5stage","arch":"riscv64gc","steps":[{"seq":0,"pc":4096,"insn_word":0,"kind":"addi","rd":1,"rs1":0,"rs2":0,"imm":-5,"next_pc":4100,"rd_value":18446744073709551611,"sp":32768,"ecall_raised":false},{"seq":1,"pc":4100,"insn_word":115,"kind":"ecall","rd":0,"rs1":0,"rs2":0,"imm":0,"next_pc":4100,"rd_value":0,"sp":32768,"ecall_raised":true}]}"#;
    let rec = parse_trace_json(json).expect("parse valid json");
    let init = user_initial_state(4096).expect("init");
    let rep = verify_rv64_trace(&rec, init).expect("verify json trace");
    assert!(rep.passed);
    assert_eq!(rep.steps_checked, 2);

    // Duplicate key rejected.
    let dup = br#"{"schema_version":1,"schema_version":1,"preset":"teaching-5stage","arch":"riscv64gc","steps":[]}"#;
    assert_eq!(parse_trace_json(dup), Err(OracleError::DuplicateKey));

    // Unknown key rejected.
    let unk = br#"{"schema_version":1,"preset":"teaching-5stage","arch":"riscv64gc","extra":1,"steps":[]}"#;
    assert_eq!(parse_trace_json(unk), Err(OracleError::UnknownField));

    // Missing field rejected.
    let miss = br#"{"schema_version":1,"preset":"teaching-5stage","arch":"riscv64gc"}"#;
    assert_eq!(parse_trace_json(miss), Err(OracleError::MissingField));

    // Trailing bytes rejected.
    let trail =
        br#"{"schema_version":1,"preset":"teaching-5stage","arch":"riscv64gc","steps":[]} x"#;
    assert_eq!(parse_trace_json(trail), Err(OracleError::InvalidJson));
}
