//! Zero-`assume` Kani bounded model-checking proofs for `elysian-simpipe-oracle`.

use crate::confinement::{
    ConfinementPolicy, MAX_OUTPUT_BYTES, MAX_TIMEOUT_SECS, MIN_OUTPUT_BYTES, MIN_TIMEOUT_SECS,
    is_safe_arg, validate_binary_path_policy, validate_workload_mount,
};
use crate::error::OracleError;
use crate::latch::{AtomicOracleLatch, ORACLE_FAULT_BIT, ORACLE_READY_BIT};
use crate::metrics::{BaselineBudget, SimpipeMetrics, compare_against_baseline, compute_ipc_milli};
use crate::preset::{SimpipePreset, WorkloadArch};
use crate::trace::{
    MAX_TRACE_STEPS, TRACE_SCHEMA_VERSION, TraceInsnKind, TraceMismatch, TraceRecord, TraceStep,
    trace_digest_fnv1a64, trace_step_header_valid, user_initial_state, verify_rv64_trace,
};

#[kani::proof]
fn preset_tag_roundtrip() {
    let tag: u8 = kani::any();
    let decoded = SimpipePreset::from_u8(tag);
    if tag < 4 {
        let preset = decoded.expect("valid tag");
        assert_eq!(preset.as_u8(), tag);
    } else {
        assert_eq!(decoded, Err(OracleError::InvalidPreset));
    }
}

#[kani::proof]
fn arch_tag_roundtrip() {
    let tag: u8 = kani::any();
    let decoded = WorkloadArch::from_u8(tag);
    if tag < 3 {
        let arch = decoded.expect("valid tag");
        assert_eq!(arch.as_u8(), tag);
    } else {
        assert_eq!(decoded, Err(OracleError::InvalidWorkloadArch));
    }
}

#[kani::proof]
fn confinement_policy_enforces_bounds() {
    let timeout_secs: u64 = kani::any();
    let max_output_bytes: usize = kani::any();
    let clear_env: bool = kani::any();
    let env_entries: usize = kani::any();
    let read_only_workload: bool = kani::any();
    let reject_symlinks: bool = kani::any();

    let policy = ConfinementPolicy {
        timeout_secs,
        max_output_bytes,
        clear_env,
        env_entries,
        read_only_workload,
        reject_symlinks,
    };
    let ok = policy.validate().is_ok();
    let expected = timeout_secs >= MIN_TIMEOUT_SECS
        && timeout_secs <= MAX_TIMEOUT_SECS
        && max_output_bytes >= MIN_OUTPUT_BYTES
        && max_output_bytes <= MAX_OUTPUT_BYTES
        && clear_env
        && env_entries == 0
        && read_only_workload
        && reject_symlinks;
    assert_eq!(ok, expected);
}

#[kani::proof]
#[kani::unwind(16)]
fn safe_arg_rejects_shell_metachars() {
    let idx: u8 = kani::any();
    let arg = match idx {
        0 => "foo;bar",
        1 => "foo&&bar",
        2 => "foo|bar",
        3 => "$(id)",
        4 => "`id`",
        5 => "../bin",
        6 => "a b",
        7 => "x\ny",
        _ => return,
    };
    assert!(!is_safe_arg(arg));
}

#[kani::proof]
#[kani::unwind(32)]
fn binary_path_rejects_symlink_and_non_canonical() {
    let is_symlink: bool = kani::any();
    let is_canonical: bool = kani::any();
    let is_regular_file: bool = kani::any();
    let res = validate_binary_path_policy(
        "/usr/bin/simpipe",
        is_symlink,
        is_canonical,
        is_regular_file,
    );
    assert_eq!(res.is_ok(), !is_symlink && is_canonical && is_regular_file);
}

#[kani::proof]
#[kani::unwind(32)]
fn workload_mount_requires_read_only() {
    let is_symlink: bool = kani::any();
    let is_canonical: bool = kani::any();
    let is_read_only: bool = kani::any();
    let res = validate_workload_mount("/var/wl/a.elf", is_symlink, is_canonical, is_read_only);
    assert_eq!(res.is_ok(), !is_symlink && is_canonical && is_read_only);
}

#[kani::proof]
fn ipc_milli_rejects_zero_cycles() {
    let insns: u64 = kani::any();
    assert_eq!(
        compute_ipc_milli(insns, 0),
        Err(OracleError::InvalidMetricValue)
    );
}

#[kani::proof]
fn baseline_comparison_detects_cycle_regression() {
    let cycles: u64 = kani::any();
    let max_cycles: u64 = kani::any();
    if cycles > 0 && cycles <= 1_000_000 && max_cycles > 0 && max_cycles <= 1_000_000 {
        let ipc = compute_ipc_milli(cycles, cycles).expect("ipc");
        let metrics = SimpipeMetrics {
            schema_version: 1,
            preset: SimpipePreset::Teaching5Stage,
            arch: WorkloadArch::Riscv64gc,
            cycles,
            instructions: cycles,
            ipc_milli: ipc,
            l1d_misses: 0,
            l1i_misses: 0,
            branch_mispredicts: 0,
            coherence_invalidations: 0,
            hwprobe_ima_ext_0: 0,
            rvv_vlen_bits: 0,
            rvv_elen_bits: 0,
            rvv_sew_bits: 0,
            rvv_lmul_code: 0,
            rvv_avl: 0,
            rvv_vl: 0,
        };
        let budget = BaselineBudget {
            preset: SimpipePreset::Teaching5Stage,
            arch: WorkloadArch::Riscv64gc,
            max_cycles,
            min_ipc_milli: 0,
            max_l1d_misses: 0,
            max_l1i_misses: 0,
            max_branch_mispredicts: 0,
            max_coherence_invalidations: 0,
        };
        let res = compare_against_baseline(&metrics, &budget);
        assert_eq!(res.is_ok(), cycles <= max_cycles);
    }
}

#[kani::proof]
fn latch_fault_absorbs() {
    let latch = AtomicOracleLatch::new();
    let s1 = latch.latch_fault();
    assert!((s1 & ORACLE_FAULT_BIT) != 0);
    let s2 = latch.mark_ready();
    assert!((s2 & ORACLE_FAULT_BIT) != 0);
    assert!((s2 & ORACLE_READY_BIT) != 0);
    let s3 = latch.advance_epoch();
    assert!((s3 & ORACLE_FAULT_BIT) != 0);
    assert!((s3 & ORACLE_READY_BIT) != 0);
    assert!(s3 >= s2);
}

#[kani::proof]
fn trace_seq_and_sp_bounds() {
    let seq: u64 = kani::any();
    let expected_seq: u64 = kani::any();
    let sp: u64 = kani::any();
    assert_eq!(
        trace_step_header_valid(seq, expected_seq, sp),
        seq == expected_seq && (sp & 15) == 0
    );
}

#[kani::proof]
fn trace_x0_hardwired_zero_enforced() {
    let imm: i16 = kani::any();
    let rd_value: u64 = kani::any();
    if imm >= -2048 && imm <= 2047 {
        let mut steps = [None; MAX_TRACE_STEPS];
        steps[0] = Some(TraceStep {
            seq: 0,
            pc: 0x1000,
            insn_word: 0,
            kind: TraceInsnKind::Addi,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: imm as i64,
            next_pc: 0x1004,
            rd_value,
            sp: 0x2000,
            ecall_raised: false,
        });
        let record = TraceRecord {
            schema_version: TRACE_SCHEMA_VERSION,
            preset: SimpipePreset::Teaching5Stage,
            arch: WorkloadArch::Riscv64gc,
            steps,
            len: 1,
        };
        let init = user_initial_state(0x1000).expect("init");
        let report = verify_rv64_trace(&record, init).expect("report");
        if rd_value == 0 {
            assert!(report.passed);
            assert_eq!(report.mismatch, TraceMismatch::None);
        } else {
            assert!(!report.passed);
            assert_eq!(report.mismatch, TraceMismatch::RdValueMismatch);
        }
    }
}

#[kani::proof]
fn trace_digest_is_deterministic() {
    let pc_raw: u64 = kani::any();
    let pc = pc_raw & !1u64;
    let init = user_initial_state(pc).expect("init");
    let d1 = trace_digest_fnv1a64(
        SimpipePreset::Teaching5Stage,
        WorkloadArch::Riscv64gc,
        1,
        &init,
    );
    let d2 = trace_digest_fnv1a64(
        SimpipePreset::Teaching5Stage,
        WorkloadArch::Riscv64gc,
        1,
        &init,
    );
    assert_eq!(d1, d2);
}
