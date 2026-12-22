//! Host and Miri integration tests for `elysian-ebpf74-verifier`.

use elysian_ebpf74_verifier::{
    FrameState, LoaderSlotTable, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MlDsaLevel, PQ_BPF_HEADER_LEN,
    PQ_BPF_MAGIC, PqBpfEnvelopeHeader, SLOT_LOADED, SLOT_REJECTED, ScevLoop, VerifyError,
    validate_callx_target, validate_jump_table, validate_pq_envelope, validate_unwind_exit,
    validate_unwind_goto, verify_scev_bound,
};

#[test]
fn test_scev_positive_negative_and_failures() {
    assert_eq!(
        verify_scev_bound(ScevLoop {
            init: 0,
            stride: 4,
            limit: 10,
            max_iters: 10,
        }),
        Ok(3)
    );
    assert_eq!(
        verify_scev_bound(ScevLoop {
            init: 10,
            stride: -3,
            limit: 0,
            max_iters: 10,
        }),
        Ok(4)
    );
    assert_eq!(
        verify_scev_bound(ScevLoop {
            init: 0,
            stride: 0,
            limit: 10,
            max_iters: 10,
        }),
        Err(VerifyError::ZeroStride)
    );
    assert_eq!(
        verify_scev_bound(ScevLoop {
            init: 0,
            stride: 1,
            limit: 100,
            max_iters: 50,
        }),
        Err(VerifyError::UnboundedLoop)
    );
    assert_eq!(
        verify_scev_bound(ScevLoop {
            init: i64::MAX - 2,
            stride: 4,
            limit: i64::MAX,
            max_iters: 4,
        }),
        Err(VerifyError::ScevOverflow)
    );
}

#[test]
fn test_callx_jump_table_validation() {
    assert_eq!(validate_callx_target(16, 8, 0), Ok(2));
    assert_eq!(
        validate_callx_target(12, 8, 0),
        Err(VerifyError::CallxTargetInvalid)
    );
    assert_eq!(
        validate_callx_target(64, 8, 0),
        Err(VerifyError::CallxTargetInvalid)
    );
    // Mark instruction 3 as high half of ld_imm64.
    assert_eq!(
        validate_callx_target(24, 8, 1u64 << 3),
        Err(VerifyError::CallxTargetWideSlot)
    );
    let table = [0u32, 16, 32];
    assert_eq!(validate_jump_table(&table, 2, 8, 0), Ok(4));
    assert_eq!(
        validate_jump_table(&table, 3, 8, 0),
        Err(VerifyError::CallxIndexOutOfBounds)
    );
}

#[test]
fn test_unwind_frame_balance_and_pq_envelope() {
    let ok_frame = FrameState {
        depth: 2,
        pad_start_insn: 10,
        pad_end_insn: 20,
        locks_held: 0,
        refs_held: 0,
    };
    assert!(validate_unwind_goto(ok_frame, 15).is_ok());
    assert_eq!(
        validate_unwind_goto(ok_frame, 20),
        Err(VerifyError::UnwindPadOutOfBounds)
    );
    assert!(validate_unwind_exit(ok_frame).is_ok());
    assert_eq!(
        validate_unwind_exit(FrameState {
            locks_held: 1,
            ..ok_frame
        }),
        Err(VerifyError::UnwindResourceLeak)
    );

    let mut digest = [0u8; 32];
    digest[0] = 0xab;
    let header = PqBpfEnvelopeHeader {
        magic: PQ_BPF_MAGIC,
        level: MlDsaLevel::MlDsa65,
        security_epoch: 5,
        prog_len: 64,
        prog_sha256: digest,
    };
    let expected = PQ_BPF_HEADER_LEN + 64 + MLDSA65_PK_LEN + MLDSA65_SIG_LEN;
    assert_eq!(validate_pq_envelope(header, expected, 5), Ok(expected));
    assert_eq!(
        validate_pq_envelope(header, expected, 6),
        Err(VerifyError::PqEpochRollback)
    );
    assert_eq!(
        validate_pq_envelope(header, expected - 1, 5),
        Err(VerifyError::PqLengthMismatch)
    );
    assert_eq!(
        validate_pq_envelope(
            PqBpfEnvelopeHeader {
                prog_sha256: [0u8; 32],
                ..header
            },
            expected,
            5
        ),
        Err(VerifyError::PqZeroDigest)
    );
}

#[test]
fn test_loader_slot_table_transitions() {
    let table: LoaderSlotTable<2> = LoaderSlotTable::new();
    assert!(table.try_begin_verify(0));
    assert!(!table.try_begin_verify(0));
    assert!(table.mark_verified(0));
    assert!(table.try_commit_load(0));
    assert!(!table.try_reject(0));
    assert_eq!(table.raw(0), Some(SLOT_LOADED));

    assert!(table.try_begin_verify(1));
    assert!(table.try_reject(1));
    assert!(!table.mark_verified(1));
    assert!(!table.try_commit_load(1));
    assert_eq!(table.raw(1), Some(SLOT_REJECTED));
}
