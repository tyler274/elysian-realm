//! Host and Miri integration tests for `elysian-zswap-oracle`.

use elysian_zswap_oracle::{
    ChaosVerdict, FolioTemp, MAX_ENTRY_OFFSET, MAX_POOL_ID, MglruEntry, OracleError, PIN_SECRET_RT,
    PressureSnapshot, ReclaimCaller, ReclaimTable, STATE_FREED, STATE_RESIDENT,
    can_free_after_writeback, can_writeback, check_no_cold_hot_inversion, evaluate_chaos,
    pack_entry, unpack_offset, unpack_pool_id,
};

#[test]
fn test_compact_pool_id_bounds_and_roundtrip() {
    let p = pack_entry(MAX_POOL_ID, MAX_ENTRY_OFFSET).expect("max valid");
    assert_eq!(unpack_pool_id(p), MAX_POOL_ID);
    assert_eq!(unpack_offset(p), MAX_ENTRY_OFFSET);
    assert_eq!(pack_entry(0, 42).map(unpack_pool_id), Ok(0));
    assert_eq!(pack_entry(0, 42).map(unpack_offset), Ok(42));
    assert_eq!(pack_entry(8, 0), Err(OracleError::PoolIdOutOfRange));
    assert_eq!(
        pack_entry(0, MAX_ENTRY_OFFSET + 1),
        Err(OracleError::OffsetOutOfRange)
    );
}

#[test]
fn test_writeback_inversion_and_opt_out_gates() {
    let base = MglruEntry {
        packed_id: pack_entry(2, 100).expect("valid"),
        gen_age: 4,
        temp: FolioTemp::Cold,
        is_secret: false,
        is_rt_locked: false,
        in_writeback: false,
    };
    assert!(can_writeback(base, ReclaimCaller::DirectReclaim).is_ok());
    assert!(can_free_after_writeback(base, true, 0));
    assert!(!can_free_after_writeback(base, false, 0));
    assert!(!can_free_after_writeback(base, true, 1));

    let secret = MglruEntry {
        is_secret: true,
        ..base
    };
    assert_eq!(
        can_writeback(secret, ReclaimCaller::Kswapd),
        Err(OracleError::SecretFolioOptOut)
    );
    assert!(!can_free_after_writeback(secret, true, 0));

    let rt = MglruEntry {
        is_rt_locked: true,
        ..base
    };
    assert_eq!(
        can_writeback(rt, ReclaimCaller::Kswapd),
        Err(OracleError::RtFolioOptOut)
    );

    let warm = MglruEntry {
        temp: FolioTemp::Warm,
        ..base
    };
    assert!(can_writeback(warm, ReclaimCaller::Kswapd).is_ok());
    assert_eq!(
        can_writeback(warm, ReclaimCaller::DirectReclaim),
        Err(OracleError::NonKswapdProtected)
    );

    let hot = MglruEntry {
        temp: FolioTemp::Hot,
        ..base
    };
    assert_eq!(
        can_writeback(hot, ReclaimCaller::Kswapd),
        Err(OracleError::HotFolioInversion)
    );

    assert!(check_no_cold_hot_inversion(
        5,
        2,
        FolioTemp::Cold,
        FolioTemp::Warm
    ));
    assert!(check_no_cold_hot_inversion(
        5,
        5,
        FolioTemp::Cold,
        FolioTemp::Cold
    ));
    assert!(!check_no_cold_hot_inversion(
        1,
        3,
        FolioTemp::Cold,
        FolioTemp::Cold
    ));
    assert!(!check_no_cold_hot_inversion(
        9,
        1,
        FolioTemp::Hot,
        FolioTemp::Cold
    ));
}

#[test]
fn test_chaos_evaluator_and_reclaim_table() {
    let ok_snap = PressureSnapshot {
        total_pages: 1000,
        free_pages: 400,
        zswap_pages: 300,
        writeback_pending: 4,
        oom_events: 0,
        inversions: 0,
        rt_swap_leaks: 0,
        secret_swap_leaks: 0,
        non_kswapd_hot_evictions: 0,
    };
    assert_eq!(evaluate_chaos(&ok_snap, 30), ChaosVerdict::Healthy);
    assert_eq!(evaluate_chaos(&ok_snap, 50), ChaosVerdict::DegradedPressure);
    assert_eq!(
        evaluate_chaos(
            &PressureSnapshot {
                secret_swap_leaks: 1,
                ..ok_snap
            },
            30
        ),
        ChaosVerdict::ViolationRtOrSecretSwap
    );
    assert_eq!(
        evaluate_chaos(
            &PressureSnapshot {
                inversions: 1,
                ..ok_snap
            },
            30
        ),
        ChaosVerdict::ViolationInversion
    );
    assert_eq!(
        evaluate_chaos(
            &PressureSnapshot {
                non_kswapd_hot_evictions: 1,
                ..ok_snap
            },
            30
        ),
        ChaosVerdict::ViolationNonKswapdHotEvict
    );
    assert_eq!(
        evaluate_chaos(
            &PressureSnapshot {
                free_pages: u64::MAX,
                zswap_pages: 1,
                ..ok_snap
            },
            30
        ),
        ChaosVerdict::ViolationOverflow
    );

    let table: ReclaimTable<2> = ReclaimTable::new();
    assert!(table.opt_out_rt_or_secret(0));
    assert!(!table.try_start_writeback(0));
    assert_eq!(table.raw(0), Some(STATE_RESIDENT | PIN_SECRET_RT));
    assert!(table.try_start_writeback(1));
    assert!(!table.opt_out_rt_or_secret(1));
    assert!(table.finish_writeback(1));
    assert!(table.try_free(1));
    assert_eq!(table.raw(1), Some(STATE_FREED));
}
