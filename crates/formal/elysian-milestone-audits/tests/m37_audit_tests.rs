//! Adversarial integration tests for `elysian-m37-audit`.

use elysian_milestone_audits::m37::{
    ALSA_MMAP_MAX_BUFFER_FRAMES, AtomicM37AuditLatch, M37AuditError, MAX_FDS_PER_MSG,
    MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_MSG_BYTES, MAX_POD_BYTES, MAX_POD_DEPTH, MAX_PROXIES,
    RATIO_MAX_Q16, RATIO_MIN_Q16, RATIO_ONE_Q16, check_alsa_mmap_sync_ptr,
    check_alsa_ptr_delta_wrap, check_graph_dag_admission, check_mixer_and_dll_bounds,
    check_proxy_id_allocation, check_pw_header_and_fd_budget, check_rt_priority_no_inversion,
    check_spa_pod_envelope, check_sync_ptr_atomic_order,
};

#[test]
fn pw_header_fd_pod_and_proxy_adversarial_checks() {
    assert_eq!(check_pw_header_and_fd_budget(128, 2, 0, 5), Ok(()));
    assert_eq!(
        check_pw_header_and_fd_budget(MAX_MSG_BYTES + 1, 0, 0, 3),
        Err(M37AuditError::MessageSizeExceeded)
    );
    assert_eq!(
        check_pw_header_and_fd_budget(0, MAX_FDS_PER_MSG + 1, 0, 3),
        Err(M37AuditError::FdBudgetViolation)
    );
    assert_eq!(
        check_pw_header_and_fd_budget(0, 1, MAX_FDS_PER_MSG as usize, 3),
        Err(M37AuditError::FdBudgetViolation)
    );
    assert_eq!(
        check_pw_header_and_fd_budget(0, 1, 0, -1),
        Err(M37AuditError::FdBudgetViolation)
    );

    assert_eq!(check_spa_pod_envelope(0, 64, true, true), Ok(()));
    assert_eq!(
        check_spa_pod_envelope(MAX_POD_DEPTH, 64, true, true),
        Err(M37AuditError::PodNestingExceeded)
    );
    assert_eq!(
        check_spa_pod_envelope(1, MAX_POD_BYTES + 1, true, true),
        Err(M37AuditError::PodEnvelopeViolation)
    );
    assert_eq!(
        check_spa_pod_envelope(1, 64, false, true),
        Err(M37AuditError::PodEnvelopeViolation)
    );
    assert_eq!(
        check_spa_pod_envelope(1, 64, true, false),
        Err(M37AuditError::PodEnvelopeViolation)
    );

    assert_eq!(check_proxy_id_allocation(1, 1), Ok(()));
    assert_eq!(
        check_proxy_id_allocation(0, 1),
        Err(M37AuditError::ProxyBudgetViolation)
    );
    assert_eq!(
        check_proxy_id_allocation(257, MAX_PROXIES),
        Err(M37AuditError::ProxyBudgetViolation)
    );
}

#[test]
fn alsa_mmap_dag_rt_mixer_and_latch_adversarial_checks() {
    assert_eq!(
        check_alsa_mmap_sync_ptr(2, 4, 64, 1024, 4096, 512, 1024, 64, 0x7),
        Ok(())
    );
    assert_eq!(
        check_alsa_mmap_sync_ptr(2, 4, 64, 1024, 4096, 4096, 0, 64, 0x7),
        Err(M37AuditError::AlsaMmapViolation)
    );
    assert_eq!(
        check_alsa_mmap_sync_ptr(
            2,
            4,
            64,
            ALSA_MMAP_MAX_BUFFER_FRAMES + 64,
            ALSA_MMAP_MAX_BUFFER_FRAMES + 64,
            0,
            0,
            64,
            0x7
        ),
        Err(M37AuditError::AlsaMmapViolation)
    );
    assert_eq!(
        check_alsa_mmap_sync_ptr(2, 4, 64, 1024, 4096, 0, 0, 64, 0x80),
        Err(M37AuditError::AlsaMmapViolation)
    );
    assert_eq!(check_alsa_ptr_delta_wrap(4000, 196, 4096), Ok(100));
    assert_eq!(
        check_alsa_ptr_delta_wrap(4096, 1, 4096),
        Err(M37AuditError::AlsaPointerOutOfBounds)
    );
    assert!(!check_sync_ptr_atomic_order(true, false));
    assert!(check_sync_ptr_atomic_order(true, true));

    assert_eq!(check_graph_dag_admission(4, 3, false, false, false), Ok(()));
    assert_eq!(
        check_graph_dag_admission(MAX_GRAPH_NODES + 1, 0, false, false, false),
        Err(M37AuditError::GraphPolicyViolation)
    );
    assert_eq!(
        check_graph_dag_admission(4, MAX_GRAPH_EDGES + 1, false, false, false),
        Err(M37AuditError::GraphPolicyViolation)
    );
    assert_eq!(
        check_graph_dag_admission(4, 4, true, false, false),
        Err(M37AuditError::GraphPolicyViolation)
    );
    assert_eq!(
        check_graph_dag_admission(4, 4, false, true, false),
        Err(M37AuditError::GraphPolicyViolation)
    );
    assert_eq!(
        check_graph_dag_admission(4, 2, false, false, true),
        Err(M37AuditError::GraphPolicyViolation)
    );

    assert_eq!(check_rt_priority_no_inversion(80, 90, false, false), Ok(()));
    assert_eq!(
        check_rt_priority_no_inversion(90, 80, false, false),
        Err(M37AuditError::RtPriorityViolation)
    );
    assert_eq!(
        check_rt_priority_no_inversion(80, 90, true, false),
        Err(M37AuditError::RtPriorityViolation)
    );
    assert_eq!(
        check_rt_priority_no_inversion(80, 90, false, true),
        Err(M37AuditError::RtPriorityViolation)
    );

    assert_eq!(
        check_mixer_and_dll_bounds(true, true, 16, RATIO_ONE_Q16),
        Ok(())
    );
    assert_eq!(
        check_mixer_and_dll_bounds(true, false, 16, RATIO_ONE_Q16),
        Err(M37AuditError::DspBoundsViolation)
    );
    assert_eq!(
        check_mixer_and_dll_bounds(true, true, 15, RATIO_ONE_Q16),
        Err(M37AuditError::DspBoundsViolation)
    );
    assert_eq!(
        check_mixer_and_dll_bounds(true, true, 16, RATIO_MIN_Q16 - 1),
        Err(M37AuditError::DspBoundsViolation)
    );
    assert_eq!(
        check_mixer_and_dll_bounds(true, true, 16, RATIO_MAX_Q16 + 1),
        Err(M37AuditError::DspBoundsViolation)
    );

    let latch = AtomicM37AuditLatch::new();
    assert_eq!(latch.snapshot(), (false, 0));
    assert_eq!(latch.record_finding(), 1);
    latch.latch_fault();
    assert_eq!(latch.snapshot(), (true, 2));
    assert_eq!(latch.record_finding(), 3);
    assert_eq!(latch.snapshot(), (true, 3));
}
