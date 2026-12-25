//! Zero-`kani::assume` bounded model-checking proofs for `elysian-gds-llm-oracle`.

use crate::{
    AtomicOracleBatchLatch, BatchOracleState, LlmWorkloadMetrics, OracleRejection,
    OracleThresholds, TransportClass, evaluate_differential_oracle,
};

#[kani::proof]
fn kani_denied_transport_always_rejected() {
    let denied_slot: u8 = kani::any();
    let p2p_t = if denied_slot == 0 {
        TransportClass::Denied
    } else {
        TransportClass::PcieP2p
    };
    let uasp_t = if denied_slot == 1 {
        TransportClass::Denied
    } else {
        TransportClass::UsbUaspStaged
    };
    let cpu_t = if denied_slot == 2 {
        TransportClass::Denied
    } else {
        TransportClass::CpuStaged
    };
    let mk = |transport| LlmWorkloadMetrics {
        transport,
        cold_load_ns: 1000,
        moe_expert_fault_ns: 100,
        ttft_ns: 100,
        decode_tps_x100: 1000,
        bytes_loaded: 4096,
        host_copies: usize::from(transport != TransportClass::PcieP2p) as u32,
    };
    let thresholds = OracleThresholds {
        max_p2p_ttft_ns: 500,
        max_p2p_moe_fault_ns: 500,
        min_p2p_vs_uasp_x100: 50,
        min_p2p_vs_cpu_x100: 50,
        require_zero_copy_p2p: true,
    };
    let res = evaluate_differential_oracle(mk(p2p_t), mk(uasp_t), mk(cpu_t), thresholds);
    if denied_slot <= 2 {
        assert_eq!(res, Err(OracleRejection::DeniedTransport));
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
fn kani_p2p_host_copy_violates_zero_copy() {
    let p2p_copies: u32 = kani::any();
    let uasp_copies: u32 = kani::any();
    let cpu_copies: u32 = kani::any();
    let mk = |transport, copies| LlmWorkloadMetrics {
        transport,
        cold_load_ns: 1000,
        moe_expert_fault_ns: 100,
        ttft_ns: 100,
        decode_tps_x100: 1000,
        bytes_loaded: 4096,
        host_copies: copies,
    };
    let thresholds = OracleThresholds {
        max_p2p_ttft_ns: 500,
        max_p2p_moe_fault_ns: 500,
        min_p2p_vs_uasp_x100: 100,
        min_p2p_vs_cpu_x100: 100,
        require_zero_copy_p2p: true,
    };
    let res = evaluate_differential_oracle(
        mk(TransportClass::PcieP2p, p2p_copies),
        mk(TransportClass::UsbUaspStaged, uasp_copies),
        mk(TransportClass::CpuStaged, cpu_copies),
        thresholds,
    );
    if p2p_copies == 0 && uasp_copies > 0 && cpu_copies > 0 {
        assert!(res.is_ok());
    } else {
        assert_eq!(res, Err(OracleRejection::ZeroCopyViolated));
    }
}

#[kani::proof]
fn kani_throughput_and_ratio_overflow_free() {
    let bytes: u64 = kani::any();
    let cold_ns: u64 = kani::any();
    let sample = LlmWorkloadMetrics {
        transport: TransportClass::PcieP2p,
        cold_load_ns: cold_ns,
        moe_expert_fault_ns: 0,
        ttft_ns: 0,
        decode_tps_x100: 0,
        bytes_loaded: bytes,
        host_copies: 0,
    };
    let out = sample.cold_load_mbps();
    if cold_ns == 0 {
        assert!(out.is_none());
    }
}

#[kani::proof]
fn kani_atomic_oracle_batch_latch_monotonic() {
    let latch = AtomicOracleBatchLatch::new();
    let first_fail: bool = kani::any();
    let second_fail: bool = kani::any();
    let s1 = if first_fail {
        latch.record_fail()
    } else {
        latch.record_pass()
    };
    let s2 = if second_fail {
        latch.record_fail()
    } else {
        latch.record_pass()
    };
    assert!((s2 as u8) >= (s1 as u8));
    if s1 == BatchOracleState::FailedLatched {
        assert_eq!(s2, BatchOracleState::FailedLatched);
    }
}

#[kani::proof]
fn kani_qwen_prefetch_window_and_vram_bounds() {
    use crate::qwen_prefetch::{MAX_PREFETCH_WINDOW, QwenModelKind, plan_shard_prefetch};

    let total: u32 = kani::any();
    let cursor: u32 = kani::any();
    let window: usize = kani::any();
    let shard_bytes: u64 = kani::any();
    let avail: u64 = kani::any();
    if let Ok(plan) = plan_shard_prefetch(
        QwenModelKind::QwenLlm,
        total,
        cursor,
        window,
        shard_bytes,
        avail,
    ) {
        assert!(plan.start_shard == cursor);
        assert!(plan.end_shard_exclusive > cursor);
        assert!(plan.end_shard_exclusive <= total);
        assert!((plan.end_shard_exclusive - cursor) as usize <= MAX_PREFETCH_WINDOW);
        assert!(plan.planned_bytes <= avail);
    }
}

#[kani::proof]
fn kani_qwen_kv_pin_budget_no_overcommit() {
    use crate::qwen_prefetch::{KvPinBudget, verify_kv_pin_budget};

    let budget = KvPinBudget {
        total_vram_bytes: kani::any(),
        weight_reserved_bytes: kani::any(),
        tts_audio_reserved_bytes: kani::any(),
        headroom_bytes: kani::any(),
        requested_kv_bytes: kani::any(),
        max_kv_pin_ratio_bps: kani::any(),
    };
    if let Ok(v) = verify_kv_pin_budget(budget) {
        assert!(v.approved_kv_bytes <= v.usable_vram_bytes);
        assert!(v.approved_kv_bytes <= v.effective_cap_bytes);
        assert_eq!(
            v.approved_kv_bytes + v.spill_to_nvme_bytes,
            budget.requested_kv_bytes
        );
    }
}

#[kani::proof]
fn kani_qwen_fallback_denies_security_and_poison_faults() {
    use crate::qwen_prefetch::{FallbackInputs, resolve_nvme_to_vram_path};

    let inputs = FallbackInputs {
        mmio_poisoned: kani::any(),
        iommu_quarantined: kani::any(),
        acs_ok: kani::any(),
        nvme_p2p_capable: kani::any(),
        fits_in_vram: kani::any(),
        usb_uasp_available: kani::any(),
        pinned_staging_available: kani::any(),
        cpu_bounce_available: kani::any(),
    };
    let plan = resolve_nvme_to_vram_path(inputs);
    if inputs.mmio_poisoned || inputs.iommu_quarantined || !inputs.acs_ok {
        assert_eq!(plan.transport, TransportClass::Denied);
    }
    if plan.transport == TransportClass::PcieP2p {
        assert_eq!(plan.expected_host_copies, 0);
        assert!(inputs.nvme_p2p_capable && inputs.fits_in_vram);
    }
}
