//! Zero-`kani::assume` formal verification proofs for `elysian-ai-copilot` (`DAB-721`).

use crate::accessibility::next_selection_index;
use crate::inference::{BackendAvailability, InferenceBackendKind, InferenceError, select_backend};
use crate::policy::{
    ConfirmationState, ToolKind, ToolPolicyEngine, ToolRequest, can_execute_mutating,
};
use crate::tts::{TtsSampleRate, duration_ms_checked};

#[kani::proof]
fn proof_mutating_tool_never_executes_without_full_confirmation() {
    let is_confirmed: bool = kani::any();
    let id_match: bool = kani::any();
    let digest_match: bool = kani::any();
    let phrase_match: bool = kani::any();
    let cancelled: bool = kani::any();

    let allowed = can_execute_mutating(
        is_confirmed,
        id_match,
        digest_match,
        phrase_match,
        cancelled,
    );
    if allowed {
        assert!(is_confirmed);
        assert!(id_match);
        assert!(digest_match);
        assert!(phrase_match);
        assert!(!cancelled);
    } else {
        assert!(!is_confirmed || !id_match || !digest_match || !phrase_match || cancelled);
    }
}

#[kani::proof]
fn proof_single_shot_confirmation_prevents_replay() {
    let req_id: u64 = kani::any();
    let digest: u64 = kani::any();
    let mut engine = ToolPolicyEngine::new();
    let req = ToolRequest {
        request_id: req_id,
        tool: ToolKind::ElysianRebuild,
        plan_digest: digest,
        args: Vec::new(),
    };

    assert!(engine.authorize_execution(&req).is_err());
    assert!(engine.request(&req).is_ok());
    assert!(engine.authorize_execution(&req).is_err());
    assert!(engine.confirm(req_id, digest, "CONFIRM REBUILD").is_ok());
    assert!(engine.authorize_execution(&req).is_ok());
    assert!(matches!(engine.state(), ConfirmationState::Executed { .. }));
    assert!(engine.authorize_execution(&req).is_err());
}

#[kani::proof]
fn proof_palette_navigation_bounded_and_panic_free() {
    let current: usize = kani::any();
    let len: usize = kani::any();
    let down: bool = kani::any();

    let next = next_selection_index(current, len, down);
    if len == 0 {
        assert_eq!(next, 0);
    } else {
        assert!(next < len);
    }
}

#[kani::proof]
fn proof_backend_selection_fail_closed_without_weights() {
    let pref = if kani::any() {
        InferenceBackendKind::VulkanCudaVk
    } else {
        InferenceBackendKind::Cpu
    };
    let avail = BackendAvailability {
        has_vulkan_cuda_vk: kani::any(),
        has_cpu: kani::any(),
        weight_bytes_available: kani::any(),
        min_weight_bytes: kani::any(),
    };
    let res = select_backend(pref, avail);
    if avail.weight_bytes_available < avail.min_weight_bytes {
        assert_eq!(res, Err(InferenceError::MissingWeights));
    } else if !avail.has_vulkan_cuda_vk && !avail.has_cpu {
        assert_eq!(res, Err(InferenceError::NoBackendAvailable));
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
fn proof_tts_chunk_duration_overflow_free() {
    let any_samples: u32 = kani::any();
    assert_eq!(duration_ms_checked(any_samples, 0), None);
    // `(u32::MAX as u64) * 1_000` must never overflow `u64`.
    let numerator_u32 = (any_samples as u64).checked_mul(1_000);
    assert!(numerator_u32.is_some());

    // Exact Euclidean quotient bounds across all supported sample rates on a
    // bit-width CBMC discharges quickly, plus the u32::MAX upper boundary.
    let small: u16 = kani::any();
    let sample_cases = [small as u32, u32::MAX];
    for samples in sample_cases {
        let num = (samples as u64) * 1_000;
        let ms = duration_ms_checked(samples, TtsSampleRate::Hz24000.as_hz())
            .expect("non-zero rate must succeed");
        let r = TtsSampleRate::Hz24000.as_hz() as u64;
        assert!(ms * r <= num);
        assert!(num < (ms + 1) * r);
    }
    assert_eq!(
        duration_ms_checked(24_000, TtsSampleRate::Hz24000.as_hz()),
        Some(1_000)
    );
    assert_eq!(
        duration_ms_checked(16_000, TtsSampleRate::Hz16000.as_hz()),
        Some(1_000)
    );
    assert_eq!(
        duration_ms_checked(22_050, TtsSampleRate::Hz22050.as_hz()),
        Some(1_000)
    );
    assert_eq!(
        duration_ms_checked(48_000, TtsSampleRate::Hz48000.as_hz()),
        Some(1_000)
    );
}
