//! Zero-`kani::assume` bounded formal verification harnesses for `elysian_ai`.

use super::backend::{InferenceBackendKind, QuantFormat, TensorShape, select_backend};
use super::qwen3_tts::{MAX_TTS_DURATION_MS, validated_max_samples, wav_total_bytes};
use super::qwen4_chat::fits_context_budget;

#[kani::proof]
fn kani_tensor_byte_size_never_overflows() {
    let rows: usize = kani::any();
    let cols: usize = kani::any();
    let q = match kani::any::<u8>() % 5 {
        0 => QuantFormat::Fp32,
        1 => QuantFormat::Fp16,
        2 => QuantFormat::Bf16,
        3 => QuantFormat::Int8,
        _ => QuantFormat::Int4,
    };
    if let Ok(shape) = TensorShape::new(rows, cols, q) {
        assert!(rows > 0 && cols > 0);
        assert!(shape.byte_size().is_some());
    }
}

#[kani::proof]
fn kani_qwen4_context_budget_enforced() {
    let used: usize = kani::any();
    let extra: usize = kani::any();
    let max: usize = kani::any();
    if fits_context_budget(used, extra, max) {
        assert!(used.checked_add(extra).is_some());
        assert!(used + extra <= max);
    }
}

#[kani::proof]
fn kani_qwen3_tts_sample_rate_and_duration_bounded() {
    let rate: u32 = kani::any();
    let channels: u16 = kani::any();
    let duration_ms: u32 = kani::any();
    if let Some(samples) = validated_max_samples(rate, channels, duration_ms) {
        assert!(matches!(rate, 16_000 | 22_050 | 24_000 | 48_000));
        assert_eq!(channels, 1);
        assert!(duration_ms > 0 && duration_ms <= MAX_TTS_DURATION_MS);
        assert!(samples > 0);
    }
}

#[kani::proof]
fn kani_wav_header_length_exact() {
    let samples: usize = kani::any();
    if let Some(total) = wav_total_bytes(samples) {
        assert!(total >= 44);
        assert_eq!(total - 44, samples * 2);
    }
}

#[kani::proof]
fn kani_backend_fallback_always_selects_cpu_if_gpu_absent() {
    let preferred = match kani::any::<u8>() % 3 {
        0 => InferenceBackendKind::WgpuVulkan,
        1 => InferenceBackendKind::CudaOxide,
        _ => InferenceBackendKind::DeterministicCpu,
    };
    assert_eq!(
        select_backend(preferred, false, false),
        InferenceBackendKind::DeterministicCpu
    );
}
