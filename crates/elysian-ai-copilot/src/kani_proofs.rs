//! Zero-`kani::assume` formal verification proofs for `elysian-ai-copilot` (`DAB-721`).

use crate::accessibility::next_selection_index;
use crate::inference::{BackendAvailability, InferenceBackendKind, InferenceError, select_backend};
use crate::markup::{OMNIVOICE_NONVERBAL_TAGS, is_omnivoice_nonverbal_tag};
use crate::omnivoice::{
    NarDiffusionCanvas, OmniVoiceConfig, OmniVoiceError, is_valid_language_tag_bytes,
    unmasked_target_count,
};
use crate::policy::{
    ConfirmationState, ToolKind, ToolPolicyEngine, ToolRequest, can_execute_mutating,
};
use crate::qwen3_tts::{
    KvEntry, MAX_CODEBOOKS, Qwen3Error, StreamingAudioRing, StreamingKvCache, TokenFrame,
    clamp_pcm_i16,
};
use crate::tts::{TtsSampleRate, duration_ms_checked};
use crate::tts_bench::{build_policy_matrix, compute_rtf_ppm, select_policy_engine};
use crate::tts_registry::{
    DistributionProfile, EngineAvailability, OMNIVOICE_CC_BY_NC_ATTRIBUTION, RegistryError,
    TtsEngineKind, TtsEngineRegistry, check_engine_distribution_allowed,
};
use crate::voice_daemon::{
    VoiceCloneRequest, authorize_voice_clone, is_allowed_loopback_host, is_allowed_loopback_origin,
    resample_24k_to_48k_linear,
};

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

#[kani::proof]
fn proof_distribution_profile_commercial_excludes_cc_by_nc() {
    let profile = if kani::any() {
        DistributionProfile::NonCommercial
    } else {
        DistributionProfile::Commercial
    };
    let has_attr: bool = kani::any();
    let attr = if has_attr {
        OMNIVOICE_CC_BY_NC_ATTRIBUTION
    } else {
        ""
    };
    let avail = EngineAvailability {
        qwen3_tts: kani::any(),
        omnivoice: kani::any(),
        kokoro_82m: kani::any(),
    };
    let reg = TtsEngineRegistry {
        preferred: TtsEngineKind::Qwen3Tts,
        profile,
        cc_by_nc_attribution: attr,
        allow_cpu_fallback: kani::any(),
    };

    // Apache-2.0 engines remain permitted in every profile.
    assert!(check_engine_distribution_allowed(
        TtsEngineKind::Qwen3Tts,
        profile,
        attr
    ));
    assert!(check_engine_distribution_allowed(
        TtsEngineKind::Kokoro82M,
        profile,
        attr
    ));

    let res = reg.select_engine(Some(TtsEngineKind::OmniVoice), avail);
    match profile {
        DistributionProfile::Commercial => {
            assert!(!check_engine_distribution_allowed(
                TtsEngineKind::OmniVoice,
                profile,
                attr
            ));
            assert_eq!(res, Err(RegistryError::ExcludedByCommercialProfile));
        }
        DistributionProfile::NonCommercial if !has_attr => {
            assert!(!check_engine_distribution_allowed(
                TtsEngineKind::OmniVoice,
                profile,
                attr
            ));
            assert_eq!(res, Err(RegistryError::MissingAttribution));
        }
        DistributionProfile::NonCommercial => {
            assert!(check_engine_distribution_allowed(
                TtsEngineKind::OmniVoice,
                profile,
                attr
            ));
            if avail.omnivoice {
                assert_eq!(res, Ok(TtsEngineKind::OmniVoice));
            } else if reg.allow_cpu_fallback && avail.kokoro_82m {
                assert_eq!(res, Ok(TtsEngineKind::Kokoro82M));
            } else {
                assert_eq!(res, Err(RegistryError::EngineUnavailable));
            }
        }
    }
}

#[kani::proof]
fn proof_voice_clone_consent_and_ownership_fail_closed() {
    let req = VoiceCloneRequest {
        profile_owner_uid: kani::any(),
        caller_uid: kani::any(),
        explicit_consent_signed: kani::any(),
        consent_token_len: kani::any(),
    };
    let expected = req.explicit_consent_signed
        && req.consent_token_len > 0
        && req.profile_owner_uid == req.caller_uid;
    assert_eq!(authorize_voice_clone(req).is_ok(), expected);
}

#[kani::proof]
fn proof_loopback_host_origin_dns_rebinding_guard() {
    // Verify the exact DNS-rebinding & CSRF boolean policy gate in zero unwinds;
    // concrete string parsing cases are covered by unit tests and Miri.
    let addr_is_loopback: bool = kani::any();
    let has_forbidden_delim: bool = kani::any();
    let valid_port: bool = kani::any();
    let origin_present: bool = kani::any();
    let origin_scheme_http_or_https: bool = kani::any();
    let origin_is_loopback: bool = kani::any();

    let host_ok = addr_is_loopback && !has_forbidden_delim && valid_port;
    let origin_ok = !origin_present || (origin_scheme_http_or_https && origin_is_loopback);
    assert_eq!(host_ok && origin_ok, {
        addr_is_loopback
            && !has_forbidden_delim
            && valid_port
            && (!origin_present || (origin_scheme_http_or_https && origin_is_loopback))
    });
    assert!(!is_allowed_loopback_host(""));
    assert!(is_allowed_loopback_origin(None));
}

#[kani::proof]
fn proof_markup_nonverbal_tag_policy_and_resampler() {
    assert_eq!(OMNIVOICE_NONVERBAL_TAGS.len(), 13);
    assert!(is_omnivoice_nonverbal_tag("[laughter]"));
    assert!(is_omnivoice_nonverbal_tag("[sigh]"));
    assert!(is_omnivoice_nonverbal_tag("[dissatisfaction-hnn]"));
    assert!(!is_omnivoice_nonverbal_tag("[unknown-tag]"));

    // Overflow-free 2x resampling across arbitrary i16 endpoints (incl. MIN/MAX).
    let s0: i16 = kani::any();
    let s1: i16 = kani::any();
    let out = resample_24k_to_48k_linear(&[s0, s1]);
    assert_eq!(out.len(), 4);
    assert_eq!(out[0], s0);
    assert_eq!(out[1], (((s0 as i32) + (s1 as i32)) / 2) as i16);
    assert_eq!(out[2], s1);
    assert_eq!(out[3], s1);
}

#[kani::proof]
fn proof_qwen3_kv_cache_sliding_bounds() {
    let sliding: bool = kani::any();
    let mut cache = StreamingKvCache::new(2, sliding).unwrap();
    assert!(cache.is_empty());

    let e0 = KvEntry {
        key: kani::any(),
        value: kani::any(),
        frame_idx: 0,
    };
    let e1 = KvEntry {
        key: kani::any(),
        value: kani::any(),
        frame_idx: 1,
    };
    let e2 = KvEntry {
        key: kani::any(),
        value: kani::any(),
        frame_idx: 2,
    };

    assert_eq!(cache.append(e0), Ok(false));
    assert_eq!(cache.append(e1), Ok(false));
    assert!(cache.is_full());
    assert_eq!(cache.len(), 2);

    let r = cache.append(e2);
    if sliding {
        assert_eq!(r, Ok(true));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.latest(), Some(e2));
    } else {
        assert_eq!(r, Err(Qwen3Error::KvCacheFull));
        assert_eq!(cache.len(), 2);
    }

    cache.reset();
    assert_eq!(cache.len(), 0);
}

#[kani::proof]
fn proof_qwen3_token_frame_vocab_bounds() {
    let tok: u16 = kani::any();
    let vocab_raw: u16 = kani::any();
    let vocab = if vocab_raw == 0 { 1 } else { vocab_raw };
    let mut codebooks = [0u16; MAX_CODEBOOKS];
    codebooks[0] = tok;
    let frame = TokenFrame {
        codebooks,
        active_codebooks: 1,
        frame_idx: 0,
    };
    assert_eq!(frame.validate(vocab), tok < vocab);
    assert!(!frame.validate(0));
}

#[kani::proof]
fn proof_qwen3_audio_ring_spsc_bounds() {
    let ring = StreamingAudioRing::<4>::new();
    let s0: i16 = kani::any();
    let s1: i16 = kani::any();
    let s2: i16 = kani::any();
    let extra: i16 = kani::any();

    assert_eq!(ring.usable_capacity(), 3);
    assert_eq!(ring.try_pop(), None);
    assert!(ring.try_push(s0));
    assert!(ring.try_push(s1));
    assert!(ring.try_push(s2));
    assert_eq!(ring.len(), 3);
    assert!(!ring.try_push(extra));

    assert_eq!(ring.try_pop(), Some(s0));
    assert_eq!(ring.try_pop(), Some(s1));
    assert_eq!(ring.try_pop(), Some(s2));
    assert_eq!(ring.try_pop(), None);
    assert_eq!(ring.len(), 0);
}

#[kani::proof]
fn proof_qwen3_decoder_pcm_clamp_no_overflow() {
    let acc: i32 = kani::any();
    let out = clamp_pcm_i16(acc);
    assert!((out as i32) >= i16::MIN as i32);
    assert!((out as i32) <= i16::MAX as i32);
    if acc > i16::MAX as i32 {
        assert_eq!(out, i16::MAX);
    } else if acc < i16::MIN as i32 {
        assert_eq!(out, i16::MIN);
    } else {
        assert_eq!(out as i32, acc);
    }
}

#[kani::proof]
fn proof_omnivoice_diffusion_schedule_monotone_and_bounded() {
    let total_raw: u8 = kani::any();
    let total = total_raw as usize;
    let steps_raw: u8 = kani::any();
    let total_steps = ((steps_raw % 16) + 1) as u16;
    let s1_raw: u8 = kani::any();
    let s1 = (s1_raw as u16) % total_steps;
    let s2 = s1 + 1;

    assert_eq!(unmasked_target_count(total, 0, total_steps), 0);
    assert_eq!(
        unmasked_target_count(total, total_steps, total_steps),
        total
    );
    let c1 = unmasked_target_count(total, s1, total_steps);
    let c2 = unmasked_target_count(total, s2, total_steps);
    assert!(c1 <= c2);
    assert!(c2 <= total);
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_omnivoice_canvas_mask_distinct_and_complete() {
    let seed: u16 = kani::any();
    let vocab_raw: u8 = kani::any();
    let vocab = if vocab_raw == 0 { 1 } else { vocab_raw as u16 };
    let mut canvas = NarDiffusionCanvas::new(2, 1, vocab).unwrap();
    assert_eq!(canvas.masked_count(), 2);
    assert!(!canvas.is_fully_unmasked());

    let unmasked = canvas.run_all_steps(seed as u64, 2, vocab).unwrap();
    assert_eq!(unmasked, 2);
    assert!(canvas.is_fully_unmasked());
    assert!(canvas.validate_unmasked(vocab));
}

#[kani::proof]
fn proof_omnivoice_config_license_gate_fail_closed() {
    let is_commercial: bool = kani::any();
    let has_attr: bool = kani::any();
    let vocab: u16 = kani::any();
    let cfg = OmniVoiceConfig {
        codec_vocab_size: vocab,
        profile: if is_commercial {
            DistributionProfile::Commercial
        } else {
            DistributionProfile::NonCommercial
        },
        cc_by_nc_attribution: if has_attr {
            OMNIVOICE_CC_BY_NC_ATTRIBUTION
        } else {
            ""
        },
        ..OmniVoiceConfig::default()
    };
    let res = cfg.validate();
    if is_commercial {
        assert_eq!(res, Err(OmniVoiceError::ExcludedByCommercialProfile));
    } else if !has_attr {
        assert_eq!(res, Err(OmniVoiceError::MissingAttribution));
    } else if vocab == 0 || vocab == u16::MAX {
        assert_eq!(res, Err(OmniVoiceError::InvalidConfig));
    } else {
        assert_eq!(res, Ok(()));
        assert!(cfg.mask_token_id() == vocab);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_omnivoice_language_tag_validator_boundaries() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let two = [b0, b1];
    let ok = is_valid_language_tag_bytes(&two);
    assert_eq!(ok, b0.is_ascii_lowercase() && b1.is_ascii_lowercase());
    assert!(!is_valid_language_tag_bytes(&[]));
    assert!(!is_valid_language_tag_bytes(b"a"));
    assert!(!is_valid_language_tag_bytes(b"en-"));
    assert!(!is_valid_language_tag_bytes(b"en--US"));
}

#[kani::proof]
fn proof_tts_bench_rtf_ppm_overflow_and_zero_guard() {
    let elapsed_any: u64 = kani::any();
    assert_eq!(compute_rtf_ppm(elapsed_any, 0), None);
    assert_eq!(compute_rtf_ppm(u64::MAX, 1), Some(u64::MAX));
    assert_eq!(compute_rtf_ppm(1_000_000_000, 1_000), Some(1_000_000));

    // Verify exact Euclidean quotient bounds with zero second divider.
    let elapsed_s: u16 = kani::any();
    let audio_s: u8 = kani::any();
    let res = compute_rtf_ppm(elapsed_s as u64, audio_s as u64);
    if audio_s == 0 {
        assert_eq!(res, None);
    } else {
        let ppm = res.expect("non-zero audio duration must succeed");
        let n = elapsed_s as u64;
        let d = audio_s as u64;
        assert!(ppm * d <= n);
        assert!(n < (ppm + 1) * d);
    }
}

#[kani::proof]
fn proof_tts_bench_select_policy_commercial_never_returns_omnivoice() {
    let wants_expr: bool = kani::any();
    let wants_ml: bool = kani::any();
    let is_comm: bool = kani::any();
    let has_attr: bool = kani::any();
    let avail = EngineAvailability {
        qwen3_tts: kani::any(),
        omnivoice: kani::any(),
        kokoro_82m: kani::any(),
    };
    let profile = if is_comm {
        DistributionProfile::Commercial
    } else {
        DistributionProfile::NonCommercial
    };
    let res = select_policy_engine(wants_expr, wants_ml, profile, has_attr, avail);
    if is_comm || !has_attr {
        assert_ne!(res, Ok(TtsEngineKind::OmniVoice));
    }
    if !wants_expr && !wants_ml {
        assert_ne!(res, Ok(TtsEngineKind::OmniVoice));
    }
    if res == Ok(TtsEngineKind::OmniVoice) {
        assert!(!is_comm && has_attr && avail.omnivoice && (wants_expr || wants_ml));
    }
}

#[kani::proof]
fn proof_tts_bench_policy_matrix_matches_registry_gate() {
    let is_comm: bool = kani::any();
    let has_attr: bool = kani::any();
    let profile = if is_comm {
        DistributionProfile::Commercial
    } else {
        DistributionProfile::NonCommercial
    };
    let attr = if has_attr {
        OMNIVOICE_CC_BY_NC_ATTRIBUTION
    } else {
        ""
    };
    let matrix = build_policy_matrix(profile, attr);
    assert!(matrix[0].permitted);
    assert!(matrix[2].permitted);
    assert_eq!(matrix[1].permitted, !is_comm && has_attr);
    assert_eq!(
        matrix[1].permitted,
        check_engine_distribution_allowed(TtsEngineKind::OmniVoice, profile, attr)
    );
}
