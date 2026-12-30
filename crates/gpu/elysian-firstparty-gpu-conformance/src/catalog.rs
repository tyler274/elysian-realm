//! First-party GPU workload catalog for `elysian-cuda-vk`.

/// Bytes in one GiB (`1 << 30`).
pub const GIB: u64 = 1024 * 1024 * 1024;

/// Total number of canonical first-party GPU workloads in the harness.
pub const WORKLOAD_COUNT: usize = 9;

/// First-party application owning a GPU workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppId {
    /// `voicebox-rs` speech synthesis and transcription suite.
    VoiceboxRs,
    /// `calibre-rs` audiobook director and cross-LLM judge panel.
    CalibreRs,
    /// `elysian-studio` GPU kernel and tile compiler suite.
    ElysianStudio,
    /// `elysian-llm-router` local-first inference dispatch router.
    ElysianLlmRouter,
}

impl AppId {
    /// Canonical lowercase application identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VoiceboxRs => "voicebox-rs",
            Self::CalibreRs => "calibre-rs",
            Self::ElysianStudio => "elysian-studio",
            Self::ElysianLlmRouter => "elysian-llm-router",
        }
    }
}

/// Licensing class governing model weights and kernels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseClass {
    /// Permissive license allowed in both commercial and non-commercial modes.
    Permissive,
    /// `CC-BY-NC-4.0` non-commercial license requiring attribution (e.g., OmniVoice).
    CcByNc40,
}

impl LicenseClass {
    /// Canonical SPDX-like label emitted in JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permissive => "permissive",
            Self::CcByNc40 => "CC-BY-NC-4.0",
        }
    }
}

/// Canonical first-party GPU workload identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstPartyWorkload {
    /// `voicebox-rs` OmniVoice TTS (`CC-BY-NC-4.0` gated).
    VoiceboxOmniVoice,
    /// `voicebox-rs` Qwen3-TTS synthesis.
    VoiceboxQwen3Tts,
    /// `voicebox-rs` Kokoro fast TTS.
    VoiceboxKokoro,
    /// `voicebox-rs` Whisper STT verification.
    VoiceboxWhisper,
    /// `calibre-rs` Qwen4-35B-A3B narration director.
    CalibreQwen4Director,
    /// `calibre-rs` cross-LLM judge panel evaluation.
    CalibreCrossLlmJudge,
    /// `elysian-studio` `cuda-oxide` kernel pipeline.
    StudioCudaOxide,
    /// `elysian-studio` `cutile-rs` tiled matmul kernel.
    StudioCutileRs,
    /// `elysian-llm-router` inference dispatch & hot-swap path.
    LlmRouterDispatch,
}

impl FirstPartyWorkload {
    /// Ordered canonical list of all 9 first-party GPU workloads.
    pub const ALL: [Self; WORKLOAD_COUNT] = [
        Self::VoiceboxOmniVoice,
        Self::VoiceboxQwen3Tts,
        Self::VoiceboxKokoro,
        Self::VoiceboxWhisper,
        Self::CalibreQwen4Director,
        Self::CalibreCrossLlmJudge,
        Self::StudioCudaOxide,
        Self::StudioCutileRs,
        Self::LlmRouterDispatch,
    ];

    /// Stable canonical workload identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::VoiceboxOmniVoice => "voicebox-omnivoice",
            Self::VoiceboxQwen3Tts => "voicebox-qwen3-tts",
            Self::VoiceboxKokoro => "voicebox-kokoro",
            Self::VoiceboxWhisper => "voicebox-whisper",
            Self::CalibreQwen4Director => "calibre-qwen4-35b-a3b-director",
            Self::CalibreCrossLlmJudge => "calibre-cross-llm-judge",
            Self::StudioCudaOxide => "elysian-studio-cuda-oxide",
            Self::StudioCutileRs => "elysian-studio-cutile-rs",
            Self::LlmRouterDispatch => "elysian-llm-router-dispatch",
        }
    }

    /// Returns the static conformance specification for this workload.
    #[must_use]
    pub const fn spec(self) -> WorkloadSpec {
        match self {
            Self::VoiceboxOmniVoice => WorkloadSpec {
                workload: self,
                app: AppId::VoiceboxRs,
                license: LicenseClass::CcByNc40,
                budget_vram_bytes: 6 * GIB,
                budget_latency_ms: 850,
            },
            Self::VoiceboxQwen3Tts => WorkloadSpec {
                workload: self,
                app: AppId::VoiceboxRs,
                license: LicenseClass::Permissive,
                budget_vram_bytes: 4 * GIB,
                budget_latency_ms: 600,
            },
            Self::VoiceboxKokoro => WorkloadSpec {
                workload: self,
                app: AppId::VoiceboxRs,
                license: LicenseClass::Permissive,
                budget_vram_bytes: 2 * GIB,
                budget_latency_ms: 250,
            },
            Self::VoiceboxWhisper => WorkloadSpec {
                workload: self,
                app: AppId::VoiceboxRs,
                license: LicenseClass::Permissive,
                budget_vram_bytes: 3 * GIB,
                budget_latency_ms: 400,
            },
            Self::CalibreQwen4Director => WorkloadSpec {
                workload: self,
                app: AppId::CalibreRs,
                license: LicenseClass::Permissive,
                budget_vram_bytes: 24 * GIB,
                budget_latency_ms: 1500,
            },
            Self::CalibreCrossLlmJudge => WorkloadSpec {
                workload: self,
                app: AppId::CalibreRs,
                license: LicenseClass::Permissive,
                budget_vram_bytes: 16 * GIB,
                budget_latency_ms: 1200,
            },
            Self::StudioCudaOxide => WorkloadSpec {
                workload: self,
                app: AppId::ElysianStudio,
                license: LicenseClass::Permissive,
                budget_vram_bytes: 4 * GIB,
                budget_latency_ms: 200,
            },
            Self::StudioCutileRs => WorkloadSpec {
                workload: self,
                app: AppId::ElysianStudio,
                license: LicenseClass::Permissive,
                budget_vram_bytes: 4 * GIB,
                budget_latency_ms: 150,
            },
            Self::LlmRouterDispatch => WorkloadSpec {
                workload: self,
                app: AppId::ElysianLlmRouter,
                license: LicenseClass::Permissive,
                budget_vram_bytes: GIB,
                budget_latency_ms: 100,
            },
        }
    }
}

/// Static policy and resource budget specification for one workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadSpec {
    /// Workload identifier.
    pub workload: FirstPartyWorkload,
    /// Owning application.
    pub app: AppId,
    /// Weight/model license class.
    pub license: LicenseClass,
    /// Maximum allowed peak VRAM in bytes.
    pub budget_vram_bytes: u64,
    /// Maximum allowed latency in milliseconds.
    pub budget_latency_ms: u32,
}
