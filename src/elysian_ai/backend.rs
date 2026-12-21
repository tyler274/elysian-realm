//! Inference backend abstraction covering `wgpu`/Vulkan, `cuda-oxide`, and a
//! deterministic offline CPU/mock backend.

/// Available inference backend classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferenceBackendKind {
    /// Cross-vendor `wgpu` / Vulkan compute backend (AMD/Intel/NVIDIA/Apple).
    WgpuVulkan,
    /// Pure-Rust `cuda-oxide` backend for NVIDIA GPUs.
    CudaOxide,
    /// Deterministic offline CPU/mock backend used for CI and fallback.
    DeterministicCpu,
}

/// Supported tensor quantization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantFormat {
    /// 32-bit IEEE float (4 bytes/elem).
    Fp32,
    /// 16-bit IEEE float (2 bytes/elem).
    Fp16,
    /// 16-bit bfloat (2 bytes/elem).
    Bf16,
    /// 8-bit integer (1 byte/elem).
    Int8,
    /// 4-bit packed integer (2 elems/byte, rounded up).
    Int4,
}

impl QuantFormat {
    /// Computes the packed byte size for `elems` elements without overflow.
    #[must_use]
    pub const fn bytes_for(self, elems: usize) -> Option<usize> {
        match self {
            Self::Fp32 => elems.checked_mul(4),
            Self::Fp16 | Self::Bf16 => elems.checked_mul(2),
            Self::Int8 => Some(elems),
            Self::Int4 => match elems.checked_add(1) {
                Some(n) => Some(n / 2),
                None => None,
            },
        }
    }
}

/// Checked 2D tensor descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TensorShape {
    /// Number of rows.
    pub rows: usize,
    /// Number of columns.
    pub cols: usize,
    /// Element storage format.
    pub quant: QuantFormat,
}

impl TensorShape {
    /// Validates non-zero dimensions and overflow-free byte sizing.
    pub const fn new(rows: usize, cols: usize, quant: QuantFormat) -> Result<Self, BackendError> {
        if rows == 0 || cols == 0 {
            return Err(BackendError::InvalidTensor);
        }
        let Some(elems) = rows.checked_mul(cols) else {
            return Err(BackendError::InvalidTensor);
        };
        if quant.bytes_for(elems).is_none() {
            return Err(BackendError::InvalidTensor);
        }
        Ok(Self { rows, cols, quant })
    }

    /// Packed byte size of this tensor.
    #[must_use]
    pub const fn byte_size(self) -> Option<usize> {
        let Some(elems) = self.rows.checked_mul(self.cols) else {
            return None;
        };
        self.quant.bytes_for(elems)
    }
}

/// Hardware capability summary advertised by an [`InferenceBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeCaps {
    /// Maximum usable device memory in bytes.
    pub max_vram_bytes: u64,
    /// Native FP16 shader/compute support.
    pub supports_fp16: bool,
    /// Native BF16 support.
    pub supports_bf16: bool,
    /// Native INT4 dequantization support.
    pub supports_int4: bool,
    /// Cooperative matrix (`VK_KHR_cooperative_matrix` / Tensor Core) support.
    pub supports_coop_matrix: bool,
}

/// Errors produced by inference backend operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    /// Backend runtime, driver, or hardware device is absent.
    Unavailable,
    /// Requested allocation exceeds device memory budget.
    OutOfMemory,
    /// Zero or overflowing tensor shape.
    InvalidTensor,
    /// Quantization format is unsupported by this backend.
    UnsupportedQuant,
    /// Prompt or generated token count exceeded context limit.
    ContextOverflow,
}

/// Common trait implemented by GPU and deterministic CPU backends.
pub trait InferenceBackend {
    /// Backend kind identifier.
    fn kind(&self) -> InferenceBackendKind;
    /// Reported capability metadata.
    fn caps(&self) -> ComputeCaps;
    /// Returns `true` when the backend is usable right now.
    fn is_available(&self) -> bool;
    /// Generates a deterministic text continuation capped at `max_new_tokens`.
    fn generate_tokens(
        &mut self,
        prompt: &str,
        max_new_tokens: usize,
        vram_budget_bytes: u64,
    ) -> Result<(String, usize), BackendError>;
    /// Synthesizes bounded mono PCM-16 samples at `sample_rate_hz`.
    fn synthesize_pcm(
        &mut self,
        text: &str,
        sample_rate_hz: u32,
        max_samples: usize,
    ) -> Result<Vec<i16>, BackendError>;
}

/// Selects the best available backend with deterministic fallback to CPU.
#[must_use]
pub const fn select_backend(
    preferred: InferenceBackendKind,
    wgpu_available: bool,
    cuda_available: bool,
) -> InferenceBackendKind {
    match preferred {
        InferenceBackendKind::WgpuVulkan if wgpu_available => InferenceBackendKind::WgpuVulkan,
        InferenceBackendKind::CudaOxide if cuda_available => InferenceBackendKind::CudaOxide,
        _ if wgpu_available => InferenceBackendKind::WgpuVulkan,
        _ if cuda_available => InferenceBackendKind::CudaOxide,
        _ => InferenceBackendKind::DeterministicCpu,
    }
}

/// `wgpu` / Vulkan compute backend descriptor (gracefully unavailable when no
/// Vulkan ICD/adapter is present in offline CI).
#[derive(Debug, Clone, Copy)]
pub struct WgpuVulkanBackend {
    available: bool,
    caps: ComputeCaps,
}

impl WgpuVulkanBackend {
    /// Creates an unavailable placeholder when no Vulkan adapter is detected.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            available: false,
            caps: ComputeCaps {
                max_vram_bytes: 0,
                supports_fp16: false,
                supports_bf16: false,
                supports_int4: false,
                supports_coop_matrix: false,
            },
        }
    }
}

impl InferenceBackend for WgpuVulkanBackend {
    fn kind(&self) -> InferenceBackendKind {
        InferenceBackendKind::WgpuVulkan
    }

    fn caps(&self) -> ComputeCaps {
        self.caps
    }

    fn is_available(&self) -> bool {
        self.available
    }

    fn generate_tokens(
        &mut self,
        _prompt: &str,
        _max_new_tokens: usize,
        _vram_budget_bytes: u64,
    ) -> Result<(String, usize), BackendError> {
        Err(BackendError::Unavailable)
    }

    fn synthesize_pcm(
        &mut self,
        _text: &str,
        _sample_rate_hz: u32,
        _max_samples: usize,
    ) -> Result<Vec<i16>, BackendError> {
        Err(BackendError::Unavailable)
    }
}

/// Pure-Rust `cuda-oxide` backend descriptor (gracefully unavailable when no
/// NVIDIA compute device/driver is active).
#[derive(Debug, Clone, Copy)]
pub struct CudaOxideBackend {
    available: bool,
    caps: ComputeCaps,
}

impl CudaOxideBackend {
    /// Creates an unavailable placeholder when no CUDA device is active.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            available: false,
            caps: ComputeCaps {
                max_vram_bytes: 0,
                supports_fp16: false,
                supports_bf16: false,
                supports_int4: false,
                supports_coop_matrix: false,
            },
        }
    }
}

impl InferenceBackend for CudaOxideBackend {
    fn kind(&self) -> InferenceBackendKind {
        InferenceBackendKind::CudaOxide
    }

    fn caps(&self) -> ComputeCaps {
        self.caps
    }

    fn is_available(&self) -> bool {
        self.available
    }

    fn generate_tokens(
        &mut self,
        _prompt: &str,
        _max_new_tokens: usize,
        _vram_budget_bytes: u64,
    ) -> Result<(String, usize), BackendError> {
        Err(BackendError::Unavailable)
    }

    fn synthesize_pcm(
        &mut self,
        _text: &str,
        _sample_rate_hz: u32,
        _max_samples: usize,
    ) -> Result<Vec<i16>, BackendError> {
        Err(BackendError::Unavailable)
    }
}

/// Deterministic pure-Rust CPU backend for offline CI and fallback operation.
#[derive(Debug, Clone, Copy)]
pub struct DeterministicCpuBackend {
    seed: u64,
    caps: ComputeCaps,
}

impl DeterministicCpuBackend {
    /// Creates a deterministic CPU backend with `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            seed,
            caps: ComputeCaps {
                max_vram_bytes: 512 * 1024 * 1024,
                supports_fp16: true,
                supports_bf16: false,
                supports_int4: true,
                supports_coop_matrix: false,
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64 deterministic step (zero unsafe, zero external crates).
        self.seed = self.seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl InferenceBackend for DeterministicCpuBackend {
    fn kind(&self) -> InferenceBackendKind {
        InferenceBackendKind::DeterministicCpu
    }

    fn caps(&self) -> ComputeCaps {
        self.caps
    }

    fn is_available(&self) -> bool {
        true
    }

    fn generate_tokens(
        &mut self,
        prompt: &str,
        max_new_tokens: usize,
        vram_budget_bytes: u64,
    ) -> Result<(String, usize), BackendError> {
        if vram_budget_bytes > self.caps.max_vram_bytes {
            return Err(BackendError::OutOfMemory);
        }
        if max_new_tokens == 0 {
            return Err(BackendError::ContextOverflow);
        }
        let words: Vec<&str> = prompt.split_whitespace().take(max_new_tokens).collect();
        let count = words.len().max(1).min(max_new_tokens);
        let sig = self.next_u64() & 0xFFFF;
        let out =
            format!("[elysian-ai:cpu:{sig:04x}] Offline assistant processed {count} token(s).");
        Ok((out, count))
    }

    fn synthesize_pcm(
        &mut self,
        text: &str,
        sample_rate_hz: u32,
        max_samples: usize,
    ) -> Result<Vec<i16>, BackendError> {
        let _ = sample_rate_hz;
        let char_count = text.chars().count();
        let target = char_count.saturating_mul(64).min(max_samples).max(16);
        let mut samples = Vec::with_capacity(target);
        // Simple deterministic triangle wave so Miri/CI stay fast with no libm calls.
        let period: usize = 64;
        for i in 0..target {
            let phase = i % period;
            let val = if phase < period / 2 {
                (phase as i32 * 512) - 8192
            } else {
                ((period - phase) as i32 * 512) - 8192
            };
            samples.push(val.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
        }
        Ok(samples)
    }
}
