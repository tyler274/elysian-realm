//! Qwen4 local inference backend abstraction (CPU + `elysian-cuda-vk` Vulkan).

/// Requested inference execution backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferenceBackendKind {
    /// Portable host CPU inference backend.
    Cpu,
    /// Vendor-agnostic Vulkan backend via `elysian-cuda-vk`.
    VulkanCudaVk,
}

/// Host capability and offline weight snapshot used for backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendAvailability {
    /// Whether `elysian-cuda-vk` / Vulkan compute is available.
    pub has_vulkan_cuda_vk: bool,
    /// Whether CPU execution is available (always true on supported hosts).
    pub has_cpu: bool,
    /// Available local offline model weight bytes.
    pub weight_bytes_available: u64,
    /// Minimum required model weight bytes for the configured quantization.
    pub min_weight_bytes: u64,
}

/// Errors produced by local Qwen4 backend selection or inference execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferenceError {
    /// Local offline model weights are absent or smaller than required.
    MissingWeights,
    /// No eligible execution backend is available on the host.
    NoBackendAvailable,
    /// Prompt was empty or exceeded the configured byte cap.
    InvalidPrompt,
    /// Requested maximum token count was zero or exceeded the cap.
    InvalidMaxTokens,
}

/// Model configuration for a local Qwen4 session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qwen4Config {
    /// Preferred backend (`VulkanCudaVk` falls back to `Cpu` if absent).
    pub preferred_backend: InferenceBackendKind,
    /// Maximum accepted UTF-8 prompt bytes.
    pub max_prompt_bytes: usize,
    /// Maximum generated tokens per request.
    pub max_output_tokens: u32,
}

impl Default for Qwen4Config {
    fn default() -> Self {
        Self {
            preferred_backend: InferenceBackendKind::VulkanCudaVk,
            max_prompt_bytes: 16 * 1024,
            max_output_tokens: 512,
        }
    }
}

/// Single prompt request submitted to a local inference backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceRequest {
    /// UTF-8 prompt content.
    pub prompt: String,
    /// Maximum tokens requested for this call.
    pub max_tokens: u32,
}

/// Structured output returned by a local inference backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceResponse {
    /// Backend that produced this output.
    pub backend: InferenceBackendKind,
    /// Generated UTF-8 text.
    pub text: String,
    /// Number of tokens emitted.
    pub tokens_generated: u32,
}

/// Pure-safe backend selection rule requiring offline weights before dispatch.
pub const fn select_backend(
    preferred: InferenceBackendKind,
    avail: BackendAvailability,
) -> Result<InferenceBackendKind, InferenceError> {
    if avail.weight_bytes_available < avail.min_weight_bytes {
        return Err(InferenceError::MissingWeights);
    }
    match preferred {
        InferenceBackendKind::VulkanCudaVk => {
            if avail.has_vulkan_cuda_vk {
                Ok(InferenceBackendKind::VulkanCudaVk)
            } else if avail.has_cpu {
                Ok(InferenceBackendKind::Cpu)
            } else {
                Err(InferenceError::NoBackendAvailable)
            }
        }
        InferenceBackendKind::Cpu => {
            if avail.has_cpu {
                Ok(InferenceBackendKind::Cpu)
            } else if avail.has_vulkan_cuda_vk {
                Ok(InferenceBackendKind::VulkanCudaVk)
            } else {
                Err(InferenceError::NoBackendAvailable)
            }
        }
    }
}

/// Local Qwen4 inference engine trait.
pub trait InferenceEngine {
    /// Active execution backend.
    fn backend(&self) -> InferenceBackendKind;
    /// Run a single bounded completion request.
    fn complete(&self, req: &InferenceRequest) -> Result<InferenceResponse, InferenceError>;
}

/// Deterministic offline fixture engine for CI (requires zero multi-GB weights).
#[derive(Debug, Clone)]
pub struct DeterministicFixtureEngine {
    backend: InferenceBackendKind,
    config: Qwen4Config,
}

impl DeterministicFixtureEngine {
    /// Construct a fixture engine validated against `avail`.
    pub fn new(config: Qwen4Config, avail: BackendAvailability) -> Result<Self, InferenceError> {
        let backend = select_backend(config.preferred_backend, avail)?;
        Ok(Self { backend, config })
    }
}

impl InferenceEngine for DeterministicFixtureEngine {
    fn backend(&self) -> InferenceBackendKind {
        self.backend
    }

    fn complete(&self, req: &InferenceRequest) -> Result<InferenceResponse, InferenceError> {
        let trimmed = req.prompt.trim();
        if trimmed.is_empty() || req.prompt.len() > self.config.max_prompt_bytes {
            return Err(InferenceError::InvalidPrompt);
        }
        if req.max_tokens == 0 || req.max_tokens > self.config.max_output_tokens {
            return Err(InferenceError::InvalidMaxTokens);
        }
        let lower = trimmed.to_ascii_lowercase();
        let text = if lower.contains("rollback") {
            "Plan: inspect ZFS snapshots via mcp-nixos before requesting elysian-zfs-rollback."
                .to_owned()
        } else if lower.contains("rebuild") {
            "Plan: validate NixOS configuration before requesting confirmed elysian-rebuild."
                .to_owned()
        } else {
            "Offline Qwen4 fixture ready: read-only inspection via mcp-nixos available.".to_owned()
        };
        let tokens_generated = req.max_tokens.min(16);
        Ok(InferenceResponse {
            backend: self.backend,
            text,
            tokens_generated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_selection_and_fixture_engine() {
        let no_weights = BackendAvailability {
            has_vulkan_cuda_vk: true,
            has_cpu: true,
            weight_bytes_available: 0,
            min_weight_bytes: 1024,
        };
        assert_eq!(
            select_backend(InferenceBackendKind::VulkanCudaVk, no_weights),
            Err(InferenceError::MissingWeights)
        );

        let cpu_only = BackendAvailability {
            has_vulkan_cuda_vk: false,
            has_cpu: true,
            weight_bytes_available: 2048,
            min_weight_bytes: 1024,
        };
        let engine = DeterministicFixtureEngine::new(Qwen4Config::default(), cpu_only).unwrap();
        assert_eq!(engine.backend(), InferenceBackendKind::Cpu);

        let resp = engine
            .complete(&InferenceRequest {
                prompt: "How do I rollback rpool?".to_owned(),
                max_tokens: 64,
            })
            .unwrap();
        assert!(resp.text.contains("elysian-zfs-rollback"));
        assert_eq!(resp.backend, InferenceBackendKind::Cpu);
        assert_eq!(
            engine.complete(&InferenceRequest {
                prompt: "   ".to_owned(),
                max_tokens: 8,
            }),
            Err(InferenceError::InvalidPrompt)
        );
    }
}
