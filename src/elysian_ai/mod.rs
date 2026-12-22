//! Pure-Rust `elysian-ai` inference runtime abstraction for offline NixOS
//! LiveUSB assistance (Qwen4 chat + Qwen3-TTS + `rmcp`-compatible bridge).
//!
//! Provides a unified backend contract covering `wgpu`/Vulkan, `cuda-oxide`,
//! and a deterministic CPU/mock backend for offline CI without network,
//! Ollama, or C/C++ dependencies.

pub mod backend;
pub mod qwen3_tts;
pub mod qwen4_chat;
pub mod rmcp_bridge;

#[cfg(kani)]
mod kani_proofs;

pub use backend::{
    BackendError, ComputeCaps, CudaOxideBackend, DeterministicCpuBackend, InferenceBackend,
    InferenceBackendKind, QuantFormat, TensorShape, WgpuVulkanBackend, select_backend,
};
pub use qwen3_tts::{
    AudioFrame, DEFAULT_TTS_SAMPLE_RATE_HZ, MAX_TTS_DURATION_MS, MAX_TTS_TEXT_BYTES,
    Qwen3TtsConfig, TtsError, encode_wav_pcm16_le, synthesize_speech, try_encode_wav_pcm16_le,
};
pub use qwen4_chat::{
    ChatMessage, ChatResponse, ChatRole, ChatSession, DEFAULT_QWEN4_MODEL_ID, Qwen4Config,
};
pub use rmcp_bridge::{AI_MCP_SERVER_NAME, handle_ai_mcp_request};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_ai::OptionIndex;

    #[test]
    fn backend_fallback_and_tensor_bounds() {
        let mut vulkan = WgpuVulkanBackend::unavailable();
        let mut cuda = CudaOxideBackend::unavailable();
        assert_eq!(
            select_backend(InferenceBackendKind::WgpuVulkan, false, false),
            InferenceBackendKind::DeterministicCpu
        );
        assert_eq!(
            select_backend(InferenceBackendKind::WgpuVulkan, false, true),
            InferenceBackendKind::CudaOxide
        );
        assert_eq!(
            select_backend(InferenceBackendKind::CudaOxide, true, false),
            InferenceBackendKind::WgpuVulkan
        );
        let cpu = DeterministicCpuBackend::new(42);
        assert!(!vulkan.is_available());
        assert!(!cuda.is_available());
        assert!(cpu.is_available());
        assert_eq!(
            vulkan.generate_tokens("hi", 4, 1024),
            Err(BackendError::Unavailable)
        );
        assert_eq!(
            cuda.generate_tokens("hi", 4, 1024),
            Err(BackendError::Unavailable)
        );
        let shape = TensorShape::new(4, 1024, QuantFormat::Int4).unwrap();
        assert_eq!(shape.byte_size(), Some(2048));
        assert!(TensorShape::new(usize::MAX, 4, QuantFormat::Fp32).is_err());
    }

    #[test]
    fn qwen4_chat_and_rmcp_bridge_offline() {
        let idx = OptionIndex::builtin_elysian();
        let mut cpu = DeterministicCpuBackend::new(7);
        let cfg = Qwen4Config::default();
        let mut session = ChatSession::new(cfg);
        session
            .push_message(ChatRole::User, "usePhiLia093")
            .expect("message fits");
        let resp = session.respond(&mut cpu, &idx).expect("chat responds");
        assert_eq!(resp.backend_used, InferenceBackendKind::DeterministicCpu);
        assert!(resp.text.contains("elysian.boot.usePhiLia093"));
        assert!(resp.tokens_generated > 0);

        let list = handle_ai_mcp_request(
            &mut cpu,
            &idx,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .to_compact_string();
        assert!(list.contains("ai_chat"));
        assert!(list.contains("ai_tts_cue"));
        assert!(list.contains("ai_backend_status"));
        assert!(list.contains("search_options"));

        let call = handle_ai_mcp_request(
            &mut cpu,
            &idx,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ai_chat","arguments":{"prompt":"usePhiLia093"}}}"#,
        )
        .to_compact_string();
        assert!(call.contains("elysian.boot.usePhiLia093"));

        let delegated = handle_ai_mcp_request(
            &mut cpu,
            &idx,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_option","arguments":{"name":"elysian.boot.usePhiLia093"}}}"#,
        )
        .to_compact_string();
        assert!(delegated.contains("false"));
    }

    #[test]
    fn qwen3_tts_pcm_and_wav_encoding() {
        let mut cpu = DeterministicCpuBackend::new(99);
        let cfg = Qwen3TtsConfig::default();
        let frame = synthesize_speech(&mut cpu, &cfg, "Step 1: confirm disk serial").unwrap();
        assert_eq!(frame.sample_rate_hz, DEFAULT_TTS_SAMPLE_RATE_HZ);
        assert_eq!(frame.channels, 1);
        assert!(!frame.samples.is_empty());
        let wav = encode_wav_pcm16_le(&frame);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");
        assert_eq!(wav.len(), 44 + frame.samples.len() * 2);
        assert_eq!(
            synthesize_speech(&mut cpu, &cfg, "   "),
            Err(TtsError::EmptyText)
        );
    }
}
