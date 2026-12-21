//! Qwen4 chat session model with bounded context and offline MCP option lookup.

use crate::elysian_ai::backend::{
    BackendError, InferenceBackend, InferenceBackendKind, QuantFormat,
};
use crate::live_ai::OptionIndex;

/// Default Qwen4 offline LiveUSB chat model identifier.
pub const DEFAULT_QWEN4_MODEL_ID: &str = "qwen4-4b-instruct-int4";
/// Maximum messages retained in one chat session.
pub const MAX_CHAT_MESSAGES: usize = 32;

/// Role of a single turn in a [`ChatSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatRole {
    /// System policy prompt.
    System,
    /// User message.
    User,
    /// Assistant response.
    Assistant,
    /// Offline MCP tool output.
    Tool,
}

/// One message stored inside a [`ChatSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    /// Speaker role.
    pub role: ChatRole,
    /// Sanitized UTF-8 content.
    pub content: String,
}

/// Configuration for a Qwen4 chat session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qwen4Config {
    /// Model identifier.
    pub model_id: String,
    /// Maximum context window tokens.
    pub max_context_tokens: usize,
    /// Maximum tokens generated per turn.
    pub max_new_tokens: usize,
    /// Weight quantization format.
    pub quant: QuantFormat,
    /// Memory budget enforced against the active backend.
    pub vram_budget_bytes: u64,
}

impl Default for Qwen4Config {
    fn default() -> Self {
        Self {
            model_id: DEFAULT_QWEN4_MODEL_ID.to_string(),
            max_context_tokens: 4096,
            max_new_tokens: 256,
            quant: QuantFormat::Int4,
            vram_budget_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Output produced by [`ChatSession::respond`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatResponse {
    /// Backend that served this turn.
    pub backend_used: InferenceBackendKind,
    /// Assistant message text.
    pub text: String,
    /// Number of tokens accounted for this turn.
    pub tokens_generated: usize,
    /// Number of offline MCP option hits injected.
    pub tool_hits: usize,
}

/// Checks whether appending `extra_tokens` stays within `max_context_tokens`.
#[must_use]
pub const fn fits_context_budget(
    used_tokens: usize,
    extra_tokens: usize,
    max_context_tokens: usize,
) -> bool {
    match used_tokens.checked_add(extra_tokens) {
        Some(total) => total <= max_context_tokens,
        None => false,
    }
}

/// Bounded Qwen4 conversation state wired to the offline NixOS option index.
#[derive(Debug, Clone)]
pub struct ChatSession {
    /// Active model configuration.
    pub config: Qwen4Config,
    messages: Vec<ChatMessage>,
    used_tokens: usize,
}

impl ChatSession {
    /// Creates an empty session using `config`.
    #[must_use]
    pub const fn new(config: Qwen4Config) -> Self {
        Self {
            config,
            messages: Vec::new(),
            used_tokens: 0,
        }
    }

    /// Number of stored turns.
    #[must_use]
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Returns `true` when no messages are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Current approximate token usage.
    #[must_use]
    pub const fn used_tokens(&self) -> usize {
        self.used_tokens
    }

    /// Appends a message after enforcing message count and context token caps.
    pub fn push_message(&mut self, role: ChatRole, content: &str) -> Result<(), BackendError> {
        if self.messages.len() >= MAX_CHAT_MESSAGES {
            return Err(BackendError::ContextOverflow);
        }
        let approx_tokens = content.split_whitespace().count().max(1);
        if !fits_context_budget(
            self.used_tokens,
            approx_tokens,
            self.config.max_context_tokens,
        ) {
            return Err(BackendError::ContextOverflow);
        }
        self.used_tokens += approx_tokens;
        self.messages.push(ChatMessage {
            role,
            content: content.to_string(),
        });
        Ok(())
    }

    /// Generates an assistant reply grounded in the offline [`OptionIndex`].
    pub fn respond<B: InferenceBackend>(
        &mut self,
        backend: &mut B,
        index: &OptionIndex,
    ) -> Result<ChatResponse, BackendError> {
        let last_user = self
            .messages
            .iter()
            .rev()
            .find(|m| m.role == ChatRole::User)
            .map(|m| m.content.as_str())
            .unwrap_or("");
        let hits = index.search(last_user, 3);
        let (mut text, tokens) = backend.generate_tokens(
            last_user,
            self.config.max_new_tokens,
            self.config.vram_budget_bytes,
        )?;
        if !hits.is_empty() {
            text.push_str(" Matching options:");
            for entry in &hits {
                text.push(' ');
                text.push_str(&entry.name);
                text.push('=');
                text.push_str(&entry.default_value);
                text.push(';');
            }
        }
        self.push_message(ChatRole::Assistant, &text)?;
        Ok(ChatResponse {
            backend_used: backend.kind(),
            text,
            tokens_generated: tokens,
            tool_hits: hits.len(),
        })
    }
}
