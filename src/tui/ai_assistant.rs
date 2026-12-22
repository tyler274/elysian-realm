//! Offline AI assistant overlay state for `elysian-realm install tui`.
//!
//! Connects [`crate::elysian_ai`] (`Qwen4` chat + `Qwen3-TTS` speech cues +
//! `rmcp`-compatible offline JSON-RPC server) to the 6-step LiveUSB installer
//! wizard without network, Ollama, C/C++ dependencies, or real model weights.

use crate::elysian_ai::{
    BackendError, DeterministicCpuBackend, InferenceBackend, InferenceBackendKind,
    handle_ai_mcp_request,
};
use crate::json;
use crate::live_ai::OptionIndex;
use crate::tui::state::WizardStep;

/// Maximum UTF-8 bytes accepted in the assistant query input buffer.
pub const MAX_AI_QUERY_BYTES: usize = 256;
/// Maximum mock-weight VRAM reservation accepted in offline CI mode (512 MiB).
pub const MAX_MOCK_VRAM_BYTES: u64 = 512 * 1024 * 1024;
/// Default deterministic mock-weight manifest identifier.
pub const DEFAULT_MOCK_WEIGHTS_ID: &str = "qwen4-4b-int4+qwen3-tts-mock-v1";

/// Minimum character width guaranteed for the offline AI overlay panel.
pub const MIN_PANEL_WIDTH: usize = 16;

/// Pure-safe panel width floor applied when formatting overlay lines.
#[must_use]
pub const fn panel_width_floor(requested: usize) -> usize {
    if requested < MIN_PANEL_WIDTH {
        MIN_PANEL_WIDTH
    } else {
        requested
    }
}

/// Pure-safe byte cap bound enforced by [`clamp_query`].
#[must_use]
pub const fn query_byte_cap(len: usize) -> usize {
    if len > MAX_AI_QUERY_BYTES {
        MAX_AI_QUERY_BYTES
    } else {
        len
    }
}

/// Pure-safe validation for offline query buffer bounds.
#[must_use]
pub fn clamp_query(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = sanitized.trim();
    if trimmed.len() <= MAX_AI_QUERY_BYTES {
        return trimmed.to_string();
    }
    let mut end = query_byte_cap(trimmed.len());
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Pure-safe check that a mock-weight manifest fits inside the offline CPU budget.
#[must_use]
pub const fn mock_weights_fit(vram_bytes: u64, manifest_non_empty: bool) -> bool {
    manifest_non_empty && vram_bytes > 0 && vram_bytes <= MAX_MOCK_VRAM_BYTES
}

/// Pure-safe check returning whether TTS WAV bytes should be emitted.
#[must_use]
pub const fn should_synthesize_tts(tts_enabled: bool, text_non_empty: bool) -> bool {
    tts_enabled && text_non_empty
}

/// Interactive overlay state wiring `elysian_ai` into `elysian-realm install tui`.
#[derive(Debug, Clone)]
pub struct AiAssistantState {
    backend: DeterministicCpuBackend,
    index: OptionIndex,
    /// Whether the assistant panel is currently visible.
    pub visible: bool,
    /// Whether Qwen3-TTS WAV speech cues are synthesized for replies/steps.
    pub tts_enabled: bool,
    /// Whether deterministic mock weights are loaded.
    pub mock_weights_loaded: bool,
    /// Active mock-weight manifest identifier.
    pub weights_id: String,
    /// Backend that handled the last inference request.
    pub last_backend: InferenceBackendKind,
    /// Last sanitized query sent to `rmcp` offline server.
    pub last_query: String,
    /// Last assistant response text.
    pub last_reply: String,
    /// Last generated Qwen3-TTS WAV byte count (`0` when TTS disabled).
    pub last_wav_bytes: usize,
    /// Number of completed turns in this overlay session.
    pub turns: usize,
}

impl Default for AiAssistantState {
    fn default() -> Self {
        Self::new()
    }
}

impl AiAssistantState {
    /// Creates a hidden offline assistant pre-populated with the built-in option index.
    #[must_use]
    pub fn new() -> Self {
        Self {
            backend: DeterministicCpuBackend::new(0xE1_15_1A),
            index: OptionIndex::builtin_elysian(),
            visible: false,
            tts_enabled: true,
            mock_weights_loaded: false,
            weights_id: String::new(),
            last_backend: InferenceBackendKind::DeterministicCpu,
            last_query: String::new(),
            last_reply: "Press ? or ask an offline NixOS/Elysian question.".into(),
            last_wav_bytes: 0,
            turns: 0,
        }
    }

    /// Toggles panel visibility.
    pub fn toggle_visible(&mut self) {
        self.visible = !self.visible;
    }

    /// Loads deterministic mock weights (no network or disk weights required).
    pub fn load_mock_weights(
        &mut self,
        manifest_id: &str,
        vram_bytes: u64,
    ) -> Result<(), BackendError> {
        let clean = clamp_query(manifest_id);
        if !mock_weights_fit(vram_bytes, !clean.is_empty()) {
            return Err(BackendError::OutOfMemory);
        }
        self.mock_weights_loaded = true;
        self.weights_id = clean;
        self.last_backend = self.backend.kind();
        Ok(())
    }

    /// Runs an offline `rmcp` `ai_chat` call grounded in the built-in option index
    /// and current installer [`WizardStep`], plus optional `ai_tts_cue` synthesis.
    pub fn ask_offline(&mut self, step: WizardStep, query: &str) -> Result<String, BackendError> {
        if !self.mock_weights_loaded {
            return Err(BackendError::Unavailable);
        }
        let clean = clamp_query(query);
        let prompt = if clean.is_empty() {
            step.short_title().to_string()
        } else {
            clean.clone()
        };
        let req = json::Value::obj([
            ("jsonrpc", json::Value::str("2.0")),
            ("id", json::Value::Int((self.turns + 1) as i64)),
            ("method", json::Value::str("tools/call")),
            (
                "params",
                json::Value::obj([
                    ("name", json::Value::str("ai_chat")),
                    (
                        "arguments",
                        json::Value::obj([("prompt", json::Value::str(&prompt))]),
                    ),
                ]),
            ),
        ]);
        let resp = handle_ai_mcp_request(&mut self.backend, &self.index, &req.to_compact_string());
        let reply = resp
            .as_object()
            .and_then(|o| o.get("result"))
            .and_then(json::Value::as_object)
            .and_then(|r| r.get("text"))
            .and_then(json::Value::as_str)
            .ok_or(BackendError::ContextOverflow)?
            .to_string();

        self.last_query = prompt;
        self.last_reply = reply.clone();
        self.last_backend = self.backend.kind();
        self.turns = self.turns.saturating_add(1);
        self.last_wav_bytes = if should_synthesize_tts(self.tts_enabled, !reply.is_empty()) {
            self.synthesize_cue_bytes(&reply)
        } else {
            0
        };
        Ok(reply)
    }

    /// Synthesizes a spoken step cue through offline `rmcp` `ai_tts_cue`.
    pub fn announce_step(&mut self, step: WizardStep) -> usize {
        if !self.mock_weights_loaded {
            self.last_wav_bytes = 0;
            return 0;
        }
        let cue = format!("Step {}: {}", step.number(), step.title());
        let bytes = if should_synthesize_tts(self.tts_enabled, !cue.is_empty()) {
            self.synthesize_cue_bytes(&cue)
        } else {
            0
        };
        self.last_wav_bytes = bytes;
        bytes
    }

    /// Queries an exact NixOS/Elysian option through the offline `rmcp` bridge.
    #[must_use]
    pub fn query_option(&mut self, option_name: &str) -> Option<String> {
        let req = json::Value::obj([
            ("jsonrpc", json::Value::str("2.0")),
            ("id", json::Value::Int(1)),
            ("method", json::Value::str("tools/call")),
            (
                "params",
                json::Value::obj([
                    ("name", json::Value::str("get_option")),
                    (
                        "arguments",
                        json::Value::obj([("name", json::Value::str(option_name))]),
                    ),
                ]),
            ),
        ]);
        let resp = handle_ai_mcp_request(&mut self.backend, &self.index, &req.to_compact_string());
        let obj = resp.as_object()?.get("result")?.as_object()?;
        let def = obj.get("default")?.as_str()?;
        Some(format!("{option_name}={def}"))
    }

    /// Renders compact, control-free, width-bounded overlay lines for `ratatui`.
    #[must_use]
    pub fn format_panel_lines(&self, max_width: usize) -> Vec<String> {
        let width = panel_width_floor(max_width);
        let status = if self.mock_weights_loaded {
            format!(
                "weights={} backend={:?} tts={} wav={}B turns={}",
                self.weights_id,
                self.last_backend,
                if self.tts_enabled { "on" } else { "off" },
                self.last_wav_bytes,
                self.turns
            )
        } else {
            "weights=unloaded (load mock weights for offline mode)".into()
        };
        let raw_lines = [
            status,
            format!("q: {}", self.last_query),
            format!("a: {}", self.last_reply),
        ];
        raw_lines
            .into_iter()
            .map(|line| truncate_clean(&line, width))
            .collect()
    }

    fn synthesize_cue_bytes(&mut self, text: &str) -> usize {
        let req = json::Value::obj([
            ("jsonrpc", json::Value::str("2.0")),
            ("id", json::Value::Int(2)),
            ("method", json::Value::str("tools/call")),
            (
                "params",
                json::Value::obj([
                    ("name", json::Value::str("ai_tts_cue")),
                    (
                        "arguments",
                        json::Value::obj([("text", json::Value::str(text))]),
                    ),
                ]),
            ),
        ]);
        let resp = handle_ai_mcp_request(&mut self.backend, &self.index, &req.to_compact_string());
        resp.as_object()
            .and_then(|o| o.get("result"))
            .and_then(json::Value::as_object)
            .and_then(|r| r.get("wavBytes"))
            .and_then(json::Value::as_i64)
            .unwrap_or(0)
            .max(0) as usize
    }
}

fn truncate_clean(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in input.chars().take(max_chars) {
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_ai_mock_weights_rejects_oversize_vram() {
        let vram: u64 = kani::any();
        let non_empty: bool = kani::any();
        let ok = mock_weights_fit(vram, non_empty);
        assert_eq!(ok, non_empty && vram > 0 && vram <= MAX_MOCK_VRAM_BYTES);
    }

    #[kani::proof]
    fn kani_ai_tts_cue_respects_toggle() {
        let tts: bool = kani::any();
        let has_text: bool = kani::any();
        assert_eq!(should_synthesize_tts(tts, has_text), tts && has_text);
    }

    #[kani::proof]
    fn kani_ai_panel_lines_respect_width_floor() {
        let requested: usize = kani::any();
        assert!(panel_width_floor(requested) >= MIN_PANEL_WIDTH);
    }

    #[kani::proof]
    fn kani_ai_query_byte_cap_bounded() {
        let len: usize = kani::any();
        let capped = query_byte_cap(len);
        assert!(capped <= MAX_AI_QUERY_BYTES);
        assert!(capped <= len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::state::WizardState;
    use crate::tui::ui;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn mock_weights_rmcp_chat_tts_and_tui_overlay_e2e() {
        let mut ai = AiAssistantState::new();
        assert_eq!(
            ai.ask_offline(WizardStep::Bootloader, "usePhiLia093"),
            Err(BackendError::Unavailable)
        );
        assert_eq!(
            ai.load_mock_weights(DEFAULT_MOCK_WEIGHTS_ID, MAX_MOCK_VRAM_BYTES + 1),
            Err(BackendError::OutOfMemory)
        );
        ai.load_mock_weights(DEFAULT_MOCK_WEIGHTS_ID, 256 * 1024 * 1024)
            .unwrap();
        ai.toggle_visible();
        let reply = ai
            .ask_offline(WizardStep::Bootloader, "usePhiLia093")
            .unwrap();
        assert!(reply.contains("elysian.boot.usePhiLia093"));
        assert!(ai.last_wav_bytes > 44);
        assert_eq!(
            ai.query_option("elysian.boot.usePhiLia093").as_deref(),
            Some("elysian.boot.usePhiLia093=false")
        );
        assert_eq!(
            ai.query_option("cyrene.boot.useSprout").as_deref(),
            Some("cyrene.boot.useSprout=false")
        );
        let cue_bytes = ai.announce_step(WizardStep::Review);
        assert!(cue_bytes > 44);

        // Render full wizard + AI overlay via deterministic TestBackend.
        let state = WizardState {
            step: WizardStep::Bootloader,
            ..Default::default()
        };
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| ui::render_with_ai(f, &state, Some(&ai)))
            .unwrap();
        let buf = terminal.backend().buffer();
        let screen: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(screen.contains("Offline AI Assistant"));
        assert!(screen.contains("usePhiLia093"));
        assert!(!screen.chars().any(char::is_control));

        // Disabling TTS zeroes wav output cleanly.
        ai.tts_enabled = false;
        assert_eq!(ai.announce_step(WizardStep::Review), 0);
        let lines = ai.format_panel_lines(24);
        assert!(lines.iter().all(|l| l.chars().count() <= 24));
    }
}
