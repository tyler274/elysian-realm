# Chapter 18. Pure-Rust Offline AI LiveUSB Co-Pilot

> **Status:** `[In Progress]` (offline AI co-pilot and TTS/router crates); physical NPU/GPU inference remains `[hardware-blocked: DAB-638]`.

`crates/elysian-ai-copilot` (`DAB-721`) provides a zero-dependency,
`#![forbid(unsafe_code)]` Rust library for the offline LiveUSB AI co-pilot.
It keeps inference backend selection, local speech synthesis framing,
accessibility state, and mutating-tool authorization decoupled from network
services, proprietary runtimes, and multi-gigabyte CI fixtures.

## 18.1. Inference Backend Selection (Qwen4)

`elysian_ai_copilot::inference` defines the `InferenceEngine` trait alongside
`BackendAvailability` and `select_backend`. Selection is fail-closed with
respect to local weights:

- A backend is eligible only when `weight_bytes_available >= min_weight_bytes`.
- `VulkanCudaVk` (backed by `elysian-cuda-vk` in live deployments) is
  preferred when Vulkan is available with sufficient local weights, and falls
  back deterministically to `Cpu` when Vulkan is unavailable.
- `DeterministicFixtureEngine` implements `InferenceEngine` using a tiny
  in-memory response path so CI tests and verification harnesses never require
  external downloads or multi-gigabyte model files.

## 18.2. Local Speech Adapter (Qwen3-TTS -> PipeWire)

`elysian_ai_copilot::tts` models local streaming speech synthesis through the
`PipeWireSink` trait and `Qwen3TtsAdapter`:

- Supported sample rates are `16000`, `22050`, `24000` (default), and `48000`
  Hz (`TtsSampleRate`).
- `sanitize_utterance` strips control characters before synthesis, and
  `duration_ms_checked` computes chunk durations without integer overflow.
- `RecordingPipeWireSink` supports deterministic offline tests for streaming
  frame delivery, mute flushing, and unavailable-sink error handling.

## 18.3. Accessibility & Command Palette UX

`elysian_ai_copilot::accessibility` captures the Wayland Layer-Shell surface
configuration, a bounded 32-entry `AtSpiBridge` ring buffer for screen-reader
events (single-line sanitized so injected newlines cannot spoof events), and
`CommandPaletteState` for keyboard-first navigation:

- Toggles cover palette visibility, local voice output, and high-contrast
  styling (targeting WCAG AAA >= 7:1 contrast).
- `next_selection_index` keeps keyboard navigation bounded and panic-free for
  empty and non-empty filtered command lists.

## 18.4. Fail-Closed Tool-Execution Policy Gate

`elysian_ai_copilot::policy` enforces explicit user authorization before any
mutating local tool (`mcp-nixos`, `elysian-rebuild`, or
`elysian-zfs-rollback`) may execute:

- Arguments are checked with `validate_args` to reject C0/DEL control bytes
  and shell metacharacters (`;`, `|`, `&`, backtick, `$`).
- `ToolPolicyEngine` moves through `Idle -> PendingReview -> Confirmed ->
  Executed` (or `Denied`), binding confirmation to the exact `request_id`,
  `plan_digest`, and confirmation phrase.
- A mismatched phrase transitions to `Denied` and blocks replay. Confirmation
  is single-shot: once `Executed`, re-submitting the same request fails closed.

Five zero-`kani::assume` Kani harnesses in `src/kani_proofs.rs` verify:

1. Mutating tools never execute without full confirmation (`can_execute_mutating`).
2. Single-shot confirmation blocks replay after execution or denial.
3. Command palette selection navigation is bounded and panic-free.
4. Backend selection fails closed when local weights are insufficient.
5. TTS chunk duration arithmetic is overflow-free across sample rates.

## 18.5. NixOS Module (`nix/modules/ai-copilot.nix`)

The opt-in module `elysian.aiCopilot` defaults to `enable = false` and exposes
typed options for `backend` (`auto`, `vulkan`, `cpu`), local `weightsPath`,
`tts`, `accessibility`, `palette`, and `policy`. Module assertions guarantee
that:

- `elysian.aiCopilot.policy.requireExplicitConfirmation` remains `true`,
- `elysian.aiCopilot.accessibility.scaleFactor` lies in `[100, 300]`, and
- `elysian.aiCopilot.weightsPath` is either `null` or an absolute local path.

## 18.6. Multi-Engine TTS Registry & Local Voice Daemon (Wave 41)

`elysian-realm#113` (`DAB-757`, merged `676a07e`) extends
`crates/elysian-ai-copilot` with three pure-safe modules:

- **`markup.rs`**: deterministic text/markup normalizer before speech synthesis.
- **`tts_registry.rs`**: multi-engine registry enforcing `DistributionProfile`
  licensing gates (excluding non-commercial assets in commercial profiles) and
  explicit voice-clone consent checks.
- **`voice_daemon.rs`**: local offline daemon wire codec framing requests and
  audio responses without network access.

In Wave 41 (`41R.6`, `elysian-realm#116`), `crates/formal/elysian-milestone-audits/proofs/verus/elysian_realm_invariants.rs`
(originally `formal/verus/elysian_realm_invariants.rs`, colocated in `#550`)
adds an unbounded Verus proof (`lemma_copilot_license_and_consent_fail_closed`)
verifying fail-closed licensing and voice-consent enforcement.

## 18.7. Live Integration Scope

This crate and NixOS module establish the pure-Rust contracts, state machines,
and formal proofs. Live multi-gigabyte Qwen4 and Qwen3-TTS weight loading,
end-to-end `elysian-cuda-vk` Vulkan dispatch, PipeWire audio playback,
Wayland Layer-Shell compositor wiring, live AT-SPI2 DBus transport, and
`flake.nix` module export remain follow-up work under `DAB-721` and `DAB-757`.
