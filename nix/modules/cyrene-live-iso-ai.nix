# Offline LiveUSB AI assistant NixOS module (Qwen4 + Qwen3-TTS + rmcp-offline).
# Provides pure-Rust offline option indexing, fail-closed serial/WWN installer
# guards, and optional WCAG AAA / speech / BRLTTY accessibility tooling with
# zero Ollama, zero network calls, and zero C/C++ inference runtime dependencies.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.elysianLiveIsoAi;
in
{
  options.services.elysianLiveIsoAi = {
    enable = lib.mkEnableOption "offline zero-Ollama Elysian LiveUSB AI assistant";

    offlineMcp = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable pure-Rust elysian-ai-rmcp-offline NixOS option indexer and tool bridge.";
      };
    };

    qwen4 = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable offline Qwen4 chat session integration inside elysian-realm install tui.";
      };

      modelId = lib.mkOption {
        type = lib.types.str;
        default = "qwen4-4b-instruct-int4";
        description = "Identifier for quantized offline Qwen4 model weights.";
      };

      mockWeights = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Use deterministic mock weights for offline CI and headless verification.";
      };

      maxContextTokens = lib.mkOption {
        type = lib.types.int;
        default = 4096;
        description = "Maximum context window budget enforced by ChatSession.";
      };
    };

    qwen3Tts = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable offline Qwen3-TTS speech cue synthesis (24 kHz mono PCM-16LE WAV).";
      };

      sampleRateHz = lib.mkOption {
        type = lib.types.enum [
          16000
          22050
          24000
          48000
        ];
        default = 24000;
        description = "Output PCM sample rate in Hz for Qwen3-TTS.";
      };
    };

    accessibility = {
      wcagAaa = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Activate WCAG AAA (>= 7:1) high-contrast console/TUI palette.";
      };

      speech = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable screen-reader/speech cue announcements in the LiveUSB installer.";
      };

      brltty = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable BRLTTY Braille display formatting and service support.";
      };
    };

    installGuard = {
      requireSerialAndWwn = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require exact target disk serial and WWN confirmation before destructive writes.";
      };

      allowUnsafeOverride = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Explicit opt-in required to relax installGuard.requireSerialAndWwn.";
      };
    };

    allowOllama = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Must remain false for the zero-Ollama/C++ core LiveUSB AI profile.";
    };

    usePhiLia093 = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Optional PhiLia093 staging hint (never overrides host bootloader choice).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.allowOllama;
        message = "services.elysianLiveIsoAi forbids Ollama/C++ core dependencies in the offline LiveUSB AI profile.";
      }
      {
        assertion = cfg.qwen4.maxContextTokens >= 64 && cfg.qwen4.maxContextTokens <= 32768;
        message = "services.elysianLiveIsoAi.qwen4.maxContextTokens must be between 64 and 32768.";
      }
      {
        assertion = cfg.installGuard.requireSerialAndWwn || cfg.installGuard.allowUnsafeOverride;
        message = "services.elysianLiveIsoAi.installGuard.requireSerialAndWwn must remain true unless allowUnsafeOverride = true.";
      }
    ];

    environment.variables = {
      ELYSIAN_AI_OFFLINE = "1";
      ELYSIAN_AI_MODEL_ID = cfg.qwen4.modelId;
      ELYSIAN_AI_MOCK_WEIGHTS = if cfg.qwen4.mockWeights then "1" else "0";
      ELYSIAN_AI_TTS_SAMPLE_RATE = toString cfg.qwen3Tts.sampleRateHz;
      ELYSIAN_LIVE_AI_OFFLINE_MCP = if cfg.offlineMcp.enable then "1" else "0";
      ELYSIAN_LIVE_AI_WCAG_AAA = if cfg.accessibility.wcagAaa then "1" else "0";
      ELYSIAN_LIVE_AI_SPEECH = if cfg.accessibility.speech then "1" else "0";
      ELYSIAN_LIVE_AI_BRLTTY = if cfg.accessibility.brltty then "1" else "0";
      ELYSIAN_INSTALL_REQUIRE_SERIAL_WWN = if cfg.installGuard.requireSerialAndWwn then "1" else "0";
    };

    services.brltty.enable = lib.mkIf cfg.accessibility.brltty (lib.mkDefault true);
    services.speechd.enable = lib.mkIf cfg.accessibility.speech (lib.mkDefault true);

    environment.systemPackages = lib.optionals cfg.accessibility.speech [
      pkgs.espeak-ng
    ];
  };
}
