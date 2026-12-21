# Offline LiveUSB AI assistant NixOS module (Qwen4 + Qwen3-TTS + rmcp-offline).
# Zero Ollama, zero network calls, zero C/C++ inference runtime dependencies.
{ config, lib, ... }:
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
        type = lib.types.enum [ 16000 22050 24000 48000 ];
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
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.qwen4.maxContextTokens >= 64 && cfg.qwen4.maxContextTokens <= 32768;
        message = "services.elysianLiveIsoAi.qwen4.maxContextTokens must be between 64 and 32768.";
      }
      {
        assertion = cfg.installGuard.requireSerialAndWwn;
        message = "services.elysianLiveIsoAi.installGuard.requireSerialAndWwn must remain true for LiveUSB safety.";
      }
    ];

    environment.variables = {
      ELYSIAN_AI_OFFLINE = "1";
      ELYSIAN_AI_MODEL_ID = cfg.qwen4.modelId;
      ELYSIAN_AI_MOCK_WEIGHTS = if cfg.qwen4.mockWeights then "1" else "0";
      ELYSIAN_AI_TTS_SAMPLE_RATE = toString cfg.qwen3Tts.sampleRateHz;
    };
  };
}
