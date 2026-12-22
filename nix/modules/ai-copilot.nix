# Pure-Rust offline AI LiveUSB co-pilot module (DAB-721).
# Opt-in (`enable = false` by default) so existing systems are unaffected.
# Pairs with `crates/elysian-ai-copilot`: Qwen4 CPU/Vulkan backend selection,
# Qwen3-TTS local PipeWire streaming adapter, Wayland Layer-Shell + AT-SPI2
# accessibility bridge, and fail-closed tool-execution policy gating.
{ config, lib, ... }:
let
  cfg = config.elysian.aiCopilot;
in
{
  options.elysian.aiCopilot = {
    enable = lib.mkEnableOption "pure-Rust offline AI LiveUSB co-pilot";

    backend = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "vulkan"
        "cpu"
      ];
      default = "auto";
      description = "Inference backend selection: auto (Vulkan via elysian-cuda-vk with CPU fallback), vulkan, or cpu.";
    };

    weightsPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional local filesystem path containing quantized offline Qwen4 weights. Never fetched over the network.";
    };

    tts = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable local Qwen3-TTS PCM streaming into the PipeWire sink interface.";
      };

      sampleRate = lib.mkOption {
        type = lib.types.enum [
          16000
          22050
          24000
          48000
        ];
        default = 24000;
        description = "PCM output sample rate in Hz for the Qwen3-TTS adapter.";
      };
    };

    accessibility = {
      atSpi = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable the bounded AT-SPI2 screen-reader event bridge.";
      };

      highContrast = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable high-contrast (>= 7:1 WCAG AAA target) command palette styling.";
      };

      scaleFactor = lib.mkOption {
        type = lib.types.int;
        default = 100;
        description = "UI scale factor percentage for the Wayland Layer-Shell surface (100 to 300).";
      };
    };

    palette = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable the keyboard-first Wayland Layer-Shell command palette overlay.";
      };

      voiceToggle = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Allow toggling local Qwen3-TTS voice output from the command palette.";
      };
    };

    policy = {
      requireExplicitConfirmation = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require explicit single-shot user confirmation (request id, plan digest, and exact phrase) before mutating tools execute.";
      };

      allowedTools = lib.mkOption {
        type = lib.types.listOf (
          lib.types.enum [
            "mcp-nixos"
            "elysian-rebuild"
            "elysian-zfs-rollback"
          ]
        );
        default = [
          "mcp-nixos"
          "elysian-rebuild"
          "elysian-zfs-rollback"
        ];
        description = "Allowlist of local tool targets recognized by the confirmation-gated policy engine.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.policy.requireExplicitConfirmation;
        message = "elysian.aiCopilot.policy.requireExplicitConfirmation must remain true so mutating tools cannot execute unconfirmed.";
      }
      {
        assertion = cfg.accessibility.scaleFactor >= 100 && cfg.accessibility.scaleFactor <= 300;
        message = "elysian.aiCopilot.accessibility.scaleFactor must be between 100 and 300.";
      }
      {
        assertion = cfg.weightsPath == null || lib.hasPrefix "/" cfg.weightsPath;
        message = "elysian.aiCopilot.weightsPath must be null or an absolute local path.";
      }
    ];

    environment.variables = {
      ELYSIAN_COPILOT_OFFLINE = "1";
      ELYSIAN_COPILOT_BACKEND = cfg.backend;
      ELYSIAN_COPILOT_TTS_ENABLE = if cfg.tts.enable then "1" else "0";
      ELYSIAN_COPILOT_TTS_SAMPLE_RATE = toString cfg.tts.sampleRate;
      ELYSIAN_COPILOT_ATSPI = if cfg.accessibility.atSpi then "1" else "0";
      ELYSIAN_COPILOT_HIGH_CONTRAST = if cfg.accessibility.highContrast then "1" else "0";
      ELYSIAN_COPILOT_SCALE_PCT = toString cfg.accessibility.scaleFactor;
      ELYSIAN_COPILOT_PALETTE = if cfg.palette.enable then "1" else "0";
      ELYSIAN_COPILOT_VOICE_TOGGLE = if cfg.palette.voiceToggle then "1" else "0";
      ELYSIAN_COPILOT_REQUIRE_CONFIRM = "1";
      ELYSIAN_COPILOT_ALLOWED_TOOLS = lib.concatStringsSep "," cfg.policy.allowedTools;
    }
    // lib.optionalAttrs (cfg.weightsPath != null) {
      ELYSIAN_COPILOT_WEIGHTS_PATH = cfg.weightsPath;
    };
  };
}
