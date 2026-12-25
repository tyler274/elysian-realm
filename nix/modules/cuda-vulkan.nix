# Declarative CUDA-to-Vulkan/SPIR-V translation layer module (`DAB-704`).
# Opt-in (`enable = false` by default) so existing systems are unaffected.
# Allows running CUDA applications on any Vulkan 1.1+ GPU (RADV, ANV, Turnip,
# NVIDIA) or CPU-only Mesa Lavapipe without requiring proprietary NVIDIA userspace.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.elysian.cudaVulkan;
  wrapperScript = pkgs.writeShellApplication {
    name = "elysian-cuda-vk-run";
    runtimeInputs = [
      pkgs.coreutils
    ];
    text = ''
      set -euo pipefail
      if [[ $# -lt 1 ]]; then
        echo "usage: elysian-cuda-vk-run <program> [args...]" >&2
        exit 2
      fi
      mode="${cfg.mode}"
      export ELYSIAN_CUDA_VK_MODE="$mode"
      ${lib.optionalString (cfg.deviceSelector != null) ''
        export ELYSIAN_CUDA_VK_DEVICE="${cfg.deviceSelector}"
      ''}
      ${lib.optionalString (cfg.package != null) ''
        export LD_LIBRARY_PATH="${cfg.package}/lib:${pkgs.vulkan-loader}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
      ''}
      ${lib.optionalString cfg.lavapipeFallback ''
        if [[ -z "''${VK_ICD_FILENAMES:-}" && -z "''${VK_DRIVER_FILES:-}" ]]; then
          if [[ "$mode" == "vulkan" ]] && [[ ! -e /dev/dri/renderD128 ]]; then
            export VK_ICD_FILENAMES="${pkgs.mesa}/share/vulkan/icd.d/lvp_icd.x86_64.json"
          fi
        fi
      ''}
      exec "$@"
    '';
  };
in
{
  options.elysian.cudaVulkan = {
    enable = lib.mkEnableOption "vendor-agnostic pure-Rust CUDA-to-Vulkan/SPIR-V runtime";

    mode = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "vulkan"
        "nvidia"
      ];
      default = "auto";
      description = "Runtime dispatch mode: auto (Vulkan fallback when no NVIDIA GPU), vulkan (force Vulkan/SPIR-V), or nvidia (pass through to native libcuda).";
    };

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing libcuda.so.1, libcudart.so.12, libcublas.so.12, libcublasLt.so.12, libnvrtc.so.12, and libnvidia-ml.so.1 from elysian-cuda-vk.";
    };

    deviceSelector = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional substring or ordinal passed via ELYSIAN_CUDA_VK_DEVICE to select a Vulkan physical device.";
    };

    lavapipeFallback = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Automatically point VK_ICD_FILENAMES at Mesa Lavapipe when no /dev/dri/renderD128 GPU node is present.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.mode == "nvidia" || cfg.package != null;
        message = "elysian.cudaVulkan.package must be set when mode is \"auto\" or \"vulkan\".";
      }
    ];

    environment.systemPackages = [
      wrapperScript
      pkgs.vulkan-loader
    ]
    ++ lib.optional cfg.lavapipeFallback pkgs.mesa;

    environment.sessionVariables = {
      ELYSIAN_CUDA_VK_MODE = cfg.mode;
    }
    // lib.optionalAttrs (cfg.deviceSelector != null) {
      ELYSIAN_CUDA_VK_DEVICE = cfg.deviceSelector;
    };
  };
}
