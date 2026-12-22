# Hardened NixOS gaming module supporting user-supplied skuza-oss/vodka titles (DAB-748).
# Opt-in (`enable = false` by default) so existing systems are unaffected.
# Clean-room MIT OR Apache-2.0 configuration only: ships zero GPL-3.0 code, zero
# game assets, zero saves, zero caches, and zero proprietary SDK binaries.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.elysian.gaming.vodka;

  vodkaRun = pkgs.writeShellApplication {
    name = "elysian-vodka-run";
    runtimeInputs = [
      pkgs.bubblewrap
      pkgs.coreutils
      pkgs.umu-launcher
      pkgs.zfs
    ];
    text = ''
      set -euo pipefail

      GAME_DIR=""
      SAVE_DIR=""
      MANIFEST=""
      ZFS_DATASET="${
        lib.optionalString (
          cfg.zfsSaveSnapshot.enable && cfg.zfsSaveSnapshot.dataset != null
        ) cfg.zfsSaveSnapshot.dataset
      }"
      DRY_RUN=0

      while [ $# -gt 0 ]; do
        case "$1" in
          --game-dir) GAME_DIR="$2"; shift 2 ;;
          --save-dir) SAVE_DIR="$2"; shift 2 ;;
          --manifest) MANIFEST="$2"; shift 2 ;;
          --dry-run) DRY_RUN=1; shift ;;
          --) shift; break ;;
          *) echo "elysian-vodka-run: unknown option: $1" >&2; exit 2 ;;
        esac
      done

      if [ -z "$GAME_DIR" ]; then
        GAME_DIR="${lib.optionalString (cfg.gameDir != null) cfg.gameDir}"
      fi
      if [ -z "$SAVE_DIR" ]; then
        SAVE_DIR="${lib.optionalString (cfg.saveDir != null) cfg.saveDir}"
      fi
      if [ -z "$MANIFEST" ]; then
        MANIFEST="${lib.optionalString (cfg.manifestPath != null) cfg.manifestPath}"
      fi

      if [ -z "$GAME_DIR" ] || [ ! -d "$GAME_DIR" ]; then
        echo "elysian-vodka-run: --game-dir must point to an existing directory" >&2
        exit 2
      fi
      case "$GAME_DIR" in
        /*) ;;
        *) echo "elysian-vodka-run: --game-dir must be absolute" >&2; exit 2 ;;
      esac

      # Fail-closed SHA256SUMS.txt verification before launch.
      if [ -n "$MANIFEST" ]; then
        if [ ! -f "$MANIFEST" ]; then
          echo "elysian-vodka-run: manifest missing: $MANIFEST" >&2
          exit 1
        fi
        while IFS= read -r line || [ -n "$line" ]; do
          [ -z "$line" ] && continue
          rel="$(printf '%s' "$line" | cut -c 67-)"
          case "$rel" in
            ""|/*|*..*|*\\*)
              echo "elysian-vodka-run: rejected unsafe path in manifest: $rel" >&2
              exit 1
              ;;
          esac
        done < "$MANIFEST"
        (cd "$GAME_DIR" && sha256sum -c --strict "$MANIFEST")
      fi

      # Optional ZFS save snapshot before launch.
      if [ -n "$ZFS_DATASET" ] && [ "$DRY_RUN" -eq 0 ]; then
        snap="''${ZFS_DATASET}@vodka-$(date -u +%Y%m%dT%H%M%SZ)"
        zfs snapshot "$snap"
      fi

      # Build hardened unprivileged bubblewrap command line:
      # game directory is strictly read-only; sensitive host paths are never exposed.
      bwrap_args=(
        --unshare-all
        --share-net
        --die-with-parent
        --new-session
        --proc /proc
        --dev /dev
        --tmpfs /tmp
        --tmpfs /home/vodka
        --ro-bind /nix/store /nix/store
        --ro-bind "$GAME_DIR" /game
        --chdir /game
        --setenv HOME /home/vodka
        --setenv SDL_VIDEODRIVER wayland,x11
        --setenv __GL_SHADER_DISK_CACHE_PATH "${cfg.shaderCachePath}"
      )

      if [ -n "$SAVE_DIR" ]; then
        mkdir -p "$SAVE_DIR"
        bwrap_args+=(--bind "$SAVE_DIR" /home/vodka/saves)
      fi

      if [ "$DRY_RUN" -eq 1 ]; then
        printf '%s\n' "bwrap ''${bwrap_args[*]} -- $*"
        exit 0
      fi

      if [ $# -eq 0 ]; then
        echo "elysian-vodka-run: missing executable after --" >&2
        exit 2
      fi

      exec bwrap "''${bwrap_args[@]}" -- "$@"
    '';
  };
in
{
  options.elysian.gaming.vodka = {
    enable = lib.mkEnableOption "hardened NixOS gaming stack for user-supplied skuza-oss/vodka titles";

    gpuVendor = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "nvidia"
        "amd"
      ];
      default = "auto";
      description = "GPU environment preset: auto, nvidia (NVAPI/VKD3D/shader cache), or amd (RDNA 2/3/4 guardrails).";
    };

    enableDxr = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable optional DirectX Raytracing (VKD3D dxr) environment flags.";
    };

    enableAmdGlassPrepass = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable LARP_AMD_GLASS_PREPASS=1 guardrail for AMD RDNA 2/3/4 GPUs.";
    };

    shaderCachePath = lib.mkOption {
      type = lib.types.str;
      default = "/var/cache/vodka-shaders";
      description = "Absolute directory path used for persistent Vulkan/GL shader caches.";
    };

    gameDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional default absolute path to the user-supplied game installation (mounted strictly read-only).";
    };

    saveDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional default absolute path for persistent save data outside gameDir.";
    };

    manifestPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional default path to SHA256SUMS.txt verified fail-closed before launch.";
    };

    zfsSaveSnapshot = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Take a timestamped ZFS snapshot of the configured save dataset before launch.";
      };

      dataset = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "ZFS dataset holding game saves when zfsSaveSnapshot.enable is true.";
      };
    };

    extraPackages = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      description = "Additional user-selected packages installed alongside the vodka runtime stack.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.hasPrefix "/" cfg.shaderCachePath;
        message = "elysian.gaming.vodka.shaderCachePath must be an absolute path.";
      }
      {
        assertion = cfg.gameDir == null || lib.hasPrefix "/" cfg.gameDir;
        message = "elysian.gaming.vodka.gameDir must be null or an absolute path.";
      }
      {
        assertion = cfg.saveDir == null || lib.hasPrefix "/" cfg.saveDir;
        message = "elysian.gaming.vodka.saveDir must be null or an absolute path.";
      }
      {
        assertion = cfg.gameDir == null || cfg.saveDir == null || cfg.gameDir != cfg.saveDir;
        message = "elysian.gaming.vodka.saveDir must be distinct from the read-only gameDir.";
      }
      {
        assertion = !cfg.zfsSaveSnapshot.enable || cfg.zfsSaveSnapshot.dataset != null;
        message = "elysian.gaming.vodka.zfsSaveSnapshot.dataset must be set when zfsSaveSnapshot.enable is true.";
      }
    ];

    boot.kernelModules = [
      "ntsync"
      "uinput"
    ];

    boot.kernel.sysctl."vm.max_map_count" = 2147483642;

    security.pam.loginLimits = [
      {
        domain = "*";
        type = "soft";
        item = "nofile";
        value = "524288";
      }
      {
        domain = "*";
        type = "hard";
        item = "nofile";
        value = "524288";
      }
    ];

    services.pipewire = {
      enable = true;
      extraConfig.pipewire."92-vodka-low-latency" = {
        "context.properties" = {
          "default.clock.rate" = 48000;
          "default.clock.quantum" = 256;
          "default.clock.min-quantum" = 64;
          "default.clock.max-quantum" = 1024;
        };
      };
    };

    services.udev.extraRules = ''
      # /dev/ntsync fast synchronization primitive for Wine/Proton titles
      KERNEL=="ntsync", MODE="0660", TAG+="uaccess"
      # uinput virtual controller device
      KERNEL=="uinput", MODE="0660", TAG+="uaccess"
      # PlayStation DualShock 4 / DualSense (Sony 054c) hidraw access
      KERNEL=="hidraw*", ATTRS{idVendor}=="054c", MODE="0660", TAG+="uaccess"
      # Xbox controllers (Microsoft 045e) hidraw access
      KERNEL=="hidraw*", ATTRS{idVendor}=="045e", MODE="0660", TAG+="uaccess"
    '';

    environment.variables = {
      SDL_VIDEODRIVER = "wayland,x11";
      __GL_SHADER_DISK_CACHE = "1";
      __GL_SHADER_DISK_CACHE_PATH = cfg.shaderCachePath;
      __GL_SHADER_DISK_CACHE_SKIP_CLEANUP = "1";
      VKD3D_SHADER_CACHE_PATH = cfg.shaderCachePath;
    }
    // lib.optionalAttrs (cfg.gpuVendor == "nvidia" || cfg.gpuVendor == "auto") {
      DXVK_ENABLE_NVAPI = "1";
      PROTON_ENABLE_NVAPI = "1";
      VKD3D_CONFIG = if cfg.enableDxr then "dxr,dxr11" else "no_upload_hvv";
    }
    // lib.optionalAttrs (cfg.gpuVendor == "amd" && cfg.enableAmdGlassPrepass) {
      LARP_AMD_GLASS_PREPASS = "1";
      RADV_PERFTEST = "gpl";
    };

    environment.systemPackages = [
      vodkaRun
      pkgs.bubblewrap
      pkgs.cabextract
      pkgs.coreutils
      pkgs.curl
      pkgs.gamemode
      pkgs.gtk3
      pkgs.jq
      pkgs.mangohud
      pkgs.pipewire
      pkgs.sdl3
      pkgs.umu-launcher
      pkgs.vulkan-tools
      pkgs.webkitgtk_4_1
      pkgs.xdg-utils
    ]
    ++ cfg.extraPackages;
  };
}
