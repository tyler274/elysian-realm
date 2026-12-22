# Opt-in NixOS module for hardware-accelerated web video playback (YouTube
# AV1/VP9/H.264/H.265), Widevine CDM browser integration (strictly gated on
# `allowUnfree`; zero proprietary CDM blobs committed), least-privilege CDM
# sandbox policy compatible with `app-sandboxing.nix`, and HDCP diagnostics.
# Defaults to `enable = false`.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.media.drmHdcp;
  allowUnfree = pkgs.config.allowUnfree or false;
  enableWidevineEffective = cfg.enableWidevine && allowUnfree;

  sandboxPolicy = builtins.toJSON {
    schema = "elysian-media-drm-sandbox/v1";
    cdm_dir_mode = "ro";
    allow_dri_render = true;
    allow_pipewire = true;
    allow_wayland = true;
    deny_paths = [
      "~/.ssh"
      "/etc/shadow"
      "/var/lib/sbctl"
      "/etc/nixos"
    ];
    widevine_unfree_allowed = allowUnfree;
    widevine_enabled = enableWidevineEffective;
  };
in
{
  options.elysian.media.drmHdcp = {
    enable = lib.mkEnableOption "hardware-accelerated media playback, Widevine CDM gating, and HDCP diagnostics";

    gpuBackend = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "mesa"
        "nvidia"
      ];
      default = "auto";
      description = "Preferred hardware decode VA-API / Vulkan Video backend.";
    };

    enableWidevine = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable browser Widevine CDM support when nixpkgs allowUnfree is true. Never bundles proprietary blobs in-tree.";
    };

    enableHdcpDiagnostics = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Install DRM/HDCP connector inspection utilities (libdrm, libva-utils, vulkan-tools).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.enableWidevine || allowUnfree;
        message = "elysian.media.drmHdcp.enableWidevine requires nixpkgs.config.allowUnfree = true; proprietary CDM blobs are never vendored.";
      }
    ];

    # PipeWire A/V sync baseline.
    services.pipewire = {
      enable = lib.mkDefault true;
      alsa.enable = lib.mkDefault true;
      pulse.enable = lib.mkDefault true;
    };

    # Hardware video decode stack: VA-API, Vulkan Video, ffmpeg-full, GStreamer.
    hardware.graphics = {
      enable = lib.mkDefault true;
      extraPackages =
        with pkgs;
        [
          mesa
        ]
        ++ lib.optionals (cfg.gpuBackend == "nvidia" || cfg.gpuBackend == "auto") [
          nvidia-vaapi-driver
        ];
    };

    environment.sessionVariables = lib.mkMerge [
      {
        ELYSIAN_MEDIA_DRM_SANDBOX_POLICY = "/etc/elysian/media-drm-sandbox.json";
      }
      (lib.mkIf (cfg.gpuBackend == "nvidia") {
        NVD_BACKEND = "direct";
        LIBVA_DRIVER_NAME = "nvidia";
        MOZ_DISABLE_RDD_SANDBOX = "1";
      })
    ];

    environment.systemPackages =
      with pkgs;
      [
        ffmpeg-full
        gst_all_1.gst-plugins-good
        gst_all_1.gst-plugins-bad
        gst_all_1.gst-libav
      ]
      ++ lib.optionals cfg.enableHdcpDiagnostics [
        libdrm
        libva-utils
        vulkan-tools
      ]
      ++ lib.optionals enableWidevineEffective [
        chromium
        firefox
      ];

    # Least-privilege CDM sandbox policy consumed alongside app-sandboxing.nix.
    environment.etc."elysian/media-drm-sandbox.json".text = sandboxPolicy;
  };
}
