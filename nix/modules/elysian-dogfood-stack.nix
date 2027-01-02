# Opt-in unified L1+ dogfood stack module (DAB-3678, Milestone M68.4).
# Defaults to `enable = false` so importing this module has zero side effects.
# Conditionally wires sibling Wave 34/35 modules only when present in tree so
# this module evaluates standalone prior to their merges.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.dogfoodStack;

  # Case-insensitive prefix boundary check matching sibling Elysian modules.
  hasPrefixBoundary =
    prefix: value:
    let
      lp = lib.toLower prefix;
      lv = lib.toLower value;
    in
    lv == lp || lib.hasPrefix "${lp}/" lv;

  deniedMutablePrefixes = [
    "/dev"
    "/etc"
    "/boot"
    "/proc"
    "/sys"
    "/rpool"
    "/var/lib/sbctl"
    "/tmp"
    "/var/tmp"
    "/home"
    "/root"
    "/nix/store"
  ];

  deniedBinaryPrefixes = [
    "/dev"
    "/etc"
    "/boot"
    "/proc"
    "/sys"
    "/rpool"
    "/var/lib/sbctl"
    "/tmp"
    "/var/tmp"
    "/home"
    "/root"
  ];

  hasControlChars = s: builtins.match ".*[\t\r\n].*" s != null;

  isSafeAbsPath =
    denied: value:
    value != ""
    && lib.hasPrefix "/" value
    && value != "/"
    && !(lib.hasSuffix "/" value)
    && !(lib.hasInfix "/../" value)
    && !(lib.hasSuffix "/.." value)
    && !(lib.hasInfix "/./" value)
    && !(lib.hasInfix "//" value)
    && !(hasControlChars value)
    && !(lib.any (p: hasPrefixBoundary p value) denied);

  optionalModules = lib.filter builtins.pathExists [
    ./elysian-xdg-portal.nix
    ./elysian-rust-openssl.nix
    ./elysian-rust-compression.nix
    ./elysian-rust-corelibs.nix
    ./elysian-rust-media-parsers.nix
  ];

  hasXdgPortalModule = builtins.pathExists ./elysian-xdg-portal.nix;
  hasRustOpenssl = builtins.pathExists ./elysian-rust-openssl.nix;
  hasRustCompression = builtins.pathExists ./elysian-rust-compression.nix;
  hasRustCorelibs = builtins.pathExists ./elysian-rust-corelibs.nix;
  hasRustMediaParsers = builtins.pathExists ./elysian-rust-media-parsers.nix;

  stackManifest = builtins.toJSON {
    schema = "elysian-dogfood-stack/v1";
    enableElyld = cfg.enableElyld;
    enableElymalloc = cfg.enableElymalloc;
    enablePipewire = cfg.enablePipewire;
    enableSystemd = cfg.enableSystemd;
    enableGreeter = cfg.enableGreeter;
    enableKwin = cfg.enableKwin;
    enableXdgPortal = cfg.enableXdgPortal;
    enableRustOverlays = cfg.enableRustOverlays;
    enableFirefoxOracle = cfg.enableFirefoxOracle;
    runtimeDir = cfg.runtimeDir;
    expectedDaemons = cfg.expectedDaemons;
    moduleHooksPresent = {
      xdgPortal = hasXdgPortalModule;
      rustOpenssl = hasRustOpenssl;
      rustCompression = hasRustCompression;
      rustCorelibs = hasRustCorelibs;
      rustMediaParsers = hasRustMediaParsers;
    };
    showcase = {
      enable = cfg.showcase.enable;
      youtubeUrl = cfg.showcase.youtubeUrl;
      enableNetwork = cfg.showcase.enableNetwork;
      maxWebpBytes = cfg.showcase.maxWebpBytes;
      webpOutputName = cfg.showcase.webpOutputName;
    };
  };
in
{
  imports = [
    ./elysian-pipewire-live.nix
    ./elysian-systemd.nix
    ./elysian-greeter.nix
    ./elysian-kwin.nix
  ]
  ++ optionalModules;

  options.elysian.dogfoodStack = {
    enable = lib.mkEnableOption "unified Elysian L1+ dogfood stack with mandatory ElyLD and ElyMalloc";

    enablePipewire = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable the pure-Rust PipeWire daemon module (`elysian.pipewireLive`).";
    };

    enableSystemd = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable the pure-Rust systemd stack module (`elysian.systemd`).";
    };

    enableGreeter = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable the pure-Rust greeter/DM module (`services.elysianGreeter`).";
    };

    enableKwin = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable the Vulkan Wayland compositor module (`services.elysianKwin`).";
    };

    enableXdgPortal = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Request XDG Desktop Portal wiring once `elysian-xdg-portal.nix` is present.";
    };

    enableRustOverlays = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Request Wave 34 Rust library overlays once their modules are present.";
    };

    enableElyld = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Mandatory ElyLD linker enforcement for the dogfood stack.";
    };

    elyldPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional verified absolute path to the ElyLD linker binary.";
    };

    enableElymalloc = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Mandatory ElyMalloc runtime allocator provider for the dogfood stack.";
    };

    enableFirefoxOracle = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable Firefox Golden Oracle runtime toggle and Wayland env wiring.";
    };

    firefoxPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing Firefox when `enableFirefoxOracle` is true.";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-dogfood";
      description = "Mutable runtime directory for dogfood verification state.";
    };

    expectedDaemons = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "elysian-pipewire"
        "elysian-pipewire-pulse"
        "elysian-journald"
        "elysian-logind"
        "elysian-udevd"
        "elysian-dm"
        "elysian-kwin"
      ];
      description = "Daemon process names expected live in `/proc` during dogfood verification.";
    };

    showcase = {
      enable = lib.mkEnableOption "5-scene Boot-to-YouTube showcase capture metadata (DAB-3764)";

      youtubeUrl = lib.mkOption {
        type = lib.types.str;
        default = "https://www.youtube.com/watch?v=RUe2BDz6RO4";
        description = "Target HTTPS YouTube URL for Scene 5 Firefox playback.";
      };

      enableNetwork = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether the showcase capture VM enables user-mode virtio-net for YouTube playback.";
      };

      maxWebpBytes = lib.mkOption {
        type = lib.types.int;
        default = 8388608;
        description = "Strict byte ceiling (< 8 MiB) for the encoded 24-bit animated WebP showcase asset.";
      };

      webpOutputName = lib.mkOption {
        type = lib.types.str;
        default = "elysian-boot-to-youtube.webp";
        description = "Output filename for the animated WebP asset.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.enableElyld;
        message = "elysian.dogfoodStack requires enableElyld = true (GNU ld.bfd/ld.lld fallback is disallowed).";
      }
      {
        assertion = cfg.enableElymalloc;
        message = "elysian.dogfoodStack requires enableElymalloc = true (environment.memoryAllocator.provider = \"elymalloc\").";
      }
      {
        assertion = isSafeAbsPath deniedMutablePrefixes cfg.runtimeDir;
        message = "elysian.dogfoodStack.runtimeDir (${cfg.runtimeDir}) must be a safe mutable absolute path outside denied prefixes.";
      }
      {
        assertion = cfg.elyldPath == null || isSafeAbsPath deniedBinaryPrefixes cfg.elyldPath;
        message = "elysian.dogfoodStack.elyldPath must be null or a safe absolute path outside denied prefixes.";
      }
      {
        assertion = !cfg.enableFirefoxOracle || cfg.firefoxPackage != null;
        message = "elysian.dogfoodStack.firefoxPackage must be set when enableFirefoxOracle is true.";
      }
      {
        assertion = lib.all (name: builtins.match "[A-Za-z0-9._-]{1,64}" name != null) cfg.expectedDaemons;
        message = "elysian.dogfoodStack.expectedDaemons entries must match [A-Za-z0-9._-]{1,64}.";
      }
      {
        assertion =
          !cfg.showcase.enable
          || (
            lib.hasPrefix "https://" cfg.showcase.youtubeUrl
            && !(hasControlChars cfg.showcase.youtubeUrl)
            && cfg.showcase.maxWebpBytes > 0
            && cfg.showcase.maxWebpBytes <= 8388608
            && builtins.match "[A-Za-z0-9._-]+\\.webp" cfg.showcase.webpOutputName != null
          );
        message = "elysian.dogfoodStack.showcase requires an https:// youtubeUrl, maxWebpBytes in 1..8388608, and a safe *.webp output filename.";
      }
    ];

    elysian.pipewireLive.enable = lib.mkDefault cfg.enablePipewire;
    elysian.systemd.enable = lib.mkDefault cfg.enableSystemd;
    services.elysianGreeter.enable = lib.mkDefault cfg.enableGreeter;
    services.elysianKwin.enable = lib.mkDefault cfg.enableKwin;

    environment.memoryAllocator.provider = lib.mkForce "elymalloc";

    environment.systemPackages = lib.optional (
      cfg.enableFirefoxOracle && cfg.firefoxPackage != null
    ) cfg.firefoxPackage;

    environment.sessionVariables = {
      ELYSIAN_DOGFOOD_STACK = "1";
      ELYSIAN_REQUIRE_ELYLD = "1";
      ELYSIAN_REQUIRE_ELYMALLOC = "1";
      ELYSIAN_LINKER = "elyld";
      MALLOC_PROVIDER = "elymalloc";
      ELYSIAN_DOGFOOD_MANIFEST = "/etc/elysian-dogfood/stack-manifest.json";
    }
    // lib.optionalAttrs (cfg.elyldPath != null) {
      ELYSIAN_ELYLD_BIN = cfg.elyldPath;
    }
    // lib.optionalAttrs cfg.enableFirefoxOracle {
      ELYSIAN_FIREFOX_GOLDEN_ORACLE = "1";
      MOZ_ENABLE_WAYLAND = "1";
    }
    // lib.optionalAttrs cfg.showcase.enable {
      ELYSIAN_SHOWCASE_YOUTUBE_URL = cfg.showcase.youtubeUrl;
      ELYSIAN_SHOWCASE_MAX_WEBP_BYTES = toString cfg.showcase.maxWebpBytes;
    };

    environment.etc."elysian-dogfood/stack-manifest.json" = {
      text = stackManifest;
      mode = "0444";
    };

    systemd.tmpfiles.rules = [
      "d ${cfg.runtimeDir} 0750 root root -"
    ];
  };
}
