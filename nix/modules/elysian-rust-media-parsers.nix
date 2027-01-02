# Opt-in declarative zero-IFD NixOS overlay module adopting pure-Rust
# desktop, font, codec, and Wayland/keyboard shared-library drop-ins
# (DAB-3674, Milestone M67.5; libwayland-* backed by M66/DAB-3666).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  pkgs ? null,
  ...
}:

let
  cfg = config.elysian.rustMediaParsers;

  isSafeAbsPath =
    p:
    let
      low = lib.toLower p;
    in
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && builtins.match "/[A-Za-z0-9_./-]+" p != null
    && low != "/dev"
    && !(lib.hasPrefix "/dev/" low)
    && low != "/etc"
    && !(lib.hasPrefix "/etc/" low)
    && low != "/boot"
    && !(lib.hasPrefix "/boot/" low)
    && low != "/proc"
    && !(lib.hasPrefix "/proc/" low)
    && low != "/sys"
    && !(lib.hasPrefix "/sys/" low)
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && low != "/var/tmp"
    && !(lib.hasPrefix "/var/tmp/" low)
    && low != "/home"
    && !(lib.hasPrefix "/home/" low)
    && low != "/root"
    && !(lib.hasPrefix "/root/" low)
    && low != "/nix/store"
    && !(lib.hasPrefix "/nix/store/" low)
    && low != "/rpool"
    && !(lib.hasPrefix "/rpool/" low)
    && low != "/var/lib/sbctl"
    && !(lib.hasPrefix "/var/lib/sbctl/" low)
    && !(lib.hasSuffix "/" p);

  families = [
    {
      name = "fontations";
      enabled = cfg.enableFontations;
      pkg = cfg.fontationsPackage;
      sonames = [
        "libfreetype.so.6"
        "libfontconfig.so.1"
      ];
    }
    {
      name = "harfrust";
      enabled = cfg.enableHarfrust;
      pkg = cfg.harfrustPackage;
      sonames = [ "libharfbuzz.so.0" ];
    }
    {
      name = "rav1d";
      enabled = cfg.enableRav1d;
      pkg = cfg.rav1dPackage;
      sonames = [
        "libdav1d.so.7"
        "libavif.so.16"
      ];
    }
    {
      name = "zune-jpeg";
      enabled = cfg.enableZuneJpeg;
      pkg = cfg.zuneJpegPackage;
      sonames = [
        "libjpeg.so.62"
        "libjpeg.so.8"
      ];
    }
    {
      name = "png";
      enabled = cfg.enablePng;
      pkg = cfg.pngPackage;
      sonames = [ "libpng16.so.16" ];
    }
    {
      name = "elysian-wayland-core";
      enabled = cfg.enableWaylandCore;
      pkg = cfg.waylandCorePackage;
      sonames = [
        "libwayland-client.so.0"
        "libwayland-server.so.0"
      ];
    }
    {
      name = "xkbcommon";
      enabled = cfg.enableXkbcommon;
      pkg = cfg.xkbcommonPackage;
      sonames = [ "libxkbcommon.so.0" ];
    }
  ];

  enabledFamilies = builtins.filter (f: f.enabled) families;
  enabledFamilyNames = map (f: f.name) enabledFamilies;
  enabledSonames = lib.concatMap (f: f.sonames) enabledFamilies;
  readyFamilies = builtins.filter (f: f.enabled && f.pkg != null) families;

  manifestJson = builtins.toJSON {
    schema = "elysian-rust-media-parsers/v1";
    ticket = "DAB-3674";
    milestone = "M67.5";
    status = "opt-in-spec";
    overlayDir = cfg.overlayDir;
    exposeLdLibraryPath = cfg.exposeLdLibraryPath;
    enabledFamilies = enabledFamilyNames;
    sonames = enabledSonames;
  };

  overlayPkg =
    if pkgs != null && readyFamilies != [ ] then
      pkgs.runCommand "elysian-rust-media-parsers-overlay" { } ''
        mkdir -p "$out/lib" "$out/share/elysian-media-overlay"
        ${lib.concatMapStringsSep "\n" (
          fam:
          lib.concatMapStringsSep "\n" (soname: ''
            if [ -e "${fam.pkg}/lib/${soname}" ] && [ ! -L "${fam.pkg}/lib/${soname}" ]; then
              ln -s "${fam.pkg}/lib/${soname}" "$out/lib/${soname}"
            fi
          '') fam.sonames
        ) readyFamilies}
        cat > "$out/share/elysian-media-overlay/manifest.json" <<'EOF'
        ${manifestJson}
        EOF
      ''
    else
      null;
in
{
  options.elysian.rustMediaParsers = {
    enable = lib.mkEnableOption "opt-in pure-Rust desktop, font, media codec, and Wayland/xkbcommon library overlays";

    overlayDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-media-overlay";
      description = "Absolute non-root directory hosting staged read-only compatibility overlay metadata.";
    };

    exposeLdLibraryPath = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether to append overlayDir/lib to global LD_LIBRARY_PATH (disabled by default for staged rollout).";
    };

    enableFontations = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged fontations (skrifa/read-fonts) overlay for libfreetype.so.6 and libfontconfig.so.1.";
    };

    fontationsPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libfreetype.so.6 and/or lib/libfontconfig.so.1.";
    };

    enableHarfrust = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged harfrust overlay for libharfbuzz.so.0.";
    };

    harfrustPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libharfbuzz.so.0.";
    };

    enableRav1d = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged rav1d overlay for libdav1d.so.7 and libavif.so.16.";
    };

    rav1dPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libdav1d.so.7 and/or lib/libavif.so.16.";
    };

    enableZuneJpeg = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged zune-jpeg C-ABI shim overlay for libjpeg.so.62 and libjpeg.so.8.";
    };

    zuneJpegPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libjpeg.so.62 and/or lib/libjpeg.so.8.";
    };

    enablePng = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged png crate C-ABI shim overlay for libpng16.so.16.";
    };

    pngPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libpng16.so.16.";
    };

    enableWaylandCore = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged elysian-wayland-core overlay for libwayland-client.so.0 and libwayland-server.so.0.";
    };

    waylandCorePackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libwayland-client.so.0 and/or lib/libwayland-server.so.0.";
    };

    enableXkbcommon = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged libxkbcommon.so.0 overlay backed by elysian-wayland-core or xkbcommon-rs.";
    };

    xkbcommonPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libxkbcommon.so.0.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.overlayDir;
        message = "elysian.rustMediaParsers.overlayDir (${cfg.overlayDir}) must be a safe absolute path outside restricted system and user prefixes.";
      }
      {
        assertion = !cfg.enableFontations || cfg.fontationsPackage != null;
        message = "elysian.rustMediaParsers.enableFontations requires fontationsPackage to be set.";
      }
      {
        assertion = !cfg.enableHarfrust || cfg.harfrustPackage != null;
        message = "elysian.rustMediaParsers.enableHarfrust requires harfrustPackage to be set.";
      }
      {
        assertion = !cfg.enableRav1d || cfg.rav1dPackage != null;
        message = "elysian.rustMediaParsers.enableRav1d requires rav1dPackage to be set.";
      }
      {
        assertion = !cfg.enableZuneJpeg || cfg.zuneJpegPackage != null;
        message = "elysian.rustMediaParsers.enableZuneJpeg requires zuneJpegPackage to be set.";
      }
      {
        assertion = !cfg.enablePng || cfg.pngPackage != null;
        message = "elysian.rustMediaParsers.enablePng requires pngPackage to be set.";
      }
      {
        assertion = !cfg.enableWaylandCore || cfg.waylandCorePackage != null;
        message = "elysian.rustMediaParsers.enableWaylandCore requires waylandCorePackage to be set.";
      }
      {
        assertion = !cfg.enableXkbcommon || cfg.xkbcommonPackage != null;
        message = "elysian.rustMediaParsers.enableXkbcommon requires xkbcommonPackage to be set.";
      }
    ];

    systemd.tmpfiles.rules = [
      "d ${cfg.overlayDir} 0755 root root -"
    ];

    environment.etc."elysian/rust-media-parsers.json".text = manifestJson;

    environment.systemPackages = lib.optional (overlayPkg != null) overlayPkg;

    environment.variables = {
      ELYSIAN_MEDIA_OVERLAY_DIR = cfg.overlayDir;
      ELYSIAN_MEDIA_FONTATIONS = if cfg.enableFontations then "1" else "0";
      ELYSIAN_MEDIA_HARFRUST = if cfg.enableHarfrust then "1" else "0";
      ELYSIAN_MEDIA_RAV1D = if cfg.enableRav1d then "1" else "0";
      ELYSIAN_MEDIA_ZUNE_JPEG = if cfg.enableZuneJpeg then "1" else "0";
      ELYSIAN_MEDIA_PNG = if cfg.enablePng then "1" else "0";
      ELYSIAN_MEDIA_WAYLAND_CORE = if cfg.enableWaylandCore then "1" else "0";
      ELYSIAN_MEDIA_XKBCOMMON = if cfg.enableXkbcommon then "1" else "0";
    }
    // lib.optionalAttrs cfg.exposeLdLibraryPath {
      LD_LIBRARY_PATH = "${cfg.overlayDir}/lib";
    };
  };
}
