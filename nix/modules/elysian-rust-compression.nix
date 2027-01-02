# Opt-in declarative zero-IFD NixOS drop-in overlay module adopting pure-Rust
# compression libraries (DAB-3671, Milestone M67.2):
#   - Trifecta Tech Foundation `zlib-rs` (`libz-rs-sys-cdylib` -> `libz.so.1`)
#   - Trifecta Tech Foundation `libbzip2-rs` (`libbz2.so.1`)
#   - Staged hooks for `ruzstd` (`libzstd.so.1`), `lzma-rs` (`liblzma.so.5`),
#     and `rust-brotli` (`libbrotlidec.so.1`).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  pkgs ? null,
  ...
}:

let
  cfg = config.elysian.rustCompression;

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
    && low != "/rpool"
    && !(lib.hasPrefix "/rpool/" low)
    && low != "/nix/store"
    && !(lib.hasPrefix "/nix/store/" low)
    && !(lib.hasSuffix "/" p)
    && low != "/var/lib/sbctl"
    && !(lib.hasPrefix "/var/lib/sbctl/" low);

  activeLibraries =
    (lib.optional (cfg.zlibBackend == "zlib-rs") {
      soname = "libz.so.1";
      backend = "zlib-rs";
      upstream = "trifecta-tech-foundation/zlib-rs (libz-rs-sys-cdylib)";
      stage = "active";
      package = if cfg.zlibPackage != null then toString cfg.zlibPackage else null;
    })
    ++ (lib.optional (cfg.bzip2Backend == "libbzip2-rs") {
      soname = "libbz2.so.1";
      backend = "libbzip2-rs";
      upstream = "trifecta-tech-foundation/libbzip2-rs";
      stage = "active";
      package = if cfg.bzip2Package != null then toString cfg.bzip2Package else null;
    })
    ++ (lib.optional cfg.enableZstdHook {
      soname = "libzstd.so.1";
      backend = "ruzstd";
      upstream = "KillingSpark/zstd-rs (ruzstd C-ABI shim)";
      stage = "staged";
      package = if cfg.zstdPackage != null then toString cfg.zstdPackage else null;
    })
    ++ (lib.optional cfg.enableLzmaHook {
      soname = "liblzma.so.5";
      backend = "lzma-rs";
      upstream = "gendx/lzma-rs (C-ABI shim)";
      stage = "staged";
      package = if cfg.lzmaPackage != null then toString cfg.lzmaPackage else null;
    })
    ++ (lib.optional cfg.enableBrotliHook {
      soname = "libbrotlidec.so.1";
      backend = "rust-brotli";
      upstream = "dropbox/rust-brotli (C-ABI shim)";
      stage = "staged";
      package = if cfg.brotliPackage != null then toString cfg.brotliPackage else null;
    });

  manifestPath = "/etc/elysian-rust-compression/manifest.json";

  manifest = {
    milestone = "M67.2";
    ticket = "DAB-3671";
    overlayDir = cfg.overlayDir;
    enableLdLibraryPath = cfg.enableLdLibraryPath;
    enableNixpkgsOverlay = cfg.enableNixpkgsOverlay;
    libraries = activeLibraries;
  };

  symlinkRules = map (
    entry: "L+ ${cfg.overlayDir}/${entry.soname} - - - - ${entry.package}/lib/${entry.soname}"
  ) (builtins.filter (entry: entry.package != null) activeLibraries);

  overlayAttr = _final: _prev: {
    elysianRustCompression = {
      inherit (cfg) overlayDir zlibBackend bzip2Backend;
      zlibPackage = cfg.zlibPackage;
      bzip2Package = cfg.bzip2Package;
      zstdPackage = if cfg.enableZstdHook then cfg.zstdPackage else null;
      lzmaPackage = if cfg.enableLzmaHook then cfg.lzmaPackage else null;
      brotliPackage = if cfg.enableBrotliHook then cfg.brotliPackage else null;
    };
  };
in
{
  options.elysian.rustCompression = {
    enable = lib.mkEnableOption "opt-in pure-Rust compression library drop-in overlay (M67.2)";

    overlayDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-rust-compression/lib";
      description = "Runtime directory holding symlinked pure-Rust compression shared objects.";
    };

    zlibBackend = lib.mkOption {
      type = lib.types.enum [
        "disabled"
        "zlib-rs"
      ];
      default = "zlib-rs";
      description = "Drop-in backend selection for `libz.so.1` (`zlib-rs` via `libz-rs-sys-cdylib`).";
    };

    zlibPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing `lib/libz.so.1` built from `zlib-rs`.";
    };

    bzip2Backend = lib.mkOption {
      type = lib.types.enum [
        "disabled"
        "libbzip2-rs"
      ];
      default = "libbzip2-rs";
      description = "Drop-in backend selection for `libbz2.so.1` (`libbzip2-rs`).";
    };

    bzip2Package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing `lib/libbz2.so.1` built from `libbzip2-rs`.";
    };

    enableZstdHook = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged hook for `libzstd.so.1` (`ruzstd` C-ABI shim).";
    };

    zstdPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing `lib/libzstd.so.1` when `enableZstdHook` is true.";
    };

    enableLzmaHook = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged hook for `liblzma.so.5` (`lzma-rs` C-ABI shim).";
    };

    lzmaPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing `lib/liblzma.so.5` when `enableLzmaHook` is true.";
    };

    enableBrotliHook = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable staged hook for `libbrotlidec.so.1` (`rust-brotli` C-ABI shim).";
    };

    brotliPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing `lib/libbrotlidec.so.1` when `enableBrotliHook` is true.";
    };

    enableLdLibraryPath = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Expose `overlayDir` via `LD_LIBRARY_PATH` (opt-in after symbol parity passes).";
    };

    enableNixpkgsOverlay = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Export `pkgs.elysianRustCompression` metadata attribute via `nixpkgs.overlays`.";
    };

    useSystemdTmpfiles = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Provision `overlayDir` and active library symlinks with `systemd.tmpfiles.rules`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.overlayDir;
        message = "elysian.rustCompression.overlayDir must be a safe absolute runtime path outside protected prefixes.";
      }
      {
        assertion = activeLibraries != [ ];
        message = "elysian.rustCompression requires at least one enabled backend or staged hook when enable = true.";
      }
      {
        assertion = !cfg.enableZstdHook || cfg.zstdPackage != null;
        message = "elysian.rustCompression.zstdPackage must be set when enableZstdHook = true.";
      }
      {
        assertion = !cfg.enableLzmaHook || cfg.lzmaPackage != null;
        message = "elysian.rustCompression.lzmaPackage must be set when enableLzmaHook = true.";
      }
      {
        assertion = !cfg.enableBrotliHook || cfg.brotliPackage != null;
        message = "elysian.rustCompression.brotliPackage must be set when enableBrotliHook = true.";
      }
      {
        assertion = !cfg.enableLdLibraryPath || symlinkRules != [ ];
        message = "elysian.rustCompression.enableLdLibraryPath requires at least one concrete package to link.";
      }
    ];

    environment.etc."elysian-rust-compression/manifest.json".text = builtins.toJSON manifest;

    environment.sessionVariables = {
      ELYSIAN_RUST_COMPRESSION_MANIFEST = manifestPath;
    }
    // lib.optionalAttrs cfg.enableLdLibraryPath {
      LD_LIBRARY_PATH = cfg.overlayDir;
    };

    systemd.tmpfiles.rules = lib.mkIf cfg.useSystemdTmpfiles (
      [ "d ${cfg.overlayDir} 0755 root root -" ] ++ symlinkRules
    );

    nixpkgs.overlays = lib.mkIf cfg.enableNixpkgsOverlay [ overlayAttr ];
  };
}
