# Opt-in declarative zero-IFD NixOS overlay module for M67.3 (DAB-3672)
# adopting upstream Rust OpenSSL-compatible backends (`rustls-openssl-compat`
# and `rustyssl`) plus staged `libpam.so.0` / `libcrypt.so.2` drop-in hooks.
#
# Defaults to `enable = false` so importing this module is side-effect free
# and never mutates `prev.openssl` or triggers a world rebuild unexpectedly.
{
  config,
  lib,
  pkgs ? null,
  ...
}:

let
  cfg = config.elysian.rustOpenssl;

  deniedPrefixes = [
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

  hasDeniedPrefix =
    low: builtins.any (prefix: low == prefix || lib.hasPrefix "${prefix}/" low) deniedPrefixes;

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
    && !(lib.hasSuffix "/" p)
    && builtins.match "/[A-Za-z0-9_./-]+" p != null
    && !(hasDeniedPrefix low);

  isSafeAttrName = name: builtins.match "[A-Za-z0-9._-]+" name != null;

  runtimeDirUnitName =
    if lib.hasPrefix "/run/" cfg.stagingDir && !(lib.hasInfix ".." cfg.stagingDir) then
      cfg.stagingDir
    else
      null;

  backendSonames =
    if cfg.backend == "rustyssl" then
      [
        "libssl.so.3"
        "libcrypto.so.3"
      ]
    else
      [ "libssl.so.3" ];

  activeSonames =
    backendSonames
    ++ lib.optional (cfg.backend != "rustyssl" && cfg.libcryptoPackage != null) "libcrypto.so.3"
    ++ lib.optional cfg.enableLibpamHook "libpam.so.0"
    ++ lib.optional cfg.enableLibcryptHook "libcrypt.so.2";

  manifestJson = builtins.toJSON {
    schema = "elysian-rust-openssl-manifest/v1";
    ticket = "DAB-3672";
    backend = cfg.backend;
    stagingDir = cfg.stagingDir;
    allowMutableLibraryPath = cfg.allowMutableLibraryPath;
    activeSonames = activeSonames;
    hooks = {
      libssl = {
        enabled = true;
        package = if cfg.libsslPackage != null then "configured" else "unconfigured";
      };
      libcrypto = {
        enabled = cfg.backend == "rustyssl" || cfg.libcryptoPackage != null;
        package = if cfg.libcryptoPackage != null then "configured" else "unconfigured";
      };
      libpam = {
        enabled = cfg.enableLibpamHook;
        package = if cfg.libpamPackage != null then "configured" else "unconfigured";
      };
      libcrypt = {
        enabled = cfg.enableLibcryptHook;
        package = if cfg.libcryptPackage != null then "configured" else "unconfigured";
      };
    };
    targetPackages = cfg.targetPackages;
    symbolManifestPath = cfg.symbolManifestPath;
  };

  rustOpensslOverlay = final: prev: {
    elysianRustOpenssl = {
      backend = cfg.backend;
      sonames = activeSonames;
      stagingDir = cfg.stagingDir;
      targetPackages = cfg.targetPackages;
      libssl = cfg.libsslPackage;
      libcrypto = cfg.libcryptoPackage;
      libpam = if cfg.enableLibpamHook then cfg.libpamPackage else null;
      libcrypt = if cfg.enableLibcryptHook then cfg.libcryptPackage else null;
    };
  };
in
{
  options.elysian.rustOpenssl = {
    enable = lib.mkEnableOption "opt-in M67.3 Rust OpenSSL-compatible overlay namespace and hooks";

    backend = lib.mkOption {
      type = lib.types.enum [
        "rustls-openssl-compat"
        "rustyssl"
      ];
      default = "rustls-openssl-compat";
      description = ''
        Upstream Rust OpenSSL-compatible backend to expose:
        - "rustls-openssl-compat": ISRG/Prossimo rustls-libssl (libssl.so.3).
        - "rustyssl": zebra-rs/rustyssl (libssl.so.3 + libcrypto.so.3).
      '';
    };

    libsslPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing lib/libssl.so.3 for the selected Rust backend.";
    };

    libcryptoPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing lib/libcrypto.so.3 (required when backend = \"rustyssl\").";
    };

    enableLibpamHook = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the staged libpam.so.0 drop-in hook (sudo-rs / elysian-systemd-nss-pam).";
    };

    libpamPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing lib/libpam.so.0 when enableLibpamHook is true.";
    };

    enableLibcryptHook = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the staged libcrypt.so.2 drop-in hook.";
    };

    libcryptPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing lib/libcrypt.so.2 when enableLibcryptHook is true.";
    };

    stagingDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-rust-openssl/lib";
      description = "Safe absolute runtime staging directory for opt-in library symlinks.";
    };

    allowMutableLibraryPath = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        When true, prepends stagingDir to LD_LIBRARY_PATH for opt-in testing.
        Leave false in production systems and prefer explicit per-package overrides.
      '';
    };

    targetPackages = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Allowlist of nixpkgs attribute names targeted for staged opt-in verification.";
    };

    symbolManifestPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional safe absolute path to an audit-openssl-symbols.py JSON report.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.stagingDir;
        message = "elysian.rustOpenssl.stagingDir must be a safe absolute path outside denied system/temporary/store prefixes.";
      }
      {
        assertion = cfg.symbolManifestPath == null || isSafeAbsPath cfg.symbolManifestPath;
        message = "elysian.rustOpenssl.symbolManifestPath must be null or a safe absolute path outside denied prefixes.";
      }
      {
        assertion = cfg.libsslPackage != null;
        message = "elysian.rustOpenssl.libsslPackage must be set when elysian.rustOpenssl.enable is true.";
      }
      {
        assertion = cfg.backend != "rustyssl" || cfg.libcryptoPackage != null;
        message = "elysian.rustOpenssl.libcryptoPackage must be set when backend = \"rustyssl\".";
      }
      {
        assertion = !cfg.enableLibpamHook || cfg.libpamPackage != null;
        message = "elysian.rustOpenssl.libpamPackage must be set when enableLibpamHook is true.";
      }
      {
        assertion = !cfg.enableLibcryptHook || cfg.libcryptPackage != null;
        message = "elysian.rustOpenssl.libcryptPackage must be set when enableLibcryptHook is true.";
      }
      {
        assertion = builtins.all isSafeAttrName cfg.targetPackages;
        message = "elysian.rustOpenssl.targetPackages entries must match [A-Za-z0-9._-]+.";
      }
    ];

    # Expose a scoped overlay namespace without mutating prev.openssl globally.
    nixpkgs.overlays = lib.mkAfter [ rustOpensslOverlay ];

    environment.variables = {
      ELYSIAN_RUST_OPENSSL_BACKEND = cfg.backend;
      ELYSIAN_RUST_OPENSSL_LIB_DIR = cfg.stagingDir;
    }
    // lib.optionalAttrs (cfg.symbolManifestPath != null) {
      ELYSIAN_RUST_OPENSSL_MANIFEST = cfg.symbolManifestPath;
    }
    // lib.optionalAttrs cfg.allowMutableLibraryPath {
      LD_LIBRARY_PATH = cfg.stagingDir;
    };

    # 0755 is required so non-root dynamic loaders can traverse the root-owned staging dir.
    systemd.tmpfiles.rules = lib.optional (
      runtimeDirUnitName != null
    ) "d ${runtimeDirUnitName} 0755 root root -";

    environment.etc."elysian-rust-openssl/manifest.json".text = manifestJson;
  };
}
