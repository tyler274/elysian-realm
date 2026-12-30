# Opt-in declarative zero-IFD NixOS module for the reproducible store-cached
# Rattle freestanding no_std compiler bootstrap (`DAB-3419`, Milestone M50.6).
# Defaults to `enable = false` so importing on L0 Cyrene is a no-op.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.rattle;
  anttCfg = config.elysian.antt or null;
  anttEnabled = anttCfg != null && (anttCfg.enable or false);

  isIsolatedAbsPath =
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
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && low != "/var/tmp"
    && !(lib.hasPrefix "/var/tmp/" low)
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
    && low != "/rpool"
    && !(lib.hasPrefix "/rpool/" low)
    && low != "/home"
    && !(lib.hasPrefix "/home/" low)
    && !(lib.hasPrefix "/var/lib/sbctl" low);

  isSafeIdentifier = s: s != "" && builtins.match "[A-Za-z0-9._-]+" s != null;

  bootstrapSpec = {
    schema = "elysian-rattle-bootstrap/v1";
    bootstrapMode = cfg.bootstrapMode;
    bootstrapRev = cfg.bootstrapRev;
    targetArchs = cfg.targetArchs;
    linker = "ElyLD";
    allocator = "ElyMalloc";
    replacedComponents = [
      "musl"
      "mimalloc"
      "glibc"
      "bazelisk"
    ];
    offlineOnly = cfg.offlineOnly;
    noBazelisk = cfg.noBazelisk;
    storeCacheDir = cfg.storeCacheDir;
    anttCacheDir = cfg.anttCacheDir;
    maxCacheBytes = cfg.maxCacheBytes;
    maxJobs = cfg.maxJobs;
    stages = [
      {
        name = "stage0-rustc-verified-subset";
        outputs = [ "rattle-stage0" ];
      }
      {
        name = "stage1-rattle-nostd-dual-arch";
        outputs = cfg.targetArchs;
      }
      {
        name = "stage2-antt-clean-cache-verdict";
        outputs = [ "rattle-verdict.json" ];
      }
    ];
  };
in
{
  options.elysian.rattle = {
    enable = lib.mkEnableOption "reproducible store-cached Rattle freestanding no_std bootstrap";

    bootstrapMode = lib.mkOption {
      type = lib.types.enum [
        "store-cached"
        "hermetic-stage1"
      ];
      default = "store-cached";
      description = "Declarative Rattle bootstrap mode avoiding ad-hoc Bazelisk downloads.";
    };

    bootstrapRev = lib.mkOption {
      type = lib.types.str;
      default = "rattle-bootstrap-v1-unpinned";
      description = "Pinned revision identifier for the declarative store-cached Rattle bootstrap.";
    };

    rattleSrc = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional local store path containing the Rattle compiler source tree.";
    };

    elyldSrc = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional local store path containing the ElyLD freestanding linker source.";
    };

    elymallocSrc = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional local store path containing the ElyMalloc freestanding allocator source.";
    };

    targetArchs = lib.mkOption {
      type = lib.types.listOf (
        lib.types.enum [
          "x86_64-elysia-none"
          "aarch64-elysia-none"
        ]
      );
      default = [
        "x86_64-elysia-none"
        "aarch64-elysia-none"
      ];
      description = "Freestanding no_std dual-arch kernel target triples built by the Rattle bootstrap.";
    };

    storeCacheDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/cache/elysian-rattle";
      description = "Dedicated isolated RATTLE_CACHE_DIR outside /tmp and protected roots.";
    };

    anttCacheDir = lib.mkOption {
      type = lib.types.str;
      default = if anttEnabled then anttCfg.cacheDir else "/var/cache/elysian-antt";
      defaultText = lib.literalExpression ''if (config.elysian.antt.enable or false) then config.elysian.antt.cacheDir else "/var/cache/elysian-antt"'';
      description = "Dedicated isolated ANTT_CACHE_DIR used for clean-cache verdict binding.";
    };

    maxCacheBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 16 * 1024 * 1024 * 1024;
      description = "Hard upper bound on RATTLE_CACHE_DIR storage in bytes (max 32 GiB).";
    };

    maxJobs = lib.mkOption {
      type = lib.types.ints.between 1 64;
      default = 8;
      description = "Maximum concurrent Rattle bootstrap and verification jobs.";
    };

    offlineOnly = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require offline store-cached inputs with zero ad-hoc network fetches.";
    };

    noBazelisk = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Forbid manual Bazelisk launcher invocations during Rattle bootstrap.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.targetArchs != [ ];
        message = "elysian.rattle.targetArchs must contain at least one freestanding target triple.";
      }
      {
        assertion = isSafeIdentifier cfg.bootstrapRev;
        message = "elysian.rattle.bootstrapRev must be a non-empty alphanumeric/._- identifier.";
      }
      {
        assertion = isIsolatedAbsPath cfg.storeCacheDir;
        message = "elysian.rattle.storeCacheDir must be an isolated absolute path outside shared and protected roots.";
      }
      {
        assertion = isIsolatedAbsPath cfg.anttCacheDir;
        message = "elysian.rattle.anttCacheDir must be an isolated absolute path outside shared and protected roots.";
      }
      {
        assertion = !anttEnabled || cfg.anttCacheDir == anttCfg.cacheDir;
        message = "elysian.rattle.anttCacheDir must match elysian.antt.cacheDir when both modules are enabled.";
      }
      {
        assertion = cfg.maxCacheBytes <= 32 * 1024 * 1024 * 1024;
        message = "elysian.rattle.maxCacheBytes must not exceed 32 GiB.";
      }
      {
        assertion = cfg.offlineOnly;
        message = "elysian.rattle.offlineOnly must be true for reproducible store-cached bootstrap.";
      }
      {
        assertion = cfg.noBazelisk;
        message = "elysian.rattle.noBazelisk must be true; manual Bazelisk runs are forbidden.";
      }
    ];

    environment.etc."elysian/rattle-bootstrap.json".text = builtins.toJSON bootstrapSpec;

    environment.variables = {
      RATTLE_CACHE_DIR = cfg.storeCacheDir;
      RATTLE_BOOTSTRAP_SPEC = "/etc/elysian/rattle-bootstrap.json";
      RATTLE_LINKER = "ElyLD";
      RATTLE_ALLOCATOR = "ElyMalloc";
      RATTLE_MAX_CACHE_BYTES = toString cfg.maxCacheBytes;
      RATTLE_MAX_JOBS = toString cfg.maxJobs;
      RATTLE_OFFLINE_ONLY = if cfg.offlineOnly then "1" else "0";
      RATTLE_NO_BAZELISK = if cfg.noBazelisk then "1" else "0";
    }
    // lib.optionalAttrs (!anttEnabled) {
      ANTT_CACHE_DIR = cfg.anttCacheDir;
    };
  };
}
