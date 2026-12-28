# Opt-in declarative zero-IFD NixOS module for isolated AnTT proof verification
# (`DAB-3414`, Milestone M50.1).
# Defaults to `enable = false` so importing on L0 Cyrene is a no-op.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.antt;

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
in
{
  options.elysian.antt = {
    enable = lib.mkEnableOption "isolated AnTT pure-Rust proof engine bridge";

    cacheDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/cache/elysian-antt";
      description = "Dedicated isolated ANTT_CACHE_DIR outside /tmp and protected roots.";
    };

    maxCacheBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 4 * 1024 * 1024 * 1024;
      description = "Hard upper bound on ANTT_CACHE_DIR storage in bytes (max 16 GiB).";
    };

    maxJobs = lib.mkOption {
      type = lib.types.ints.between 1 64;
      default = 8;
      description = "Maximum concurrent antt-core checker jobs.";
    };

    offlineOnly = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Disallow network access during clean-cache proof checks.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isIsolatedAbsPath cfg.cacheDir;
        message = "elysian.antt.cacheDir must be an isolated absolute path outside shared and protected roots.";
      }
      {
        assertion = cfg.maxCacheBytes <= 16 * 1024 * 1024 * 1024;
        message = "elysian.antt.maxCacheBytes must not exceed 16 GiB.";
      }
      {
        assertion = cfg.offlineOnly;
        message = "elysian.antt.offlineOnly must be true for clean-cache proof verification.";
      }
    ];

    environment.variables = {
      ANTT_CACHE_DIR = cfg.cacheDir;
      ANTT_MAX_CACHE_BYTES = toString cfg.maxCacheBytes;
      ANTT_MAX_JOBS = toString cfg.maxJobs;
      ANTT_OFFLINE_ONLY = if cfg.offlineOnly then "1" else "0";
    };
  };
}
