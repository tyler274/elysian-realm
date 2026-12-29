# Opt-in declarative zero-IFD NixOS module for the clean-room confined
# black-box `simpipe` oracle harness (`DAB-3443`, Milestone M51.5).
#
# Strict license isolation: `leondavi/simpipe` is `GPL-3.0-or-later`.
# This module never builds, bundles, links, or fetches `simpipe`.
# Callers opting into Mode 2 must supply an unmodified external binary path
# inside an allowlisted directory. Defaults to `enable = false`.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.simpipeOracle;

  hasCleanPathSyntax =
    p:
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && !(lib.hasSuffix "/" p)
    && builtins.match "/[A-Za-z0-9_./+-]+" p != null;

  isDeniedPrefix =
    p:
    let
      low = lib.toLower p;
      denied = [
        "/tmp"
        "/var/tmp"
        "/dev"
        "/proc"
        "/sys"
        "/etc"
        "/boot"
        "/rpool"
        "/home"
        "/var/lib/sbctl"
      ];
    in
    lib.any (d: low == d || lib.hasPrefix (d + "/") low) denied;

  isAllowlistedSimpipeBin =
    p:
    let
      staticDirs = [
        "/usr/bin/"
        "/usr/local/bin/"
        "/run/current-system/sw/bin/"
        "/opt/simpipe/bin/"
      ];
      matchesStatic = lib.any (
        d: lib.hasPrefix d p && !(lib.hasInfix "/" (lib.removePrefix d p)) && lib.hasSuffix "/simpipe" p
      ) staticDirs;
      matchesNixStore = builtins.match "/nix/store/[A-Za-z0-9._+-]+/bin/simpipe" p != null;
    in
    hasCleanPathSyntax p && !(isDeniedPrefix p) && (matchesStatic || matchesNixStore);

  isIsolatedWorkloadDir = p: hasCleanPathSyntax p && !(isDeniedPrefix p);
in
{
  options.elysian.simpipeOracle = {
    enable = lib.mkEnableOption "confined black-box simpipe oracle harness (Mode 2 opt-in)";

    binaryPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional canonical non-symlink path to an unmodified user-supplied external simpipe binary.";
    };

    workloadDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/elysian/simpipe-workloads";
      description = "Isolated read-only directory containing static workload ELF inputs.";
    };

    readOnlyWorkload = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require the workload directory mount to be read-only.";
    };

    timeoutSecs = lib.mkOption {
      type = lib.types.ints.between 1 300;
      default = 30;
      description = "Hard wall-clock timeout per black-box oracle run in seconds.";
    };

    maxOutputBytes = lib.mkOption {
      type = lib.types.ints.between 256 1048576;
      default = 65536;
      description = "Hard stdout/stderr capture limit per black-box oracle run in bytes.";
    };

    clearEnv = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require clearing the subprocess environment before spawning.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.binaryPath == null || isAllowlistedSimpipeBin cfg.binaryPath;
        message = "elysian.simpipeOracle.binaryPath must be null or an allowlisted canonical simpipe binary path.";
      }
      {
        assertion = isIsolatedWorkloadDir cfg.workloadDir;
        message = "elysian.simpipeOracle.workloadDir must be an isolated absolute path outside denied roots.";
      }
      {
        assertion = cfg.readOnlyWorkload;
        message = "elysian.simpipeOracle.readOnlyWorkload must be true.";
      }
      {
        assertion = cfg.clearEnv;
        message = "elysian.simpipeOracle.clearEnv must be true.";
      }
    ];

    environment.variables = {
      ELYSIAN_SIMPIPE_WORKLOAD_DIR = cfg.workloadDir;
      ELYSIAN_SIMPIPE_TIMEOUT_SECS = toString cfg.timeoutSecs;
      ELYSIAN_SIMPIPE_MAX_OUTPUT_BYTES = toString cfg.maxOutputBytes;
      ELYSIAN_SIMPIPE_READ_ONLY = if cfg.readOnlyWorkload then "1" else "0";
      ELYSIAN_SIMPIPE_CLEAR_ENV = if cfg.clearEnv then "1" else "0";
    }
    // lib.optionalAttrs (cfg.binaryPath != null) {
      ELYSIAN_SIMPIPE_BINARY = cfg.binaryPath;
    };
  };
}
