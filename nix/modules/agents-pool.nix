# Parameterized post-boot import, unlock, and mount helper for an encrypted
# ZFS agents pool. Kept out of boot.zfs.extraPools and fileSystems so a
# missing disk or key can never delay or fail host boot.
#
# No disk paths, drive serials, or encryption key paths are defaulted here;
# hosts supply them explicitly. Backwards-compatible alias `cyrene.agentsPool`
# forwards to `elysian.agentsPool`.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.agentsPool;

  hasForbiddenSegment =
    p:
    let
      segments = map lib.toLower (lib.splitString "/" p);
    in
    builtins.any (s: s == ".." || s == ".zfs") segments;

  isSafeAbsPath =
    p: p != null && lib.hasPrefix "/" p && !(lib.hasInfix "\\" p) && !(hasForbiddenSegment p);
in
{
  imports = [
    (lib.mkAliasOptionModule [ "cyrene" "agentsPool" ] [ "elysian" "agentsPool" ])
  ];

  options.elysian.agentsPool = {
    enable = lib.mkEnableOption "the post-boot import of a dedicated encrypted ZFS agents pool";

    poolName = lib.mkOption {
      type = lib.types.str;
      default = "agents";
      description = "Name of the ZFS pool imported with cachefile=none.";
    };

    disk = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Caller-supplied stable path of the pool's disk (never defaulted to a hardcoded serial); import is skipped while absent.";
    };

    dataset = lib.mkOption {
      type = lib.types.str;
      default = "agents/elysian";
      description = "Encrypted root ZFS dataset holding Elysian agent sandboxes.";
    };

    keyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Caller-supplied absolute path to the primary raw encryption key file (never defaulted here).";
    };

    legacyKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Optional fallback raw key path checked only when keyFile is absent
        during a one-time cutover. Defaults to null.
      '';
    };

    mounts = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = {
        "agents/elysian/src" = "/agents/elysian/src";
        "agents/elysian/build" = "/agents/elysian/build";
        "agents/elysian/ci" = "/agents/elysian/ci";
      };
      description = "Required datasets that must be mounted before the pool unit counts as ready.";
    };

    optionalMounts = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = ''
        Optional datasets mounted when they exist. Missing datasets log a
        warning without failing the unit.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.poolName != "" && !(hasForbiddenSegment cfg.poolName);
        message = "elysian.agentsPool.poolName must be non-empty and free of '..' or '.zfs' segments.";
      }
      {
        assertion = cfg.dataset != "" && !(hasForbiddenSegment cfg.dataset);
        message = "elysian.agentsPool.dataset must be non-empty and free of '..' or '.zfs' segments.";
      }
      {
        assertion = isSafeAbsPath cfg.disk;
        message = "elysian.agentsPool.disk must be a caller-supplied absolute path without '..', '\\', or '.zfs' segments.";
      }
      {
        assertion = isSafeAbsPath cfg.keyFile;
        message = "elysian.agentsPool.keyFile must be a caller-supplied absolute path without '..', '\\', or '.zfs' segments.";
      }
      {
        assertion = cfg.legacyKeyFile == null || isSafeAbsPath cfg.legacyKeyFile;
        message = "elysian.agentsPool.legacyKeyFile must be null or an absolute path without '..', '\\', or '.zfs' segments.";
      }
      {
        assertion = builtins.all isSafeAbsPath (lib.attrValues cfg.mounts);
        message = "elysian.agentsPool.mounts values must be absolute paths without '..', '\\', or '.zfs' segments.";
      }
      {
        assertion = builtins.all isSafeAbsPath (lib.attrValues cfg.optionalMounts);
        message = "elysian.agentsPool.optionalMounts values must be absolute paths without '..', '\\', or '.zfs' segments.";
      }
    ];

    systemd.services.agents-pool = {
      description = "Import, unlock and mount the agents ZFS pool";
      wantedBy = [ "multi-user.target" ];
      after = [
        "zfs-import.target"
        "zfs-mount.service"
        "local-fs.target"
      ];
      unitConfig.ConditionPathExists = lib.mkIf (cfg.disk != null) cfg.disk;
      path = [
        config.boot.zfs.package
        pkgs.util-linux
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        TimeoutStartSec = "90s";
      };
      script = ''
        if ! zpool list -H ${lib.escapeShellArg cfg.poolName} >/dev/null 2>&1; then
          zpool import -N -d "$(dirname ${lib.escapeShellArg (if cfg.disk != null then cfg.disk else "")})" -o cachefile=none ${lib.escapeShellArg cfg.poolName}
        fi
        key_file=${lib.escapeShellArg (if cfg.keyFile != null then cfg.keyFile else "")}
        ${lib.optionalString (cfg.legacyKeyFile != null) ''
          if [ ! -r "$key_file" ] && [ -r ${lib.escapeShellArg cfg.legacyKeyFile} ]; then
            echo "<4>using fallback key; copy to primary keyFile to complete cutover"
            key_file=${lib.escapeShellArg cfg.legacyKeyFile}
          fi
        ''}
        if [ "$(zfs get -H -o value keystatus ${lib.escapeShellArg cfg.dataset})" != available ]; then
          zfs load-key -L "file://$key_file" ${lib.escapeShellArg cfg.dataset}
        fi
        ${lib.concatStrings (
          lib.mapAttrsToList (dataset: mountpoint: ''
            if [ "$(findmnt -rn -M ${lib.escapeShellArg mountpoint} -o SOURCE)" != ${lib.escapeShellArg dataset} ]; then
              zfs mount ${lib.escapeShellArg dataset}
            fi
            test "$(findmnt -rn -M ${lib.escapeShellArg mountpoint} -o SOURCE)" = ${lib.escapeShellArg dataset}
          '') cfg.mounts
        )}
        ${lib.concatStrings (
          lib.mapAttrsToList (dataset: mountpoint: ''
            if ! zfs list -H ${lib.escapeShellArg dataset} >/dev/null 2>&1; then
              echo "<4>optional dataset ${dataset} does not exist; ${mountpoint} not mounted"
            elif [ "$(findmnt -rn -M ${lib.escapeShellArg mountpoint} -o SOURCE)" != ${lib.escapeShellArg dataset} ]; then
              zfs mount ${lib.escapeShellArg dataset} || echo "<4>could not mount ${dataset} at ${mountpoint}"
            fi
          '') cfg.optionalMounts
        )}
      '';
    };
  };
}
