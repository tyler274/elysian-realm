{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.elysianL1CiRunner;
  ciDatasetPrefix = "agents/elysian/ci";
  prepareScript = pkgs.writeShellScript "elysian-l1-ci-prepare" ''
    set -euo pipefail
    job_id="''${1:-}"
    if [[ -z "$job_id" || ! "$job_id" =~ ^[A-Za-z0-9_-]{1,64}$ ]]; then
      echo "elysian-l1-ci-prepare: invalid job_id" >&2
      exit 2
    fi
    base_snap=${lib.escapeShellArg "${cfg.ciDataset}/base@${cfg.baseSnapshotTag}"}
    clone_ds=${lib.escapeShellArg "${cfg.ciDataset}/jobs"}/"$job_id"
    mount_dir=${lib.escapeShellArg cfg.workRoot}/"$job_id"
    if [ -L "$mount_dir" ]; then
      echo "elysian-l1-ci-prepare: refusing symlink workspace" >&2
      exit 3
    fi
    ${pkgs.zfs}/bin/zfs clone -o mountpoint="$mount_dir" "$base_snap" "$clone_ds"
  '';
  teardownScript = pkgs.writeShellScript "elysian-l1-ci-teardown" ''
    set -euo pipefail
    job_id="''${1:-}"
    if [[ -z "$job_id" || ! "$job_id" =~ ^[A-Za-z0-9_-]{1,64}$ ]]; then
      echo "elysian-l1-ci-teardown: invalid job_id" >&2
      exit 2
    fi
    clone_ds=${lib.escapeShellArg "${cfg.ciDataset}/jobs"}/"$job_id"
    ${pkgs.zfs}/bin/zfs destroy -f "$clone_ds"
  '';
in
{
  options.services.elysianL1CiRunner = {
    enable = lib.mkEnableOption "isolated L1 self-hosted CI runner with CoW clone-per-job datasets";

    ciDataset = lib.mkOption {
      type = lib.types.str;
      default = ciDatasetPrefix;
      description = "Scoped ZFS dataset root strictly beneath agents/elysian/ci.";
    };

    baseSnapshotTag = lib.mkOption {
      type = lib.types.str;
      default = "clean";
      description = "Snapshot tag on <ciDataset>/base used for ephemeral job clones.";
    };

    workRoot = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/host/work/ci-jobs";
      description = "Base directory where ephemeral per-job CoW clones are mounted.";
    };

    roCachePaths = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "/nix/store"
        "/agents/elysian/cache-ro"
      ];
      description = "Read-only cache and store paths mounted with ro,nosuid,nodev,noexec.";
    };

    maxConcurrentJobs = lib.mkOption {
      type = lib.types.ints.between 1 8;
      default = 2;
      description = "Maximum concurrent isolated CI jobs on this L1 host.";
    };

    jobTimeoutSeconds = lib.mkOption {
      type = lib.types.ints.between 60 7200;
      default = 1800;
      description = "Maximum wall-clock runtime per CI job in seconds.";
    };

    runnerUser = lib.mkOption {
      type = lib.types.str;
      default = "elysian-ci";
      description = "Unprivileged system user running L1 CI jobs.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion =
          (cfg.ciDataset == ciDatasetPrefix || lib.hasPrefix "${ciDatasetPrefix}/" cfg.ciDataset)
          && !(lib.hasInfix ".." cfg.ciDataset)
          && !(lib.hasInfix "//" cfg.ciDataset);
        message = "services.elysianL1CiRunner.ciDataset must stay strictly under agents/elysian/ci.";
      }
      {
        assertion = builtins.match "^[A-Za-z0-9_-]{1,64}$" cfg.baseSnapshotTag != null;
        message = "services.elysianL1CiRunner.baseSnapshotTag must match ^[A-Za-z0-9_-]{1,64}$.";
      }
      {
        assertion =
          lib.hasPrefix "/agents/elysian/" cfg.workRoot
          && !(lib.hasInfix ".." cfg.workRoot)
          && !(lib.hasInfix "//" cfg.workRoot);
        message = "services.elysianL1CiRunner.workRoot must stay strictly under /agents/elysian/.";
      }
      {
        assertion = lib.all (
          p:
          lib.hasPrefix "/" p
          && p != "/"
          && !(lib.hasInfix ".." p)
          && !(lib.hasInfix "//" p)
          && !(
            lib.hasPrefix "/boot" p
            || lib.hasPrefix "/var/lib/sbctl" p
            || lib.hasPrefix "/etc/nixos" p
            || lib.hasPrefix "/rpool" p
            || lib.hasPrefix "/tmp" p
            || lib.hasPrefix "/dev/nvme" p
            || lib.hasPrefix "/dev/sd" p
          )
        ) cfg.roCachePaths;
        message = "services.elysianL1CiRunner.roCachePaths must be absolute, traversal-free, and exclude host boot, secrets, devices, and rpool.";
      }
    ];

    users.groups.${cfg.runnerUser} = { };
    users.users.${cfg.runnerUser} = {
      isSystemUser = true;
      group = cfg.runnerUser;
      description = "Unprivileged L1 self-hosted CI runner";
    };

    systemd.services.elysian-l1-ci-runner = {
      description = "Isolated L1 self-hosted CI job lifecycle controller";
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = cfg.runnerUser;
        Group = cfg.runnerUser;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        ReadOnlyPaths = cfg.roCachePaths;
        ReadWritePaths = [ cfg.workRoot ];
        InaccessiblePaths = [
          "/boot"
          "/var/lib/sbctl"
          "/etc/nixos"
          "/rpool"
        ];
        RuntimeMaxSec = cfg.jobTimeoutSeconds;
        ExecStart = "${pkgs.coreutils}/bin/true";
      };
      environment = {
        ELYSIAN_CI_PREPARE = "${prepareScript}";
        ELYSIAN_CI_TEARDOWN = "${teardownScript}";
        ELYSIAN_CI_MAX_CONCURRENT = toString cfg.maxConcurrentJobs;
      };
    };
  };
}
