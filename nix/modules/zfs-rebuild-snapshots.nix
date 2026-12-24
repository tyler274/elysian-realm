{
  config,
  lib,
  pkgs,
  ...
}:

# Declarative ZFS pre-rebuild snapshots, retention pruning, and safe rollback
# CLI (`elysian.zfs.rebuildSnapshots`, DAB-726).
#
# Opt-in module (`enable = false` by default) so generic configurations and
# non-ZFS hosts remain completely untouched.
let
  cfg = config.elysian.zfs.rebuildSnapshots;

  datasetArgs = lib.concatMapStringsSep " " (ds: "--dataset ${lib.escapeShellArg ds}") cfg.datasets;

  excludeArgs = lib.concatMapStringsSep " " (
    ex: "--exclude-dataset ${lib.escapeShellArg ex}"
  ) cfg.excludeDatasets;

  rollbackCli = cfg.package;

  preRebuildWrapper = pkgs.writeShellScriptBin "elysian-rebuild" ''
    set -euo pipefail
    rollback_bin="${lib.getExe rollbackCli}"
    if command -v zfs >/dev/null 2>&1; then
      "$rollback_bin" snapshot \
        ${datasetArgs} \
        ${excludeArgs} \
        --prefix ${lib.escapeShellArg cfg.prefix} \
        --phase pre-rebuild \
        --apply
    else
      echo "elysian-rebuild: zfs command not found; skipping pre-rebuild snapshot" >&2
    fi
    exec nixos-rebuild "$@"
  '';
in
{
  options.elysian.zfs.rebuildSnapshots = {
    enable = lib.mkEnableOption ''
      declarative ZFS pre-rebuild snapshots, generation user properties,
      bounded retention pruning, and the elysian-zfs-rollback CLI
    '';

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../packages/zfs-rebuild-snapshots { };
      defaultText = lib.literalExpression "pkgs.callPackage ../packages/zfs-rebuild-snapshots { }";
      description = "Package providing the elysian-zfs-rollback CLI.";
    };

    datasets = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "rpool/nixos/root"
        "rpool/nixos/var"
        "rpool/nixos/home"
      ];
      description = ''
        Root ZFS datasets to snapshot recursively before and after NixOS
        rebuilds. Descendants matching `excludeDatasets` are skipped.
      '';
    };

    excludeDatasets = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "rpool/nixos/var/cache"
        "rpool/nixos/var/tmp"
      ];
      description = ''
        ZFS datasets (and their child datasets) excluded from rebuild snapshots,
        such as caches, temporary files, or bulky regenerable trees.
      '';
    };

    retentionDays = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 14;
      description = ''
        Maximum age in days for managed rebuild snapshots before pruning.
        At least `minKeep` newest rebuild snapshots per dataset are always kept.
      '';
    };

    minKeep = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 5;
      description = ''
        Minimum number of newest rebuild snapshots per dataset guaranteed to
        survive retention pruning regardless of age.
      '';
    };

    prefix = lib.mkOption {
      type = lib.types.str;
      default = "elysian-rebuild";
      description = ''
        Snapshot name prefix used for generated checkpoints
        (`@<prefix>-gen-<N>-<YYYYMMDD-HHMMSS>`). Only snapshots with this prefix
        are eligible for automatic retention pruning.
      '';
    };

    enablePreRebuildWrapper = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Install the `elysian-rebuild` wrapper script that records an explicit
        `org.elysian:phase=pre-rebuild` checkpoint before invoking
        `nixos-rebuild "$@"`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.datasets != [ ];
        message = "elysian.zfs.rebuildSnapshots.datasets must not be empty when enabled.";
      }
      {
        assertion = builtins.match "^[A-Za-z0-9._-]+$" cfg.prefix != null;
        message = "elysian.zfs.rebuildSnapshots.prefix must match ^[A-Za-z0-9._-]+$.";
      }
      {
        assertion = lib.all (ds: ds != "") cfg.datasets;
        message = "elysian.zfs.rebuildSnapshots.datasets must not contain empty entries.";
      }
      {
        assertion = lib.all (ex: ex != "") cfg.excludeDatasets;
        message = "elysian.zfs.rebuildSnapshots.excludeDatasets must not contain empty entries.";
      }
    ];

    environment.systemPackages = [
      rollbackCli
    ]
    ++ lib.optional cfg.enablePreRebuildWrapper preRebuildWrapper;

    system.activationScripts.elysian-zfs-rebuild-snapshot = {
      deps = [ "specialfs" ];
      text = ''
        if [ -x /run/current-system/sw/bin/zfs ] || command -v zfs >/dev/null 2>&1; then
          export PATH="${lib.makeBinPath [ pkgs.zfs ]}:$PATH"
          existing=""
          for ds in ${lib.concatMapStringsSep " " lib.escapeShellArg cfg.datasets}; do
            if zfs list -H -o name "$ds" >/dev/null 2>&1; then
              existing="$existing --dataset $ds"
            fi
          done
          if [ -n "$existing" ]; then
            sys_path="$(readlink -f /run/current-system 2>/dev/null || printf '%s' "$systemConfig")"
            gen_num=0
            if [ -L /nix/var/nix/profiles/system ]; then
              gen_link="$(readlink /nix/var/nix/profiles/system)"
              # Parse the generation number with shell expansion only. The
              # activation PATH has no sed, and adding one would be a new
              # dependency for a single pattern match.
              gen_parsed="''${gen_link##*system-}"
              gen_parsed="''${gen_parsed%-link}"
              case "$gen_parsed" in
                "" | *[!0-9]*) ;;
                *) gen_num="$gen_parsed" ;;
              esac
            fi
            kernel_rel="$(uname -r 2>/dev/null || echo unknown)"
            # shellcheck disable=SC2086
            ${lib.getExe rollbackCli} snapshot \
              $existing \
              ${excludeArgs} \
              --prefix ${lib.escapeShellArg cfg.prefix} \
              --gen "$gen_num" \
              --system "$sys_path" \
              --kernel "$kernel_rel" \
              --phase switch \
              --prune \
              --retention-days ${toString cfg.retentionDays} \
              --min-keep ${toString cfg.minKeep} \
              --apply || echo "elysian-zfs-rebuild-snapshot: warning: snapshot step failed" >&2
          fi
        fi
      '';
    };
  };
}
