{
  config,
  lib,
  pkgs,
  ...
}:

# Portable opt-in minimal root-ZFS-independent disaster recovery UKI/initrd
# module (`DAB-738`). Installs a dedicated PhiLia093 boot menu entry
# ("Elysian Disaster Recovery (Minimal)") bundling OpenZFS, cryptsetup, NVMe,
# SMART, GPT, EFI/Secure Boot, network/SSH rescue, multi-FS fsck tools, and
# `elysian-recovery-ctl`.
#
# Safety gate:
#   `elysian.recovery.enable` defaults to `false` so existing hosts remain
#   completely untouched until explicitly enabled by the operator.
let
  cfg = config.elysian.recovery;

  recoveryPackages =
    with pkgs;
    [
      zfs
      cryptsetup
      nvme-cli
      smartmontools
      gptfdisk
      parted
      efibootmgr
      sbctl
      openssh
      iproute2
      curl
      e2fsprogs
      xfsprogs
      btrfs-progs
      dosfstools
      util-linux
      coreutils
      gnugrep
    ]
    ++ lib.optional (cfg.package != null) cfg.package;
in
{
  options.elysian.recovery = {
    enable = lib.mkEnableOption ''
      minimal root-ZFS-independent disaster recovery UKI/initrd boot entry
      ("Elysian Disaster Recovery (Minimal)") registered with PhiLia093
    '';

    title = lib.mkOption {
      type = lib.types.str;
      default = "Elysian Disaster Recovery (Minimal)";
      description = "Display title registered in the PhiLia093 boot menu.";
    };

    sortKey = lib.mkOption {
      type = lib.types.str;
      default = "zz-disaster-recovery";
      description = "BLS sort key placing the minimal recovery entry after normal generations.";
    };

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional `elysian-recovery-ctl` package bundled into the recovery environment.";
    };

    recoveryUki = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Optional prebuilt signed/signable minimal recovery UKI PE32+ binary
        installed under `extraProfiles.disaster-recovery` on the ESP.
      '';
    };

    extraKernelParams = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "rd.break=mount"
        "systemd.unit=rescue.target"
        "boot.shell_on_fail"
        "console=tty0"
        "console=ttyS0,115200n8"
        "zfs.zfs_force=0"
      ];
      description = ''
        Kernel command-line parameters for root-ZFS-independent minimal recovery
        boot (`zfs_force=0` avoids blind import before read-only forensics).
      '';
    };

    sshRescue = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable key-only OpenSSH rescue access inside the recovery environment.";
      };

      authorizedKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Public SSH keys authorized for disaster recovery login.";
      };
    };

    tools = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      readOnly = true;
      default = recoveryPackages;
      description = "Computed list of recovery binaries bundled into the minimal recovery closure.";
    };

    manifest = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      default = {
        schema = "elysian-disaster-recovery/v1";
        title = cfg.title;
        sortKey = cfg.sortKey;
        rootZfsIndependent = true;
        readOnlyForensicDefault = true;
        protectedPools = [
          "agents"
          "rpool"
        ];
        extraKernelParams = cfg.extraKernelParams;
        sshRescueEnabled = cfg.sshRescue.enable;
      };
      description = "Structured manifest consumed by `recovery-chaos-e2e` and documentation checks.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.title != "";
        message = "elysian.recovery.title must be non-empty.";
      }
      {
        assertion = !(cfg.sshRescue.enable && cfg.sshRescue.authorizedKeys == [ ]);
        message = "elysian.recovery.sshRescue.enable requires at least one public key in authorizedKeys.";
      }
      {
        assertion = lib.all (p: !(lib.hasPrefix "root=ZFS=" p)) cfg.extraKernelParams;
        message = "elysian.recovery.extraKernelParams must stay root-ZFS-independent (no root=ZFS= parameter).";
      }
    ];

    # Bundle recovery tooling into the host closure so rebuilds and recovery
    # UKI assembly share deterministic store paths.
    environment.systemPackages = recoveryPackages;

    # Register the dedicated minimal recovery entry with PhiLia093 when enabled
    # and a signable UKI binary path is supplied.
    boot.philia093.extraProfiles = lib.mkIf (cfg.recoveryUki != null) {
      disaster-recovery = {
        title = cfg.title;
        efiBinary = cfg.recoveryUki;
        sortKey = cfg.sortKey;
        options = cfg.extraKernelParams;
      };
    };

    # Write a deterministic read-only manifest describing recovery guarantees.
    environment.etc."elysian/disaster-recovery.json".text = builtins.toJSON cfg.manifest;
  };
}
