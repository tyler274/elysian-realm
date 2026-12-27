# Opt-in zero-IFD NixOS module for clean-room vGSP mediated GPU sharing
# (DAB-1833). Defaults to `enable = false` so importing is side-effect free.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.vgsp;

  profileMiB = {
    "4G" = 4096;
    "8G" = 8192;
    "12G" = 12288;
  };

  selectedMiB = profileMiB.${cfg.profile};
  totalBudgetMiB = 24576;

  normalizedDevices = map lib.toLower cfg.deviceIds;
  deniedStorageIds = [
    "144d:a80a"
    "144d:a80c"
  ];
  rtx4090Ids = [
    "10de:2684"
    "10de:22ba"
  ];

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
    && low != "/boot"
    && !(lib.hasPrefix "/boot/" low)
    && low != "/dev"
    && !(lib.hasPrefix "/dev/" low)
    && low != "/etc"
    && !(lib.hasPrefix "/etc/" low)
    && low != "/proc"
    && !(lib.hasPrefix "/proc/" low)
    && low != "/sys"
    && !(lib.hasPrefix "/sys/" low)
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && !(lib.hasPrefix "/var/lib/sbctl" low);

  isValidDeviceId =
    id:
    builtins.match "[0-9a-f]{4}:[0-9a-f]{4}" id != null
    && !(lib.hasPrefix "0000:" id)
    && !(lib.hasPrefix "ffff:" id)
    && !(lib.hasSuffix ":0000" id)
    && !(lib.hasSuffix ":ffff" id);

  isProtectedPool =
    pool:
    let
      low = lib.toLower pool;
      stripped = lib.removePrefix "/" low;
    in
    stripped == "rpool"
    || lib.hasPrefix "rpool/" stripped
    || lib.hasPrefix "rpool@" stripped
    || lib.hasPrefix "rpool:" stripped;

  isProtectedBootMount =
    mount:
    let
      low = lib.toLower mount;
    in
    low == "/boot" || lib.hasPrefix "/boot/" low || lib.hasInfix "/../boot" low;
in
{
  options.elysian.vgsp = {
    enable = lib.mkEnableOption "clean-room Elysia vGSP mediated GPU sharing control plane";

    profile = lib.mkOption {
      type = lib.types.enum [
        "4G"
        "8G"
        "12G"
      ];
      default = "4G";
      description = "VRAM slice profile allocated per mediated vGSP instance.";
    };

    maxInstances = lib.mkOption {
      type = lib.types.ints.between 1 6;
      default = 1;
      description = "Maximum concurrent mediated vGSP instances.";
    };

    hostReserveMiB = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 0;
      description = "VRAM reserved for the host compositor and control plane in MiB.";
    };

    optInMediated = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Explicit operator opt-in required for mediated RTX 4090 attachment.";
    };

    hostRestoreArmed = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Confirms host restore trap and FLR rollback are armed before mediated attach.";
    };

    deviceIds = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "PCI vendor:device IDs configured for mediated vGSP policy verification.";
    };

    backingPool = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Optional backing ZFS pool checked against the M28.6 denylist.";
    };

    backingMount = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Optional backing mount path checked against the protected /boot denylist.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/elysian/vgsp";
      description = "Absolute non-root runtime state directory for vGSP slice metadata.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.stateDir;
        message = "elysian.vgsp.stateDir must be a safe absolute non-root path outside /boot, /dev, /etc, /proc, /sys, /tmp, and /var/lib/sbctl.";
      }
      {
        assertion = lib.all isValidDeviceId normalizedDevices;
        message = "elysian.vgsp.deviceIds entries must be valid non-zero, non-wildcard vvvv:dddd hex identifiers.";
      }
      {
        assertion = !(lib.any (id: builtins.elem id deniedStorageIds) normalizedDevices);
        message = "elysian.vgsp.deviceIds unconditionally blocks host NVMe storage IDs 144d:a80a and 144d:a80c (M28.6 denylist).";
      }
      {
        assertion =
          !(lib.any (id: builtins.elem id rtx4090Ids) normalizedDevices)
          || (cfg.optInMediated && cfg.hostRestoreArmed);
        message = "elysian.vgsp mediated RTX 4090 (10de:2684/10de:22ba) requires both optInMediated = true and hostRestoreArmed = true.";
      }
      {
        assertion = cfg.backingPool == "" || !(isProtectedPool cfg.backingPool);
        message = "elysian.vgsp.backingPool must not reference the protected rpool dataset (M28.6 denylist).";
      }
      {
        assertion =
          cfg.backingMount == ""
          || (isSafeAbsPath cfg.backingMount && !(isProtectedBootMount cfg.backingMount));
        message = "elysian.vgsp.backingMount must be a safe absolute path outside protected /boot and host system directories (M28.6 denylist).";
      }
      {
        assertion = cfg.maxInstances * selectedMiB + cfg.hostReserveMiB <= totalBudgetMiB;
        message = "elysian.vgsp slice allocation (maxInstances * profile + hostReserveMiB) exceeds the 24576 MiB budget.";
      }
    ];

    environment.etc."elysian/vgsp-policy.json".text = builtins.toJSON {
      schema = "elysian-vgsp-policy/v1";
      profile = cfg.profile;
      profileMiB = selectedMiB;
      maxInstances = cfg.maxInstances;
      hostReserveMiB = cfg.hostReserveMiB;
      optInMediated = cfg.optInMediated;
      hostRestoreArmed = cfg.hostRestoreArmed;
      deviceIds = normalizedDevices;
      stateDir = cfg.stateDir;
    };
  };
}
