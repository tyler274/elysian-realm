# Opt-in declarative zero-IFD NixOS module wiring Wine/Proton Windows/GDK
# prefixes onto Elysia's native primitives with safe Linux fallbacks (DAB-1717).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.winCompat;

  isSafeAbsPath =
    p:
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && builtins.match "/[A-Za-z0-9_./-]+" p != null
    && p != "/dev"
    && !(lib.hasPrefix "/dev/" p)
    && p != "/etc"
    && !(lib.hasPrefix "/etc/" p)
    && p != "/boot"
    && !(lib.hasPrefix "/boot/" p)
    && p != "/proc"
    && !(lib.hasPrefix "/proc/" p)
    && p != "/sys"
    && !(lib.hasPrefix "/sys/" p)
    && !(lib.hasPrefix "/var/lib/sbctl" p);

  isSafeDataset =
    ds:
    builtins.match "[A-Za-z0-9_-]+(/[A-Za-z0-9_.-]+)+" ds != null
    && !(lib.hasInfix ".." ds)
    && !(lib.hasInfix "/./" ds);
in
{
  options.elysian.winCompat = {
    enable = lib.mkEnableOption "native Elysia Windows/GDK compatibility runtime wiring";

    prefixRoot = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/elysian/win-prefixes";
      description = "Absolute non-root directory storing Wine/Proton prefixes.";
    };

    zfsDataset = lib.mkOption {
      type = lib.types.str;
      default = "rpool/win-prefixes";
      description = "ZFS dataset expected to use casesensitivity=insensitive for Windows prefixes.";
    };

    ntsyncMode = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "elysia-ntsync"
        "linux-fallback"
      ];
      default = "auto";
      description = "Synchronization backend policy (elysia-ntsync + IOCP or Linux fallback).";
    };

    pipewireAbi = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Route Windows audio through elysian-libpipewire-abi (M38).";
    };

    rtHidraw = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable bounded RT hidraw queue wiring for DualSense/GameInput devices.";
    };

    hidrawQueueDepth = lib.mkOption {
      type = lib.types.ints.between 1 256;
      default = 64;
      description = "Maximum bounded RT hidraw report queue depth (1..=256).";
    };

    useElyMalloc = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Optionally enable ElyMalloc integration for Windows compat helper processes.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.prefixRoot;
        message = "elysian.winCompat.prefixRoot must be an absolute non-root path without '..' or '//' or system prefixes.";
      }
      {
        assertion = isSafeDataset cfg.zfsDataset;
        message = "elysian.winCompat.zfsDataset must be a valid nested ZFS dataset name without '..'.";
      }
    ];

    environment.variables = {
      ELYSIAN_WIN_PREFIX_ROOT = cfg.prefixRoot;
      ELYSIAN_WIN_ZFS_DATASET = cfg.zfsDataset;
      ELYSIAN_WIN_ZFS_CASE_INSENSITIVE = "1";
      ELYSIAN_WIN_NTSYNC_MODE = cfg.ntsyncMode;
      ELYSIAN_WIN_PIPEWIRE_ABI = if cfg.pipewireAbi then "1" else "0";
      ELYSIAN_WIN_RT_HIDRAW = if cfg.rtHidraw then "1" else "0";
      ELYSIAN_WIN_HIDRAW_QUEUE_DEPTH = toString cfg.hidrawQueueDepth;
      ELYSIAN_WIN_USE_ELYMALLOC = if cfg.useElyMalloc then "1" else "0";
    };
  };
}
