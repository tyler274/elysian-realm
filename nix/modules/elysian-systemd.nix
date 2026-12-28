# Opt-in declarative zero-IFD NixOS module providing Elysia's clean-room
# systemd/udev drop-in replacement overlay (DAB-2006, Milestone M47.6).
# Defaults to `enable = false` so importing this module on L0 Cyrene is a no-op.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.systemd;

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
    && !(lib.hasPrefix "/var/lib/sbctl" low);
in
{
  options.elysian.systemd = {
    enable = lib.mkEnableOption "clean-room Elysia systemd/udev drop-in replacement overlay";

    overlayMode = lib.mkOption {
      type = lib.types.enum [
        "ld-library-path"
        "etc-ld-nix-so"
        "package-override"
      ];
      default = "ld-library-path";
      description = "Mechanism used to inject elysian-libsystemd-abi and elysian-libudev-abi.";
    };

    libDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/lib";
      description = "Safe absolute directory containing libsystemd.so.0 and libudev.so.1 overlays.";
    };

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package override assigned to systemd.package when overlayMode == package-override.";
    };

    usePam = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable OpenSSH UsePAM = true integration for L1 testing with elysian-systemd-nss-pam.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.libDir;
        message = "elysian.systemd.libDir must be a safe absolute non-root path.";
      }
      {
        assertion = cfg.overlayMode != "package-override" || cfg.package != null;
        message = "elysian.systemd.package must be set when overlayMode is package-override.";
      }
    ];

    environment.variables = lib.mkMerge [
      {
        ELYSIAN_SYSTEMD_OVERLAY_MODE = cfg.overlayMode;
        ELYSIAN_SYSTEMD_LIB_DIR = cfg.libDir;
      }
      (lib.mkIf (cfg.overlayMode == "ld-library-path") {
        LD_LIBRARY_PATH = cfg.libDir;
      })
      (lib.mkIf (cfg.overlayMode == "etc-ld-nix-so") {
        ELYSIAN_LD_NIX_SO_OVERRIDE = "1";
      })
    ];

    systemd.package = lib.mkIf (cfg.overlayMode == "package-override" && cfg.package != null) (
      lib.mkForce cfg.package
    );

    services.openssh.settings.UsePAM = lib.mkIf cfg.usePam true;
  };
}
