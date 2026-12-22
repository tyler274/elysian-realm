{
  config,
  lib,
  ...
}:

# Portable opt-in PhiLia093 (`crates/philia093`, derived from Edera Sprout, Apache-2.0)
# Boot-on-ZFS switchover module. Legacy option paths (`elysian.boot.useSprout`,
# `elysian.boot.sprout`, and `cyrene.boot.*`) remain supported via compatibility
# aliases.
#
# Safety gate:
#   `elysian.boot.usePhiLia093` (and its legacy `elysian.boot.useSprout` /
#   `cyrene.boot.usePhiLia093` / `cyrene.boot.useSprout` aliases) defaults to
#   `false` so existing Lanzaboote deployments remain untouched until explicitly
#   enabled by the operator.
let
  cfg = config.elysian.boot;
  philiaCfg = cfg.philia093;
in
{
  imports = [
    (lib.mkAliasOptionModule [ "cyrene" "boot" ] [ "elysian" "boot" ])
    (lib.mkRenamedOptionModule [ "elysian" "boot" "useSprout" ] [ "elysian" "boot" "usePhiLia093" ])
    (lib.mkRenamedOptionModule [ "elysian" "boot" "sprout" ] [ "elysian" "boot" "philia093" ])
  ];

  options.elysian.boot = {
    usePhiLia093 = lib.mkEnableOption ''
      PhiLia093 UEFI bootloader in place of Lanzaboote (opt-in; keep false until
      bare-metal switchover is explicitly approved by the owner)
    '';

    philia093 = {
      package = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = ''
          Package providing `share/philia093/philia093-x86_64.efi` or
          `share/sprout/sprout-x86_64.efi` (ignored when
          `elysian.boot.philia093.efiBinaryPath` is set).
        '';
      };

      efiBinaryPath = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = ''
          Direct path to a built `sprout.efi` binary (`x86_64-unknown-uefi`).
        '';
      };

      pkiBundle = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/sbctl";
        description = ''
          Secure Boot key store shared with `sbctl` (matches
          `boot.lanzaboote.pkiBundle` so switching bootloaders reuses enrolled
          PK/KEK/db keys).
        '';
      };

      configurationLimit = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = 20;
        description = "Maximum NixOS generations retained on the ESP.";
      };

      menuStyle = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "basic"
            "simple"
            "graphical"
          ]
        );
        default = "simple";
        description = "Boot menu style written to `sprout.toml`.";
      };

      blsStrictMode = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable strict BLS / systemd-boot compatibility mode in PhiLia093.";
      };

      drivers = lib.mkOption {
        type = lib.types.attrsOf (
          lib.types.submodule {
            options = {
              path = lib.mkOption {
                type = lib.types.path;
                description = "Path to an unsigned UEFI driver `.efi` binary to sign and load.";
              };
              provides = lib.mkOption {
                type = lib.types.nullOr (
                  lib.types.enum [
                    "any"
                    "filesystems"
                  ]
                );
                default = null;
                description = "Driver controller reconnection scope.";
              };
            };
          }
        );
        default = { };
        description = "UEFI drivers forwarded to `boot.sprout.drivers`.";
      };

      extraProfiles = lib.mkOption {
        type = lib.types.attrsOf (
          lib.types.submodule {
            options = {
              title = lib.mkOption {
                type = lib.types.str;
                description = "Display title in PhiLia093's boot menu.";
              };
              efiBinary = lib.mkOption {
                type = lib.types.path;
                description = "Signed/signable PE/EFI binary or UKI (e.g. Elysia kernel x86_64 EFI stub).";
              };
              sortKey = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "Optional BLS sort key.";
              };
              options = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                description = "Load options passed to the chainloaded EFI binary.";
              };
              initrd = lib.mkOption {
                type = lib.types.nullOr lib.types.path;
                default = null;
                description = "Optional initrd file copied to the ESP for this profile.";
              };
              devicetree = lib.mkOption {
                type = lib.types.nullOr lib.types.path;
                default = null;
                description = "Optional devicetree blob (ignored under Secure Boot).";
              };
            };
          }
        );
        default = { };
        description = ''
          Additional signed boot profiles installed alongside NixOS Linux
          generations (for example, `extraProfiles.elysia` for dual-kernel boot).
        '';
      };

      settings = lib.mkOption {
        type = lib.types.attrs;
        default = { };
        description = "Additional configuration tables merged into generated `sprout.toml`.";
      };
    };
  };

  config = lib.mkIf cfg.usePhiLia093 {
    # Explicitly disable Lanzaboote so only PhiLia093 owns `system.build.installBootLoader`.
    boot.lanzaboote.enable = lib.mkForce false;

    boot.sprout = {
      enable = true;
      pkiBundle = philiaCfg.pkiBundle;
      configurationLimit = philiaCfg.configurationLimit;
      menuStyle = philiaCfg.menuStyle;
      blsStrictMode = philiaCfg.blsStrictMode;
      drivers = philiaCfg.drivers;
      extraProfiles = philiaCfg.extraProfiles;
      settings = philiaCfg.settings;
    }
    # Avoid nested `lib.mkIf` inside `boot.sprout` (which `PhiLia093` defines via
    # `mkAliasOptionModule`), so raw `_type = "if"` values never reach option checks.
    // lib.optionalAttrs (philiaCfg.package != null) {
      package = philiaCfg.package;
    }
    // lib.optionalAttrs (philiaCfg.efiBinaryPath != null) {
      efiBinaryPath = philiaCfg.efiBinaryPath;
    };
  };
}
