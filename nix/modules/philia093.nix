{
  config,
  lib,
  options,
  ...
}:

# Portable PhiLia093 (`crates/philia093`, derived from Edera Sprout, Apache-2.0)
# Boot-on-ZFS default bootloader module. Legacy option paths
# (`elysian.boot.useSprout`, `elysian.boot.sprout`, and `cyrene.boot.*`) remain
# supported via compatibility aliases.
#
# Default policy:
#   `elysian.boot.usePhiLia093` (and its legacy `elysian.boot.useSprout` /
#   `cyrene.boot.usePhiLia093` / `cyrene.boot.useSprout` aliases) defaults to
#   `true` in `elysian-realm` so PhiLia093 is enabled out of the box. Set
#   `elysian.boot.usePhiLia093 = false;` to opt out to Lanzaboote. Note that
#   Cyrene's separate `nixos` host config controls its own bare-metal Stage 1
#   preflight (`usePhiLia093Default = false`).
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
    usePhiLia093 = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        PhiLia093 UEFI bootloader in place of Lanzaboote (enabled by default in
        `elysian-realm`; set to `false` to opt out to Lanzaboote).
      '';
    };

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
    # Explicitly disable Lanzaboote (when its module is imported) and
    # systemd-boot so only PhiLia093 owns `system.build.installBootLoader`.
    boot = {
      loader.systemd-boot.enable = lib.mkForce false;

      philia093 = {
        enable = lib.mkDefault true;
        pkiBundle = lib.mkDefault philiaCfg.pkiBundle;
        configurationLimit = lib.mkDefault philiaCfg.configurationLimit;
        menuStyle = lib.mkDefault philiaCfg.menuStyle;
        blsStrictMode = lib.mkDefault philiaCfg.blsStrictMode;
        drivers = lib.mkDefault philiaCfg.drivers;
        extraProfiles = lib.mkDefault philiaCfg.extraProfiles;
        settings = lib.mkDefault philiaCfg.settings;
      }
      # Avoid nested `lib.mkIf` inside `boot.philia093` so raw `_type = "if"`
      # values never reach option checks.
      // lib.optionalAttrs (philiaCfg.package != null) {
        package = philiaCfg.package;
      }
      // lib.optionalAttrs (philiaCfg.efiBinaryPath != null) {
        efiBinaryPath = philiaCfg.efiBinaryPath;
      };
    }
    // lib.optionalAttrs (options.boot ? lanzaboote) {
      lanzaboote.enable = lib.mkForce false;
    };
  };
}
