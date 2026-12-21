{
  config,
  lib,
  ...
}:

# Portable opt-in PhiLia093 (`crates/philia093`, derived from Edera Sprout, Apache-2.0)
# Boot-on-ZFS switchover module. Option keys (`useSprout`, `sprout`, `boot.sprout`)
# remain unchanged for backward compatibility.
#
# Safety gate:
#   `elysian.boot.useSprout` (and its `cyrene.boot.useSprout` alias) defaults to
#   `false` so existing Lanzaboote deployments remain untouched until explicitly
#   enabled by the operator.
let
  cfg = config.elysian.boot;
  sproutCfg = cfg.sprout;
in
{
  imports = [
    (lib.mkAliasOptionModule [ "cyrene" "boot" ] [ "elysian" "boot" ])
  ];

  options.elysian.boot = {
    useSprout = lib.mkEnableOption ''
      PhiLia093 UEFI bootloader in place of Lanzaboote (opt-in; keep false until
      bare-metal switchover is explicitly approved by the owner)
    '';

    sprout = {
      package = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = ''
          Package providing `share/sprout/sprout-x86_64.efi` (ignored when
          `elysian.boot.sprout.efiBinaryPath` is set).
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
          generations (for example, `extraProfiles.moss` for dual-kernel boot).
        '';
      };

      settings = lib.mkOption {
        type = lib.types.attrs;
        default = { };
        description = "Additional configuration tables merged into generated `sprout.toml`.";
      };
    };
  };

  config = lib.mkIf cfg.useSprout {
    # Explicitly disable Lanzaboote so only PhiLia093 owns `system.build.installBootLoader`.
    boot.lanzaboote.enable = lib.mkForce false;

    boot.sprout = {
      enable = true;
      pkiBundle = sproutCfg.pkiBundle;
      configurationLimit = sproutCfg.configurationLimit;
      menuStyle = sproutCfg.menuStyle;
      blsStrictMode = sproutCfg.blsStrictMode;
      package = lib.mkIf (sproutCfg.package != null) sproutCfg.package;
      efiBinaryPath = lib.mkIf (sproutCfg.efiBinaryPath != null) sproutCfg.efiBinaryPath;
      drivers = sproutCfg.drivers;
      extraProfiles = sproutCfg.extraProfiles;
      settings = sproutCfg.settings;
    };
  };
}
