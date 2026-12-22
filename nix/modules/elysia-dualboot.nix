{
  config,
  lib,
  ...
}:

# Portable opt-in Elysia + NixOS dual-boot module backed by PhiLia093
# (`nixosModules.philia093`, derived from Edera Sprout, Apache-2.0).
#
# Safety gate:
#   `elysian.dualboot.enable` defaults to `false` so existing Lanzaboote and
#   `elysian.boot.usePhiLia093 = false` (and legacy `useSprout = false`)
#   configurations remain completely untouched until explicitly opted in by the
#   operator.
let
  cfg = config.elysian.dualboot;

  # PhiLia093 accepts preset = "elysia" | "high-contrast" | "twilight" under [menu.theme].
  resolvedPreset = if cfg.menuTheme == "elysia-crystalline" then "elysia" else cfg.menuTheme;
in
{
  options.elysian.dualboot = {
    enable = lib.mkEnableOption ''
      portable PhiLia093 dual-boot Secure Boot setup for NixOS + Elysia (opt-in;
      defaults to false so existing Lanzaboote hosts remain untouched)
    '';

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = ''
        Optional PhiLia093 EFI package providing `share/philia093/philia093-<arch>.efi`
        or `share/sprout/sprout-<arch>.efi` (defaults to the module's own default
        when null).
      '';
    };

    efiBinaryPath = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional direct path to a prebuilt PhiLia093 UEFI binary.";
    };

    pkiBundle = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/sbctl";
      description = ''
        sbctl-compatible Secure Boot key bundle reused across bootloader
        switchovers (never modified by offline evaluation or VM tests).
      '';
    };

    configurationLimit = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = 20;
      description = "Maximum NixOS Linux generations retained on the ESP.";
    };

    menuStyle = lib.mkOption {
      type = lib.types.enum [
        "basic"
        "simple"
        "graphical"
      ];
      default = "graphical";
      description = "PhiLia093 boot menu style.";
    };

    menuTheme = lib.mkOption {
      type = lib.types.enum [
        "elysia-crystalline"
        "elysia"
        "high-contrast"
        "twilight"
      ];
      default = "elysia-crystalline";
      description = ''
        Declarative `[menu.theme]` preset (`"elysia-crystalline"` maps to
        PhiLia093's `"elysia"` preset).
      '';
    };

    menuTitle = lib.mkOption {
      type = lib.types.str;
      default = "PhiLia093 — Elysian Realm";
      description = "Title displayed in the graphical boot menu header.";
    };

    bootCounting = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Enable `systemd-bless-boot` boot counting (`+tries-done`) with automatic
          fallback to the last known-good generation on failed boot.
        '';
      };

      tries = lib.mkOption {
        type = lib.types.ints.positive;
        default = 3;
        description = "Boot attempts granted to each newly installed UKI generation.";
      };

      rebootOnError = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "no"
            "auto"
            "yes"
          ]
        );
        default = null;
        description = "Optional `reboot-on-error` directive in `loader.conf`.";
      };

      enableBlessBootService = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable `systemd-bless-boot.service` on successful multi-user boot.";
      };
    };

    tpm2 = {
      stablePcr5 = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Keep `philia093.toml` and `loader.conf` byte-identical across upgrades
          so TPM2 PCR 5 does not drift for ZFS/LUKS auto-unlock.
        '';
      };
    };

    rescueProfile = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Synthesize a signed NixOS rescue / ZFS-rollback UKI entry.";
      };

      id = lib.mkOption {
        type = lib.types.str;
        default = "rescue";
        description = "Identifier for the synthesized rescue entry.";
      };

      title = lib.mkOption {
        type = lib.types.str;
        default = "NixOS Rescue / ZFS Rollback";
        description = "Display title for the rescue entry.";
      };

      sortKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "zzz-rescue";
        description = "BLS sort key placing the rescue entry after normal generations.";
      };

      extraKernelParams = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "boot.shell_on_fail"
          "systemd.unit=rescue.target"
        ];
        description = "Extra kernel command-line parameters appended to the rescue UKI.";
      };

      installAsBlsUki = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Install the rescue UKI directly under `EFI/Linux/` for BLS autodiscovery.";
      };
    };

    elysia = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Register `extraProfiles.elysia` (`kind = \"elysia\"`) when an EFI binary or kernel is supplied.";
      };

      title = lib.mkOption {
        type = lib.types.str;
        default = "Elysia Kernel (x86_64)";
        description = "Display title for the signed Elysia entry.";
      };

      efiBinary = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "Path to the signable `elysia-x86_64.efi` PE32+ binary.";
      };

      sortKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "elysia";
        description = "Optional BLS sort key for the Elysia entry.";
      };

      options = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Optional load options passed to the chainloaded Elysia EFI binary.";
      };

      installAsBlsUki = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Install the Elysia UKI directly under `EFI/Linux/` when true.";
      };
    };

    extraProfiles = lib.mkOption {
      type = lib.types.attrs;
      default = { };
      description = "Additional profiles merged with `extraProfiles.elysia`.";
    };

    settings = lib.mkOption {
      type = lib.types.attrs;
      default = { };
      description = "Additional TOML tables merged into `philia093.toml`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.pkiBundle != "";
        message = "elysian.dualboot.pkiBundle must be a non-empty path (e.g. /var/lib/sbctl).";
      }
      {
        assertion = !(cfg.elysia.enable && cfg.elysia.efiBinary == null);
        message = "elysian.dualboot.elysia.enable requires elysian.dualboot.elysia.efiBinary to be set (or set elysian.dualboot.elysia.enable = false).";
      }
    ];

    boot.lanzaboote.enable = lib.mkForce false;

    boot.philia093 = {
      enable = true;
      pkiBundle = cfg.pkiBundle;
      configurationLimit = cfg.configurationLimit;
      menuStyle = cfg.menuStyle;
      package = lib.mkIf (cfg.package != null) cfg.package;
      efiBinaryPath = lib.mkIf (cfg.efiBinaryPath != null) cfg.efiBinaryPath;

      bootCounting = {
        enable = cfg.bootCounting.enable;
        tries = cfg.bootCounting.tries;
        rebootOnError = cfg.bootCounting.rebootOnError;
        enableBlessBootService = cfg.bootCounting.enableBlessBootService;
      };

      tpm2.stablePcr5 = cfg.tpm2.stablePcr5;

      rescueProfile = {
        enable = cfg.rescueProfile.enable;
        id = cfg.rescueProfile.id;
        title = cfg.rescueProfile.title;
        sortKey = cfg.rescueProfile.sortKey;
        extraKernelParams = cfg.rescueProfile.extraKernelParams;
        installAsBlsUki = cfg.rescueProfile.installAsBlsUki;
      };

      extraProfiles =
        cfg.extraProfiles
        // lib.optionalAttrs (cfg.elysia.enable && cfg.elysia.efiBinary != null) {
          elysia = {
            kind = "elysia";
            title = cfg.elysia.title;
            efiBinary = cfg.elysia.efiBinary;
            sortKey = cfg.elysia.sortKey;
            options = cfg.elysia.options;
            installAsBlsUki = cfg.elysia.installAsBlsUki;
          };
        };

      settings = lib.recursiveUpdate {
        menu.theme = {
          preset = resolvedPreset;
          title = cfg.menuTitle;
        };
      } cfg.settings;
    };
  };
}
