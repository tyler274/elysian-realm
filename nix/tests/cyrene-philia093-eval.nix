# Automated verification derivations for Cyrene's PhiLia093 default bootloader switchover (TYL-155 / DAB-709 / DAB-1337):
#
#   - `evalCheck`: evaluates Cyrene-shaped NixOS configurations with default
#     `true` (PhiLia093 enabled zero-config), explicit opt-out
#     `elysian.boot.usePhiLia093 = false` and legacy `elysian.boot.useSprout = false`
#     (Lanzaboote), `elysian.boot.usePhiLia093 = true`, legacy
#     `elysian.boot.useSprout = true`, and legacy `cyrene.boot.useSprout = true`
#     (PhiLia093 + ZFS rpool encryption + configurationLimit=20 + extraProfiles.elysia),
#     asserting module contracts and exporting the evaluated `sprout-nixos-static.json`.
#   - `elyldToolCheck`: builds `sprout-nixos-tool` from `inputs.philia093` with
#     Cyrene's `elyld-ld` stdenv linker overlay and verifies `Linker: ElyLD ` in `.comment`.
#   - `ovmfTest`: wrapped `cyrene-sprout-ovmf-test` runner that exercises
#     `sprout-nixos-tool` + headless OVMF enforcing Secure Boot + `swtpm` using
#     strictly ephemeral test keys (never touching `/var/lib/sbctl`).
{
  pkgs,
  nixpkgs,
  inputs,
  system ? "x86_64-linux",
}:

let
  lib = nixpkgs.lib;

  dummySproutEfi = pkgs.writeText "dummy-sprout-x86_64.efi" "placeholder-sprout";
  dummyElysiaEfi = pkgs.writeText "dummy-elysia-x86_64.efi" "placeholder-elysia";

  philiaInput = inputs.philia093 or inputs.sprout;

  mkCyreneBootConfig =
    extraModule:
    nixpkgs.lib.nixosSystem {
      inherit system;
      specialArgs = { inherit inputs; };
      modules = [
        inputs.lanzaboote.nixosModules.lanzaboote
        philiaInput.nixosModules.sprout
        ../modules/philia093.nix
        (
          { config, lib, ... }:
          {
            fileSystems."/" = {
              device = "rpool/nixos/root";
              fsType = "zfs";
            };
            fileSystems."/boot" = {
              device = "/dev/disk/by-label/EFI";
              fsType = "vfat";
            };
            networking.hostId = "69e5e3ea";
            boot.supportedFilesystems = [ "zfs" ];
            boot.initrd.supportedFilesystems = [ "zfs" ];
            boot.zfs.forceImportRoot = true;
            boot.zfs.requestEncryptionCredentials = [ "rpool" ];
            boot.kernelParams = [ "console=tty1" ];
            boot.loader = {
              efi = {
                efiSysMountPoint = "/boot";
                canTouchEfiVariables = true;
              };
              systemd-boot = {
                enable = lib.mkForce false;
                configurationLimit = 20;
              };
            };
            boot.lanzaboote = {
              enable = lib.mkDefault (!config.elysian.boot.usePhiLia093);
              pkiBundle = "/var/lib/sbctl";
            };
            system.stateVersion = "25.11";
          }
        )
        extraModule
      ];
    };

  defaultOnSystem = mkCyreneBootConfig { };

  explicitOffSystem = mkCyreneBootConfig {
    elysian.boot.usePhiLia093 = false;
  };

  legacyOffSystem = mkCyreneBootConfig {
    elysian.boot.useSprout = false;
  };

  philiaEnabledSystem = mkCyreneBootConfig {
    elysian.boot = {
      usePhiLia093 = true;
      philia093 = {
        efiBinaryPath = dummySproutEfi;
        pkiBundle = "/var/lib/sbctl";
        configurationLimit = 20;
        menuStyle = "simple";
        extraProfiles.elysia = {
          title = "Elysia Kernel (x86_64)";
          efiBinary = dummyElysiaEfi;
          sortKey = "elysia";
          options = [ "console=ttyS0" ];
        };
      };
    };
  };

  legacyElysianEnabledSystem = mkCyreneBootConfig {
    elysian.boot = {
      useSprout = true;
      sprout = {
        efiBinaryPath = dummySproutEfi;
        pkiBundle = "/var/lib/sbctl";
        configurationLimit = 20;
        menuStyle = "simple";
        extraProfiles.elysia = {
          title = "Elysia Kernel (x86_64)";
          efiBinary = dummyElysiaEfi;
          sortKey = "elysia";
          options = [ "console=ttyS0" ];
        };
      };
    };
  };

  sproutEnabledSystem = mkCyreneBootConfig {
    cyrene.boot = {
      useSprout = true;
      sprout = {
        efiBinaryPath = dummySproutEfi;
        pkiBundle = "/var/lib/sbctl";
        configurationLimit = 20;
        menuStyle = "simple";
        extraProfiles.elysia = {
          title = "Elysia Kernel (x86_64)";
          efiBinary = dummyElysiaEfi;
          sortKey = "elysia";
          options = [ "console=ttyS0" ];
        };
      };
    };
  };

  evalCheck =
    assert defaultOnSystem.config.elysian.boot.usePhiLia093 == true;
    assert defaultOnSystem.config.elysian.boot.useSprout == true;
    assert defaultOnSystem.config.cyrene.boot.usePhiLia093 == true;
    assert defaultOnSystem.config.cyrene.boot.useSprout == true;
    assert defaultOnSystem.config.boot.lanzaboote.enable == false;
    assert defaultOnSystem.config.boot.loader.systemd-boot.enable == false;
    assert defaultOnSystem.config.boot.sprout.enable == true;
    assert explicitOffSystem.config.elysian.boot.usePhiLia093 == false;
    assert explicitOffSystem.config.elysian.boot.useSprout == false;
    assert explicitOffSystem.config.cyrene.boot.usePhiLia093 == false;
    assert explicitOffSystem.config.cyrene.boot.useSprout == false;
    assert explicitOffSystem.config.boot.lanzaboote.enable == true;
    assert explicitOffSystem.config.boot.sprout.enable == false;
    assert legacyOffSystem.config.elysian.boot.usePhiLia093 == false;
    assert legacyOffSystem.config.boot.lanzaboote.enable == true;
    assert legacyOffSystem.config.boot.sprout.enable == false;
    assert philiaEnabledSystem.config.elysian.boot.usePhiLia093 == true;
    assert philiaEnabledSystem.config.boot.lanzaboote.enable == false;
    assert philiaEnabledSystem.config.boot.sprout.enable == true;
    assert philiaEnabledSystem.config.boot.sprout.pkiBundle == "/var/lib/sbctl";
    assert philiaEnabledSystem.config.boot.sprout.configurationLimit == 20;
    assert philiaEnabledSystem.config.boot.sprout.menuStyle == "simple";
    assert philiaEnabledSystem.config.boot.sprout.extraProfiles ? elysia;
    assert legacyElysianEnabledSystem.config.elysian.boot.usePhiLia093 == true;
    assert legacyElysianEnabledSystem.config.boot.lanzaboote.enable == false;
    assert legacyElysianEnabledSystem.config.boot.sprout.enable == true;
    assert legacyElysianEnabledSystem.config.boot.sprout.extraProfiles ? elysia;
    assert sproutEnabledSystem.config.elysian.boot.usePhiLia093 == true;
    assert sproutEnabledSystem.config.cyrene.boot.useSprout == true;
    assert sproutEnabledSystem.config.boot.lanzaboote.enable == false;
    assert sproutEnabledSystem.config.boot.sprout.enable == true;
    assert sproutEnabledSystem.config.boot.loader.systemd-boot.enable == false;
    assert sproutEnabledSystem.config.boot.sprout.pkiBundle == "/var/lib/sbctl";
    assert sproutEnabledSystem.config.boot.sprout.configurationLimit == 20;
    assert sproutEnabledSystem.config.boot.sprout.menuStyle == "simple";
    assert sproutEnabledSystem.config.boot.zfs.forceImportRoot == true;
    assert sproutEnabledSystem.config.boot.zfs.requestEncryptionCredentials == [ "rpool" ];
    assert sproutEnabledSystem.config.boot.sprout.extraProfiles ? elysia;
    pkgs.runCommand "cyrene-sprout-eval-check"
      {
        nativeBuildInputs = [ pkgs.python3 ];
      }
      ''
        mkdir -p "$out"
        installer="${sproutEnabledSystem.config.system.build.installBootLoader}"
        test -x "$installer"
        python3 - "$installer" "$out/sprout-nixos-static.json" <<'PY'
        import json
        from pathlib import Path
        import re
        import shutil
        import sys

        installer_text = Path(sys.argv[1]).read_text(encoding="utf-8")
        m = re.search(r"(/nix/store/[a-z0-9]+-(?:philia093|sprout)-nixos-static\.json)", installer_text)
        assert m, "Could not locate philia093/sprout-nixos-static.json reference in installBootLoader"
        static_path = Path(m.group(1))
        data = json.loads(static_path.read_text(encoding="utf-8"))
        assert data["arch"] == "x86_64", data
        assert data["configuration_limit"] == 20, data
        assert data["menu_style"] == "simple", data
        profiles = {p["id"]: p for p in data["extra_profiles"]}
        assert "elysia" in profiles, data
        assert profiles["elysia"]["title"] == "Elysia Kernel (x86_64)", profiles["elysia"]
        assert profiles["elysia"]["options"] == ["console=ttyS0"], profiles["elysia"]
        shutil.copyfile(static_path, sys.argv[2])
        print("PASS: Cyrene-shaped Sprout NixOS evaluation + static manifest verified")
        PY
      '';

  # Verify sprout-nixos-tool builds, passes tests, and links cleanly under
  # ElyLD (zero-IFD `elyld-zero-ifd.nix` -> `elyld-ld` setup-hook).
  pkgsWithElyld = import nixpkgs {
    inherit system;
    config.allowUnfree = true;
    overlays = [
      (import ../overlays/elyld-zero-ifd.nix { elyld = inputs.elyld; })
    ];
  };

  sproutNixosToolElyld = pkgsWithElyld.rustPlatform.buildRustPackage {
    pname = "sprout-nixos-tool-elyld";
    version = "0.0.31";
    src = "${philiaInput}/crates/nixos-tool";
    cargoLock.lockFile = "${philiaInput}/crates/nixos-tool/Cargo.lock";
    nativeBuildInputs = [ pkgsWithElyld.elyld-ld ];
    # Matches Cyrene's modules/nixos/wild.nix collect2 `-B` linker injection.
    NIX_CFLAGS_LINK = "-B${pkgsWithElyld.elyld-ld}/ld-prefix";
    NIX_CFLAGS_LINK_FOR_BUILD = "-B${pkgsWithElyld.elyld-ld}/ld-prefix";
  };

  elyldToolCheck =
    pkgsWithElyld.runCommand "sprout-nixos-tool-elyld-check"
      {
        nativeBuildInputs = [ pkgsWithElyld.binutils-unwrapped ];
      }
      ''
        bin="${sproutNixosToolElyld}/bin/sprout-nixos-tool"
        test -x "$bin"
        "$bin" --help >/dev/null
        readelf -p .comment "$bin" | tee "$out"
        grep -q "Linker: ElyLD " "$out"
      '';

  ovmfTest = pkgs.writeShellScriptBin "cyrene-sprout-ovmf-test" ''
    export PATH="${
      lib.makeBinPath [
        philiaInput.packages.${system}.sprout-nixos-tool
        pkgs.python3
        pkgs.python3Packages.virt-firmware
        pkgs.qemu_kvm
        pkgs.swtpm
        pkgs.sbsigntool
        pkgs.sbctl
        pkgs.dosfstools
        pkgs.mtools
        pkgs.parted
        pkgs.openssl
        pkgs.coreutils
      ]
    }:$PATH"
    export CYRENE_SPROUT_STATIC_JSON="''${CYRENE_SPROUT_STATIC_JSON:-${evalCheck}/sprout-nixos-static.json}"
    export OVMF_CODE_PATH="''${OVMF_CODE_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd}"
    export OVMF_VARS_PATH="''${OVMF_VARS_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd}"
    exec ${pkgs.python3}/bin/python3 -B ${./cyrene-philia093-ovmf.py} "$@"
  '';
in
{
  inherit
    evalCheck
    elyldToolCheck
    sproutNixosToolElyld
    ovmfTest
    ;
}
