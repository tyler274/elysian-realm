# Reusable flashable hybrid UEFI Live USB image for Elysian-Realm rescue/install
# and optional Elysia + PhiLia093 demo staging.
#
# Built on nixpkgs' `installer/cd-dvd/installation-cd-minimal.nix`, so it
# inherits hybrid BIOS+UEFI ISO generation (`makeEfiBootable` + `makeUsbBootable`),
# passwordless live `nixos`/`root` console autologin, and `config.lib.isoFileSystems`.
{
  config,
  lib,
  modulesPath,
  pkgs,
  ...
}:

let
  cfg = config.elysian.liveUsb;
  devCfg = cfg.nestedDevEnv;

  deniedPathPrefixes = [
    "/boot"
    "/etc/nixos"
    "/var/lib/sbctl"
    "/dev/sdd"
    "/tmp"
    "/var/tmp"
    "/nix/store"
  ];

  hasForbiddenSegment =
    p:
    let
      segments = map lib.toLower (lib.splitString "/" p);
    in
    builtins.any (s: s == "." || s == ".." || s == ".zfs" || s == "rpool") segments;

  isSafeDevStateDir =
    p:
    p != ""
    && p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasInfix "\\" p)
    && !(lib.hasInfix "," p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "\n" p)
    && !(lib.hasInfix "\r" p)
    && !(lib.hasInfix "\t" p)
    && !(hasForbiddenSegment p)
    && !(builtins.any (pfx: p == pfx || lib.hasPrefix "${pfx}/" p) deniedPathPrefixes);

  isSafeUsername = u: builtins.match "[a-z_][a-z0-9_-]{0,31}" u != null;

  nestedDevEnvProfileText = ''
    ${devCfg.profileName}

    Flake import (3 lines):
      imports = [ inputs.elysian-realm.nixosModules.elysianDevEnv ];
      services.elysianDevEnv.enable = true;
      services.elysianDevEnv.devUsers = [ ${
        lib.concatMapStringsSep " " (u: ''"${u}"'') devCfg.devUsers
      } ];

    Key provisioning (GUI Polkit/askpass or headless TUI passphrase prompt):
      elysian-dev-env keygen --key-path "$HOME/.ssh/elysian_dev_ed25519"
      elysian-dev-env init --key-path "$HOME/.ssh/elysian_dev_ed25519"

    Safety invariants (M28.6):
      - Protected PCI IDs denied: 144d:a80a, 144d:a80c
      - Protected paths/pools denied: rpool, /boot, /etc/nixos, /var/lib/sbctl, /dev/sdd, /tmp, /var/tmp
      - Zero private keys or secrets baked into /nix/store
      - Dry-run by default; explicit confirmation required before any disk write
  '';

  nestedDevEnvInstaller = pkgs.writeShellApplication {
    name = "elysian-install-nested-dev-env";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.openssh
    ]
    ++ lib.optional (devCfg.devEnvPackage != null) devCfg.devEnvPackage;
    text = ''
      profile_name=${lib.escapeShellArg devCfg.profileName}
      target_state=${lib.escapeShellArg devCfg.stateDir}
      key_path="''${ELYSIAN_DEV_KEY:-$HOME/.ssh/elysian_dev_ed25519}"
      apply_mode=0
      confirm_erase=0
      target_disk=""

      while [ "$#" -gt 0 ]; do
        case "$1" in
          --target-disk)
            if [ "$#" -lt 2 ] || [ -z "''${2:-}" ]; then
              echo "elysian-install-nested-dev-env: missing value for --target-disk" >&2
              exit 2
            fi
            shift
            target_disk="$1"
            ;;
          --state-dir)
            if [ "$#" -lt 2 ] || [ -z "''${2:-}" ]; then
              echo "elysian-install-nested-dev-env: missing value for --state-dir" >&2
              exit 2
            fi
            shift
            target_state="$1"
            ;;
          --key-path)
            if [ "$#" -lt 2 ] || [ -z "''${2:-}" ]; then
              echo "elysian-install-nested-dev-env: missing value for --key-path" >&2
              exit 2
            fi
            shift
            key_path="$1"
            ;;
          --apply)
            apply_mode=1
            ;;
          --confirm-erase)
            confirm_erase=1
            ;;
          --help|-h)
            echo "usage: elysian-install-nested-dev-env [--target-disk /dev/disk/by-id/...] [--state-dir DIR] [--key-path PATH] [--apply --confirm-erase]"
            exit 0
            ;;
          *)
            echo "elysian-install-nested-dev-env: unknown flag '$1'" >&2
            exit 2
            ;;
        esac
        shift
      done

      lc_state="''${target_state,,}"
      case "$lc_state" in
        ""|/|/boot|/boot/*|/etc/nixos|/etc/nixos/*|/var/lib/sbctl|/var/lib/sbctl/*|/dev/sdd|/dev/sdd/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/nix/store|/nix/store/*|*..*|*/./*|*/.|*.zfs*|*rpool*|*//*|*\\*|*,*)
          echo "elysian-install-nested-dev-env: refusing protected stateDir '$target_state' (M28.6)" >&2
          exit 1
          ;;
      esac
      case "$target_state" in
        /*) ;;
        *)
          echo "elysian-install-nested-dev-env: stateDir must be an absolute path: '$target_state'" >&2
          exit 1
          ;;
      esac

      lc_key="''${key_path,,}"
      case "$lc_key" in
        ""|/boot|/boot/*|/etc/nixos|/etc/nixos/*|/var/lib/sbctl|/var/lib/sbctl/*|/nix/store|/nix/store/*|*..*|*/./*|*/.|*//*|*\\*|*,*)
          echo "elysian-install-nested-dev-env: refusing protected keyPath '$key_path' (M28.6)" >&2
          exit 1
          ;;
      esac

      if [ -n "$target_disk" ]; then
        lc_disk="''${target_disk,,}"
        case "$lc_disk" in
          /dev/sdd|/dev/sdd*|*rpool*|*/boot*|*/etc/nixos*|*/var/lib/sbctl*|*/nix/store*|*..*|*.zfs*|*//*|*\\*|*,*|*144d:a80a*|*144d:a80c*)
            echo "elysian-install-nested-dev-env: refusing protected target disk '$target_disk' (M28.6)" >&2
            exit 1
            ;;
        esac
      fi

      echo "Profile: $profile_name"
      echo "StateDir: $target_state (vcpus=${toString devCfg.vcpus}, memoryMiB=${toString devCfg.memoryMiB})"
      echo "KeyPath: $key_path (passphrase prompt via GUI askpass or headless TUI; never stored in /nix/store)"

      if [ "$apply_mode" -ne 1 ] || [ "$confirm_erase" -ne 1 ]; then
        echo "dry-run: pass --apply --confirm-erase after verifying target disk and M28.6 denylist."
        echo "next: elysian-dev-env keygen --key-path \"$key_path\" --dry-run"
        exit 0
      fi

      if command -v elysian-dev-env >/dev/null 2>&1; then
        export SSH_ASKPASS_REQUIRE=prefer
        elysian-dev-env keygen --key-path "$key_path"
      else
        echo "elysian-install-nested-dev-env: elysian-dev-env CLI not present; run:" >&2
        echo "  nix run github:tyler274/elysian-realm#elysian-dev-env -- keygen --key-path \"$key_path\"" >&2
        exit 1
      fi
    '';
  };
in
{
  imports = [
    "${modulesPath}/installer/cd-dvd/installation-cd-minimal.nix"
    ./elysian-dev-env.nix
    ./polkit.nix
    ./sshd.nix
    (lib.mkAliasOptionModule [ "cyrene" "liveUsb" ] [ "elysian" "liveUsb" ])
  ];

  options.elysian.liveUsb = {
    elysiaDemoEfi = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Optional path to a built Elysia + PhiLia093 demo `.efi` binary to
        stage on the live ISO at `/EFI/elysia/elysia-demo.efi`.

        Note: nixpkgs' `iso-image.nix` keeps the El Torito FAT image (`efi.img`)
        internal, so this option stages the binary under the ISO9660 `/EFI/elysia/`
        directory (alongside a metadata note in `/EFI/elysia/README.txt`) for
        UEFI Shell / GRUB `chainloader` invocation or copying onto a FAT32 ESP.
      '';
    };

    elysiaDemoTitle = lib.mkOption {
      type = lib.types.str;
      default = "Elysia Kernel Demo (x86_64 EFI)";
      description = ''
        Display title recorded in `/EFI/elysia/README.txt` when
        `elysian.liveUsb.elysiaDemoEfi` (or `cyrene.liveUsb.elysiaDemoEfi`) is set.
      '';
    };

    nestedDevEnv = {
      enable = lib.mkEnableOption "Elysian Stack Nested-Virt Development Environment install option on live media";

      profileName = lib.mkOption {
        type = lib.types.str;
        default = "Elysian Stack Nested-Virt Development Environment";
        description = "Display name of the turnkey nested-virtualization developer install profile.";
      };

      devUsers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "nixos" ];
        description = "Developer usernames granted elysian-subhost group and Polkit delegation.";
      };

      stateDir = lib.mkOption {
        type = lib.types.str;
        default = "/agents/elysian/vms/subhost-l1";
        description = "Default target state directory for the installed L1 sub-host VM.";
      };

      vcpus = lib.mkOption {
        type = lib.types.int;
        default = 8;
        description = "Default vCPU count configured for the nested-virt L1 sub-host VM.";
      };

      memoryMiB = lib.mkOption {
        type = lib.types.int;
        default = 32768;
        description = "Default RAM allocation in MiB configured for the nested-virt L1 sub-host VM.";
      };

      enableDesktopAskpass = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable graphical SSH askpass with automatic headless CLI/TUI fallback.";
      };

      devEnvPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Optional elysian-dev-env CLI package staged onto live media for keygen and onboarding.";
      };
    };
  };

  config = {
    assertions = lib.optionals devCfg.enable [
      {
        assertion = isSafeDevStateDir devCfg.stateDir;
        message = "elysian.liveUsb.nestedDevEnv.stateDir violates the M28.6 host/storage denylist.";
      }
      {
        assertion = builtins.all isSafeUsername devCfg.devUsers;
        message = "elysian.liveUsb.nestedDevEnv.devUsers must contain valid POSIX usernames.";
      }
      {
        assertion = devCfg.vcpus >= 2;
        message = "elysian.liveUsb.nestedDevEnv.vcpus must be at least 2.";
      }
      {
        assertion = devCfg.memoryMiB >= 4096;
        message = "elysian.liveUsb.nestedDevEnv.memoryMiB must be at least 4096 MiB.";
      }
    ];

    networking = {
      hostName = lib.mkDefault "elysian-live";
      # Deterministic live-USB ZFS hostId that never collides with Cyrene's
      # installed hostId (`69e5e3ea`). Always pass `-f` when importing an
      # existing pool from rescue media.
      hostId = "c0de1001";
      networkmanager = {
        enable = true;
        wifi.backend = "iwd";
      };
      wireless.iwd.enable = true;
    };

    isoImage = {
      edition = lib.mkOverride 400 "elysian-live";
      volumeID = lib.mkDefault "ELYSIAN_LIVE";
      makeEfiBootable = true;
      makeUsbBootable = true;
      contents =
        lib.optionals (cfg.elysiaDemoEfi != null) [
          {
            source = cfg.elysiaDemoEfi;
            target = "/EFI/elysia/elysia-demo.efi";
          }
          {
            source = pkgs.writeText "elysia-demo-readme.txt" ''
              ${cfg.elysiaDemoTitle}

              Staged path on this ISO: /EFI/elysia/elysia-demo.efi

              From a UEFI Shell or GRUB command line, chainload this binary to
              trial the Elysia + PhiLia093 demo profile without touching local
              disks. Alternatively, copy it onto a FAT32 EFI System Partition.
            '';
            target = "/EFI/elysia/README.txt";
          }
        ]
        ++ lib.optionals devCfg.enable [
          {
            source = pkgs.writeText "elysian-nested-dev-env-profile.txt" nestedDevEnvProfileText;
            target = "/elysian/profiles/nested-dev-env.txt";
          }
        ];
    };

    services.elysianDevEnv = lib.mkIf devCfg.enable {
      enable = lib.mkDefault true;
      package = lib.mkDefault devCfg.devEnvPackage;
      devUsers = lib.mkDefault devCfg.devUsers;
      stateDir = lib.mkDefault devCfg.stateDir;
      vcpus = lib.mkDefault devCfg.vcpus;
      memoryMiB = lib.mkDefault devCfg.memoryMiB;
      enableDesktopAskpass = lib.mkDefault devCfg.enableDesktopAskpass;
    };

    environment.etc."elysian/nested-dev-env-profile.txt" = lib.mkIf devCfg.enable {
      text = nestedDevEnvProfileText;
    };

    boot = {
      supportedFilesystems = [
        "zfs"
        "vfat"
        "xfs"
        "btrfs"
        "ext4"
      ];
      zfs.forceImportRoot = true;

      # Enable both VGA (tty0) and serial (ttyS0) consoles so headless QEMU/OVMF
      # bring-up and physical serial debugging reach the live prompt reliably.
      kernelParams = [
        "console=tty0"
        "console=ttyS0,115200n8"
      ];

      # Ensure Cyrene-profile hardware drivers are loaded on live media.
      kernelModules = [
        "nvme"
        "xhci_pci"
        "usbhid"
        "virtio_gpu"
        "snd_hda_intel"
        "tpm_tis"
      ];

      # Deadlock-free high-memory-pressure swap tuning.
      # Live media intentionally has no backing swap partition by default; once
      # the operator enables an encrypted raw/RAID1 swap partition, zswap uses
      # zstd/zsmalloc while swappiness=10 avoids racing OpenZFS ARC reclaim.
      # Never use ZVOL swap by default.
      zswap = {
        enable = true;
        dynamicSwap = true;
        compressor = "zstd";
        zpool = "zsmalloc";
        maxPoolPercent = 25;
      };
      kernel.sysctl."vm.swappiness" = 10;
    };

    hardware = {
      enableRedistributableFirmware = true;
      firmware = [ pkgs.linux-firmware ];
    };

    services.openssh = {
      enable = true;
      settings = {
        PermitRootLogin = lib.mkForce "prohibit-password";
        PasswordAuthentication = lib.mkForce false;
      };
    };

    environment.systemPackages =
      with pkgs;
      [
        nixos-install-tools
        zfs
        cryptsetup
        mdadm
        parted
        gptfdisk
        dosfstools
        e2fsprogs
        sbctl
        nvme-cli
        smartmontools
        pciutils
        usbutils
        tpm2-tools
        alsa-utils
        iproute2
        nftables
        bubblewrap
        jq
        python3
        git
        curl
        tmux
        ripgrep
      ]
      ++ lib.optionals devCfg.enable [
        nestedDevEnvInstaller
        qemu
        swtpm
        virtiofsd
        openssh
      ];
  };
}
