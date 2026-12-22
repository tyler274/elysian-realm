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
in
{
  imports = [
    "${modulesPath}/installer/cd-dvd/installation-cd-minimal.nix"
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
  };

  config = {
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
      contents = lib.optionals (cfg.elysiaDemoEfi != null) [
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
      ];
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
      settings.PermitRootLogin = lib.mkDefault "yes";
    };

    environment.systemPackages = with pkgs; [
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
    ];
  };
}
