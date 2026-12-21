# Minimal Cyrene-shaped NixOS KDE Plasma 6 Wayland desktop profile for live
# end-to-end KVM verification (`DAB-698` / `33E-kde-desktop-vm`).
#
# Boots strictly from an encrypted dual-NVMe OpenZFS `rpool` mirror
# (`rpool/nixos/{root,nix,var,home}`) and GPT FAT32 ESP (`systemd-boot`) after
# the LiveUSB ISO is detached. Leaves tty1 cleanly to SDDM/KWin Wayland while
# running an automated root control console on `ttyS0`.
{
  lib,
  pkgs,
  ...
}:
{
  imports = [
    ./target-vm-filesystems.nix
  ];

  documentation.enable = false;
  nix.enable = false;

  networking = {
    hostName = "elysian-kde-vm";
    # Distinct from live-usb (`c0de1001`), headless VM (`c0de2002`), and Cyrene (`69e5e3ea`).
    hostId = "c0de2003";
    networkmanager.enable = true;
    nftables.enable = true;
    firewall.enable = true;
  };

  boot = {
    supportedFilesystems = [
      "zfs"
      "vfat"
    ];
    zfs = {
      forceImportRoot = true;
      requestEncryptionCredentials = [ "rpool" ];
      extraPools = [ ];
    };
    initrd = {
      # Includes USB-NVMe (`uas`, `usb_storage`) so the verified closure maps
      # directly to external Crucial NVMe bring-up later.
      availableKernelModules = [
        "nvme"
        "uas"
        "usb_storage"
        "xhci_pci"
        "usbhid"
        "virtio_pci"
        "virtio_blk"
        "virtio_net"
        "virtio_gpu"
        "tpm_tis"
      ];
    };
    kernelModules = [
      "nvme"
      "xhci_pci"
      "usbhid"
      "virtio_gpu"
      "snd_hda_intel"
      "tpm_tis"
      "virtio_net"
    ];
    kernelParams = [
      "console=tty0"
      "console=ttyS0,115200n8"
      "intel_iommu=on"
      "iommu=pt"
    ];
    loader = {
      systemd-boot.enable = true;
      efi.canTouchEfiVariables = false;
    };
  };

  hardware.graphics.enable = true;

  # Mirror Cyrene's desktop stack: SDDM (Wayland/KWin) + Plasma 6 + PipeWire.
  services = {
    displayManager = {
      sddm = {
        enable = true;
        wayland = {
          enable = true;
          compositor = "kwin";
        };
      };
      defaultSession = "plasma";
      autoLogin = {
        enable = true;
        user = "elysian";
      };
    };
    desktopManager.plasma6.enable = true;
    pipewire = {
      enable = true;
      alsa.enable = true;
      pulse.enable = true;
      wireplumber.enable = true;
    };
    openssh = {
      enable = true;
      settings.PermitRootLogin = "no";
    };
    # Keep tty1 free for SDDM/KWin Wayland; autologin root only on ttyS0.
    getty.autologinUser = lib.mkForce null;
  };

  security = {
    rtkit.enable = true;
    polkit.enable = true;
  };

  # Ensure `/home` (rpool/nixos/home) is mounted before user-home activation
  # and `/home/elysian` exists on brand-new empty ZFS datasets.
  fileSystems."/home".neededForBoot = true;

  systemd = {
    coredump.enable = true;
    tmpfiles.rules = [
      "d /home/elysian 0700 elysian users -"
    ];
    services."serial-getty@ttyS0".serviceConfig.ExecStart = lib.mkForce [
      ""
      "${pkgs.util-linux}/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 %I $TERM"
    ];
  };

  users.users = {
    elysian = {
      isNormalUser = true;
      extraGroups = [
        "wheel"
        "video"
        "audio"
        "networkmanager"
      ];
      initialHashedPassword = "";
    };
    root.initialHashedPassword = "";
  };

  environment.systemPackages = with pkgs; [
    zfs
    pciutils
    usbutils
    tpm2-tools
    alsa-utils
    pipewire
    wireplumber
    iproute2
    nftables
    bubblewrap
    jq
    python3
    coreutils
    util-linux
    procps
    gnugrep
    gawk
    kdePackages.konsole
    kdePackages.dolphin
  ];

  system.stateVersion = "25.11";
}
