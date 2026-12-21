# Minimal, reproducible Cyrene-shaped NixOS target profile for live VM install
# verification (`DAB-457` / `DAB-632` / `32A-vm-bringup`).
#
# Boots strictly from an encrypted dual-NVMe OpenZFS `rpool` mirror
# (`rpool/nixos/{root,nix,var,home}`) and GPT FAT32 ESP (`systemd-boot`) after
# the LiveUSB ISO is detached. Never auto-imports decoy `agents` pools.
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
    hostName = "elysian-cyrene-vm";
    # Distinct from live-usb (`c0de1001`) and bare-metal Cyrene (`69e5e3ea`).
    hostId = "c0de2002";
    useDHCP = lib.mkDefault true;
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
      availableKernelModules = [
        "nvme"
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

  services = {
    getty.autologinUser = "root";
    openssh = {
      enable = true;
      settings.PermitRootLogin = "no";
    };
  };

  users.users.root.initialHashedPassword = "";

  # Keep the target closure minimal and deterministic for fast VM installs.
  environment.systemPackages = with pkgs; [
    zfs
    pciutils
    usbutils
    tpm2-tools
    alsa-utils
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
  ];

  system.stateVersion = "25.11";
}
