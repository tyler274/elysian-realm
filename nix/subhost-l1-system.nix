# Declarative L1 nested-SVM ElyOS sub-host NixOS system and UEFI GPT raw disk
# image builder for Wave 83 Track 83I-A (DAB-1531, M28.7).
#
# Imports nix/subhost-dev-profile.nix so clones, temp files, Cargo caches, and
# nested VM disks stay strictly on /agents/elysian/{host,vms}. Contains zero
# baked-in host secrets, SSH keys, passwords, tokens, or personal drive serials.
{
  config,
  lib,
  pkgs,
  modulesPath,
  ...
}:

{
  imports = [
    ./subhost-dev-profile.nix
    (modulesPath + "/profiles/qemu-guest.nix")
  ];

  # subhost-dev-profile.nix declares `enableGuiIde ? false` as a module arg.
  _module.args.enableGuiIde = lib.mkDefault false;

  networking.hostName = "elysian-subhost-l1";
  # Synthetic deterministic hostId required by NixOS ZFS tooling (not a host ID).
  networking.hostId = "e1a51a01";
  networking.useDHCP = lib.mkDefault true;

  fileSystems."/" = {
    device = "/dev/disk/by-label/nixos";
    fsType = "ext4";
  };

  fileSystems."/boot" = {
    device = "/dev/disk/by-label/ESP";
    fsType = "vfat";
    options = [
      "fmask=0077"
      "dmask=0077"
    ];
  };

  boot.loader.systemd-boot = {
    enable = true;
    configurationLimit = 5;
  };
  # Avoid touching host NVRAM and populate removable /EFI/BOOT/BOOTX64.EFI.
  boot.loader.efi.canTouchEfiVariables = false;

  boot.kernelModules = [
    "kvm-amd"
    "vhost_vsock"
    "virtiofs"
  ];
  boot.extraModprobeConfig = ''
    options kvm_amd nested=1
  '';
  boot.kernelParams = [
    "console=ttyS0,115200n8"
  ];
  boot.initrd.availableKernelModules = [
    "virtio_pci"
    "virtio_blk"
    "virtio_scsi"
    "virtio_net"
    "ahci"
  ];
  boot.supportedFilesystems = [ "zfs" ];
  boot.zfs.forceImportRoot = false;

  # Key-only SSH with zero baked-in keys or passwords. Operators inject
  # authorized_keys at provisioning time.
  services.openssh = {
    enable = true;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "prohibit-password";
    };
  };

  # Ensure serial readiness check reports nested KVM availability cleanly to
  # headless QEMU smoke harnesses without requiring any baked-in login secret.
  systemd.services.elysian-l1-readiness = {
    description = "Report L1 nested-SVM readiness on serial console";
    wantedBy = [ "multi-user.target" ];
    after = [ "systemd-modules-load.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      StandardOutput = "journal+console";
      StandardError = "journal+console";
    };
    script = ''
      kvm_ok=0
      nested_ok=0
      if [[ -c /dev/kvm ]]; then
        kvm_ok=1
      fi
      if [[ -r /sys/module/kvm_amd/parameters/nested ]]; then
        val="$(cat /sys/module/kvm_amd/parameters/nested)"
        if [[ "$val" == "1" || "$val" == "Y" || "$val" == "y" ]]; then
          nested_ok=1
        fi
      fi
      echo "ELYSIAN_L1_BOOT_OK kvm=$kvm_ok nested_svm=$nested_ok"
    '';
  };

  environment.systemPackages = with pkgs; [
    qemu_kvm
    swtpm
    zfs
    openssh
  ];

  # Keep the image lean for fast golden cloning and CI smoke boots.
  documentation.enable = false;
  nix.settings.experimental-features = [
    "nix-command"
    "flakes"
  ];

  system.build.subhostL1Image = import (modulesPath + "/../lib/make-disk-image.nix") {
    inherit pkgs lib config;
    name = "elysian-subhost-l1-image";
    baseName = "l1-root";
    format = "raw";
    partitionTableType = "efi";
    label = "nixos";
    diskSize = "auto";
    additionalSpace = "1024M";
    bootSize = "256M";
    installBootLoader = true;
    touchEFIVars = false;
    copyChannel = false;
    memSize = 2048;
    postVM = ''
      if [[ -f "$out/l1-root.img" ]]; then
        mv "$out/l1-root.img" "$out/l1-root.raw"
      fi
      if [[ -f "$out/nix-support/hydra-build-products" ]]; then
        substituteInPlace "$out/nix-support/hydra-build-products" \
          --replace-quiet "l1-root.img" "l1-root.raw"
      fi
    '';
  };

  system.stateVersion = "25.11";
}
