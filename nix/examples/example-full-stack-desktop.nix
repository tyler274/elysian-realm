# Full-stack bootable Elysian Realm example (`DAB-774`).
#
# Combines:
#   - PhiLia093 UEFI bootloader with Secure Boot enabled (VM-only test PKI path,
#     never host `/var/lib/sbctl` or real signing keys)
#   - Dual-boot Elysia x86_64 EFI kernel menu entry (`elysian.dualboot.elysia`)
#   - System-wide ElyMalloc allocator via `elymalloc.nixosModules.memoryAllocator`
#   - `elysia-elyld-probe` linked with ElyLD in `environment.systemPackages`
#   - OpenZFS `rpool` root layout with `elysian.zfs.rebuildSnapshots`
#   - Branded KDE Plasma 6 Wayland desktop with SDDM and test user `elysian`
{
  config,
  lib,
  pkgs,
  inputs,
  elyosToolchainOverlay,
  elysianUnamePkg ? null,
  ...
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  elysiaUefiPkg = inputs.elysia.packages.${system}.elysia-uefi;
  philiaPkg = inputs.philia093.packages.${system}.philia093-efi;
  elysiaGuest = import ../packages/elysian-sandbox/elysia-nixos-guest.nix {
    inherit pkgs system;
    nixpkgs = inputs.nixpkgs;
    inputs = inputs;
  };
in
{
  imports = [
    inputs.lanzaboote.nixosModules.lanzaboote
    inputs.philia093.nixosModules.philia093
    inputs.elymalloc.nixosModules.memoryAllocator
    ../modules/philia093.nix
    ../modules/elysia-dualboot.nix
    ../modules/zfs-rebuild-snapshots.nix
    ../modules/kde-branding.nix
    ../modules/uutils-coreutils.nix
    ../packages/cyrene-vm-e2e-soak/target-kde-branded-vm.nix
  ];

  networking.hostName = lib.mkForce "elysian-full-stack";

  # Replace systemd-boot from target-kde-vm.nix with PhiLia093 + Elysia dual-boot.
  boot.loader.systemd-boot.enable = lib.mkForce false;
  boot.loader.efi = {
    efiSysMountPoint = "/boot";
    canTouchEfiVariables = lib.mkForce true;
  };
  boot.lanzaboote.enable = lib.mkForce false;

  # VM-only ephemeral key path; real hosts keep `/var/lib/sbctl`.
  elysian.dualboot = {
    enable = true;
    package = philiaPkg;
    pkiBundle = "/var/lib/elysian-example-vm-pki";
    configurationLimit = 5;
    menuStyle = "graphical";
    menuTheme = "elysia";
    menuTitle = "Elysian Realm (NixOS)";
    bootCounting = {
      enable = true;
      tries = 3;
      enableBlessBootService = true;
    };
    tpm2.stablePcr5 = true;
    rescueProfile.enable = true;
    elysia = {
      enable = true;
      title = "Elysia";
      efiBinary = "${elysiaUefiPkg}/share/elysia/elysia-x86_64.efi";
      sortKey = "elysia";
      options = [
        "--init"
        "/sbin/init"
      ];
    };
    settings = {
      options = {
        menu-timeout = 3;
      };
    };
  };

  # Declarative ZFS pre-rebuild snapshots & retention policy.
  elysian.zfs.rebuildSnapshots = {
    enable = true;
    datasets = [
      "rpool/nixos/root"
      "rpool/nixos/var"
      "rpool/nixos/home"
    ];
    excludeDatasets = [
      "rpool/nixos/var/cache"
      "rpool/nixos/var/tmp"
    ];
    retentionDays = 14;
    minKeep = 5;
    enablePreRebuildWrapper = true;
  };

  # ElyOS toolchain overlay (DAB-781): ElyMalloc + replaceMimalloc + ElyLD
  # stdenv adapter, and the ElyLD-linked `selfhostCore` toolchain.
  nixpkgs.overlays = [ elyosToolchainOverlay ];

  # ElyMalloc as system-wide allocator (`environment.memoryAllocator.provider = "elymalloc"`).
  environment.memoryAllocator.provider = "elymalloc";

  # Rust uutils (lib.hiPrio -10) outranks selfhostCore (-5) with zero buildEnv
  # collisions; selfhostCore still beats stock nixpkgs (5) for toolchain tools.
  elysian.uutilsCoreutils = {
    enable = true;
    mode = "elysian-services";
    enableFindutils = true;
    enableDiffutils = true;
    elysianUnamePackage = elysianUnamePkg;
  };

  # Include ElyLD-linked probe binary, PhiLia093 CLI tooling, and native
  # showcase desktop applications (DAB-1214 / DAB-1243) so captures require
  # zero overlayfs mounts.
  environment.systemPackages = [
    # ElyLD-linked self-hosting toolchain; priority -5 yields coreutils/
    # findutils/diffutils to uutils (lib.hiPrio -10) while beating nixpkgs (5).
    (lib.setPrio (-5) pkgs.selfhostCore)
    elysiaGuest.elysia-elyld-probe
    inputs.philia093.packages.${system}.philia093-nixos-tool
    pkgs.mpv
    pkgs.kdePackages.elisa
    pkgs.zed-editor
    pkgs.sbctl
    pkgs.efibootmgr
  ];

  # Ensure the example evaluates cleanly under QEMU/KVM with 1280x800 DRM console.
  boot.kernelParams = [
    "console=tty0"
    "console=ttyS0,115200n8"
  ];

  # Keep NixOS generation metadata clean.
  system.stateVersion = lib.mkForce "25.11";
}
