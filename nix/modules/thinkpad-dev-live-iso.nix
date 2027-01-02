# Bootable Lenovo ThinkPad P16 Gen 2 (SKU 21FA002TUS) Developer LiveUSB ISO
# (`Refs DAB-3467`, `M57.2`).
#
# Composes `live-usb.nix` (hybrid BIOS+UEFI ISO via `installation-cd-minimal.nix`,
# ZFS/ext4/btrfs/vfat/xfs, zswap, iwd/NetworkManager, openssh) with the
# ThinkPad P16 Gen 2 hardware profile, nested-virt L1 dev tooling (`qemu`,
# `swtpm`, `virtiofsd`, `OVMF`, `elysian-dev-env` with `laptop-thinkpad-p16`),
# both `kvm_intel` and `kvm_amd` nested virtualization support, and optional
# Antigravity IDE/agent package staging.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.thinkpadDevLiveIso;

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

  isSafeStateDir =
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

  isSafeHostName = h: builtins.match "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?" h != null;

  isValidVolumeId =
    v: v != "" && builtins.stringLength v <= 32 && builtins.match "[A-Z0-9_]+" v != null;

  readmeText = ''
    Elysian-Realm ThinkPad P16 Gen 2 Developer LiveUSB (M57.2)
    ==========================================================

    Hardware target:
      Lenovo ThinkPad P16 Gen 2 (SKU 21FA002TUS, i7-13700HX, RTX 2000 Ada)
      Hybrid BIOS + UEFI bootable media (volume ID: ${cfg.volumeID})

    Nested virtualization (Intel VMX and AMD SVM):
      - Kernel modules: kvm_intel, kvm_amd, vhost_vsock, vhost_net
      - Preset: laptop-thinkpad-p16 (vcpus=${toString cfg.vcpus}, memoryMiB=${toString cfg.memoryMiB}, bootMode=uefi-philia093)
      - Tooling: qemu, swtpm, virtiofsd, OVMF, cargo, rustc, clippy, rustfmt, gh
      - State dir: ${cfg.stateDir} (active clone at ${cfg.stateDir}/subhost-l1)

    Quick start:
      1. Provision developer SSH key (never baked into /nix/store):
           elysian-dev-env keygen --key-path "$HOME/.ssh/elysian_dev_ed25519"
      2. Inspect nested-virt L1 install plan (dry-run by default):
           elysian-install-nested-dev-env --state-dir ${lib.escapeShellArg cfg.stateDir}
      3. Inspect Antigravity setup instructions:
           elysian-antigravity-setup

    Safety invariants (M28.6):
      - Zero private keys, tokens, or secrets embedded in /nix/store or ISO.
      - Live hostId is inherited from live-usb.nix (`c0de1001`) so it never collides
        with Cyrene's installed hostId. Always pass `-f` when importing pools.
      - Protected paths/pools denied: rpool, /boot, /etc/nixos, /var/lib/sbctl, /dev/sdd.
  '';

  antigravitySetupHelper = pkgs.writeShellApplication {
    name = "elysian-antigravity-setup";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      antigravity_staged=${if cfg.antigravityPackage != null then "yes" else "no"}
      install_hint=${lib.escapeShellArg cfg.antigravityInstallHint}
      echo "ThinkPad P16 Gen 2 Dev LiveUSB - Antigravity Setup"
      echo "Staged in /nix/store: $antigravity_staged"
      if [ "$antigravity_staged" = "yes" ]; then
        echo "Launch Antigravity from your desktop session or shell PATH."
      else
        echo "No Antigravity package was staged at build time."
        echo "Rebuild with elysian.thinkpadDevLiveIso.antigravityPackage set, or install locally into \$HOME."
      fi
      printf 'Hint: %s\n' "$install_hint"
    '';
  };
in
{
  imports = [
    ./live-usb.nix
    ../hardware/thinkpad-p16-gen2.nix
  ];

  options.elysian.thinkpadDevLiveIso = {
    enable = lib.mkEnableOption "ThinkPad P16 Gen 2 nested-virt developer LiveUSB ISO profile";

    hostName = lib.mkOption {
      type = lib.types.str;
      default = "elysian-thinkpad-live";
      description = "Hostname advertised by the booted ThinkPad P16 Gen 2 LiveUSB image.";
    };

    volumeID = lib.mkOption {
      type = lib.types.str;
      default = "ELYSIAN_TP_DEV";
      description = "ISO9660 volume ID (uppercase ASCII, digits, underscores; max 32 chars).";
    };

    devUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "nixos" ];
      description = "Developer usernames granted elysian-subhost group and Polkit delegation.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/vms";
      description = "Parent state directory passed to elysian-dev-env (active clone at <stateDir>/subhost-l1).";
    };

    vcpus = lib.mkOption {
      type = lib.types.int;
      default = 4;
      description = "Default L1 sub-host vCPU count (matches laptop-thinkpad-p16 preset).";
    };

    memoryMiB = lib.mkOption {
      type = lib.types.int;
      default = 16384;
      description = "Default L1 sub-host RAM in MiB (matches laptop-thinkpad-p16 preset).";
    };

    enableHardwareProfile = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable the full ThinkPad P16 Gen 2 hardware profile (PRIME offload, Thunderbolt, thermald, HiDPI).";
    };

    devEnvPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional elysian-dev-env CLI package staged onto live media.";
    };

    antigravityPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional Antigravity IDE/agent package staged into environment.systemPackages.";
    };

    antigravityInstallHint = lib.mkOption {
      type = lib.types.str;
      default = "Sign in interactively after booting; never embed credentials in the ISO.";
      description = "Guidance printed by elysian-antigravity-setup (must not contain secrets).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeHostName cfg.hostName;
        message = "elysian.thinkpadDevLiveIso.hostName must be a valid RFC 1123 hostname label.";
      }
      {
        assertion = isSafeStateDir cfg.stateDir;
        message = "elysian.thinkpadDevLiveIso.stateDir violates the M28.6 host/storage denylist.";
      }
      {
        assertion = builtins.all isSafeUsername cfg.devUsers;
        message = "elysian.thinkpadDevLiveIso.devUsers must contain valid POSIX usernames.";
      }
      {
        assertion = isValidVolumeId cfg.volumeID;
        message = "elysian.thinkpadDevLiveIso.volumeID must be 1..32 chars matching [A-Z0-9_]+.";
      }
      {
        assertion = cfg.vcpus >= 2;
        message = "elysian.thinkpadDevLiveIso.vcpus must be at least 2.";
      }
      {
        assertion = cfg.memoryMiB >= 4096;
        message = "elysian.thinkpadDevLiveIso.memoryMiB must be at least 4096 MiB.";
      }
    ];

    networking.hostName = lib.mkOverride 300 cfg.hostName;

    isoImage = {
      edition = lib.mkOverride 300 "thinkpad-dev-live";
      volumeID = lib.mkOverride 300 cfg.volumeID;
      makeEfiBootable = lib.mkOverride 300 true;
      makeUsbBootable = lib.mkOverride 300 true;
      contents = [
        {
          source = pkgs.writeText "elysian-thinkpad-dev-readme.txt" readmeText;
          target = "/elysian/README-thinkpad-dev.txt";
        }
      ];
    };

    elysian.hardware.thinkpadP16Gen2 = lib.mkIf cfg.enableHardwareProfile {
      enable = lib.mkDefault true;
      primeMode = lib.mkDefault "offload";
      cudaBackend = lib.mkDefault "auto";
    };

    elysian.liveUsb.nestedDevEnv = {
      enable = true;
      profileName = "ThinkPad P16 Gen 2 Nested-Virt Dev LiveUSB";
      devUsers = cfg.devUsers;
      stateDir = cfg.stateDir;
      vcpus = cfg.vcpus;
      memoryMiB = cfg.memoryMiB;
      enableDesktopAskpass = true;
      devEnvPackage = lib.mkDefault cfg.devEnvPackage;
    };

    services.elysianDevEnv.hardwareProfile = lib.mkDefault "laptop-thinkpad-p16";

    boot = {
      kernelModules = [
        "kvm_intel"
        "kvm_amd"
        "vhost_vsock"
        "vhost_net"
      ];
      # `elysian-dev-env.nix` already configures `kvm_intel nested=1` for
      # `laptop-thinkpad-p16`; also enable `kvm_amd nested=1` when booted on
      # AMD hosts for rescue or cross-machine testing.
      extraModprobeConfig = lib.mkAfter ''
        options kvm_amd nested=1
      '';
    };

    environment.etc."elysian/thinkpad-dev-live-iso.txt".text = readmeText;

    environment.systemPackages =
      (with pkgs; [
        OVMF.fd
        cargo
        clippy
        gh
        rustc
        rustfmt
        wl-clipboard
      ])
      ++ [ antigravitySetupHelper ]
      ++ lib.optional (cfg.antigravityPackage != null) cfg.antigravityPackage;
  };
}
