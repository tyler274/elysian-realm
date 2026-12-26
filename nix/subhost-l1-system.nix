# Declarative L1 nested-SVM ElyOS sub-host NixOS system and UEFI GPT raw disk
# image builder for Wave 83 Tracks 83I-A / 83J-A (DAB-1531, DAB-1540, M28.7, M28.8).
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

  # Read-only host Cargo/sccache share exposed via virtiofs when attached.
  fileSystems."/agents/elysian/cache-ro" = {
    device = "elysian-cache";
    fsType = "virtiofs";
    options = [
      "ro"
      "nodev"
      "nosuid"
      "nofail"
      "x-systemd.automount"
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

  # Unprivileged dev user with password login disabled (SSH public-key only).
  users.users.elysian = {
    isNormalUser = true;
    extraGroups = [
      "wheel"
      "kvm"
    ];
    hashedPassword = "!";
  };

  systemd.tmpfiles.rules = [
    "d /agents/elysian/ci 0750 elysian users -"
    "d /agents/elysian/cache-ro 0755 root root -"
    "d /run/elysian-l1-runner 0700 elysian users -"
  ];

  # Key-only SSH with zero baked-in keys or passwords. Operators inject
  # authorized_keys at runtime via the read-only elysian-seed share.
  services.openssh = {
    enable = true;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "prohibit-password";
    };
  };

  # Fail-closed runtime seed loader: mounts read-only virtiofs tag `elysian-seed`
  # (or fallback FAT LABEL=ELYSIAN_SEED), validates ed25519-only authorized_keys
  # without forced options/control bytes, and optionally stages runner.pat as
  # 0600 under /run/elysian-l1-runner/pat.token.
  systemd.services.elysian-l1-seed = {
    description = "Validate and install read-only L1 seed keys and optional pilot PAT";
    wantedBy = [ "multi-user.target" ];
    after = [
      "systemd-modules-load.service"
      "local-fs.target"
      "systemd-tmpfiles-setup.service"
    ];
    before = [
      "sshd.service"
      "elysian-l1-pilot-runner.service"
    ];
    path = with pkgs; [
      coreutils
      gawk
      gnugrep
      util-linux
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      StandardOutput = "journal+console";
      StandardError = "journal+console";
    };
    script = ''
      set -euo pipefail
      mnt="$(mktemp -d /run/elysian-l1-seed.XXXXXX)"
      mounted=0
      cleanup() {
        if [[ "$mounted" -eq 1 ]]; then
          umount "$mnt" || true
        fi
        rmdir "$mnt" || true
      }
      trap cleanup EXIT

      if mount -t virtiofs -o ro,nodev,nosuid elysian-seed "$mnt" 2>/dev/null; then
        mounted=1
      elif [[ -e /dev/disk/by-label/ELYSIANSEED ]] && \
           mount -t vfat -o ro,nodev,nosuid,noexec,fmask=0077,dmask=0077 /dev/disk/by-label/ELYSIANSEED "$mnt" 2>/dev/null; then
        mounted=1
      elif [[ -e /dev/disk/by-label/ELYSIAN_SEED ]] && \
           mount -t vfat -o ro,nodev,nosuid,noexec,fmask=0077,dmask=0077 /dev/disk/by-label/ELYSIAN_SEED "$mnt" 2>/dev/null; then
        mounted=1
      elif [[ -e '/dev/disk/by-label/QEMU\x20VVFAT' ]] && \
           mount -t vfat -o ro,nodev,nosuid,noexec,fmask=0077,dmask=0077 '/dev/disk/by-label/QEMU\x20VVFAT' "$mnt" 2>/dev/null; then
        mounted=1
      else
        echo "ELYSIAN_L1_SEED absent"
        exit 0
      fi

      src_keys="$mnt/authorized_keys"
      if [[ -f "$src_keys" && ! -L "$src_keys" ]]; then
        size="$(stat -c%s "$src_keys")"
        if (( size > 65536 )); then
          echo "ERROR: authorized_keys exceeds 65536 bytes" >&2
          exit 1
        fi
        validated="$(mktemp /run/elysian-l1-authkeys.XXXXXX)"
        trap 'rm -f "$validated"; cleanup' EXIT
        count=0
        while IFS= read -r line || [[ -n "$line" ]]; do
          if [[ -z "$line" || "$line" == \#* ]]; then
            continue
          fi
          if [[ "$line" =~ [[:cntrl:]] ]]; then
            echo "ERROR: authorized_keys contains control bytes" >&2
            exit 1
          fi
          # Allow only plain ssh-ed25519 / sk-ssh-ed25519 public keys with no options.
          if [[ "$line" =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com)\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9._@:+-]+)?$ ]]; then
            printf '%s\n' "$line" >> "$validated"
            count=$((count + 1))
          else
            echo "ERROR: rejected disallowed authorized_keys line" >&2
            exit 1
          fi
        done < "$src_keys"
        if (( count > 0 )); then
          install -d -m 0700 -o elysian -g users /home/elysian/.ssh
          install -m 0600 -o elysian -g users "$validated" /home/elysian/.ssh/authorized_keys
          echo "ELYSIAN_L1_SEED keys_installed=$count"
        fi
        rm -f "$validated"
      fi

      src_pat="$mnt/runner.pat"
      if [[ -f "$src_pat" && ! -L "$src_pat" ]]; then
        pat_size="$(stat -c%s "$src_pat")"
        if (( pat_size == 0 || pat_size > 512 )); then
          echo "ERROR: invalid runner.pat size" >&2
          exit 1
        fi
        pat_val="$(cat "$src_pat")"
        if [[ "$pat_val" =~ [[:space:][:cntrl:]] || -z "$pat_val" ]]; then
          echo "ERROR: runner.pat must be a single non-empty token line" >&2
          exit 1
        fi
        install -d -m 0700 -o elysian -g users /run/elysian-l1-runner
        install -m 0600 -o elysian -g users "$src_pat" /run/elysian-l1-runner/pat.token
        echo "ELYSIAN_L1_SEED pat_staged=1"
      fi
    '';
  };

  # Loopback-only AF_VSOCK -> TCP:127.0.0.1:22 SSH bridge.
  systemd.services.elysian-l1-vsock-ssh = {
    description = "Forward AF_VSOCK port 2222 to loopback OpenSSH";
    wantedBy = [ "multi-user.target" ];
    after = [
      "sshd.service"
      "systemd-modules-load.service"
    ];
    serviceConfig = {
      ExecStart = "${pkgs.socat}/bin/socat VSOCK-LISTEN:2222,reuseaddr,fork TCP:127.0.0.1:22";
      Restart = "on-failure";
      RestartSec = "2s";
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      CapabilityBoundingSet = "";
    };
  };

  # Opt-in ephemeral single-job pilot runner (inactive unless runner.pat is seeded).
  systemd.services.elysian-l1-pilot-runner = {
    description = "Ephemeral L1 pilot GitHub Actions runner for tyler274/Elysia";
    unitConfig.ConditionPathExists = "/run/elysian-l1-runner/pat.token";
    wantedBy = [ "multi-user.target" ];
    after = [
      "network-online.target"
      "elysian-l1-seed.service"
    ];
    wants = [ "network-online.target" ];
    path = with pkgs; [
      bash
      coreutils
      curl
      git
      github-runner
    ];
    serviceConfig = {
      Type = "simple";
      User = "elysian";
      Group = "users";
      WorkingDirectory = "/agents/elysian/ci";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      CapabilityBoundingSet = "";
      ReadWritePaths = [
        "/agents/elysian/ci"
        "/agents/elysian/host"
        "/run/elysian-l1-runner"
      ];
      ReadOnlyPaths = [
        "/agents/elysian/cache-ro"
      ];
      Restart = "on-failure";
      RestartSec = "15s";
    };
    script = ''
      set -euo pipefail
      workdir="/agents/elysian/ci/runner"
      mkdir -p "$workdir"
      cd "$workdir"
      token="$(cat /run/elysian-l1-runner/pat.token)"
      config.sh \
        --unattended \
        --ephemeral \
        --replace \
        --url "https://github.com/tyler274/Elysia" \
        --token "$token" \
        --name "elysian-l1-$(hostname)" \
        --labels "self-hosted,linux,x64,elysian-l1,kvm" \
        --work "/agents/elysian/ci/work"
      exec run.sh
    '';
  };

  # Ensure serial readiness check reports nested KVM availability cleanly to
  # headless QEMU smoke harnesses without requiring any baked-in login secret.
  systemd.services.elysian-l1-readiness = {
    description = "Report L1 nested-SVM readiness on serial console";
    wantedBy = [ "multi-user.target" ];
    after = [
      "systemd-modules-load.service"
      "elysian-l1-seed.service"
    ];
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
    socat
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
