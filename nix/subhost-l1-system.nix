# Declarative L1 nested-SVM ElyOS sub-host NixOS system and UEFI GPT raw disk
# image builder for Wave 83 Tracks 83I-A / 83J-A (DAB-1531, DAB-1540, M28.7, M28.8)
# and Wave 89 Track 89A-0a (DAB-1586: PhiLia093 bootloader with Elysia default
# and Linux 6.18 fallback).
#
# Imports nix/subhost-dev-profile.nix so clones, temp files, Cargo caches, and
# nested VM disks stay strictly on /agents/elysian/{host,vms}. Contains zero
# baked-in host secrets, SSH keys, passwords, tokens, or personal drive serials.
{
  config,
  lib,
  pkgs,
  inputs,
  elyosToolchainOverlay,
  elysianUnamePkg ? null,
  additionalSpace ? "98304M",
  modulesPath,
  ...
}:

let
  system = pkgs.stdenv.hostPlatform.system;
  philiaPkg = inputs.philia093.packages.${system}.philia093-efi;
  philiaEfiPath = "${philiaPkg}/share/philia093/philia093-x86_64.efi";
  elysiaUefiPkg = inputs.elysia.packages.${system}.elysia-uefi;
  elysiaEfiPath = "${elysiaUefiPkg}/share/elysia/elysia-x86_64.efi";
  elysiaGuest = import ./packages/elysian-sandbox/elysia-nixos-guest.nix {
    inherit pkgs system inputs;
    nixpkgs = inputs.nixpkgs;
  };

  # Zero-secret offline ESP installer for golden L1 raw images.
  #
  # nix/modules/philia093.nix enables boot.philia093 so module evaluation uses
  # the canonical PhiLia093 configuration contract, while overriding the final
  # installer script avoids reading host /var/lib/sbctl keys during offline
  # make-disk-image.nix builds. Operators or CI harnesses sign the resulting
  # ESP binaries with ephemeral test keys when verifying enforcing Secure Boot.
  l1PhiliaInstallBootLoader =
    pkgs.writers.writePython3 "install-l1-philia093-bootloader"
      {
        flakeIgnore = [ "E501" ];
      }
      ''
        import json
        import os
        import shutil
        import sys
        import tomllib


        def toml_quote(value: str) -> str:
            return json.dumps(value)


        def toml_string_list(values: list[str]) -> str:
            return "[" + ", ".join(toml_quote(v) for v in values) + "]"


        def atomic_copy(src: str, dst: str) -> None:
            tmp = f"{dst}.tmp"
            shutil.copyfile(src, tmp)
            os.replace(tmp, dst)


        def atomic_write(dst: str, content: str) -> None:
            tmp = f"{dst}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp, dst)


        def main() -> None:
            if len(sys.argv) < 2:
                sys.stderr.write("usage: install-l1-philia093-bootloader <toplevel>\n")
                sys.exit(2)

            toplevel = os.path.realpath(sys.argv[1])
            boot_json_path = os.path.join(toplevel, "boot.json")
            with open(boot_json_path, "r", encoding="utf-8") as fh:
                boot_doc = json.load(fh)
            v1 = boot_doc["org.nixos.bootspec.v1"]

            kernel_src = v1["kernel"]
            initrd_src = v1["initrd"]
            init_path = v1["init"]
            kernel_version = v1.get("kernelVersion") or "6.18"
            linux_params = [f"init={init_path}"] + list(v1.get("kernelParams", []))

            esp = "${config.boot.loader.efi.efiSysMountPoint}"
            dirs = [
                os.path.join(esp, "EFI", "BOOT"),
                os.path.join(esp, "EFI", "philia093"),
                os.path.join(esp, "EFI", "elysia"),
                os.path.join(esp, "EFI", "nixos"),
            ]
            for d in dirs:
                os.makedirs(d, exist_ok=True)

            elysia_cur = os.path.join(esp, "EFI", "elysia", "elysia-x86_64.efi")
            elysia_prev = os.path.join(esp, "EFI", "elysia", "elysia-x86_64-prev.efi")
            toml_path = os.path.join(esp, "EFI", "philia093", "philia093.toml")
            prev_options: list[str] = []
            if os.path.isfile(toml_path) and not os.path.islink(toml_path):
                try:
                    with open(toml_path, "rb") as prev_fh:
                        prev_doc = tomllib.load(prev_fh)
                    raw_opts = (
                        prev_doc.get("actions", {})
                        .get("boot-elysia", {})
                        .get("chainload", {})
                        .get("options")
                    )
                    if isinstance(raw_opts, list) and all(isinstance(x, str) for x in raw_opts):
                        prev_options = list(raw_opts)
                except (OSError, ValueError):
                    prev_options = []
            if os.path.isfile(elysia_cur) and not os.path.islink(elysia_cur):
                atomic_copy(elysia_cur, elysia_prev)
            has_prev = os.path.isfile(elysia_prev) and not os.path.islink(elysia_prev)

            atomic_copy("${philiaEfiPath}", os.path.join(esp, "EFI", "BOOT", "BOOTX64.EFI"))
            atomic_copy("${philiaEfiPath}", os.path.join(esp, "EFI", "philia093", "philia093-x86_64.efi"))
            atomic_copy("${elysiaEfiPath}", elysia_cur)
            atomic_copy(kernel_src, os.path.join(esp, "EFI", "nixos", "linux-6.18.efi"))
            atomic_copy(initrd_src, os.path.join(esp, "EFI", "nixos", "initrd-6.18"))

            # Boot NixOS stage-2 directly (no Linux initrd) so /run/current-system,
            # activation links, and /run/current-system/sw/bin/{bash,ls} exist before
            # systemd starts. Linux fallback keeps bootspec's initrd-driven init.
            elysia_options = [
                f"init={toplevel}/prepare-root",
                "root=LABEL=nixos",
                "--rootfs=ext4fs",
                "console=ttyS0,115200n8",
                "elysia.uefi=philia093-l1",
            ]
            if not prev_options:
                prev_options = list(elysia_options)
            lines = [
                "version = 1",
                "",
                "[options]",
                'menu-style = "basic"',
                "menu-timeout = 3",
                'default-entry = "elysia"',
                "",
                "[actions.boot-elysia.chainload]",
                'path = "\\\\EFI\\\\elysia\\\\elysia-x86_64.efi"',
                f"options = {toml_string_list(elysia_options)}",
                "",
                "[entries.elysia]",
                'title = "Elysia (Default)"',
                'sort-key = "00-elysia"',
                'actions = ["boot-elysia"]',
                "",
            ]
            if has_prev:
                lines.extend(
                    [
                        "[actions.boot-elysia-prev.chainload]",
                        'path = "\\\\EFI\\\\elysia\\\\elysia-x86_64-prev.efi"',
                        f"options = {toml_string_list(prev_options)}",
                        "",
                        "[entries.elysia-prev]",
                        'title = "Elysia (Previous)"',
                        'sort-key = "05-elysia-prev"',
                        'actions = ["boot-elysia-prev"]',
                        "",
                    ]
                )
            lines.extend(
                [
                    "[actions.boot-linux-fallback.chainload]",
                    'path = "\\\\EFI\\\\nixos\\\\linux-6.18.efi"',
                    'linux-initrd = "\\\\EFI\\\\nixos\\\\initrd-6.18"',
                    f"options = {toml_string_list(linux_params)}",
                    "",
                    "[entries.linux-618-fallback]",
                    f"title = {toml_quote(f'NixOS Linux {kernel_version} (Fallback)')}",
                    'sort-key = "10-linux-fallback"',
                    'actions = ["boot-linux-fallback"]',
                    "",
                ]
            )
            atomic_write(toml_path, "\n".join(lines))


        if __name__ == "__main__":
            main()
      '';
in
{
  imports = [
    inputs.philia093.nixosModules.philia093
    inputs.elymalloc.nixosModules.memoryAllocator
    ./modules/philia093.nix
    ./modules/uutils-coreutils.nix
    ./modules/elysian-pipewire-live.nix
    ./modules/elysian-systemd.nix
    ./modules/elysian-dogfood-stack.nix
    ./modules/win-compat-runtime.nix
    ./modules/elysian-rattle.nix
    ./modules/elysian-antt.nix
    ./modules/elysian-simpipe-oracle.nix
    ./subhost-dev-profile.nix
    (modulesPath + "/profiles/qemu-guest.nix")
  ];

  options.elysian.subhostL1.swap = {
    enable = lib.mkEnableOption "opt-in L1 swapfile at /var/lib/elysian-swapfile";

    sizeMB = lib.mkOption {
      type = lib.types.ints.between 256 65536;
      default = 4096;
      description = "Swapfile size in MiB when elysian.subhostL1.swap.enable is true.";
    };

    device = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/elysian-swapfile";
      description = "Absolute path for the opt-in L1 swapfile.";
    };
  };

  config = {
    elysian.dogfoodStack.enable = lib.mkDefault false;

    assertions = [
      {
        assertion =
          let
            dev = config.elysian.subhostL1.swap.device;
            ldev = lib.toLower dev;
            denied = [
              "/dev"
              "/etc"
              "/boot"
              "/proc"
              "/sys"
              "/rpool"
              "/var/lib/sbctl"
              "/tmp"
              "/var/tmp"
              "/home"
              "/root"
              "/nix/store"
              "/run"
            ];
            hasPrefixBoundary = p: ldev == p || lib.hasPrefix "${p}/" ldev;
          in
          !config.elysian.subhostL1.swap.enable
          || (
            dev != ""
            && lib.hasPrefix "/" dev
            && dev != "/"
            && !(lib.hasSuffix "/" dev)
            && !(lib.hasInfix "/../" dev)
            && !(lib.hasSuffix "/.." dev)
            && !(lib.hasInfix "/./" dev)
            && !(lib.hasInfix "//" dev)
            && builtins.match ".*[\t\r\n].*" dev == null
            && !(lib.any hasPrefixBoundary denied)
          );
        message = "elysian.subhostL1.swap.device must be a safe absolute path outside denied prefixes and without traversal.";
      }
    ];

    swapDevices = lib.mkIf config.elysian.subhostL1.swap.enable [
      {
        device = config.elysian.subhostL1.swap.device;
        size = config.elysian.subhostL1.swap.sizeMB;
      }
    ];

  # ElyOS toolchain overlay (DAB-781 / DAB-1898): ElyMalloc, ElyLD, and
  # ElyLD-linked selfhostCore without replacing the global stdenv.
  nixpkgs.overlays = [ elyosToolchainOverlay ];

  # ElyMalloc as system-wide allocator via /etc/ld-nix.so.preload.
  environment.memoryAllocator.provider = "elymalloc";

  # Strict L1 VM Rust uutils coreutils: lib.hiPrio (-10) strictly outranks
  # selfhostCore (-5) so uutils wins on PATH with zero buildEnv collisions.
  elysian.uutilsCoreutils = {
    enable = true;
    mode = "strict-l1-vm";
    enableFindutils = true;
    enableDiffutils = true;
    elysianUnamePackage = elysianUnamePkg;
  };

  # subhost-dev-profile.nix declares `enableGuiIde ? false` as a module arg.
  _module.args.enableGuiIde = lib.mkDefault false;
  # Default extra root disk space for make-disk-image.nix (evalModules ignores `?`).
  _module.args.additionalSpace = lib.mkDefault "98304M";

  networking.hostName = "elysian-subhost-l1";
  # Synthetic deterministic hostId required by NixOS ZFS tooling (not a host ID).
  networking.hostId = "e1a51a01";
  networking.useDHCP = lib.mkDefault true;
  # Fallback DNS for QEMU SLIRP user-mode networking when DHCP omits nameservers.
  networking.nameservers = lib.mkDefault [ "10.0.2.3" ];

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
  # L1-3 hardening: include noexec so binaries cannot be executed from cache-ro.
  fileSystems."/agents/elysian/cache-ro" = {
    device = "elysian-cache";
    fsType = "virtiofs";
    options = [
      "ro"
      "nodev"
      "nosuid"
      "noexec"
      "nofail"
      "x-systemd.automount"
    ];
  };

  # Replace systemd-boot with PhiLia093 (Elysia default + Linux 6.18 fallback).
  boot.loader.systemd-boot.enable = lib.mkForce false;
  boot.loader.efi = {
    efiSysMountPoint = "/boot";
    # Avoid touching host NVRAM and populate removable /EFI/BOOT/BOOTX64.EFI.
    canTouchEfiVariables = false;
  };

  elysian.boot = {
    usePhiLia093 = true;
    philia093 = {
      package = philiaPkg;
      menuStyle = "basic";
      configurationLimit = 5;
      extraProfiles.elysia = {
        title = "Elysia (Default)";
        efiBinary = elysiaEfiPath;
        sortKey = "00-elysia";
        options = [
          "init=/sbin/init"
          "root=LABEL=nixos"
          "--rootfs=ext4fs"
          "console=ttyS0,115200n8"
          "elysia.uefi=philia093-l1"
        ];
      };
      settings = {
        options = {
          menu-timeout = 3;
          menu-style = "basic";
          default-entry = "elysia";
        };
      };
    };
  };

  boot.philia093 = {
    defaultEntry = "elysia";
    sortKey = "10-linux-fallback";
  };

  # Override the sbctl-signing installer so offline image builds never touch
  # /var/lib/sbctl or bake signing keys into the golden L1 raw image.
  system.build.installBootLoader = lib.mkForce l1PhiliaInstallBootLoader;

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

  # L1-1 hardening: restrict KVM and vsock device nodes to 0660 root:kvm
  # instead of world-writable 0666.
  services.udev.extraRules = ''
    KERNEL=="kvm", OWNER="root", GROUP="kvm", MODE="0660"
    KERNEL=="vhost-vsock", OWNER="root", GROUP="kvm", MODE="0660"
    KERNEL=="vsock", OWNER="root", GROUP="kvm", MODE="0660"
  '';

  # Unprivileged dev user with password login disabled (SSH public-key only).
  # hashedPassword = "*" keeps crypt() password authentication permanently
  # impossible while permitting ED25519 public-key login under UsePAM = true.
  users.users.elysian = {
    isNormalUser = true;
    extraGroups = [
      "wheel"
      "kvm"
      "audio"
    ];
    hashedPassword = "*";
  };

  systemd.tmpfiles.rules = [
    "d /agents/elysian/ci 0750 elysian users -"
    "d /agents/elysian/cache-ro 0755 root root -"
    "d /run/elysian-l1-runner 0700 elysian users -"
    # Pre-create /run/resolvconf before dhcpcd enters its mount namespace (avoids 226/NAMESPACE race).
    "d /run/resolvconf 0755 root root -"
    # Remove stale nix-daemon socket left on persistent ext4 across reboot.
    "r! /nix/var/nix/daemon-socket/socket"
    # Clear stale unsandboxed-build /homeless-shelter directories across boots.
    "R! /homeless-shelter - - - -"
  ];

  # Order dhcpcd after tmpfiles and resolvconf so /run/resolvconf exists when
  # PrivateMounts/mount namespacing runs at boot (DAB-3685).
  systemd.services.dhcpcd = {
    after = [
      "systemd-tmpfiles-setup.service"
      "resolvconf.service"
    ];
    wants = [
      "systemd-tmpfiles-setup.service"
      "resolvconf.service"
    ];
  };

  systemd.sockets.nix-daemon.socketConfig.RemoveOnStop = true;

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
      StandardOutput = "journal";
      StandardError = "journal";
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

      if mount -t virtiofs -o ro,nodev,nosuid,noexec elysian-seed "$mnt" 2>/dev/null; then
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
        for candidate in /dev/vda1 /dev/vda /dev/vdb1 /dev/vdb; do
          if mount -t vfat -o ro,nodev,nosuid,noexec,fmask=0077,dmask=0077 "$candidate" "$mnt" 2>/dev/null; then
            if [[ -f "$mnt/authorized_keys" && ! -L "$mnt/authorized_keys" ]] || \
               [[ -f "$mnt/runner.pat" && ! -L "$mnt/runner.pat" ]]; then
              mounted=1
              break
            fi
            umount "$mnt" || true
          fi
        done
      fi
      if [[ "$mounted" -eq 0 ]]; then
        msg="ELYSIAN_L1_SEED absent"
        echo "$msg"
        [[ -w /dev/console ]] && echo "$msg" >/dev/console || true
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
          # Allow only plain ssh-ed25519 / sk-ssh-ed25519 public keys with no options
          # (aligned with elysian-subhost-enroll-key; multi-word comments allowed).
          if [[ "$line" =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com)\ [A-Za-z0-9+/]{20,}={0,2}(\ [A-Za-z0-9._@:+-][A-Za-z0-9._@:+ -]*)?$ ]]; then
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
          msg="ELYSIAN_L1_SEED keys_installed=$count"
          echo "$msg"
          [[ -w /dev/console ]] && echo "$msg" >/dev/console || true
        else
          echo "ELYSIAN_L1_SEED keys_installed=0"
        fi
        rm -f "$validated"
      else
        echo "ELYSIAN_L1_SEED keys_installed=0"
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
    unitConfig.ConditionPathExists = "/dev/vsock";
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

  # Narrow NOPASSWD rules for the passwordless (`hashedPassword = "*"`) L1
  # maintenance user; no blanket ALL grant is permitted.
  # Disable sudo use_pty so non-PTY SSH maintenance (`sudo -n ...`) works cleanly.
  security.sudo.extraConfig = ''
    Defaults:elysian !use_pty
  '';
  security.sudo.extraRules = [
    {
      users = [ "elysian" ];
      commands =
        map
          (command: {
            inherit command;
            options = [ "NOPASSWD" ];
          })
          [
            "/run/current-system/sw/bin/elysian-l1-self-update"
            "/run/current-system/sw/bin/nixos-rebuild"
            "/run/current-system/sw/bin/systemctl"
            "/run/current-system/sw/bin/mount"
            "/run/current-system/sw/bin/umount"
          ];
    }
  ];

  # Ensure the FAT32 ESP is mounted at /boot even when systemd-fstab-generator
  # omits /run/systemd/generator/boot.mount.
  systemd.services.elysian-boot-mount = {
    description = "Ensure FAT32 ESP is mounted at /boot";
    wantedBy = [
      "local-fs.target"
      "multi-user.target"
    ];
    after = [
      "local-fs-pre.target"
      "systemd-udevd.service"
    ];
    unitConfig.ConditionPathExists = "/dev/disk/by-label/ESP";
    path = [
      pkgs.coreutils
      pkgs.util-linux
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    script = ''
      set -euo pipefail
      mkdir -p /boot
      if ! mountpoint -q /boot; then
        mount -t vfat -o rw,fmask=0077,dmask=0077 /dev/disk/by-label/ESP /boot
      fi
    '';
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

  # Ensure serial readiness check reports nested KVM, ElyMalloc preload, ElyLD
  # linker, and uutils availability cleanly to headless QEMU smoke harnesses
  # without requiring any baked-in login secret.
  systemd.services.elysian-l1-readiness = {
    description = "Report L1 nested-SVM, ElyMalloc, ElyLD, and uutils readiness on serial console";
    wantedBy = [ "multi-user.target" ];
    after = [
      "systemd-modules-load.service"
      "elysian-l1-seed.service"
    ];
    path = [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.elyld-ld
      pkgs.elyld
      elysiaGuest.elysia-elyld-probe
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      StandardOutput = "journal";
      StandardError = "journal";
    };
    script = ''
      set -euo pipefail
      export PATH="/run/current-system/sw/bin:$PATH"
      kvm_ok=0
      nested_ok=0
      elymalloc_ok=0
      elyld_ok=0
      uutils_ok=0
      if [[ -c /dev/kvm ]]; then
        kvm_ok=1
      fi
      if [[ -r /sys/module/kvm_amd/parameters/nested ]]; then
        val="$(cat /sys/module/kvm_amd/parameters/nested 2>/dev/null || true)"
        if [[ "$val" == "1" || "$val" == "Y" || "$val" == "y" ]]; then
          nested_ok=1
        fi
      fi
      if command -v elysia-elyld-probe >/dev/null 2>&1 && elysia-elyld-probe --require-elymalloc >/dev/null 2>&1; then
        elymalloc_ok=1
      fi
      if command -v ld.elyld >/dev/null 2>&1 && command -v elyld >/dev/null 2>&1; then
        elyld_ok=1
      fi
      if [[ -x /run/current-system/sw/bin/ls ]] && /run/current-system/sw/bin/ls --version 2>/dev/null | grep -qi uutils; then
        uutils_ok=1
      fi
      msg="ELYSIAN_L1_BOOT_OK kvm=$kvm_ok nested_svm=$nested_ok elymalloc=$elymalloc_ok elyld=$elyld_ok uutils=$uutils_ok"
      echo "$msg"
      [[ -w /dev/console ]] && echo "$msg" >/dev/console || true
    '';
  };

  # Expose Mesa Lavapipe software Vulkan ICD for headless CUDA-over-Vulkan L1 runs.
  hardware.graphics.enable = true;
  environment.variables.VK_ICD_FILENAMES = "${pkgs.mesa}/share/vulkan/icd.d/lvp_icd.x86_64.json";

  environment.systemPackages = with pkgs; [
    # Priority -5 lets selfhostCore outrank default packages (5) while yielding
    # coreutils/findutils/diffutils binaries to uutils (lib.hiPrio -10).
    (lib.setPrio (-5) selfhostCore)
    elyld
    elyld-ld
    elymalloc
    elysiaGuest.elysia-elyld-probe
    qemu_kvm
    swtpm
    tpm2-tools
    zfs
    xfsprogs
    f2fs-tools
    bcachefs-tools
    nfs-utils
    rdma-core
    mesa
    vulkan-loader
    vulkan-tools
    openssh
    socat
    (pkgs.writeShellApplication {
      name = "elysian-l1-self-update";
      runtimeInputs = [
        pkgs.coreutils
        pkgs.nixos-rebuild
        pkgs.systemd
        pkgs.util-linux
      ];
      text = ''
        set -euo pipefail
        mode="flake"
        flake_ref="path:.#subhost-l1"
        kernel_efi=""
        dry_run=0
        do_reboot=0
        while [ "$#" -gt 0 ]; do
          case "$1" in
            --flake)
              shift
              [ "$#" -gt 0 ] || { echo "elysian-l1-self-update: missing --flake value" >&2; exit 2; }
              mode="flake"
              flake_ref="$1"
              ;;
            --kernel-efi)
              shift
              [ "$#" -gt 0 ] || { echo "elysian-l1-self-update: missing --kernel-efi value" >&2; exit 2; }
              mode="kernel"
              kernel_efi="$1"
              ;;
            --dry-run) dry_run=1 ;;
            --reboot) do_reboot=1 ;;
            *)
              echo "usage: elysian-l1-self-update [--flake REF | --kernel-efi PATH] [--dry-run] [--reboot]" >&2
              exit 2
              ;;
          esac
          shift
        done

        if [ "$mode" = "kernel" ]; then
          if [ -z "$kernel_efi" ] || [ ! -f "$kernel_efi" ] || [ -L "$kernel_efi" ]; then
            echo "elysian-l1-self-update: --kernel-efi must be a regular non-symlink file" >&2
            exit 1
          fi
          case "$kernel_efi" in
            *..*) echo "elysian-l1-self-update: traversal rejected in --kernel-efi" >&2; exit 1 ;;
          esac
          efi_size=$(stat -c%s -- "$kernel_efi")
          if [ "$efi_size" -lt 1048576 ]; then
            echo "elysian-l1-self-update: --kernel-efi too small ($efi_size bytes < 1 MiB)" >&2
            exit 1
          fi
          efi_magic=$(od -An -tx1 -N2 -- "$kernel_efi" | tr -d ' \n')
          if [ "$efi_magic" != "4d5a" ]; then
            echo "elysian-l1-self-update: --kernel-efi missing MZ PE magic (got $efi_magic)" >&2
            exit 1
          fi
          dst="/boot/EFI/elysia/elysia-x86_64.efi"
          prev="/boot/EFI/elysia/elysia-x86_64-prev.efi"
          if [ "$dry_run" -eq 1 ]; then
            echo "dry-run: install $kernel_efi -> $dst (backup -> $prev)"
            exit 0
          fi
          if ! mountpoint -q /boot; then
            mount -t vfat -o rw,fmask=0077,dmask=0077 /dev/disk/by-label/ESP /boot
          fi
          mountpoint -q /boot || { echo "elysian-l1-self-update: /boot is not mounted" >&2; exit 1; }
          mkdir -p /boot/EFI/elysia
          tmp_prev=""
          tmp_new=""
          rollback() {
            rc=$?
            [ -n "$tmp_prev" ] && rm -f -- "$tmp_prev" || true
            [ -n "$tmp_new" ] && rm -f -- "$tmp_new" || true
            exit "$rc"
          }
          trap rollback EXIT
          if [ -f "$dst" ] && [ ! -L "$dst" ]; then
            tmp_prev="$prev.tmp.$$"
            cp -f -- "$dst" "$tmp_prev"
            mv -fT "$tmp_prev" "$prev"
            tmp_prev=""
          fi
          read -r src_sha _ < <(sha256sum -- "$kernel_efi")
          tmp_new="$dst.tmp.$$"
          cp -f -- "$kernel_efi" "$tmp_new"
          read -r dst_sha _ < <(sha256sum -- "$tmp_new")
          if [ "$src_sha" != "$dst_sha" ]; then
            echo "elysian-l1-self-update: sha256 mismatch installing kernel EFI" >&2
            exit 1
          fi
          mv -fT "$tmp_new" "$dst"
          tmp_new=""
          trap - EXIT
          sync
          echo "ELYSIAN_L1_KERNEL_UPDATED sha256=$dst_sha"
        else
          if [[ ! "$flake_ref" =~ ^[A-Za-z0-9._:/#@+=,][A-Za-z0-9._:/#@+=,-]{0,255}$ ]]; then
            echo "elysian-l1-self-update: invalid flake ref" >&2
            exit 2
          fi
          if [ "$dry_run" -eq 1 ]; then
            nixos-rebuild dry-activate --flake "$flake_ref" --show-trace
            exit 0
          fi
          nixos-rebuild switch --flake "$flake_ref"
        fi

        if [ "$do_reboot" -eq 1 ] && [ "$dry_run" -eq 0 ]; then
          systemctl reboot
        fi
      '';
    })
  ];

  # Keep the image lean for fast golden cloning and CI smoke boots.
  documentation.enable = false;
  nix.settings.experimental-features = [
    "nix-command"
    "flakes"
  ];
  nix.settings.trusted-users = [
    "root"
    "elysian"
  ];
  # Temporary L1 setting until full Linux namespaces support sandboxed builds
  # on Elysia (tracked in DAB-3469).
  nix.settings.sandbox = false;

  system.build.subhostL1Image = import (modulesPath + "/../lib/make-disk-image.nix") {
    inherit pkgs lib config;
    name = "elysian-subhost-l1-image";
    baseName = "l1-root";
    format = "raw";
    partitionTableType = "efi";
    label = "nixos";
    diskSize = "auto";
    inherit additionalSpace;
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
  };
}
