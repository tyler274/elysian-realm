# Sub-second Firecracker x86_64 microVM guest and host runner for Elysian (TYL-139/140).
#
# Builds:
#   - `guest`: nixpkgs vmlinux + busybox initrd + zstd read-only /nix/store SquashFS
#   - `runner`: `elysian-firecracker` CLI with serial capture, sentinel exit codes,
#               hard timeout, and `--gdb` QEMU fallback
#   - `zfsSandbox`: `elysian-zfs-sandbox` space-conserving ZFS CoW clone CLI
#   - `check`: KVM-gated derivation that boots the smoke guest end-to-end
{
  lib,
  pkgs,
  callPackage,
  linuxPackages,
  firecracker,
  qemu_kvm,
  python3,
  coreutils,
  bash,
  gnugrep,
  binutils-unwrapped,
  llvmPackages,
  buildEnv,
  runCommand,
  writeShellScriptBin,
  vcpus ? 2,
  memMib ? 512,
  defaultSuite ? "smoke",
  sentinel ? "ELYSIAN_FC_EXIT=",
}:

let
  storeLib = callPackage ./squashfs-store.nix { inherit linuxPackages; };
  kernel = linuxPackages.kernel;
  vmlinux = "${kernel.dev}/vmlinux";

  guestTools = buildEnv {
    name = "elysian-fc-guest-tools";
    paths = [
      bash
      coreutils
      gnugrep
    ];
    ignoreCollisions = true;
  };

  smokeSuite = writeShellScriptBin "elysian-fc-suite" ''
    set -euo pipefail
    export PATH="${guestTools}/bin:$PATH"
    suite="''${1:-${defaultSuite}}"
    echo "==> elysian-fc-suite=$suite kernel=$(uname -r) arch=$(uname -m)"

    case "$suite" in
      smoke)
        # Verify /nix/store is mounted read-only SquashFS and /tmp is writable tmpfs.
        grep -q ' /nix/store squashfs ro,' /proc/mounts
        grep -q ' /tmp tmpfs rw,' /proc/mounts
        if touch /nix/store/.elysian-ro-check 2>/dev/null; then
          echo "FAIL: /nix/store is unexpectedly writable" >&2
          exit 1
        fi
        printf 'elysian-smoke-ok\n' > /tmp/elysian-rw-check
        test "$(cat /tmp/elysian-rw-check)" = "elysian-smoke-ok"
        echo "PASS: read-only /nix/store SquashFS + writable /tmp tmpfs verified"
        ;;
      *)
        echo "FAIL: unknown elysian suite: $suite" >&2
        exit 2
        ;;
    esac
  '';

  rootfs = storeLib.mkStoreSquashfs {
    fileName = "elysian-fc-rootfs";
    storeContents = [
      smokeSuite
      guestTools
    ];
  };

  initrd = storeLib.mkFirecrackerInitrd {
    inherit kernel defaultSuite sentinel;
    entrypoint = "${smokeSuite}/bin/elysian-fc-suite";
    extraToolsPath = "${guestTools}/bin";
  };

  guest = runCommand "elysian-firecracker-guest" { } ''
    mkdir -p $out
    ln -s ${vmlinux} $out/vmlinux
    ln -s ${initrd} $out/initrd
    ln -s ${rootfs} $out/rootfs.squashfs
    printf '%s\n' ${lib.escapeShellArg defaultSuite} > $out/default-suite
    printf '%s\n' ${lib.escapeShellArg sentinel} > $out/sentinel
  '';

  # Keep all sandbox Python modules in one directory so relative imports
  # (`import symbolize`) and `gdb_elysia.py` paths resolve reliably from the store.
  pyLib = runCommand "elysian-sandbox-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_firecracker.py} $out/elysian_firecracker.py
    cp ${./symbolize.py} $out/symbolize.py
    cp ${./elysian_qemu_debug.py} $out/elysian_qemu_debug.py
    cp ${./gdb_elysia.py} $out/gdb_elysia.py
    cp ${./zfs_cow_sandbox.py} $out/zfs_cow_sandbox.py
  '';

  symbolizerBins = [
    llvmPackages.bintools-unwrapped
    binutils-unwrapped
  ];

  runner = writeShellScriptBin "elysian-firecracker" ''
    export PATH="${
      lib.makeBinPath (
        [
          python3
          firecracker
          qemu_kvm
          coreutils
        ]
        ++ symbolizerBins
      )
    }:$PATH"
    export ELYSIAN_FC_GUEST="''${ELYSIAN_FC_GUEST:-${guest}}"
    export ELYSIAN_FC_VCPUS="''${ELYSIAN_FC_VCPUS:-${toString vcpus}}"
    export ELYSIAN_FC_MEM_MIB="''${ELYSIAN_FC_MEM_MIB:-${toString memMib}}"
    exec ${python3}/bin/python3 -B ${pyLib}/elysian_firecracker.py "$@"
  '';

  gpuInputGuestBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-gpu-input-oracle-guest-bin";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static ${./gpu_input_oracle_guest.c} -o elysian-gpu-input-oracle-guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp elysian-gpu-input-oracle-guest $out/bin/elysian-gpu-input-oracle-guest
    '';
  };

  gpuInputInitScript = pkgs.writeScript "elysian-gpu-input-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=32m tmpfs /tmp

    while IFS= read -r mod; do
      [ -z "$mod" ] && continue
      insmod "/lib/modules/$mod.ko" || true
    done < /lib/modules/load-order.txt

    i=0
    while [ ! -e /dev/dri/card0 ] && [ "$i" -lt 60 ]; do
      sleep 0.05
      i=$((i + 1))
    done

    /bin/elysian-gpu-input-oracle-guest
    rc="$?"
    echo "${sentinel}$rc"
    sync
    poweroff -f
  '';

  gpuInputInitrd =
    runCommand "elysian-gpu-input-oracle-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
          pkgs.xz
          pkgs.zstd
          python3
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp root/lib/modules
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${gpuInputGuestBin}/bin/elysian-gpu-input-oracle-guest root/bin/elysian-gpu-input-oracle-guest
        chmod 755 root/bin/elysian-gpu-input-oracle-guest
        cp ${gpuInputInitScript} root/init
        chmod 755 root/init

        python3 - "${kernel.modules}/lib/modules/${kernel.modDirVersion}" "root/lib/modules" <<'PY'
        from pathlib import Path
        import shutil
        import subprocess
        import sys

        mod_dir = Path(sys.argv[1])
        out_dir = Path(sys.argv[2])
        dep_map: dict[str, list[str]] = {}
        name_to_rel: dict[str, str] = {}

        for line in (mod_dir / "modules.dep").read_text(encoding="utf-8").splitlines():
            if ":" not in line:
                continue
            target, deps = line.split(":", 1)
            target = target.strip()
            dep_map[target] = [d.strip() for d in deps.split() if d.strip()]
            stem = Path(target).name.split(".ko", 1)[0].replace("-", "_")
            name_to_rel[stem] = target

        roots = ["virtio_pci", "virtio_gpu", "uinput", "evdev"]
        visited: set[str] = set()
        order: list[str] = []

        def dfs(rel: str) -> None:
            if rel in visited:
                return
            visited.add(rel)
            for dep in dep_map.get(rel, []):
                dfs(dep)
            order.append(rel)

        for r in roots:
            if r in name_to_rel:
                dfs(name_to_rel[r])

        names: list[str] = []
        for rel in order:
            src = mod_dir / rel
            stem = src.name.split(".ko", 1)[0]
            dst = out_dir / f"{stem}.ko"
            if src.name.endswith(".ko.xz"):
                with dst.open("wb") as fh:
                    subprocess.run(["xz", "-dc", str(src)], stdout=fh, check=True)
            elif src.name.endswith(".ko.zst"):
                with dst.open("wb") as fh:
                    subprocess.run(["zstd", "-dc", str(src)], stdout=fh, check=True)
            else:
                shutil.copyfile(src, dst)
            names.append(stem)

        (out_dir / "load-order.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
        PY

        (cd root && find . | sort | cpio -o -H newc --quiet -R 0:0) | gzip -9 > "$out"
      '';

  gpuInputGuest = runCommand "elysian-gpu-input-oracle-guest" { } ''
    mkdir -p $out
    ln -s ${vmlinux} $out/vmlinux
    ln -s ${gpuInputInitrd} $out/initrd
  '';

  gpuInputElysiaRootfs =
    runCommand "elysian-gpu-input-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys rootfs/etc
        chmod 1777 rootfs/tmp
        cp ${gpuInputGuestBin}/bin/elysian-gpu-input-oracle-guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  zfsBootProbeBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-zfs-boot-probe-guest-bin";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static ${./zfs_boot_probe_guest.c} -o elysian-zfs-boot-probe-guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp elysian-zfs-boot-probe-guest $out/bin/elysian-zfs-boot-probe-guest
    '';
  };

  zfsBootElysiaRootfs =
    runCommand "elysian-zfs-boot-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys rootfs/etc rootfs/zfs
        chmod 1777 rootfs/tmp
        cp ${zfsBootProbeBin}/bin/elysian-zfs-boot-probe-guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  kvmVmmGuestBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-kvm-vmm-probe-guest-bin";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static ${./kvm_vmm_probe_guest.c} -o elysian-kvm-vmm-probe-guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp elysian-kvm-vmm-probe-guest $out/bin/elysian-kvm-vmm-probe-guest
    '';
  };

  kvmVmmInitScript = pkgs.writeScript "elysian-kvm-vmm-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=32m tmpfs /tmp

    nested_args=""
    if grep -q 'elysian_kvm_nested=1' /proc/cmdline 2>/dev/null; then
      nested_args="nested=1"
    fi
    while IFS= read -r mod; do
      [ -z "$mod" ] && continue
      case "$mod" in
        kvm-amd|kvm_amd|kvm-intel|kvm_intel) insmod "/lib/modules/$mod.ko" $nested_args 2>/dev/null || true ;;
        *) insmod "/lib/modules/$mod.ko" 2>/dev/null || true ;;
      esac
    done < /lib/modules/load-order.txt

    /bin/elysian-kvm-vmm-probe-guest
    rc="$?"
    echo "${sentinel}$rc"
    sync
    poweroff -f
  '';

  kvmVmmInitrd =
    runCommand "elysian-kvm-vmm-oracle-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
          pkgs.xz
          pkgs.zstd
          python3
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp root/lib/modules
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${kvmVmmGuestBin}/bin/elysian-kvm-vmm-probe-guest root/bin/elysian-kvm-vmm-probe-guest
        chmod 755 root/bin/elysian-kvm-vmm-probe-guest
        cp ${kvmVmmInitScript} root/init
        chmod 755 root/init

        python3 - "${kernel.modules}/lib/modules/${kernel.modDirVersion}" "root/lib/modules" <<'PY'
        from pathlib import Path
        import shutil
        import subprocess
        import sys

        mod_dir = Path(sys.argv[1])
        out_dir = Path(sys.argv[2])
        dep_map: dict[str, list[str]] = {}
        name_to_rel: dict[str, str] = {}

        for line in (mod_dir / "modules.dep").read_text(encoding="utf-8").splitlines():
            if ":" not in line:
                continue
            target, deps = line.split(":", 1)
            target = target.strip()
            dep_map[target] = [d.strip() for d in deps.split() if d.strip()]
            stem = Path(target).name.split(".ko", 1)[0].replace("-", "_")
            name_to_rel[stem] = target

        roots = ["kvm", "kvm_amd", "kvm_intel"]
        visited: set[str] = set()
        order: list[str] = []

        def dfs(rel: str) -> None:
            if rel in visited:
                return
            visited.add(rel)
            for dep in dep_map.get(rel, []):
                dfs(dep)
            order.append(rel)

        for r in roots:
            if r in name_to_rel:
                dfs(name_to_rel[r])

        names: list[str] = []
        for rel in order:
            src = mod_dir / rel
            stem = src.name.split(".ko", 1)[0]
            dst = out_dir / f"{stem}.ko"
            if src.name.endswith(".ko.xz"):
                with dst.open("wb") as fh:
                    subprocess.run(["xz", "-dc", str(src)], stdout=fh, check=True)
            elif src.name.endswith(".ko.zst"):
                with dst.open("wb") as fh:
                    subprocess.run(["zstd", "-dc", str(src)], stdout=fh, check=True)
            else:
                shutil.copyfile(src, dst)
            names.append(stem)

        (out_dir / "load-order.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
        PY

        (cd root && find . | sort | cpio -o -H newc --quiet -R 0:0) | gzip -9 > "$out"
      '';

  kvmVmmGuest = runCommand "elysian-kvm-vmm-oracle-guest" { } ''
    mkdir -p $out
    ln -s ${vmlinux} $out/vmlinux
    ln -s ${kvmVmmInitrd} $out/initrd
  '';

  kvmVmmElysiaRootfs =
    runCommand "elysian-kvm-vmm-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys rootfs/etc
        chmod 1777 rootfs/tmp
        cp ${kvmVmmGuestBin}/bin/elysian-kvm-vmm-probe-guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  qemuDebug = writeShellScriptBin "elysian-qemu-debug" ''
    export PATH="${
      lib.makeBinPath (
        [
          python3
          qemu_kvm
          coreutils
        ]
        ++ symbolizerBins
      )
    }:$PATH"
    export ELYSIAN_GPU_INPUT_GUEST="''${ELYSIAN_GPU_INPUT_GUEST:-${gpuInputGuest}}"
    export ELYSIAN_GPU_INPUT_ELYSIA_ROOTFS="''${ELYSIAN_GPU_INPUT_ELYSIA_ROOTFS:-${gpuInputElysiaRootfs}}"
    export ELYSIAN_ZFS_BOOT_ELYSIA_ROOTFS="''${ELYSIAN_ZFS_BOOT_ELYSIA_ROOTFS:-${zfsBootElysiaRootfs}}"
    export ELYSIAN_KVM_VMM_GUEST="''${ELYSIAN_KVM_VMM_GUEST:-${kvmVmmGuest}}"
    export ELYSIAN_KVM_VMM_ELYSIA_ROOTFS="''${ELYSIAN_KVM_VMM_ELYSIA_ROOTFS:-${kvmVmmElysiaRootfs}}"
    exec ${python3}/bin/python3 -B ${pyLib}/elysian_qemu_debug.py --gdb-script ${pyLib}/gdb_elysia.py "$@"
  '';

  symbolizeCli = writeShellScriptBin "elysian-symbolize" ''
    export PATH="${lib.makeBinPath ([ python3 ] ++ symbolizerBins)}:$PATH"
    exec ${python3}/bin/python3 -B ${pyLib}/symbolize.py "$@"
  '';

  zfsSandbox = writeShellScriptBin "elysian-zfs-sandbox" ''
    export PATH="${lib.makeBinPath [ python3 ]}:$PATH"
    exec ${python3}/bin/python3 -B ${pyLib}/zfs_cow_sandbox.py "$@"
  '';
in
{
  inherit
    guest
    initrd
    rootfs
    runner
    qemuDebug
    gpuInputGuest
    gpuInputGuestBin
    gpuInputElysiaRootfs
    zfsBootElysiaRootfs
    kvmVmmGuest
    kvmVmmGuestBin
    kvmVmmElysiaRootfs
    symbolizeCli
    zfsSandbox
    ;
  inherit (storeLib) mkStoreSquashfs mkFirecrackerInitrd;

  check = runCommand "elysian-firecracker-smoke-check" { requiredSystemFeatures = [ "kvm" ]; } ''
    mkdir -p $out
    ${runner}/bin/elysian-firecracker --timeout 30 --log "$out/serial.log"
  '';
}
