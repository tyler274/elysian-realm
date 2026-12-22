# Differential Syscall Fuzzer (`.#elysian-diff-fuzz`, M7.5b / ZFS-M3c).
{
  lib,
  pkgs,
  elysianFirecracker,
  elysianZfsOracle,
  elysianZfsOracleGuest,
  elysianQemuDebug,
  linuxPackages ? pkgs.linuxPackages,
}:

let
  kernel = linuxPackages.kernel;
  zfsMod = linuxPackages.zfs_2_4;
  zfsTools = pkgs.zfs_2_4;

  aggregatedModules = pkgs.aggregateModules [
    kernel.modules
    zfsMod
  ];

  guestTools = pkgs.buildEnv {
    name = "elysian-diff-fuzz-zfs-tools";
    paths = [
      zfsTools
      pkgs.util-linux
      pkgs.coreutils
    ];
    ignoreCollisions = true;
  };

  diffFuzzBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-diff-fuzz-guest-bin";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static ${./diff_fuzz_guest.c} -o elysian-diff-fuzz-guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp elysian-diff-fuzz-guest $out/bin/elysian-diff-fuzz-guest
    '';
  };

  sentinel = "ELYSIAN_FC_EXIT=";

  fuzzInit = pkgs.writeScript "elysian-diff-fuzz-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=32m tmpfs /tmp
    chmod 1777 /tmp

    /bin/elysian-diff-fuzz-guest
    rc="$?"
    echo "${sentinel}$rc"
    sync
    reboot -f
    sleep 5
    poweroff -f
  '';

  initrd =
    pkgs.runCommand "elysian-diff-fuzz-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${diffFuzzBin}/bin/elysian-diff-fuzz-guest root/bin/elysian-diff-fuzz-guest
        chmod 755 root/bin/elysian-diff-fuzz-guest
        cp ${fuzzInit} root/init
        chmod 755 root/init
        (cd root && find . | sort | cpio -o -H newc --quiet -R 0:0) | gzip -9 > "$out"
      '';

  guest = pkgs.runCommand "elysian-diff-fuzz-guest" { } ''
    mkdir -p $out
    ln -s ${kernel.dev}/vmlinux $out/vmlinux
    ln -s ${initrd} $out/initrd
  '';

  zfsInit = pkgs.writeScript "elysian-diff-fuzz-zfs-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="${zfsTools}/bin:/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp /run /zfs /nix/store /etc/zfs
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=64m tmpfs /tmp
    mount -t tmpfs -o size=16m tmpfs /run
    ln -sf /proc/self/fd /dev/fd 2>/dev/null || true
    ln -sf /proc/self/mounts /etc/mtab 2>/dev/null || true

    while IFS= read -r mod; do
      [ -z "$mod" ] && continue
      case "$mod" in
        spl) insmod "/lib/modules/$mod.ko" spl_hostid=0x00bab10c || { echo "${sentinel}120"; poweroff -f; } ;;
        *) insmod "/lib/modules/$mod.ko" || { echo "${sentinel}120"; poweroff -f; } ;;
      esac
    done < /lib/modules/load-order.txt

    i=0
    while [ ! -b /dev/vdb ] && [ "$i" -lt 100 ]; do
      sleep 0.05
      i=$((i + 1))
    done

    mount -t squashfs -o ro /dev/vda /nix/store || { echo "${sentinel}121"; poweroff -f; }
    zpool import -f -d /dev -N plain || { echo "${sentinel}122"; poweroff -f; }
    mount -t zfs -o zfsutil plain /zfs || { zfs set mountpoint=/zfs plain && zfs mount plain; } || { zpool export plain 2>/dev/null || true; echo "${sentinel}123"; poweroff -f; }

    /bin/elysian-diff-fuzz-guest
    rc="$?"
    umount /zfs 2>/dev/null || true
    zpool export plain 2>/dev/null || true
    echo "${sentinel}$rc"
    sync
    poweroff -f
  '';

  zfsInitrd =
    pkgs.runCommand "elysian-diff-fuzz-zfs-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
          pkgs.xz
          pkgs.zstd
          pkgs.python3
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp root/lib/modules
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${diffFuzzBin}/bin/elysian-diff-fuzz-guest root/bin/elysian-diff-fuzz-guest
        chmod 755 root/bin/elysian-diff-fuzz-guest
        cp ${zfsInit} root/init
        chmod 755 root/init

        ${pkgs.python3}/bin/python3 - "${aggregatedModules}/lib/modules/${kernel.modDirVersion}" "root/lib/modules" <<'PY'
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

        roots = ["virtio_pci", "virtio_blk", "squashfs", "spl", "zfs"]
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

  zfsGuest = pkgs.runCommand "elysian-diff-fuzz-zfs-guest" { } ''
    mkdir -p $out
    ln -s ${kernel.dev}/vmlinux $out/vmlinux
    ln -s ${zfsInitrd} $out/initrd
  '';

  elysiaRootfs =
    pkgs.runCommand "elysian-diff-fuzz-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys rootfs/etc rootfs/zfs
        chmod 1777 rootfs/tmp
        cp ${diffFuzzBin}/bin/elysian-diff-fuzz-guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  runner = pkgs.writeShellScriptBin "elysian-diff-fuzz" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        elysianZfsOracle
        elysianQemuDebug
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_DIFF_FUZZ_GUEST="''${ELYSIAN_DIFF_FUZZ_GUEST:-${guest}}"
    export ELYSIAN_DIFF_FUZZ_ELYSIA_ROOTFS="''${ELYSIAN_DIFF_FUZZ_ELYSIA_ROOTFS:-${elysiaRootfs}}"
    export ELYSIAN_DIFF_FUZZ_ZFS_GUEST="''${ELYSIAN_DIFF_FUZZ_ZFS_GUEST:-${zfsGuest}}"
    export ELYSIAN_DIFF_FUZZ_ZFS_ROOTFS="''${ELYSIAN_DIFF_FUZZ_ZFS_ROOTFS:-${elysianZfsOracleGuest}/rootfs.squashfs}"
    export ELYSIAN_ZFS_ORACLE_BIN="''${ELYSIAN_ZFS_ORACLE_BIN:-${elysianZfsOracle}/bin/elysian-zfs-oracle}"
    export ELYSIAN_QEMU_DEBUG_BIN="''${ELYSIAN_QEMU_DEBUG_BIN:-${elysianQemuDebug}/bin/elysian-qemu-debug}"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_diff_fuzz.py} "$@"
  '';
in
{
  elysian-diff-fuzz = runner;
  elysian-diff-fuzz-guest = guest;
  elysian-diff-fuzz-zfs-guest = zfsGuest;
  elysian-diff-fuzz-guest-bin = diffFuzzBin;
  elysian-diff-fuzz-elysia-rootfs = elysiaRootfs;
}
