# Storage & RT-Faults Chaos Monkey (`.#elysian-chaos-monkey`, M7.5c).
{
  lib,
  pkgs,
  elysianFirecracker,
  elysianZfsOracle,
  elysianQemuDebug,
  linuxPackages ? pkgs.linuxPackages,
}:

let
  kernel = linuxPackages.kernel;

  chaosGuestBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-chaos-monkey-guest-bin";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static -pthread ${./chaos_monkey_guest.c} -o elysian-chaos-monkey-guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp elysian-chaos-monkey-guest $out/bin/elysian-chaos-monkey-guest
    '';
  };

  sentinel = "ELYSIAN_FC_EXIT=";

  chaosInit = pkgs.writeScript "elysian-chaos-monkey-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=32m tmpfs /tmp
    chmod 1777 /tmp

    /bin/elysian-chaos-monkey-guest
    rc="$?"
    echo "${sentinel}$rc"
    sync
    reboot -f
    sleep 5
    poweroff -f
  '';

  initrd =
    pkgs.runCommand "elysian-chaos-monkey-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${chaosGuestBin}/bin/elysian-chaos-monkey-guest root/bin/elysian-chaos-monkey-guest
        chmod 755 root/bin/elysian-chaos-monkey-guest
        cp ${chaosInit} root/init
        chmod 755 root/init
        (cd root && find . | sort | cpio -o -H newc --quiet -R 0:0) | gzip -9 > "$out"
      '';

  guest = pkgs.runCommand "elysian-chaos-monkey-guest" { } ''
    mkdir -p $out
    ln -s ${kernel.dev}/vmlinux $out/vmlinux
    ln -s ${initrd} $out/initrd
  '';

  elysiaRootfs =
    pkgs.runCommand "elysian-chaos-monkey-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys rootfs/etc
        chmod 1777 rootfs/tmp
        cp ${chaosGuestBin}/bin/elysian-chaos-monkey-guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  runner = pkgs.writeShellScriptBin "elysian-chaos-monkey" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        elysianZfsOracle
        elysianQemuDebug
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_CHAOS_GUEST="''${ELYSIAN_CHAOS_GUEST:-${guest}}"
    export ELYSIAN_CHAOS_ELYSIA_ROOTFS="''${ELYSIAN_CHAOS_ELYSIA_ROOTFS:-${elysiaRootfs}}"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    export ELYSIAN_ZFS_ORACLE_BIN="''${ELYSIAN_ZFS_ORACLE_BIN:-${elysianZfsOracle}/bin/elysian-zfs-oracle}"
    export ELYSIAN_QEMU_DEBUG_BIN="''${ELYSIAN_QEMU_DEBUG_BIN:-${elysianQemuDebug}/bin/elysian-qemu-debug}"
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_chaos_monkey.py} "$@"
  '';
in
{
  elysian-chaos-monkey = runner;
  elysian-chaos-monkey-guest = guest;
  elysian-chaos-monkey-guest-bin = chaosGuestBin;
  elysian-chaos-monkey-elysia-rootfs = elysiaRootfs;
}
