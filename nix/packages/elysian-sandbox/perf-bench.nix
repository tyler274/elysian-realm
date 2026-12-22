# Differential Performance Benchmark Suite (`.#elysian-perf-bench`, M7.6c).
{
  lib,
  pkgs,
  elysianFirecracker,
  linuxPackages ? pkgs.linuxPackages,
}:

let
  kernel = linuxPackages.kernel;

  perfBenchBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-perf-bench-guest-bin";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static ${./perf_bench_guest.c} -o elysian-perf-bench-guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp elysian-perf-bench-guest $out/bin/elysian-perf-bench-guest
    '';
  };

  sentinel = "ELYSIAN_FC_EXIT=";

  perfInit = pkgs.writeScript "elysian-perf-bench-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=32m tmpfs /tmp
    chmod 1777 /tmp

    /bin/elysian-perf-bench-guest
    rc="$?"
    echo "${sentinel}$rc"
    sync
    reboot -f
    sleep 5
    poweroff -f
  '';

  initrd =
    pkgs.runCommand "elysian-perf-bench-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${perfBenchBin}/bin/elysian-perf-bench-guest root/bin/elysian-perf-bench-guest
        chmod 755 root/bin/elysian-perf-bench-guest
        cp ${perfInit} root/init
        chmod 755 root/init
        (cd root && find . | sort | cpio -o -H newc --quiet -R 0:0) | gzip -9 > "$out"
      '';

  guest = pkgs.runCommand "elysian-perf-bench-guest" { } ''
    mkdir -p $out
    ln -s ${kernel.dev}/vmlinux $out/vmlinux
    ln -s ${initrd} $out/initrd
  '';

  elysiaRootfs =
    pkgs.runCommand "elysian-perf-bench-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys rootfs/etc
        chmod 1777 rootfs/tmp
        cp ${perfBenchBin}/bin/elysian-perf-bench-guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  runner = pkgs.writeShellScriptBin "elysian-perf-bench" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_PERF_BENCH_GUEST="''${ELYSIAN_PERF_BENCH_GUEST:-${guest}}"
    export ELYSIAN_PERF_BENCH_ELYSIA_ROOTFS="''${ELYSIAN_PERF_BENCH_ELYSIA_ROOTFS:-${elysiaRootfs}}"
    export ELYSIAN_PERF_RATCHET="''${ELYSIAN_PERF_RATCHET:-${./perf-ratchet.json}}"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_perf_bench.py} "$@"
  '';
in
{
  elysian-perf-bench = runner;
  elysian-perf-bench-guest = guest;
  elysian-perf-bench-guest-bin = perfBenchBin;
  elysian-perf-bench-elysia-rootfs = elysiaRootfs;
}
