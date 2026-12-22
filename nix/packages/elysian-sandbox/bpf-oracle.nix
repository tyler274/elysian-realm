# eBPF & Linux v7.4 Oracle (`.#elysian-bpf-oracle`, DAB-470 / DAB-465 / DAB-468).
{
  lib,
  pkgs,
  elysianFirecracker,
  linuxPackages ? pkgs.linuxPackages,
}:

let
  kernel = linuxPackages.kernel;

  bpfProbeBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-bpf-oracle-probe-static";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static ${./bpf_oracle_guest.c} -o bpf_oracle_guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp bpf_oracle_guest $out/bin/bpf_oracle_guest
    '';
  };

  sentinel = "ELYSIAN_FC_EXIT=";

  oracleInit = pkgs.writeScript "elysian-bpf-oracle-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp /sys/fs/bpf
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=32m tmpfs /tmp
    mount -t bpf bpf /sys/fs/bpf || true
    /bin/bpf_oracle_guest --json
    rc="$?"
    echo "${sentinel}$rc"
    sync
    reboot -f
    sleep 5
    poweroff -f
  '';

  initrd =
    pkgs.runCommand "elysian-bpf-oracle-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp root/sys/fs/bpf
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${bpfProbeBin}/bin/bpf_oracle_guest root/bin/bpf_oracle_guest
        chmod 755 root/bin/bpf_oracle_guest
        cp ${oracleInit} root/init
        chmod 755 root/init
        (cd root && find . | sort | cpio -o -H newc --quiet -R 0:0) | gzip -9 > "$out"
      '';

  guest = pkgs.runCommand "elysian-bpf-oracle-guest" { } ''
    mkdir -p $out
    ln -s ${kernel.dev}/vmlinux $out/vmlinux
    ln -s ${initrd} $out/initrd
  '';

  elysiaRootfs =
    pkgs.runCommand "elysian-bpf-oracle-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys/fs/bpf rootfs/etc
        chmod 1777 rootfs/tmp
        cp ${bpfProbeBin}/bin/bpf_oracle_guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        ln -s /sbin/init rootfs/bin/bpf_oracle_guest
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  runner = pkgs.writeShellScriptBin "elysian-bpf-oracle" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_BPF_PROBE_BIN="''${ELYSIAN_BPF_PROBE_BIN:-${bpfProbeBin}/bin/bpf_oracle_guest}"
    export ELYSIAN_BPF_ORACLE_GUEST="''${ELYSIAN_BPF_ORACLE_GUEST:-${guest}}"
    export ELYSIAN_BPF_ORACLE_ELYSIA_ROOTFS="''${ELYSIAN_BPF_ORACLE_ELYSIA_ROOTFS:-${elysiaRootfs}}"
    export ELYSIAN_BPF_ORACLE_RATCHET="''${ELYSIAN_BPF_ORACLE_RATCHET:-${./bpf-oracle-ratchet.json}}"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_bpf_oracle.py} "$@"
  '';
in
{
  elysian-bpf-oracle = runner;
  elysian-bpf-oracle-guest = guest;
  elysian-bpf-oracle-guest-bin = bpfProbeBin;
  elysian-bpf-oracle-elysia-rootfs = elysiaRootfs;
}
