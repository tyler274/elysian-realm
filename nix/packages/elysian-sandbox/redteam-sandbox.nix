# Sandboxed Exploit-Mitigation Red-Team Suite (`.#elysian-redteam`, M7.8).
{
  lib,
  pkgs,
  elysianFirecracker,
  linuxPackages ? pkgs.linuxPackages,
}:

let
  kernel = linuxPackages.kernel;

  redteamBin = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "elysian-redteam-guest-bin";
    version = "0.1.0";
    dontUnpack = true;
    buildPhase = ''
      $CC -O2 -Wall -Wextra -Werror -static -pthread ${./redteam_guest.c} -o elysian-redteam-guest
    '';
    installPhase = ''
      mkdir -p $out/bin
      cp elysian-redteam-guest $out/bin/elysian-redteam-guest
    '';
  };

  sentinel = "ELYSIAN_FC_EXIT=";

  redteamInit = pkgs.writeScript "elysian-redteam-init" ''
    #!/bin/busybox sh
    /bin/busybox --install -s /bin
    export PATH="/bin:/sbin"
    mkdir -p /proc /sys /dev /tmp
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t tmpfs -o size=32m tmpfs /tmp
    chmod 1777 /tmp

    if grep -q 'elysian_race_torture=1' /proc/cmdline; then
      /bin/elysian-redteam-guest --race-torture
    else
      /bin/elysian-redteam-guest
    fi
    rc="$?"
    echo "${sentinel}$rc"
    sync
    reboot -f
    sleep 5
    poweroff -f
  '';

  initrd =
    pkgs.runCommand "elysian-redteam-initrd"
      {
        nativeBuildInputs = [
          pkgs.cpio
          pkgs.gzip
        ];
      }
      ''
        mkdir -p root/bin root/sbin root/proc root/sys root/dev root/tmp
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
        cp ${redteamBin}/bin/elysian-redteam-guest root/bin/elysian-redteam-guest
        chmod 755 root/bin/elysian-redteam-guest
        cp ${redteamInit} root/init
        chmod 755 root/init
        (cd root && find . | sort | cpio -o -H newc --quiet -R 0:0) | gzip -9 > "$out"
      '';

  guest = pkgs.runCommand "elysian-redteam-guest" { } ''
    mkdir -p $out
    ln -s ${kernel.dev}/vmlinux $out/vmlinux
    ln -s ${initrd} $out/initrd
  '';

  elysiaRootfs =
    pkgs.runCommand "elysian-redteam-elysia-rootfs.ext4"
      {
        nativeBuildInputs = [ pkgs.e2fsprogs ];
      }
      ''
        mkdir -p rootfs/bin rootfs/sbin rootfs/dev rootfs/tmp rootfs/proc rootfs/sys rootfs/etc
        chmod 1777 rootfs/tmp
        cp ${redteamBin}/bin/elysian-redteam-guest rootfs/sbin/init
        chmod 0755 rootfs/sbin/init
        ln -s /sbin/init rootfs/bin/init
        mkfs.ext4 -F -q -d rootfs "$out" 16M
      '';

  runner = pkgs.writeShellScriptBin "elysian-redteam" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_REDTEAM_GUEST="''${ELYSIAN_REDTEAM_GUEST:-${guest}}"
    export ELYSIAN_REDTEAM_ELYSIA_ROOTFS="''${ELYSIAN_REDTEAM_ELYSIA_ROOTFS:-${elysiaRootfs}}"
    export ELYSIAN_REDTEAM_RATCHET="''${ELYSIAN_REDTEAM_RATCHET:-${./security-ratchet.json}}"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_redteam.py} "$@"
  '';
in
{
  elysian-redteam = runner;
  elysian-redteam-guest = guest;
  elysian-redteam-guest-bin = redteamBin;
  elysian-redteam-elysia-rootfs = elysiaRootfs;
}
