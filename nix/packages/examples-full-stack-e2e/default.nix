# Full-stack bootable Elysian Realm example E2E (`DAB-774` / `DAB-777`).
#
# Reuses `cyrene-vm-e2e-soak` (`live_bringup`, `qmp_helper`, safety guards)
# and `hid-app-e2e` (HID event helpers) rather than forking copies.
{
  pkgs,
  lib,
  philiaNixosTool,
  philiaEfi,
  elysiaUefi,
  elysiaNixosRootfs,
  elysiaNixosSquashfs,
  elysiaNixosRootfsCombined,
  elysiaElyldProbe,
  exampleDesktop,
  liveIso,
  flakeLock,
  nixpkgs,
  system ? "x86_64-linux",
}:
let
  toplevel = exampleDesktop.config.system.build.toplevel;
  kernel = exampleDesktop.config.boot.kernelPackages.kernel;
  initrd = exampleDesktop.config.system.build.initialRamdisk;
  kernelParams = builtins.concatStringsSep " " exampleDesktop.config.boot.kernelParams;
  closure = pkgs.closureInfo { rootPaths = [ toplevel ]; };
  lockHash = builtins.substring 0 16 (builtins.hashFile "sha256" flakeLock);
  desktopSeed =
    pkgs.runCommand "example-desktop-seed.squashfs"
      {
        nativeBuildInputs = [ pkgs.squashfsTools ];
      }
      ''
        mkdir -p stage/store
        while IFS= read -r p; do
          cp -a "$p" stage/store/
        done < ${closure}/store-paths
        mksquashfs stage "$out" -noappend -comp zstd -Xcompression-level 1 -all-root
      '';
in
pkgs.writeShellScriptBin "elysian-examples-full-stack-e2e" ''
  set -euo pipefail
  export PATH="${
    lib.makeBinPath [
      philiaNixosTool
      pkgs.python3
      pkgs.python3Packages.virt-firmware
      pkgs.qemu_kvm
      pkgs.swtpm
      pkgs.sbsigntool
      pkgs.sbctl
      pkgs.dosfstools
      pkgs.mtools
      pkgs.parted
      pkgs.e2fsprogs
      pkgs.gptfdisk
      pkgs.zfs
      pkgs.openssl
      pkgs.coreutils
      pkgs.util-linux
      pkgs.squashfsTools
      pkgs.tesseract
    ]
  }:$PATH"
  export OVMF_CODE_PATH="''${OVMF_CODE_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd}"
  export OVMF_VARS_PATH="''${OVMF_VARS_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd}"
  export PYTHONPATH="${../cyrene-vm-e2e-soak}:${../hid-app-e2e}''${PYTHONPATH:+:$PYTHONPATH}"
  exec ${pkgs.python3}/bin/python3 -B ${./examples_full_stack_e2e.py} \
    --philia-efi "${philiaEfi}/share/philia093/philia093-x86_64.efi" \
    --elysia-efi "${elysiaUefi}/share/elysia/elysia-x86_64.efi" \
    --elysia-rootfs "${elysiaNixosRootfs}" \
    --elysia-squashfs "${elysiaNixosSquashfs}" \
    --elysia-rootfs-combined "${elysiaNixosRootfsCombined}" \
    --elyld-probe "${elysiaElyldProbe}/bin/elysia-elyld-probe" \
    --desktop-toplevel "${toplevel}" \
    --desktop-kernel "${kernel}/bzImage" \
    --desktop-initrd "${initrd}/initrd" \
    --desktop-kernel-params ${lib.escapeShellArg "init=${toplevel}/init ${kernelParams}"} \
    --desktop-closure "${closure}" \
    --desktop-seed "${desktopSeed}" \
    --live-iso-dir "${liveIso}/iso" \
    --cache-key "${lockHash}" \
    --uki-stub "${exampleDesktop.config.systemd.package}/lib/systemd/boot/efi/linuxx64.efi.stub" \
    "$@"
''
