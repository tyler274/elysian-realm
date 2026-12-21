# Builds a read-only SquashFS seed image containing a complete minimal NixOS
# target closure (kernel, initrd, systemd-bootx64.efi, /nix/store closure, and
# guest_hw_probe.py) for offline, reproducible LiveUSB -> encrypted ZFS mirror
# VM installs (`32A-vm-bringup` / `DAB-457` / `DAB-632`).
{
  nixpkgs ? builtins.fetchTarball "https://github.com/NixOS/nixpkgs/archive/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6.tar.gz",
  system ? "x86_64-linux",
}:
let
  pkgs = import nixpkgs { inherit system; };
  targetSystem = import (nixpkgs + "/nixos") {
    inherit system;
    configuration = ./target-vm.nix;
  };
  toplevel = targetSystem.config.system.build.toplevel;
  kernel = targetSystem.config.boot.kernelPackages.kernel;
  initrd = targetSystem.config.system.build.initialRamdisk;
  kernelParams = builtins.concatStringsSep " " targetSystem.config.boot.kernelParams;
  closure = pkgs.closureInfo { rootPaths = [ toplevel ]; };
in
pkgs.runCommand "elysian-target-seed.squashfs"
  {
    nativeBuildInputs = [ pkgs.squashfsTools ];
  }
  ''
    mkdir -p root/store root/efi
    while IFS= read -r p; do
      cp -a "$p" root/store/
    done < ${closure}/store-paths
    cp -a ${pkgs.systemd}/lib/systemd/boot/efi/systemd-bootx64.efi root/efi/systemd-bootx64.efi
    cp -a ${./guest_hw_probe.py} root/guest_hw_probe.py
    cat > root/manifest.env <<EOF
    TOPLEVEL=${toplevel}
    KERNEL=${kernel}/bzImage
    INITRD=${initrd}/initrd
    INIT_PATH=${toplevel}/init
    KERNEL_PARAMS="init=${toplevel}/init ${kernelParams}"
    EOF
    chmod 0644 root/manifest.env
    chmod 0755 root/guest_hw_probe.py
    mksquashfs root "$out" -noappend -comp zstd -Xcompression-level 3 -all-root
  ''
