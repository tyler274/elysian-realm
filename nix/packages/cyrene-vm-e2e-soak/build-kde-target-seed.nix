# Builds a read-only SquashFS seed image containing a complete NixOS KDE
# Plasma 6 Wayland desktop closure (kernel, initrd, systemd-bootx64.efi,
# /nix/store closure, guest_hw_probe.py, and kde_desktop_probe.py) for offline,
# reproducible LiveUSB -> encrypted ZFS mirror VM installs (`33E-kde-desktop-vm`
# / `DAB-698`).
{
  nixpkgs ? builtins.fetchTarball "https://github.com/NixOS/nixpkgs/archive/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6.tar.gz",
  system ? "x86_64-linux",
}:
let
  pkgs = import nixpkgs { inherit system; };
  targetSystem = import (nixpkgs + "/nixos") {
    inherit system;
    configuration = ./target-kde-vm.nix;
  };
  toplevel = targetSystem.config.system.build.toplevel;
  kernel = targetSystem.config.boot.kernelPackages.kernel;
  initrd = targetSystem.config.system.build.initialRamdisk;
  kernelParams = builtins.concatStringsSep " " targetSystem.config.boot.kernelParams;
  closure = pkgs.closureInfo { rootPaths = [ toplevel ]; };
  kdeProbe = if builtins.pathExists ./kde_desktop_probe.py then ./kde_desktop_probe.py else null;
in
pkgs.runCommand "elysian-kde-target-seed.squashfs"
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
    chmod 0755 root/guest_hw_probe.py
    ${
      if kdeProbe != null then
        ''
          cp -a ${kdeProbe} root/kde_desktop_probe.py
          chmod 0755 root/kde_desktop_probe.py
        ''
      else
        ""
    }
    cat > root/manifest.env <<EOF
    TOPLEVEL=${toplevel}
    KERNEL=${kernel}/bzImage
    INITRD=${initrd}/initrd
    INIT_PATH=${toplevel}/init
    KERNEL_PARAMS="init=${toplevel}/init ${kernelParams}"
    EOF
    chmod 0644 root/manifest.env
    mksquashfs root "$out" -noappend -comp zstd -Xcompression-level 3 -all-root
  ''
