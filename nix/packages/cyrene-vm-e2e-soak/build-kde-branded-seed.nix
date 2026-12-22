# Builds a read-only SquashFS seed image containing the branded interactive
# Elysian Realm KDE Plasma 6 Wayland desktop closure (`33F-elysia-branding-e2e`
# / `DAB-699`).
{
  nixpkgs ? builtins.fetchTarball "https://github.com/NixOS/nixpkgs/archive/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6.tar.gz",
  system ? "x86_64-linux",
}:
let
  pkgs = import nixpkgs { inherit system; };
  targetSystem = import (nixpkgs + "/nixos") {
    inherit system;
    configuration = ./target-kde-branded-vm.nix;
  };
  toplevel = targetSystem.config.system.build.toplevel;
  kernel = targetSystem.config.boot.kernelPackages.kernel;
  initrd = targetSystem.config.system.build.initialRamdisk;
  kernelParams = builtins.concatStringsSep " " targetSystem.config.boot.kernelParams;
  closure = pkgs.closureInfo { rootPaths = [ toplevel ]; };
  multiProbe = if builtins.pathExists ./multidisplay_probe.py then ./multidisplay_probe.py else null;
in
pkgs.runCommand "elysian-kde-branded-seed.squashfs"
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
    cp -a ${./kde_desktop_probe.py} root/kde_desktop_probe.py
    chmod 0755 root/guest_hw_probe.py root/kde_desktop_probe.py
    ${
      if multiProbe != null then
        ''
          cp -a ${multiProbe} root/multidisplay_probe.py
          chmod 0755 root/multidisplay_probe.py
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
