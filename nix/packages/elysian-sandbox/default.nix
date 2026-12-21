{ pkgs }:

let
  fc = pkgs.callPackage ./firecracker.nix { };
in
{
  elysian-firecracker = fc.runner;
  elysian-firecracker-guest = fc.guest;
  elysian-firecracker-check = fc.check;
  elysian-qemu-debug = fc.qemuDebug;
  elysian-symbolize = fc.symbolizeCli;
  elysian-zfs-sandbox = fc.zfsSandbox;
  inherit (fc) mkStoreSquashfs mkFirecrackerInitrd;
}
