# Synthetic ZFS pool torture, torn-write replay, mirror-heal, and anti-clobber
# test harness (`.#elysian-zfs-torture`, DAB-678 / Refs #40).
{
  pkgs,
}:

let
  elysian-zfs-torture = pkgs.writeShellScriptBin "elysian-zfs-torture" ''
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_zfs_torture.py} "$@"
  '';
in
{
  inherit elysian-zfs-torture;
}
