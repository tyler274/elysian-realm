# Rootless Elysia OCI, ZFS lease, CDI, and escape-check oracle
# (`.#elysian-oci-oracle`, DAB-605 / M8.7f).
{
  lib,
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-oci-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_oci_oracle.py} $out/elysian_oci_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-oci-oracle" ''
    export PATH="${
      lib.makeBinPath [
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_oci_oracle.py "$@"
  '';
in
{
  elysian-oci-oracle = runner;
  elysian-oci-oracle-pylib = pyLib;
}
