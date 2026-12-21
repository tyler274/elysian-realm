# Elysia Anti-Cheat (EAC) v2 readiness & enforcement oracle
# (`.#elysian-eac-oracle`, M7.15 / DAB-625..627).
{
  lib,
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-eac-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_eac_oracle.py} $out/elysian_eac_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-eac-oracle" ''
    export PATH="${
      lib.makeBinPath [
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_eac_oracle.py "$@"
  '';
in
{
  elysian-eac-oracle = runner;
  elysian-eac-oracle-pylib = pyLib;
}
