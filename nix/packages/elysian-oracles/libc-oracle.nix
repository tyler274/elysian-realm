# Multi-libc differential oracle & relibc ABI gate
# (`.#elysian-libc-oracle`, M7.14 / DAB-616).
{
  lib,
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-libc-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_libc_oracle.py} $out/elysian_libc_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-libc-oracle" ''
    export PATH="${
      lib.makeBinPath [
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_libc_oracle.py "$@"
  '';
in
{
  elysian-libc-oracle = runner;
  elysian-libc-oracle-pylib = pyLib;
}
