# 6-suite CUDA SDK & Linux v7.4 A/B performance oracle
# (`.#elysian-cuda-oracle`, DAB-607).
{
  lib,
  pkgs,
  elysianFirecracker,
}:

let
  pyLib = pkgs.runCommand "elysian-cuda-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_cuda_oracle.py} $out/elysian_cuda_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-cuda-oracle" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_cuda_oracle.py "$@"
  '';
in
{
  elysian-cuda-oracle = runner;
  elysian-cuda-oracle-pylib = pyLib;
}
