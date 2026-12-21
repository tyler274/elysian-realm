# Multi-topology asymmetric scheduler & cpufreq oracle
# (`.#elysian-asym-sched-oracle`, M6.10 / DAB-536).
{
  lib,
  pkgs,
  elysianFirecracker,
}:

let
  pyLib = pkgs.runCommand "elysian-asym-sched-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_asym_sched_oracle.py} $out/elysian_asym_sched_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-asym-sched-oracle" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_asym_sched_oracle.py "$@"
  '';
in
{
  elysian-asym-sched-oracle = runner;
  elysian-asym-sched-oracle-pylib = pyLib;
}
