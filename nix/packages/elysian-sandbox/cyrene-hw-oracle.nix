# Cyrene hardware matrix & source-coverage oracle (`.#elysian-cyrene-hw-oracle`, DAB-215).
{
  lib,
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-cyrene-hw-oracle-pylib" { } ''
    mkdir -p "$out"
    cp ${./elysian_cyrene_hw_oracle.py} "$out/elysian_cyrene_hw_oracle.py"
  '';

  runner = pkgs.writeShellScriptBin "elysian-cyrene-hw-oracle" ''
    export PATH="${lib.makeBinPath [ pkgs.qemu_kvm pkgs.swtpm pkgs.python3 pkgs.coreutils ]}:$PATH"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_cyrene_hw_oracle.py "$@"
  '';
in
{
  elysian-cyrene-hw-oracle = runner;
}
