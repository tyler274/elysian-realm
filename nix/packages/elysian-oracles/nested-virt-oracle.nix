# Headless nested virtualization (L0->L1->L2) & Hyper-V guest tools oracle
# (`.#elysian-nested-virt-oracle`, M8.5c / DAB-612).
{
  lib,
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-nested-virt-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_nested_virt_oracle.py} $out/elysian_nested_virt_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-nested-virt-oracle" ''
    export PATH="${
      lib.makeBinPath [
        pkgs.qemu_kvm
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_nested_virt_oracle.py "$@"
  '';
in
{
  elysian-nested-virt-oracle = runner;
  elysian-nested-virt-oracle-pylib = pyLib;
}
