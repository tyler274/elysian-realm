# Headless QEMU + OVMF + swtpm Stage 2 networked workstation oracle
# (`.#elysian-stage2-oracle`, DAB-659).
{
  lib,
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-stage2-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_stage2_oracle.py} $out/elysian_stage2_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-stage2-oracle" ''
    export PATH="${
      lib.makeBinPath [
        pkgs.qemu_kvm
        pkgs.swtpm
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_QEMU_BIN="''${ELYSIAN_QEMU_BIN:-${pkgs.qemu_kvm}/bin/qemu-system-x86_64}"
    export ELYSIAN_SWTPM_BIN="''${ELYSIAN_SWTPM_BIN:-${pkgs.swtpm}/bin/swtpm}"
    export OVMF_CODE_PATH="''${OVMF_CODE_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd}"
    export OVMF_VARS_PATH="''${OVMF_VARS_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_stage2_oracle.py "$@"
  '';
in
{
  elysian-stage2-oracle = runner;
  elysian-stage2-oracle-pylib = pyLib;
}
