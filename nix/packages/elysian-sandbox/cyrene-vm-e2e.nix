# Headless QEMU q35 + enforcing Secure Boot OVMF + swtpm Cyrene VM E2E oracle
# (`.#elysian-cyrene-vm-e2e`, Refs #40).
{
  lib,
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-cyrene-vm-e2e-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_cyrene_vm_e2e.py} $out/elysian_cyrene_vm_e2e.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-cyrene-vm-e2e" ''
    export PATH="${
      lib.makeBinPath [
        pkgs.qemu_kvm
        pkgs.swtpm
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_QEMU_BIN="''${ELYSIAN_QEMU_BIN:-${pkgs.qemu_kvm}/bin/qemu-system-x86_64}"
    export ELYSIAN_QEMU_IMG_BIN="''${ELYSIAN_QEMU_IMG_BIN:-${pkgs.qemu_kvm}/bin/qemu-img}"
    export ELYSIAN_SWTPM_BIN="''${ELYSIAN_SWTPM_BIN:-${pkgs.swtpm}/bin/swtpm}"
    export OVMF_CODE_PATH="''${OVMF_CODE_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd}"
    export OVMF_VARS_PATH="''${OVMF_VARS_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_cyrene_vm_e2e.py "$@"
  '';
in
{
  elysian-cyrene-vm-e2e = runner;
  elysian-cyrene-vm-e2e-pylib = pyLib;
}
