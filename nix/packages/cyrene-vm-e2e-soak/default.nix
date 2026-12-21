# Full Secure Boot (PhiLia093 OVMF + swtpm) and dual-NVMe synthetic ZFS soak
# orchestrator and report verifier (`.#elysian-cyrene-vm-e2e-soak`, DAB-681 / Refs #40).
{
  pkgs,
}:

let
  elysian-cyrene-vm-e2e-soak = pkgs.writeShellScriptBin "elysian-cyrene-vm-e2e-soak" ''
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_cyrene_vm_e2e_soak.py} "$@"
  '';
in
{
  inherit elysian-cyrene-vm-e2e-soak;
}
