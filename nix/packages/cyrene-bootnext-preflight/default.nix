# Strictly read-only Cyrene Stage 4a secondary-ESP / LiveUSB `--bootnext`
# preflight and automatic NixOS rollback verification harness
# (`.#elysian-cyrene-bootnext-preflight`, DAB-638 / Refs #41).
{
  pkgs,
}:

let
  elysian-cyrene-bootnext-preflight = pkgs.writeShellScriptBin "elysian-cyrene-bootnext-preflight" ''
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_cyrene_bootnext_preflight.py} "$@"
  '';
in
{
  inherit elysian-cyrene-bootnext-preflight;
}
