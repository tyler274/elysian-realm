# Read-only Cyrene Stage 1 readiness preflight (`.#cyrene-stage1-preflight`,
# DAB-215 / DAB-457 / DAB-632).
{
  pkgs,
  usePhiLia093Default ? false,
  useSproutDefault ? false,
}:

let
  # Fail closed if either primary `usePhiLia093` or legacy `useSprout` is true.
  effectiveUsePhiLia093 = usePhiLia093Default || useSproutDefault;
  pyLib = pkgs.runCommand "cyrene-stage1-preflight-pylib" { } ''
    mkdir -p $out
    cp ${./cyrene_stage1_preflight.py} $out/cyrene_stage1_preflight.py
  '';

  runner = pkgs.writeShellScriptBin "cyrene-stage1-preflight" ''
    export CYRENE_USE_SPROUT_DEFAULT="''${CYRENE_USE_SPROUT_DEFAULT:-${
      if effectiveUsePhiLia093 then "true" else "false"
    }}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/cyrene_stage1_preflight.py "$@"
  '';
in
{
  cyrene-stage1-preflight = runner;
  cyrene-stage1-preflight-pylib = pyLib;
}
