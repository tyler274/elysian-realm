# Unified Stage 1 boot-chain oracle (`.#elysian-stage1-oracle`,
# DAB-215 / DAB-457 / DAB-632).
{
  lib,
  pkgs,
  stage0Preflight ? null,
  usePhiLia093Default ? false,
  useSproutDefault ? false,
}:

let
  # Fail closed if either primary `usePhiLia093` or legacy `useSprout` is true.
  effectiveUsePhiLia093 = usePhiLia093Default || useSproutDefault;
  pyLib = pkgs.runCommand "elysian-stage1-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_stage1_oracle.py} $out/elysian_stage1_oracle.py
    cp ${./cyrene_stage1_preflight.py} $out/cyrene_stage1_preflight.py
  '';

  stage0Export = lib.optionalString (stage0Preflight != null) ''
    export CYRENE_STAGE0_PREFLIGHT_BIN="''${CYRENE_STAGE0_PREFLIGHT_BIN:-${stage0Preflight}/bin/cyrene-stage0-preflight}"
  '';

  runner = pkgs.writeShellScriptBin "elysian-stage1-oracle" ''
    ${stage0Export}export CYRENE_USE_SPROUT_DEFAULT="''${CYRENE_USE_SPROUT_DEFAULT:-${
      if effectiveUsePhiLia093 then "true" else "false"
    }}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_stage1_oracle.py "$@"
  '';
in
{
  elysian-stage1-oracle = runner;
  elysian-stage1-oracle-pylib = pyLib;
}
