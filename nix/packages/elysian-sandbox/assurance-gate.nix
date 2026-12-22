# Unified Elysian assurance gate (`.#elysian-assurance-gate`, TYL-356).
#
# Runs every domain oracle in `oracles` and prints one JSON verdict per oracle
# plus an overall verdict. Each binary can be overridden with the
# `ELYSIAN_ASSURANCE_<NAME>_BIN` variable that `--list` reports. Optional env vars
# `ELYSIAN_ELYSIA_KERNEL_DIR` and `ELYSIAN_COMPARE_SYSFS` are forwarded to
# `elysian-cyrene-hw-oracle`, whose `cyrene-hw-oracle.json` artifact is summarized
# inline and copied beside `--out` when requested.
{
  lib,
  pkgs,
  oracles,
}:

let
  envName =
    app:
    let
      stem = if app == "elysian-realm" then app else lib.removePrefix "elysian-" app;
    in
    "ELYSIAN_ASSURANCE_${lib.toUpper (lib.replaceStrings [ "-" ] [ "_" ] stem)}_BIN";
  binPath =
    app: drv: if drv ? meta && drv.meta ? mainProgram then lib.getExe drv else "${drv}/bin/${app}";
  exports = lib.concatStringsSep "\n" (
    lib.mapAttrsToList (
      app: drv: ''export ${envName app}="''${${envName app}:-${binPath app drv}}"''
    ) oracles
  );
  pyLib = pkgs.runCommand "elysian-assurance-gate-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_assurance_gate.py} $out/elysian_assurance_gate.py
    cp ${./bringup_summary_adapter.py} $out/bringup_summary_adapter.py
  '';
  runner = pkgs.writeShellScriptBin "elysian-assurance-gate" ''
    ${exports}
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_assurance_gate.py "$@"
  '';
in
{
  elysian-assurance-gate = runner;
}
