# Fail-closed ELYSIATRC1 & Chrome/Perfetto JSON validator (`.#elysian-ttd-check`, M7.6/M7.7).
{ pkgs }:

let
  runner = pkgs.writeShellScriptBin "elysian-ttd-check" ''
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_ttd_check.py} "$@"
  '';
in
{
  elysian-ttd-check = runner;
}
