# Elysia isolation audit, hyperbench microbench, and cve-tarmageddon suite
# (`.#elysian-isolation-audit`, M8.8d / DAB-658).
{
  pkgs,
}:

let
  elysian-isolation-audit = pkgs.writeShellScriptBin "elysian-isolation-audit" ''
    exec ${pkgs.python3}/bin/python3 -B ${./elysian_isolation_audit.py} "$@"
  '';
in
{
  inherit elysian-isolation-audit;
}
