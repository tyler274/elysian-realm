{
  lib,
  python3,
  writeShellScriptBin,
}:
writeShellScriptBin "elysian-recovery-chaos-e2e" ''
  exec ${python3}/bin/python3 ${./recovery_chaos_e2e.py} "$@"
''
