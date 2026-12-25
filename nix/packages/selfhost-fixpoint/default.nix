{ pkgs }:
pkgs.writeShellScriptBin "selfhost-fixpoint" ''
  exec ${pkgs.python3}/bin/python3 -B ${./selfhost_fixpoint.py} "$@"
''
