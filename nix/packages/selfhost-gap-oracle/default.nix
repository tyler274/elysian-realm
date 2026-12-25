{ pkgs }:
pkgs.writeShellScriptBin "selfhost-gap-oracle" ''
  exec ${pkgs.python3}/bin/python3 -B ${./selfhost_gap_oracle.py} "$@"
''
