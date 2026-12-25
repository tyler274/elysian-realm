# ElyOS closure link audit (`DAB-781`).
{ pkgs }:
pkgs.writeShellScriptBin "elyos-link-audit" ''
  export PATH="${pkgs.lib.makeBinPath [ pkgs.nix ]}:$PATH"
  exec ${pkgs.python3}/bin/python3 -B ${./elyos_link_audit.py} "$@"
''
