{ pkgs, lib }:
let
  pyLib = pkgs.runCommand "elysian-cyrene-preflight-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_cyrene_preflight.py} $out/elysian_cyrene_preflight.py
  '';
in
pkgs.writeShellScriptBin "elysian-cyrene-preflight" ''
  export PATH="${lib.makeBinPath [ pkgs.python3 pkgs.coreutils ]}:$PATH"
  exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_cyrene_preflight.py "$@"
''
