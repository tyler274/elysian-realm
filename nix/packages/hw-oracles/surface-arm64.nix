{ pkgs, lib }:
let
  pyLib = pkgs.runCommand "elysian-hw-surface-arm64-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_hw_surface_arm64_oracle.py} $out/elysian_hw_surface_arm64_oracle.py
  '';
in
pkgs.writeShellScriptBin "elysian-hw-surface-arm64-oracle" ''
  export PATH="${lib.makeBinPath [ pkgs.python3 pkgs.coreutils ]}:$PATH"
  exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_hw_surface_arm64_oracle.py "$@"
''
