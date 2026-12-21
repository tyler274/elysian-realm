{ pkgs, lib }:
let
  pyLib = pkgs.runCommand "elysian-hw-p16-gen2-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_hw_p16_gen2_oracle.py} $out/elysian_hw_p16_gen2_oracle.py
  '';
in
pkgs.writeShellScriptBin "elysian-hw-p16-gen2-oracle" ''
  export PATH="${lib.makeBinPath [ pkgs.python3 pkgs.coreutils ]}:$PATH"
  exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_hw_p16_gen2_oracle.py "$@"
''
