# Headless Firecracker/QEMU live Sovereign Network oracle
# (`.#elysian-net-oracle`, DAB-522, DAB-523, DAB-524, DAB-525, DAB-245).
{
  lib,
  pkgs,
  elysianFirecracker,
}:

let
  pyLib = pkgs.runCommand "elysian-net-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_net_oracle.py} $out/elysian_net_oracle.py
    cp ${./net_oracle_guest.py} $out/net_oracle_guest.py
  '';

  extraBins = [
    elysianFirecracker
    pkgs.python3
    pkgs.coreutils
  ];

  runner = pkgs.writeShellScriptBin "elysian-net-oracle" ''
    export PATH="${lib.makeBinPath extraBins}:$PATH"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    export ELYSIAN_NET_ORACLE_GUEST_SCRIPT="''${ELYSIAN_NET_ORACLE_GUEST_SCRIPT:-${pyLib}/net_oracle_guest.py}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_net_oracle.py "$@"
  '';
in
{
  elysian-net-oracle = runner;
  elysian-net-oracle-pylib = pyLib;
}
