{
  pkgs ? import <nixpkgs> { },
}:
pkgs.stdenvNoCC.mkDerivation {
  pname = "proof-referee-oracle";
  version = "0.1.0";
  src = ./.;

  nativeBuildInputs = [
    pkgs.lean4
    pkgs.python3
  ];

  installPhase = ''
    mkdir -p $out/bin
    cp oracle.py $out/bin/proof-referee-oracle
    chmod +x $out/bin/proof-referee-oracle
  '';

  meta = with pkgs.lib; {
    description = "Multi-kernel NDJSON 3.1.0 proof referee oracle driver and negative mutation gate";
    license = [
      licenses.mit
      licenses.asl20
    ];
    platforms = platforms.linux;
  };
}
