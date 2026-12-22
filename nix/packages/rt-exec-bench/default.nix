{
  pkgs ? import <nixpkgs> { },
}:
pkgs.stdenvNoCC.mkDerivation {
  pname = "rt-exec-bench";
  version = "0.1.0";
  src = ./.;

  nativeBuildInputs = [ pkgs.python3 ];

  installPhase = ''
    mkdir -p $out/bin
    cp run_bench.py $out/bin/rt-exec-bench-runner
    chmod +x $out/bin/rt-exec-bench-runner
  '';

  meta = with pkgs.lib; {
    description = "Comparative latency benchmark harness for elysian-rt-exec";
    license = [
      licenses.mit
      licenses.asl20
    ];
    platforms = platforms.linux;
  };
}
