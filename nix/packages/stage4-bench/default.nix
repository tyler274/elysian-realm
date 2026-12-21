# Tier 3 differential Linux 7.4 vs Elysia benchmark & telemetry harness (DAB-666).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-stage4-bench";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [
    pkgs.python3
  ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elysian_stage4_bench.py test_stage4_bench.py
    python3 -W error -B -m unittest discover -p 'test_*.py' -v
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d "$out/share/elysian-stage4-bench" "$out/bin"
    install -m 0755 elysian_stage4_bench.py "$out/share/elysian-stage4-bench/elysian_stage4_bench.py"
    cat > "$out/bin/elysian-stage4-bench-harness" <<EOF
#!${pkgs.runtimeShell}
export PATH="${lib.makeBinPath [ pkgs.python3 pkgs.coreutils ]}:\$PATH"
exec ${pkgs.python3}/bin/python3 -B $out/share/elysian-stage4-bench/elysian_stage4_bench.py "\$@"
EOF
    chmod 0755 "$out/bin/elysian-stage4-bench-harness"
    runHook postInstall
  '';

  meta = {
    description = "Tier 3 differential Linux 7.4 vs Elysia benchmark and Book/Paper P1-P8 table harness";
    license = lib.licenses.mit;
    mainProgram = "elysian-stage4-bench-harness";
    platforms = lib.platforms.linux;
  };
}
