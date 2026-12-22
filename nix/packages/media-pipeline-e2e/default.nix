# Complex A/V pipeline E2E and leak-soak verification harness (DAB-737).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-media-pipeline-e2e";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile media_pipeline_e2e.py test_media_pipeline_e2e.py
    python3 -W error -B -m unittest -v test_media_pipeline_e2e.py
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d "$out/share/elysian-media-pipeline-e2e" "$out/bin"
    install -m 0755 media_pipeline_e2e.py "$out/share/elysian-media-pipeline-e2e/media_pipeline_e2e.py"
    cat > "$out/bin/elysian-media-pipeline-e2e" <<EOF
#!${pkgs.runtimeShell}
export PATH="${lib.makeBinPath [ pkgs.python3 pkgs.coreutils ]}:\$PATH"
exec ${pkgs.python3}/bin/python3 -B $out/share/elysian-media-pipeline-e2e/media_pipeline_e2e.py "\$@"
EOF
    chmod 0755 "$out/bin/elysian-media-pipeline-e2e"
    runHook postInstall
  '';

  meta = {
    description = "Complex FFmpeg/GStreamer/PipeWire A/V E2E and leak-soak verification harness";
    license = lib.licenses.mit;
    mainProgram = "elysian-media-pipeline-e2e";
    platforms = lib.platforms.linux;
  };
}
