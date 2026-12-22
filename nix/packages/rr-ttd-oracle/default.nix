# Unprivileged RR/UDB policy verifier and deterministic record/reverse-replay oracle
# (`.#rr-ttd-oracle`, DAB-733 / Refs #43).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "rr-ttd-oracle";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile rr_ttd_oracle.py test_rr_ttd_oracle.py
    python3 -W error -B -m unittest -v test_rr_ttd_oracle.py
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/rr-ttd-oracle" "$out/bin"
        install -m 0755 rr_ttd_oracle.py "$out/share/rr-ttd-oracle/rr_ttd_oracle.py"
        cat > "$out/bin/rr-ttd-oracle" <<EOF
    #!${pkgs.runtimeShell}
    exec ${pkgs.python3}/bin/python3 -B $out/share/rr-ttd-oracle/rr_ttd_oracle.py "\$@"
    EOF
        chmod 0755 "$out/bin/rr-ttd-oracle"
        runHook postInstall
  '';

  meta = {
    description = "Least-privilege unprivileged RR/UDB policy verifier and deterministic record/reverse-replay oracle";
    license = lib.licenses.mit;
    mainProgram = "rr-ttd-oracle";
    platforms = lib.platforms.linux;
  };
}
