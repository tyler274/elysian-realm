# Black-box differential oracle comparing host `nix` against `elynix`
# (`.#elynix-diff-oracle`, DAB-742 / Refs DAB-740 / Refs DAB-741).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elynix-diff-oracle";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elynix_diff_oracle.py test_elynix_diff_oracle.py
    python3 -W error -B -m unittest -v test_elynix_diff_oracle.py
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/elynix-diff-oracle" "$out/bin"
        install -m 0755 elynix_diff_oracle.py "$out/share/elynix-diff-oracle/elynix_diff_oracle.py"
        install -m 0644 /dev/stdin "$out/bin/elynix-diff-oracle" <<EOF
    #!${pkgs.runtimeShell}
    exec ${pkgs.python3}/bin/python3 -B $out/share/elynix-diff-oracle/elynix_diff_oracle.py "\$@"
    EOF
        chmod 0755 "$out/bin/elynix-diff-oracle"
        runHook postInstall
  '';

  meta = {
    description = "Black-box differential oracle comparing host Nix wire formats against ElyNix";
    license = lib.licenses.mit;
    mainProgram = "elynix-diff-oracle";
    platforms = lib.platforms.linux;
  };
}
