# Black-box differential oracle comparing host `nix eval --json` against
# `elynix-eval` (`eval_probe`), DAB-743 / Refs DAB-740 / Refs DAB-741.
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elynix-eval-diff";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elynix_eval_diff.py test_elynix_eval_diff.py
    python3 -W error -B -m unittest -v test_elynix_eval_diff.py
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/elynix-eval-diff" "$out/bin"
        install -m 0755 elynix_eval_diff.py "$out/share/elynix-eval-diff/elynix_eval_diff.py"
        install -m 0644 /dev/stdin "$out/bin/elynix-eval-diff" <<EOF
    #!${pkgs.runtimeShell}
    exec ${pkgs.python3}/bin/python3 -B $out/share/elynix-eval-diff/elynix_eval_diff.py "\$@"
    EOF
        chmod 0755 "$out/bin/elynix-eval-diff"
        runHook postInstall
  '';

  meta = {
    description = "Black-box differential oracle comparing host Nix evaluation against ElyNix";
    license = lib.licenses.mit;
    mainProgram = "elynix-eval-diff";
    platforms = lib.platforms.linux;
  };
}
