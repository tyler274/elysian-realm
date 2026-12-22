# Black-box differential oracle comparing host `nix` store paths and worker
# framing against `elynix-store` (`store_probe`), DAB-744 / Refs DAB-740 / Refs DAB-741.
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elynix-store-diff";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elynix_store_diff.py test_elynix_store_diff.py
    python3 -W error -B -m unittest -v test_elynix_store_diff.py
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/elynix-store-diff" "$out/bin"
        install -m 0755 elynix_store_diff.py "$out/share/elynix-store-diff/elynix_store_diff.py"
        install -m 0644 /dev/stdin "$out/bin/elynix-store-diff" <<EOF
    #!${pkgs.runtimeShell}
    exec ${pkgs.python3}/bin/python3 -B $out/share/elynix-store-diff/elynix_store_diff.py "\$@"
    EOF
        chmod 0755 "$out/bin/elynix-store-diff"
        runHook postInstall
  '';

  meta = {
    description = "Black-box differential oracle comparing host Nix store primitives against ElyNix";
    license = lib.licenses.mit;
    mainProgram = "elynix-store-diff";
    platforms = lib.platforms.linux;
  };
}
