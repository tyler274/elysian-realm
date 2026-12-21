# Read-only Stage 4B bring-up oracle for Lenovo ThinkPad P16 Gen 2 (21FA002TUS) (`DAB-667`).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-thinkpad-p16-oracle";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [
    pkgs.python3
  ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m unittest test_thinkpad_p16_oracle.py -v
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d "$out/share/elysian-thinkpad-p16-oracle" "$out/bin"
    install -m 0755 elysian_thinkpad_p16_oracle.py "$out/share/elysian-thinkpad-p16-oracle/elysian_thinkpad_p16_oracle.py"
    cat > "$out/bin/elysian-thinkpad-p16-oracle" <<EOF
#!${pkgs.runtimeShell}
export PATH="${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.python3
      ]
    }:\$PATH"
exec ${pkgs.python3}/bin/python3 -B $out/share/elysian-thinkpad-p16-oracle/elysian_thinkpad_p16_oracle.py "\$@"
EOF
    chmod 0755 "$out/bin/elysian-thinkpad-p16-oracle"
    runHook postInstall
  '';

  meta = {
    description = "Read-only Stage 4B bring-up oracle for Lenovo ThinkPad P16 Gen 2 (21FA002TUS)";
    license = lib.licenses.mit;
    mainProgram = "elysian-thinkpad-p16-oracle";
    platforms = lib.platforms.linux;
  };
}
