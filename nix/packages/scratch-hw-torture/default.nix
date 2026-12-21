# Multi-lock scratch NVMe / USB torture & read-only `agents` probe kit (DAB-684).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-scratch-hw-torture";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elysian_scratch_hw_torture.py test_scratch_hw_torture.py
    python3 -W error -B -m unittest -v test_scratch_hw_torture.py
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d "$out/share/elysian-scratch-hw-torture" "$out/bin"
    install -m 0755 elysian_scratch_hw_torture.py "$out/share/elysian-scratch-hw-torture/elysian_scratch_hw_torture.py"
    cat > "$out/bin/elysian-scratch-hw-torture" <<EOF
#!${pkgs.runtimeShell}
export PATH="${lib.makeBinPath [ pkgs.python3 pkgs.coreutils ]}:\$PATH"
exec ${pkgs.python3}/bin/python3 -B $out/share/elysian-scratch-hw-torture/elysian_scratch_hw_torture.py "\$@"
EOF
    chmod 0755 "$out/bin/elysian-scratch-hw-torture"
    runHook postInstall
  '';

  meta = {
    description = "Multi-lock scratch NVMe/USB torture and read-only agents probe harness (plan/dry-run default)";
    license = lib.licenses.mit;
    mainProgram = "elysian-scratch-hw-torture";
    platforms = lib.platforms.linux;
  };
}
