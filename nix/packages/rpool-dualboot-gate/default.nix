# Non-destructive rpool dual-boot readiness gate and Hyper-V/KVM/SVM parity runner (DAB-684).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-rpool-dualboot-gate";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elysian_rpool_dualboot_gate.py test_rpool_dualboot_gate.py
    python3 -W error -B -m unittest test_rpool_dualboot_gate.py -v
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d "$out/share/elysian-rpool-dualboot-gate" "$out/bin"
    install -m 0755 elysian_rpool_dualboot_gate.py "$out/share/elysian-rpool-dualboot-gate/elysian_rpool_dualboot_gate.py"
    cat > "$out/bin/elysian-rpool-dualboot-gate" <<EOF
#!${pkgs.runtimeShell}
export PATH="${lib.makeBinPath [ pkgs.coreutils pkgs.python3 ]}:\$PATH"
exec ${pkgs.python3}/bin/python3 -B $out/share/elysian-rpool-dualboot-gate/elysian_rpool_dualboot_gate.py "\$@"
EOF
    chmod 0755 "$out/bin/elysian-rpool-dualboot-gate"
    runHook postInstall
  '';

  meta = {
    description = "Non-destructive rpool dual-boot readiness gate and Hyper-V/KVM/SVM nested virtualization parity runner";
    license = lib.licenses.mit;
    mainProgram = "elysian-rpool-dualboot-gate";
    platforms = lib.platforms.linux;
  };
}
