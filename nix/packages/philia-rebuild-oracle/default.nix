# Enforcing-OVMF + swtpm Secure Boot nixos-rebuild dual-boot oracle
# (`.#philia-rebuild-oracle`, DAB-702 / Refs #40).
{
  lib,
  pkgs,
  philiaNixosTool,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "philia-rebuild-oracle";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile philia_rebuild_oracle.py test_philia_rebuild_oracle.py
    python3 -W error -B -m unittest -v test_philia_rebuild_oracle.py
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/philia-rebuild-oracle" "$out/bin"
        install -m 0755 philia_rebuild_oracle.py "$out/share/philia-rebuild-oracle/philia_rebuild_oracle.py"
        cat > "$out/bin/philia-rebuild-oracle" <<EOF
    #!${pkgs.runtimeShell}
    export PATH="${
      lib.makeBinPath [
        philiaNixosTool
        pkgs.python3
        pkgs.python3Packages.virt-firmware
        pkgs.qemu_kvm
        pkgs.swtpm
        pkgs.sbsigntool
        pkgs.sbctl
        pkgs.dosfstools
        pkgs.mtools
        pkgs.parted
        pkgs.openssl
        pkgs.coreutils
      ]
    }:\$PATH"
    export OVMF_CODE_PATH="''${OVMF_CODE_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd}"
    export OVMF_VARS_PATH="''${OVMF_VARS_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd}"
    exec ${pkgs.python3}/bin/python3 -B $out/share/philia-rebuild-oracle/philia_rebuild_oracle.py "\$@"
    EOF
        chmod 0755 "$out/bin/philia-rebuild-oracle"
        runHook postInstall
  '';

  meta = {
    description = "Enforcing-OVMF + swtpm Secure Boot dual-boot oracle for PhiLia093 and Elysia using strictly ephemeral PK/KEK/db keys";
    license = lib.licenses.mit;
    mainProgram = "philia-rebuild-oracle";
    platforms = lib.platforms.linux;
  };
}
