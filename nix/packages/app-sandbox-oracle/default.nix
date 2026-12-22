# Application sandboxing oracle & live unprivileged bwrap smoke test (DAB-736).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-app-sandbox-oracle";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile app_sandbox_oracle.py test_app_sandbox_oracle.py
    python3 -W error -B -m unittest discover -v
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/app-sandbox-oracle" "$out/bin"
        install -m 0755 app_sandbox_oracle.py "$out/share/app-sandbox-oracle/app_sandbox_oracle.py"
        cat > "$out/bin/elysian-app-sandbox-oracle" <<EOF
    #!${pkgs.runtimeShell}
    export PATH="${
      pkgs.lib.makeBinPath [
        pkgs.bubblewrap
        pkgs.coreutils
      ]
    }:\$PATH"
    exec ${pkgs.python3}/bin/python3 -B $out/share/app-sandbox-oracle/app_sandbox_oracle.py "\$@"
    EOF
        chmod 0755 "$out/bin/elysian-app-sandbox-oracle"
        runHook postInstall
  '';

  meta = {
    description = "Application sandboxing Nix eval & live unprivileged bwrap smoke oracle";
    license = lib.licenses.mit;
    mainProgram = "elysian-app-sandbox-oracle";
    platforms = lib.platforms.linux;
  };
}
