# Pure Python stdlib OSC 52 <-> Wayland/SDDM clipboard bridge and live console
# status-bar helper (DAB-732 / Refs #43).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-console-bridge";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elysian_console_bridge.py test_elysian_console_bridge.py
    python3 -W error -B -m unittest -v test_elysian_console_bridge.py
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/elysian-console-bridge" "$out/bin"
        install -m 0755 elysian_console_bridge.py "$out/share/elysian-console-bridge/elysian_console_bridge.py"
        cat > "$out/bin/elysian-clipboard-bridge" <<EOF
    #!${pkgs.runtimeShell}
    export PATH="${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.python3
      ]
    }:\$PATH"
    exec ${pkgs.python3}/bin/python3 -B $out/share/elysian-console-bridge/elysian_console_bridge.py "\$@"
    EOF
        chmod 0755 "$out/bin/elysian-clipboard-bridge"
        runHook postInstall
  '';

  meta = {
    description = "Sanitized OSC 52 <-> Wayland/SDDM clipboard bridge and live console status-bar helper";
    license = lib.licenses.mit;
    mainProgram = "elysian-clipboard-bridge";
    platforms = lib.platforms.linux;
  };
}
