# Standalone GPL-2.0-only userspace packaging for bcachefs-tools (DAB-1386).
#
# Strict license boundary: bcachefs-tools is GPL-2.0-only userspace tooling
# sourced from https://github.com/koverstreet/bcachefs-tools (via nixpkgs).
# Zero GPL-2.0 source code may be copied into MIT OR Apache-2.0 kernel crates.
{
  lib,
  pkgs,
  bcachefsToolsPackage ? pkgs.bcachefs-tools,
  elyldLdPackage ? null,
  linkAuditScript ? ../elyos-link-audit/elyos_link_audit.py,
}:

let
  upstreamRepo = "https://github.com/koverstreet/bcachefs-tools";
  licenseBoundary = pkgs.writeText "bcachefs-tools-license-boundary.json" (
    builtins.toJSON {
      schema = "elyos-license-boundary/v1";
      package = "bcachefs-tools";
      version = bcachefsToolsPackage.version or "unknown";
      license = "GPL-2.0-only";
      upstream_repo = upstreamRepo;
      isolation = "userspace-standalone-only";
      kernel_crate_reuse = "forbidden";
      allowed_kernel_licenses = [
        "MIT"
        "Apache-2.0"
      ];
      link_mode = if elyldLdPackage != null then "elyld-requested" else "nixpkgs-default";
    }
  );
  elyldPrefix = if elyldLdPackage != null then "${elyldLdPackage}" else "";
in
pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-bcachefs-tools";
  version = bcachefsToolsPackage.version or "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m unittest test_bcachefs_oracle.py -v
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -d "$out/bin" "$out/share/elysian-bcachefs-tools"
    install -m 0755 bcachefs_oracle.py "$out/share/elysian-bcachefs-tools/bcachefs_oracle.py"
    install -m 0644 ${licenseBoundary} "$out/share/elysian-bcachefs-tools/LICENSE-BOUNDARY.json"

    if [ -f "${linkAuditScript}" ]; then
      install -m 0755 "${linkAuditScript}" "$out/share/elysian-bcachefs-tools/elyos_link_audit.py"
    fi

    if [ -x "${bcachefsToolsPackage}/bin/bcachefs" ]; then
      ln -s "${bcachefsToolsPackage}/bin/bcachefs" "$out/bin/bcachefs"
    fi

    cat > "$out/bin/bcachefs-oracle" <<EOF
    #!${pkgs.runtimeShell}
    set -eu
    export PATH="${lib.makeBinPath [ bcachefsToolsPackage pkgs.python3 pkgs.coreutils ]}:\$PATH"
    exec ${pkgs.python3}/bin/python3 -W error -B "$out/share/elysian-bcachefs-tools/bcachefs_oracle.py" \
      --license-boundary "$out/share/elysian-bcachefs-tools/LICENSE-BOUNDARY.json" \
      --bcachefs-bin "${bcachefsToolsPackage}/bin/bcachefs" \
      "\$@"
    EOF
    chmod 0755 "$out/bin/bcachefs-oracle"

    cat > "$out/bin/bcachefs-tools-link-audit" <<EOF
    #!${pkgs.runtimeShell}
    set -eu
    exec ${pkgs.python3}/bin/python3 -W error -B "$out/share/elysian-bcachefs-tools/elyos_link_audit.py" \
      --out "''${1:-bcachefs-tools-link-audit.json}" \
      "${bcachefsToolsPackage}"
    EOF
    chmod 0755 "$out/bin/bcachefs-tools-link-audit"

    if [ -n "${elyldPrefix}" ]; then
      printf 'ELYLD_LD_PREFIX=%s\n' "${elyldPrefix}" > "$out/share/elysian-bcachefs-tools/elyld-hook.env"
    fi

    runHook postInstall
  '';

  meta = with lib; {
    description = "Standalone GPL-2.0-only bcachefs-tools userspace wrapper, differential oracle, and ElyLD link audit";
    homepage = upstreamRepo;
    license = licenses.gpl2Only;
    platforms = platforms.linux;
    mainProgram = "bcachefs-oracle";
  };
}
