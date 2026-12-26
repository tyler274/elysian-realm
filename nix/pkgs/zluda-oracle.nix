# Opt-in userspace differential oracle wrapper for vosen/ZLUDA (DAB-1560, M31.4).
#
# Strict isolation boundary: vosen/ZLUDA (zluda_trace*, cuda_check) is strictly
# an optional userspace differential test oracle. Zero C++, ROCm, or LLVM
# dependencies are linked into Elysia kernel or core elysian-cuda-* crates.
#
# Usage:
#   nix-build -E 'with import <nixpkgs> {}; callPackage ./nix/pkgs/zluda-oracle.nix { zludaBinDir = /path/to/zluda/release; }'
#
# Without a caller-supplied `zludaBinDir`, this derivation builds a clean
# env-blocked marker script so offline Nix evaluation never fetches external
# binaries or embeds unverified hashes.
{
  lib,
  stdenvNoCC,
  writeShellApplication,
  python3,
  zludaBinDir ? null,
}:
let
  hasLocalZluda = zludaBinDir != null;
  oracleRunner = writeShellApplication {
    name = "elysian-zluda-oracle-run";
    runtimeInputs = [ python3 ];
    text =
      if hasLocalZluda then
        ''
          export ELYSIAN_ZLUDA_BIN_DIR=${lib.escapeShellArg (toString zludaBinDir)}
          export PATH="$ELYSIAN_ZLUDA_BIN_DIR:$PATH"
          exec python3 "$@"
        ''
      else
        ''
          echo "zluda-oracle: env_blocked (pass zludaBinDir=/path/to/zluda/release to enable live zluda_trace/cuda_check runs)" >&2
          if [ "$#" -gt 0 ]; then
            exec python3 "$@"
          fi
          exit 0
        '';
  };
in
stdenvNoCC.mkDerivation {
  pname = "elysian-zluda-oracle";
  version = "0.1.0-alpha.1";
  dontUnpack = true;
  dontBuild = true;

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/bin" "$out/share/elysian-zluda-oracle"
    ln -s ${oracleRunner}/bin/elysian-zluda-oracle-run "$out/bin/elysian-zluda-oracle-run"
    cat > "$out/share/elysian-zluda-oracle/manifest.json" <<EOF
    {
      "schema": "zluda-oracle-pkg/v1",
      "upstream": "https://github.com/vosen/ZLUDA",
      "license_note": "Apache-2.0 OR MIT",
      "userspace_only": true,
      "links_llvm_into_core": false,
      "links_rocm_into_core": false,
      "zluda_bin_dir_configured": ${if hasLocalZluda then "true" else "false"},
      "tools": ["zluda_trace", "zluda_trace_cuda", "cuda_check"]
    }
    EOF
    runHook postInstall
  '';

  meta = with lib; {
    description = "Opt-in userspace differential oracle wrapper for vosen/ZLUDA (DAB-1560)";
    homepage = "https://github.com/vosen/ZLUDA";
    license = [
      licenses.asl20
      licenses.mit
    ];
    platforms = platforms.linux;
  };
}
