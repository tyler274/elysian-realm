# Zero-IFD counterpart of `elyld.overlays.default` (DAB-1920).
#
# `tyler274/ElyLD/default.nix` calls `import (prev.fetchFromGitHub ...)`,
# which triggers Import From Derivation when `allow-import-from-derivation`
# is false (as in `tyler274/nixos` CI). This helper imports `elyld.inputs.crane`
# directly as a pure flake input and evaluates `${elyld}/nix` with zero IFD.
{ elyld }:
_final: prev:
let
  inherit (prev) lib;

  craneLib = import elyld.inputs.crane { pkgs = prev; };

  # `prev.callPackage` prevents a later overlay that injects ElyLD into
  # `stdenv` from rebuilding ElyLD with itself (stdenv -> elyld -> rustc -> stdenv).
  elyldUnwrapped = prev.callPackage "${elyld}/nix" { inherit craneLib; };

  ldWrapper = "${prev.path}/pkgs/build-support/bintools-wrapper/ld-wrapper.sh";
  targetPrefix = prev.stdenv.cc.bintools.targetPrefix;
  elyldExe = lib.getExe elyldUnwrapped;

  elyldWrapped = prev.wrapBintoolsWith {
    bintools = elyldUnwrapped;
    extraBuildCommands = ''
      wrap elyld ${ldWrapper} ${elyldExe}
      wrap ld.elyld ${ldWrapper} ${elyldExe}
      wrap ${targetPrefix}ld.elyld ${ldWrapper} ${elyldExe}
      wrap ${targetPrefix}ld ${ldWrapper} ${elyldExe}
    '';
  };

  # `bin/` has unwrapped `elyld` / `ld.elyld` for PATH lookups. `ld` stays
  # out of `bin/` so PATH's nix ld-wrapper is not shadowed. `ld-prefix/ld`
  # is wrapped ElyLD for GCC `-B`.
  elyldLd = prev.runCommand "elyld-ld" { } ''
    mkdir -p $out/bin $out/ld-prefix
    ln -s ${elyldExe} $out/bin/elyld
    ln -s ${elyldExe} $out/bin/ld.elyld
    ln -s ${elyldWrapped}/bin/${targetPrefix}ld $out/ld-prefix/ld
    ln -s ${elyldWrapped}/bin/${targetPrefix}ld.elyld $out/ld-prefix/ld.elyld
  '';

  useElyldLinker =
    stdenv:
    if !stdenv.targetPlatform.isLinux then
      throw "ElyLD only supports building Linux ELF files from Linux hosts."
    else
      stdenv.override (old: {
        allowedRequisites = null;
        cc = old.cc.override {
          bintools = old.cc.bintools.override {
            extraBuildCommands = ''
              ln -fs ${elyldWrapped}/bin/* "$out/bin"
            '';
          };
        };
      });
in
{
  elyld-unwrapped = elyldUnwrapped;
  elyld = elyldWrapped;
  elyld-ld = elyldLd;
  inherit useElyldLinker;
}
