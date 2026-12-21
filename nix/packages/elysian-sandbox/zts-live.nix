# Headless Firecracker/QEMU live unmodified OpenZFS 2.4.5 `.ksh` ZTS runner
# (`.#elysian-zts-live`, DAB-489).
{
  lib,
  pkgs,
  elysianFirecracker,
  zfsSrc ? pkgs.zfs_2_4.src,
  openzfsVersion ? pkgs.zfs_2_4.version,
  kshPkg ? null,
}:

let
  pyLib = pkgs.runCommand "elysian-zts-live-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_zts_live.py} $out/elysian_zts_live.py
    cp ${./zts_live_guest.py} $out/zts_live_guest.py
  '';

  extraBins = [
    elysianFirecracker
    pkgs.python3
    pkgs.coreutils
  ] ++ lib.optional (kshPkg != null) kshPkg;

  kshEnv = lib.optionalString (kshPkg != null) ''
    export ELYSIAN_ZTS_LIVE_KSH="''${ELYSIAN_ZTS_LIVE_KSH:-${kshPkg}/bin/ksh}"
  '';

  runner = pkgs.writeShellScriptBin "elysian-zts-live" ''
    export PATH="${lib.makeBinPath extraBins}:$PATH"
    export ELYSIAN_OPENZFS_SRC="''${ELYSIAN_OPENZFS_SRC:-${zfsSrc}}"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    ${kshEnv}export ELYSIAN_ZTS_LIVE_GUEST_SCRIPT="''${ELYSIAN_ZTS_LIVE_GUEST_SCRIPT:-${pyLib}/zts_live_guest.py}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_zts_live.py "$@"
  '';
in
{
  elysian-zts-live = runner;
  elysian-zts-live-pylib = pyLib;
}
