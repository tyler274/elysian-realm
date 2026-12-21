# Unified Cyrene Readiness & Compatibility Dashboard (`.#elysian-cyrene-readiness`).
{
  lib,
  pkgs,
  elysianAbiOracle,
  elysianDistroOracle,
  elysianRtBench,
  elysianQemuDebug,
  elysianPerfBench,
  elysianRedteam,
  elysianZfsOracle,
}:

let
  scripts = pkgs.runCommand "elysian-readiness-scripts" { } ''
    mkdir -p "$out"
    cp ${./elysian_cyrene_readiness.py} "$out/elysian_cyrene_readiness.py"
    cp ${./elysian_redteam.py} "$out/elysian_redteam.py"
  '';
  runner = pkgs.writeShellScriptBin "elysian-cyrene-readiness" ''
    export PATH="${
      lib.makeBinPath [
        elysianAbiOracle
        elysianDistroOracle
        elysianRtBench
        elysianQemuDebug
        elysianPerfBench
        elysianRedteam
        elysianZfsOracle
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_ABI_ORACLE_BIN="''${ELYSIAN_ABI_ORACLE_BIN:-${elysianAbiOracle}/bin/elysian-abi-oracle}"
    export ELYSIAN_DISTRO_ORACLE_BIN="''${ELYSIAN_DISTRO_ORACLE_BIN:-${elysianDistroOracle}/bin/elysian-distro-oracle}"
    export ELYSIAN_RT_BENCH_BIN="''${ELYSIAN_RT_BENCH_BIN:-${elysianRtBench}/bin/elysian-rt-bench}"
    export ELYSIAN_QEMU_DEBUG_BIN="''${ELYSIAN_QEMU_DEBUG_BIN:-${elysianQemuDebug}/bin/elysian-qemu-debug}"
    export ELYSIAN_PERF_BENCH_BIN="''${ELYSIAN_PERF_BENCH_BIN:-${elysianPerfBench}/bin/elysian-perf-bench}"
    export ELYSIAN_REDTEAM_BIN="''${ELYSIAN_REDTEAM_BIN:-${elysianRedteam}/bin/elysian-redteam}"
    export ELYSIAN_REDTEAM_RATCHET="''${ELYSIAN_REDTEAM_RATCHET:-${./security-ratchet.json}}"
    export ELYSIAN_ZFS_ORACLE_BIN="''${ELYSIAN_ZFS_ORACLE_BIN:-${elysianZfsOracle}/bin/elysian-zfs-oracle}"
    exec ${pkgs.python3}/bin/python3 -B ${scripts}/elysian_cyrene_readiness.py "$@"
  '';
in
{
  elysian-cyrene-readiness = runner;
}
