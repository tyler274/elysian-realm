# Elysia Developer MCP Server (`.#elysian-elysia-dev-mcp`, M7.7c).
{
  lib,
  pkgs,
  elysianAbiOracle,
  elysianDistroOracle,
  elysianPerfBench,
  elysianQemuDebug,
  elysianZfsOracle,
  elysianRedteam,
  elysianCyreneReadiness,
  elysianDiffFuzz,
  elysianChaosMonkey,
}:

let
  runner = pkgs.writeShellScriptBin "elysian-elysia-dev-mcp" ''
    export PATH="${
      lib.makeBinPath [
        elysianAbiOracle
        elysianDistroOracle
        elysianPerfBench
        elysianQemuDebug
        elysianZfsOracle
        elysianRedteam
        elysianCyreneReadiness
        elysianDiffFuzz
        elysianChaosMonkey
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_ABI_ORACLE_BIN="''${ELYSIAN_ABI_ORACLE_BIN:-${elysianAbiOracle}/bin/elysian-abi-oracle}"
    export ELYSIAN_DISTRO_ORACLE_BIN="''${ELYSIAN_DISTRO_ORACLE_BIN:-${elysianDistroOracle}/bin/elysian-distro-oracle}"
    export ELYSIAN_PERF_BENCH_BIN="''${ELYSIAN_PERF_BENCH_BIN:-${elysianPerfBench}/bin/elysian-perf-bench}"
    export ELYSIAN_QEMU_DEBUG_BIN="''${ELYSIAN_QEMU_DEBUG_BIN:-${elysianQemuDebug}/bin/elysian-qemu-debug}"
    export ELYSIAN_ZFS_ORACLE_BIN="''${ELYSIAN_ZFS_ORACLE_BIN:-${elysianZfsOracle}/bin/elysian-zfs-oracle}"
    export ELYSIAN_REDTEAM_BIN="''${ELYSIAN_REDTEAM_BIN:-${elysianRedteam}/bin/elysian-redteam}"
    export ELYSIAN_CYRENE_READINESS_BIN="''${ELYSIAN_CYRENE_READINESS_BIN:-${elysianCyreneReadiness}/bin/elysian-cyrene-readiness}"
    export ELYSIAN_DIFF_FUZZ_BIN="''${ELYSIAN_DIFF_FUZZ_BIN:-${elysianDiffFuzz}/bin/elysian-diff-fuzz}"
    export ELYSIAN_CHAOS_MONKEY_BIN="''${ELYSIAN_CHAOS_MONKEY_BIN:-${elysianChaosMonkey}/bin/elysian-chaos-monkey}"
    exec ${pkgs.python3}/bin/python3 -B ${./elysia_dev_mcp.py} "$@"
  '';
in
{
  elysian-elysia-dev-mcp = runner;
}
