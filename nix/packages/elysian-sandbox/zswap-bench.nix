# Elysia zswap and anonymous-page reclaim benchmark (`.#elysian-zswap-bench`, DAB-632).
{
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-zswap-bench-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_zswap_bench.py} $out/elysian_zswap_bench.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-zswap-bench" ''
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_zswap_bench.py "$@"
  '';
in
{
  elysian-zswap-bench = runner;
  elysian-zswap-bench-pylib = pyLib;
}
