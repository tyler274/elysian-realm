# ON-vs-OFF M7.9/M8.6 security-profile overhead benchmark
# (`.#elysian-secprofile-on-off-bench`, DAB-632).
{
  pkgs,
}:

let
  pyLib = pkgs.runCommand "elysian-secprofile-on-off-bench-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_secprofile_on_off_bench.py} $out/elysian_secprofile_on_off_bench.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-secprofile-on-off-bench" ''
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_secprofile_on_off_bench.py "$@"
  '';
in
{
  elysian-secprofile-on-off-bench = runner;
  elysian-secprofile-on-off-bench-pylib = pyLib;
}
