# Upstream OpenZFS 2.4.5 ZTS conformance runner & monotonic ratchet (DAB-489).
{
  pkgs,
  zfsSrc ? pkgs.zfs_2_4.src,
  openzfsVersion ? pkgs.zfs_2_4.version,
}:

let
  pyLib = pkgs.runCommand "elysian-zts-runner-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_zts_runner.py} $out/elysian_zts_runner.py
    cp ${./zts-ratchet.json} $out/zts-ratchet.json
  '';

  runner = pkgs.writeShellScriptBin "elysian-zts-runner" ''
    export ELYSIAN_OPENZFS_SRC="''${ELYSIAN_OPENZFS_SRC:-${zfsSrc}}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_zts_runner.py \
      --openzfs-version "${openzfsVersion}" \
      "$@"
  '';
in
{
  elysian-zts-runner = runner;
  zts-ratchet-json = "${pyLib}/zts-ratchet.json";
}
