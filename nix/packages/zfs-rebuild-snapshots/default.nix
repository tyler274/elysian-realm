# Safe ZFS pre-rebuild snapshot, retention pruning, and rollback CLI (DAB-726).
{
  lib,
  pkgs,
}:

pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-zfs-rollback";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile zfs_rebuild_snapshots.py test_zfs_rebuild_snapshots.py
    python3 -W error -B -m unittest discover -v
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/zfs-rebuild-snapshots" "$out/bin"
        install -m 0755 zfs_rebuild_snapshots.py "$out/share/zfs-rebuild-snapshots/zfs_rebuild_snapshots.py"
        cat > "$out/bin/elysian-zfs-rollback" <<EOF
    #!${pkgs.runtimeShell}
    export PATH="${pkgs.lib.makeBinPath [ pkgs.zfs ]}:\$PATH"
    exec ${pkgs.python3}/bin/python3 -B $out/share/zfs-rebuild-snapshots/zfs_rebuild_snapshots.py "\$@"
    EOF
        chmod 0755 "$out/bin/elysian-zfs-rollback"
        runHook postInstall
  '';

  meta = {
    description = "Safe ZFS pre-rebuild snapshot, retention pruning, and rollback CLI";
    license = lib.licenses.mit;
    mainProgram = "elysian-zfs-rollback";
    platforms = lib.platforms.linux;
  };
}
