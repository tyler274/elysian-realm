# Standalone xfstests KVM rootfs tool closure and runner wrapper (DAB-1385).
#
# Packages GPL-2.0 userspace filesystem testing tools (`xfstests`, `xfsprogs`,
# `f2fs-tools`, `e2fsprogs`, `bcachefs-tools`) strictly out-of-tree as a
# bootable KVM rootfs tool closure. ZERO GPL source code enters any MIT OR
# Apache-2.0 kernel or userspace Rust crate.
{
  pkgs,
}:

let
  toolClosure = pkgs.buildEnv {
    name = "elysian-xfstests-tools";
    paths = [
      pkgs.xfstests
      pkgs.xfsprogs
      pkgs.f2fs-tools
      pkgs.e2fsprogs
      pkgs.bcachefs-tools
      pkgs.coreutils
      pkgs.bash
      pkgs.util-linux
    ];
    ignoreCollisions = true;
  };

  rootfsManifest = pkgs.writeText "xfstests-rootfs-manifest.json" (
    builtins.toJSON {
      schema = "xfstests-rootfs-manifest/v1";
      license_boundary = "standalone-gpl2-userspace-only";
      packages = [
        {
          name = "xfstests";
          version = pkgs.xfstests.version or "unknown";
        }
        {
          name = "xfsprogs";
          version = pkgs.xfsprogs.version or "unknown";
        }
        {
          name = "f2fs-tools";
          version = pkgs.f2fs-tools.version or "unknown";
        }
        {
          name = "e2fsprogs";
          version = pkgs.e2fsprogs.version or "unknown";
        }
        {
          name = "bcachefs-tools";
          version = pkgs.bcachefs-tools.version or "unknown";
        }
      ];
      supported_groups = [
        "quick"
        "generic"
        "xfs"
        "f2fs"
        "bcachefs"
        "log"
      ];
      supported_filesystems = [
        "xfs"
        "elysia-zfs"
        "ext4"
      ];
    }
  );

  xfstests-kvm-rootfs = pkgs.runCommand "elysian-xfstests-kvm-rootfs" { } ''
    mkdir -p "$out/bin" "$out/share/xfstests-kvm"
    ln -s "${toolClosure}/bin" "$out/tools-bin"
    cp "${rootfsManifest}" "$out/share/xfstests-kvm/rootfs-manifest.json"
    cat > "$out/bin/xfstests-kvm-runner" <<'EOF'
    #!${pkgs.bash}/bin/bash
    set -euo pipefail
    export PATH="${toolClosure}/bin:$PATH"
    exec ${pkgs.python3}/bin/python3 -B "${../../../scripts/run-xfstests-kvm.py}" "$@"
    EOF
    chmod +x "$out/bin/xfstests-kvm-runner"
  '';
in
{
  inherit toolClosure rootfsManifest xfstests-kvm-rootfs;
}
