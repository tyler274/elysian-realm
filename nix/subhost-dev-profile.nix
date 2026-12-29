# Declarative L1 sub-host developer profile for Wave 80 Track 80D (DAB-1478, M28.4).
# Strictly routes clones, temp files, Cargo build caches, and VM disks onto the
# dedicated `agents` ZFS pool (/agents/elysian/{host,vms}) with zero ambient
# host secrets, zero /etc/nixos or /boot mounts, and zero /tmp build spill.
{
  lib,
  pkgs,
  enableGuiIde ? false,
  ...
}:

let
  hasElyldLd = pkgs ? elyld-ld;
  hasElyld = pkgs ? elyld;
  elyldLdPrefix = lib.optionalString hasElyldLd "${pkgs.elyld-ld}/ld-prefix";
in
{
  environment.variables = {
    TMPDIR = "/agents/elysian/host/tmp";
    CARGO_TARGET_DIR = "/agents/elysian/host/cache/target";
    ELYSIAN_SUBHOST_WORK = "/agents/elysian/host/work";
    ELYSIAN_SUBHOST_VMS = "/agents/elysian/vms";
    ELYSIAN_DOGFOOD_NO_HOST_SECRETS = "1";
  }
  // lib.optionalAttrs hasElyldLd {
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = "-C link-arg=-B${elyldLdPrefix}";
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS = "-C link-arg=-B${elyldLdPrefix}";
    NIX_CFLAGS_LINK = "-B${elyldLdPrefix}";
  }
  // lib.optionalAttrs hasElyld {
    LD = "${pkgs.elyld}/bin/ld";
  };

  environment.systemPackages =
    with pkgs;
    [
      cargo
      rustc
      rustfmt
      clippy
      git
      gh
      python3
      jq
    ]
    ++ lib.optional (pkgs ? lean4) pkgs.lean4
    ++ lib.optional (pkgs ? z3) pkgs.z3
    ++ lib.optional (pkgs ? cvc5) pkgs.cvc5
    ++ lib.optional (pkgs ? jaq) pkgs.jaq
    ++ lib.optional hasElyld pkgs.elyld
    ++ lib.optional hasElyldLd pkgs.elyld-ld
    ++ lib.optionals enableGuiIde [
      zed-editor
    ];

  systemd.tmpfiles.rules = [
    "d /agents/elysian/host 0770 elysian users -"
    "d /agents/elysian/host/work 0770 elysian users -"
    "d /agents/elysian/host/tmp 0770 elysian users -"
    "d /agents/elysian/host/cache 0770 elysian users -"
    "d /agents/elysian/host/cache/target 0770 elysian users -"
    "d /agents/elysian/vms 0770 elysian users -"
  ];
}
