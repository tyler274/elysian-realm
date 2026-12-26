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

{
  environment.variables = {
    TMPDIR = "/agents/elysian/host/tmp";
    CARGO_TARGET_DIR = "/agents/elysian/host/cache/target";
    ELYSIAN_SUBHOST_WORK = "/agents/elysian/host/work";
    ELYSIAN_SUBHOST_VMS = "/agents/elysian/vms";
    ELYSIAN_DOGFOOD_NO_HOST_SECRETS = "1";
  };

  environment.systemPackages =
    with pkgs;
    [
      cargo
      rustc
      rustfmt
      clippy
      git
      python3
      jq
    ]
    ++ lib.optionals enableGuiIde [
      zed-editor
    ];

  systemd.tmpfiles.rules = [
    "d /agents/elysian/host/work 0750 root users -"
    "d /agents/elysian/host/tmp 0750 root users -"
    "d /agents/elysian/host/cache/target 0750 root users -"
    "d /agents/elysian/vms 0750 root users -"
  ];
}
