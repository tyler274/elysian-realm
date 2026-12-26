# Opt-in NixOS module for scoped host-to-VM ZFS `agents/` delegation
# (`DAB-1488`, Milestone M30.2, `DAB-1213`).
#
# Exposes only `agents/elysian/{cache,src,ci,forge,vms}` over `virtiofs` or
# `NFSv4.2` with fail-closed assertions blocking `rpool`, `/boot`, `/efi`,
# `/etc/nixos`, `/var/lib/sbctl`, `.zfs`, traversal, and encryption keys.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.elysianZfsVmDelegation;
  allowedDatasets = [
    "agents/elysian/cache"
    "agents/elysian/src"
    "agents/elysian/ci"
    "agents/elysian/forge"
    "agents/elysian/vms"
  ];
  isAllowedDataset =
    ds:
    lib.any (
      prefix: ds == prefix || lib.hasPrefix "${prefix}/" ds
    ) allowedDatasets;
  isBaseCas = ds: ds == "agents/elysian/cache" || ds == "agents/elysian/src";
  hasForbiddenToken =
    s:
    s == "rpool"
    || lib.hasPrefix "rpool/" s
    || lib.hasInfix ".." s
    || lib.hasInfix ".zfs" s
    || lib.hasInfix "keylocation" s
    || lib.hasInfix "raw-key" s
    || lib.hasInfix "wrap-key" s
    || lib.hasSuffix ".key" s;
  exportType = lib.types.submodule {
    options = {
      dataset = lib.mkOption {
        type = lib.types.str;
        description = "Allowlisted ZFS dataset under agents/elysian/{cache,src,ci,forge,vms}.";
      };
      mode = lib.mkOption {
        type = lib.types.enum [
          "ro"
          "rw-clone"
        ];
        default = "ro";
        description = "Read-only CAS export (ro) or read-write CoW session clone (rw-clone).";
      };
      transport = lib.mkOption {
        type = lib.types.enum [
          "virtiofs"
          "nfsv42"
        ];
        default = "virtiofs";
        description = "Host-to-VM transport backend.";
      };
      virtiofsTag = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Virtiofs mount tag (1..=36 ASCII [A-Za-z0-9_-]) when transport = virtiofs.";
      };
      nfsOptions = lib.mkOption {
        type = lib.types.str;
        default = "ro,sync,root_squash,no_subtree_check";
        description = "NFSv4.2 export options (must include root_squash, forbid no_root_squash).";
      };
      clientCidr = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1/32";
        description = "Scoped client CIDR permitted for NFSv4.2 export.";
      };
    };
  };
in
{
  options.services.elysianZfsVmDelegation = {
    enable = lib.mkEnableOption "scoped host-to-VM ZFS agents/ delegation";
    exports = lib.mkOption {
      type = lib.types.listOf exportType;
      default = [ ];
      description = "List of allowlisted agents/elysian/* datasets delegated to VMs.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      map (e: {
        assertion = isAllowedDataset e.dataset && !(hasForbiddenToken e.dataset);
        message = "elysianZfsVmDelegation: forbidden dataset '${e.dataset}' (must be under agents/elysian/{cache,src,ci,forge,vms} with no rpool/.zfs/../key tokens).";
      }) cfg.exports
      ++ map (e: {
        assertion = !(isBaseCas e.dataset && e.mode == "rw-clone");
        message = "elysianZfsVmDelegation: base CAS dataset '${e.dataset}' must be exported mode = \"ro\"; use a child CoW clone for rw-clone.";
      }) cfg.exports
      ++ map (e: {
        assertion =
          e.transport != "virtiofs"
          || (
            e.virtiofsTag != ""
            && builtins.stringLength e.virtiofsTag <= 36
            && builtins.match "^[A-Za-z0-9_-]+$" e.virtiofsTag != null
          );
        message = "elysianZfsVmDelegation: invalid virtiofsTag '${e.virtiofsTag}' for dataset '${e.dataset}'.";
      }) cfg.exports
      ++ map (e: {
        assertion =
          e.transport != "nfsv42"
          || (
            !(lib.hasInfix "no_root_squash" e.nfsOptions)
            && lib.hasInfix "root_squash" e.nfsOptions
            && (e.mode != "ro" || !(lib.hasInfix "rw" e.nfsOptions))
          );
        message = "elysianZfsVmDelegation: invalid NFSv4.2 options '${e.nfsOptions}' for dataset '${e.dataset}' (require root_squash, forbid no_root_squash, forbid rw on ro exports).";
      }) cfg.exports;

    environment.systemPackages = lib.optionals (lib.any (e: e.transport == "virtiofs") cfg.exports) [
      pkgs.virtiofsd
    ];

    services.nfs.server = lib.mkIf (lib.any (e: e.transport == "nfsv42") cfg.exports) {
      enable = true;
      exports = lib.concatMapStringsSep "\n" (
        e: "/${e.dataset} ${e.clientCidr}(${e.nfsOptions})"
      ) (lib.filter (e: e.transport == "nfsv42") cfg.exports);
    };
  };
}
