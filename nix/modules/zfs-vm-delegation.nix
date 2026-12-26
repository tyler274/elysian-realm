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
  isSafeDataset =
    ds:
    let
      segs = lib.splitString "/" ds;
      isKeySeg =
        seg:
        seg == "keylocation"
        || seg == "raw-key"
        || seg == "wrap-key"
        || seg == "master.key"
        || seg == "zfs-keys"
        || lib.hasSuffix ".key" seg;
      segsClean = lib.all (
        seg: seg != "" && seg != "." && seg != ".." && seg != ".zfs" && !(isKeySeg seg)
      ) segs;
    in
    builtins.match "^agents/elysian/[A-Za-z0-9._/-]+$" ds != null
    && !(lib.hasSuffix "/" ds)
    && !(lib.hasInfix "//" ds)
    && segsClean
    && isAllowedDataset ds
    && !(hasForbiddenToken ds);
  isValidIpv4Octet =
    s:
    builtins.match "^(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])$" s != null;
  isValidIpv4Cidr =
    cidr:
    let
      parts = lib.splitString "/" cidr;
      addr = builtins.elemAt parts 0;
      prefixStr = builtins.elemAt parts 1;
      octets = lib.splitString "." addr;
    in
    builtins.length parts == 2
    && builtins.length octets == 4
    && lib.all isValidIpv4Octet octets
    && builtins.match "^([1-9]|[12][0-9]|3[0-2])$" prefixStr != null;
  isValidIpv6Cidr =
    cidr:
    let
      parts = lib.splitString "/" cidr;
      addr = builtins.elemAt parts 0;
      prefixStr = builtins.elemAt parts 1;
      halves = lib.splitString "::" addr;
      isHexGroup = g: builtins.match "^[0-9A-Fa-f]{1,4}$" g != null;
      splitGroups = s: if s == "" then [ ] else lib.splitString ":" s;
      prefixOk =
        builtins.match "^([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$" prefixStr != null;
      addrOk =
        if builtins.length halves == 1 then
          let
            groups = splitGroups (builtins.elemAt halves 0);
          in
          builtins.length groups == 8 && lib.all isHexGroup groups
        else if builtins.length halves == 2 then
          let
            left = splitGroups (builtins.elemAt halves 0);
            right = splitGroups (builtins.elemAt halves 1);
            total = builtins.length left + builtins.length right;
          in
          total < 8 && lib.all isHexGroup left && lib.all isHexGroup right
        else
          false;
    in
    builtins.length parts == 2 && prefixOk && addrOk;
  isValidClientCidr =
    cidr:
    builtins.match "^[0-9A-Fa-f.:/]+$" cidr != null
    && (isValidIpv4Cidr cidr || isValidIpv6Cidr cidr);
  isValidNfsOptions =
    mode: opts:
    let
      tokens = lib.splitString "," opts;
      tokensSafe =
        tokens != [ ]
        && lib.all (t: t != "" && builtins.match "^[a-z0-9_=-]+$" t != null) tokens;
      hasRootSquash = builtins.elem "root_squash" tokens;
      hasNoRootSquash = builtins.elem "no_root_squash" tokens;
      hasZeroAnonId = builtins.any (t: builtins.match "^anon(uid|gid)=0+$" t != null) tokens;
      hasRo = builtins.elem "ro" tokens;
      hasRw = builtins.elem "rw" tokens;
    in
    tokensSafe
    && hasRootSquash
    && !hasNoRootSquash
    && !hasZeroAnonId
    && !(hasRo && hasRw)
    && (mode != "ro" || (hasRo && !hasRw));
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
        assertion = isSafeDataset e.dataset;
        message = "elysianZfsVmDelegation: forbidden dataset '${e.dataset}' (must match agents/elysian/{cache,src,ci,forge,vms}[/...] with [A-Za-z0-9._/-]+ and no rpool/.zfs/./../empty/key tokens).";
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
        assertion = e.transport != "nfsv42" || isValidClientCidr e.clientCidr;
        message = "elysianZfsVmDelegation: invalid clientCidr '${e.clientCidr}' for dataset '${e.dataset}' (must be a single strict IPv4 /1../32 or IPv6 /1../128 CIDR).";
      }) cfg.exports
      ++ map (e: {
        assertion = e.transport != "nfsv42" || isValidNfsOptions e.mode e.nfsOptions;
        message = "elysianZfsVmDelegation: invalid NFSv4.2 options '${e.nfsOptions}' for dataset '${e.dataset}' (require [a-z0-9_=-]+ tokens, exact root_squash, forbid no_root_squash and anonuid=0/anongid=0, forbid rw on ro exports).";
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
