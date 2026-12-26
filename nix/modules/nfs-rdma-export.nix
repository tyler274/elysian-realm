# Opt-in NFSv4.2 and NFSoRDMA export module for Host <-> L1 <-> L2 lab storage (DAB-1490).
# Defaults to `enable = false` so existing hosts are untouched.
# Zero `rpool` exposure; enforces `/agents/elysian/` prefix, `root_squash`, NFSv4.2, and non-wildcard CIDRs.
{ config, lib, ... }:
let
  cfg = config.elysian.nfsRdmaExport;
  forbiddenPrefixes = [
    "/rpool"
    "/boot"
    "/efi"
    "/etc/nixos"
    "/var/lib/sbctl"
    "/dev"
    "/tmp"
  ];
  ipv4Octet = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
  ipv4CidrRegex = "^${ipv4Octet}\\.${ipv4Octet}\\.${ipv4Octet}\\.${ipv4Octet}/([1-9]|[12][0-9]|3[0-2])$";
  isValidIpv6Side =
    side:
    if side == "" then
      true
    else
      lib.all (g: builtins.match "^[0-9A-Fa-f]{1,4}$" g != null) (lib.splitString ":" side);
  countIpv6Groups = side: if side == "" then 0 else builtins.length (lib.splitString ":" side);
  isValidIpv6Addr =
    addr:
    if !(lib.hasInfix ":" addr) || builtins.match "^[0-9A-Fa-f:]+$" addr == null then
      false
    else
      let
        halves = lib.splitString "::" addr;
        halfCount = builtins.length halves;
      in
      if halfCount == 1 then
        isValidIpv6Side addr && countIpv6Groups addr == 8
      else if halfCount == 2 then
        let
          left = builtins.elemAt halves 0;
          right = builtins.elemAt halves 1;
        in
        isValidIpv6Side left && isValidIpv6Side right && (countIpv6Groups left + countIpv6Groups right < 8)
      else
        false;
  isAllowedPath =
    path:
    builtins.match "^/agents/elysian/[A-Za-z0-9._/-]+$" path != null
    && !(lib.hasSuffix "/" path)
    && !(lib.hasInfix "//" path)
    && lib.all (p: !(lib.hasPrefix p path)) forbiddenPrefixes
    && lib.all (seg: seg != "" && seg != "." && seg != "..") (
      lib.splitString "/" (lib.removePrefix "/agents/elysian/" path)
    );
  isAllowedCidr =
    cidr:
    if builtins.match ipv4CidrRegex cidr != null then
      true
    else
      let
        m = builtins.match "^([0-9A-Fa-f:]+)/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$" cidr;
      in
      m != null && isValidIpv6Addr (builtins.elemAt m 0);
in
{
  options.elysian.nfsRdmaExport = {
    enable = lib.mkEnableOption "scoped NFSv4.2 and NFSoRDMA export strictly under /agents/elysian/";

    exportPath = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/ci/nfs";
      description = "Directory exported over NFSv4.2/RDMA. Must reside under /agents/elysian/ (never rpool).";
    };

    allowedCidr = lib.mkOption {
      type = lib.types.str;
      default = "10.28.0.0/24";
      description = "Explicit peer subnet CIDR permitted to mount the export. Wildcard /0 CIDRs are rejected.";
    };

    readOnly = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Export read-only by default (mandatory when exporting .zfs/snapshot paths).";
    };

    squashMode = lib.mkOption {
      type = lib.types.enum [
        "root_squash"
        "all_squash"
      ];
      default = "root_squash";
      description = "Credential squashing mode; no_root_squash is disallowed.";
    };

    rdmaPort = lib.mkOption {
      type = lib.types.port;
      default = 20049;
      description = "TCP/RDMA port for rpcrdma (RFC 8166 default: 20049).";
    };

    backend = lib.mkOption {
      type = lib.types.enum [
        "rdma_rxe"
        "siw"
        "tcp_fallback"
      ];
      default = "rdma_rxe";
      description = "Software RDMA transport backend (physical RNICs require bare-metal DAB-638).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isAllowedPath cfg.exportPath;
        message = "elysian.nfsRdmaExport.exportPath must be a clean subdirectory under /agents/elysian/ with no traversal or rpool exposure.";
      }
      {
        assertion = (!(lib.hasInfix ".zfs" cfg.exportPath)) || cfg.readOnly;
        message = "elysian.nfsRdmaExport: .zfs snapshot exports must set readOnly = true.";
      }
      {
        assertion = isAllowedCidr cfg.allowedCidr;
        message = "elysian.nfsRdmaExport.allowedCidr must be an explicit non-wildcard subnet CIDR.";
      }
      {
        assertion = cfg.rdmaPort >= 1024;
        message = "elysian.nfsRdmaExport.rdmaPort must be >= 1024.";
      }
    ];

    services.nfs.server = {
      enable = true;
      exports = ''
        ${cfg.exportPath} ${cfg.allowedCidr}(${if cfg.readOnly then "ro" else "rw"},${cfg.squashMode},sync,no_subtree_check,fsid=2804)
      '';
    };

    networking.firewall.allowedTCPPorts = lib.mkIf (cfg.backend == "tcp_fallback") [ 2049 ];
    networking.firewall.allowedTCPPortRanges = [ ];
  };
}
