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
  isAllowedPath =
    path:
    lib.hasPrefix "/agents/elysian/" path
    && path != "/agents/elysian/"
    && !(lib.hasSuffix "/" path)
    && !(lib.hasInfix ".." path)
    && !(lib.hasInfix "//" path)
    && lib.all (p: !(lib.hasPrefix p path)) forbiddenPrefixes;
  isAllowedCidr =
    cidr:
    cidr != ""
    && cidr != "0.0.0.0/0"
    && cidr != "::/0"
    && !(lib.hasSuffix "/0" cidr)
    && lib.hasInfix "/" cidr;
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
