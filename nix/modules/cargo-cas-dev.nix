# Opt-in developer configuration for content-addressed Cargo builds,
# OpenZFS CoW/reflink target seeding, shared rust-analyzer target/ra-cow,
# and the pure-safe elynix-mcp JSON-RPC 2.0 stdio server.
#
# Safety gate:
#   `elysian.dev.cargoCas.enable` defaults to `false` so existing host
#   developer environments remain untouched until explicitly enabled.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.dev.cargoCas;
in
{
  options.elysian.dev.cargoCas = {
    enable = lib.mkEnableOption ''
      shared content-addressed Cargo RUSTC_WRAPPER (elynix-cargo-cas),
      OpenZFS CoW/reflink target seeding, shared rust-analyzer target/ra-cow,
      and the elynix-mcp stdio server
    '';

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing `elynix-cargo-cas` and `elynix-mcp` binaries.";
    };

    casDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/cache/elynix-cargo-cas";
      description = "Directory holding content-addressed blobs, manifests, leases, and stats.";
    };

    zfsDataset = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional OpenZFS dataset used for snapshot/clone target seeding.";
    };

    reflinkPolicy = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "zfs-cow"
        "reflink"
        "hardlink"
        "buffered-copy"
      ];
      default = "auto";
      description = "Preferred CoW/deduplication materialization policy for worktree targets.";
    };

    enableDmabufNvme = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable aligned Linux 7.4+/Elysia dmabuf-nvme fast-path descriptor staging.";
    };

    raCowTarget = lib.mkOption {
      type = lib.types.str;
      default = "target/ra-cow";
      description = "Relative or absolute shared Cargo target directory for rust-analyzer.";
    };

    mcp = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Register elynix-mcp in the session environment for IDE/agent tooling.";
      };

      allowWrite = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow mutating MCP tools (worktree_seed_target, worktree_gc apply); read-only by default.";
      };

      lspBinary = lib.mkOption {
        type = lib.types.str;
        default = "rust-analyzer";
        description = "LSP binary launched by elynix-mcp for diagnostics and navigation.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    environment.variables = {
      ELYX_CAS_DIR = cfg.casDir;
      ELYX_CAS_REFLINK_POLICY = cfg.reflinkPolicy;
      ELYX_CAS_DMABUF_NVME = lib.boolToString cfg.enableDmabufNvme;
      ELYX_RA_COW_TARGET = cfg.raCowTarget;
    }
    // lib.optionalAttrs (cfg.zfsDataset != null) {
      ELYX_CAS_ZFS_DATASET = cfg.zfsDataset;
    }
    // lib.optionalAttrs (cfg.package != null) {
      RUSTC_WRAPPER = "${cfg.package}/bin/elynix-cargo-cas";
    }
    // lib.optionalAttrs (cfg.mcp.enable && cfg.package != null) {
      ELYX_MCP_BIN = "${cfg.package}/bin/elynix-mcp";
      ELYX_MCP_LSP_BIN = cfg.mcp.lspBinary;
      ELYX_MCP_ALLOW_WRITE = lib.boolToString cfg.mcp.allowWrite;
    };

    environment.systemPackages = lib.optional (cfg.package != null) cfg.package ++ [
      pkgs.rust-analyzer
    ];
  };
}
