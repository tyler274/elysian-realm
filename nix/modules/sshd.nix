# Opt-in hardened pure-Rust SSH + sandboxed SFTP daemon (`elysian-realm sshd`).
#
# Safety invariants:
#   - `elysian.sshd.enable` defaults to `false`.
#   - Key-only Ed25519/FIDO2 auth on Cyrene port `42069` by default; password auth
#     cannot be enabled through this module.
#   - Post-quantum hybrid KEX (`mlkem768x25519-sha256`) is required by default.
#   - SFTP is read-only by default (`allowSftpWrite = false`).
#   - All file paths must be absolute and free of traversal segments, whitespace,
#     or control characters. The systemd unit runs the exact store binary directly.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.sshd;

  isSafeAbsPath =
    p:
    lib.hasPrefix "/" p
    && !(lib.hasInfix "/../" p)
    && !(lib.hasSuffix "/.." p)
    && p != ".."
    && !(lib.any (ch: lib.hasInfix ch p) [
      " "
      "\t"
      "\n"
      "\r"
      "\\"
    ]);

  execArgs =
    [
      "${lib.getExe cfg.package}"
      "sshd"
      "--bind"
      cfg.bindAddress
      "--port"
      (toString cfg.port)
      "--host-key"
      cfg.hostKeyFile
      "--authorized-keys"
      cfg.authorizedKeysFile
      "--sftp-root"
      cfg.sftpRoot
    ]
    ++ lib.optional cfg.allowSftpWrite "--allow-sftp-write"
    ++ lib.optional (!cfg.requirePqKex) "--allow-classical-kex";
in
{
  options.elysian.sshd = {
    enable = lib.mkEnableOption "hardened pure-Rust Elysian-Realm SSH + sandboxed SFTP daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.elysian-realm;
      defaultText = lib.literalExpression "pkgs.elysian-realm";
      description = "Package providing the `elysian-realm` binary.";
    };

    bindAddress = lib.mkOption {
      type = lib.types.str;
      default = "::";
      description = "IP address to bind the SSH listener on.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 42069;
      description = "TCP listening port for the hardened SSH daemon (Cyrene default: 42069).";
    };

    hostKeyFile = lib.mkOption {
      type = lib.types.str;
      description = "Absolute path to the Ed25519 SSH host private key (supplied out-of-band, never in the Nix store).";
    };

    authorizedKeysFile = lib.mkOption {
      type = lib.types.str;
      description = "Absolute path to the OpenSSH authorized_keys file (validated fail-closed at startup).";
    };

    sftpRoot = lib.mkOption {
      type = lib.types.str;
      description = "Absolute path to the sandboxed directory served by the SFTP subsystem.";
    };

    allowSftpWrite = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Allow SFTP writes inside sftpRoot (defaults to false / read-only).";
    };

    requirePqKex = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require post-quantum hybrid KEX (mlkem768x25519-sha256) and reject classical fallbacks.";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open the configured SSH port in networking.firewall.allowedTCPPorts.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.port > 0 && cfg.port <= 65535;
        message = "elysian.sshd.port must be in 1..=65535.";
      }
      {
        assertion = isSafeAbsPath cfg.hostKeyFile;
        message = "elysian.sshd.hostKeyFile must be a safe absolute path without traversal or whitespace.";
      }
      {
        assertion = !(lib.hasPrefix "/nix/store/" cfg.hostKeyFile);
        message = "elysian.sshd.hostKeyFile must not live inside the world-readable /nix/store/.";
      }
      {
        assertion = isSafeAbsPath cfg.authorizedKeysFile;
        message = "elysian.sshd.authorizedKeysFile must be a safe absolute path without traversal or whitespace.";
      }
      {
        assertion = isSafeAbsPath cfg.sftpRoot;
        message = "elysian.sshd.sftpRoot must be a safe absolute path without traversal or whitespace.";
      }
    ];

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ cfg.port ];

    systemd.services.elysian-sshd = {
      description = "Elysian-Realm hardened pure-Rust SSH + SFTP daemon";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        ExecStart = lib.escapeShellArgs execArgs;
        Restart = "on-failure";
        RestartSec = "5s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        ReadWritePaths = lib.mkIf cfg.allowSftpWrite [ cfg.sftpRoot ];
        CapabilityBoundingSet = lib.optionals (cfg.port < 1024) [ "CAP_NET_BIND_SERVICE" ];
        AmbientCapabilities = lib.optionals (cfg.port < 1024) [ "CAP_NET_BIND_SERVICE" ];
      };
    };
  };
}
