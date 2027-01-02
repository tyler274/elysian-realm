# Opt-in declarative zero-IFD NixOS module providing Elysia's clean-room
# systemd/udev drop-in replacement overlay and daemon suite (DAB-2006, DAB-3463,
# DAB-3464, DAB-3662, Milestones M47.6 / M55.5).
# Defaults to `enable = false` so importing this module on L0 Cyrene is a no-op.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.systemd;

  soNames = [
    "libsystemd.so.0"
    "libudev.so.1"
    "libnss_systemd.so.2"
    "pam_systemd.so"
  ];

  cliSymlinkNames = [
    "systemctl"
    "journalctl"
    "systemd-run"
    "udevadm"
    "loginctl"
    "hostnamectl"
    "timedatectl"
    "resolvectl"
    "systemd-tmpfiles"
    "systemd-sysusers"
    "systemd-analyze"
    "systemd-notify"
  ];

  sysdaemonSymlinkNames = [
    "systemd-tmpfiles"
    "systemd-sysusers"
    "elysian-hostnamed"
    "elysian-timedated"
    "elysian-resolved"
  ];

  isSafeServiceName =
    name:
    let
      len = builtins.stringLength name;
    in
    len >= 1
    && len <= 64
    && !(lib.hasPrefix "." name)
    && !(lib.hasPrefix "-" name)
    && builtins.match "[A-Za-z0-9._-]+" name != null;

  # Strict path guard for mutable runtime directories, storage directories,
  # and Unix domain sockets. Denies immutable /nix/store and sensitive prefixes.
  isSafeAbsPath =
    p:
    let
      low = lib.toLower p;
    in
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && builtins.match "/[A-Za-z0-9_./-]+" p != null
    && low != "/dev"
    && !(lib.hasPrefix "/dev/" low)
    && low != "/etc"
    && !(lib.hasPrefix "/etc/" low)
    && low != "/boot"
    && !(lib.hasPrefix "/boot/" low)
    && low != "/proc"
    && !(lib.hasPrefix "/proc/" low)
    && low != "/sys"
    && !(lib.hasPrefix "/sys/" low)
    && low != "/rpool"
    && !(lib.hasPrefix "/rpool/" low)
    && !(lib.hasPrefix "/var/lib/sbctl" low)
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && low != "/var/tmp"
    && !(lib.hasPrefix "/var/tmp/" low)
    && low != "/home"
    && !(lib.hasPrefix "/home/" low)
    && low != "/root"
    && !(lib.hasPrefix "/root/" low)
    && low != "/nix/store"
    && !(lib.hasPrefix "/nix/store/" low);

  # Path guard for read-only configuration/unit/rules inputs (allows /etc and
  # /nix/store while denying traversal and user-writable or sensitive paths).
  isSafeReadOnlyAbsPath =
    p:
    let
      low = lib.toLower p;
    in
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && builtins.match "/[A-Za-z0-9_./+-]+" p != null
    && low != "/dev"
    && !(lib.hasPrefix "/dev/" low)
    && low != "/boot"
    && !(lib.hasPrefix "/boot/" low)
    && low != "/proc"
    && !(lib.hasPrefix "/proc/" low)
    && low != "/sys"
    && !(lib.hasPrefix "/sys/" low)
    && low != "/rpool"
    && !(lib.hasPrefix "/rpool/" low)
    && !(lib.hasPrefix "/var/lib/sbctl" low)
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && low != "/var/tmp"
    && !(lib.hasPrefix "/var/tmp/" low)
    && low != "/home"
    && !(lib.hasPrefix "/home/" low)
    && low != "/root"
    && !(lib.hasPrefix "/root/" low);

  unixSockets = [
    {
      name = "controlSocket";
      path = cfg.controlSocket;
    }
    {
      name = "notifySocket";
      path = cfg.notifySocket;
    }
    {
      name = "journalSocket";
      path = cfg.journalSocket;
    }
    {
      name = "journalQuerySocket";
      path = cfg.journalQuerySocket;
    }
    {
      name = "syslogSocket";
      path = cfg.syslogSocket;
    }
    {
      name = "logindSocket";
      path = cfg.logindSocket;
    }
    {
      name = "udevdControlSocket";
      path = cfg.udevdControlSocket;
    }
    {
      name = "udevdMonitorSocket";
      path = cfg.udevdMonitorSocket;
    }
    {
      name = "hostnamedSocket";
      path = cfg.hostnamedSocket;
    }
    {
      name = "timedatedSocket";
      path = cfg.timedatedSocket;
    }
    {
      name = "resolvedSocket";
      path = cfg.resolvedSocket;
    }
  ];

  mutableDirs = [
    {
      name = "libDir";
      path = cfg.libDir;
    }
    {
      name = "runtimeDir";
      path = cfg.runtimeDir;
    }
    {
      name = "journalStorageDir";
      path = cfg.journalStorageDir;
    }
    {
      name = "logindRuntimeBase";
      path = cfg.logindRuntimeBase;
    }
  ];

  anyDaemonEnabled =
    cfg.enablePid1Overlay
    || cfg.enableJournald
    || cfg.enableLogind
    || cfg.enableUdevd
    || cfg.enableSysdaemons;

  libDirDerivation = pkgs.runCommandLocal "elysian-systemd-lib" { } ''
    mkdir -p "$out/lib"
    ${lib.optionalString (cfg.libPackage != null) ''
      for so in ${lib.concatStringsSep " " soNames}; do
        if [ -e "${cfg.libPackage}/lib/$so" ]; then
          ln -s "${cfg.libPackage}/lib/$so" "$out/lib/$so"
        fi
      done
    ''}
  '';

  cliSymlinksDerivation = pkgs.runCommandLocal "elysian-systemd-cli-links" { } ''
    mkdir -p "$out/bin"
    ${lib.optionalString (cfg.cliPackage != null) ''
      target="${cfg.cliPackage}/bin/elysian-systemd-cli"
      for tool in ${lib.concatStringsSep " " cliSymlinkNames}; do
        ln -s "$target" "$out/bin/$tool"
      done
    ''}
  '';

  sysdaemonsLinksDerivation = pkgs.runCommandLocal "elysian-sysdaemons-links" { } ''
    mkdir -p "$out/bin"
    ${lib.optionalString (cfg.sysdaemonsPackage != null) ''
      target="${cfg.sysdaemonsPackage}/bin/elysian-sysdaemons"
      for tool in ${lib.concatStringsSep " " sysdaemonSymlinkNames}; do
        ln -s "$target" "$out/bin/$tool"
      done
    ''}
  '';

  pamDropins = lib.listToAttrs (
    map (svc: {
      name = "pam.d/elysian-${svc}";
      value = {
        mode = "0644";
        text = ''
          # Generated by elysian-systemd.nix (DAB-3463) for ${svc}.
          session optional ${cfg.libDir}/pam_systemd.so
        '';
      };
    }) cfg.pamServices
  );

  commonHardening = {
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectControlGroups = true;
    RestrictSUIDSGID = true;
    RestrictNamespaces = true;
    LockPersonality = true;
  };
in
{
  options.elysian.systemd = {
    enable = lib.mkEnableOption "clean-room Elysia systemd/udev drop-in replacement overlay";

    overlayMode = lib.mkOption {
      type = lib.types.enum [
        "ld-library-path"
        "etc-ld-nix-so"
        "package-override"
      ];
      default = "ld-library-path";
      description = "Mechanism used to inject elysian-libsystemd-abi and elysian-libudev-abi.";
    };

    libDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/lib";
      description = "Safe absolute directory containing libsystemd.so.0 and libudev.so.1 overlays.";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd";
      description = "Safe mutable runtime directory for Elysia systemd daemon Unix sockets (never under /nix/store).";
    };

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package override assigned to systemd.package when overlayMode == package-override.";
    };

    libPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing libsystemd.so.0, libudev.so.1, libnss_systemd.so.2, and pam_systemd.so linked into libDir.";
    };

    initPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-init.";
    };

    enablePid1Overlay = lib.mkEnableOption "non-PID-1 elysian-init supervisor service and control/notify socket wiring";

    unitDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional read-only directory containing unit files passed to elysian-init via --unit-dir.";
    };

    controlSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/control.sock";
      description = "Unix domain socket path for elysian-init control IPC (sun_path <= 107 bytes).";
    };

    notifySocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/notify.sock";
      description = "Unix domain datagram socket path for NOTIFY_SOCKET (sun_path <= 107 bytes).";
    };

    journaldPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-journald.";
    };

    enableJournald = lib.mkEnableOption "clean-room elysian-journald daemon service";

    journalSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/systemd/journal/socket";
      description = "Unix datagram socket path for native journal ingest (sun_path <= 107 bytes).";
    };

    journalQuerySocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/systemd/journal/query.sock";
      description = "Unix stream socket path for journalctl queries (sun_path <= 107 bytes).";
    };

    syslogSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/systemd/journal/syslog";
      description = "Unix datagram socket path for RFC-3164 syslog ingest (sun_path <= 107 bytes).";
    };

    journalStorageDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/log/journal";
      description = "Safe mutable storage directory for bounded append-only journal segments (never under /nix/store).";
    };

    logindPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-logind.";
    };

    enableLogind = lib.mkEnableOption "clean-room elysian-logind daemon service";

    logindSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/logind.sock";
      description = "Unix stream socket path for elysian-logind control IPC (sun_path <= 107 bytes).";
    };

    logindRuntimeBase = lib.mkOption {
      type = lib.types.str;
      default = "/run/user";
      description = "Safe mutable base directory for per-user runtime dirs (never under /nix/store).";
    };

    udevdPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-udevd.";
    };

    enableUdevd = lib.mkEnableOption "clean-room elysian-udevd daemon service";

    udevdControlSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/udev/control";
      description = "Unix socket path for elysian-udevd control IPC (sun_path <= 107 bytes).";
    };

    udevdMonitorSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/udev-monitor.sock";
      description = "Unix socket path for elysian-udevd monitor fan-out (sun_path <= 107 bytes).";
    };

    udevdRulesDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional read-only directory of declarative udev .rules files.";
    };

    udevdHwdb = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional read-only HWDB file path passed to elysian-udevd via --hwdb.";
    };

    udevdDevRoot = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional --dev-root override for elysian-udevd (null uses default /dev).";
    };

    udevdSysRoot = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional --sys-root override for elysian-udevd (null uses default /sys).";
    };

    sysdaemonsPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing multicall bin/elysian-sysdaemons.";
    };

    enableSysdaemons = lib.mkEnableOption "clean-room elysian-sysdaemons multicall services (hostnamed, timedated, resolved)";

    hostnamedSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/hostnamed.sock";
      description = "Unix socket path for elysian-hostnamed IPC (sun_path <= 107 bytes).";
    };

    timedatedSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/timedated.sock";
      description = "Unix socket path for elysian-timedated IPC (sun_path <= 107 bytes).";
    };

    resolvedSocket = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-systemd/resolved.sock";
      description = "Unix socket path for elysian-resolved IPC (sun_path <= 107 bytes).";
    };

    cliPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing multicall bin/elysian-systemd-cli.";
    };

    enableCliSymlinks = lib.mkEnableOption "high-priority multicall symlinks for systemctl, journalctl, loginctl, and related tools";

    enableNsswitch = lib.mkEnableOption "wiring systemd into /etc/nsswitch.conf passwd and group databases";

    usePam = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable OpenSSH UsePAM = true integration and /etc/pam.d/elysian-* drop-ins for L1 testing with elysian-systemd-nss-pam.";
    };

    pamServices = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "login"
        "sshd"
        "systemd-user"
      ];
      description = "Service names receiving /etc/pam.d/elysian-<svc> session drop-ins when usePam is enabled.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      (map (d: {
        assertion = isSafeAbsPath d.path;
        message = "elysian.systemd.${d.name} (${d.path}) must be a safe mutable absolute path (never under /nix/store or sensitive prefixes).";
      }) mutableDirs)
      ++ lib.concatMap (s: [
        {
          assertion = isSafeAbsPath s.path;
          message = "elysian.systemd.${s.name} (${s.path}) must be a safe absolute socket path (never under /nix/store or sensitive prefixes).";
        }
        {
          assertion = builtins.stringLength s.path <= 107;
          message = "elysian.systemd.${s.name} (${s.path}) exceeds Linux sun_path limit of 107 bytes.";
        }
      ]) unixSockets
      ++ [
        {
          assertion = cfg.overlayMode != "package-override" || cfg.package != null;
          message = "elysian.systemd.package must be set when overlayMode is package-override.";
        }
        {
          assertion = lib.all isSafeServiceName cfg.pamServices;
          message = "elysian.systemd.pamServices entries must match [A-Za-z0-9._-]+ (1..=64 bytes, no leading dot/dash).";
        }
        {
          assertion = !cfg.enablePid1Overlay || cfg.initPackage != null;
          message = "elysian.systemd.initPackage must be set when enablePid1Overlay is true.";
        }
        {
          assertion = !cfg.enableJournald || cfg.journaldPackage != null;
          message = "elysian.systemd.journaldPackage must be set when enableJournald is true.";
        }
        {
          assertion = !cfg.enableLogind || cfg.logindPackage != null;
          message = "elysian.systemd.logindPackage must be set when enableLogind is true.";
        }
        {
          assertion = !cfg.enableUdevd || cfg.udevdPackage != null;
          message = "elysian.systemd.udevdPackage must be set when enableUdevd is true.";
        }
        {
          assertion = !cfg.enableSysdaemons || cfg.sysdaemonsPackage != null;
          message = "elysian.systemd.sysdaemonsPackage must be set when enableSysdaemons is true.";
        }
        {
          assertion = !cfg.enableCliSymlinks || cfg.cliPackage != null;
          message = "elysian.systemd.cliPackage must be set when enableCliSymlinks is true.";
        }
        {
          assertion = cfg.unitDir == null || isSafeReadOnlyAbsPath cfg.unitDir;
          message = "elysian.systemd.unitDir must be a safe read-only absolute path.";
        }
        {
          assertion = cfg.udevdRulesDir == null || isSafeReadOnlyAbsPath cfg.udevdRulesDir;
          message = "elysian.systemd.udevdRulesDir must be a safe read-only absolute path.";
        }
        {
          assertion = cfg.udevdHwdb == null || isSafeReadOnlyAbsPath cfg.udevdHwdb;
          message = "elysian.systemd.udevdHwdb must be a safe read-only absolute path.";
        }
        {
          assertion = cfg.udevdDevRoot == null || cfg.udevdDevRoot == "/dev" || isSafeAbsPath cfg.udevdDevRoot;
          message = "elysian.systemd.udevdDevRoot must be /dev or a safe mutable absolute path.";
        }
        {
          assertion = cfg.udevdSysRoot == null || cfg.udevdSysRoot == "/sys" || isSafeAbsPath cfg.udevdSysRoot;
          message = "elysian.systemd.udevdSysRoot must be /sys or a safe absolute path.";
        }
      ];

    systemd.tmpfiles.rules = [
      "d ${cfg.libDir} 0755 root root -"
    ]
    ++ lib.optional anyDaemonEnabled "d ${cfg.runtimeDir} 0750 root root -"
    ++ lib.optional cfg.enableJournald "d ${cfg.journalStorageDir} 0750 root root -"
    ++ lib.optional cfg.enableLogind "d ${cfg.logindRuntimeBase} 0755 root root -"
    ++ lib.optionals (cfg.libPackage != null) (
      map (so: "L+ ${cfg.libDir}/${so} - - - - ${libDirDerivation}/lib/${so}") soNames
    );

    systemd.services = lib.mkMerge [
      (lib.mkIf (cfg.enablePid1Overlay && cfg.initPackage != null) {
        elysian-init-supervisor = {
          description = "Elysia clean-room init supervisor (non-PID-1 mode)";
          after = [ "systemd-tmpfiles-setup.service" ];
          wantedBy = [ "multi-user.target" ];
          environment.NOTIFY_SOCKET = cfg.notifySocket;
          serviceConfig = commonHardening // {
            ExecStart = lib.escapeShellArgs (
              [
                "${cfg.initPackage}/bin/elysian-init"
                "--run-supervisor"
                "--control-socket"
                cfg.controlSocket
              ]
              ++ lib.optionals (cfg.unitDir != null) [
                "--unit-dir"
                cfg.unitDir
              ]
            );
            Restart = "on-failure";
            RestartSec = "2s";
            ReadWritePaths = lib.unique [
              (builtins.dirOf cfg.controlSocket)
              (builtins.dirOf cfg.notifySocket)
            ];
          };
        };
      })
      (lib.mkIf (cfg.enableJournald && cfg.journaldPackage != null) {
        elysian-journald = {
          description = "Elysia clean-room structured journal daemon";
          after = [ "systemd-tmpfiles-setup.service" ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = commonHardening // {
            ExecStart = lib.escapeShellArgs [
              "${cfg.journaldPackage}/bin/elysian-journald"
              "--journal-socket"
              cfg.journalSocket
              "--syslog-socket"
              cfg.syslogSocket
              "--query-socket"
              cfg.journalQuerySocket
              "--storage-dir"
              cfg.journalStorageDir
            ];
            Restart = "on-failure";
            RestartSec = "2s";
            ReadWritePaths = lib.unique [
              cfg.journalStorageDir
              (builtins.dirOf cfg.journalSocket)
              (builtins.dirOf cfg.journalQuerySocket)
              (builtins.dirOf cfg.syslogSocket)
            ];
          };
        };
      })
      (lib.mkIf (cfg.enableLogind && cfg.logindPackage != null) {
        elysian-logind = {
          description = "Elysia clean-room seat, session, and inhibitor daemon";
          after = [ "systemd-tmpfiles-setup.service" ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = commonHardening // {
            ExecStart = lib.escapeShellArgs [
              "${cfg.logindPackage}/bin/elysian-logind"
              "--socket"
              cfg.logindSocket
              "--runtime-base"
              cfg.logindRuntimeBase
            ];
            Restart = "on-failure";
            RestartSec = "2s";
            ReadWritePaths = lib.unique [
              (builtins.dirOf cfg.logindSocket)
              cfg.logindRuntimeBase
            ];
          };
        };
      })
      (lib.mkIf (cfg.enableUdevd && cfg.udevdPackage != null) {
        elysian-udevd = {
          description = "Elysia clean-room device event and /dev symlink daemon";
          after = [ "systemd-tmpfiles-setup.service" ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            ExecStart = lib.escapeShellArgs (
              [
                "${cfg.udevdPackage}/bin/elysian-udevd"
                "--control-socket"
                cfg.udevdControlSocket
                "--monitor-socket"
                cfg.udevdMonitorSocket
              ]
              ++ lib.optionals (cfg.udevdRulesDir != null) [
                "--rules-dir"
                cfg.udevdRulesDir
              ]
              ++ lib.optionals (cfg.udevdHwdb != null) [
                "--hwdb"
                cfg.udevdHwdb
              ]
              ++ lib.optionals (cfg.udevdDevRoot != null) [
                "--dev-root"
                cfg.udevdDevRoot
              ]
              ++ lib.optionals (cfg.udevdSysRoot != null) [
                "--sys-root"
                cfg.udevdSysRoot
              ]
            );
            Restart = "on-failure";
            RestartSec = "2s";
            NoNewPrivileges = true;
            PrivateTmp = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            RestrictSUIDSGID = true;
            LockPersonality = true;
            ReadWritePaths = lib.unique [
              (builtins.dirOf cfg.udevdControlSocket)
              (builtins.dirOf cfg.udevdMonitorSocket)
              (if cfg.udevdDevRoot != null then cfg.udevdDevRoot else "/dev")
            ];
          };
        };
      })
      (lib.mkIf (cfg.enableSysdaemons && cfg.sysdaemonsPackage != null) {
        elysian-hostnamed = {
          description = "Elysia clean-room hostname daemon";
          after = [ "systemd-tmpfiles-setup.service" ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = commonHardening // {
            ExecStart = lib.escapeShellArgs [
              "${sysdaemonsLinksDerivation}/bin/elysian-hostnamed"
              "--socket"
              cfg.hostnamedSocket
            ];
            Restart = "on-failure";
            RestartSec = "2s";
            ReadWritePaths = [ (builtins.dirOf cfg.hostnamedSocket) ];
          };
        };
        elysian-timedated = {
          description = "Elysia clean-room time and timezone daemon";
          after = [ "systemd-tmpfiles-setup.service" ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = commonHardening // {
            ExecStart = lib.escapeShellArgs [
              "${sysdaemonsLinksDerivation}/bin/elysian-timedated"
              "--socket"
              cfg.timedatedSocket
            ];
            Restart = "on-failure";
            RestartSec = "2s";
            ReadWritePaths = [ (builtins.dirOf cfg.timedatedSocket) ];
          };
        };
        elysian-resolved = {
          description = "Elysia clean-room DNS stub resolver daemon";
          after = [
            "systemd-tmpfiles-setup.service"
            "network.target"
          ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = commonHardening // {
            ExecStart = lib.escapeShellArgs [
              "${sysdaemonsLinksDerivation}/bin/elysian-resolved"
              "--socket"
              cfg.resolvedSocket
            ];
            Restart = "on-failure";
            RestartSec = "2s";
            ReadWritePaths = [ (builtins.dirOf cfg.resolvedSocket) ];
          };
        };
      })
    ];

    environment.systemPackages =
      lib.optional (cfg.enablePid1Overlay && cfg.initPackage != null) cfg.initPackage
      ++ lib.optional (cfg.enableJournald && cfg.journaldPackage != null) cfg.journaldPackage
      ++ lib.optional (cfg.enableLogind && cfg.logindPackage != null) cfg.logindPackage
      ++ lib.optional (cfg.enableUdevd && cfg.udevdPackage != null) cfg.udevdPackage
      ++ lib.optionals (cfg.enableSysdaemons && cfg.sysdaemonsPackage != null) [
        cfg.sysdaemonsPackage
        (lib.hiPrio sysdaemonsLinksDerivation)
      ]
      ++ lib.optionals (cfg.enableCliSymlinks && cfg.cliPackage != null) [
        cfg.cliPackage
        (lib.hiPrio cliSymlinksDerivation)
      ];

    environment.etc = lib.mkIf cfg.usePam pamDropins;

    system.nssDatabases = lib.mkIf cfg.enableNsswitch {
      passwd = lib.mkAfter [ "systemd" ];
      group = lib.mkAfter [ "systemd" ];
    };

    environment.variables = lib.mkMerge [
      {
        ELYSIAN_SYSTEMD_OVERLAY_MODE = cfg.overlayMode;
        ELYSIAN_SYSTEMD_LIB_DIR = cfg.libDir;
        ELYSIAN_SYSTEMD_LIB_DRV = "${libDirDerivation}";
      }
      (lib.mkIf (cfg.overlayMode == "ld-library-path") {
        LD_LIBRARY_PATH = cfg.libDir;
      })
      (lib.mkIf (cfg.overlayMode == "etc-ld-nix-so") {
        ELYSIAN_LD_NIX_SO_OVERRIDE = "1";
      })
      (lib.mkIf (cfg.enablePid1Overlay && cfg.initPackage != null) {
        ELYSIAN_SYSTEMD_INIT_BIN = "${cfg.initPackage}/bin/elysian-init";
        ELYSIAN_SYSTEMD_CONTROL_SOCKET = cfg.controlSocket;
        ELYSIAN_SYSTEMD_NOTIFY_SOCKET = cfg.notifySocket;
      })
      (lib.mkIf cfg.enableJournald {
        ELYSIAN_JOURNAL_SOCKET = cfg.journalSocket;
        ELYSIAN_JOURNAL_QUERY_SOCKET = cfg.journalQuerySocket;
        ELYSIAN_SYSLOG_SOCKET = cfg.syslogSocket;
        ELYSIAN_JOURNAL_STORAGE_DIR = cfg.journalStorageDir;
      })
      (lib.mkIf cfg.enableLogind {
        ELYSIAN_LOGIND_SOCKET = cfg.logindSocket;
        ELYSIAN_LOGIND_RUNTIME_BASE = cfg.logindRuntimeBase;
      })
      (lib.mkIf cfg.enableUdevd {
        ELYSIAN_UDEVD_CONTROL_SOCKET = cfg.udevdControlSocket;
        ELYSIAN_UDEVD_MONITOR_SOCKET = cfg.udevdMonitorSocket;
      })
      (lib.mkIf cfg.enableSysdaemons {
        ELYSIAN_HOSTNAMED_SOCKET = cfg.hostnamedSocket;
        ELYSIAN_TIMEDATED_SOCKET = cfg.timedatedSocket;
        ELYSIAN_RESOLVED_SOCKET = cfg.resolvedSocket;
      })
    ];

    systemd.package = lib.mkIf (cfg.overlayMode == "package-override" && cfg.package != null) (
      lib.mkForce cfg.package
    );

    services.openssh.settings.UsePAM = lib.mkIf cfg.usePam true;
  };
}
