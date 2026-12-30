# Opt-in declarative zero-IFD NixOS module wiring Elysia's clean-room
# PipeWire/WirePlumber drop-in daemon stack (DAB-1841, Milestone M42.1).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.pipewireLive;

  isSafeAbsPath =
    p:
    let
      low = lib.toLower p;
    in
    p != "/"
    && lib.hasPrefix "/" p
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
    && !(lib.hasSuffix "/" p)
    && !(lib.hasPrefix "/var/lib/sbctl" low);

  isSafeSocketName =
    name:
    let
      len = builtins.stringLength name;
    in
    len >= 1
    && len <= 64
    && !(lib.hasPrefix "." name)
    && !(lib.hasPrefix "-" name)
    && builtins.match "[A-Za-z0-9._-]+" name != null;

  socketPath = "${cfg.runtimeDir}/${cfg.socketName}";
  daemonBin =
    if cfg.package != null then
      "${cfg.package}/bin/elysian-pipewire-daemon"
    else
      "/run/current-system/sw/bin/elysian-pipewire-daemon";
  daemonExecArgs = [
    daemonBin
    "--runtime-dir"
    cfg.runtimeDir
    "--socket-name"
    cfg.socketName
    "--sample-rate-hz"
    (toString cfg.sampleRateHz)
    "--quantum-frames"
    (toString cfg.quantumFrames)
    "--ring-capacity-frames"
    (toString cfg.ringCapacityFrames)
    "--max-clients"
    (toString cfg.maxClients)
  ];
  runtimeDirUnitName =
    if lib.hasPrefix "/run/" cfg.runtimeDir && !(lib.hasInfix ".." cfg.runtimeDir) then
      lib.removePrefix "/run/" cfg.runtimeDir
    else
      null;
in
{
  options.elysian.pipewireLive = {
    enable = lib.mkEnableOption "clean-room Elysia live PipeWire/WirePlumber daemon stack";

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-pipewire-daemon.";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-pipewire";
      description = "Absolute non-root directory for PipeWire/Pulse compatibility sockets.";
    };

    socketName = lib.mkOption {
      type = lib.types.str;
      default = "pipewire-0";
      description = "Unix domain socket basename served inside runtimeDir.";
    };

    ringCapacityFrames = lib.mkOption {
      type = lib.types.enum [
        128
        256
        512
        1024
        2048
        4096
      ];
      default = 1024;
      description = "Per-client SPSC audio ring buffer capacity in samples (power of two).";
    };

    maxClients = lib.mkOption {
      type = lib.types.ints.between 1 64;
      default = 32;
      description = "Maximum simultaneous connected PipeWire/JACK clients.";
    };

    enableJackCompat = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable JACK compatibility client routing through the live daemon.";
    };

    enableZeroCopyRing = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable bounded zero-copy ring buffer transport for client streams.";
    };

    sampleRateHz = lib.mkOption {
      type = lib.types.enum [
        48000
        96000
        192000
      ];
      default = 48000;
      description = "Default low-latency graph clock rate in Hz.";
    };

    quantumFrames = lib.mkOption {
      type = lib.types.ints.between 32 64;
      default = 64;
      description = "Strict low-latency scheduling quantum in frames (32..=64).";
    };

    enableDmaBufVideo = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable bounded DMA-BUF video negotiation.";
    };

    enableScreenCastPortal = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable consent-gated XDG Desktop Portal ScreenCast hooks.";
    };

    enableMidi2Ump = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable MIDI 2.0 Universal MIDI Packet (UMP) routing.";
    };

    enableBluetoothAudio = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable Bluetooth A2DP/LE-Audio profile hooks (hardware-blocked in CI).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.runtimeDir;
        message = "elysian.pipewireLive.runtimeDir must be a safe absolute non-root path.";
      }
      {
        assertion = isSafeSocketName cfg.socketName;
        message = "elysian.pipewireLive.socketName must be a safe basename matching [A-Za-z0-9._-]+ (1..=64 bytes, no leading dot/dash).";
      }
      {
        assertion = builtins.stringLength socketPath <= 107;
        message = "elysian.pipewireLive socket path (${socketPath}) exceeds Linux sun_path limit of 107 bytes.";
      }
      {
        assertion = cfg.ringCapacityFrames >= cfg.quantumFrames * 2;
        message = "elysian.pipewireLive.ringCapacityFrames must be at least double quantumFrames.";
      }
    ];

    systemd.tmpfiles.rules = [
      "d ${cfg.runtimeDir} 0750 root audio -"
    ];

    systemd.services.elysian-pipewire = {
      description = "Elysia clean-room PipeWire/WirePlumber live audio daemon";
      after = [
        "systemd-tmpfiles-setup.service"
        "sound.target"
      ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        ExecStart = lib.escapeShellArgs daemonExecArgs;
        Restart = "on-failure";
        RestartSec = "2s";
        Group = "audio";
        RuntimeDirectory = lib.mkIf (runtimeDirUnitName != null) runtimeDirUnitName;
        RuntimeDirectoryMode = "0750";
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
        ReadWritePaths = [ cfg.runtimeDir ];
      };
    };

    environment.variables = {
      ELYSIAN_PW_RUNTIME_DIR = cfg.runtimeDir;
      ELYSIAN_PW_SOCKET_NAME = cfg.socketName;
      ELYSIAN_PW_SOCKET_PATH = socketPath;
      ELYSIAN_PW_SAMPLE_RATE_HZ = toString cfg.sampleRateHz;
      ELYSIAN_PW_QUANTUM_FRAMES = toString cfg.quantumFrames;
      ELYSIAN_PW_RING_CAPACITY_FRAMES = toString cfg.ringCapacityFrames;
      ELYSIAN_PW_MAX_CLIENTS = toString cfg.maxClients;
      ELYSIAN_PW_JACK_COMPAT = if cfg.enableJackCompat then "1" else "0";
      ELYSIAN_PW_ZERO_COPY_RING = if cfg.enableZeroCopyRing then "1" else "0";
      ELYSIAN_PW_DMABUF_VIDEO = if cfg.enableDmaBufVideo then "1" else "0";
      ELYSIAN_PW_SCREENCAST_PORTAL = if cfg.enableScreenCastPortal then "1" else "0";
      ELYSIAN_PW_MIDI2_UMP = if cfg.enableMidi2Ump then "1" else "0";
      ELYSIAN_PW_BT_AUDIO = if cfg.enableBluetoothAudio then "1" else "0";
    };
  };
}
