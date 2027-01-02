# Opt-in declarative zero-IFD NixOS module wiring Elysia's clean-room
# PipeWire/WirePlumber drop-in daemon stack (DAB-1841, Milestone M42.1;
# hardened for M54.4/DAB-3659).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  pkgs ? null,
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
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && low != "/var/tmp"
    && !(lib.hasPrefix "/var/tmp/" low)
    && low != "/home"
    && !(lib.hasPrefix "/home/" low)
    && low != "/root"
    && !(lib.hasPrefix "/root/" low)
    && low != "/nix/store"
    && !(lib.hasPrefix "/nix/store/" low)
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
  pulseRuntimeDir = "${cfg.runtimeDir}/pulse";
  pulseSocketPath = "${pulseRuntimeDir}/${cfg.pulseSocketName}";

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

  pulseBin =
    if cfg.pulsePackage != null then
      "${cfg.pulsePackage}/bin/elysian-pipewire-pulse"
    else
      "/run/current-system/sw/bin/elysian-pipewire-pulse";
  pulseExecArgs = [
    pulseBin
    "--runtime-dir"
    pulseRuntimeDir
    "--socket-name"
    cfg.pulseSocketName
  ];

  runtimeDirUnitName =
    if lib.hasPrefix "/run/" cfg.runtimeDir && !(lib.hasInfix ".." cfg.runtimeDir) then
      lib.removePrefix "/run/" cfg.runtimeDir
    else
      null;

  cliToolNames = [
    "pw-cli"
    "pw-dump"
    "pw-top"
    "pw-link"
    "pw-cat"
    "wpctl"
  ];

  cliSymlinksPkg =
    if pkgs != null && cfg.cliPackage != null then
      pkgs.runCommand "elysian-pw-cli-symlinks" { } ''
        mkdir -p "$out/bin"
        ${lib.concatMapStringsSep "\n" (
          tool: ''ln -s "${cfg.cliPackage}/bin/elysian-pw-cli" "$out/bin/${tool}"''
        ) cliToolNames}
      ''
    else
      null;

  libOverlayPkg =
    if pkgs != null && cfg.libPackage != null then
      pkgs.runCommand "elysian-pipewire-lib-overlay" { } ''
        mkdir -p "$out/lib"
        for soname in libpipewire-0.3.so.0 libjack.so.0; do
          if [ -e "${cfg.libPackage}/lib/$soname" ]; then
            ln -s "${cfg.libPackage}/lib/$soname" "$out/lib/$soname"
          fi
        done
      ''
    else
      null;

  alsaConfText = ''
    # Declarative ALSA routing for Elysia clean-room PipeWire stack.
    pcm.!default {
      type pulse
      fallback "sysdefault"
      hint {
        show on
        description "Elysia PipeWire Audio Server"
      }
    }

    ctl.!default {
      type pulse
      fallback "sysdefault"
    }
  '';
in
{
  options.elysian.pipewireLive = {
    enable = lib.mkEnableOption "clean-room Elysia live PipeWire/WirePlumber daemon stack";

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-pipewire-daemon.";
    };

    pulsePackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-pipewire-pulse.";
    };

    cliPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-pw-cli for CLI compatibility symlinks.";
    };

    libPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing libpipewire-0.3.so.0 and libjack.so.0 shared library overlays.";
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

    pulseSocketName = lib.mkOption {
      type = lib.types.str;
      default = "native";
      description = "Unix domain socket basename served inside runtimeDir/pulse when enablePulseCompat is true.";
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

    enablePulseCompat = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the opt-in elysian-pipewire-pulse compatibility daemon service.";
    };

    enableAlsaPlugin = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Install declarative /etc/asound.conf routing ALSA default PCM/CTL through the compatibility layer.";
    };

    enableCliSymlinks = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Expose pw-cli, pw-dump, pw-top, pw-link, pw-cat, and wpctl symlinks to cliPackage.";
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
        assertion = !cfg.enablePulseCompat || isSafeSocketName cfg.pulseSocketName;
        message = "elysian.pipewireLive.pulseSocketName must be a safe basename matching [A-Za-z0-9._-]+ (1..=64 bytes, no leading dot/dash).";
      }
      {
        assertion = !cfg.enablePulseCompat || builtins.stringLength pulseSocketPath <= 107;
        message = "elysian.pipewireLive pulse socket path (${pulseSocketPath}) exceeds Linux sun_path limit of 107 bytes.";
      }
      {
        assertion = cfg.ringCapacityFrames >= cfg.quantumFrames * 2;
        message = "elysian.pipewireLive.ringCapacityFrames must be at least double quantumFrames.";
      }
      {
        assertion = !cfg.enableCliSymlinks || cfg.cliPackage != null;
        message = "elysian.pipewireLive.enableCliSymlinks requires elysian.pipewireLive.cliPackage to be set.";
      }
    ];

    users.groups.elysian-pipewire = { };

    users.users.elysian-pipewire = {
      isSystemUser = true;
      group = "elysian-pipewire";
      extraGroups = [ "audio" ];
      description = "Elysia clean-room PipeWire daemon service user";
    };

    systemd.tmpfiles.rules = [
      "d ${cfg.runtimeDir} 0750 elysian-pipewire audio -"
    ]
    ++ lib.optional cfg.enablePulseCompat "d ${pulseRuntimeDir} 0750 elysian-pipewire audio -";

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
        User = "elysian-pipewire";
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

    systemd.services.elysian-pipewire-pulse = lib.mkIf cfg.enablePulseCompat {
      description = "Elysia clean-room PulseAudio compatibility daemon for PipeWire";
      after = [
        "elysian-pipewire.service"
        "systemd-tmpfiles-setup.service"
      ];
      requires = [ "elysian-pipewire.service" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        ExecStart = lib.escapeShellArgs pulseExecArgs;
        Restart = "on-failure";
        RestartSec = "2s";
        User = "elysian-pipewire";
        Group = "audio";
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
        ReadWritePaths = [
          cfg.runtimeDir
          pulseRuntimeDir
        ];
      };
    };

    environment.etc = lib.mkIf cfg.enableAlsaPlugin {
      "asound.conf".text = alsaConfText;
    };

    environment.systemPackages =
      lib.optional (cfg.enableCliSymlinks && cliSymlinksPkg != null) cliSymlinksPkg
      ++ lib.optional (cfg.libPackage != null) (
        if libOverlayPkg != null then libOverlayPkg else cfg.libPackage
      );

    environment.variables = {
      PIPEWIRE_RUNTIME_DIR = cfg.runtimeDir;
      PIPEWIRE_LATENCY = "${toString cfg.quantumFrames}/${toString cfg.sampleRateHz}";
      ELYSIAN_PW_RUNTIME_DIR = cfg.runtimeDir;
      ELYSIAN_PW_SOCKET_NAME = cfg.socketName;
      ELYSIAN_PW_SOCKET_PATH = socketPath;
      ELYSIAN_PW_SAMPLE_RATE_HZ = toString cfg.sampleRateHz;
      ELYSIAN_PW_QUANTUM_FRAMES = toString cfg.quantumFrames;
      ELYSIAN_PW_RING_CAPACITY_FRAMES = toString cfg.ringCapacityFrames;
      ELYSIAN_PW_MAX_CLIENTS = toString cfg.maxClients;
      ELYSIAN_PW_JACK_COMPAT = if cfg.enableJackCompat then "1" else "0";
      ELYSIAN_PW_PULSE_COMPAT = if cfg.enablePulseCompat then "1" else "0";
      ELYSIAN_PW_ALSA_PLUGIN = if cfg.enableAlsaPlugin then "1" else "0";
      ELYSIAN_PW_CLI_SYMLINKS = if cfg.enableCliSymlinks then "1" else "0";
      ELYSIAN_PW_ZERO_COPY_RING = if cfg.enableZeroCopyRing then "1" else "0";
      ELYSIAN_PW_DMABUF_VIDEO = if cfg.enableDmaBufVideo then "1" else "0";
      ELYSIAN_PW_SCREENCAST_PORTAL = if cfg.enableScreenCastPortal then "1" else "0";
      ELYSIAN_PW_MIDI2_UMP = if cfg.enableMidi2Ump then "1" else "0";
      ELYSIAN_PW_BT_AUDIO = if cfg.enableBluetoothAudio then "1" else "0";
    }
    // lib.optionalAttrs cfg.enablePulseCompat {
      PULSE_SERVER = "unix:${pulseSocketPath}";
    }
    // lib.optionalAttrs (cfg.libPackage != null) {
      ELYSIAN_PW_LIB_DIR = "${cfg.libPackage}/lib";
    };
  };
}
