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
    && !(lib.hasPrefix "/var/lib/sbctl" low);
in
{
  options.elysian.pipewireLive = {
    enable = lib.mkEnableOption "clean-room Elysia live PipeWire/WirePlumber daemon stack";

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-pipewire";
      description = "Absolute non-root directory for PipeWire/Pulse compatibility sockets.";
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
    ];

    environment.variables = {
      ELYSIAN_PW_RUNTIME_DIR = cfg.runtimeDir;
      ELYSIAN_PW_SAMPLE_RATE_HZ = toString cfg.sampleRateHz;
      ELYSIAN_PW_QUANTUM_FRAMES = toString cfg.quantumFrames;
      ELYSIAN_PW_DMABUF_VIDEO = if cfg.enableDmaBufVideo then "1" else "0";
      ELYSIAN_PW_SCREENCAST_PORTAL = if cfg.enableScreenCastPortal then "1" else "0";
      ELYSIAN_PW_MIDI2_UMP = if cfg.enableMidi2Ump then "1" else "0";
      ELYSIAN_PW_BT_AUDIO = if cfg.enableBluetoothAudio then "1" else "0";
    };
  };
}
