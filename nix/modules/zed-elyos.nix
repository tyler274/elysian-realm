# Declarative native Zed Editor module for ElyOS (DAB-1060, DAB-1055).
#
# Opt-in (`programs.zedElyos.enable = false` by default) so existing systems
# are unaffected. Generates declarative Zed settings, ElyLD/ElyMalloc build
# profile metadata, and a safe sourceable launcher hook with zero hardcoded
# API keys or secrets.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.zedElyos;

  localKinds = [
    "ollama"
    "candle"
    "vllm"
  ];
  remoteKinds = [
    "openrouter"
    "account_pool"
    "custom_compat"
  ];

  isAbsClean =
    p:
    lib.isString p
    && lib.hasPrefix "/" p
    && !(lib.hasInfix ".." p)
    && builtins.match "[^ \t\r\n]+" p != null;

  isEnvName = n: lib.isString n && builtins.match "[A-Z][A-Z0-9_]{1,63}" n != null;

  isProviderId = n: lib.isString n && builtins.match "[a-z0-9][a-z0-9_-]{0,63}" n != null;

  isLocalEndpoint =
    u:
    lib.hasPrefix "unix:///" u
    || builtins.match "http://(127\\.0\\.0\\.1|localhost|\\[::1])(:[0-9]+)?(/[^?# \t\r\n]*)?" u != null;

  isRemoteEndpoint = u: builtins.match "https://[^/@ \t\r\n?#]+(/[^?# \t\r\n]*)?" u != null;

  # Split across lines so static secret scanners do not match pattern syntax.
  pemBegin = "-----BEGIN ";
  pemPrivEnd = "PRIVATE KEY-----";
  secretLike =
    s:
    lib.isString s
    && (
      builtins.match (".*(^|[^A-Za-z0-9])" + "sk" + "-[A-Za-z0-9_-]{12,}.*") s != null
      || builtins.match (".*" + "gh" + "p_[A-Za-z0-9]{10,}.*") s != null
      || builtins.match (".*" + "github" + "_pat_[A-Za-z0-9_]{10,}.*") s != null
      || builtins.match (".*" + "AK" + "IA[0-9A-Z]{16}.*") s != null
      || builtins.match (".*" + "AI" + "za[0-9A-Za-z_-]{20,}.*") s != null
      || builtins.match (".*" + "xox" + "b-[0-9A-Za-z-]{10,}.*") s != null
      || builtins.match (".*" + pemBegin + "[A-Z0-9 ]*" + pemPrivEnd + ".*") s != null
    );

  providerIds = map (p: p.id) cfg.router.providers;
  uniqueProviderIds = lib.unique providerIds;
  enabledProviders = builtins.filter (p: p.enabled) cfg.router.providers;
  defaultProviderList = builtins.filter (p: p.id == cfg.router.defaultProvider) cfg.router.providers;

  specData = {
    inherit (cfg) configPath;
    build = {
      inherit (cfg.build)
        useElyld
        elyldLdPrefix
        useElymalloc
        elymallocLibPath
        wayland
        vulkan
        vulkanIcdDir
        ;
    };
    acpAgent = {
      inherit (cfg.acpAgent)
        enable
        command
        args
        requireHitlApproval
        killSwitch
        ;
    };
    mcp = {
      inherit (cfg.mcp) enable allowWrite;
      offlineNixosServer = {
        inherit (cfg.mcp.offlineNixosServer) enable command args;
      };
      extraServers = lib.mapAttrs (_name: srv: {
        inherit (srv)
          command
          args
          env
          readOnly
          ;
      }) cfg.mcp.extraServers;
    };
    voiceDictation = {
      inherit (cfg.voiceDictation)
        enable
        backend
        bargeInPreemption
        sampleRate
        pushToTalkKeybind
        pipewireSink
        ;
    };
    router = {
      inherit (cfg.router)
        privacyTier
        defaultProvider
        allowMidThreadHotSwap
        cooldownBaseSecs
        ;
      providers = map (p: {
        inherit (p)
          id
          kind
          endpoint
          enabled
          priority
          credentialEnv
          credentialFile
          zeroRetention
          ;
      }) cfg.router.providers;
    };
    telemetry = {
      inherit (cfg.telemetry) enable;
    };
  };

  specFile = pkgs.writeText "zed-elyos-spec.json" (builtins.toJSON specData);

  generatedBundle =
    pkgs.runCommand "zed-elyos-config-bundle"
      {
        nativeBuildInputs = [ cfg.package ];
      }
      ''
        mkdir -p "$out"
        zed-elyos-config settings --config ${specFile} --output "$out/settings.json"
        zed-elyos-config build-profile --config ${specFile} --output "$out/build-profile.json"
        zed-elyos-config hook --config ${specFile} --output "$out/elyld-elymalloc-hook.sh"
        chmod 0644 "$out/settings.json" "$out/build-profile.json"
        chmod 0755 "$out/elyld-elymalloc-hook.sh"
      '';

  etcRelPath = lib.removePrefix "/etc/" cfg.configPath;
  etcDir = builtins.dirOf etcRelPath;

  extraServerEnvAssertions = lib.flatten (
    lib.mapAttrsToList (
      srvName: srv:
      lib.mapAttrsToList (envName: envVal: {
        assertion = isEnvName envName && !(secretLike envVal);
        message = "programs.zedElyos.mcp.extraServers.${srvName}.env.${envName} must use a valid env name and must not contain hardcoded secrets.";
      }) srv.env
    ) cfg.mcp.extraServers
  );

  providerAssertions = lib.flatten (
    map (p: [
      {
        assertion = isProviderId p.id;
        message = "programs.zedElyos.router.providers: invalid provider id '${p.id}'.";
      }
      {
        assertion = !(lib.hasInfix "@" p.endpoint) && !(lib.hasInfix ".." p.endpoint);
        message = "programs.zedElyos.router.providers (${p.id}): endpoint must not contain embedded credentials ('@') or traversal ('..').";
      }
      {
        assertion =
          (builtins.elem p.kind localKinds && isLocalEndpoint p.endpoint)
          || (builtins.elem p.kind remoteKinds && isRemoteEndpoint p.endpoint);
        message = "programs.zedElyos.router.providers (${p.id}): local kinds require unix:/// or loopback http://; remote kinds require https://.";
      }
      {
        assertion = p.credentialEnv == null || isEnvName p.credentialEnv;
        message = "programs.zedElyos.router.providers (${p.id}): credentialEnv must be an environment variable name, never a key value.";
      }
      {
        assertion = p.credentialFile == null || isAbsClean p.credentialFile;
        message = "programs.zedElyos.router.providers (${p.id}): credentialFile must be null or an absolute clean path.";
      }
      {
        assertion =
          !(p.enabled && cfg.router.privacyTier == "local_only" && builtins.elem p.kind remoteKinds);
        message = "programs.zedElyos.router.providers (${p.id}): enabled remote providers are forbidden under privacyTier 'local_only'.";
      }
      {
        assertion =
          !(
            p.enabled
            && cfg.router.privacyTier == "private_repo"
            && builtins.elem p.kind remoteKinds
            && !p.zeroRetention
          );
        message = "programs.zedElyos.router.providers (${p.id}): enabled remote providers require zeroRetention = true under privacyTier 'private_repo'.";
      }
      {
        assertion =
          !(
            p.enabled && builtins.elem p.kind remoteKinds && p.credentialEnv == null && p.credentialFile == null
          );
        message = "programs.zedElyos.router.providers (${p.id}): enabled remote providers require credentialEnv or credentialFile.";
      }
    ]) cfg.router.providers
  );

  providerSubmodule = lib.types.submodule {
    options = {
      id = lib.mkOption {
        type = lib.types.str;
        description = "Stable lowercase identifier for this hot-swappable provider slot.";
      };

      kind = lib.mkOption {
        type = lib.types.enum (localKinds ++ remoteKinds);
        description = "Provider backend kind matching elysian-llm-router ProviderKind.";
      };

      endpoint = lib.mkOption {
        type = lib.types.str;
        description = "Validated endpoint URI (unix:/// or loopback http:// for local backends; https:// for remote backends).";
      };

      enabled = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether this provider slot is eligible for routing and failover.";
      };

      priority = lib.mkOption {
        type = lib.types.int;
        default = 0;
        description = "Routing priority (lower values are preferred first).";
      };

      credentialEnv = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Opaque environment variable name holding the credential at runtime (never a raw API key).";
      };

      credentialFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional absolute path to a runtime secret file (e.g. sops-nix or agenix path).";
      };

      zeroRetention = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Attest zero-data-retention terms (required for remote providers under privacyTier 'private_repo').";
      };
    };
  };

  mcpServerSubmodule = lib.types.submodule {
    options = {
      command = lib.mkOption {
        type = lib.types.str;
        description = "Executable name or absolute path for the MCP server.";
      };

      args = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Command-line arguments passed to the MCP server.";
      };

      env = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        description = "Non-secret environment variables passed to the MCP server.";
      };

      readOnly = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Restrict this MCP server to read-only operations by default.";
      };
    };
  };
in
{
  options.programs.zedElyos = {
    enable = lib.mkEnableOption "declarative native Zed Editor packaging for ElyOS";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../packages/zed-elyos {
        inherit (cfg) zedPackage;
        inherit (cfg.build)
          useElyld
          useElymalloc
          wayland
          vulkan
          vulkanIcdDir
          ;
      };
      defaultText = lib.literalExpression "pkgs.callPackage ../packages/zed-elyos { ... }";
      description = "zed-elyos config generator, profile hook, and launcher package.";
    };

    zedPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional native Zed Editor package (e.g. pkgs.zed-editor or an ElyLD/ElyMalloc-built derivation).";
    };

    configPath = lib.mkOption {
      type = lib.types.str;
      default = "/etc/zed-elyos/settings.json";
      description = "Declarative /etc path where the generated Zed settings.json is installed.";
    };

    build = {
      useElyld = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable ElyLD linker flags in the generated build profile and hook.";
      };

      elyldLdPrefix = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional absolute path to the elyld-ld derivation prefix.";
      };

      useElymalloc = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable ElyMalloc allocator flags in the generated build profile and hook.";
      };

      elymallocLibPath = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional absolute path to libmimalloc.so scoped solely to the zed-elyos launcher hook.";
      };

      wayland = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable native Wayland session environment flags for Zed.";
      };

      vulkan = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable Vulkan GPU backend flags (no emulated GPU fallback).";
      };

      vulkanIcdDir = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional absolute directory containing Vulkan ICD manifests exposed via ELYSIAN_VULKAN_ICD_DIR.";
      };
    };

    acpAgent = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Pre-wire elysian-acp-agent in Zed agent_servers.";
      };

      command = lib.mkOption {
        type = lib.types.str;
        default = "elysian-acp-agent";
        description = "Executable name or absolute path for elysian-acp-agent.";
      };

      args = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "--stdio" ];
        description = "Arguments passed to elysian-acp-agent.";
      };

      requireHitlApproval = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require single-use human-in-the-loop diff approval tokens before mutating actions.";
      };

      killSwitch = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Keep the permanent session kill-switch enabled.";
      };
    };

    mcp = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Pre-wire MCP context servers in Zed context_servers.";
      };

      allowWrite = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Global gate allowing write-capable extra MCP servers; read-only by default.";
      };

      offlineNixosServer = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Enable the pure-Rust read-only elysian-mcp-nixos-offline option query server.";
        };

        command = lib.mkOption {
          type = lib.types.str;
          default = "elysian-mcp-nixos-offline";
          description = "Executable name or absolute path for elysian-mcp-nixos-offline.";
        };

        args = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ "--stdio" ];
          description = "Arguments passed to elysian-mcp-nixos-offline.";
        };
      };

      extraServers = lib.mkOption {
        type = lib.types.attrsOf mcpServerSubmodule;
        default = { };
        description = "Additional declaratively wired MCP servers (no hardcoded secrets permitted).";
      };
    };

    voiceDictation = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable opt-in local voice dictation with full-duplex barge-in preemption.";
      };

      backend = lib.mkOption {
        type = lib.types.enum [
          "local-whisper-vulkan"
          "local-cpu"
          "disabled"
        ];
        default = "local-whisper-vulkan";
        description = "Local voice dictation backend.";
      };

      bargeInPreemption = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Allow voice barge-in to preempt active ACP turns via kill-switch fencing.";
      };

      sampleRate = lib.mkOption {
        type = lib.types.enum [
          16000
          22050
          24000
          48000
        ];
        default = 16000;
        description = "Audio capture sample rate in Hz.";
      };

      pushToTalkKeybind = lib.mkOption {
        type = lib.types.str;
        default = "ctrl-alt-v";
        description = "Push-to-talk keybinding for voice dictation.";
      };

      pipewireSink = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional PipeWire sink identifier for voice feedback.";
      };
    };

    router = {
      privacyTier = lib.mkOption {
        type = lib.types.enum [
          "local_only"
          "private_repo"
          "credential_scoped"
        ];
        default = "local_only";
        description = "Fail-closed egress firewall tier matching elysian-llm-router PrivacyTier.";
      };

      defaultProvider = lib.mkOption {
        type = lib.types.str;
        default = "ollama-local";
        description = "Identifier of the initially active provider slot.";
      };

      allowMidThreadHotSwap = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Allow tear-free mid-thread switching across configured provider slots.";
      };

      cooldownBaseSecs = lib.mkOption {
        type = lib.types.int;
        default = 15;
        description = "Base cooldown backoff in seconds after HTTP 429/quota exhaustion (1 to 3600).";
      };

      providers = lib.mkOption {
        type = lib.types.listOf providerSubmodule;
        default = [
          {
            id = "ollama-local";
            kind = "ollama";
            endpoint = "http://127.0.0.1:11434";
            enabled = true;
            priority = 0;
            credentialEnv = null;
            credentialFile = null;
            zeroRetention = true;
          }
        ];
        description = "Hot-swappable LLM provider slots (opaque credential references only; zero hardcoded keys).";
      };
    };

    telemetry = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable Zed diagnostics and metrics telemetry (disabled by default for privacy).";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isAbsClean cfg.configPath && lib.hasPrefix "/etc/" cfg.configPath;
        message = "programs.zedElyos.configPath must be a clean absolute path under /etc/.";
      }
      {
        assertion = cfg.build.elyldLdPrefix == null || isAbsClean cfg.build.elyldLdPrefix;
        message = "programs.zedElyos.build.elyldLdPrefix must be null or a clean absolute path.";
      }
      {
        assertion = cfg.build.elymallocLibPath == null || isAbsClean cfg.build.elymallocLibPath;
        message = "programs.zedElyos.build.elymallocLibPath must be null or a clean absolute path.";
      }
      {
        assertion = cfg.build.vulkanIcdDir == null || isAbsClean cfg.build.vulkanIcdDir;
        message = "programs.zedElyos.build.vulkanIcdDir must be null or a clean absolute path.";
      }
      {
        assertion = !cfg.acpAgent.enable || cfg.acpAgent.requireHitlApproval;
        message = "programs.zedElyos.acpAgent.requireHitlApproval must remain true when acpAgent is enabled.";
      }
      {
        assertion = !cfg.acpAgent.enable || cfg.acpAgent.killSwitch;
        message = "programs.zedElyos.acpAgent.killSwitch must remain true when acpAgent is enabled.";
      }
      {
        assertion = cfg.router.cooldownBaseSecs >= 1 && cfg.router.cooldownBaseSecs <= 3600;
        message = "programs.zedElyos.router.cooldownBaseSecs must be between 1 and 3600.";
      }
      {
        assertion = builtins.length cfg.router.providers > 0;
        message = "programs.zedElyos.router.providers must contain at least one provider slot.";
      }
      {
        assertion = builtins.length providerIds == builtins.length uniqueProviderIds;
        message = "programs.zedElyos.router.providers ids must be unique.";
      }
      {
        assertion = builtins.length defaultProviderList == 1 && (builtins.head defaultProviderList).enabled;
        message = "programs.zedElyos.router.defaultProvider must match an enabled provider slot.";
      }
      {
        assertion = builtins.length enabledProviders > 0;
        message = "programs.zedElyos.router.providers must have at least one enabled provider.";
      }
    ]
    ++ providerAssertions
    ++ extraServerEnvAssertions;

    environment.etc = {
      "${etcRelPath}".source = "${generatedBundle}/settings.json";
      "${etcDir}/build-profile.json".source = "${generatedBundle}/build-profile.json";
      "${etcDir}/elyld-elymalloc-hook.sh".source = "${generatedBundle}/elyld-elymalloc-hook.sh";
    };

    environment.variables = {
      ELYSIAN_ZED_CONFIG = cfg.configPath;
      ELYSIAN_ZED_BUILD_PROFILE = "/etc/${etcDir}/build-profile.json";
      ELYSIAN_ZED_HOOK = "/etc/${etcDir}/elyld-elymalloc-hook.sh";
      ELYSIAN_ZED_USE_ELYLD = if cfg.build.useElyld then "1" else "0";
      ELYSIAN_ZED_USE_ELYMALLOC = if cfg.build.useElymalloc then "1" else "0";
      ELYSIAN_ZED_PRIVACY_TIER = cfg.router.privacyTier;
    }
    // lib.optionalAttrs cfg.build.wayland {
      NIXOS_OZONE_WL = "1";
    }
    // lib.optionalAttrs cfg.build.vulkan {
      WGPU_BACKEND = "vulkan";
      ZED_ALLOW_EMULATED_GPU = "0";
    }
    // lib.optionalAttrs (cfg.build.vulkan && cfg.build.vulkanIcdDir != null) {
      ELYSIAN_VULKAN_ICD_DIR = cfg.build.vulkanIcdDir;
    };

    environment.systemPackages = [
      cfg.package
    ]
    ++ lib.optional (cfg.zedPackage != null) cfg.zedPackage;
  };
}
