# Offline NixOS module evaluation tests for Wave 82A (DAB-1487) consolidated modules.
#
# Evaluate with:
#   nix eval --offline --impure --json --expr 'import ./nix/tests/flake_consolidation_eval.nix { nixpkgs = /path/to/nixpkgs; }'
{ nixpkgs }:

let
  lib = import "${nixpkgs}/lib";
  pkgs = import nixpkgs { system = "x86_64-linux"; };

  stubOptions = {
    options.assertions = lib.mkOption {
      type = lib.types.listOf lib.types.attrs;
      default = [ ];
    };
    options.boot = {
      kernelParams = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
      };
      zfs.package = lib.mkOption {
        type = lib.types.package;
        default = pkgs.hello;
      };
    };
    options.environment = {
      etc = lib.mkOption {
        type = lib.types.attrs;
        default = { };
      };
      systemPackages = lib.mkOption {
        type = lib.types.listOf lib.types.package;
        default = [ ];
      };
      variables = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
      };
    };
    options.networking.hostName = lib.mkOption {
      type = lib.types.str;
      default = "test-host";
    };
    options.nix.settings = lib.mkOption {
      type = lib.types.attrs;
      default = { };
    };
    options.nixpkgs = {
      overlays = lib.mkOption {
        type = lib.types.listOf lib.types.raw;
        default = [ ];
      };
      hostPlatform = lib.mkOption {
        type = lib.types.attrs;
        default = { };
      };
    };
    options.programs.nix-ld.enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
    };
    options.services = {
      brltty.enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
      };
      speechd.enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
      };
      github-runners = lib.mkOption {
        type = lib.types.attrs;
        default = { };
      };
    };
    options.systemd = {
      tmpfiles.rules = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
      };
      services = lib.mkOption {
        type = lib.types.attrs;
        default = { };
      };
    };
    options.users = {
      groups = lib.mkOption {
        type = lib.types.attrs;
        default = { };
      };
      users = lib.mkOption {
        type = lib.types.attrs;
        default = { };
      };
    };
    config._module.args = { inherit pkgs; };
  };

  evalMod =
    modPath: extra:
    lib.evalModules {
      modules = [
        modPath
        stubOptions
        extra
      ];
    };

  failedMessages = cfg: map (a: a.message) (lib.filter (a: !a.assertion) cfg.config.assertions);

  # --- elysian-agent-sandbox ---
  sandboxDefault = evalMod ../modules/elysian-agent-sandbox.nix { };
  sandboxEnabled = evalMod ../modules/elysian-agent-sandbox.nix {
    services.elysianAgentSandbox.enable = true;
  };
  sandboxBadRoot = evalMod ../modules/elysian-agent-sandbox.nix {
    services.elysianAgentSandbox = {
      enable = true;
      root = "/agents/.ZFS/root";
    };
  };
  sandboxBadSpool = evalMod ../modules/elysian-agent-sandbox.nix {
    services.elysianAgentSandbox = {
      enable = true;
      spoolDir = "/agents/../spool";
    };
  };
  sandboxBadCache = evalMod ../modules/elysian-agent-sandbox.nix {
    services.elysianAgentSandbox = {
      enable = true;
      cacheDirs = [ "/abs/cache" ];
    };
  };

  # --- elyos-github-runners ---
  runnersDefault = evalMod ../modules/elyos-github-runners.nix { };
  runnersMissingToken = evalMod ../modules/elyos-github-runners.nix {
    services.elyosGithubRunners.enable = true;
  };
  runnersEnabled = evalMod ../modules/elyos-github-runners.nix {
    services.elyosGithubRunners = {
      enable = true;
      tokenFile = "/run/secrets/runner-token";
    };
  };
  runnersForeignRepo = evalMod ../modules/elyos-github-runners.nix {
    services.elyosGithubRunners = {
      enable = true;
      tokenFile = "/run/secrets/runner-token";
      repos.bad = "https://github.com/attacker/repo";
    };
  };
  runnersBadWorkDir = evalMod ../modules/elyos-github-runners.nix {
    services.elyosGithubRunners = {
      enable = true;
      tokenFile = "/run/secrets/runner-token";
      workDirRoot = "/agents/../bad";
    };
  };

  # --- elysian-scheduler ---
  schedDefault = evalMod ../modules/elysian-scheduler.nix { };
  schedRtValid = evalMod ../modules/elysian-scheduler.nix {
    hardware.elysian.scheduler = {
      enable = true;
      profile = "rt-isolated";
      rtIsolatedCpus = "8-15";
    };
  };
  schedRtNoCpus = evalMod ../modules/elysian-scheduler.nix {
    hardware.elysian.scheduler = {
      enable = true;
      profile = "rt-isolated";
    };
  };
  schedRtWithSchedExt = evalMod ../modules/elysian-scheduler.nix {
    hardware.elysian.scheduler = {
      enable = true;
      profile = "rt-isolated";
      rtIsolatedCpus = "8-15";
      enableSchedExt = true;
    };
  };

  # --- rustc-elymalloc ---
  rustcDefault = evalMod ../modules/rustc-elymalloc.nix { };
  rustcMissingInput = evalMod ../modules/rustc-elymalloc.nix {
    elysian.rustcElymalloc.enable = true;
  };
  rustcEnabled = evalMod ../modules/rustc-elymalloc.nix {
    elysian.rustcElymalloc = {
      enable = true;
      elymalloc = ./.;
    };
  };

  # --- agents-pool ---
  poolDefault = evalMod ../modules/agents-pool.nix { };
  poolMissingRequired = evalMod ../modules/agents-pool.nix {
    elysian.agentsPool.enable = true;
  };
  poolEnabledViaAlias = evalMod ../modules/agents-pool.nix {
    cyrene.agentsPool = {
      enable = true;
      disk = "/dev/vdb";
      keyFile = "/run/secrets/agents.key";
    };
  };
  poolBadMount = evalMod ../modules/agents-pool.nix {
    elysian.agentsPool = {
      enable = true;
      disk = "/dev/vdb";
      keyFile = "/run/secrets/agents.key";
      mounts."agents/elysian/src" = "/agents/.zfs/src";
    };
  };

  # --- world-rebuild ---
  worldDefault = evalMod ../modules/world-rebuild.nix { };
  worldEnabledViaAlias = evalMod ../modules/world-rebuild.nix {
    cyrene.worldRebuild = {
      enable = true;
      cachedPackages = [ "firefox" ];
    };
  };
  worldForbidden = evalMod ../modules/world-rebuild.nix {
    elysian.worldRebuild = {
      enable = true;
      cachedPackages = [ "glibc" ];
    };
  };

  # --- cyrene-live-iso-ai ---
  aiDefault = evalMod ../modules/cyrene-live-iso-ai.nix { };
  aiEnabled = evalMod ../modules/cyrene-live-iso-ai.nix {
    services.elysianLiveIsoAi = {
      enable = true;
      accessibility = {
        wcagAaa = true;
        speech = true;
        brltty = true;
      };
    };
  };
  aiBadOllama = evalMod ../modules/cyrene-live-iso-ai.nix {
    services.elysianLiveIsoAi = {
      enable = true;
      allowOllama = true;
    };
  };
  aiBadGuard = evalMod ../modules/cyrene-live-iso-ai.nix {
    services.elysianLiveIsoAi = {
      enable = true;
      installGuard.requireSerialAndWwn = false;
    };
  };
in
{
  sandbox = {
    default_enable = sandboxDefault.config.services.elysianAgentSandbox.enable;
    default_expose_daemon = sandboxDefault.config.services.elysianAgentSandbox.exposeHostNixDaemon;
    enabled_failures = failedMessages sandboxEnabled;
    enabled_has_spool_1733 = builtins.elem "d /agents/elysian/ci/spool 1733 root root -" sandboxEnabled.config.systemd.tmpfiles.rules;
    bad_root_rejected = (builtins.length (failedMessages sandboxBadRoot)) > 0;
    bad_spool_rejected = (builtins.length (failedMessages sandboxBadSpool)) > 0;
    bad_cache_rejected = (builtins.length (failedMessages sandboxBadCache)) > 0;
  };
  runners = {
    default_enable = runnersDefault.config.services.elyosGithubRunners.enable;
    default_gpu = runnersDefault.config.services.elyosGithubRunners.gpuAccess;
    default_token_null = runnersDefault.config.services.elyosGithubRunners.tokenFile == null;
    missing_token_rejected = (builtins.length (failedMessages runnersMissingToken)) > 0;
    enabled_failures = failedMessages runnersEnabled;
    foreign_repo_rejected = (builtins.length (failedMessages runnersForeignRepo)) > 0;
    bad_workdir_rejected = (builtins.length (failedMessages runnersBadWorkDir)) > 0;
  };
  scheduler = {
    default_enable = schedDefault.config.hardware.elysian.scheduler.enable;
    rt_valid_failures = failedMessages schedRtValid;
    rt_valid_has_isolcpus = builtins.elem "isolcpus=managed_irq,domain,8-15" schedRtValid.config.boot.kernelParams;
    rt_no_cpus_rejected = (builtins.length (failedMessages schedRtNoCpus)) > 0;
    rt_sched_ext_rejected = (builtins.length (failedMessages schedRtWithSchedExt)) > 0;
  };
  rustc_elymalloc = {
    default_enable = rustcDefault.config.elysian.rustcElymalloc.enable;
    default_overlays_empty = (builtins.length rustcDefault.config.nixpkgs.overlays) == 0;
    missing_input_rejected = (builtins.length (failedMessages rustcMissingInput)) > 0;
    enabled_failures = failedMessages rustcEnabled;
    enabled_overlay_count = builtins.length rustcEnabled.config.nixpkgs.overlays;
  };
  agents_pool = {
    default_enable = poolDefault.config.elysian.agentsPool.enable;
    default_disk_null = poolDefault.config.elysian.agentsPool.disk == null;
    default_key_null = poolDefault.config.elysian.agentsPool.keyFile == null;
    missing_required_rejected = (builtins.length (failedMessages poolMissingRequired)) > 0;
    alias_enabled_failures = failedMessages poolEnabledViaAlias;
    bad_mount_rejected = (builtins.length (failedMessages poolBadMount)) > 0;
  };
  world_rebuild = {
    default_enable = worldDefault.config.elysian.worldRebuild.enable;
    default_use_ccache = worldDefault.config.elysian.worldRebuild.useCcache;
    alias_enabled_failures = failedMessages worldEnabledViaAlias;
    alias_arch = worldEnabledViaAlias.config.nixpkgs.hostPlatform.gcc.arch;
    forbidden_rejected = (builtins.length (failedMessages worldForbidden)) > 0;
  };
  live_iso_ai = {
    default_enable = aiDefault.config.services.elysianLiveIsoAi.enable;
    enabled_failures = failedMessages aiEnabled;
    enabled_brltty = aiEnabled.config.services.brltty.enable;
    enabled_speechd = aiEnabled.config.services.speechd.enable;
    enabled_offline_env = aiEnabled.config.environment.variables.ELYSIAN_AI_OFFLINE;
    bad_ollama_rejected = (builtins.length (failedMessages aiBadOllama)) > 0;
    bad_guard_rejected = (builtins.length (failedMessages aiBadGuard)) > 0;
  };
}
