# Declarative subhost profile for the ElyOS Rust forge stack (DAB-1482, M29.2).
#
# Strictly opt-in and disjoint from nix/subhost-dev-profile.nix (Track 80D).
# Routes all persistent forge state to the dedicated `agents/elysian/forge` ZFS
# dataset with fail-closed mount verification and `shadowMode = true` so
# GitHub, Linear, and upstream C git remain 100% authoritative.
{
  lib,
  elysianPackages ? { },
  ...
}:
{
  services.elyosForge = {
    enable = lib.mkDefault false;
    stateDir = lib.mkDefault "/agents/elysian/forge";
    shadowMode = lib.mkDefault true;
    requiredUnits = lib.mkDefault [ "agents-pool.service" ];

    zfs = {
      enable = lib.mkDefault true;
      pool = lib.mkDefault "agents";
      rootDataset = lib.mkDefault "agents/elysian/forge";
      reposDataset = lib.mkDefault "agents/elysian/forge/repos";
      dbDataset = lib.mkDefault "agents/elysian/forge/irontomb";
      artifactsDataset = lib.mkDefault "agents/elysian/forge/ci-artifacts";
      snapshotOnPush = lib.mkDefault true;
    };

    gitServer = {
      package = lib.mkDefault (elysianPackages.elysian-forge-git or null);
      reposDir = lib.mkDefault "/agents/elysian/forge/repos";
    };

    ciCoordinator = {
      package = lib.mkDefault (elysianPackages.elysian-forge-ci or null);
      workDir = lib.mkDefault "/agents/elysian/forge/ci";
    };

    mirrorDaemon = {
      package = lib.mkDefault (elysianPackages.elysian-forge-mirror or null);
      stateDir = lib.mkDefault "/agents/elysian/forge/mirror";
    };

    irontomb = {
      dataDir = lib.mkDefault "/agents/elysian/forge/irontomb";
    };
  };
}
