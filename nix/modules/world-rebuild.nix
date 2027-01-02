# Parameterized helper for opt-in microarchitecture + ElyLD from-source world
# rebuilds. Core OS, kernel, toolchain, linker, allocator, and Qt6 scope
# packages are rejected from `cachedPackages` so world rebuilds always compile
# the base system from source.
#
# Backwards-compatible alias `cyrene.worldRebuild` forwards to
# `elysian.worldRebuild`. Host-specific overlays (linker, ccache mount,
# container sharing, interactive user shell vars) stay in the consuming host
# configuration.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.worldRebuild;

  substitutersList = [
    "https://cache.nixos.org"
  ]
  ++ lib.optionals (cfg.cachedPackages != [ ] && cfg.enableCudaSubstituter) [
    "https://cache.nixos-cuda.org"
  ];

  isForbiddenEntry =
    entry:
    let
      parts = lib.splitString "." entry;
      top = builtins.head parts;
      leaf = lib.last parts;
    in
    builtins.elem entry cfg.forbiddenCachedPackages
    || builtins.elem top cfg.forbiddenCachedPackages
    || builtins.elem leaf cfg.forbiddenCachedPackages;

  cachedPackagesOverlay =
    final: prev:
    let
      cacheablePkgs = import prev.path {
        system = prev.stdenv.hostPlatform.system;
        config = prev.config;
      };

      parsed = map (
        entry:
        let
          path = lib.splitString "." entry;
          top = builtins.head path;
        in
        assert lib.assertMsg (!(isForbiddenEntry entry))
          "elysian.worldRebuild.cachedPackages: '${entry}' is a core OS/toolchain package and cannot be substituted from binary cache";
        assert lib.assertMsg (lib.hasAttrByPath path cacheablePkgs)
          "elysian.worldRebuild.cachedPackages: unknown nixpkgs attrpath '${entry}'";
        {
          inherit entry path top;
          rest = builtins.tail path;
        }
      ) cfg.cachedPackages;

      topLevelEntries = builtins.filter (e: e.rest == [ ]) parsed;
      nestedEntries = builtins.filter (e: e.rest != [ ]) parsed;

      pythonEntries = builtins.filter (e: e.top == "python3Packages") nestedEntries;
      otherNestedEntries = builtins.filter (e: e.top != "python3Packages") nestedEntries;

      groupedNested = builtins.groupBy (e: e.top) otherNestedEntries;

      topLevelOverrides = builtins.listToAttrs (
        map (e: {
          name = e.top;
          value = cacheablePkgs.${e.top};
        }) topLevelEntries
      );

      nestedOverrides = lib.mapAttrs (
        scopeName: entries:
        let
          prevScope = prev.${scopeName};
          patchSet = lib.foldl' (
            acc: e:
            lib.recursiveUpdate acc (lib.setAttrByPath e.rest (lib.getAttrFromPath e.path cacheablePkgs))
          ) { } entries;
          applyScope =
            scope:
            (scope.overrideScope (_: _: patchSet))
            // lib.optionalAttrs (scope ? override) {
              override = overrideArgs: applyScope (scope.override overrideArgs);
            };
        in
        if prevScope ? overrideScope then applyScope prevScope else lib.recursiveUpdate prevScope patchSet
      ) groupedNested;

      pythonOverrides = lib.optionalAttrs (pythonEntries != [ ]) {
        pythonPackagesExtensions = (prev.pythonPackagesExtensions or [ ]) ++ [
          (
            _: _:
            lib.foldl' (
              acc: e:
              lib.recursiveUpdate acc (lib.setAttrByPath e.rest (lib.getAttrFromPath e.path cacheablePkgs))
            ) { } pythonEntries
          )
        ];
      };
    in
    topLevelOverrides // nestedOverrides // pythonOverrides;
in
{
  imports = [
    (lib.mkAliasOptionModule [ "cyrene" "worldRebuild" ] [ "elysian" "worldRebuild" ])
  ];

  options.elysian.worldRebuild = {
    enable = lib.mkEnableOption "the opt-in microarchitecture + ElyLD from-source world rebuild helper";

    system = lib.mkOption {
      type = lib.types.str;
      default = "x86_64-linux";
      description = "Target NixOS system tuple.";
    };

    arch = lib.mkOption {
      type = lib.types.str;
      default = "znver5";
      description = "GCC/LLVM -march value applied to nixpkgs.hostPlatform.gcc.arch.";
    };

    tune = lib.mkOption {
      type = lib.types.str;
      default = cfg.arch;
      description = "GCC/LLVM -mtune value applied to nixpkgs.hostPlatform.gcc.tune.";
    };

    useCcache = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Whether the consuming host enables persistent ccache during world
        rebuilds. Defaults to false so sandbox/VM evaluations do not assume
        a host cache mount exists.
      '';
    };

    cachedPackages = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "ollama-cuda"
        "onnxruntime"
        "chromium"
        "firefox"
        "python3Packages.torch"
      ];
      description = ''
        Opt-in escape hatch for multi-hour leaf packages substituted from a
        stock nixpkgs instance. Empty list = 100% from-source. Core OS,
        kernel, toolchain, linker, allocator, and Qt6 scope packages are
        rejected.
      '';
    };

    forbiddenCachedPackages = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "glibc"
        "gcc"
        "gcc-unwrapped"
        "binutils"
        "binutils-unwrapped"
        "stdenv"
        "clangStdenv"
        "linux"
        "linuxPackages"
        "linuxPackages_latest"
        "systemd"
        "zfs"
        "zfs_unstable"
        "elymalloc"
        "elyld"
        "elyld-unwrapped"
        "elyld-ld"
        "rustc"
        "rustc-unwrapped"
        "coreutils"
        "bash"
        "bashInteractive"
        "util-linux"
        "iproute2"
        "openssh"
        "openssl"
        "kmod"
        "e2fsprogs"
        "dbus"
        "mesa"
        "wayland"
        "kwin"
        "plasma-workspace"
        "sddm"
        "qt6"
        "qt6Packages"
        "qtbase"
        "qtwebengine"
        "pkgsi686Linux"
        "llvm"
        "clang"
      ];
      description = "Core OS, toolchain, linker, allocator, and compositor attrpaths that may never be added to cachedPackages.";
    };

    enableCudaSubstituter = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Include cache.nixos-cuda.org in substituters when cachedPackages is non-empty.";
    };

    overrideSubstituters = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Whether to replace host-configured nix.settings.substituters using
        lib.mkForce. Defaults to false so local or private binary caches are
        preserved via lib.mkDefault (M59-NIX-1).
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !(builtins.any isForbiddenEntry cfg.cachedPackages);
        message = "elysian.worldRebuild.cachedPackages contains a forbidden core OS/toolchain package.";
      }
      {
        assertion = cfg.arch != "" && cfg.tune != "";
        message = "elysian.worldRebuild.arch and tune must be non-empty.";
      }
    ];

    # Order 1200: runs after default overlays (1000) so cached leaf packages
    # keep stock cache hashes, and before mkAfter (1500) allocator exclusions.
    nixpkgs.overlays = lib.mkIf (cfg.cachedPackages != [ ]) (
      lib.mkOrder 1200 [ cachedPackagesOverlay ]
    );

    nixpkgs.hostPlatform = {
      system = cfg.system;
      gcc.arch = cfg.arch;
      gcc.tune = cfg.tune;
    };

    nix.settings = {
      substituters =
        if cfg.overrideSubstituters then lib.mkForce substitutersList else lib.mkDefault substitutersList;
      narinfo-cache-negative-ttl = 86400;
    };
  };
}
