# ElyOS toolchain overlay (`DAB-781`), exported as `overlays.elyosToolchain`.
#
# - Applies ElyMalloc's `overlays.default` (`pkgs.elymalloc`) and
#   `overlays.replaceMimalloc` (`pkgs.mimalloc` -> ElyMalloc).
# - Applies ElyLD's own overlay, which exports the reusable stdenv adapter
#   `pkgs.useElyldLinker` (ElyLD's counterpart of nixpkgs `useWildLinker`).
# - Adds `pkgsElyOSWorld`: an opt-in nixpkgs instance whose final-stage
#   stdenv is `useElyldLinker stdenv` (`config.replaceStdenv`). The nixpkgs
#   bootstrap seed (`bootstrap-tools`) and the bootstrap stages that build
#   glibc and the gcc runtime are deliberately NOT replaced; everything built
#   by the final stage (including transitive libraries such as zlib, openssl,
#   ncurses, LLVM) is linked by ElyLD.
# - Adds `selfhostCore`: the self-hosting toolchain picked from
#   `pkgsElyOSWorld`, plus the ElyOS repos' own userspace packages rebuilt
#   with the ElyLD stdenv. Default configurations never switch their global
#   stdenv; they only add `selfhostCore` to their package set.
{
  nixpkgs,
  elyld,
  elymalloc,
  philia093,
  elysianRealmSrc,
}:
let
  inherit (nixpkgs) lib;

  elyosOverlays = [
    elyld.overlays.default
    elymalloc.overlays.default
    elymalloc.overlays.replaceMimalloc
  ];

  toolchainOverlay =
    final: prev:
    let
      system = prev.stdenv.hostPlatform.system;

      pkgsElyOSWorld = import nixpkgs {
        inherit system;
        config = {
          allowUnfree = true;
          replaceStdenv = { pkgs }: pkgs.useElyldLinker pkgs.stdenv;
        };
        overlays = elyosOverlays;
      };

      w = pkgsElyOSWorld;

      elysianRealmElyld = w.rustPlatform.buildRustPackage {
        pname = "elysian-realm";
        version = "0.1.0-alpha.2";
        src = elysianRealmSrc;
        cargoLock.lockFile = elysianRealmSrc + "/Cargo.lock";
        cargoBuildFlags = [
          "-p"
          "elysian-realm"
        ];
        cargoTestFlags = [
          "-p"
          "elysian-realm"
        ];
        meta.mainProgram = "elysian-realm";
      };

      philiaNixosToolElyld = w.rustPlatform.buildRustPackage {
        pname = "philia093-nixos-tool";
        version = "0.0.32";
        src = "${philia093}/crates/nixos-tool";
        cargoLock.lockFile = "${philia093}/crates/nixos-tool/Cargo.lock";
      };

      # ElyOS repos' own userspace packages, ElyLD-linked.
      elyosPackages = {
        elyld = w.elyld-unwrapped;
        elymalloc = w.elymalloc;
        elysian-realm = elysianRealmElyld;
        philia093-nixos-tool = philiaNixosToolElyld;
      };

      # Helper that forces bootstrap-stage derivations (which bypass
      # `config.replaceStdenv` because they originate in stdenv's initialPath)
      # to invoke ElyLD via `-B<elyld-ld>/ld-prefix`.
      linkWithElyld =
        pkg:
        pkg.overrideAttrs (old: {
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ w.elyld ];
          preConfigure =
            (old.preConfigure or "")
            + "\n"
            + ''
              export CC="gcc -B${w.elyld-ld}/ld-prefix"
              export CXX="g++ -B${w.elyld-ld}/ld-prefix"
              export LD="${w.elyld}/bin/ld"
              export PATH="${w.elyld-ld}/ld-prefix:${w.elyld}/bin:$PATH"
            '';
        });

      # Rebuild leaf bootstrap-stage utilities through ElyLD so selfhostCore
      # burns down non-ElyLD binaries inherited from stdenv.initialPath.
      selfhostCorePackages =
        (with w; [
          (linkWithElyld bash)
          (linkWithElyld coreutils)
          (linkWithElyld findutils)
          (linkWithElyld gnugrep)
          (linkWithElyld gnused)
          (linkWithElyld gawk)
          gnumake
          gnutar
          (linkWithElyld gzip)
          (linkWithElyld xz)
          (linkWithElyld patch)
          diffutils
          stdenv.cc
          rustc
          cargo
          nix
          git
          openssl
          zfs
        ])
        ++ lib.attrValues elyosPackages;

      # Rebuild glibc-2.44 and its runtime IDN dependency chain
      # (libunistring -> libidn2 -> glibc) explicitly through ElyLD.
      # `w.glibc` is built in the bootstrap stage, so rewriting
      # `LIBIDN2_SONAME` in `postPatch` ensures the runtime dlopen target is
      # the ElyLD-linked `libidn2Elyld` (and its `libunistringElyld`).
      libunistringElyld = linkWithElyld w.libunistring;
      libidn2Elyld = linkWithElyld (
        w.callPackage (nixpkgs + "/pkgs/development/libraries/libidn2") {
          libunistring = libunistringElyld;
        }
      );
      glibcElyld = (linkWithElyld w.glibc).overrideAttrs (old: {
        pname = "glibc-elyld";
        postPatch = (old.postPatch or "") + ''
          sed -i 's|#define LIBIDN2_SONAME ".*"|#define LIBIDN2_SONAME "${lib.getLib libidn2Elyld}/lib/libidn2.so.0"|' inet/idna.c
        '';
      });

      selfhostCore = w.buildEnv {
        name = "elyos-selfhost-core";
        paths = selfhostCorePackages;
        pathsToLink = [
          "/bin"
          "/lib"
          "/libexec"
          "/share"
        ];
        ignoreCollisions = true;
        passthru = {
          packages = selfhostCorePackages;
          inherit elyosPackages;
          # Closure roots of the bootstrap seed runtime (glibc + gcc runtime
          # built by the nixpkgs bootstrap stages). Consumed by
          # `elyos-link-audit` as the explicit allowlist.
          seedRoots = [
            w.stdenv.cc.libc
            w.stdenv.cc.cc.lib
          ];
        };
      };
    in
    {
      inherit pkgsElyOSWorld selfhostCore glibcElyld;
      elyosToolchainPackages = elyosPackages;
    };
in
lib.composeManyExtensions (elyosOverlays ++ [ toolchainOverlay ])
