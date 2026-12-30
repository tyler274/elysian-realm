# Single source of truth for the ElyOS formal verification toolchain.
# Intentionally excludes `pkgs.elan` so shim scripts never shadow `lean`,
# `lake`, `leanchecker`, `leanexport`, or `cadical` in offline/sandboxed shells.
#
# Calling `import ./toolchain.nix pkgs` remains backwards-compatible with
# `mkLeanPackages` consumers (`lean4`, `packages`, `solvers`, `version`), while
# exposing zero-IFD builders (`mkVerus`, `mkKani`, `mkFullFormalPackages`),
# pinned version metadata (`pins`), and bare-metal target triples
# (`formalTargets`).
pkgs:
let
  lib = pkgs.lib;

  formalTargets = [
    "x86_64-unknown-none"
    "aarch64-unknown-none-softfloat"
    "riscv64gc-unknown-none-elf"
    "x86_64-unknown-uefi"
    "aarch64-unknown-uefi"
  ];

  pins = {
    lean4 = {
      version = pkgs.lean4.version;
    };
    z3 = {
      version = pkgs.z3.version;
    };
    cvc5 = {
      version = pkgs.cvc5.version;
    };
    cbmc = lib.optionalAttrs (pkgs ? cbmc) {
      version = pkgs.cbmc.version;
    };
    cadical = lib.optionalAttrs (pkgs ? cadical) {
      version = pkgs.cadical.version;
    };
    verus = {
      version = "0.2026.12.13.c2ee748";
      tag = "release/0.2026.12.13.c2ee748";
      commit = "c2ee7483d80a0141c54b29955b53c1b4f8774bf6";
      rustToolchain = "1.100.1-x86_64-unknown-linux-gnu";
      archive = "verus-0.2026.12.13.c2ee748-x86-linux.zip";
      url = "https://github.com/verus-lang/verus/releases/download/release/0.2026.12.13.c2ee748/verus-0.2026.12.13.c2ee748-x86-linux.zip";
      sha256 = "sha256-iavKs9fChBTD9rikOOZ6XR9F1EMuZ6b1ZRML5g126GU=";
      supportedSystems = [ "x86_64-linux" ];
    };
    kani = {
      version = "0.68.0";
      rustToolchain = "nightly-2026-08-21-x86_64-unknown-linux-gnu";
      rustcVersion = "1.100.0-nightly (8925ea358 2026-08-20)";
      bundleHash = null;
      supportedSystems = [ "x86_64-linux" ];
      prefetchHint = "Pass kaniBundleSrc (fixed-output fetchzip/fetchurl of kani-0.68.0 bundle) or kaniBundle to build the zero-IFD Kani wrapper without rustup network access.";
    };
    rustNightly = {
      toolchain = "nightly-2026-08-21-x86_64-unknown-linux-gnu";
      rustcVersion = "1.100.0-nightly (8925ea358 2026-08-20)";
      components = [
        "rustc"
        "cargo"
        "miri"
        "rust-src"
        "rustfmt"
        "clippy"
      ];
      targets = formalTargets;
      manifestHash = null;
      prefetchHint = "Pass rustNightly (a zero-IFD toolchain derivation built from pinned rust-lang tarballs with verified SRI hashes) to include nightly rustc, miri, rust-src, and bare-metal rust-std targets.";
    };
  };

  mkVerus =
    {
      verusSrc ? null,
      verusRustLibDir ? null,
    }:
    let
      system = pkgs.stdenv.hostPlatform.system;
      isSupported = builtins.elem system pins.verus.supportedSystems;
      src =
        if verusSrc != null then
          verusSrc
        else
          pkgs.fetchurl {
            url = pins.verus.url;
            hash = pins.verus.sha256;
          };
    in
    if !isSupported then
      null
    else
      pkgs.stdenvNoCC.mkDerivation {
        pname = "verus";
        version = pins.verus.version;
        inherit src;

        nativeBuildInputs = [
          pkgs.autoPatchelfHook
          pkgs.makeWrapper
          pkgs.unzip
        ];

        buildInputs = [
          pkgs.glibc
          pkgs.stdenv.cc.cc.lib
          pkgs.zlib
        ];

        # librustc_driver-*.so and libstd-*.so live in the paired Rust 1.100.1
        # toolchain lib directory (supplied via verusRustLibDir or ambient
        # RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu).
        autoPatchelfIgnoreMissingDeps = [
          "librustc_driver-*.so"
          "libstd-*.so"
        ];

        dontUnpack = true;
        dontConfigure = true;
        dontBuild = true;

        installPhase = ''
          runHook preInstall
          mkdir -p "$out/libexec/verus" "$out/bin"
          unzip -q "$src" -d "$out/libexec"
          if [ -d "$out/libexec/verus-x86-linux" ]; then
            mv "$out/libexec/verus-x86-linux"/* "$out/libexec/verus/"
            rmdir "$out/libexec/verus-x86-linux"
          fi
          chmod +x \
            "$out/libexec/verus/verus" \
            "$out/libexec/verus/rust_verify" \
            "$out/libexec/verus/z3" \
            "$out/libexec/verus/cargo-verus"
          ln -s "$out/libexec/verus/verus" "$out/bin/verus"
          ln -s "$out/libexec/verus/cargo-verus" "$out/bin/cargo-verus"
          ${lib.optionalString (verusRustLibDir != null) ''
            wrapProgram "$out/libexec/verus/rust_verify" \
              --prefix LD_LIBRARY_PATH : "${verusRustLibDir}"
          ''}
          runHook postInstall
        '';

        meta = {
          description = "Verus formal verifier for Rust (pinned release binary patched for Nix without nix-ld)";
          homepage = "https://github.com/verus-lang/verus";
          license = lib.licenses.mit;
          platforms = pins.verus.supportedSystems;
          mainProgram = "verus";
        };
      };

  mkKani =
    {
      kaniBundle ? null,
      kaniBundleSrc ? null,
      kaniCliPkg ? null,
      rustNightly ? null,
      cbmcPkg ? (pkgs.cbmc or null),
      cadicalPkg ? (pkgs.cadical or null),
    }:
    let
      system = pkgs.stdenv.hostPlatform.system;
      isSupported = builtins.elem system pins.kani.supportedSystems;
      bundle =
        if kaniBundle != null then
          kaniBundle
        else if kaniBundleSrc != null then
          pkgs.stdenvNoCC.mkDerivation {
            pname = "kani-bundle";
            version = pins.kani.version;
            src = kaniBundleSrc;

            nativeBuildInputs = [
              pkgs.autoPatchelfHook
              pkgs.unzip
            ];

            buildInputs = [
              pkgs.glibc
              pkgs.stdenv.cc.cc.lib
              pkgs.zlib
            ];

            autoPatchelfIgnoreMissingDeps = [
              "librustc_driver-*.so"
              "libstd-*.so"
            ];

            dontConfigure = true;
            dontBuild = true;

            installPhase = ''
              runHook preInstall
              mkdir -p "$out"
              cp -a . "$out/"
              chmod +x "$out"/bin/*
              runHook postInstall
            '';

            meta = {
              description = "Kani verifier bundle (zero-IFD prebuilt payload)";
              homepage = "https://github.com/model-checking/kani";
              license = with lib.licenses; [
                asl20
                mit
              ];
              platforms = pins.kani.supportedSystems;
            };
          }
        else
          null;
      solverPath = lib.makeBinPath (
        lib.optional (cbmcPkg != null) cbmcPkg
        ++ lib.optional (cadicalPkg != null) cadicalPkg
        ++ [ pkgs.z3 ]
      );
    in
    if !isSupported || bundle == null then
      null
    else
      pkgs.stdenvNoCC.mkDerivation {
        pname = "kani-wrapped";
        version = pins.kani.version;
        dontUnpack = true;
        dontConfigure = true;
        dontBuild = true;

        nativeBuildInputs = [ pkgs.makeWrapper ];

        installPhase = ''
          runHook preInstall
          mkdir -p "$out/bin" "$out/share/kani/kani-${pins.kani.version}"
          cp -rs "${bundle}/." "$out/share/kani/kani-${pins.kani.version}/"
          chmod -R u+w "$out/share/kani/kani-${pins.kani.version}"
          rm -f "$out/share/kani/kani-${pins.kani.version}/toolchain"
          ${lib.optionalString (rustNightly != null) ''
            ln -s "${rustNightly}" "$out/share/kani/kani-${pins.kani.version}/toolchain"
          ''}
          makeWrapper "$out/share/kani/kani-${pins.kani.version}/bin/kani-driver" "$out/bin/kani-driver" \
            --set KANI_HOME "$out/share/kani" \
            --prefix PATH : "${solverPath}" \
            ${lib.optionalString (rustNightly != null) ''--set RUST_SYSROOT "${rustNightly}"''}
          ${lib.optionalString (kaniCliPkg != null) ''
            for bin in kani cargo-kani; do
              if [ -x "${kaniCliPkg}/bin/$bin" ]; then
                makeWrapper "${kaniCliPkg}/bin/$bin" "$out/bin/$bin" \
                  --set KANI_HOME "$out/share/kani" \
                  --prefix PATH : "${solverPath}" \
                  ${lib.optionalString (rustNightly != null) ''--set RUST_SYSROOT "${rustNightly}"''}
              fi
            done
          ''}
          runHook postInstall
        '';

        meta = {
          description = "Wrapped Kani formal verifier pinned to ${pins.kani.rustToolchain} (zero rustup/network)";
          homepage = "https://github.com/model-checking/kani";
          license = with lib.licenses; [
            asl20
            mit
          ];
          platforms = pins.kani.supportedSystems;
          mainProgram = "kani-driver";
        };
      };

  mkFullFormalPackages =
    {
      verusSrc ? null,
      verusRustLibDir ? null,
      kaniBundle ? null,
      kaniBundleSrc ? null,
      kaniCliPkg ? null,
      rustNightly ? null,
      enableVerus ? true,
      enableKani ? true,
      enableCbmc ? true,
      enableCadical ? true,
      enableMiri ? false,
    }:
    let
      leanPackages = [
        pkgs.lean4
        pkgs.jq
      ];
      cadicalPkg = if enableCadical && (pkgs ? cadical) then pkgs.cadical else null;
      cbmcPkg = if enableCbmc && (pkgs ? cbmc) then pkgs.cbmc else null;
      solvers = [
        pkgs.z3
        pkgs.cvc5
      ]
      ++ lib.optional (cadicalPkg != null) cadicalPkg;
      modelCheckers = lib.optional (cbmcPkg != null) cbmcPkg;
      verusPkg =
        if enableVerus then
          mkVerus {
            inherit verusSrc verusRustLibDir;
          }
        else
          null;
      kaniPkg =
        if enableKani then
          mkKani {
            inherit
              kaniBundle
              kaniBundleSrc
              kaniCliPkg
              rustNightly
              cbmcPkg
              cadicalPkg
              ;
          }
        else
          null;
      miriPkg = if enableMiri && (pkgs ? miri) then pkgs.miri else null;
      allPackages =
        leanPackages
        ++ solvers
        ++ modelCheckers
        ++ lib.optional (verusPkg != null) verusPkg
        ++ lib.optional (kaniPkg != null) kaniPkg
        ++ lib.optional (rustNightly != null) rustNightly
        ++ lib.optional (miriPkg != null) miriPkg;
    in
    {
      lean4 = pkgs.lean4;
      inherit
        leanPackages
        solvers
        modelCheckers
        pins
        rustNightly
        ;
      cbmc = cbmcPkg;
      cadical = cadicalPkg;
      verus = verusPkg;
      kani = kaniPkg;
      miri = miriPkg;
      targets = formalTargets;
      packages = allPackages;
      version = pkgs.lean4.version;
    };
in
{
  lean4 = pkgs.lean4;
  packages = [
    pkgs.lean4
    pkgs.jq
  ];
  solvers = [
    pkgs.z3
    pkgs.cvc5
  ];
  version = pkgs.lean4.version;
  inherit
    formalTargets
    pins
    mkVerus
    mkKani
    mkFullFormalPackages
    ;
}
