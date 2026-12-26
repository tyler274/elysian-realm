# Opt-in NixOS module applying the parameterized ElyMalloc rustc overlay.
# Defaults to `enable = false` so importing this module never mutates nixpkgs
# or triggers a full Rust toolchain rebuild unexpectedly.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.rustcElymalloc;
in
{
  options.elysian.rustcElymalloc = {
    enable = lib.mkEnableOption "wiring ElyMalloc as Rust std::alloc via the rustc-elymalloc overlay";

    elymalloc = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Path to the ElyMalloc source tree containing rust/crates/elymalloc-core.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.elymalloc != null;
        message = "elysian.rustcElymalloc.elymalloc must be set to an ElyMalloc source path when enabled.";
      }
    ];

    # mkAfter: run after base allocator/linker overlays so rustPlatform closes
    # over the ElyMalloc-backed rustc.
    nixpkgs.overlays = lib.mkAfter (
      lib.optional (cfg.elymalloc != null) (
        import ../overlays/rustc-elymalloc.nix { inherit (cfg) elymalloc; }
      )
    );
  };
}
