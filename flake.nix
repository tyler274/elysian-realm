{
  description = "Elysian-Realm OS stack CLI, LiveUSB builder, declarative ZFS provisioner, and NixOS/Elysia tooling";

  inputs = {
    nixpkgs.url = "git+https://github.com/nixos/nixpkgs.git?ref=nixos-unstable&shallow=1";
    lanzaboote = {
      url = "git+https://github.com/nix-community/lanzaboote.git?shallow=1";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    sprout = {
      url = "github:tyler274/sprout";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    elyld = {
      url = "github:tyler274/ElyLD";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      lanzaboote,
      sprout,
      elyld,
    }@inputs:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };

      elysian-realm = pkgs.rustPlatform.buildRustPackage {
        pname = "elysian-realm";
        version = "0.1.0-alpha.1";
        src = self;
        cargoLock.lockFile = ./Cargo.lock;
        meta = {
          description = "Elysian-Realm OS stack CLI: LiveUSB builder, declarative ZFS storage provisioner, installer, and NixOS/Elysia tooling";
          license = pkgs.lib.licenses.mit;
          mainProgram = "elysian-realm";
          platforms = pkgs.lib.platforms.unix;
        };
      };

      zfs-provision = pkgs.callPackage ./nix/packages/zfs-provision { };
      live-usb-oracle = pkgs.callPackage ./nix/packages/live-usb-oracle {
        cyreneZfsProvision = zfs-provision;
      };
      cyrene-hw-oracle = pkgs.callPackage ./nix/packages/sandbox/cyrene-hw-oracle.nix { };
      zts-runner = pkgs.callPackage ./nix/packages/sandbox/zts-runner.nix { };
      assurance-gate = pkgs.callPackage ./nix/packages/sandbox/assurance-gate.nix {
        oracles = {
          curie-live-usb-oracle = live-usb-oracle;
          curie-cyrene-hw-oracle = cyrene-hw-oracle.curie-cyrene-hw-oracle;
          curie-zts-runner = zts-runner.curie-zts-runner;
        };
      };

      elysian-live-usb = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          ./nix/modules/live-usb.nix
          {
            nixpkgs.pkgs = pkgs;
            system.stateVersion = "25.11";
          }
        ];
      };

      mkApp = drv: {
        type = "app";
        program = pkgs.lib.getExe drv;
      };
    in
    {
      nixosModules = {
        live-usb = ./nix/modules/live-usb.nix;
        sprout = ./nix/modules/sprout.nix;
      };

      nixosConfigurations = {
        elysian-live-usb = elysian-live-usb;
      };

      packages.${system} = {
        default = elysian-realm;
        inherit elysian-realm live-usb-oracle zfs-provision;
        elysian-live-iso = elysian-live-usb.config.system.build.isoImage;
      };

      apps.${system} = {
        default = mkApp elysian-realm;
        elysian-realm = mkApp elysian-realm;
        curie-live-usb-oracle = mkApp live-usb-oracle;
        curie-cyrene-hw-oracle = mkApp cyrene-hw-oracle.curie-cyrene-hw-oracle;
        curie-zts-runner = mkApp zts-runner.curie-zts-runner;
        curie-assurance-gate = mkApp assurance-gate.curie-assurance-gate;
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          cargo
          rustc
          rustfmt
          clippy
          python3
          qemu_kvm
          swtpm
          zfs
        ];
      };

      checks.${system} = {
        inherit elysian-realm live-usb-oracle zfs-provision;
      };

      lib = {
        mkCyreneSproutEval =
          {
            targetSystem ? system,
          }:
          import ./nix/tests/cyrene-sprout-eval.nix {
            inherit pkgs nixpkgs inputs;
            system = targetSystem;
          };
      };
    };
}
