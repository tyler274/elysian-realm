# Offline NixOS module evaluation tests for `live-usb.nix` opt-in `sshd` + `polkit` presets.
#
# Evaluate with:
#   nix eval --impure --json --expr 'import ./nix/tests/live_usb_presets_eval.nix { nixpkgs = /path/to/nixpkgs; }'
{ nixpkgs }:

let
  lib = import "${nixpkgs}/lib";
  evalConfig = import "${nixpkgs}/nixos/lib/eval-config.nix";
  evalLiveUsb =
    extraModules:
    evalConfig {
      system = "x86_64-linux";
      modules = [
        ../modules/live-usb.nix
        {
          nixpkgs.overlays = [
            (_: _: {
              elysian-realm = {
                type = "derivation";
                name = "elysian-realm-stub";
                outPath = "/nix/store/00000000000000000000000000000000-elysian-realm-stub";
                meta.mainProgram = "elysian-realm";
              };
            })
          ];
        }
      ]
      ++ extraModules;
    };

  failedAssertions = cfg: map (a: a.message) (lib.filter (a: !a.assertion) cfg.config.assertions);

  validHelpers = {
    liveusbFlash = "/nix/store/00000000000000000000000000000000-elysian/bin/elysian-liveusb-flash";
    zfsProvision = "/nix/store/00000000000000000000000000000000-elysian/bin/cyrene-zfs-provision";
    bootInstall = "/nix/store/00000000000000000000000000000000-elysian/bin/elysian-boot-install";
    netApply = "/nix/store/00000000000000000000000000000000-elysian/bin/elysian-net-apply";
  };

  validSshd = {
    enable = true;
    hostKeyFile = "/run/elysian/ssh_host_ed25519_key";
    authorizedKeysFile = "/run/elysian/authorized_keys";
    sftpRoot = "/srv/sftp";
  };

  defaultSys = evalLiveUsb [ ];
  enabledSys = evalLiveUsb [
    {
      elysian.sshd = validSshd;
      elysian.polkit = {
        enable = true;
        helpers = validHelpers;
      };
    }
  ];

  badHostKeyInStore = evalLiveUsb [
    {
      elysian.sshd = validSshd // {
        hostKeyFile = "/nix/store/00000000000000000000000000000000-secret-key";
      };
    }
  ];
  badSftpTraversal = evalLiveUsb [
    {
      elysian.sshd = validSshd // {
        sftpRoot = "/srv/../etc";
      };
    }
  ];
  badPolkitShell = evalLiveUsb [
    {
      elysian.polkit = {
        enable = true;
        helpers = validHelpers // {
          zfsProvision = "/bin/bash";
        };
      };
    }
  ];
  badPolkitEnvWrapper = evalLiveUsb [
    {
      elysian.polkit = {
        enable = true;
        helpers = validHelpers // {
          bootInstall = "/nix/store/00000000000000000000000000000000-coreutils/bin/env";
        };
      };
    }
  ];
  badPolkitTraversal = evalLiveUsb [
    {
      elysian.polkit = {
        enable = true;
        helpers = validHelpers // {
          netApply = "/nix/store/00000000000000000000000000000000-pkg/../sh";
        };
      };
    }
  ];
in
{
  default_sshd_enabled = defaultSys.config.elysian.sshd.enable;
  default_polkit_enabled = defaultSys.config.elysian.polkit.enable;
  default_host_id = defaultSys.config.networking.hostId;
  default_failed_assertions = failedAssertions defaultSys;

  enabled_failed_assertions = failedAssertions enabledSys;
  enabled_polkit_active = enabledSys.config.security.polkit.enable;
  enabled_sshd_port = enabledSys.config.elysian.sshd.port;
  enabled_sshd_allow_sftp_write = enabledSys.config.elysian.sshd.allowSftpWrite;
  enabled_sshd_require_pq_kex = enabledSys.config.elysian.sshd.requirePqKex;
  enabled_sshd_no_new_privs = enabledSys.config.systemd.services.elysian-sshd.serviceConfig.NoNewPrivileges;
  enabled_sshd_protect_system = enabledSys.config.systemd.services.elysian-sshd.serviceConfig.ProtectSystem;

  bad_host_key_failures = failedAssertions badHostKeyInStore;
  bad_sftp_traversal_failures = failedAssertions badSftpTraversal;
  bad_polkit_shell_failures = failedAssertions badPolkitShell;
  bad_polkit_env_failures = failedAssertions badPolkitEnvWrapper;
  bad_polkit_traversal_failures = failedAssertions badPolkitTraversal;
}
