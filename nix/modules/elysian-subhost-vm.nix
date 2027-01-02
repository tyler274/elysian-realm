# Turnkey, opt-in L1 Elysian sub-host VM module (DAB-1846, M45.2).
#
# Generalized for any x86_64-linux or aarch64-linux NixOS host:
# - Default-disabled (`services.elysianSubhostVm.enable = false`).
# - Enforces the M28.6 storage denylist (`144d:a80a`, `144d:a80c`, `rpool`,
#   `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, `/tmp`, `/var/tmp`).
# - Never embeds private keys or secrets in `/nix/store`.
# - Delegates L1 management strictly via Polkit action
#   `moe.dabney.elysian.subhost.manage` pinned to exact `/nix/store/...` paths.
# - Runs QEMU, `swtpm`, and optional read-only `virtiofsd` under an
#   unprivileged `elysian-subhost` user with strict systemd sandboxing.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.elysianSubhostVm;
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  qemuBin =
    if isAarch64 then "${pkgs.qemu}/bin/qemu-system-aarch64" else "${pkgs.qemu}/bin/qemu-system-x86_64";

  deniedPciIds = [
    "144d:a80a"
    "144d:a80c"
  ];

  deniedPathPrefixes = [
    "/boot"
    "/etc/nixos"
    "/var/lib/sbctl"
    "/dev/sdd"
    "/tmp"
    "/var/tmp"
    "/nix/store"
  ];

  hasForbiddenSegment =
    p:
    let
      segments = map lib.toLower (lib.splitString "/" p);
    in
    builtins.any (s: s == ".." || s == ".zfs" || s == "rpool") segments;

  isSafeAbsPath =
    p:
    p != ""
    && lib.hasPrefix "/" p
    && !(lib.hasInfix "\\" p)
    && !(lib.hasInfix "," p)
    && !(hasForbiddenSegment p);

  matchesDeniedPrefix =
    p: builtins.any (pfx: p == pfx || lib.hasPrefix "${pfx}/" p) deniedPathPrefixes;

  isSafeStateDir =
    p:
    isSafeAbsPath p
    && p != "/"
    && !(matchesDeniedPrefix p)
    && (!cfg.requireAgentsPool || lib.hasPrefix "/agents/" p);

  isSafeSharedCachePath =
    p:
    isSafeAbsPath p
    && !(matchesDeniedPrefix p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasInfix "//" p)
    && (
      !cfg.requireAgentsPool || p == "/agents/elysian/cache" || lib.hasPrefix "/agents/elysian/cache/" p
    );

  isSafeAuthorizedKeysPath =
    let
      forbiddenExact = [
        "id_rsa"
        "id_ed25519"
        "id_ecdsa"
        "id_dsa"
        "elysian_dev_ed25519"
        "pat.token"
      ];
      forbiddenSuffixes = [
        ".pem"
        ".key"
        ".token"
        "_key"
      ];
    in
    p:
    let
      base = lib.toLower (builtins.baseNameOf p);
    in
    isSafeAbsPath p
    && !(matchesDeniedPrefix p)
    && !(builtins.elem base forbiddenExact)
    && !(builtins.any (sfx: lib.hasSuffix sfx base) forbiddenSuffixes);

  ed25519KeyRegex = "(ssh-ed25519|sk-ssh-ed25519@openssh\\.com) [A-Za-z0-9+/]{20,}={0,2}( [A-Za-z0-9._@:+-][A-Za-z0-9._@:+ -]*)?";

  isValidEd25519PublicKey =
    k:
    !(lib.hasInfix "\n" k)
    && !(lib.hasInfix "\r" k)
    && !(lib.hasInfix "\t" k)
    && builtins.match ed25519KeyRegex k != null;

  isSafeRunPath = p: isSafeAbsPath p && lib.hasPrefix "/run/" p && p != "/run/";

  isSafeDataset =
    d:
    d != ""
    && (!cfg.requireAgentsPool || lib.hasPrefix "agents/" d)
    && !(lib.hasPrefix "rpool" (lib.toLower d))
    && !(lib.hasInfix "\\" d)
    && !(hasForbiddenSegment d)
    && builtins.match "[A-Za-z0-9._/-]+" d != null;

  isSafeSnapshotName = s: s != "" && builtins.match "[A-Za-z0-9._-]+" s != null;

  isSafeFileName =
    n:
    n != ""
    && !(lib.hasInfix "/" n)
    && !(lib.hasInfix "\\" n)
    && n != "."
    && n != ".."
    && builtins.match "[A-Za-z0-9._-]+" n != null;

  isAllowedPciId =
    id:
    let
      lower = lib.toLower id;
    in
    builtins.match "[0-9a-f]{4}:[0-9a-f]{4}" lower != null && !(builtins.elem lower deniedPciIds);

  isSafeStoreHelper =
    p:
    lib.hasPrefix "/nix/store/" p
    && !(lib.hasInfix "/../" p)
    && !(lib.hasSuffix "/.." p)
    && !(builtins.any (ws: lib.hasInfix ws p) [
      " "
      "\t"
      "\n"
      "\r"
    ]);

  isSafeUsername = u: builtins.match "[a-z_][a-z0-9_-]{0,31}" u != null;

  hasSeed = cfg.authorizedKeys != [ ] || cfg.authorizedKeysFile != null;

  staticAuthorizedKeysFile = pkgs.writeText "elysian-l1-authorized-keys" (
    lib.concatMapStrings (k: k + "\n") cfg.authorizedKeys
  );

  qmpSocket = "${cfg.runtimeDir}/qmp.sock";
  swtpmSocket = "${cfg.runtimeDir}/swtpm.sock";
  virtiofsSocket = "${cfg.runtimeDir}/virtiofs-cache.sock";
  seedDir = "${cfg.runtimeDir}/seed";
  tpmStateDir = "${cfg.vmDir}/tpm";
  efiDir = "${cfg.vmDir}/efi";
  bootDir = "${cfg.vmDir}/boot";
  bootCurrentDir = "${bootDir}/current";
  mutableKernelPath = "${bootCurrentDir}/kernel";
  mutableInitrdPath = "${bootCurrentDir}/initrd";
  mutableCmdlinePath = "${bootCurrentDir}/cmdline";
  varsFile = "${cfg.vmDir}/OVMF_VARS.fd";
  diskPath = "${cfg.vmDir}/${cfg.diskImageName}";
  runtimeDirName = lib.removePrefix "/run/" cfg.runtimeDir;

  detectedKvmModule =
    if cfg.kvmModule != "auto" then
      cfg.kvmModule
    else if isAarch64 then
      "none"
    else
      "kvm_amd";

  cpuArg =
    if isAarch64 then
      "host"
    else if detectedKvmModule == "kvm_intel" then
      "host,vmx=on"
    else
      "host,svm=on";

  machineArg = if isAarch64 then "virt,accel=kvm,gic-version=3" else "q35,accel=kvm,smm=on";

  resetHelper = pkgs.writeShellApplication {
    name = "elysian-subhost-reset";
    runtimeInputs = [
      config.boot.zfs.package
      pkgs.coreutils
      pkgs.gawk
      pkgs.gnugrep
      pkgs.systemd
      pkgs.util-linux
    ];
    text = ''
      refresh_base=0
      if [ "$#" -gt 0 ]; then
        if [ "$#" -eq 1 ] && [ "$1" = "--refresh-base" ]; then
          refresh_base=1
        else
          echo "usage: elysian-subhost-reset [--refresh-base]" >&2
          exit 2
        fi
      fi

      ${lib.optionalString cfg.requireAgentsPool ''
        probe=${lib.escapeShellArg cfg.vmDir}
        while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
          probe="$(dirname "$probe")"
        done
        src="$(findmnt -n -o SOURCE --target "$probe" || true)"
        case "$src" in
          agents/*) ;;
          *)
            echo "elysian-subhost-reset: refusing unmounted agents path (probe='$probe', source='$src')" >&2
            exit 1
            ;;
        esac
      ''}

      active_ds=${lib.escapeShellArg cfg.activeDataset}
      base_snap=${lib.escapeShellArg "${cfg.baseDataset}@${cfg.baseSnapshot}"}
      local_snap=${lib.escapeShellArg "${cfg.activeDataset}@${cfg.baseSnapshot}"}

      systemctl stop elysian-subhost-vm.service || true
      ${lib.optionalString cfg.requireTpm2 "systemctl stop elysian-subhost-swtpm.service || true"}
      ${lib.optionalString (
        cfg.sharedCacheReadOnlyDir != null
      ) "systemctl stop elysian-subhost-virtiofsd.service || true"}
      ${lib.optionalString cfg.logging.enable "systemctl stop elysian-subhost-logd.service || true"}
      systemctl stop elysian-subhost-prepare.service || true

      need_inplace_refresh=0
      if [ "$refresh_base" -eq 0 ]; then
        if zfs list -H "$active_ds" >/dev/null 2>&1; then
          if zfs list -H -t snapshot "$local_snap" >/dev/null 2>&1; then
            zfs rollback -r "$local_snap"
          else
            destroy_err=""
            if ! destroy_err="$(zfs destroy -r "$active_ds" 2>&1)"; then
              printf '%s\n' "$destroy_err" >&2
              if printf '%s\n' "$destroy_err" | grep -qi 'dataset is busy'; then
                echo "elysian-subhost-reset: legacy clone lacks '$local_snap'; retry with --refresh-base" >&2
              fi
              exit 1
            fi
          fi
        fi
      else
        if zfs list -H "$active_ds" >/dev/null 2>&1; then
          destroy_err=""
          if ! destroy_err="$(zfs destroy -r "$active_ds" 2>&1)"; then
            if printf '%s\n' "$destroy_err" | grep -qi 'dataset is busy'; then
              echo "elysian-subhost-reset: '$active_ds' is busy (mount namespace); falling back to in-place refresh" >&2
              need_inplace_refresh=1
            else
              printf '%s\n' "$destroy_err" >&2
              exit 1
            fi
          fi
        fi

        if [ "$need_inplace_refresh" -eq 0 ]; then
          if zfs list -H -t snapshot "$base_snap" >/dev/null 2>&1; then
            zfs destroy "$base_snap"
          fi
        else
          ${lib.optionalString (cfg.baseImagePackage == null) ''
            echo "elysian-subhost-reset: cannot refresh '$active_ds' in place without baseImagePackage" >&2
            exit 1
          ''}
          ${lib.optionalString (cfg.baseImagePackage != null) ''
            active_mnt="$(zfs get -H -o value mountpoint "$active_ds")"
            case "$active_mnt" in
              ${if cfg.requireAgentsPool then "/agents/?*" else "/?*"}) ;;
              *)
                echo "elysian-subhost-reset: refusing unexpected active mountpoint '$active_mnt'" >&2
                exit 1
                ;;
            esac
            case "$active_mnt" in
              *"/../"*|*"/.."|*"/./"*|*"/."|*"//"*)
                echo "elysian-subhost-reset: refusing traversal in active mountpoint '$active_mnt'" >&2
                exit 1
                ;;
            esac
            if [ -L "$active_mnt" ]; then
              echo "elysian-subhost-reset: refusing symlink active mountpoint '$active_mnt'" >&2
              exit 1
            fi
            mounted_src="$(findmnt -n -o SOURCE --mountpoint "$active_mnt" 2>/dev/null || true)"
            if [ "$mounted_src" != "$active_ds" ]; then
              zfs mount "$active_ds" || true
              mounted_src="$(findmnt -n -o SOURCE --mountpoint "$active_mnt" 2>/dev/null || true)"
            fi
            if [ "$mounted_src" != "$active_ds" ]; then
              echo "elysian-subhost-reset: refusing unverified mountpoint '$active_mnt' (source='$mounted_src', expected='$active_ds')" >&2
              exit 1
            fi
            if [ ! -d "$active_mnt" ]; then
              echo "elysian-subhost-reset: active mountpoint '$active_mnt' is not a directory" >&2
              exit 1
            fi
            resolved_mnt="$(realpath -e -- "$active_mnt")"
            if [ "$resolved_mnt" != "$active_mnt" ]; then
              echo "elysian-subhost-reset: refusing non-canonical or symlink-parent mountpoint '$active_mnt' (resolved='$resolved_mnt')" >&2
              exit 1
            fi

            src_img=${lib.escapeShellArg "${cfg.baseImagePackage}/${cfg.diskImageName}"}
            if [ ! -f "$src_img" ]; then
              echo "elysian-subhost-reset: baseImagePackage missing '$src_img'" >&2
              exit 1
            fi
            dst_img="$active_mnt/${cfg.diskImageName}"
            dst_vars="$active_mnt/OVMF_VARS.fd"
            dst_tpm="$active_mnt/tpm"
            if [ -L "$dst_img" ] || [ -L "$dst_vars" ] || [ -L "$dst_tpm" ]; then
              echo "elysian-subhost-reset: refusing symlink target under '$active_mnt'" >&2
              exit 1
            fi
            if { [ -e "$dst_img" ] && [ ! -f "$dst_img" ]; } || { [ -e "$dst_vars" ] && [ ! -f "$dst_vars" ]; }; then
              echo "elysian-subhost-reset: refusing non-regular file target under '$active_mnt'" >&2
              exit 1
            fi

            tmp_img=""
            tmp_vars=""
            cleanup_tmp() {
              if [ -n "$tmp_img" ]; then
                rm -f "$tmp_img"
              fi
              if [ -n "$tmp_vars" ]; then
                rm -f "$tmp_vars"
              fi
            }
            trap cleanup_tmp EXIT

            tmp_img="$(mktemp "$active_mnt/.${cfg.diskImageName}.tmp.XXXXXX")"
            src_sha="$(sha256sum "$src_img" | awk '{print $1}')"
            cp --reflink=auto "$src_img" "$tmp_img"
            dst_sha="$(sha256sum "$tmp_img" | awk '{print $1}')"
            if [ "$src_sha" != "$dst_sha" ]; then
              echo "elysian-subhost-reset: sha256 mismatch refreshing base image" >&2
              exit 1
            fi
            chown ${lib.escapeShellArg "${cfg.user}:${cfg.group}"} "$tmp_img"
            chmod 0640 "$tmp_img"
            mv -fT "$tmp_img" "$dst_img"
            tmp_img=""

            tmp_vars="$(mktemp "$active_mnt/.OVMF_VARS.fd.tmp.XXXXXX")"
            install -m 0640 -o ${lib.escapeShellArg cfg.user} -g ${lib.escapeShellArg cfg.group} \
              ${lib.escapeShellArg cfg.ovmfVarsTemplatePath} \
              "$tmp_vars"
            mv -fT "$tmp_vars" "$dst_vars"
            tmp_vars=""
            trap - EXIT

            if [ -e "$dst_tpm" ] && [ ! -d "$dst_tpm" ]; then
              echo "elysian-subhost-reset: refusing non-directory TPM path '$dst_tpm'" >&2
              exit 1
            fi
            if [ -d "$dst_tpm" ]; then
              rm -rf -- "$dst_tpm"
            fi
            install -d -m 0750 -o ${lib.escapeShellArg cfg.user} -g ${lib.escapeShellArg cfg.group} "$dst_tpm"

            if zfs list -H -t snapshot "$local_snap" >/dev/null 2>&1; then
              zfs destroy "$local_snap"
            fi
            zfs snapshot -o org.elysian:image-path=${lib.escapeShellArg "${cfg.baseImagePackage}"} "$local_snap"
          ''}
        fi
      fi

      systemctl start elysian-subhost-prepare.service
      ${lib.optionalString useSerialCollector "systemctl start elysian-subhost-logd.service"}
      systemctl start elysian-subhost-vm.service
    '';
  };

  resetHelperPath = "${resetHelper}/bin/elysian-subhost-reset";

  sshHelper = lib.optional (cfg.sshForwardPort != null) (
    pkgs.writeShellApplication {
      name = "elysian-subhost-ssh";
      runtimeInputs = [
        pkgs.coreutils
        pkgs.openssh
      ];
      text = ''
        key_path="''${ELYSIAN_DEV_KEY:-$HOME/.ssh/elysian_dev_ed25519}"
        rt_dir="''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
        my_uid="$(id -u)"
        ssh_opts=(-p ${toString cfg.sshForwardPort} -i "$key_path" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new)
        case "$rt_dir" in
          /run/*)
            case "$rt_dir" in
              *..*) ;;
              *)
                if [ -d "$rt_dir" ] && [ ! -L "$rt_dir" ] \
                  && [ "$(stat -c '%a' "$rt_dir" 2>/dev/null || echo "")" = "700" ] \
                  && [ "$(stat -c '%u' "$rt_dir" 2>/dev/null || echo "")" = "$my_uid" ]; then
                  ssh_opts+=(-o ControlMaster=auto -o ControlPersist=60s -o "ControlPath=$rt_dir/elysian-dev-cm-%C" -o "UserKnownHostsFile=$rt_dir/elysian_dev_known_hosts")
                fi
                ;;
            esac
            ;;
        esac
        exec ssh "''${ssh_opts[@]}" elysian@127.0.0.1 "$@"
      '';
    }
  );

  l1UpdateHelper = pkgs.writeShellApplication {
    name = "elysian-subhost-l1-update";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.openssh
    ];
    text = ''
      flake_ref="''${1:-path:.#subhost-l1}"
      mode="''${2:-switch}"
      case "$mode" in
        switch|dry-activate) ;;
        *)
          echo "usage: elysian-subhost-l1-update [flake-ref] [switch|dry-activate]" >&2
          exit 2
          ;;
      esac
      if [[ ! "$flake_ref" =~ ^[A-Za-z0-9._:/#@+=,][A-Za-z0-9._:/#@+=,-]{0,255}$ ]]; then
        echo "elysian-subhost-l1-update: invalid flake ref" >&2
        exit 2
      fi
      ${lib.optionalString (cfg.sshForwardPort != null) ''
        rt_dir="''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
        my_uid="$(id -u)"
        ssh_opts=(-p ${toString cfg.sshForwardPort} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new)
        case "$rt_dir" in
          /run/*)
            case "$rt_dir" in
              *..*) ;;
              *)
                if [ -d "$rt_dir" ] && [ ! -L "$rt_dir" ] \
                  && [ "$(stat -c '%a' "$rt_dir" 2>/dev/null || echo "")" = "700" ] \
                  && [ "$(stat -c '%u' "$rt_dir" 2>/dev/null || echo "")" = "$my_uid" ]; then
                  ssh_opts+=(-o ControlMaster=auto -o ControlPersist=60s -o "ControlPath=$rt_dir/elysian-dev-cm-%C" -o "UserKnownHostsFile=$rt_dir/elysian_dev_known_hosts")
                fi
                ;;
            esac
            ;;
        esac
        update_args=(--flake "$flake_ref")
        if [ "$mode" = "dry-activate" ]; then
          update_args+=(--dry-run)
        fi
        exec ssh "''${ssh_opts[@]}" elysian@127.0.0.1 \
          elysian-l1-self-update "''${update_args[@]}"
      ''}
      ${lib.optionalString (cfg.sshForwardPort == null) ''
        echo "elysian-subhost-l1-update: sshForwardPort is null; enable SSH forwarding to update L1 remotely" >&2
        exit 1
      ''}
    '';
  };

  enrollKeyHelper = pkgs.writeShellApplication {
    name = "elysian-subhost-enroll-key";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnugrep
    ];
    text = ''
      set -euo pipefail
      if [ "$#" -ne 0 ]; then
        echo "usage: elysian-subhost-enroll-key < id_ed25519.pub" >&2
        exit 2
      fi
      raw="$(head -c 4096)"
      if [ -z "$raw" ]; then
        echo "elysian-subhost-enroll-key: empty public key input" >&2
        exit 1
      fi
      line_count="$(printf '%s\n' "$raw" | wc -l)"
      if [ "$line_count" -ne 1 ]; then
        echo "elysian-subhost-enroll-key: expected exactly one public key line" >&2
        exit 1
      fi
      key_line="$(printf '%s' "$raw" | tr -d '\n')"
      if ! printf '%s\n' "$key_line" | grep -Eq '^(ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]{20,}={0,2}( [A-Za-z0-9._@:+-][A-Za-z0-9._@:+ -]*)?$'; then
        echo "elysian-subhost-enroll-key: invalid ssh-ed25519 public key" >&2
        exit 1
      fi
      state_dir=${lib.escapeShellArg cfg.stateDir}
      auth_file="$state_dir/authorized_keys"
      if [ -L "$state_dir" ] || [ -L "$auth_file" ]; then
        echo "elysian-subhost-enroll-key: refusing symlink path" >&2
        exit 1
      fi
      install -d -m 0750 -o ${lib.escapeShellArg cfg.user} -g ${lib.escapeShellArg cfg.group} "$state_dir"
      if [ -f "$auth_file" ] && grep -Fxq "$key_line" "$auth_file"; then
        echo "elysian-subhost-enroll-key: key already enrolled"
        exit 0
      fi
      tmp_file="$(mktemp "$state_dir/.authorized_keys.XXXXXX")"
      trap 'rm -f "$tmp_file"' EXIT
      if [ -f "$auth_file" ]; then
        cat "$auth_file" > "$tmp_file"
      fi
      printf '%s\n' "$key_line" >> "$tmp_file"
      chown ${lib.escapeShellArg "${cfg.user}:${cfg.group}"} "$tmp_file"
      chmod 0640 "$tmp_file"
      mv -f "$tmp_file" "$auth_file"
      trap - EXIT
      echo "elysian-subhost-enroll-key: enrolled key into $auth_file"
    '';
  };

  enrollKeyHelperPath = "${enrollKeyHelper}/bin/elysian-subhost-enroll-key";

  companionUnits =
    lib.optional cfg.requireTpm2 "elysian-subhost-swtpm.service"
    ++ lib.optional (cfg.sharedCacheReadOnlyDir != null) "elysian-subhost-virtiofsd.service";

  vmCtlHelper = pkgs.writeShellApplication {
    name = "elysian-subhost-vm-ctl";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.e2fsprogs
      pkgs.gawk
      pkgs.gnugrep
      pkgs.gptfdisk
      pkgs.parted
      pkgs.systemd
      pkgs.util-linux
    ];
    text = ''
      set -euo pipefail
      usage() {
        cat >&2 <<'EOF'
      usage:
        elysian-subhost-vm-ctl <start|stop|restart|status>
        elysian-subhost-vm-ctl fsck [--check|--repair] [--log-dir DIR] [--no-restart]
        elysian-subhost-vm-ctl resize --size-gib <32..=512> [--log-dir DIR] [--no-restart]
        elysian-subhost-vm-ctl update-esp [--efi PATH --sha256-efi HEX] [--boot-gen STORE_PATH] [--log-dir DIR] [--no-restart]
      EOF
        exit 2
      }
      if [ "$#" -lt 1 ]; then
        usage
      fi

      cmd="$1"
      shift

      disk_path=${lib.escapeShellArg diskPath}
      state_dir=${lib.escapeShellArg cfg.stateDir}
      default_log_dir="/agents/elysian/host/tmp"
      logs_prefix="$state_dir/logs"
      loop_dev=""
      esp_mnt=""
      tmp_files=()

      cleanup() {
        local f
        for f in "''${tmp_files[@]:-}"; do
          if [ -n "$f" ] && [ -e "$f" ]; then
            rm -f -- "$f" || true
          fi
        done
        if [ -n "$esp_mnt" ]; then
          if mountpoint -q -- "$esp_mnt" 2>/dev/null; then
            umount -- "$esp_mnt" || true
          fi
          rmdir -- "$esp_mnt" 2>/dev/null || true
          esp_mnt=""
        fi
        if [ -n "$loop_dev" ]; then
          losetup -d "$loop_dev" || true
          loop_dev=""
        fi
      }

      stop_vm() {
        systemctl stop elysian-subhost-vm.service ${lib.escapeShellArgs companionUnits} || true
      }

      start_vm() {
        ${lib.optionalString (companionUnits != [ ]) ''
          systemctl restart ${lib.escapeShellArgs companionUnits}
        ''}
        ${lib.optionalString (!useElysianVmm && companionUnits != [ ]) ''
          ${lib.escapeShellArg "${socketWaitScript}/bin/elysian-subhost-wait-sockets"}
        ''}
        systemctl start elysian-subhost-vm.service
      }

      validate_no_unsafe_path() {
        local p="$1"
        case "$p" in
          /*) ;;
          *)
            echo "elysian-subhost-vm-ctl: path must be absolute: '$p'" >&2
            exit 1
            ;;
        esac
        case "$p" in
          *"/../"*|*"/.."|*"/./"*|*"/."|*"//"*|*"\\"*|*,*|*$'\n'*|*$'\r'*)
            echo "elysian-subhost-vm-ctl: unsafe segment in path: '$p'" >&2
            exit 1
            ;;
        esac
      }

      validate_log_dir() {
        local d="$1"
        validate_no_unsafe_path "$d"
        case "$d" in
          /agents/elysian/host/tmp|/agents/elysian/host/tmp/*|"$logs_prefix"|"$logs_prefix"/*) ;;
          *)
            echo "elysian-subhost-vm-ctl: log-dir must be under /agents/elysian/host/tmp or $logs_prefix: '$d'" >&2
            exit 1
            ;;
        esac
        # Resolve and validate the deepest existing ancestor BEFORE mkdir -p so
        # an intermediate symlink can never redirect root directory creation.
        local probe="$d"
        while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ]; do
          probe="$(dirname "$probe")"
        done
        if [ -L "$probe" ] || [ ! -d "$probe" ]; then
          echo "elysian-subhost-vm-ctl: refusing symlink or non-directory ancestor '$probe' for log-dir '$d'" >&2
          exit 1
        fi
        local resolved_probe
        resolved_probe="$(realpath -e -- "$probe")"
        if [ "$resolved_probe" != "$probe" ]; then
          echo "elysian-subhost-vm-ctl: refusing non-canonical ancestor '$probe' (resolved='$resolved_probe')" >&2
          exit 1
        fi
        local resolved_missing
        resolved_missing="$(realpath -m -- "$d")"
        if [ "$resolved_missing" != "$d" ]; then
          echo "elysian-subhost-vm-ctl: refusing non-canonical log-dir '$d' (resolved='$resolved_missing')" >&2
          exit 1
        fi
        if [ -L "$d" ]; then
          echo "elysian-subhost-vm-ctl: refusing symlink log-dir '$d'" >&2
          exit 1
        fi
        if [ -e "$d" ] && [ ! -d "$d" ]; then
          echo "elysian-subhost-vm-ctl: log-dir is not a directory: '$d'" >&2
          exit 1
        fi
        mkdir -p -- "$d"
        local resolved
        resolved="$(realpath -e -- "$d")"
        if [ "$resolved" != "$d" ]; then
          echo "elysian-subhost-vm-ctl: refusing non-canonical log-dir '$d' (resolved='$resolved')" >&2
          exit 1
        fi
        case "$resolved" in
          /agents/elysian/host/tmp|/agents/elysian/host/tmp/*|"$logs_prefix"|"$logs_prefix"/*) ;;
          *)
            echo "elysian-subhost-vm-ctl: resolved log-dir outside allowed prefixes: '$resolved'" >&2
            exit 1
            ;;
        esac
      }

      alloc_log() {
        local prefix="$1"
        mktemp -p "$log_dir" "''${prefix}.XXXXXX.log"
      }

      validate_disk_path() {
        ${lib.optionalString cfg.requireAgentsPool ''
          local probe=${lib.escapeShellArg cfg.vmDir}
          while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
            probe="$(dirname "$probe")"
          done
          local src
          src="$(findmnt -n -o SOURCE --target "$probe" || true)"
          case "$src" in
            agents/*) ;;
            *)
              echo "elysian-subhost-vm-ctl: refusing unmounted agents path (probe='$probe', source='$src')" >&2
              exit 1
              ;;
          esac
        ''}
        if [ -L "$disk_path" ] || [ ! -f "$disk_path" ]; then
          echo "elysian-subhost-vm-ctl: disk image must be a regular non-symlink file: '$disk_path'" >&2
          exit 1
        fi
        local resolved
        resolved="$(realpath -e -- "$disk_path")"
        if [ "$resolved" != "$disk_path" ]; then
          echo "elysian-subhost-vm-ctl: refusing non-canonical disk path '$disk_path' (resolved='$resolved')" >&2
          exit 1
        fi
      }

      validate_efi_src() {
        local p="$1"
        validate_no_unsafe_path "$p"
        case "$p" in
          /agents/elysian/host/tmp/*|/agents/elysian/host/work/*|/nix/store/*) ;;
          *)
            echo "elysian-subhost-vm-ctl: --efi must be under /agents/elysian/host/tmp, /agents/elysian/host/work, or /nix/store: '$p'" >&2
            exit 1
            ;;
        esac
        if [ -L "$p" ] || [ ! -f "$p" ]; then
          echo "elysian-subhost-vm-ctl: --efi must be a regular non-symlink file: '$p'" >&2
          exit 1
        fi
        local resolved
        resolved="$(realpath -e -- "$p")"
        if [ "$resolved" != "$p" ]; then
          echo "elysian-subhost-vm-ctl: refusing non-canonical --efi path '$p' (resolved='$resolved')" >&2
          exit 1
        fi
        case "$resolved" in
          /agents/elysian/host/tmp/*|/agents/elysian/host/work/*|/nix/store/*) ;;
          *)
            echo "elysian-subhost-vm-ctl: resolved --efi path outside allowed prefixes: '$resolved'" >&2
            exit 1
            ;;
        esac
        local sz
        sz="$(stat -c '%s' -- "$resolved")"
        if [ "$sz" -eq 0 ] || [ "$sz" -gt 268435456 ]; then
          echo "elysian-subhost-vm-ctl: --efi file size $sz out of bounds (1..=268435456)" >&2
          exit 1
        fi
        if [ -n "''${PKEXEC_UID:-}" ]; then
          local caller_gid
          caller_gid="$(id -g "$PKEXEC_UID")"
          if ! setpriv --reuid="$PKEXEC_UID" --regid="$caller_gid" --init-groups test -r "$resolved"; then
            echo "elysian-subhost-vm-ctl: caller uid $PKEXEC_UID cannot read '$resolved'" >&2
            exit 1
          fi
        fi
      }

      validate_sha256() {
        local label="$1"
        local hex="$2"
        local LC_ALL=C
        if ! [[ "$hex" =~ ^[0-9a-f]{64}$ ]]; then
          echo "elysian-subhost-vm-ctl: invalid sha256 digest for $label" >&2
          exit 1
        fi
      }

      validate_boot_gen() {
        local gen="$1"
        local LC_ALL=C
        if ! [[ "$gen" =~ ^/nix/store/[0-9a-z]{32}-nixos-system-[A-Za-z0-9._+-]+$ ]]; then
          echo "elysian-subhost-vm-ctl: invalid --boot-gen store path: '$gen'" >&2
          exit 1
        fi
      }

      attach_loop() {
        loop_dev="$(losetup --find --show --partscan -- "$disk_path")"
        local tries=0
        while [ ! -b "''${loop_dev}p2" ]; do
          tries=$((tries + 1))
          if [ "$tries" -ge 50 ]; then
            echo "elysian-subhost-vm-ctl: partition ''${loop_dev}p2 did not appear" >&2
            exit 1
          fi
          udevadm settle 2>/dev/null || true
          sleep 0.1
        done
      }

      summarize_e2fsck() {
        local label="$1"
        local log_file="$2"
        local rc="$3"
        local n_err n_inode n_bmp
        n_err="$(grep -Eic 'error|corrupt|inconsisten|unexpected|fixed|fault' "$log_file" || true)"
        n_inode="$(grep -Eic 'inode' "$log_file" || true)"
        n_bmp="$(grep -Eic 'bitmap' "$log_file" || true)"
        printf 'e2fsck[%s] rc=%s log=%s error_lines=%s inode_lines=%s bitmap_lines=%s\n' \
          "$label" "$rc" "$log_file" "$n_err" "$n_inode" "$n_bmp"
      }

      case "$cmd" in
        start|restart)
          if [ "$#" -ne 0 ]; then
            usage
          fi
          ${lib.optionalString (companionUnits != [ ]) ''
            systemctl restart ${lib.escapeShellArgs companionUnits}
          ''}
          ${lib.optionalString (!useElysianVmm && companionUnits != [ ]) ''
            ${lib.escapeShellArg "${socketWaitScript}/bin/elysian-subhost-wait-sockets"}
          ''}
          exec systemctl "$cmd" elysian-subhost-vm.service
          ;;
        stop)
          if [ "$#" -ne 0 ]; then
            usage
          fi
          exec systemctl stop elysian-subhost-vm.service ${lib.escapeShellArgs companionUnits}
          ;;
        status)
          if [ "$#" -ne 0 ]; then
            usage
          fi
          exec systemctl status elysian-subhost-vm.service
          ;;
        fsck)
          mode=""
          log_dir="$default_log_dir"
          restart=1
          while [ "$#" -gt 0 ]; do
            case "$1" in
              --check)
                if [ -n "$mode" ] && [ "$mode" != "check" ]; then
                  echo "elysian-subhost-vm-ctl: --check and --repair are mutually exclusive" >&2
                  exit 2
                fi
                mode="check"
                shift
                ;;
              --repair)
                if [ -n "$mode" ] && [ "$mode" != "repair" ]; then
                  echo "elysian-subhost-vm-ctl: --check and --repair are mutually exclusive" >&2
                  exit 2
                fi
                mode="repair"
                shift
                ;;
              --log-dir)
                [ "$#" -ge 2 ] || usage
                log_dir="$2"
                shift 2
                ;;
              --no-restart)
                restart=0
                shift
                ;;
              *)
                usage
                ;;
            esac
          done
          if [ -z "$mode" ]; then
            mode="check"
          fi
          validate_log_dir "$log_dir"
          validate_disk_path
          ts="$(date -u +%Y%m%dT%H%M%SZ)"
          trap cleanup EXIT
          stop_vm
          attach_loop
          final_rc=0
          if [ "$mode" = "check" ]; then
            check_log="$(alloc_log "e2fsck-$ts-check")"
            rc=0
            e2fsck -fn "''${loop_dev}p2" >"$check_log" 2>&1 || rc=$?
            summarize_e2fsck "check" "$check_log" "$rc"
            final_rc="$rc"
          else
            repair_log="$(alloc_log "e2fsck-$ts-repair")"
            repair_rc=0
            e2fsck -fy "''${loop_dev}p2" >"$repair_log" 2>&1 || repair_rc=$?
            summarize_e2fsck "repair" "$repair_log" "$repair_rc"
            verify_log="$(alloc_log "e2fsck-$ts-verify")"
            verify_rc=0
            e2fsck -fn "''${loop_dev}p2" >"$verify_log" 2>&1 || verify_rc=$?
            summarize_e2fsck "verify" "$verify_log" "$verify_rc"
            final_rc="$verify_rc"
          fi
          cleanup
          trap - EXIT
          if [ "$restart" -eq 1 ]; then
            start_vm
          fi
          exit "$final_rc"
          ;;
        resize)
          size_gib=""
          log_dir="$default_log_dir"
          restart=1
          while [ "$#" -gt 0 ]; do
            case "$1" in
              --size-gib)
                [ "$#" -ge 2 ] || usage
                size_gib="$2"
                shift 2
                ;;
              --log-dir)
                [ "$#" -ge 2 ] || usage
                log_dir="$2"
                shift 2
                ;;
              --no-restart)
                restart=0
                shift
                ;;
              *)
                usage
                ;;
            esac
          done
          if ! [[ "$size_gib" =~ ^[0-9]+$ ]] || [ "$size_gib" -lt 32 ] || [ "$size_gib" -gt 512 ]; then
            echo "elysian-subhost-vm-ctl: --size-gib must be an integer in 32..=512" >&2
            exit 2
          fi
          validate_log_dir "$log_dir"
          validate_disk_path
          cur_bytes="$(stat -c '%s' -- "$disk_path")"
          target_bytes=$((size_gib * 1073741824))
          if [ "$target_bytes" -lt "$cur_bytes" ]; then
            echo "elysian-subhost-vm-ctl: refusing to shrink disk ($target_bytes < $cur_bytes bytes)" >&2
            exit 1
          fi
          ts="$(date -u +%Y%m%dT%H%M%SZ)"
          trap cleanup EXIT
          stop_vm
          truncate -s "''${size_gib}G" -- "$disk_path"
          sgdisk -e -- "$disk_path" >/dev/null
          parted -s -- "$disk_path" resizepart 2 100%
          attach_loop
          pre_log="$(alloc_log "e2fsck-$ts-resize-pre")"
          pre_rc=0
          e2fsck -fy "''${loop_dev}p2" >"$pre_log" 2>&1 || pre_rc=$?
          summarize_e2fsck "resize-pre" "$pre_log" "$pre_rc"
          if [ "$pre_rc" -ge 4 ]; then
            echo "elysian-subhost-vm-ctl: resize aborted (pre-check rc=$pre_rc); VM remains stopped" >&2
            exit "$pre_rc"
          fi
          resize_log="$(alloc_log "resize2fs-$ts")"
          resize_rc=0
          resize2fs "''${loop_dev}p2" >"$resize_log" 2>&1 || resize_rc=$?
          printf 'resize2fs rc=%s size_gib=%s log=%s\n' "$resize_rc" "$size_gib" "$resize_log"
          if [ "$resize_rc" -ne 0 ]; then
            echo "elysian-subhost-vm-ctl: resize aborted (resize2fs rc=$resize_rc); VM remains stopped" >&2
            exit "$resize_rc"
          fi
          verify_log="$(alloc_log "e2fsck-$ts-resize-verify")"
          verify_rc=0
          e2fsck -fn "''${loop_dev}p2" >"$verify_log" 2>&1 || verify_rc=$?
          summarize_e2fsck "resize-verify" "$verify_log" "$verify_rc"
          cleanup
          trap - EXIT
          if [ "$restart" -eq 1 ]; then
            start_vm
          fi
          exit "$verify_rc"
          ;;
        update-esp)
          efi=""
          sha_efi=""
          boot_gen=""
          log_dir="$default_log_dir"
          restart=1
          while [ "$#" -gt 0 ]; do
            case "$1" in
              --efi)
                [ "$#" -ge 2 ] || usage
                efi="$2"
                shift 2
                ;;
              --sha256-efi)
                [ "$#" -ge 2 ] || usage
                sha_efi="$2"
                shift 2
                ;;
              --boot-gen)
                [ "$#" -ge 2 ] || usage
                boot_gen="$2"
                shift 2
                ;;
              --log-dir)
                [ "$#" -ge 2 ] || usage
                log_dir="$2"
                shift 2
                ;;
              --no-restart)
                restart=0
                shift
                ;;
              *)
                usage
                ;;
            esac
          done
          if [ -z "$efi" ] && [ -z "$boot_gen" ]; then
            echo "elysian-subhost-vm-ctl: update-esp requires --efi and/or --boot-gen" >&2
            exit 2
          fi
          if [ -n "$efi" ] && [ -z "$sha_efi" ]; then
            echo "elysian-subhost-vm-ctl: --sha256-efi is required with --efi" >&2
            exit 2
          fi
          if [ -z "$efi" ] && [ -n "$sha_efi" ]; then
            echo "elysian-subhost-vm-ctl: --efi is required with --sha256-efi" >&2
            exit 2
          fi
          if [ -n "$efi" ]; then
            validate_efi_src "$efi"
            validate_sha256 "efi" "$sha_efi"
            pre_sha="$(sha256sum -- "$efi" | awk '{print $1}')"
            if [ "$pre_sha" != "$sha_efi" ]; then
              echo "elysian-subhost-vm-ctl: efi sha256 mismatch before mount" >&2
              exit 1
            fi
          fi
          if [ -n "$boot_gen" ]; then
            validate_boot_gen "$boot_gen"
          fi
          validate_log_dir "$log_dir"
          validate_disk_path
          ts="$(date -u +%Y%m%dT%H%M%SZ)"
          trap cleanup EXIT
          stop_vm
          attach_loop
          if [ ! -b "''${loop_dev}p1" ]; then
            echo "elysian-subhost-vm-ctl: partition ''${loop_dev}p1 did not appear" >&2
            exit 1
          fi
          esp_mnt="$(mktemp -d /run/elysian-subhost-esp.XXXXXX)"
          mount -t vfat -o rw,nodev,nosuid,noexec,fmask=0077,dmask=0077 "''${loop_dev}p1" "$esp_mnt"
          if [ -n "$efi" ]; then
            efi_dir="$esp_mnt/EFI/elysia"
            if [ -L "$esp_mnt/EFI" ] || [ -L "$efi_dir" ]; then
              echo "elysian-subhost-vm-ctl: refusing symlink ESP EFI directory" >&2
              exit 1
            fi
            mkdir -p -- "$efi_dir"
            efi_cur="$efi_dir/elysia-x86_64.efi"
            efi_prev="$efi_dir/elysia-x86_64-prev.efi"
            if [ -L "$efi_cur" ] || [ -L "$efi_prev" ]; then
              echo "elysian-subhost-vm-ctl: refusing symlink ESP EFI target" >&2
              exit 1
            fi
            efi_tmp="$efi_cur.tmp"
            prev_tmp="$efi_prev.tmp"
            tmp_files+=("$efi_tmp" "$prev_tmp")
            cp --reflink=auto -- "$efi" "$efi_tmp"
            got_sha="$(sha256sum -- "$efi_tmp" | awk '{print $1}')"
            if [ "$got_sha" != "$sha_efi" ]; then
              echo "elysian-subhost-vm-ctl: efi sha256 mismatch on staged copy" >&2
              exit 1
            fi
            if [ -f "$efi_cur" ]; then
              cp -f -- "$efi_cur" "$prev_tmp"
              mv -fT -- "$prev_tmp" "$efi_prev"
            fi
            mv -fT -- "$efi_tmp" "$efi_cur"
            printf 'update-esp[efi] sha256=%s\n' "$got_sha"
          fi
          if [ -n "$boot_gen" ]; then
            toml_path="$esp_mnt/EFI/philia093/philia093.toml"
            if [ -L "$esp_mnt/EFI/philia093" ] || [ -L "$toml_path" ] || [ ! -f "$toml_path" ]; then
              echo "elysian-subhost-vm-ctl: missing or symlink philia093.toml on ESP" >&2
              exit 1
            fi
            toml_tmp="$toml_path.tmp"
            tmp_files+=("$toml_tmp")
            awk -v gen="$boot_gen" '
              /^[[:space:]]*\[/ { in_prev = ($0 ~ /^[[:space:]]*\[actions\.boot-elysia-prev(\.|\])/) }
              !in_prev {
                gsub(/init=\/nix\/store\/[0-9a-z]+-nixos-system-[A-Za-z0-9._+-]+/, "init=" gen)
                gsub(/system=\/nix\/store\/[0-9a-z]+-nixos-system-[A-Za-z0-9._+-]+/, "system=" gen)
              }
              { print }
            ' "$toml_path" >"$toml_tmp"
            if [ ! -s "$toml_tmp" ]; then
              echo "elysian-subhost-vm-ctl: refusing empty generated philia093.toml" >&2
              exit 1
            fi
            mv -fT -- "$toml_tmp" "$toml_path"
            printf 'update-esp[boot-gen] gen=%s\n' "$boot_gen"
          fi
          sync
          umount -- "$esp_mnt"
          rmdir -- "$esp_mnt"
          esp_mnt=""
          p2_log="$(alloc_log "e2fsck-$ts-esp-p2")"
          p2_rc=0
          e2fsck -fp "''${loop_dev}p2" >"$p2_log" 2>&1 || p2_rc=$?
          summarize_e2fsck "esp-p2" "$p2_log" "$p2_rc"
          cleanup
          trap - EXIT
          if [ "$restart" -eq 1 ]; then
            start_vm
          fi
          if [ "$p2_rc" -ge 4 ]; then
            exit "$p2_rc"
          fi
          ;;
        *)
          usage
          ;;
      esac
    '';
  };

  socketWaitScript = pkgs.writeShellApplication {
    name = "elysian-subhost-wait-sockets";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      set -euo pipefail
      wait_sock() {
        local sock="$1"
        local tries=0
        while [ ! -S "$sock" ]; do
          tries=$((tries + 1))
          if [ "$tries" -ge 100 ]; then
            echo "elysian-subhost-wait-sockets: timed out waiting for $sock" >&2
            exit 1
          fi
          sleep 0.1
        done
      }
      ${lib.optionalString cfg.requireTpm2 "wait_sock ${lib.escapeShellArg swtpmSocket}"}
      ${lib.optionalString (
        cfg.sharedCacheReadOnlyDir != null
      ) "wait_sock ${lib.escapeShellArg virtiofsSocket}"}
    '';
  };

  vmCtlHelperPath = "${vmCtlHelper}/bin/elysian-subhost-vm-ctl";

  # Non-destructive restart helper: restarts companion socket daemons, waits for
  # their Unix sockets, then restarts elysian-subhost-vm.service. Never touches
  # ZFS datasets, snapshots, or disk images.
  restartHelper = pkgs.writeShellApplication {
    name = "elysian-subhost-restart";
    runtimeInputs = [ pkgs.systemd ];
    text = ''
      set -euo pipefail
      if [ "$#" -ne 0 ]; then
        echo "usage: elysian-subhost-restart" >&2
        exit 2
      fi
      ${lib.optionalString (companionUnits != [ ]) ''
        systemctl restart ${lib.escapeShellArgs companionUnits}
      ''}
      ${lib.optionalString (!useElysianVmm && companionUnits != [ ]) ''
        ${lib.escapeShellArg "${socketWaitScript}/bin/elysian-subhost-wait-sockets"}
      ''}
      exec systemctl restart elysian-subhost-vm.service
    '';
  };

  restartHelperPath = "${restartHelper}/bin/elysian-subhost-restart";

  updateBootHelper = pkgs.writeShellApplication {
    name = "elysian-subhost-update-boot";
    runtimeInputs = [
      config.boot.zfs.package
      pkgs.coreutils
      pkgs.gawk
      pkgs.gnugrep
      pkgs.systemd
      pkgs.util-linux
    ];
    text = ''
      set -euo pipefail
      kernel=""
      initrd=""
      cmdline=""
      efi=""
      sha_kernel=""
      sha_initrd=""
      sha_efi=""
      efi_only=0
      restart=1
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --kernel|--initrd|--cmdline|--efi|--sha256-kernel|--sha256-initrd|--sha256-efi)
            if [ "$#" -lt 2 ]; then
              echo "elysian-subhost-update-boot: missing value for $1" >&2
              exit 2
            fi
            case "$1" in
              --kernel) kernel="$2" ;;
              --initrd) initrd="$2" ;;
              --cmdline) cmdline="$2" ;;
              --efi) efi="$2" ;;
              --sha256-kernel) sha_kernel="$2" ;;
              --sha256-initrd) sha_initrd="$2" ;;
              --sha256-efi) sha_efi="$2" ;;
            esac
            shift 2
            ;;
          --efi-only)
            efi_only=1
            shift 1
            ;;
          --no-restart)
            restart=0
            shift 1
            ;;
          *)
            echo "usage: elysian-subhost-update-boot (--efi-only --efi PATH --sha256-efi HEX | --kernel PATH --sha256-kernel HEX --initrd PATH --sha256-initrd HEX [--cmdline STR] [--efi PATH --sha256-efi HEX]) [--no-restart]" >&2
            exit 2
            ;;
        esac
      done

      if [ "$efi_only" -eq 1 ]; then
        if [ -z "$efi" ] || [ -z "$sha_efi" ]; then
          echo "elysian-subhost-update-boot: --efi and --sha256-efi are required with --efi-only" >&2
          exit 2
        fi
        if [ -n "$kernel" ] || [ -n "$initrd" ] || [ -n "$sha_kernel" ] || [ -n "$sha_initrd" ] || [ -n "$cmdline" ]; then
          echo "elysian-subhost-update-boot: --efi-only cannot be combined with --kernel, --initrd, or --cmdline" >&2
          exit 2
        fi
      else
        if [ -z "$kernel" ] || [ -z "$initrd" ] || [ -z "$sha_kernel" ] || [ -z "$sha_initrd" ]; then
          echo "elysian-subhost-update-boot: --kernel, --sha256-kernel, --initrd, and --sha256-initrd are required" >&2
          exit 2
        fi
        if [ -n "$efi" ] && [ -z "$sha_efi" ]; then
          echo "elysian-subhost-update-boot: --sha256-efi is required when --efi is provided" >&2
          exit 2
        fi
      fi

      validate_cmdline() {
        local c="$1"
        if [ -z "$c" ] || [ "''${#c}" -gt 4096 ]; then
          return 1
        fi
        case "$c" in
          *$'\n'*|*$'\r'*) return 1 ;;
        esac
        local LC_ALL=C
        [[ "$c" =~ ^[A-Za-z0-9\ _./:=+,-]+$ ]]
      }

      validate_src() {
        local p="$1"
        case "$p" in
          /*) ;;
          *)
            echo "elysian-subhost-update-boot: source path must be absolute: '$p'" >&2
            exit 1
            ;;
        esac
        case "$p" in
          *"/../"*|*"/.."|*"/./"*|*"/."|*"//"*|*"\\"*|*,*|*$'\n'*|*$'\r'*)
            echo "elysian-subhost-update-boot: unsafe segment in source path: '$p'" >&2
            exit 1
            ;;
          /boot|/boot/*|/etc|/etc/*|/root|/root/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/var/lib/sbctl|/var/lib/sbctl/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*)
            echo "elysian-subhost-update-boot: denied source prefix: '$p'" >&2
            exit 1
            ;;
        esac
        if [ -L "$p" ] || [ ! -f "$p" ]; then
          echo "elysian-subhost-update-boot: source must be a regular non-symlink file: '$p'" >&2
          exit 1
        fi
        local resolved
        resolved="$(realpath -e -- "$p")"
        if [ "$resolved" != "$p" ]; then
          echo "elysian-subhost-update-boot: refusing non-canonical source path '$p' (resolved='$resolved')" >&2
          exit 1
        fi
        case "$resolved" in
          /boot|/boot/*|/etc|/etc/*|/root|/root/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/var/lib/sbctl|/var/lib/sbctl/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*)
            echo "elysian-subhost-update-boot: denied resolved source prefix: '$resolved'" >&2
            exit 1
            ;;
        esac
        local sz
        sz="$(stat -c '%s' -- "$resolved")"
        if [ "$sz" -eq 0 ] || [ "$sz" -gt 268435456 ]; then
          echo "elysian-subhost-update-boot: source file size $sz out of bounds (1..=268435456): '$resolved'" >&2
          exit 1
        fi
        if [ -n "''${PKEXEC_UID:-}" ]; then
          local caller_gid
          caller_gid="$(id -g "$PKEXEC_UID")"
          if ! setpriv --reuid="$PKEXEC_UID" --regid="$caller_gid" --init-groups test -r "$resolved"; then
            echo "elysian-subhost-update-boot: caller uid $PKEXEC_UID cannot read '$resolved'" >&2
            exit 1
          fi
        fi
      }

      validate_sha() {
        local label="$1"
        local hex="$2"
        local LC_ALL=C
        if ! [[ "$hex" =~ ^[0-9a-f]{64}$ ]]; then
          echo "elysian-subhost-update-boot: invalid sha256 digest for $label" >&2
          exit 1
        fi
      }

      if [ "$efi_only" -eq 0 ]; then
        validate_src "$kernel"
        validate_src "$initrd"
        validate_sha "kernel" "$sha_kernel"
        validate_sha "initrd" "$sha_initrd"
      fi
      if [ -n "$efi" ]; then
        validate_src "$efi"
        validate_sha "efi" "$sha_efi"
      fi

      if [ -n "$cmdline" ] && ! validate_cmdline "$cmdline"; then
        echo "elysian-subhost-update-boot: unsafe or oversized cmdline" >&2
        exit 1
      fi

      ${lib.optionalString cfg.requireAgentsPool ''
        probe=${lib.escapeShellArg cfg.vmDir}
        while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
          probe="$(dirname "$probe")"
        done
        src="$(findmnt -n -o SOURCE --target "$probe" || true)"
        case "$src" in
          agents/*) ;;
          *)
            echo "elysian-subhost-update-boot: refusing unmounted agents path (probe='$probe', source='$src')" >&2
            exit 1
            ;;
        esac
      ''}

      active_ds=${lib.escapeShellArg cfg.activeDataset}
      vm_dir=${lib.escapeShellArg cfg.vmDir}
      boot_dir=${lib.escapeShellArg bootDir}
      stage_root="$boot_dir/.stage"
      current_dir=${lib.escapeShellArg bootCurrentDir}
      prev_dir="$boot_dir/prev"
      efi_parent=${lib.escapeShellArg efiDir}
      efi_top="$efi_parent/EFI"
      efi_dir=${lib.escapeShellArg "${efiDir}/EFI/BOOT"}
      efi_target="$efi_dir/${if isAarch64 then "BOOTAA64.EFI" else "BOOTX64.EFI"}"

      for d in "$vm_dir" "$boot_dir" "$stage_root" "$current_dir" "$prev_dir" "$efi_parent" "$efi_top" "$efi_dir"; do
        if [ -L "$d" ]; then
          echo "elysian-subhost-update-boot: refusing symlink directory '$d'" >&2
          exit 1
        fi
        if [ -e "$d" ] && [ ! -d "$d" ]; then
          echo "elysian-subhost-update-boot: expected directory at '$d'" >&2
          exit 1
        fi
      done
      resolved_vm="$(realpath -e -- "$vm_dir")"
      if [ "$resolved_vm" != "$vm_dir" ]; then
        echo "elysian-subhost-update-boot: refusing non-canonical vmDir '$vm_dir'" >&2
        exit 1
      fi

      # Keep vm_dir/boot_dir/stage_root/efi_dir non-writable by the unprivileged VM user.
      if [ "$(stat -c '%u' -- "$vm_dir")" -ne 0 ]; then
        echo "elysian-subhost-update-boot: vm_dir must be root-owned" >&2
        exit 1
      fi
      install -d -m 0750 -o root -g ${lib.escapeShellArg cfg.group} "$boot_dir"
      install -d -m 0700 -o root -g root "$stage_root"
      if [ "$(stat -c '%u' -- "$boot_dir")" -ne 0 ] || [ "$(stat -c '%u' -- "$stage_root")" -ne 0 ]; then
        echo "elysian-subhost-update-boot: boot_dir and stage_root must be root-owned" >&2
        exit 1
      fi

      if zfs list -H "$active_ds" >/dev/null 2>&1; then
        snap_ts="$(date -u +%Y%m%dT%H%M%SZ)"
        snap_id="$(cut -c1-8 /proc/sys/kernel/random/uuid)"
        zfs snapshot "$active_ds@pre-update-$snap_ts-$snap_id"
      fi

      staging="$(mktemp -d "$stage_root/slot.XXXXXX")"
      old_dir=""
      cleanup_staging() {
        if [ -n "$old_dir" ] && [ -d "$old_dir" ] && [ ! -e "$current_dir" ]; then
          mv -fT "$old_dir" "$current_dir" || true
        fi
        if [ -n "$staging" ] && [ -d "$staging" ]; then
          rm -rf -- "$staging"
        fi
      }
      trap cleanup_staging EXIT

      if [ "$efi_only" -eq 1 ]; then
        install -d -m 0750 -o root -g ${lib.escapeShellArg cfg.group} "$efi_parent" "$efi_top" "$efi_dir"
        if [ "$(stat -c '%u' -- "$efi_parent")" -ne 0 ] || [ "$(stat -c '%u' -- "$efi_top")" -ne 0 ] || [ "$(stat -c '%u' -- "$efi_dir")" -ne 0 ]; then
          echo "elysian-subhost-update-boot: efi directories must be root-owned" >&2
          exit 1
        fi
        if [ -L "$efi_target" ]; then
          echo "elysian-subhost-update-boot: refusing symlink EFI destination" >&2
          exit 1
        fi
        cp --reflink=auto -- "$efi" "$staging/boot.efi"
        got_e="$(sha256sum "$staging/boot.efi" | awk '{print $1}')"
        if [ "$got_e" != "$sha_efi" ]; then
          echo "elysian-subhost-update-boot: efi sha256 mismatch" >&2
          exit 1
        fi
        chown root:${lib.escapeShellArg cfg.group} "$staging/boot.efi"
        chmod 0644 "$staging/boot.efi"
        mv -fT "$staging/boot.efi" "$efi_target"
        rm -rf -- "$staging"
        staging=""
        trap - EXIT
        if [ "$restart" -eq 1 ]; then
          systemctl restart elysian-subhost-vm.service
        fi
        echo "elysian-subhost-update-boot: updated $efi_target (efi=$got_e)"
        exit 0
      fi

      cp --reflink=auto -- "$kernel" "$staging/kernel"
      cp --reflink=auto -- "$initrd" "$staging/initrd"
      got_k="$(sha256sum "$staging/kernel" | awk '{print $1}')"
      got_i="$(sha256sum "$staging/initrd" | awk '{print $1}')"
      if [ "$got_k" != "$sha_kernel" ]; then
        echo "elysian-subhost-update-boot: kernel sha256 mismatch" >&2
        exit 1
      fi
      if [ "$got_i" != "$sha_initrd" ]; then
        echo "elysian-subhost-update-boot: initrd sha256 mismatch" >&2
        exit 1
      fi

      if [ -n "$cmdline" ]; then
        printf '%s\n' "$cmdline" > "$staging/cmdline"
      elif [ -f "$current_dir/cmdline" ] && [ ! -L "$current_dir/cmdline" ]; then
        existing_cmd="$(head -c 4097 "$current_dir/cmdline")"
        if ! validate_cmdline "$existing_cmd"; then
          echo "elysian-subhost-update-boot: existing cmdline failed validation" >&2
          exit 1
        fi
        printf '%s\n' "$existing_cmd" > "$staging/cmdline"
      else
        printf '%s\n' ${lib.escapeShellArg cfg.mutableBootCmdlineSeed} > "$staging/cmdline"
      fi

      {
        printf '%s  kernel\n' "$got_k"
        printf '%s  initrd\n' "$got_i"
      } > "$staging/manifest.sha256"

      chown -R root:${lib.escapeShellArg cfg.group} "$staging"
      chmod 0750 "$staging"
      chmod 0640 "$staging/kernel" "$staging/initrd" "$staging/cmdline" "$staging/manifest.sha256"

      if [ -n "$efi" ]; then
        install -d -m 0750 -o root -g ${lib.escapeShellArg cfg.group} "$efi_parent" "$efi_top" "$efi_dir"
        if [ "$(stat -c '%u' -- "$efi_parent")" -ne 0 ] || [ "$(stat -c '%u' -- "$efi_top")" -ne 0 ] || [ "$(stat -c '%u' -- "$efi_dir")" -ne 0 ]; then
          echo "elysian-subhost-update-boot: efi directories must be root-owned" >&2
          exit 1
        fi
        if [ -L "$efi_target" ]; then
          echo "elysian-subhost-update-boot: refusing symlink EFI destination" >&2
          exit 1
        fi
        cp --reflink=auto -- "$efi" "$staging/boot.efi"
        got_e="$(sha256sum "$staging/boot.efi" | awk '{print $1}')"
        if [ "$got_e" != "$sha_efi" ]; then
          echo "elysian-subhost-update-boot: efi sha256 mismatch" >&2
          exit 1
        fi
        chown root:${lib.escapeShellArg cfg.group} "$staging/boot.efi"
        chmod 0644 "$staging/boot.efi"
        printf '%s  boot.efi\n' "$got_e" >> "$staging/manifest.sha256"
        mv -fT "$staging/boot.efi" "$efi_target"
      fi

      if [ -d "$current_dir" ]; then
        old_dir="$stage_root/old.$(cut -c1-8 /proc/sys/kernel/random/uuid)"
        mv -fT "$current_dir" "$old_dir"
      fi
      mv -fT "$staging" "$current_dir"
      staging=""
      if [ -n "$old_dir" ] && [ -d "$old_dir" ]; then
        if [ -d "$prev_dir" ]; then
          rm -rf -- "$prev_dir"
        fi
        mv -fT "$old_dir" "$prev_dir"
        old_dir=""
      fi
      trap - EXIT

      if [ "$restart" -eq 1 ]; then
        systemctl restart elysian-subhost-vm.service
      fi
      echo "elysian-subhost-update-boot: updated $current_dir (kernel=$got_k initrd=$got_i)"
    '';
  };

  updateBootHelperPath = "${updateBootHelper}/bin/elysian-subhost-update-boot";

  polkitActionXml = pkgs.writeTextDir "share/polkit-1/actions/moe.dabney.elysian.subhost.policy" ''
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE policyconfig PUBLIC
     "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
     "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
    <policyconfig>
      <vendor>Elysian-Realm</vendor>
      <vendor_url>https://github.com/tyler274/elysian-realm</vendor_url>
      <action id="moe.dabney.elysian.subhost.manage">
        <description>Manage the Elysian L1 sub-host VM lifecycle</description>
        <message>Authentication is required to manage the Elysian L1 sub-host VM.</message>
        <defaults>
          <allow_any>auth_admin</allow_any>
          <allow_inactive>auth_admin</allow_inactive>
          <allow_active>auth_admin</allow_active>
        </defaults>
        <annotate key="org.freedesktop.policykit.exec.path">${lib.escapeXML resetHelperPath}</annotate>
      </action>
      <action id="moe.dabney.elysian.subhost.enroll-key">
        <description>Enroll a developer ED25519 public key for the Elysian L1 sub-host VM</description>
        <message>Authentication is required to enroll a developer SSH public key.</message>
        <defaults>
          <allow_any>auth_admin</allow_any>
          <allow_inactive>auth_admin</allow_inactive>
          <allow_active>auth_admin</allow_active>
        </defaults>
        <annotate key="org.freedesktop.policykit.exec.path">${lib.escapeXML enrollKeyHelperPath}</annotate>
      </action>
      <action id="moe.dabney.elysian.subhost.update-boot">
        <description>Atomically update the decoupled Elysian L1 mutable boot slot</description>
        <message>Authentication is required to update the Elysian L1 boot slot.</message>
        <defaults>
          <allow_any>auth_admin</allow_any>
          <allow_inactive>auth_admin</allow_inactive>
          <allow_active>auth_admin</allow_active>
        </defaults>
        <annotate key="org.freedesktop.policykit.exec.path">${lib.escapeXML updateBootHelperPath}</annotate>
      </action>
      <action id="moe.dabney.elysian.subhost.lifecycle">
        <description>Start, stop, restart, or inspect the Elysian L1 sub-host VM service</description>
        <message>Authentication is required to control the Elysian L1 sub-host VM lifecycle.</message>
        <defaults>
          <allow_any>auth_admin</allow_any>
          <allow_inactive>auth_admin</allow_inactive>
          <allow_active>auth_admin</allow_active>
        </defaults>
        <annotate key="org.freedesktop.policykit.exec.path">${lib.escapeXML vmCtlHelperPath}</annotate>
      </action>
      <action id="moe.dabney.elysian.subhost.restart">
        <description>Restart the Elysian L1 sub-host VM service and companion daemons non-destructively</description>
        <message>Authentication is required to restart the Elysian L1 sub-host VM.</message>
        <defaults>
          <allow_any>auth_admin</allow_any>
          <allow_inactive>auth_admin</allow_inactive>
          <allow_active>auth_admin</allow_active>
        </defaults>
        <annotate key="org.freedesktop.policykit.exec.path">${lib.escapeXML restartHelperPath}</annotate>
      </action>
    </policyconfig>
  '';

  devUsersJson = builtins.toJSON cfg.devUsers;

  useSerialCollector = cfg.logging.enable && cfg.logging.collectorPackage != null;

  qemuArgs = [
    "-name"
    "elysian-subhost-l1"
    "-enable-kvm"
    "-cpu"
    cpuArg
    "-machine"
    machineArg
    "-smp"
    (toString cfg.vcpus)
    "-m"
    "${toString cfg.memoryMiB}M"
    "-nodefaults"
    "-nographic"
  ]
  ++ (
    if useSerialCollector then
      [
        "-chardev"
        "socket,id=serial0,path=${cfg.logging.socketPath},reconnect-ms=250"
        "-serial"
        "chardev:serial0"
      ]
    else
      [
        "-serial"
        "stdio"
      ]
  )
  ++ [
    "-drive"
    "if=pflash,format=raw,readonly=on,file=${cfg.ovmfCodePath}"
    "-drive"
    "if=pflash,format=raw,file=${varsFile}"
    "-drive"
    "file=${diskPath},format=raw,if=none,id=l1nvme,cache=none,aio=native"
    "-device"
    (
      if cfg.bootMode == "uefi-philia093" then
        "nvme,serial=elysian-subhost-l1,drive=l1nvme,bootindex=1"
      else
        "nvme,serial=elysian-subhost-l1,drive=l1nvme"
    )
    "-qmp"
    "unix:${qmpSocket},server=on,wait=off"
    "-device"
    "vhost-vsock-pci,guest-cid=${toString cfg.vsockCid}"
  ]
  ++ lib.optionals cfg.requireTpm2 [
    "-chardev"
    "socket,id=chrtpm,path=${swtpmSocket}"
    "-tpmdev"
    "emulator,id=tpm0,chardev=chrtpm"
    "-device"
    "tpm-tis,tpmdev=tpm0"
  ]
  ++ lib.optionals (cfg.sshForwardPort != null) [
    "-netdev"
    "user,id=l1net,hostfwd=tcp:127.0.0.1:${toString cfg.sshForwardPort}-:22"
    "-device"
    "virtio-net-pci,netdev=l1net"
  ]
  ++ lib.optionals hasSeed [
    "-drive"
    "id=l1seed,if=none,format=raw,readonly=on,file=fat:ro:${seedDir}"
    "-device"
    "virtio-blk-pci,drive=l1seed"
  ]
  ++ lib.optionals (cfg.sharedCacheReadOnlyDir != null) [
    "-object"
    "memory-backend-memfd,id=mem,size=${toString cfg.memoryMiB}M,share=on"
    "-numa"
    "node,memdev=mem"
    "-chardev"
    "socket,id=chrcache,path=${virtiofsSocket}"
    "-device"
    "vhost-user-fs-pci,chardev=chrcache,tag=elysian-cache"
  ]
  ++ lib.optionals (cfg.philia093EfiPath != null && cfg.bootMode != "uefi-philia093") [
    "-drive"
    "id=philiaesp,if=none,format=raw,readonly=on,file=fat:ro:${efiDir}"
    "-device"
    "virtio-blk-pci,drive=philiaesp,bootindex=1"
  ]
  ++ lib.concatMap (bdf: [
    "-device"
    "vfio-pci,host=${bdf}"
  ]) (lib.optionals cfg.hardwarePassthrough.enable cfg.hardwarePassthrough.vfioBdfs)
  ++ lib.optionals cfg.enableVirtioGpu [
    "-device"
    "virtio-gpu-pci"
  ]
  ++ lib.optionals cfg.enableAudio [
    "-audiodev"
    "none,id=aud0"
    "-device"
    "ich9-intel-hda"
    "-device"
    "hda-duplex,audiodev=aud0"
  ]
  ++ cfg.extraQemuArgs;

  directMutableLauncher = pkgs.writeShellApplication {
    name = "elysian-subhost-vm-direct";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnugrep
    ];
    text = ''
      set -euo pipefail
      k=${lib.escapeShellArg mutableKernelPath}
      i=${lib.escapeShellArg mutableInitrdPath}
      c=${lib.escapeShellArg mutableCmdlinePath}
      if [ -L "$k" ] || [ ! -f "$k" ] || [ -L "$i" ] || [ ! -f "$i" ]; then
        echo "elysian-subhost-vm-direct: missing or unsafe mutable boot slot under '${bootCurrentDir}'" >&2
        exit 1
      fi
      cmdline=${lib.escapeShellArg cfg.mutableBootCmdlineSeed}
      if [ -f "$c" ] && [ ! -L "$c" ]; then
        cmdline="$(head -c 4097 "$c")"
      fi
      case "$cmdline" in
        *$'\n'*|*$'\r'*)
          echo "elysian-subhost-vm-direct: unsafe newline in mutable cmdline" >&2
          exit 1
          ;;
      esac
      LC_ALL=C
      if [ -z "$cmdline" ] || [ "''${#cmdline}" -gt 4096 ] || ! [[ "$cmdline" =~ ^[A-Za-z0-9\ _./:=+,-]+$ ]]; then
        echo "elysian-subhost-vm-direct: unsafe mutable cmdline" >&2
        exit 1
      fi
      exec ${lib.escapeShellArg qemuBin} ${lib.escapeShellArgs qemuArgs} \
        -kernel "$k" -initrd "$i" -append "$cmdline"
    '';
  };

  useElysianVmm = cfg.backend == "elysian-vmm";
  elysianVmmBin =
    if cfg.elysianVmmPackage != null then "${cfg.elysianVmmPackage}/bin/elysian-vmm" else "";
  elysianVmmArgs = [
    "--run-rpc"
    "--backend"
    cfg.backend
    "--memory-mib"
    (toString cfg.memoryMiB)
    "--vcpus"
    (toString cfg.vcpus)
    "--vsock-cid"
    (toString cfg.vsockCid)
    "--ssh-port"
    (if cfg.sshForwardPort == null then "none" else toString cfg.sshForwardPort)
    "--rpc-socket"
    cfg.rpcSocketPath
  ]
  ++ lib.optionals (cfg.rpcAuthTokenFile != null) [
    "--auth-token-file"
    cfg.rpcAuthTokenFile
  ]
  ++ lib.optionals hasSeed [
    "--seed-authorized-keys"
    "${seedDir}/authorized_keys"
  ]
  ++ lib.concatMap (id: [
    "--pci-id"
    id
  ]) cfg.hardwarePassthrough.pciIds;
in
{
  options.services.elysianSubhostVm = {
    enable = lib.mkEnableOption "opt-in L1 Elysian sub-host VM with ZFS CoW state and Polkit delegation";

    autoStart = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Start the L1 sub-host VM automatically on boot.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "elysian-subhost";
      description = "Dedicated unprivileged system user running QEMU and swtpm.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "elysian-subhost";
      description = "Primary group owning L1 sub-host sockets and Polkit delegation.";
    };

    devUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Developer usernames added to the elysian-subhost group and delegated Polkit L1 actions.";
    };

    requireAgentsPool = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require stateDir and datasets to reside under /agents/ and agents/.";
    };

    zfsDatasetRoot = lib.mkOption {
      type = lib.types.str;
      default = "agents/elysian/vms";
      description = "Parent ZFS dataset holding L1 VM base images and CoW clones (never rpool).";
    };

    baseDataset = lib.mkOption {
      type = lib.types.str;
      default = "agents/elysian/vms/base";
      description = "Golden base ZFS dataset cloned for the L1 sub-host VM.";
    };

    baseSnapshot = lib.mkOption {
      type = lib.types.str;
      default = "golden";
      description = "Snapshot name on baseDataset used for the active ZFS CoW clone.";
    };

    activeDataset = lib.mkOption {
      type = lib.types.str;
      default = "agents/elysian/vms/subhost-l1";
      description = "Active ZFS CoW clone dataset for the L1 sub-host VM.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/vms";
      description = "Parent host directory holding authorized_keys and sibling VM subdirectories (distinct from vmDir).";
    };

    vmDir = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/vms/subhost-l1";
      description = "Mountpoint subdirectory for the active L1 ZFS CoW clone, disk image, NVRAM, and TPM state (must differ from stateDir).";
    };

    tmpDir = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/vms/subhost-l1/.tmp";
      description = "Per-VM TMPDIR so QEMU and swtpm never spill into /tmp or rpool.";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-subhost";
      description = "Runtime directory under /run holding QMP, swtpm, and seed state.";
    };

    diskImageName = lib.mkOption {
      type = lib.types.str;
      default = "l1-root.raw";
      description = "Raw NVMe backing image filename inside stateDir.";
    };

    memoryMiB = lib.mkOption {
      type = lib.types.int;
      default = 32768;
      description = "Guest RAM allocation in MiB (minimum 4096).";
    };

    vcpus = lib.mkOption {
      type = lib.types.int;
      default = 8;
      description = "Number of vCPUs assigned to the L1 sub-host VM (minimum 2).";
    };

    vsockCid = lib.mkOption {
      type = lib.types.int;
      default = 3;
      description = "vhost-vsock guest CID (minimum 3).";
    };

    sshForwardPort = lib.mkOption {
      type = lib.types.nullOr lib.types.port;
      default = 2222;
      description = "Loopback TCP port forwarded to guest port 22 via SLIRP. Null disables networking.";
    };

    baseImagePackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional Nix package supplying <diskImageName> for golden snapshot seeding.";
    };

    authorizedKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Public ssh-ed25519 keys staged at runtime into /run/elysian-subhost/seed/authorized_keys.";
    };

    authorizedKeysFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional host public authorized_keys path read at runtime (never copied to /nix/store).";
    };

    sharedCacheReadOnlyDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional read-only cache directory shared into L1 via virtiofsd --readonly.";
    };

    secureBoot = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require Secure Boot OVMF configuration (enforces requireTpm2 = true).";
    };

    requireTpm2 = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Attach an emulated TPM 2.0 device backed by swtpm.";
    };

    requireNestedVirt = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Fail closed during prepare if nested virtualization is disabled on x86_64 hosts.";
    };

    kvmModule = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "kvm_amd"
        "kvm_intel"
        "none"
      ];
      default = "auto";
      description = "KVM kernel module to configure and inspect for nested virtualization.";
    };

    enableNestedVirtModprobe = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable nested=1 modprobe option for the configured KVM module.";
    };

    enablePolkitDelegation = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Install pinned Polkit action moe.dabney.elysian.subhost.manage scoped to devUsers.";
    };

    hardwarePassthrough = {
      enable = lib.mkEnableOption "opt-in VFIO PCI passthrough honoring the M28.6 storage denylist";

      pciIds = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Allowed vendor:device IDs for VFIO passthrough (M28.6 storage IDs are unconditionally denied).";
      };

      vfioBdfs = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "PCI BDF addresses passed via vfio-pci when hardwarePassthrough.enable is true.";
      };

      allowGpuOptIn = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Explicit opt-in acknowledgment for discrete GPU passthrough.";
      };
    };

    ovmfCodePath = lib.mkOption {
      type = lib.types.str;
      default =
        if isAarch64 then "${pkgs.OVMF.fd}/FV/AAVMF_CODE.fd" else "${pkgs.OVMF.fd}/FV/OVMF_CODE.fd";
      description = "Read-only UEFI firmware code image path.";
    };

    ovmfVarsTemplatePath = lib.mkOption {
      type = lib.types.str;
      default =
        if isAarch64 then "${pkgs.OVMF.fd}/FV/AAVMF_VARS.fd" else "${pkgs.OVMF.fd}/FV/OVMF_VARS.fd";
      description = "Template UEFI NVRAM variables image copied into stateDir on first setup.";
    };

    philia093EfiPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional PhiLia093 UEFI bootloader binary staged into a read-only FAT ESP.";
    };

    requiredUnits = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = lib.optionals cfg.requireAgentsPool [ "agents-pool.service" ];
      description = "Systemd units required before preparing or starting the L1 sub-host VM.";
    };

    enableVirtioGpu = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Attach a virtual virtio-gpu-pci display adapter to the L1 QEMU guest.";
    };

    enableAudio = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Attach a headless Intel HDA duplex audio device (-audiodev none) to the L1 QEMU guest.";
    };

    extraQemuArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional QEMU command-line arguments appended after the hardened defaults.";
    };

    backend = lib.mkOption {
      type = lib.types.enum [
        "qemu"
        "elysian-vmm"
      ];
      default = "qemu";
      description = "Hypervisor backend: opt-in QEMU fallback or pure-Rust elysian-vmm backend (DAB-1947).";
    };

    elysianVmmPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing the pure-Rust elysian-vmm binary when backend = \"elysian-vmm\".";
    };

    rpcSocketPath = lib.mkOption {
      type = lib.types.str;
      default = "${cfg.runtimeDir}/vmm-rpc.sock";
      description = "Authenticated 0600 Unix domain socket path for elysian-vmm control RPC triggers.";
    };

    rpcAuthTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Runtime path to a regular 0600/0400 hex bearer token file for elysian-vmm RPC authentication.";
    };

    bootMode = lib.mkOption {
      type = lib.types.enum [
        "direct-mutable"
        "uefi-philia093"
        "legacy-extra-args"
      ];
      default = "legacy-extra-args";
      description = "L1 boot strategy: legacy-extra-args (backwards compatible), direct-mutable (ZFS-backed mutable boot/current slot), or uefi-philia093 (OVMF + writable PhiLia093 ESP on l1-root.raw).";
    };

    mutableBootKernelSeed = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional one-time seed kernel path copied into <vmDir>/boot/current/kernel only if absent.";
    };

    mutableBootInitrdSeed = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional one-time seed initrd path copied into <vmDir>/boot/current/initrd only if absent.";
    };

    mutableBootCmdlineSeed = lib.mkOption {
      type = lib.types.str;
      default = "console=ttyS0,115200 root=/dev/nvme0n1p2";
      description = "Default kernel command line seeded once into <vmDir>/boot/current/cmdline when absent.";
    };

    polkitHelpers = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      internal = true;
      readOnly = true;
      default = {
        reset = resetHelperPath;
        enrollKey = enrollKeyHelperPath;
        updateBoot = updateBootHelperPath;
        vmCtl = vmCtlHelperPath;
        restart = restartHelperPath;
      };
      description = "Internal exact /nix/store paths of the pinned Polkit helper executables.";
    };

    logging = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable dedicated rotating L1 serial console log collection (elysian-subhost-logd).";
      };

      logDir = lib.mkOption {
        type = lib.types.str;
        default = "${cfg.stateDir}/logs";
        description = "Persistent directory holding rotated L1 boot logs (distinct from vmDir so ZFS rollbacks preserve logs).";
      };

      socketPath = lib.mkOption {
        type = lib.types.str;
        default = "${cfg.runtimeDir}/serial.sock";
        description = "Unix stream socket under runtimeDir connecting QEMU serial0 to elysian-subhost-logd.";
      };

      maxBootMiB = lib.mkOption {
        type = lib.types.int;
        default = 16;
        description = "Maximum size in MiB written to any single L1 boot log before draining only.";
      };

      maxTotalMiB = lib.mkOption {
        type = lib.types.int;
        default = 256;
        description = "Maximum aggregate size in MiB across all retained L1 boot logs.";
      };

      maxBoots = lib.mkOption {
        type = lib.types.int;
        default = 20;
        description = "Maximum number of rotated L1 boot log files retained.";
      };

      repeatBurst = lib.mkOption {
        type = lib.types.int;
        default = 5;
        description = "Consecutive identical lines emitted verbatim before repeat suppression begins.";
      };

      repeatSummarySeconds = lib.mkOption {
        type = lib.types.int;
        default = 10;
        description = "Interval in seconds between periodic repeat-suppression summary lines.";
      };

      collectorPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Package providing elysian-dev-env (used to run elysian-subhost-logd).";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeDataset cfg.zfsDatasetRoot;
        message = "services.elysianSubhostVm.zfsDatasetRoot must avoid rpool, traversal, and '.zfs'.";
      }
      {
        assertion = isSafeDataset cfg.baseDataset && lib.hasPrefix "${cfg.zfsDatasetRoot}/" cfg.baseDataset;
        message = "services.elysianSubhostVm.baseDataset must be a child dataset of zfsDatasetRoot.";
      }
      {
        assertion =
          isSafeDataset cfg.activeDataset
          && lib.hasPrefix "${cfg.zfsDatasetRoot}/" cfg.activeDataset
          && cfg.activeDataset != cfg.baseDataset;
        message = "services.elysianSubhostVm.activeDataset must be a child dataset of zfsDatasetRoot distinct from baseDataset.";
      }
      {
        assertion = isSafeSnapshotName cfg.baseSnapshot;
        message = "services.elysianSubhostVm.baseSnapshot may contain only [A-Za-z0-9._-].";
      }
      {
        assertion = isSafeStateDir cfg.stateDir;
        message = "services.elysianSubhostVm.stateDir violates the M28.6 host/storage denylist.";
      }
      {
        assertion = isSafeStateDir cfg.vmDir;
        message = "services.elysianSubhostVm.vmDir violates the M28.6 host/storage denylist.";
      }
      {
        assertion = cfg.vmDir != cfg.stateDir;
        message = "services.elysianSubhostVm.vmDir must be distinct from parent stateDir so the ZFS clone mountpoint does not shadow authorized_keys.";
      }
      {
        assertion = isSafeStateDir cfg.tmpDir;
        message = "services.elysianSubhostVm.tmpDir violates the M28.6 host/storage denylist.";
      }
      {
        assertion = isSafeRunPath cfg.runtimeDir;
        message = "services.elysianSubhostVm.runtimeDir must live under /run/ without traversal.";
      }
      {
        assertion = isSafeFileName cfg.diskImageName;
        message = "services.elysianSubhostVm.diskImageName must be a plain filename without path separators.";
      }
      {
        assertion = cfg.memoryMiB >= 4096;
        message = "services.elysianSubhostVm.memoryMiB must be at least 4096 MiB.";
      }
      {
        assertion = cfg.vcpus >= 2;
        message = "services.elysianSubhostVm.vcpus must be at least 2.";
      }
      {
        assertion = cfg.vsockCid >= 3;
        message = "services.elysianSubhostVm.vsockCid must be >= 3.";
      }
      {
        assertion =
          cfg.sshForwardPort == null || (cfg.sshForwardPort >= 1024 && cfg.sshForwardPort <= 65535);
        message = "services.elysianSubhostVm.sshForwardPort must be null or an unprivileged TCP port (1024..65535).";
      }
      {
        assertion = builtins.all isSafeUsername cfg.devUsers;
        message = "services.elysianSubhostVm.devUsers must contain valid POSIX usernames.";
      }
      {
        assertion = builtins.all isValidEd25519PublicKey cfg.authorizedKeys;
        message = "services.elysianSubhostVm.authorizedKeys may contain only plain ssh-ed25519 or sk-ssh-ed25519@openssh.com public keys.";
      }
      {
        assertion = cfg.authorizedKeysFile == null || isSafeAuthorizedKeysPath cfg.authorizedKeysFile;
        message = "services.elysianSubhostVm.authorizedKeysFile must be a public-key path outside denied directories and private-key filenames.";
      }
      {
        assertion = cfg.sharedCacheReadOnlyDir == null || isSafeSharedCachePath cfg.sharedCacheReadOnlyDir;
        message = "services.elysianSubhostVm.sharedCacheReadOnlyDir violates path safety rules.";
      }
      {
        assertion = !cfg.secureBoot || cfg.requireTpm2;
        message = "services.elysianSubhostVm.secureBoot requires requireTpm2 = true.";
      }
      {
        assertion =
          cfg.philia093EfiPath == null
          || (isSafeAbsPath cfg.philia093EfiPath && !(matchesDeniedPrefix cfg.philia093EfiPath));
        message = "services.elysianSubhostVm.philia093EfiPath must be a safe absolute path.";
      }
      {
        assertion = builtins.all isAllowedPciId cfg.hardwarePassthrough.pciIds;
        message = "services.elysianSubhostVm.hardwarePassthrough.pciIds must be valid vendor:device IDs and must not match M28.6 denied storage controllers (144d:a80a, 144d:a80c).";
      }
      {
        assertion =
          !cfg.enablePolkitDelegation
          || (
            isSafeStoreHelper resetHelperPath
            && isSafeStoreHelper enrollKeyHelperPath
            && isSafeStoreHelper updateBootHelperPath
            && isSafeStoreHelper vmCtlHelperPath
            && isSafeStoreHelper restartHelperPath
          );
        message = "services.elysianSubhostVm Polkit helper paths must be pinned under /nix/store/.";
      }
      {
        assertion =
          cfg.mutableBootKernelSeed == null
          || (isSafeAbsPath cfg.mutableBootKernelSeed && !(matchesDeniedPrefix cfg.mutableBootKernelSeed));
        message = "services.elysianSubhostVm.mutableBootKernelSeed must be a safe absolute path outside denied host prefixes.";
      }
      {
        assertion =
          cfg.mutableBootInitrdSeed == null
          || (isSafeAbsPath cfg.mutableBootInitrdSeed && !(matchesDeniedPrefix cfg.mutableBootInitrdSeed));
        message = "services.elysianSubhostVm.mutableBootInitrdSeed must be a safe absolute path outside denied host prefixes.";
      }
      {
        assertion =
          cfg.mutableBootCmdlineSeed != ""
          && builtins.stringLength cfg.mutableBootCmdlineSeed <= 4096
          && builtins.match "[A-Za-z0-9 _./:=+,-]+" cfg.mutableBootCmdlineSeed != null;
        message = "services.elysianSubhostVm.mutableBootCmdlineSeed must be printable ASCII without shell metacharacters.";
      }
      {
        assertion = !cfg.logging.enable || isSafeStateDir cfg.logging.logDir;
        message = "services.elysianSubhostVm.logging.logDir violates the M28.6 host/storage denylist.";
      }
      {
        assertion = !cfg.logging.enable || cfg.logging.logDir != cfg.vmDir;
        message = "services.elysianSubhostVm.logging.logDir must be distinct from vmDir so ZFS CoW rollbacks preserve boot logs.";
      }
      {
        assertion =
          !cfg.logging.enable
          || (
            isSafeRunPath cfg.logging.socketPath && lib.hasPrefix "/run/elysian-subhost/" cfg.logging.socketPath
          );
        message = "services.elysianSubhostVm.logging.socketPath must live under /run/elysian-subhost/ without traversal.";
      }
      {
        assertion =
          !cfg.logging.enable
          || (
            cfg.logging.maxBootMiB >= 1
            && cfg.logging.maxTotalMiB >= cfg.logging.maxBootMiB
            && cfg.logging.maxBoots >= 1
            && cfg.logging.repeatBurst >= 1
            && cfg.logging.repeatSummarySeconds >= 1
          );
        message = "services.elysianSubhostVm.logging numeric bounds must be positive with maxTotalMiB >= maxBootMiB.";
      }
      {
        assertion = !useElysianVmm || cfg.elysianVmmPackage != null;
        message = "services.elysianSubhostVm.elysianVmmPackage must be set when backend = \"elysian-vmm\".";
      }
      {
        assertion =
          !useElysianVmm
          || (
            isSafeAbsPath cfg.rpcSocketPath
            && !(matchesDeniedPrefix cfg.rpcSocketPath)
            && builtins.stringLength cfg.rpcSocketPath <= 108
            && (
              lib.hasPrefix "/run/elysian-subhost/" cfg.rpcSocketPath
              || lib.hasPrefix "/agents/elysian/vms/" cfg.rpcSocketPath
            )
          );
        message = "services.elysianSubhostVm.rpcSocketPath must be <= 108 bytes under /run/elysian-subhost/ or /agents/elysian/vms/ without traversal.";
      }
      {
        assertion = !useElysianVmm || cfg.rpcAuthTokenFile != null;
        message = "services.elysianSubhostVm.rpcAuthTokenFile must be set when backend = \"elysian-vmm\".";
      }
      {
        assertion =
          cfg.rpcAuthTokenFile == null
          || (isSafeAbsPath cfg.rpcAuthTokenFile && !(matchesDeniedPrefix cfg.rpcAuthTokenFile));
        message = "services.elysianSubhostVm.rpcAuthTokenFile must be a safe runtime path outside denied prefixes and /nix/store.";
      }
    ];

    boot.extraModprobeConfig = lib.mkIf (
      cfg.enableNestedVirtModprobe && (detectedKvmModule == "kvm_amd" || detectedKvmModule == "kvm_intel")
    ) (lib.mkAfter "options ${detectedKvmModule} nested=1");

    users.groups.${cfg.group} = {
      members = cfg.devUsers;
    };
    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      extraGroups = [ "kvm" ];
      home = cfg.vmDir;
      createHome = false;
      description = "Unprivileged L1 Elysian sub-host lab VM service user";
    };

    security.polkit.enable = lib.mkIf cfg.enablePolkitDelegation true;
    security.polkit.extraConfig = lib.mkIf cfg.enablePolkitDelegation ''
      polkit.addRule(function(action, subject) {
        var allowedUsers = ${devUsersJson};
        var allowedSubject =
          subject.active &&
          subject.local &&
          (subject.isInGroup(${builtins.toJSON cfg.group}) || allowedUsers.indexOf(subject.user) !== -1);
        if (!allowedSubject) {
          return;
        }
        if (action.id === "moe.dabney.elysian.subhost.lifecycle") {
          return polkit.Result.YES;
        }
        var allowedActions = [
          "moe.dabney.elysian.subhost.manage",
          "moe.dabney.elysian.subhost.enroll-key",
          "moe.dabney.elysian.subhost.update-boot",
          "moe.dabney.elysian.subhost.restart"
        ];
        if (allowedActions.indexOf(action.id) !== -1) {
          return polkit.Result.AUTH_SELF_KEEP;
        }
      });
    '';

    systemd.tmpfiles.rules = [
      "d ${cfg.runtimeDir} 0750 ${cfg.user} ${cfg.group} -"
    ]
    ++ lib.optional cfg.logging.enable "d ${cfg.logging.logDir} 0750 ${cfg.user} ${cfg.group} -"
    ++ lib.optionals cfg.logging.enable (
      lib.concatMap (u: [
        "a+ ${cfg.stateDir} - - - - u:${u}:--x"
        "a+ ${cfg.logging.logDir} - - - - d:u:${u}:r-x"
        "A+ ${cfg.logging.logDir} - - - - u:${u}:r-X"
      ]) cfg.devUsers
    );

    environment.systemPackages =
      sshHelper
      ++ [
        resetHelper
        enrollKeyHelper
        updateBootHelper
        vmCtlHelper
        restartHelper
        l1UpdateHelper
      ]
      ++ lib.optional cfg.enablePolkitDelegation polkitActionXml;

    systemd.services = {
      elysian-subhost-prepare = {
        description = "Verify pool, nested virt, and ZFS CoW clone for L1 Elysian sub-host VM";
        requires = cfg.requiredUnits;
        after = [ "systemd-tmpfiles-setup.service" ] ++ cfg.requiredUnits;
        path = [
          config.boot.zfs.package
          pkgs.coreutils
          pkgs.gawk
          pkgs.gnugrep
          pkgs.util-linux
        ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        script = ''
          set -euo pipefail
          ${lib.optionalString cfg.requireAgentsPool ''
            probe=${lib.escapeShellArg cfg.vmDir}
            while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
              probe="$(dirname "$probe")"
            done
            src="$(findmnt -n -o SOURCE --target "$probe" || true)"
            case "$src" in
              agents/*) ;;
              *)
                echo "elysian-subhost-prepare: refusing unmounted /agents path '${cfg.vmDir}' (probe='$probe', source='$src')" >&2
                exit 1
                ;;
            esac
          ''}
          ${lib.optionalString
            (cfg.requireNestedVirt && (detectedKvmModule == "kvm_amd" || detectedKvmModule == "kvm_intel"))
            ''
              nested_path="/sys/module/${detectedKvmModule}/parameters/nested"
              if [ ! -r "$nested_path" ]; then
                echo "elysian-subhost-prepare: $nested_path missing" >&2
                exit 1
              fi
              nested_val="$(cat "$nested_path")"
              case "$nested_val" in
                1|Y|y) ;;
                *)
                  echo "elysian-subhost-prepare: ${detectedKvmModule}.nested is '$nested_val', expected 1/Y" >&2
                  exit 1
                  ;;
              esac
            ''
          }
          ${lib.optionalString (cfg.baseImagePackage != null) ''
            base_ds=${lib.escapeShellArg cfg.baseDataset}
            base_snap=${lib.escapeShellArg "${cfg.baseDataset}@${cfg.baseSnapshot}"}
            ${lib.optionalString cfg.requireAgentsPool ''
              base_probe=${lib.escapeShellArg "/${cfg.baseDataset}"}
              while [ ! -e "$base_probe" ] && [ "$base_probe" != "/" ]; do
                base_probe="$(dirname "$base_probe")"
              done
              base_src="$(findmnt -n -o SOURCE --target "$base_probe" || true)"
              case "$base_src" in
                agents/*) ;;
                *)
                  echo "elysian-subhost-prepare: refusing unmounted base dataset parent (probe='$base_probe', source='$base_src')" >&2
                  exit 1
                  ;;
              esac
            ''}
            if ! zfs list -H "$base_ds" >/dev/null 2>&1; then
              zfs create -o mountpoint=${lib.escapeShellArg "/${cfg.baseDataset}"} "$base_ds"
            fi
            if ! zfs list -H -t snapshot "$base_snap" >/dev/null 2>&1; then
              src_img=${lib.escapeShellArg "${cfg.baseImagePackage}/${cfg.diskImageName}"}
              if [ ! -f "$src_img" ]; then
                echo "elysian-subhost-prepare: baseImagePackage missing '$src_img'" >&2
                exit 1
              fi
              base_mnt="$(zfs get -H -o value mountpoint "$base_ds")"
              case "$base_mnt" in
                ${if cfg.requireAgentsPool then "/agents/*" else "/*"}) ;;
                *)
                  echo "elysian-subhost-prepare: refusing unexpected base mountpoint '$base_mnt'" >&2
                  exit 1
                  ;;
              esac
              dst_img="$base_mnt/${cfg.diskImageName}"
              if [ -L "$dst_img" ]; then
                echo "elysian-subhost-prepare: refusing symlink base image '$dst_img'" >&2
                exit 1
              fi
              tmp_img="$(mktemp "$base_mnt/.${cfg.diskImageName}.tmp.XXXXXX")"
              trap 'rm -f "$tmp_img"' EXIT
              src_sha="$(sha256sum "$src_img" | awk '{print $1}')"
              cp --reflink=auto "$src_img" "$tmp_img"
              dst_sha="$(sha256sum "$tmp_img" | awk '{print $1}')"
              if [ "$src_sha" != "$dst_sha" ]; then
                echo "elysian-subhost-prepare: sha256 mismatch copying base image" >&2
                exit 1
              fi
              chown ${lib.escapeShellArg "${cfg.user}:${cfg.group}"} "$tmp_img"
              chmod 0640 "$tmp_img"
              mv -f "$tmp_img" "$dst_img"
              trap - EXIT
              zfs snapshot -o org.elysian:image-path=${lib.escapeShellArg "${cfg.baseImagePackage}"} "$base_snap"
            fi
          ''}
          if ! zfs list -H ${lib.escapeShellArg cfg.activeDataset} >/dev/null 2>&1; then
            snap=${lib.escapeShellArg "${cfg.baseDataset}@${cfg.baseSnapshot}"}
            if ! zfs list -H -t snapshot "$snap" >/dev/null 2>&1; then
              echo "elysian-subhost-prepare: golden snapshot '$snap' not found" >&2
              exit 1
            fi
            zfs clone -o mountpoint=${lib.escapeShellArg cfg.vmDir} "$snap" ${lib.escapeShellArg cfg.activeDataset}
          fi
          install -d -m 0750 -o root -g ${lib.escapeShellArg cfg.group} \
            ${lib.escapeShellArg cfg.vmDir} \
            ${lib.escapeShellArg efiDir}
          install -d -m 0750 -o ${lib.escapeShellArg cfg.user} -g ${lib.escapeShellArg cfg.group} \
            ${lib.escapeShellArg tpmStateDir} \
            ${lib.escapeShellArg cfg.tmpDir}
          if [ -L ${lib.escapeShellArg diskPath} ]; then
            echo "elysian-subhost-prepare: refusing symlink disk image '${diskPath}'" >&2
            exit 1
          fi
          if [ -f ${lib.escapeShellArg diskPath} ]; then
            chown ${lib.escapeShellArg "${cfg.user}:${cfg.group}"} ${lib.escapeShellArg diskPath}
            chmod 0640 ${lib.escapeShellArg diskPath}
          fi
          if [ ! -f ${lib.escapeShellArg varsFile} ]; then
            install -m 0640 -o ${lib.escapeShellArg cfg.user} -g ${lib.escapeShellArg cfg.group} \
              ${lib.escapeShellArg cfg.ovmfVarsTemplatePath} \
              ${lib.escapeShellArg varsFile}
          fi
          ${lib.optionalString hasSeed ''
            install -d -m 0750 -o ${lib.escapeShellArg cfg.user} -g ${lib.escapeShellArg cfg.group} ${lib.escapeShellArg seedDir}
            rm -f ${lib.escapeShellArg "${seedDir}/authorized_keys"}
            printf 'elysian-l1-seed\n' > ${lib.escapeShellArg "${seedDir}/seed.txt"}
            chown ${lib.escapeShellArg "${cfg.user}:${cfg.group}"} ${lib.escapeShellArg "${seedDir}/seed.txt"}
            chmod 0640 ${lib.escapeShellArg "${seedDir}/seed.txt"}
            : > ${lib.escapeShellArg "${seedDir}/authorized_keys"}
            ${lib.optionalString (cfg.authorizedKeys != [ ]) ''
              cat ${lib.escapeShellArg "${staticAuthorizedKeysFile}"} >> ${lib.escapeShellArg "${seedDir}/authorized_keys"}
            ''}
            ${lib.optionalString (cfg.authorizedKeysFile != null) ''
              if [ -L ${lib.escapeShellArg cfg.authorizedKeysFile} ]; then
                echo "elysian-subhost-prepare: WARNING refusing symlink authorizedKeysFile" >&2
              elif [ -f ${lib.escapeShellArg cfg.authorizedKeysFile} ]; then
                grep -E '^(ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]{20,}={0,2}( [A-Za-z0-9._@:+-][A-Za-z0-9._@:+ -]*)?$' \
                  ${lib.escapeShellArg cfg.authorizedKeysFile} \
                  >> ${lib.escapeShellArg "${seedDir}/authorized_keys"} || true
              fi
            ''}
            chown ${lib.escapeShellArg "${cfg.user}:${cfg.group}"} ${lib.escapeShellArg "${seedDir}/authorized_keys"}
            chmod 0640 ${lib.escapeShellArg "${seedDir}/authorized_keys"}
          ''}
          ${lib.optionalString (cfg.philia093EfiPath != null) ''
            install -d -m 0750 -o root -g ${lib.escapeShellArg cfg.group} \
              ${lib.escapeShellArg "${efiDir}/EFI/BOOT"}
            install -m 0644 -o root -g ${lib.escapeShellArg cfg.group} \
              ${lib.escapeShellArg cfg.philia093EfiPath} \
              ${lib.escapeShellArg "${efiDir}/EFI/BOOT/BOOTX64.EFI"}
          ''}
          ${lib.optionalString (cfg.bootMode == "direct-mutable") ''
            install -d -m 0750 -o root -g ${lib.escapeShellArg cfg.group} \
              ${lib.escapeShellArg bootDir} \
              ${lib.escapeShellArg bootCurrentDir}
            ${lib.optionalString (cfg.mutableBootKernelSeed != null) ''
              if [ ! -e ${lib.escapeShellArg mutableKernelPath} ] && [ -f ${lib.escapeShellArg cfg.mutableBootKernelSeed} ]; then
                install -m 0640 -o root -g ${lib.escapeShellArg cfg.group} \
                  ${lib.escapeShellArg cfg.mutableBootKernelSeed} \
                  ${lib.escapeShellArg mutableKernelPath}
              fi
            ''}
            ${lib.optionalString (cfg.mutableBootInitrdSeed != null) ''
              if [ ! -e ${lib.escapeShellArg mutableInitrdPath} ] && [ -f ${lib.escapeShellArg cfg.mutableBootInitrdSeed} ]; then
                install -m 0640 -o root -g ${lib.escapeShellArg cfg.group} \
                  ${lib.escapeShellArg cfg.mutableBootInitrdSeed} \
                  ${lib.escapeShellArg mutableInitrdPath}
              fi
            ''}
            if [ ! -e ${lib.escapeShellArg mutableCmdlinePath} ]; then
              printf '%s\n' ${lib.escapeShellArg cfg.mutableBootCmdlineSeed} > ${lib.escapeShellArg mutableCmdlinePath}
              chown root:${lib.escapeShellArg cfg.group} ${lib.escapeShellArg mutableCmdlinePath}
              chmod 0640 ${lib.escapeShellArg mutableCmdlinePath}
            fi
          ''}
          local_snap=${lib.escapeShellArg "${cfg.activeDataset}@${cfg.baseSnapshot}"}
          if zfs list -H ${lib.escapeShellArg cfg.activeDataset} >/dev/null 2>&1 \
            && ! zfs list -H -t snapshot "$local_snap" >/dev/null 2>&1; then
            zfs snapshot "$local_snap"
          fi
        '';
      };

      elysian-subhost-swtpm = lib.mkIf cfg.requireTpm2 {
        description = "TPM 2.0 emulator (swtpm) for L1 Elysian sub-host VM";
        requires = [ "elysian-subhost-prepare.service" ];
        after = [ "elysian-subhost-prepare.service" ];
        partOf = [ "elysian-subhost-vm.service" ];
        environment.TMPDIR = cfg.tmpDir;
        serviceConfig = {
          User = cfg.user;
          Group = cfg.group;
          RuntimeDirectory = runtimeDirName;
          RuntimeDirectoryMode = "0750";
          RuntimeDirectoryPreserve = "yes";
          ExecStartPre = "${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg swtpmSocket}";
          ExecStart = "${pkgs.swtpm}/bin/swtpm socket --tpm2 --tpmstate dir=${tpmStateDir} --ctrl type=unixio,path=${swtpmSocket},mode=0660 --terminate";
          Restart = "on-failure";
          RestartSec = "5s";
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = true;
          NoNewPrivileges = true;
          CapabilityBoundingSet = "";
          RestrictSUIDSGID = true;
          RestrictNamespaces = true;
          ReadWritePaths = [
            tpmStateDir
            cfg.tmpDir
            cfg.runtimeDir
          ];
        };
      };

      elysian-subhost-virtiofsd = lib.mkIf (cfg.sharedCacheReadOnlyDir != null) {
        description = "Read-only virtiofsd cache share for L1 Elysian sub-host VM";
        requires = [ "elysian-subhost-prepare.service" ];
        after = [ "elysian-subhost-prepare.service" ];
        partOf = [ "elysian-subhost-vm.service" ];
        environment.TMPDIR = cfg.tmpDir;
        serviceConfig = {
          User = cfg.user;
          Group = cfg.group;
          RuntimeDirectory = runtimeDirName;
          RuntimeDirectoryMode = "0750";
          RuntimeDirectoryPreserve = "yes";
          ExecStartPre = "${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg virtiofsSocket}";
          ExecStart = lib.escapeShellArgs [
            "${pkgs.virtiofsd}/bin/virtiofsd"
            "--socket-path=${virtiofsSocket}"
            "--shared-dir=${cfg.sharedCacheReadOnlyDir}"
            "--sandbox=none"
            "--readonly"
            "--seccomp=kill"
            "--cache=auto"
          ];
          Restart = "on-failure";
          RestartSec = "5s";
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = true;
          NoNewPrivileges = true;
          CapabilityBoundingSet = "";
          RestrictSUIDSGID = true;
          RestrictNamespaces = true;
          BindReadOnlyPaths = [ cfg.sharedCacheReadOnlyDir ];
          ReadWritePaths = [
            cfg.tmpDir
            cfg.runtimeDir
          ];
        };
      };

      elysian-subhost-logd = lib.mkIf useSerialCollector {
        description = "Rotating L1 serial console log collector for Elysian sub-host VM";
        requires = [ "systemd-tmpfiles-setup.service" ];
        after = [ "systemd-tmpfiles-setup.service" ];
        before = [ "elysian-subhost-vm.service" ];
        serviceConfig = {
          Type = "notify";
          User = cfg.user;
          Group = cfg.group;
          UMask = "0027";
          RuntimeDirectory = runtimeDirName;
          RuntimeDirectoryMode = "0750";
          RuntimeDirectoryPreserve = "yes";
          ExecStart = lib.escapeShellArgs [
            (lib.getExe cfg.logging.collectorPackage)
            "log-collector"
            "--socket"
            cfg.logging.socketPath
            "--log-dir"
            cfg.logging.logDir
            "--max-boot-bytes"
            (toString (cfg.logging.maxBootMiB * 1024 * 1024))
            "--max-total-bytes"
            (toString (cfg.logging.maxTotalMiB * 1024 * 1024))
            "--max-boots"
            (toString cfg.logging.maxBoots)
            "--repeat-burst"
            (toString cfg.logging.repeatBurst)
            "--repeat-summary-secs"
            (toString cfg.logging.repeatSummarySeconds)
          ];
          Restart = "on-failure";
          RestartSec = "2s";
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = true;
          NoNewPrivileges = true;
          CapabilityBoundingSet = "";
          RestrictSUIDSGID = true;
          RestrictNamespaces = true;
          ReadWritePaths = [
            cfg.logging.logDir
            cfg.runtimeDir
          ];
        };
      };

      elysian-subhost-vm = {
        description =
          if useElysianVmm then
            "L1 Elysian sub-host lab VM (pure-Rust elysian-vmm + authenticated RPC)"
          else
            "L1 Elysian sub-host lab VM (QEMU/KVM + ZFS CoW + QMP)";
        requires = [
          "elysian-subhost-prepare.service"
        ]
        ++ lib.optional cfg.requireTpm2 "elysian-subhost-swtpm.service"
        ++ lib.optional (cfg.sharedCacheReadOnlyDir != null) "elysian-subhost-virtiofsd.service"
        ++ lib.optional useSerialCollector "elysian-subhost-logd.service";
        after = [
          "elysian-subhost-prepare.service"
        ]
        ++ lib.optional cfg.requireTpm2 "elysian-subhost-swtpm.service"
        ++ lib.optional (cfg.sharedCacheReadOnlyDir != null) "elysian-subhost-virtiofsd.service"
        ++ lib.optional useSerialCollector "elysian-subhost-logd.service";
        wantedBy = lib.optional cfg.autoStart "multi-user.target";
        environment.TMPDIR = cfg.tmpDir;
        serviceConfig = {
          User = cfg.user;
          Group = cfg.group;
          RuntimeDirectory = runtimeDirName;
          RuntimeDirectoryMode = "0750";
          RuntimeDirectoryPreserve = "yes";
          ExecStartPre = lib.mkIf (
            !useElysianVmm && companionUnits != [ ]
          ) "${socketWaitScript}/bin/elysian-subhost-wait-sockets";
          ExecStart =
            if useElysianVmm then
              lib.escapeShellArgs ([ elysianVmmBin ] ++ elysianVmmArgs)
            else if cfg.bootMode == "direct-mutable" then
              "${directMutableLauncher}/bin/elysian-subhost-vm-direct"
            else
              lib.escapeShellArgs ([ qemuBin ] ++ qemuArgs);
          Restart = "no";
          TimeoutStopSec = "30s";
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = false;
          PrivateUsers = false;
          NoNewPrivileges = true;
          CapabilityBoundingSet = "";
          RestrictSUIDSGID = true;
          DevicePolicy = "closed";
          DeviceAllow = [
            "/dev/kvm rw"
            "/dev/vhost-vsock rw"
            "/dev/net/tun rw"
            "/dev/null rw"
            "/dev/zero rw"
            "/dev/urandom r"
            "/dev/random r"
            "char-pts rw"
          ];
          ReadWritePaths = [
            cfg.vmDir
            cfg.tmpDir
            cfg.runtimeDir
          ];
        }
        // lib.optionalAttrs useSerialCollector {
          LogRateLimitIntervalSec = "30s";
          LogRateLimitBurst = 100;
        };
      };
    };
  };
}
