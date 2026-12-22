# Opt-in least-privilege unprivileged RR/UDB time-travel debugging module (`DAB-733`).
#
# Safety invariants:
#   - `elysian.debugging.unprivilegedRr.enable` defaults to `false`.
#   - Dedicated `elysian-ttd` group with zero root, SUID, or CAP_SYS_ADMIN elevation.
#   - Enforces `perf_event_paranoid >= 1` and `yama.ptrace_scope >= 1`.
#   - Policy wrapper strictly mandates `exclude_kernel = 1`, `exclude_hv = 1`,
#     `PR_SET_DUMPABLE == 1`, same-UID descendant-only ptrace, and unconditional
#     denial on SUID/SGID and `eac-lockdown` protected targets.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.debugging.unprivilegedRr;

  policyAttr = {
    schema = "elysian-unpriv-rr-policy/v1";
    group = cfg.group;
    require_group_membership = cfg.requireGroupMembership;
    perf_event_paranoid = cfg.perfEventParanoid;
    ptrace_scope = cfg.ptraceScope;
    exclude_kernel = if cfg.requireExcludeKernel then 1 else 0;
    exclude_hv = if cfg.requireExcludeHv then 1 else 0;
    require_pr_set_dumpable = if cfg.requireDumpable then 1 else 0;
    ptrace_relation = "same-uid-descendant";
    deny_suid_sgid = true;
    deny_elevated_caps = true;
    eac_lockdown_action = if cfg.refuseEacLockdown then "deny" else "allow";
    max_trace_bytes = cfg.maxTraceBytes;
    max_sample_period = cfg.maxSamplePeriod;
    allowed_events = [
      "rcb_retired_cond_branches"
      "branches"
      "instructions"
    ];
  };

  policyFile = pkgs.writeText "unpriv-rr-policy.json" (builtins.toJSON policyAttr);

  wrapperScript = pkgs.writeShellApplication {
    name = "elysian-rr-wrap";
    runtimeInputs = [ cfg.package ];
    text = ''
      exec rr-ttd-oracle wrap --policy "${policyFile}" "$@"
    '';
  };
in
{
  options.elysian.debugging.unprivilegedRr = {
    enable = lib.mkEnableOption "least-privilege unprivileged RR/UDB time-travel debugging policy";

    group = lib.mkOption {
      type = lib.types.str;
      default = "elysian-ttd";
      description = "Dedicated unprivileged group allowed to use the scoped RCB PMU and RR/UDB wrapper.";
    };

    allowUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Users added to the unprivileged RR/UDB group.";
    };

    requireGroupMembership = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require callers of the wrapper and policy engine to belong to the dedicated group.";
    };

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../packages/rr-ttd-oracle { };
      description = "Package providing the rr-ttd-oracle policy verifier and replay oracle.";
    };

    perfEventParanoid = lib.mkOption {
      type = lib.types.int;
      default = 1;
      description = "kernel.perf_event_paranoid sysctl value (must be >= 1; never -1 or 0).";
    };

    ptraceScope = lib.mkOption {
      type = lib.types.int;
      default = 1;
      description = "kernel.yama.ptrace_scope sysctl value (must be >= 1; same-UID descendant-only).";
    };

    requireExcludeKernel = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require exclude_kernel = 1 on every PMU/RCB request (must remain true).";
    };

    requireExcludeHv = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require exclude_hv = 1 on every PMU/RCB request (must remain true).";
    };

    requireDumpable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Require PR_SET_DUMPABLE == 1 on attach targets (must remain true).";
    };

    refuseEacLockdown = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Unconditionally deny attach/PMU requests targeting eac-lockdown protected processes.";
    };

    maxTraceBytes = lib.mkOption {
      type = lib.types.int;
      default = 1073741824;
      description = "Maximum per-session trace size in bytes enforced by the policy (default 1 GiB).";
    };

    maxSamplePeriod = lib.mkOption {
      type = lib.types.int;
      default = 10000000;
      description = "Maximum allowed RCB PMU sample period enforced by the wrapper.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.group != "" && cfg.group != "root" && cfg.group != "wheel";
        message = "elysian.debugging.unprivilegedRr.group must be a dedicated non-privileged group (not root/wheel).";
      }
      {
        assertion = cfg.perfEventParanoid >= 1 && cfg.perfEventParanoid <= 4;
        message = "elysian.debugging.unprivilegedRr.perfEventParanoid must be between 1 and 4.";
      }
      {
        assertion = cfg.ptraceScope >= 1 && cfg.ptraceScope <= 3;
        message = "elysian.debugging.unprivilegedRr.ptraceScope must be between 1 and 3.";
      }
      {
        assertion = cfg.requireExcludeKernel;
        message = "elysian.debugging.unprivilegedRr.requireExcludeKernel must remain true.";
      }
      {
        assertion = cfg.requireExcludeHv;
        message = "elysian.debugging.unprivilegedRr.requireExcludeHv must remain true.";
      }
      {
        assertion = cfg.requireDumpable;
        message = "elysian.debugging.unprivilegedRr.requireDumpable must remain true.";
      }
      {
        assertion = cfg.refuseEacLockdown;
        message = "elysian.debugging.unprivilegedRr.refuseEacLockdown must remain true.";
      }
      {
        assertion = cfg.maxTraceBytes > 0;
        message = "elysian.debugging.unprivilegedRr.maxTraceBytes must be positive.";
      }
      {
        assertion = cfg.maxSamplePeriod > 0;
        message = "elysian.debugging.unprivilegedRr.maxSamplePeriod must be positive.";
      }
    ];

    users.groups.${cfg.group} = { };

    users.users = lib.genAttrs cfg.allowUsers (_: {
      extraGroups = [ cfg.group ];
    });

    boot.kernel.sysctl = {
      "kernel.perf_event_paranoid" = cfg.perfEventParanoid;
      "kernel.yama.ptrace_scope" = cfg.ptraceScope;
      "fs.suid_dumpable" = 0;
      "kernel.kptr_restrict" = 2;
      "kernel.unprivileged_bpf_disabled" = 1;
    };

    environment.etc."elysian/unpriv-rr-policy.json".source = policyFile;

    systemd.tmpfiles.rules = [
      "d /run/elysian-ttd 0770 root ${cfg.group} -"
    ];

    environment.systemPackages = [
      cfg.package
      wrapperScript
    ];
  };
}
