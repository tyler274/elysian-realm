//! Argument parsing, multi-call `argv[0]` personality dispatch, and
//! byte-slice input validation for `elynix-cli`.

use std::fmt;

/// Exit code indicating success.
pub const EXIT_OK: u8 = 0;
/// Exit code for general execution failures.
pub const EXIT_GENERAL: u8 = 1;
/// Exit code for CLI usage or validation errors.
pub const EXIT_USAGE: u8 = 2;
/// Exit code for cryptographic, digest, or integrity verification failures.
pub const EXIT_VERIFY: u8 = 3;
/// Exit code for filesystem or I/O failures.
pub const EXIT_IO: u8 = 4;
/// Exit code when live daemon/privileged execution is not yet supported.
pub const EXIT_UNSUPPORTED: u8 = 5;

/// Maximum accepted parallel build job count (`--jobs` / `-j`).
pub const MAX_JOBS: usize = 64;

/// Maximum accepted byte length for validated CLI path/ref arguments.
pub const MAX_ARG_LEN: usize = 4096;

/// Supported drop-in binary personalities selectable via `argv[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliPersonality {
    /// Unified `nix` / `elynix` CLI.
    Nix,
    /// `nix-build`.
    NixBuild,
    /// `nix-instantiate`.
    NixInstantiate,
    /// `nix-eval`.
    NixEval,
    /// `nix-store`.
    NixStore,
    /// `nix-hash`.
    NixHash,
    /// `nix-shell`.
    NixShell,
    /// `nix-env`.
    NixEnv,
    /// `nix-copy-closure`.
    NixCopyClosure,
    /// `nixos-rebuild`.
    NixosRebuild,
    /// `nixos-install`.
    NixosInstall,
    /// `nixos-enter`.
    NixosEnter,
}

impl CliPersonality {
    /// Canonical display name of this personality.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nix => "nix",
            Self::NixBuild => "nix-build",
            Self::NixInstantiate => "nix-instantiate",
            Self::NixEval => "nix-eval",
            Self::NixStore => "nix-store",
            Self::NixHash => "nix-hash",
            Self::NixShell => "nix-shell",
            Self::NixEnv => "nix-env",
            Self::NixCopyClosure => "nix-copy-closure",
            Self::NixosRebuild => "nixos-rebuild",
            Self::NixosInstall => "nixos-install",
            Self::NixosEnter => "nixos-enter",
        }
    }
}

/// Supported hash algorithms for `nix-hash` / `nix hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    /// SHA-256 (default).
    Sha256,
}

/// Hashing mode for `nix-hash` / `nix hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashMode {
    /// Flat byte digest over a file or literal string.
    Flat,
    /// Recursive canonical NAR SHA-256 digest over a path.
    Recursive,
}

/// Sub-action for `nix-env`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvAction {
    /// Query installed profile entries.
    List,
    /// Install an installable or store path.
    Install(String),
    /// Uninstall a named profile entry.
    Uninstall(String),
}

/// Sub-action for `nixos-rebuild`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebuildAction {
    /// Build and activate immediately as next boot default.
    Switch,
    /// Build and register as next boot default without activating.
    Boot,
    /// Build and activate without modifying boot entries.
    Test,
    /// Build configuration derivation only.
    Build,
    /// Evaluate and print planned build steps.
    DryBuild,
    /// Evaluate and print planned activation steps.
    DryActivate,
}

impl RebuildAction {
    /// Canonical sub-action string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Switch => "switch",
            Self::Boot => "boot",
            Self::Test => "test",
            Self::Build => "build",
            Self::DryBuild => "dry-build",
            Self::DryActivate => "dry-activate",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "switch" => Some(Self::Switch),
            "boot" => Some(Self::Boot),
            "test" => Some(Self::Test),
            "build" => Some(Self::Build),
            "dry-build" => Some(Self::DryBuild),
            "dry-activate" => Some(Self::DryActivate),
            _ => None,
        }
    }
}

/// Parsed, validated command ready for execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print help text for a personality.
    Help {
        /// Personality whose usage text is shown.
        personality: CliPersonality,
    },
    /// Print version and crate stack identifier.
    Version,
    /// Evaluate a Nix expression string or file.
    Eval {
        /// Inline Nix expression (`--expr` / `-E`).
        expr: Option<String>,
        /// Path to a `.nix` file.
        file: Option<String>,
        /// Emit canonical JSON output.
        json: bool,
    },
    /// Plan or inspect a derivation build or expression.
    Build {
        /// Path to a `.drv` ATerm file.
        drv_file: Option<String>,
        /// Inline Nix expression to evaluate.
        expr: Option<String>,
        /// Optional result symlink path (`-o` / `--out-link`).
        out_link: Option<String>,
        /// Print plan without executing builders.
        dry_run: bool,
        /// Bounded parallel worker count (`1..=64`).
        jobs: usize,
    },
    /// Parse (and optionally evaluate) a Nix expression or file.
    Instantiate {
        /// Inline Nix expression (`-E` / `--expr`).
        expr: Option<String>,
        /// Path to a `.nix` file.
        file: Option<String>,
        /// Stop after syntax parsing.
        parse_only: bool,
    },
    /// Parse and display metadata for a store path.
    StoreInfo {
        /// Full `/nix/store/<hash>-<name>` path.
        path: String,
    },
    /// Parse and verify a `.narinfo` (and optional `.nar` stream).
    StoreVerify {
        /// Path to `.narinfo` metadata file.
        narinfo_file: String,
        /// Trusted public key string (`name:base64`).
        trusted_key: Option<String>,
        /// Optional path to raw `.nar` bytes to verify.
        nar_file: Option<String>,
    },
    /// Run mark-and-sweep garbage collection over a store snapshot.
    StoreGc {
        /// Report dead paths without mutating.
        dry_run: bool,
        /// Optional store snapshot file path.
        snapshot_file: Option<String>,
    },
    /// List valid paths inside a store snapshot file.
    StoreLs {
        /// Store snapshot file path.
        snapshot_file: String,
    },
    /// Compute SHA-256 hash of a file, directory (NAR), or literal string.
    Hash {
        /// Digest algorithm.
        algo: HashAlgo,
        /// Flat vs recursive NAR mode.
        mode: HashMode,
        /// File or directory path.
        file: Option<String>,
        /// Literal string hashed directly without filesystem I/O.
        literal: Option<String>,
        /// Render in Nix base32 instead of lowercase hex.
        base32: bool,
    },
    /// Dump canonical NAR statistics and SHA-256 for a filesystem path.
    NarDump {
        /// Filesystem path to traverse.
        path: String,
    },
    /// Validate and hash a serialized `.nar` archive file.
    NarVerify {
        /// Path to the `.nar` file.
        file: String,
    },
    /// Parse and print canonical ATerm representation of a `.drv` file.
    DrvShow {
        /// Path to the `.drv` file.
        file: String,
    },
    /// Validate a derivation DAG and print topological build order.
    DrvPlan {
        /// Root derivation path followed by any dependency `.drv` files.
        files: Vec<String>,
    },
    /// Extract metadata from a `flake.nix` and optional `flake.lock`.
    FlakeMetadata {
        /// Path to `flake.nix`.
        file: String,
        /// Optional path to `flake.lock`.
        lock_file: Option<String>,
    },
    /// Render and validate `nix-cache-info` metadata.
    CacheInfo {
        /// Cache priority (`0..=1000`).
        priority: u32,
        /// Store directory prefix.
        store_dir: String,
        /// Whether mass `.narinfo` queries are supported.
        want_mass_query: bool,
    },
    /// Validate a relative binary cache request path.
    CacheVerifyPath {
        /// Relative cache path (e.g. `<hash>.narinfo` or `nar/<hash>.nar`).
        path: String,
    },
    /// Evaluate a shell expression and report isolation policy.
    Shell {
        /// Optional inline expression (`-E` / `--expr`).
        expr: Option<String>,
        /// Optional command string (`--run` / `--command`).
        command: Option<String>,
        /// Pure environment scrubbing mode.
        pure: bool,
    },
    /// Manage user profile packages.
    Env {
        /// Requested `nix-env` action.
        action: EnvAction,
        /// Report plan without mutating profile.
        dry_run: bool,
    },
    /// Validate and plan copying a store closure to a remote target.
    CopyClosure {
        /// Destination store URI or host label.
        target: String,
        /// Store path to copy.
        path: String,
        /// Print plan without network transfer.
        dry_run: bool,
    },
    /// Validate and plan a `nixos-rebuild` operation.
    NixosRebuild {
        /// Rebuild action.
        action: RebuildAction,
        /// Optional flake reference (`--flake`).
        flake_ref: Option<String>,
        /// Print plan without switching host state.
        dry_run: bool,
    },
    /// Validate and plan a `nixos-install` operation.
    NixosInstall {
        /// Target absolute root directory (`--root`).
        root: String,
        /// Optional flake reference (`--flake`).
        flake_ref: Option<String>,
        /// Skip setting a root password.
        no_root_passwd: bool,
        /// Print plan without mutating target root.
        dry_run: bool,
    },
    /// Validate and plan entering a target NixOS root via `nixos-enter`.
    NixosEnter {
        /// Target absolute root directory (`--root`).
        root: String,
        /// Optional command to run inside the root (`-c` / `--command`).
        command: Option<String>,
        /// Print plan without executing chroot/namespace enter.
        dry_run: bool,
    },
}

/// Structured CLI error mapped deterministically to a process exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Process exit code.
    pub exit_code: u8,
    /// Human-readable error message.
    pub message: String,
}

impl CliError {
    /// Construct a usage / validation error (`EXIT_USAGE`).
    #[must_use]
    pub fn usage(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_USAGE,
            message: msg.into(),
        }
    }

    /// Construct a verification failure (`EXIT_VERIFY`).
    #[must_use]
    pub fn verify(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_VERIFY,
            message: msg.into(),
        }
    }

    /// Construct an I/O error (`EXIT_IO`).
    #[must_use]
    pub fn io(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_IO,
            message: msg.into(),
        }
    }

    /// Construct a general error (`EXIT_GENERAL`).
    #[must_use]
    pub fn general(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_GENERAL,
            message: msg.into(),
        }
    }

    /// Construct an explicit unsupported-live-execution error (`EXIT_UNSUPPORTED`).
    #[must_use]
    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_UNSUPPORTED,
            message: msg.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// Extract the final path component of `argv0` without allocating.
#[must_use]
pub fn argv0_basename(argv0: &str) -> &str {
    let bytes = argv0.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            start = i + 1;
        }
        i += 1;
    }
    &argv0[start..]
}

/// Resolve the [`CliPersonality`] from `argv[0]`.
#[must_use]
pub fn personality_from_argv0(argv0: &str) -> CliPersonality {
    match argv0_basename(argv0) {
        "nix-build" => CliPersonality::NixBuild,
        "nix-instantiate" => CliPersonality::NixInstantiate,
        "nix-eval" => CliPersonality::NixEval,
        "nix-store" => CliPersonality::NixStore,
        "nix-hash" => CliPersonality::NixHash,
        "nix-shell" => CliPersonality::NixShell,
        "nix-env" => CliPersonality::NixEnv,
        "nix-copy-closure" => CliPersonality::NixCopyClosure,
        "nixos-rebuild" => CliPersonality::NixosRebuild,
        "nixos-install" => CliPersonality::NixosInstall,
        "nixos-enter" => CliPersonality::NixosEnter,
        _ => CliPersonality::Nix,
    }
}

/// Returns `true` iff `bytes` is bounded and contains no NUL or ASCII control bytes.
#[must_use]
pub fn validate_cli_arg_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_ARG_LEN {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7f {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` iff `jobs` is within `1..=MAX_JOBS`.
#[must_use]
pub const fn is_valid_jobs(jobs: usize) -> bool {
    jobs >= 1 && jobs <= MAX_JOBS
}

/// Validate a bounded parallel job count (`1..=MAX_JOBS`).
pub fn validate_jobs(jobs: usize) -> Result<usize, CliError> {
    if !is_valid_jobs(jobs) {
        return Err(CliError::usage(format!(
            "jobs must be within 1..={MAX_JOBS}, got {jobs}"
        )));
    }
    Ok(jobs)
}

/// Validate an absolute target root directory, rejecting relative paths,
/// NUL/control bytes, and `..` path traversal segments.
pub fn validate_nixos_root(root: &str) -> Result<(), CliError> {
    if !validate_nixos_root_bytes(root.as_bytes()) {
        return Err(CliError::usage(
            "root must be an absolute path without '..' traversal",
        ));
    }
    Ok(())
}

/// Byte-slice predicate backing [`validate_nixos_root`].
#[must_use]
pub fn validate_nixos_root_bytes(bytes: &[u8]) -> bool {
    validate_cli_arg_bytes(bytes) && bytes[0] == b'/' && !has_dotdot_segment(bytes)
}

/// Validate a flake reference, forbidding empty strings, control bytes, and
/// leading `-` flag injection.
pub fn validate_flake_ref(flake_ref: &str) -> Result<(), CliError> {
    if !validate_flake_ref_bytes(flake_ref.as_bytes()) {
        return Err(CliError::usage("invalid flake reference"));
    }
    Ok(())
}

/// Byte-slice predicate backing [`validate_flake_ref`].
#[must_use]
pub fn validate_flake_ref_bytes(bytes: &[u8]) -> bool {
    validate_cli_arg_bytes(bytes) && bytes[0] != b'-'
}

/// Byte-slice scan returning `true` if `path` contains a `..` segment.
fn has_dotdot_segment(bytes: &[u8]) -> bool {
    let mut start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let seg_len = i - start;
            if seg_len == 2 && bytes[start] == b'.' && bytes[start + 1] == b'.' {
                return true;
            }
            start = i + 1;
        }
        i += 1;
    }
    false
}

/// Render concise usage help for a given [`CliPersonality`].
#[must_use]
pub fn usage_for(personality: CliPersonality) -> &'static str {
    match personality {
        CliPersonality::Nix => {
            "usage: elynix <command> [args...]\n\
             commands: eval, build, instantiate, store, hash, nar, drv, flake, cache,\n\
                       shell, env, copy-closure, nixos-rebuild, nixos-install,\n\
                       nixos-enter, version, help\n"
        }
        CliPersonality::NixBuild => {
            "usage: nix-build [--dry-run] [-j N] [-o LINK] (-E EXPR | FILE.drv)\n"
        }
        CliPersonality::NixInstantiate => "usage: nix-instantiate [--parse] (-E EXPR | FILE.nix)\n",
        CliPersonality::NixEval => "usage: nix-eval [--json] (-E EXPR | FILE.nix)\n",
        CliPersonality::NixStore => {
            "usage: nix-store (--info PATH | --verify NARINFO [--trusted-key KEY] [--nar FILE] | --gc [--dry-run] [--snapshot FILE] | --ls SNAPSHOT)\n"
        }
        CliPersonality::NixHash => {
            "usage: nix-hash [--type sha256] [--flat|--recursive] [--base32] (--literal STR | PATH)\n"
        }
        CliPersonality::NixShell => "usage: nix-shell [--pure] [-E EXPR] [--run CMD]\n",
        CliPersonality::NixEnv => "usage: nix-env [--dry-run] (-q | -i PKG | -e PKG)\n",
        CliPersonality::NixCopyClosure => {
            "usage: nix-copy-closure [--dry-run] --to TARGET STORE_PATH\n"
        }
        CliPersonality::NixosRebuild => {
            "usage: nixos-rebuild (switch|boot|test|build|dry-build|dry-activate) [--flake REF] [--dry-run]\n"
        }
        CliPersonality::NixosInstall => {
            "usage: nixos-install [--root DIR] [--flake REF] [--no-root-passwd] [--dry-run]\n"
        }
        CliPersonality::NixosEnter => "usage: nixos-enter [--root DIR] [-c CMD] [--dry-run]\n",
    }
}

/// Parse `args` (including `argv[0]`) into a validated [`Command`].
pub fn parse_args(args: &[String]) -> Result<Command, CliError> {
    let Some((argv0, rest)) = args.split_first() else {
        return Ok(Command::Help {
            personality: CliPersonality::Nix,
        });
    };
    let personality = personality_from_argv0(argv0);
    if rest.is_empty() {
        return Ok(Command::Help { personality });
    }
    if matches!(rest[0].as_str(), "-h" | "--help" | "help") {
        return Ok(Command::Help { personality });
    }
    if matches!(rest[0].as_str(), "-V" | "--version" | "version") {
        return Ok(Command::Version);
    }

    match personality {
        CliPersonality::Nix => parse_unified_nix(rest),
        CliPersonality::NixBuild => parse_build(rest),
        CliPersonality::NixInstantiate => parse_instantiate(rest),
        CliPersonality::NixEval => parse_eval(rest),
        CliPersonality::NixStore => parse_store(rest),
        CliPersonality::NixHash => parse_hash(rest),
        CliPersonality::NixShell => parse_shell(rest),
        CliPersonality::NixEnv => parse_env(rest),
        CliPersonality::NixCopyClosure => parse_copy_closure(rest),
        CliPersonality::NixosRebuild => parse_nixos_rebuild(rest),
        CliPersonality::NixosInstall => parse_nixos_install(rest),
        CliPersonality::NixosEnter => parse_nixos_enter(rest),
    }
}

fn parse_unified_nix(rest: &[String]) -> Result<Command, CliError> {
    let (sub, tail) = rest.split_first().expect("checked non-empty");
    match sub.as_str() {
        "eval" => parse_eval(tail),
        "build" => parse_build(tail),
        "instantiate" => parse_instantiate(tail),
        "store" => parse_store(tail),
        "hash" => parse_hash(tail),
        "nar" => parse_nar(tail),
        "drv" => parse_drv(tail),
        "flake" => parse_flake(tail),
        "cache" => parse_cache(tail),
        "shell" => parse_shell(tail),
        "env" => parse_env(tail),
        "copy-closure" => parse_copy_closure(tail),
        "nixos-rebuild" => parse_nixos_rebuild(tail),
        "nixos-install" => parse_nixos_install(tail),
        "nixos-enter" => parse_nixos_enter(tail),
        other => Err(CliError::usage(format!("unknown command: {other}"))),
    }
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, CliError> {
    *idx += 1;
    let Some(val) = args.get(*idx) else {
        return Err(CliError::usage(format!("missing value for {flag}")));
    };
    if !validate_cli_arg_bytes(val.as_bytes()) {
        return Err(CliError::usage(format!("invalid characters in {flag}")));
    }
    Ok(val.as_str())
}

fn parse_eval(args: &[String]) -> Result<Command, CliError> {
    let mut expr = None;
    let mut file = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "-E" | "--expr" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(CliError::usage("missing expression after --expr"));
                };
                expr = Some(val.clone());
            }
            "-f" | "--file" => file = Some(next_arg(args, &mut i, "--file")?.to_string()),
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown eval flag: {flag}")));
            }
            pos => {
                if !validate_cli_arg_bytes(pos.as_bytes()) {
                    return Err(CliError::usage("invalid characters in file path"));
                }
                file = Some(pos.to_string());
            }
        }
        i += 1;
    }
    if expr.is_none() && file.is_none() {
        return Err(CliError::usage("eval requires --expr or a file path"));
    }
    Ok(Command::Eval { expr, file, json })
}

fn parse_build(args: &[String]) -> Result<Command, CliError> {
    let mut drv_file = None;
    let mut expr = None;
    let mut out_link = None;
    let mut dry_run = false;
    let mut jobs = 1usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "-j" | "--jobs" => {
                let raw = next_arg(args, &mut i, "--jobs")?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| CliError::usage(format!("invalid jobs count: {raw}")))?;
                jobs = validate_jobs(parsed)?;
            }
            "-o" | "--out-link" => {
                out_link = Some(next_arg(args, &mut i, "--out-link")?.to_string());
            }
            "-E" | "--expr" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(CliError::usage("missing expression after --expr"));
                };
                expr = Some(val.clone());
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown build flag: {flag}")));
            }
            pos => {
                if !validate_cli_arg_bytes(pos.as_bytes()) {
                    return Err(CliError::usage("invalid characters in derivation path"));
                }
                drv_file = Some(pos.to_string());
            }
        }
        i += 1;
    }
    if drv_file.is_none() && expr.is_none() {
        return Err(CliError::usage("build requires a .drv path or --expr"));
    }
    Ok(Command::Build {
        drv_file,
        expr,
        out_link,
        dry_run,
        jobs,
    })
}

fn parse_instantiate(args: &[String]) -> Result<Command, CliError> {
    let mut expr = None;
    let mut file = None;
    let mut parse_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--parse" => parse_only = true,
            "-E" | "--expr" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(CliError::usage("missing expression after --expr"));
                };
                expr = Some(val.clone());
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown instantiate flag: {flag}")));
            }
            pos => {
                if !validate_cli_arg_bytes(pos.as_bytes()) {
                    return Err(CliError::usage("invalid characters in file path"));
                }
                file = Some(pos.to_string());
            }
        }
        i += 1;
    }
    if expr.is_none() && file.is_none() {
        return Err(CliError::usage(
            "instantiate requires --expr or a file path",
        ));
    }
    Ok(Command::Instantiate {
        expr,
        file,
        parse_only,
    })
}

fn parse_store(args: &[String]) -> Result<Command, CliError> {
    let Some((first, tail)) = args.split_first() else {
        return Err(CliError::usage("store requires a subcommand or flag"));
    };
    match first.as_str() {
        "info" | "--info" => {
            let Some(path) = tail.first() else {
                return Err(CliError::usage("store info requires a store path"));
            };
            if !validate_cli_arg_bytes(path.as_bytes()) {
                return Err(CliError::usage("invalid characters in store path"));
            }
            Ok(Command::StoreInfo { path: path.clone() })
        }
        "verify" | "--verify" => {
            let Some(narinfo_file) = tail.first() else {
                return Err(CliError::usage("store verify requires a .narinfo path"));
            };
            if !validate_cli_arg_bytes(narinfo_file.as_bytes()) {
                return Err(CliError::usage("invalid characters in .narinfo path"));
            }
            let mut trusted_key = None;
            let mut nar_file = None;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--trusted-key" => {
                        trusted_key = Some(next_arg(tail, &mut i, "--trusted-key")?.to_string());
                    }
                    "--nar" => {
                        nar_file = Some(next_arg(tail, &mut i, "--nar")?.to_string());
                    }
                    flag => {
                        return Err(CliError::usage(format!(
                            "unknown store verify flag: {flag}"
                        )));
                    }
                }
                i += 1;
            }
            Ok(Command::StoreVerify {
                narinfo_file: narinfo_file.clone(),
                trusted_key,
                nar_file,
            })
        }
        "gc" | "--gc" => {
            let mut dry_run = false;
            let mut snapshot_file = None;
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--dry-run" => dry_run = true,
                    "--snapshot" => {
                        snapshot_file = Some(next_arg(tail, &mut i, "--snapshot")?.to_string());
                    }
                    flag => {
                        return Err(CliError::usage(format!("unknown store gc flag: {flag}")));
                    }
                }
                i += 1;
            }
            Ok(Command::StoreGc {
                dry_run,
                snapshot_file,
            })
        }
        "ls" | "--ls" => {
            let Some(snapshot_file) = tail.first() else {
                return Err(CliError::usage("store ls requires a snapshot file path"));
            };
            if !validate_cli_arg_bytes(snapshot_file.as_bytes()) {
                return Err(CliError::usage("invalid characters in snapshot path"));
            }
            Ok(Command::StoreLs {
                snapshot_file: snapshot_file.clone(),
            })
        }
        other => Err(CliError::usage(format!(
            "unknown store subcommand: {other}"
        ))),
    }
}

fn parse_hash(args: &[String]) -> Result<Command, CliError> {
    let mut mode = HashMode::Flat;
    let mut base32 = false;
    let mut literal = None;
    let mut file = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--type" => {
                let algo = next_arg(args, &mut i, "--type")?;
                if algo != "sha256" {
                    return Err(CliError::usage(format!("unsupported hash type: {algo}")));
                }
            }
            "--flat" => mode = HashMode::Flat,
            "--recursive" => mode = HashMode::Recursive,
            "--base32" => base32 = true,
            "--literal" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(CliError::usage("missing value for --literal"));
                };
                literal = Some(val.clone());
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown hash flag: {flag}")));
            }
            pos => {
                if !validate_cli_arg_bytes(pos.as_bytes()) {
                    return Err(CliError::usage("invalid characters in hash path"));
                }
                file = Some(pos.to_string());
            }
        }
        i += 1;
    }
    if literal.is_none() && file.is_none() {
        return Err(CliError::usage("hash requires --literal or a path"));
    }
    Ok(Command::Hash {
        algo: HashAlgo::Sha256,
        mode,
        file,
        literal,
        base32,
    })
}

fn parse_nar(args: &[String]) -> Result<Command, CliError> {
    let Some((sub, tail)) = args.split_first() else {
        return Err(CliError::usage("nar requires dump or verify"));
    };
    let Some(path) = tail.first() else {
        return Err(CliError::usage("nar subcommand requires a path"));
    };
    if !validate_cli_arg_bytes(path.as_bytes()) {
        return Err(CliError::usage("invalid characters in nar path"));
    }
    match sub.as_str() {
        "dump" => Ok(Command::NarDump { path: path.clone() }),
        "verify" => Ok(Command::NarVerify { file: path.clone() }),
        other => Err(CliError::usage(format!("unknown nar subcommand: {other}"))),
    }
}

fn parse_drv(args: &[String]) -> Result<Command, CliError> {
    let Some((sub, tail)) = args.split_first() else {
        return Err(CliError::usage("drv requires show or plan"));
    };
    if tail.is_empty() {
        return Err(CliError::usage(
            "drv subcommand requires at least one .drv file",
        ));
    }
    for p in tail {
        if !validate_cli_arg_bytes(p.as_bytes()) {
            return Err(CliError::usage("invalid characters in .drv path"));
        }
    }
    match sub.as_str() {
        "show" => Ok(Command::DrvShow {
            file: tail[0].clone(),
        }),
        "plan" => Ok(Command::DrvPlan {
            files: tail.to_vec(),
        }),
        other => Err(CliError::usage(format!("unknown drv subcommand: {other}"))),
    }
}

fn parse_flake(args: &[String]) -> Result<Command, CliError> {
    let Some((sub, tail)) = args.split_first() else {
        return Err(CliError::usage("flake requires metadata"));
    };
    if sub != "metadata" {
        return Err(CliError::usage(format!("unknown flake subcommand: {sub}")));
    }
    let Some(file) = tail.first() else {
        return Err(CliError::usage("flake metadata requires a flake.nix path"));
    };
    if !validate_cli_arg_bytes(file.as_bytes()) {
        return Err(CliError::usage("invalid characters in flake.nix path"));
    }
    let mut lock_file = None;
    let mut i = 1;
    while i < tail.len() {
        match tail[i].as_str() {
            "--lock" => lock_file = Some(next_arg(tail, &mut i, "--lock")?.to_string()),
            flag => return Err(CliError::usage(format!("unknown flake flag: {flag}"))),
        }
        i += 1;
    }
    Ok(Command::FlakeMetadata {
        file: file.clone(),
        lock_file,
    })
}

fn parse_cache(args: &[String]) -> Result<Command, CliError> {
    let Some((sub, tail)) = args.split_first() else {
        return Err(CliError::usage("cache requires info or verify-path"));
    };
    match sub.as_str() {
        "info" => {
            let mut priority = 40u32;
            let mut store_dir = "/nix/store".to_string();
            let mut want_mass_query = true;
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--priority" => {
                        let raw = next_arg(tail, &mut i, "--priority")?;
                        priority = raw
                            .parse()
                            .map_err(|_| CliError::usage(format!("invalid priority: {raw}")))?;
                    }
                    "--store-dir" => {
                        store_dir = next_arg(tail, &mut i, "--store-dir")?.to_string();
                    }
                    "--no-mass-query" => want_mass_query = false,
                    flag => return Err(CliError::usage(format!("unknown cache flag: {flag}"))),
                }
                i += 1;
            }
            Ok(Command::CacheInfo {
                priority,
                store_dir,
                want_mass_query,
            })
        }
        "verify-path" => {
            let Some(path) = tail.first() else {
                return Err(CliError::usage(
                    "cache verify-path requires a relative path",
                ));
            };
            if !validate_cli_arg_bytes(path.as_bytes()) {
                return Err(CliError::usage("invalid characters in cache path"));
            }
            Ok(Command::CacheVerifyPath { path: path.clone() })
        }
        other => Err(CliError::usage(format!(
            "unknown cache subcommand: {other}"
        ))),
    }
}

fn parse_shell(args: &[String]) -> Result<Command, CliError> {
    let mut expr = None;
    let mut command = None;
    let mut pure = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pure" => pure = true,
            "-E" | "--expr" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(CliError::usage("missing expression after --expr"));
                };
                expr = Some(val.clone());
            }
            "--run" | "--command" | "-c" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(CliError::usage("missing command after --run"));
                };
                command = Some(val.clone());
            }
            flag => return Err(CliError::usage(format!("unknown shell flag: {flag}"))),
        }
        i += 1;
    }
    Ok(Command::Shell {
        expr,
        command,
        pure,
    })
}

fn parse_env(args: &[String]) -> Result<Command, CliError> {
    let mut dry_run = false;
    let mut action = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "-q" | "--query" => action = Some(EnvAction::List),
            "-i" | "--install" => {
                let pkg = next_arg(args, &mut i, "--install")?;
                action = Some(EnvAction::Install(pkg.to_string()));
            }
            "-e" | "--uninstall" => {
                let pkg = next_arg(args, &mut i, "--uninstall")?;
                action = Some(EnvAction::Uninstall(pkg.to_string()));
            }
            flag => return Err(CliError::usage(format!("unknown env flag: {flag}"))),
        }
        i += 1;
    }
    let Some(action) = action else {
        return Err(CliError::usage("env requires -q, -i PKG, or -e PKG"));
    };
    Ok(Command::Env { action, dry_run })
}

fn parse_copy_closure(args: &[String]) -> Result<Command, CliError> {
    let mut target = None;
    let mut path = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--to" => target = Some(next_arg(args, &mut i, "--to")?.to_string()),
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!(
                    "unknown copy-closure flag: {flag}"
                )));
            }
            pos => {
                if !validate_cli_arg_bytes(pos.as_bytes()) {
                    return Err(CliError::usage("invalid characters in store path"));
                }
                path = Some(pos.to_string());
            }
        }
        i += 1;
    }
    let (Some(target), Some(path)) = (target, path) else {
        return Err(CliError::usage(
            "copy-closure requires --to TARGET STORE_PATH",
        ));
    };
    Ok(Command::CopyClosure {
        target,
        path,
        dry_run,
    })
}

fn parse_nixos_rebuild(args: &[String]) -> Result<Command, CliError> {
    let Some((first, tail)) = args.split_first() else {
        return Err(CliError::usage("nixos-rebuild requires an action"));
    };
    let Some(action) = RebuildAction::parse(first) else {
        return Err(CliError::usage(format!(
            "unknown nixos-rebuild action: {first}"
        )));
    };
    let mut flake_ref = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < tail.len() {
        match tail[i].as_str() {
            "--dry-run" => dry_run = true,
            "--flake" => {
                let r = next_arg(tail, &mut i, "--flake")?;
                validate_flake_ref(r)?;
                flake_ref = Some(r.to_string());
            }
            flag => {
                return Err(CliError::usage(format!(
                    "unknown nixos-rebuild flag: {flag}"
                )));
            }
        }
        i += 1;
    }
    Ok(Command::NixosRebuild {
        action,
        flake_ref,
        dry_run,
    })
}

fn parse_nixos_install(args: &[String]) -> Result<Command, CliError> {
    let mut root = "/mnt".to_string();
    let mut flake_ref = None;
    let mut no_root_passwd = false;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--no-root-passwd" => no_root_passwd = true,
            "--root" => {
                let r = next_arg(args, &mut i, "--root")?;
                validate_nixos_root(r)?;
                root = r.to_string();
            }
            "--flake" => {
                let r = next_arg(args, &mut i, "--flake")?;
                validate_flake_ref(r)?;
                flake_ref = Some(r.to_string());
            }
            flag => {
                return Err(CliError::usage(format!(
                    "unknown nixos-install flag: {flag}"
                )));
            }
        }
        i += 1;
    }
    validate_nixos_root(&root)?;
    Ok(Command::NixosInstall {
        root,
        flake_ref,
        no_root_passwd,
        dry_run,
    })
}

fn parse_nixos_enter(args: &[String]) -> Result<Command, CliError> {
    let mut root = "/mnt".to_string();
    let mut command = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--root" => {
                let r = next_arg(args, &mut i, "--root")?;
                validate_nixos_root(r)?;
                root = r.to_string();
            }
            "-c" | "--command" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(CliError::usage("missing command after --command"));
                };
                command = Some(val.clone());
            }
            flag => return Err(CliError::usage(format!("unknown nixos-enter flag: {flag}"))),
        }
        i += 1;
    }
    validate_nixos_root(&root)?;
    Ok(Command::NixosEnter {
        root,
        command,
        dry_run,
    })
}
