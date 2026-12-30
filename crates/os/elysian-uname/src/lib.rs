//! Clean-room pure-safe POSIX/GNU `uname` formatting, flag parsing, and
//! operating-system mapping for ElyOS.

#![forbid(unsafe_code)]

use std::fmt;

/// Maximum accepted command-line argument count (excluding `argv[0]`).
pub const MAX_UNAME_ARGS: usize = 64;

/// Maximum byte length of a single sanitized UTS field (Linux `__NEW_UTS_LEN + 1`).
pub const MAX_UTS_FIELD_BYTES: usize = 65;

/// Operating-system string emitted for `sysname == "Elysia"`.
pub const OS_NAME_ELYSIA: &str = "ElyOS";

/// Operating-system string emitted for `sysname == "Linux"`.
pub const OS_NAME_LINUX: &str = "GNU/Linux";

/// Fallback string emitted when a UTS field is unavailable or empty.
pub const UNKNOWN_FIELD: &str = "unknown";

/// Package version printed by `--version`.
pub const VERSION_TEXT: &str = concat!("elysian-uname ", env!("CARGO_PKG_VERSION"));

/// Usage text printed by `--help`.
pub const HELP_TEXT: &str = "\
Usage: uname [OPTION]...
Print certain system information. With no OPTION, same as -s.

  -a, --all                print all information, in the following order,
                             except omit -p and -i if unknown:
  -s, --kernel-name        print the kernel name
  -n, --nodename           print the network node hostname
  -r, --kernel-release     print the kernel release
  -v, --kernel-version     print the kernel version
  -m, --machine            print the machine hardware name
  -p, --processor          print the processor type (non-portable)
  -i, --hardware-platform  print the hardware platform (non-portable)
  -o, --operating-system   print the operating system
      --help               display this help and exit
      --version            output version information and exit";

/// Sanitized UTS fields returned by the kernel `uname(2)` syscall.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UtsInfo {
    /// Kernel name (`utsname.sysname`).
    pub sysname: String,
    /// Network node hostname (`utsname.nodename`).
    pub nodename: String,
    /// Kernel release (`utsname.release`).
    pub release: String,
    /// Kernel version (`utsname.version`).
    pub version: String,
    /// Machine hardware name (`utsname.machine`).
    pub machine: String,
}

impl UtsInfo {
    /// Construct a sanitized `UtsInfo` capped at [`MAX_UTS_FIELD_BYTES`] per field.
    #[must_use]
    pub fn sanitized(
        sysname: &str,
        nodename: &str,
        release: &str,
        version: &str,
        machine: &str,
    ) -> Self {
        Self {
            sysname: sanitize_field(sysname),
            nodename: sanitize_field(nodename),
            release: sanitize_field(release),
            version: sanitize_field(version),
            machine: sanitize_field(machine),
        }
    }
}

/// Selected `uname` output flags.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnameFlags {
    /// `-a` / `--all`: omit `-p` and `-i` when they are `"unknown"`.
    pub all: bool,
    /// `-s` / `--kernel-name`.
    pub kernel_name: bool,
    /// `-n` / `--nodename`.
    pub nodename: bool,
    /// `-r` / `--kernel-release`.
    pub kernel_release: bool,
    /// `-v` / `--kernel-version`.
    pub kernel_version: bool,
    /// `-m` / `--machine`.
    pub machine: bool,
    /// `-p` / `--processor`.
    pub processor: bool,
    /// `-i` / `--hardware-platform`.
    pub hardware_platform: bool,
    /// `-o` / `--operating-system`.
    pub operating_system: bool,
}

impl UnameFlags {
    /// Default flag set when no options are provided (`-s`).
    #[must_use]
    pub const fn default_kernel_name() -> Self {
        Self {
            all: false,
            kernel_name: true,
            nodename: false,
            kernel_release: false,
            kernel_version: false,
            machine: false,
            processor: false,
            hardware_platform: false,
            operating_system: false,
        }
    }

    /// Flag set for `-a` / `--all`.
    #[must_use]
    pub const fn all_fields() -> Self {
        Self {
            all: true,
            kernel_name: true,
            nodename: true,
            kernel_release: true,
            kernel_version: true,
            machine: true,
            processor: true,
            hardware_platform: true,
            operating_system: true,
        }
    }

    /// Return `true` when at least one field flag is enabled.
    #[must_use]
    pub const fn any_selected(self) -> bool {
        self.kernel_name
            || self.nodename
            || self.kernel_release
            || self.kernel_version
            || self.machine
            || self.processor
            || self.hardware_platform
            || self.operating_system
    }
}

/// Result of parsing command-line arguments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseOutcome {
    /// Format and print selected UTS fields.
    Print(UnameFlags),
    /// Print `--help` text and exit `0`.
    Help,
    /// Print `--version` text and exit `0`.
    Version,
}

/// Error returned on invalid or excessive command-line arguments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnameError {
    /// More than [`MAX_UNAME_ARGS`] arguments were passed.
    TooManyArgs,
    /// Unknown short or long option flag.
    InvalidOption(String),
    /// Unexpected positional operand.
    ExtraOperand(String),
}

impl fmt::Display for UnameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyArgs => write!(f, "uname: too many arguments (max {MAX_UNAME_ARGS})"),
            Self::InvalidOption(opt) => write!(f, "uname: invalid option -- '{opt}'"),
            Self::ExtraOperand(op) => write!(f, "uname: extra operand '{op}'"),
        }
    }
}

impl std::error::Error for UnameError {}

/// Map `sysname` to the operating-system label printed by `-o` / `--operating-system`.
#[must_use]
pub fn operating_system(sysname: &str) -> &str {
    match sysname {
        "Elysia" => OS_NAME_ELYSIA,
        "Linux" => OS_NAME_LINUX,
        "" => UNKNOWN_FIELD,
        other => other,
    }
}

/// Strip NUL and C0/DEL control bytes and truncate on a UTF-8 boundary to
/// at most [`MAX_UTS_FIELD_BYTES`] bytes.
#[must_use]
pub fn sanitize_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_UTS_FIELD_BYTES));
    for ch in raw.chars() {
        if ch == '\0' {
            break;
        }
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            continue;
        }
        let needed = ch.len_utf8();
        if out.len().saturating_add(needed) > MAX_UTS_FIELD_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// Parse a `MAJOR.MINOR` numeric prefix from a kernel release string using
/// checked arithmetic (e.g. `"7.4.0-elysia"` -> `Some((7, 4))`).
#[must_use]
pub fn kernel_release_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    let major = parse_ascii_u32_prefix(parts.next()?)?;
    let minor = parse_ascii_u32_prefix(parts.next()?)?;
    Some((major, minor))
}

fn parse_ascii_u32_prefix(segment: &str) -> Option<u32> {
    let mut acc: u32 = 0;
    let mut digits: usize = 0;
    for b in segment.bytes() {
        if !b.is_ascii_digit() {
            break;
        }
        let d = u32::from(b - b'0');
        acc = acc.checked_mul(10)?.checked_add(d)?;
        digits = digits.checked_add(1)?;
    }
    if digits == 0 { None } else { Some(acc) }
}

fn apply_short_flag(flags: &mut UnameFlags, ch: char) -> Result<(), UnameError> {
    match ch {
        'a' => *flags = UnameFlags::all_fields(),
        's' => flags.kernel_name = true,
        'n' => flags.nodename = true,
        'r' => flags.kernel_release = true,
        'v' => flags.kernel_version = true,
        'm' => flags.machine = true,
        'p' => flags.processor = true,
        'i' => flags.hardware_platform = true,
        'o' => flags.operating_system = true,
        other => return Err(UnameError::InvalidOption(other.to_string())),
    }
    Ok(())
}

/// Parse POSIX and GNU/uutils `uname` CLI arguments (excluding `argv[0]`).
pub fn parse_args<'a, I>(args: I) -> Result<ParseOutcome, UnameError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut flags = UnameFlags::default();
    let mut count: usize = 0;
    let mut end_of_opts = false;

    for arg in args {
        count = count.checked_add(1).ok_or(UnameError::TooManyArgs)?;
        if count > MAX_UNAME_ARGS {
            return Err(UnameError::TooManyArgs);
        }
        if end_of_opts {
            return Err(UnameError::ExtraOperand(arg.to_string()));
        }
        match arg {
            "--" => end_of_opts = true,
            "--help" => return Ok(ParseOutcome::Help),
            "--version" => return Ok(ParseOutcome::Version),
            "--all" => flags = UnameFlags::all_fields(),
            "--kernel-name" => flags.kernel_name = true,
            "--nodename" => flags.nodename = true,
            "--kernel-release" => flags.kernel_release = true,
            "--kernel-version" => flags.kernel_version = true,
            "--machine" => flags.machine = true,
            "--processor" => flags.processor = true,
            "--hardware-platform" => flags.hardware_platform = true,
            "--operating-system" => flags.operating_system = true,
            s if s.starts_with("--") => return Err(UnameError::InvalidOption(s.to_string())),
            s if s.starts_with('-') && s.len() > 1 => {
                for ch in s[1..].chars() {
                    apply_short_flag(&mut flags, ch)?;
                }
            }
            other => return Err(UnameError::ExtraOperand(other.to_string())),
        }
    }

    if !flags.any_selected() {
        flags = UnameFlags::default_kernel_name();
    }
    Ok(ParseOutcome::Print(flags))
}

/// Format selected UTS fields in canonical POSIX/GNU order.
///
/// Matches GNU coreutils and uutils `uname -a`: `processor` and
/// `hardware-platform` are omitted in `-a` mode when their value is `"unknown"`.
#[must_use]
pub fn format_uname(info: &UtsInfo, flags: UnameFlags) -> String {
    let sysname = sanitize_field(&info.sysname);
    let nodename = sanitize_field(&info.nodename);
    let release = sanitize_field(&info.release);
    let version = sanitize_field(&info.version);
    let machine = sanitize_field(&info.machine);
    let os_name = operating_system(&sysname);

    let active = if flags.any_selected() {
        flags
    } else {
        UnameFlags::default_kernel_name()
    };

    let mut fields: Vec<&str> = Vec::with_capacity(8);
    if active.kernel_name {
        fields.push(&sysname);
    }
    if active.nodename {
        fields.push(&nodename);
    }
    if active.kernel_release {
        fields.push(&release);
    }
    if active.kernel_version {
        fields.push(&version);
    }
    if active.machine {
        fields.push(&machine);
    }
    if active.processor && !active.all {
        fields.push(UNKNOWN_FIELD);
    }
    if active.hardware_platform && !active.all {
        fields.push(UNKNOWN_FIELD);
    }
    if active.operating_system {
        fields.push(os_name);
    }
    fields.join(" ")
}

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod tests {
    use super::*;

    fn elysia_info() -> UtsInfo {
        UtsInfo::sanitized(
            "Elysia",
            "elysian-subhost-l1",
            "7.4.0-elysia",
            "#1 Elysia SMP",
            "x86_64",
        )
    }

    fn linux_info() -> UtsInfo {
        UtsInfo::sanitized("Linux", "cyrene", "7.3.8", "#1-NixOS SMP", "x86_64")
    }

    #[test]
    fn operating_system_maps_elysia_linux_and_fallback() {
        assert_eq!(operating_system("Elysia"), "ElyOS");
        assert_eq!(operating_system("Linux"), "GNU/Linux");
        assert_eq!(operating_system("FreeBSD"), "FreeBSD");
        assert_eq!(operating_system(""), "unknown");
    }

    #[test]
    fn parse_default_and_combined_flags() {
        assert_eq!(
            parse_args([]),
            Ok(ParseOutcome::Print(UnameFlags::default_kernel_name()))
        );
        assert_eq!(
            parse_args(["-srmo"]),
            Ok(ParseOutcome::Print(UnameFlags {
                kernel_name: true,
                kernel_release: true,
                machine: true,
                operating_system: true,
                ..UnameFlags::default()
            }))
        );
        assert_eq!(
            parse_args(["--all"]),
            Ok(ParseOutcome::Print(UnameFlags::all_fields()))
        );
        assert_eq!(parse_args(["--help"]), Ok(ParseOutcome::Help));
        assert_eq!(parse_args(["--version"]), Ok(ParseOutcome::Version));
    }

    #[test]
    fn parse_rejects_invalid_extra_and_overflow_args() {
        assert!(matches!(
            parse_args(["-Z"]),
            Err(UnameError::InvalidOption(_))
        ));
        assert!(matches!(
            parse_args(["--bogus"]),
            Err(UnameError::InvalidOption(_))
        ));
        assert!(matches!(
            parse_args(["--", "-s"]),
            Err(UnameError::ExtraOperand(_))
        ));
        assert!(matches!(
            parse_args(["extra"]),
            Err(UnameError::ExtraOperand(_))
        ));
        let many = vec!["-s"; MAX_UNAME_ARGS + 1];
        assert_eq!(parse_args(many), Err(UnameError::TooManyArgs));
    }

    #[test]
    fn format_uname_matches_elyos_and_gnu_linux() {
        let e = elysia_info();
        assert_eq!(format_uname(&e, UnameFlags::default()), "Elysia");
        assert_eq!(
            format_uname(&e, UnameFlags::all_fields()),
            "Elysia elysian-subhost-l1 7.4.0-elysia #1 Elysia SMP x86_64 ElyOS"
        );
        assert_eq!(
            format_uname(
                &e,
                UnameFlags {
                    processor: true,
                    hardware_platform: true,
                    operating_system: true,
                    ..UnameFlags::default()
                }
            ),
            "unknown unknown ElyOS"
        );

        let l = linux_info();
        assert_eq!(
            format_uname(&l, UnameFlags::all_fields()),
            "Linux cyrene 7.3.8 #1-NixOS SMP x86_64 GNU/Linux"
        );
    }

    #[test]
    fn sanitize_strips_control_and_caps_length() {
        assert_eq!(sanitize_field("Elysia\0garbage"), "Elysia");
        assert_eq!(sanitize_field("7.4.0\x1b[31m-elysia\n"), "7.4.0[31m-elysia");
        let long = "a".repeat(200);
        assert_eq!(sanitize_field(&long).len(), MAX_UTS_FIELD_BYTES);
    }

    #[test]
    fn kernel_release_major_minor_parses_safely() {
        assert_eq!(kernel_release_major_minor("7.4.0-elysia"), Some((7, 4)));
        assert_eq!(kernel_release_major_minor("6.12.0"), Some((6, 12)));
        assert_eq!(kernel_release_major_minor("999999999999.1"), None);
        assert_eq!(kernel_release_major_minor("invalid"), None);
    }
}
