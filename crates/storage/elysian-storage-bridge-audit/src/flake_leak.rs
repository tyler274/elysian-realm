//! Flake and Nix module secret-path and drive-serial leak scanner (`82A`).

/// Rule identifier for a detected flake/module leak finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeakRule {
    /// Reference to protected Secure Boot key store (`/var/lib/sbctl`).
    SbctlKeyPath,
    /// Reference to host secret path under `/etc/nixos/`.
    HostEtcNixosPath,
    /// Reference to GitHub runner PAT token file (`pat.token`).
    RunnerTokenFile,
    /// Embedded private key PEM header.
    PrivateKeyHeader,
    /// Hardcoded disk/NVMe serial or `by-id` identifier.
    HardcodedDriveSerial,
}

impl LeakRule {
    /// Canonical lowercase rule slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SbctlKeyPath => "sbctl_key_path",
            Self::HostEtcNixosPath => "host_etc_nixos_path",
            Self::RunnerTokenFile => "runner_token_file",
            Self::PrivateKeyHeader => "private_key_header",
            Self::HardcodedDriveSerial => "hardcoded_drive_serial",
        }
    }
}

/// Redacted leak finding (never echoes raw secret values or serial strings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeakFinding {
    /// 1-based line number where the leak pattern appeared.
    pub line: usize,
    /// Rule that triggered the finding.
    pub rule: LeakRule,
}

fn contains_hardcoded_drive_id(lower: &str) -> bool {
    lower.contains("/dev/disk/by-id/nvme-")
        || lower.contains("/dev/disk/by-id/ata-")
        || lower.contains("/dev/disk/by-id/scsi-")
        || lower.contains("/dev/disk/by-id/wwn-")
        || lower.contains("nvme-eui.")
}

/// Scans Nix or flake text for secret paths, private keys, and hardcoded drive IDs.
#[must_use]
pub fn scan_nix_content(content: &str) -> Vec<LeakFinding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();
        if lower.contains("/var/lib/sbctl") {
            findings.push(LeakFinding {
                line: line_no,
                rule: LeakRule::SbctlKeyPath,
            });
        }
        if lower.contains("/etc/nixos/") {
            findings.push(LeakFinding {
                line: line_no,
                rule: LeakRule::HostEtcNixosPath,
            });
        }
        if lower.contains("pat.token") {
            findings.push(LeakFinding {
                line: line_no,
                rule: LeakRule::RunnerTokenFile,
            });
        }
        if line.contains("BEGIN PRIVATE KEY")
            || line.contains("BEGIN OPENSSH PRIVATE KEY")
            || line.contains("BEGIN RSA PRIVATE KEY")
        {
            findings.push(LeakFinding {
                line: line_no,
                rule: LeakRule::PrivateKeyHeader,
            });
        }
        if contains_hardcoded_drive_id(&lower) {
            findings.push(LeakFinding {
                line: line_no,
                rule: LeakRule::HardcodedDriveSerial,
            });
        }
    }
    findings
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn clean_nix_module_produces_zero_findings() {
        let clean = "{ config, lib, ... }:\n{\n  options.services.elysian.enable = lib.mkEnableOption \"demo\";\n}\n";
        assert!(scan_nix_content(clean).is_empty());
    }

    #[test]
    fn detects_all_five_leak_rules_without_echoing_values() {
        let sample = concat!(
            "keyDir = \"/var/lib/sbctl\";\n",
            "hostCfg = \"/etc/nixos/secrets.nix\";\n",
            "tok = \"/run/secrets/pat.token\";\n",
            "hdr = \"-----BEGIN PRIVATE KEY-----\";\n",
            "dev = \"/dev/disk/by-id/nvme-SYNTHETIC_FAKE_ID\";\n",
        );
        let findings = scan_nix_content(sample);
        let rules: Vec<LeakRule> = findings.iter().map(|f| f.rule).collect();
        assert_eq!(
            rules,
            vec![
                LeakRule::SbctlKeyPath,
                LeakRule::HostEtcNixosPath,
                LeakRule::RunnerTokenFile,
                LeakRule::PrivateKeyHeader,
                LeakRule::HardcodedDriveSerial,
            ]
        );
    }
}
