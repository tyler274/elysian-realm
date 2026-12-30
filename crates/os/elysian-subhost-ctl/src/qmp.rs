//! Minimal QMP Unix-socket control framing and `/run/` path validation
//! (`DAB-1475`, `M28.1`).

use crate::policy::{SubhostError, has_control_chars, has_double_slash, has_forbidden_segment};

/// Supported QMP lifecycle commands sent over `/run/elysian-subhost/qmp.sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmpCommand {
    /// Complete the initial QMP capability negotiation handshake.
    Capabilities,
    /// Query current VM execution status.
    QueryStatus,
    /// Query whether KVM acceleration is active.
    QueryKvm,
    /// Pause guest vCPU execution.
    Stop,
    /// Resume paused guest vCPU execution.
    Cont,
    /// Request graceful ACPI power-down.
    SystemPowerdown,
    /// Trigger guest reset.
    SystemReset,
    /// Terminate QEMU process immediately.
    Quit,
}

/// Guest run state extracted from a QMP `query-status` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmpRunState {
    /// Guest vCPUs are executing.
    Running,
    /// Guest vCPUs are paused.
    Paused,
    /// Guest completed shutdown.
    Shutdown,
    /// Guest is in prelaunch state before initial `cont`.
    Prelaunch,
    /// Guest entered an internal error or IO error state.
    InternalError,
    /// Other valid QMP run state not explicitly enumerated.
    Other,
}

/// Parsed result of a QMP `query-status` JSON response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmpStatus {
    /// Whether QEMU reports `"running": true`.
    pub running: bool,
    /// Parsed `"status"` field.
    pub state: QmpRunState,
}

/// Validates that a QMP runtime directory resides strictly under `/run/`.
///
/// Callers creating sockets under this directory should apply owner-only
/// permissions (`0700` on the directory or `0600` on the socket, or group-scoped
/// `0750`/`0660` restricted to the dedicated service group).
pub fn validate_qmp_runtime_dir(dir: &str) -> Result<(), SubhostError> {
    if dir.is_empty() || has_control_chars(dir) {
        return Err(SubhostError::InvalidChars);
    }
    if has_forbidden_segment(dir) {
        return Err(SubhostError::ForbiddenSegment);
    }
    if !dir.starts_with("/run/")
        || dir.ends_with('/')
        || has_double_slash(dir.as_bytes())
        || dir.len() <= "/run/".len()
    {
        return Err(SubhostError::SocketOutsideRunDir);
    }
    Ok(())
}

/// Validates that a QMP Unix socket path resides strictly under `/run/` and ends
/// with `.sock`.
pub fn validate_qmp_socket_path(path: &str) -> Result<(), SubhostError> {
    validate_qmp_runtime_dir(path)?;
    if !path.ends_with(".sock") {
        return Err(SubhostError::SocketOutsideRunDir);
    }
    Ok(())
}

/// Encodes a [`QmpCommand`] as a newline-terminated QMP JSON line.
#[inline]
#[must_use]
pub const fn encode_qmp_command(cmd: QmpCommand) -> &'static str {
    match cmd {
        QmpCommand::Capabilities => "{\"execute\":\"qmp_capabilities\"}\n",
        QmpCommand::QueryStatus => "{\"execute\":\"query-status\"}\n",
        QmpCommand::QueryKvm => "{\"execute\":\"query-kvm\"}\n",
        QmpCommand::Stop => "{\"execute\":\"stop\"}\n",
        QmpCommand::Cont => "{\"execute\":\"cont\"}\n",
        QmpCommand::SystemPowerdown => "{\"execute\":\"system_powerdown\"}\n",
        QmpCommand::SystemReset => "{\"execute\":\"system_reset\"}\n",
        QmpCommand::Quit => "{\"execute\":\"quit\"}\n",
    }
}

/// Parses a QMP `query-status` JSON payload into [`QmpStatus`].
pub fn parse_qmp_status(json: &str) -> Result<QmpStatus, SubhostError> {
    let trimmed = json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(SubhostError::MalformedQmpResponse);
    }
    if trimmed.contains("\"error\"") {
        return Err(SubhostError::MalformedQmpResponse);
    }
    let running = if let Some(idx) = trimmed.find("\"running\"") {
        let rest = trimmed[idx + "\"running\"".len()..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            return Err(SubhostError::MalformedQmpResponse);
        };
        let val = after_colon.trim_start();
        if val.starts_with("true") {
            true
        } else if val.starts_with("false") {
            false
        } else {
            return Err(SubhostError::MalformedQmpResponse);
        }
    } else {
        return Err(SubhostError::MalformedQmpResponse);
    };

    let state = if let Some(idx) = trimmed.find("\"status\"") {
        let rest = trimmed[idx + "\"status\"".len()..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            return Err(SubhostError::MalformedQmpResponse);
        };
        let val = after_colon.trim_start();
        let Some(after_quote) = val.strip_prefix('"') else {
            return Err(SubhostError::MalformedQmpResponse);
        };
        let Some(end_quote) = after_quote.find('"') else {
            return Err(SubhostError::MalformedQmpResponse);
        };
        match &after_quote[..end_quote] {
            "running" => QmpRunState::Running,
            "paused" => QmpRunState::Paused,
            "shutdown" => QmpRunState::Shutdown,
            "prelaunch" => QmpRunState::Prelaunch,
            "internal-error" | "io-error" => QmpRunState::InternalError,
            _ => QmpRunState::Other,
        }
    } else {
        return Err(SubhostError::MalformedQmpResponse);
    };

    Ok(QmpStatus { running, state })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn validates_run_socket_and_parses_status() {
        assert!(validate_qmp_socket_path("/run/elysian-subhost/qmp.sock").is_ok());
        assert_eq!(
            validate_qmp_socket_path("/tmp/qmp.sock"),
            Err(SubhostError::SocketOutsideRunDir)
        );
        assert_eq!(
            validate_qmp_socket_path("/run/elysian-subhost/../qmp.sock"),
            Err(SubhostError::ForbiddenSegment)
        );
        assert_eq!(
            validate_qmp_socket_path("/run/elysian-subhost/./qmp.sock"),
            Err(SubhostError::ForbiddenSegment)
        );
        assert_eq!(
            validate_qmp_runtime_dir("/run/elysian-subhost/"),
            Err(SubhostError::SocketOutsideRunDir)
        );
        assert_eq!(
            validate_qmp_socket_path("/run/elysian-subhost/qmp\n.sock"),
            Err(SubhostError::InvalidChars)
        );
        assert_eq!(
            validate_qmp_socket_path("/run/elysian-subhost/qmp"),
            Err(SubhostError::SocketOutsideRunDir)
        );

        let cmd = encode_qmp_command(QmpCommand::QueryStatus);
        assert!(cmd.ends_with('\n'));
        assert!(cmd.contains("query-status"));

        let parsed = parse_qmp_status(
            "{\"return\":{\"running\":true,\"singlestep\":false,\"status\":\"running\"}}",
        )
        .unwrap();
        assert_eq!(
            parsed,
            QmpStatus {
                running: true,
                state: QmpRunState::Running,
            }
        );

        let paused =
            parse_qmp_status("{\"return\":{\"running\":false,\"status\":\"paused\"}}").unwrap();
        assert_eq!(
            paused,
            QmpStatus {
                running: false,
                state: QmpRunState::Paused,
            }
        );

        assert_eq!(
            parse_qmp_status("{\"error\":{\"class\":\"GenericError\"}}"),
            Err(SubhostError::MalformedQmpResponse)
        );
        assert_eq!(
            parse_qmp_status("not json"),
            Err(SubhostError::MalformedQmpResponse)
        );
    }
}
