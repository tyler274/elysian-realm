//! `elysian-kwin-cli` control client binary (`DAB-3669`, Milestone M66.4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(unix)]
mod unix_cli {
    use std::path::PathBuf;

    use elysian_kwin::{ControlCommand, KwinError, send_control_command};

    const DEFAULT_SOCKET: &str = "/run/elysian-kwin/control.sock";
    const ENV_CONTROL_SOCKET: &str = "ELYSIAN_KWIN_CONTROL_SOCKET";

    fn default_socket_from(env_lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
        env_lookup(ENV_CONTROL_SOCKET)
            .filter(|s| !s.is_empty())
            .map_or_else(|| PathBuf::from(DEFAULT_SOCKET), PathBuf::from)
    }

    fn print_usage() {
        eprintln!(
            "usage: elysian-kwin-cli [--socket <path>] <command>\n\
             commands:\n\
               list-windows\n\
               focus <window_id>\n\
               tile <window_id> <zone>\n\
               switch-desktop <desktop_id>\n\
               reload-rules [path]\n\
               stats\n\
               direct-scanout-status\n\
               quit"
        );
    }

    pub fn run() -> Result<(), KwinError> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut socket = default_socket_from(|k| std::env::var(k).ok());
        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "-h" | "--help" => {
                    print_usage();
                    return Ok(());
                }
                "--socket" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or(KwinError::InvalidConfig("missing value for --socket"))?;
                    socket = PathBuf::from(val);
                    i += 1;
                }
                _ => break,
            }
        }
        if i >= args.len() {
            print_usage();
            return Err(KwinError::InvalidCommand("missing subcommand"));
        }
        let cmd_line = args[i..].join(" ");
        let cmd = ControlCommand::parse_line(&cmd_line)?;
        let reply = send_control_command(&socket, &cmd.to_wire_line())?;
        println!("{reply}");
        if reply.starts_with("OK ") {
            Ok(())
        } else {
            Err(KwinError::InvalidCommand("compositor returned error reply"))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn default_socket_honors_env_override() {
            assert_eq!(
                default_socket_from(|_| None),
                PathBuf::from("/run/elysian-kwin/control.sock")
            );
            assert_eq!(
                default_socket_from(|k| match k {
                    ENV_CONTROL_SOCKET => Some("/run/alt/control.sock".to_owned()),
                    _ => None,
                }),
                PathBuf::from("/run/alt/control.sock")
            );
        }
    }
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    match unix_cli::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("elysian-kwin-cli: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("elysian-kwin-cli: unix platform required");
    std::process::ExitCode::FAILURE
}
