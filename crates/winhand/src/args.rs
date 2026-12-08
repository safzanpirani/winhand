//! Hand-rolled GNU flag parser and usage definitions for `winhand`.
//!
//! Accepts `--flag value`, `--flag=value`, and `--` to end flags. Exits 0 on `--help`
//! with zero config or network I/O, and exits 2 on unknown flags or missing arguments.

/// Stable CLI exit codes documented in `--help` and README.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Ok = 0,
    Failed = 1,
    Usage = 2,
    AuthFailed = 3,
    Timeout = 4,
    /// The request was never written to the daemon (could not connect, token unreadable,
    /// handshake failed or protocol version mismatch): safe to start/upgrade and retry.
    NotSent = 5,
}

/// CLI error carrying a stable [`ExitCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub exit: ExitCode,
    pub message: String,
}

impl CliError {
    #[must_use]
    pub fn usage(msg: impl Into<String>) -> Self {
        Self {
            exit: ExitCode::Usage,
            message: msg.into(),
        }
    }

    #[must_use]
    pub fn failed(msg: impl Into<String>) -> Self {
        Self {
            exit: ExitCode::Failed,
            message: msg.into(),
        }
    }
}

/// Parsed top-level command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version { json: bool },
    Serve(ServeArgs),
    Worker,
    Call(CallArgs),
    Doctor { json: bool },
    InstallTask(InstallTaskArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeArgs {
    pub port: u16,
    pub token_file: String,
    pub pipe: Option<String>,
    pub worker_timeout_ms: u64,
    pub in_process_worker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallArgs {
    pub port: u16,
    pub token_file: String,
    pub json_op: String,
    pub output_body: Option<String>,
    pub deadline_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallTaskArgs {
    pub task_name: String,
    pub exe_path: String,
    pub port: u16,
    pub token_file: String,
    pub pipe: Option<String>,
    pub print_xml: bool,
}

/// Complete, free `--help` text.
pub const USAGE: &str = "\
winhand — high-speed Windows 10/11 computer-use daemon

Usage:
  winhand <command> [options]

Commands:
  version       Print the version (--json: version, protocol_version, os, arch)
  serve         Run the interactive-session supervisor (TCP + optional Named Pipe)
  worker        Run the restartable child MTA UIA worker over stdio frames
  call          Send one RequestOp JSON over authenticated loopback TCP
  doctor        Check session ID, PMv2 DPI awareness, displays, and WGC capability
  install-task  Generate or register the InteractiveToken Scheduled Task (highest
                privileges, serve under a headless conhost: no console window)

Serve options:
  --port <u16>                 Loopback TCP port on 127.0.0.1 (default: 47935)
  --token-file <path>          Path to 0600 bearer token file (auto-generated if absent)
  --pipe <name>                Optional hardened Windows Named Pipe (e.g. \\\\.\\pipe\\winhand)
  --worker-timeout-ms <ms>     Hard COM hang deadline before killing child worker (default: 8000)
  --in-process-worker          Run UIA worker in-process (for tests/debugging only)

Call options:
  --port <u16>                 Loopback TCP port (default: 47935)
  --token-file <path>          Path to bearer token file
  --op <json>                  RequestOp JSON (or pass '-' to read from stdin)
  --out-body <path>            Write binary response body (e.g. screenshot) to file
  --deadline-ms <ms>           Per-request deadline in milliseconds

Doctor options:
  --json                       Emit machine-readable JSON

Install-task options:
  --task-name <name>           Scheduled task name (default: Winhand)
  --exe <path>                 Path to winhand.exe
  --port <u16>                 Loopback TCP port (default: 47935)
  --token-file <path>          Path to bearer token file
  --pipe <name>                Optional Named Pipe name
  --print-xml                  Print Task Scheduler XML to stdout instead of registering

Exit codes:
  0  ok
  1  runtime/RPC failure
  2  usage / invalid flag
  3  authentication failure
  4  deadline / timeout exceeded
  5  request not sent (connect, token, handshake or version failure): safe to retry
";

/// Default token file: `%ProgramData%\winhand\daemon.token` on Windows (the protected
/// install directory), else the user's config directory.
#[must_use]
pub fn default_token_file() -> String {
    if let Ok(data) = std::env::var("ProgramData") {
        return format!(r"{data}\winhand\daemon.token");
    }
    if let Ok(home) = std::env::var("HOME") {
        return format!("{home}/.config/winhand/daemon.token");
    }
    "winhand.token".into()
}

/// Parse CLI arguments (excluding argv[0]).
pub fn parse_args(args: &[String]) -> Result<Command, CliError> {
    let Some(first) = args.first() else {
        return Err(CliError::usage(USAGE));
    };
    match first.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => match &args[1..] {
            [] => Ok(Command::Version { json: false }),
            [flag] if flag == "--json" => Ok(Command::Version { json: true }),
            [other, ..] => Err(CliError::usage(format!(
                "unknown flag for version: {other}"
            ))),
        },
        "worker" => {
            if args.len() > 1 {
                if matches!(args[1].as_str(), "-h" | "--help") {
                    return Ok(Command::Help);
                }
                return Err(CliError::usage(format!("unexpected argument: {}", args[1])));
            }
            Ok(Command::Worker)
        }
        "serve" => parse_serve(&args[1..]),
        "call" => parse_call(&args[1..]),
        "doctor" => parse_doctor(&args[1..]),
        "install-task" => parse_install_task(&args[1..]),
        other => Err(CliError::usage(format!(
            "unknown command: {other}\n\n{USAGE}"
        ))),
    }
}

fn split_flag<'a>(
    arg: &'a str,
    rest: &'a [String],
    idx: &mut usize,
) -> Result<(&'a str, Option<&'a str>), CliError> {
    if let Some((k, v)) = arg.split_once('=') {
        Ok((k, Some(v)))
    } else {
        let _ = (rest, idx);
        Ok((arg, None))
    }
}

fn take_val<'a>(
    flag: &str,
    inline: Option<&'a str>,
    args: &'a [String],
    idx: &mut usize,
) -> Result<&'a str, CliError> {
    if let Some(v) = inline {
        return Ok(v);
    }
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::usage(format!("{flag} requires a value")))
}

fn parse_serve(args: &[String]) -> Result<Command, CliError> {
    let mut port = 47935u16;
    let mut token_file = default_token_file();
    let mut pipe = None;
    let mut worker_timeout_ms = 8_000u64;
    let mut in_process_worker = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        let (flag, inline) = split_flag(arg, args, &mut i)?;
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--port" => {
                let v = take_val("--port", inline, args, &mut i)?;
                port = v
                    .parse::<u16>()
                    .map_err(|_| CliError::usage(format!("invalid --port: {v}")))?;
            }
            "--token-file" => {
                token_file = take_val("--token-file", inline, args, &mut i)?.to_string();
            }
            "--pipe" => {
                pipe = Some(take_val("--pipe", inline, args, &mut i)?.to_string());
            }
            "--worker-timeout-ms" => {
                let v = take_val("--worker-timeout-ms", inline, args, &mut i)?;
                worker_timeout_ms = v
                    .parse::<u64>()
                    .map_err(|_| CliError::usage(format!("invalid --worker-timeout-ms: {v}")))?;
            }
            "--in-process-worker" => {
                in_process_worker = true;
            }
            other => return Err(CliError::usage(format!("unknown flag for serve: {other}"))),
        }
        i += 1;
    }

    Ok(Command::Serve(ServeArgs {
        port,
        token_file,
        pipe,
        worker_timeout_ms,
        in_process_worker,
    }))
}

fn parse_call(args: &[String]) -> Result<Command, CliError> {
    let mut port = 47935u16;
    let mut token_file = default_token_file();
    let mut json_op: Option<String> = None;
    let mut output_body: Option<String> = None;
    let mut deadline_ms: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            if let Some(pos) = args.get(i) {
                json_op = Some(pos.clone());
            }
            break;
        }
        let (flag, inline) = split_flag(arg, args, &mut i)?;
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--port" => {
                let v = take_val("--port", inline, args, &mut i)?;
                port = v
                    .parse::<u16>()
                    .map_err(|_| CliError::usage(format!("invalid --port: {v}")))?;
            }
            "--token-file" => {
                token_file = take_val("--token-file", inline, args, &mut i)?.to_string();
            }
            "--op" => {
                json_op = Some(take_val("--op", inline, args, &mut i)?.to_string());
            }
            "--out-body" => {
                output_body = Some(take_val("--out-body", inline, args, &mut i)?.to_string());
            }
            "--deadline-ms" => {
                let v = take_val("--deadline-ms", inline, args, &mut i)?;
                deadline_ms = Some(
                    v.parse::<u64>()
                        .map_err(|_| CliError::usage(format!("invalid --deadline-ms: {v}")))?,
                );
            }
            other if !other.starts_with('-') && json_op.is_none() => {
                json_op = Some(other.to_string());
            }
            other => return Err(CliError::usage(format!("unknown flag for call: {other}"))),
        }
        i += 1;
    }

    let json_op = json_op.ok_or_else(|| {
        CliError::usage("call requires --op <json> (or positional JSON / '-' for stdin)")
    })?;

    Ok(Command::Call(CallArgs {
        port,
        token_file,
        json_op,
        output_body,
        deadline_ms,
    }))
}

fn parse_doctor(args: &[String]) -> Result<Command, CliError> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            other => return Err(CliError::usage(format!("unknown flag for doctor: {other}"))),
        }
    }
    Ok(Command::Doctor { json })
}

fn parse_install_task(args: &[String]) -> Result<Command, CliError> {
    let mut task_name = "Winhand".to_string();
    let mut exe_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(String::from))
        .unwrap_or_else(|| r"C:\Program Files\winhand\winhand.exe".to_string());
    let mut port = 47935u16;
    let mut token_file = default_token_file();
    let mut pipe = None;
    let mut print_xml = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline) = split_flag(arg, args, &mut i)?;
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--task-name" => {
                task_name = take_val("--task-name", inline, args, &mut i)?.to_string();
            }
            "--exe" => {
                exe_path = take_val("--exe", inline, args, &mut i)?.to_string();
            }
            "--port" => {
                let v = take_val("--port", inline, args, &mut i)?;
                port = v
                    .parse::<u16>()
                    .map_err(|_| CliError::usage(format!("invalid --port: {v}")))?;
            }
            "--token-file" => {
                token_file = take_val("--token-file", inline, args, &mut i)?.to_string();
            }
            "--pipe" => {
                pipe = Some(take_val("--pipe", inline, args, &mut i)?.to_string());
            }
            "--print-xml" => print_xml = true,
            other => {
                return Err(CliError::usage(format!(
                    "unknown flag for install-task: {other}"
                )));
            }
        }
        i += 1;
    }

    Ok(Command::InstallTask(InstallTaskArgs {
        task_name,
        exe_path,
        port,
        token_file,
        pipe,
        print_xml,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_serve_equals_and_space_flags() {
        let cmd = parse_args(&vec_s(&[
            "serve",
            "--port=48000",
            "--token-file",
            "/tmp/t.tok",
            "--worker-timeout-ms=5000",
            "--in-process-worker",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            Command::Serve(ServeArgs {
                port: 48000,
                token_file: "/tmp/t.tok".into(),
                pipe: None,
                worker_timeout_ms: 5000,
                in_process_worker: true,
            })
        );
    }

    #[test]
    fn rejects_unknown_flags_with_usage_exit_code() {
        let err = parse_args(&vec_s(&["serve", "--bogus"])).unwrap_err();
        assert_eq!(err.exit, ExitCode::Usage);
    }

    #[test]
    fn bare_invocation_exits_usage() {
        let err = parse_args(&[]).unwrap_err();
        assert_eq!(err.exit, ExitCode::Usage);
    }

    #[test]
    fn parses_version_json_and_rejects_other_flags() {
        assert_eq!(
            parse_args(&vec_s(&["version"])).unwrap(),
            Command::Version { json: false }
        );
        assert_eq!(
            parse_args(&vec_s(&["version", "--json"])).unwrap(),
            Command::Version { json: true }
        );
        let err = parse_args(&vec_s(&["--version", "--bogus"])).unwrap_err();
        assert_eq!(err.exit, ExitCode::Usage);
    }
}
