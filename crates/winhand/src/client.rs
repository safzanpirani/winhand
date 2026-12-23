//! Thin mutually-authenticated CLI client (`winhand call`) and diagnostics (`winhand doctor`).
//!
//! Performs mutual HMAC-SHA256 authentication on loopback TCP: verifies `ServerHello.server_mac`
//! BEFORE sending `ClientAuth.client_mac` so a rogue local listener can never learn the shared
//! secret, then seals every request/response frame with a per-connection session key so a relay
//! that forwarded the handshake cannot alter, inject or replay frames.

use crate::args::{CallArgs, CliError, ExitCode};
use winhand_proto::auth::{
    client_auth_mac, constant_time_eq, random_hex, read_token_file, server_auth_mac, session_key,
};
use winhand_proto::protocol::{
    AuthResult, ClientAuth, ClientHello, ErrorCode, PROTOCOL_VERSION, RequestEnvelope, RequestOp,
    ResponseEnvelope, ServerHello,
};
use winhand_proto::wire::{FrameSealer, MAX_BODY_BYTES, Peer, read_frame_bounded, write_frame};
use serde::Serialize;
use std::io::{self, Read};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

/// Send one `RequestOp` JSON over mutually-authenticated loopback TCP and print the response JSON.
pub fn run_call(args: &CallArgs) -> Result<(), CliError> {
    let raw_op = if args.json_op == "-" {
        let mut s = String::new();
        io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| CliError::failed(format!("failed reading stdin: {e}")))?;
        s
    } else {
        args.json_op.clone()
    };

    // Windows PowerShell can put a byte order mark before what it pipes.
    let op: RequestOp = serde_json::from_str(raw_op.trim_start_matches('\u{feff}'))
        .map_err(|e| CliError::usage(format!("invalid RequestOp JSON: {e}")))?;
    let token = read_token_file(Path::new(&args.token_file)).map_err(|e| {
        not_sent(format!(
            "failed to read token file {}: {e}",
            args.token_file
        ))
    })?;

    let mut stream = TcpStream::connect(("127.0.0.1", args.port)).map_err(|e| {
        not_sent(format!(
            "failed to connect to 127.0.0.1:{}: {e} (is `winhand serve` running?)",
            args.port
        ))
    })?;
    let _ = stream.set_nodelay(true);
    // The daemon answers at the deadline itself; hanging up at the same moment would lose its
    // explanation and report an unknown outcome.
    let io_timeout =
        Duration::from_millis(args.deadline_ms.unwrap_or(10_000)) + Duration::from_secs(2);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    // Mutual HMAC-SHA256 handshake: authenticate the daemon BEFORE revealing client proof.
    let client_nonce =
        random_hex(16).map_err(|e| CliError::failed(format!("CSPRNG client nonce failed: {e}")))?;
    write_frame(
        &mut stream,
        &ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_nonce: client_nonce.clone(),
        },
        &[],
    )
    .map_err(|e| not_sent(format!("handshake ClientHello write failed: {e}")))?;

    let (server_hello, _) = read_frame_bounded::<_, ServerHello>(&mut stream, 0)
        .map_err(|e| not_sent(format!("handshake ServerHello read failed: {e}")))?
        .ok_or_else(|| {
            not_sent("daemon closed connection during handshake (protocol version mismatch?)")
        })?;
    if server_hello.protocol_version != PROTOCOL_VERSION {
        return Err(not_sent(format!(
            "protocol version mismatch: expected {PROTOCOL_VERSION}, got {}",
            server_hello.protocol_version
        )));
    }
    let expected_server_mac = server_auth_mac(&token, &client_nonce, &server_hello.server_nonce);
    if !constant_time_eq(
        server_hello.server_mac.as_bytes(),
        expected_server_mac.as_bytes(),
    ) {
        return Err(CliError {
            exit: ExitCode::AuthFailed,
            message: "server identity verification failed (untrusted listener on loopback port)"
                .into(),
        });
    }

    let client_mac = client_auth_mac(&token, &client_nonce, &server_hello.server_nonce);
    write_frame(&mut stream, &ClientAuth { client_mac }, &[])
        .map_err(|e| not_sent(format!("handshake ClientAuth write failed: {e}")))?;
    let (auth_res, _) = read_frame_bounded::<_, AuthResult>(&mut stream, 0)
        .map_err(|e| not_sent(format!("handshake AuthResult read failed: {e}")))?
        .ok_or_else(|| CliError {
            exit: ExitCode::AuthFailed,
            message: "daemon closed connection awaiting AuthResult".into(),
        })?;
    if !auth_res.ok {
        return Err(CliError {
            exit: ExitCode::AuthFailed,
            message: auth_res
                .error
                .map(|e| e.message)
                .unwrap_or_else(|| "daemon rejected client authentication".into()),
        });
    }

    let mut sealer = FrameSealer::new(
        session_key(&token, &client_nonce, &server_hello.server_nonce),
        Peer::Client,
    );
    let req = RequestEnvelope {
        id: 1,
        deadline_ms: args.deadline_ms,
        op,
    };
    // From here on the daemon may have run the request: never report it as not sent.
    sealer
        .write(&mut stream, &req, &[])
        .map_err(|e| outcome_unknown(format!("request write failed: {e}")))?;

    let (resp, body) = sealer
        .read::<_, ResponseEnvelope>(&mut stream, MAX_BODY_BYTES)
        .map_err(|e| outcome_unknown(format!("reply read failed: {e}")))?
        .ok_or_else(|| outcome_unknown("daemon closed the connection before replying"))?;

    if let Some(path) = &args.output_body
        && !body.is_empty()
    {
        std::fs::write(path, &body)
            .map_err(|e| CliError::failed(format!("failed writing body to {path}: {e}")))?;
    }

    let json = serde_json::to_string(&resp)
        .map_err(|e| CliError::failed(format!("serialize response failed: {e}")))?;
    println!("{json}");

    if !resp.ok {
        let code = resp
            .error
            .as_ref()
            .map(|e| match e.code {
                ErrorCode::Unauthorized => ExitCode::AuthFailed,
                ErrorCode::Timeout | ErrorCode::ProviderHung => ExitCode::Timeout,
                _ => ExitCode::Failed,
            })
            .unwrap_or(ExitCode::Failed);
        return Err(CliError {
            exit: code,
            message: resp
                .error
                .map(|e| format!("{:?}: {}", e.code, e.message))
                .unwrap_or_else(|| "RPC failed".into()),
        });
    }

    Ok(())
}

/// Nothing reached the daemon: the caller may start or upgrade it and retry.
fn not_sent(message: impl Into<String>) -> CliError {
    CliError {
        exit: ExitCode::NotSent,
        message: message.into(),
    }
}

/// The request was written but no authenticated reply came back: it may have run.
fn outcome_unknown(message: impl Into<String>) -> CliError {
    CliError::failed(format!(
        "outcome unknown: {}; the request may have run, do not resend it blindly",
        message.into()
    ))
}

#[derive(Serialize)]
struct DoctorReport {
    os: &'static str,
    version: &'static str,
    pid: u32,
    session_id: u32,
    interactive_session: bool,
    dpi_aware: bool,
    /// Integrity level of this process (the daemon task's level when run like the task).
    integrity_level: Option<winhand_proto::protocol::IntegrityLevel>,
    wgc_border_control_supported: bool,
    display_count: Option<usize>,
    uia_ready: bool,
    uia_error: Option<String>,
}

/// Inspect local Windows desktop readiness (session ID, PMv2 DPI, displays, WGC, UIA).
pub fn run_doctor(json: bool) -> Result<(), CliError> {
    let dpi_aware = winhand_win::dpi::init_dpi_awareness();
    let session_id = winhand_win::dpi::current_session_id();
    let cap = winhand_win::capture::CaptureEngine::new();
    let wgc_border_control_supported = cap.wgc_border_control_supported();
    let display_count = winhand_win::dpi::enumerate_displays().ok().map(|(_, d)| d.len());
    let (uia_ready, uia_error) = match winhand_win::uia::UiaEngine::new() {
        Ok(_) => (true, None),
        Err(e) => (false, Some(e.message)),
    };

    let report = DoctorReport {
        os: std::env::consts::OS,
        version: env!("CARGO_PKG_VERSION"),
        pid: std::process::id(),
        session_id,
        interactive_session: cfg!(windows) && session_id > 0,
        dpi_aware,
        integrity_level: winhand_win::process::own_integrity_level(),
        wgc_border_control_supported,
        display_count,
        uia_ready,
        uia_error,
    };

    if json {
        let text = serde_json::to_string_pretty(&report)
            .map_err(|e| CliError::failed(format!("json encode failed: {e}")))?;
        println!("{text}");
    } else {
        println!(
            "winhand {} ({})\n  pid: {}\n  session_id: {} (interactive={})\n  dpi_aware: {}\n  integrity_level: {}\n  wgc_border_control: {}\n  displays: {:?}\n  uia_ready: {} ({:?})",
            report.version,
            report.os,
            report.pid,
            report.session_id,
            report.interactive_session,
            report.dpi_aware,
            report.integrity_level.map_or("unknown", |l| l.as_str()),
            report.wgc_border_control_supported,
            report.display_count,
            report.uia_ready,
            report.uia_error,
        );
    }
    Ok(())
}
