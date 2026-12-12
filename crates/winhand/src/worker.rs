//! Child windowless MTA UIA worker process (`winhand worker`).
//!
//! Runs inside a dedicated child process spawned by [`crate::supervisor`] so genuinely hung
//! Windows UIA COM provider calls can be terminated hard at the process boundary and respawned
//! cleanly without wedging the supervisor.

use crate::args::CliError;
use winhand_proto::protocol::{
    ErrorCode, RequestEnvelope, RequestOp, ResponseEnvelope, ResponsePayload, RpcError,
};
use winhand_proto::wire::{read_frame_bounded, write_frame};
use winhand_win::uia::UiaEngine;
use std::io;
use std::time::Instant;

/// Run the stdio length-prefixed UIA worker loop until stdin closes or `Shutdown` arrives.
pub fn run_worker() -> Result<(), CliError> {
    let _ = winhand_win::dpi::init_dpi_awareness();
    let mut engine = UiaEngine::new()
        .map_err(|e| CliError::failed(format!("failed to initialize UIA worker: {}", e.message)))?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());

    loop {
        let frame = match read_frame_bounded::<_, RequestEnvelope>(&mut reader, 0) {
            Ok(Some((req, _body))) => req,
            Ok(None) => return Ok(()),
            Err(err) => {
                return Err(CliError::failed(format!("worker frame read error: {err}")));
            }
        };

        let start = Instant::now();
        let req_id = frame.id;
        let response = match &frame.op {
            RequestOp::Shutdown => {
                let resp = ResponseEnvelope::ok(
                    req_id,
                    start.elapsed().as_millis() as u64,
                    ResponsePayload::ShutdownAck,
                );
                let _ = write_frame(&mut writer, &resp, &[]);
                return Ok(());
            }
            RequestOp::Observe(obs) => match engine.observe(obs) {
                Ok(payload) => {
                    ResponseEnvelope::ok(req_id, start.elapsed().as_millis() as u64, payload)
                }
                Err(err) => ResponseEnvelope::err(req_id, start.elapsed().as_millis() as u64, err),
            },
            RequestOp::Find(find) => match engine.find(find) {
                Ok(payload) => {
                    ResponseEnvelope::ok(req_id, start.elapsed().as_millis() as u64, payload)
                }
                Err(err) => ResponseEnvelope::err(req_id, start.elapsed().as_millis() as u64, err),
            },
            RequestOp::FocusedRuntimeId => match engine.focused_runtime_id() {
                Ok(payload) => ResponseEnvelope::ok(req_id, start.elapsed().as_millis() as u64, payload),
                Err(err) => ResponseEnvelope::err(req_id, start.elapsed().as_millis() as u64, err),
            },
            RequestOp::Act(act) => match engine.act_tier1(act) {
                Ok(payload) => ResponseEnvelope::ok(req_id, start.elapsed().as_millis() as u64, payload),
                Err(err) => ResponseEnvelope::err(req_id, start.elapsed().as_millis() as u64, err),
            },
            _ => ResponseEnvelope::err(
                req_id,
                start.elapsed().as_millis() as u64,
                RpcError::new(
                    ErrorCode::InvalidRequest,
                    "operation is handled by supervisor, not UIA worker",
                ),
            ),
        };

        if let Err(err) = write_frame(&mut writer, &response, &[]) {
            return Err(CliError::failed(format!("worker frame write error: {err}")));
        }
    }
}
