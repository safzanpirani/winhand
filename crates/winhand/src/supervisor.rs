//! Interactive-session supervisor (`winhand serve`):
//! - Loopback TCP: mutual HMAC-SHA256 handshake under a total deadline, then every frame is
//!   sealed with a per-connection session key (no relay can alter, inject or replay frames).
//!   Bounded concurrency and 0-byte request bodies cap unauthenticated resource use.
//! - Optional Named Pipe whose peer SID is verified after the first read.
//! - Supervises and hard-kills/respawns the child MTA UIA `worker` on COM hang.
//! - Every request runs under one deadline that also covers waiting for the worker and the
//!   foreground lock; Tier 2 input is serialized under `foreground_lock` and bound to `hwnd`.
//! - The semantic Tier 1 -> Tier 2 fallback resolves the target through the worker's exact
//!   identity check (`Locate`) and fails closed when it cannot.
//! - Shutdown drains: new requests are refused, in-flight ones finish, then the worker is
//!   reaped and the acknowledgement is flushed before the process exits.

use crate::args::{CliError, ServeArgs};
use winhand_proto::auth::{
    client_auth_mac, constant_time_eq, random_hex, server_auth_mac, session_key, write_token_file,
};
use winhand_proto::geometry::{Point, Rect};
use winhand_proto::protocol::{
    ActRequest, ActionKind, AuthResult, BatchRequest, BatchStep, BatchStepResult, CaptureRequest,
    ClientAuth, ClientHello, ElementTarget, ErrorCode, IntegrityLevel, LaunchStep, MouseButton,
    ObserveRequest, PROTOCOL_VERSION, RequestEnvelope, RequestOp, ResponseEnvelope,
    ResponsePayload, RpcError, ServerHello, WaitChangeRequest, WaitCondition, WindowMatch,
    WindowSelector, WindowStateOp,
};
use winhand_proto::select::resolve_window;
use winhand_proto::wire::{FrameSealer, Peer, read_frame, read_frame_bounded, write_frame};
use winhand_win::capture::CaptureEngine;
use winhand_win::input::{
    CoexistenceMonitor, focus_window, paste_text_safe, send_hotkey, send_mouse, send_scroll,
    send_unicode_text, set_window_state,
};
use winhand_win::uia::UiaEngine;
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, mpsc};
use std::time::{Duration, Instant};

/// Maximum concurrent TCP client connections accepted simultaneously.
const MAX_TCP_CONNECTIONS: usize = 8;

/// Socket read/write timeout on authenticated TCP connections.
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Total time an unauthenticated peer gets to complete the handshake, however it paces its bytes.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on a batch's caller-supplied overall deadline.
const MAX_BATCH_DEADLINE_MS: u64 = 600_000;

/// How long `Shutdown` waits for in-flight requests before tearing the worker down.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);

/// Minimum idle time since human input before a batch step injects foreground input.
const BATCH_HUMAN_PAUSE_MS: u64 = 1_500;

/// Wait for `m` until `deadline`, so time spent queued behind other requests counts against the
/// request's own deadline. Nothing has executed yet when this fails, so the error is retryable.
fn lock_until<'a, T>(
    m: &'a Mutex<T>,
    deadline: Instant,
    what: &str,
) -> Result<MutexGuard<'a, T>, RpcError> {
    loop {
        match m.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => {
                return Err(RpcError::new(
                    ErrorCode::Internal,
                    format!("{what} mutex poisoned"),
                ));
            }
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(RpcError::new(
                        ErrorCode::Timeout,
                        format!("deadline expired while waiting for the {what}"),
                    )
                    .retryable(true));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// Fail with `Timeout` once `deadline` has passed. `retryable` says whether anything has
/// already been applied by this request.
fn ensure_before(deadline: Instant, retryable: bool, what: &str) -> Result<(), RpcError> {
    if Instant::now() >= deadline {
        return Err(RpcError::new(
            ErrorCode::Timeout,
            format!("deadline expired before {what}"),
        )
        .retryable(retryable));
    }
    Ok(())
}

/// `d`, but never past the batch deadline.
fn capped(d: Instant, batch_deadline: Option<Instant>) -> Instant {
    batch_deadline.map_or(d, |b| b.min(d))
}

/// Add `more` to `others`, skipping windows already listed.
fn merge_others(others: &mut Vec<WindowMatch>, more: Vec<WindowMatch>) {
    for m in more {
        if !others.iter().any(|o| o.hwnd == m.hwnd) {
            others.push(m);
        }
    }
}

/// `hwnd` when non-zero, else `window` resolved against the live top-level windows; the
/// selector's other matches are added to `others`.
fn resolve_hwnd(
    hwnd: u64,
    window: Option<&WindowSelector>,
    others: &mut Vec<WindowMatch>,
) -> Result<u64, RpcError> {
    if hwnd != 0 {
        return Ok(hwnd);
    }
    let Some(sel) = window else {
        return Err(RpcError::new(
            ErrorCode::InvalidRequest,
            "the request names no window: pass hwnd or window",
        )
        .hint("add \"window\": {\"title\": \"...\"} or {\"process\": \"app.exe\"}"));
    };
    let windows =
        winhand_win::dpi::enumerate_windows(true).map_err(|e| RpcError::new(ErrorCode::Internal, e))?;
    let (pick, more) = resolve_window(&windows, sel)?;
    merge_others(others, more);
    Ok(pick.hwnd)
}

/// The window moved or resized since the screenshot a point target came from.
fn stale_capture(hwnd: u64, expected: Rect, now: Option<Rect>) -> RpcError {
    let now = now.map_or_else(
        || "unreadable".to_string(),
        |f| format!("{}x{} at ({}, {})", f.width, f.height, f.x, f.y),
    );
    RpcError::new(
        ErrorCode::StaleCapture,
        format!(
            "window 0x{hwnd:x} moved or resized since the capture: frame was {}x{} at ({}, {}), now {now}",
            expected.width, expected.height, expected.x, expected.y
        ),
    )
    .hint("take a new shot-window of this window, then click again")
}

/// Current title of `hwnd` (empty when it has none or is gone).
fn window_title(hwnd: u64) -> String {
    winhand_win::dpi::enumerate_windows(true)
        .ok()
        .and_then(|ws| ws.into_iter().find(|w| w.hwnd == hwnd))
        .map(|w| w.title)
        .unwrap_or_default()
}

/// Give every error in `resp` (batch step errors included) its standard hint.
fn add_default_hints(resp: &mut ResponseEnvelope) {
    resp.error = resp.error.take().map(RpcError::with_default_hint);
    if let Some(ResponsePayload::Batch { steps, .. }) = &mut resp.result {
        for step in steps {
            step.error = step.error.take().map(RpcError::with_default_hint);
        }
    }
}

/// A batch's default window: its own `hwnd`/`window`, else the latest launched or focused one.
struct BatchDefault<'a> {
    hwnd: Option<u64>,
    window: Option<&'a WindowSelector>,
    /// The batch named a default, so `launch`/`focus_window` results never replace it.
    explicit: bool,
}

impl BatchDefault<'_> {
    /// Entering a launch clears the implicit default, whatever the launch's outcome: a later
    /// step that names no window must never land on an earlier, unrelated window.
    fn before_step(&mut self, step: &BatchStep) {
        if !self.explicit && matches!(step, BatchStep::Launch(_)) {
            self.hwnd = None;
        }
    }

    /// Follow the implicit default after a successful step: a focused window or a verified new
    /// launched window becomes it.
    fn after_step(&mut self, payload: &ResponsePayload) {
        if self.explicit {
            return;
        }
        match payload {
            ResponsePayload::Launch {
                new_window: true,
                hwnd,
                ..
            } => self.hwnd = *hwnd,
            ResponsePayload::FocusWindow { hwnd, .. } => self.hwnd = Some(*hwnd),
            _ => {}
        }
    }
}

/// Handle to either a restartable child `winhand worker` or a dedicated in-process MTA thread.
enum WorkerBackend {
    Child(ChildWorker),
    InProcess(InProcessWorker),
}

struct InProcessJob {
    req: RequestEnvelope,
    deadline: Instant,
    reply_tx: mpsc::Sender<ResponseEnvelope>,
}

/// Dedicated windowless MTA thread owning [`UiaEngine`] exclusively (never moves COM pointers across threads).
struct InProcessWorker {
    tx: mpsc::Sender<InProcessJob>,
}

impl InProcessWorker {
    fn spawn() -> Result<Self, RpcError> {
        let (tx, rx) = mpsc::channel::<InProcessJob>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), RpcError>>();
        std::thread::Builder::new()
            .name("cu-uia-inproc".into())
            .spawn(move || {
                let mut engine = match UiaEngine::new() {
                    Ok(e) => {
                        let _ = ready_tx.send(Ok(()));
                        e
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                while let Ok(job) = rx.recv() {
                    // Never execute queued work after the caller already timed out.
                    if Instant::now() >= job.deadline {
                        continue;
                    }
                    let start = Instant::now();
                    let res = match &job.req.op {
                        RequestOp::Observe(obs) => engine.observe(obs),
                        RequestOp::Find(find) => engine.find(find),
                        RequestOp::Act(act) => engine.act_tier1(act),
                        RequestOp::FocusedRuntimeId => engine.focused_runtime_id(),
                        _ => Err(RpcError::new(
                            ErrorCode::InvalidRequest,
                            "unsupported worker op",
                        )),
                    };
                    let ms = start.elapsed().as_millis() as u64;
                    let resp = match res {
                        Ok(p) => ResponseEnvelope::ok(job.req.id, ms, p),
                        Err(e) => ResponseEnvelope::err(job.req.id, ms, e),
                    };
                    let _ = job.reply_tx.send(resp);
                }
            })
            .map_err(|e| {
                RpcError::new(
                    ErrorCode::Internal,
                    format!("failed to spawn in-process UIA thread: {e}"),
                )
            })?;
        ready_rx.recv().map_err(|_| {
            RpcError::new(
                ErrorCode::Internal,
                "in-process UIA thread exited during init",
            )
        })??;
        Ok(Self { tx })
    }
}

struct ChildWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl ChildWorker {
    fn spawn() -> Result<Self, RpcError> {
        let exe = std::env::current_exe()
            .map_err(|e| RpcError::new(ErrorCode::Internal, format!("current_exe failed: {e}")))?;
        let mut cmd = ProcessCommand::new(exe);
        cmd.arg("worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        // Never give the worker a console window of its own.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().map_err(|e| {
            RpcError::new(
                ErrorCode::Internal,
                format!("failed to spawn UIA worker: {e}"),
            )
        })?;
        // The worker must never outlive the supervisor (crash, kill, or a shutdown that could
        // not reap a busy worker): tie it to a kill-on-close job owned by this process.
        #[cfg(windows)]
        if let Err(err) = assign_to_kill_on_close_job(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RpcError::new(ErrorCode::Internal, "child worker stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RpcError::new(ErrorCode::Internal, "child worker stdout unavailable"))?;
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn kill_hard(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Put `child` in a process-wide Job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. The job
/// handle is never closed explicitly; Windows closes it when the supervisor exits for any
/// reason, which terminates every worker in the job.
#[cfg(windows)]
fn assign_to_kill_on_close_job(child: &Child) -> Result<(), RpcError> {
    use std::os::windows::io::AsRawHandle;
    use std::sync::OnceLock;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows::core::PCWSTR;

    static JOB: OnceLock<Result<usize, String>> = OnceLock::new();
    let job = JOB.get_or_init(|| {
        let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
            .map_err(|e| format!("CreateJobObjectW failed: {e}"))?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|e| format!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {e}"))?;
        Ok(job.0 as usize)
    });
    let job = job
        .as_ref()
        .map_err(|e| RpcError::new(ErrorCode::Internal, e.clone()))?;
    unsafe { AssignProcessToJobObject(HANDLE(*job as *mut _), HANDLE(child.as_raw_handle())) }
        .map_err(|e| {
            RpcError::new(
                ErrorCode::Internal,
                format!("AssignProcessToJobObject failed: {e}"),
            )
        })
}

/// Applies a total deadline to every read of an unauthenticated handshake, so a peer that
/// trickles bytes cannot hold a connection slot past [`HANDSHAKE_TIMEOUT`].
struct DeadlineStream<'a> {
    inner: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake deadline exceeded",
            ));
        }
        self.inner
            .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Shared supervisor state behind an [`Arc`].
pub struct Supervisor {
    token: String,
    instance_nonce: String,
    started_at: Instant,
    dpi_aware: bool,
    session_id: u32,
    worker_timeout_ms: u64,
    in_process_worker: bool,
    worker: Mutex<Option<WorkerBackend>>,
    /// Serializes ALL Tier 2 foreground input so concurrent clients never interleave actions.
    foreground_lock: Mutex<()>,
    worker_restarts: AtomicU64,
    active_tcp_conns: AtomicUsize,
    /// Requests currently inside [`Supervisor::handle_request`].
    inflight: AtomicUsize,
    /// Set by `Shutdown`: every later request is refused with `ShuttingDown`.
    draining: AtomicBool,
    capture: CaptureEngine,
    /// This process's integrity level; targets above it are `uipi_blocked`.
    integrity: Option<IntegrityLevel>,
    monitor: Arc<CoexistenceMonitor>,
    /// Set after the shutdown acknowledgement is written; the accept loop then exits.
    shutdown: AtomicBool,
}

impl Supervisor {
    /// Construct a supervisor with a freshly generated bearer secret held in memory.
    /// [`Supervisor::write_token_file`] publishes it only after the listener is bound, so a
    /// second `serve` that fails to bind never rotates the running daemon's token.
    pub fn new(args: &ServeArgs) -> Result<Arc<Self>, CliError> {
        let dpi_aware = winhand_win::dpi::init_dpi_awareness();
        let session_id = winhand_win::dpi::current_session_id();
        let token = random_hex(32)
            .map_err(|e| CliError::failed(format!("CSPRNG token generation failed: {e}")))?;
        let instance_nonce = random_hex(16)
            .map_err(|e| CliError::failed(format!("CSPRNG nonce generation failed: {e}")))?;

        let backend = if args.in_process_worker {
            let worker = InProcessWorker::spawn()
                .map_err(|e| CliError::failed(format!("UIA init failed: {}", e.message)))?;
            Some(WorkerBackend::InProcess(worker))
        } else {
            match ChildWorker::spawn() {
                Ok(c) => Some(WorkerBackend::Child(c)),
                Err(e) => {
                    eprintln!(
                        "winhand: initial worker spawn failed ({}); will spawn lazily",
                        e.message
                    );
                    None
                }
            }
        };

        let monitor = CoexistenceMonitor::start();
        Ok(Arc::new(Self {
            token,
            instance_nonce,
            started_at: Instant::now(),
            dpi_aware,
            session_id,
            worker_timeout_ms: args.worker_timeout_ms.max(500),
            in_process_worker: args.in_process_worker,
            worker: Mutex::new(backend),
            foreground_lock: Mutex::new(()),
            worker_restarts: AtomicU64::new(0),
            active_tcp_conns: AtomicUsize::new(0),
            inflight: AtomicUsize::new(0),
            draining: AtomicBool::new(false),
            capture: CaptureEngine::new(),
            integrity: winhand_win::process::own_integrity_level(),
            monitor,
            shutdown: AtomicBool::new(false),
        }))
    }

    /// Write the secret to a freshly created user-only file. Any existing file is replaced,
    /// so a token that sat on disk with weaker permissions is never reused.
    pub fn write_token_file(&self, path: &Path) -> Result<(), CliError> {
        write_token_file(path, &self.token, self.elevated())
            .map_err(|e| CliError::failed(format!("write token file failed: {e}")))
    }

    fn worker_pid(&self) -> Option<u32> {
        let guard = self.worker.lock().ok()?;
        match guard.as_ref()? {
            WorkerBackend::Child(c) => Some(c.pid()),
            WorkerBackend::InProcess(_) => Some(std::process::id()),
        }
    }

    /// Deadline for a single-operation request that started at `start`.
    fn request_deadline(&self, start: Instant, deadline_ms: Option<u64>) -> Instant {
        start
            + Duration::from_millis(
                deadline_ms
                    .unwrap_or(self.worker_timeout_ms)
                    .clamp(250, 60_000),
            )
    }

    /// Perform mutual HMAC-SHA256 authentication and return the frame sealer for the session.
    pub fn authenticate_tcp_stream<S: Read + Write>(&self, stream: &mut S) -> Option<FrameSealer> {
        let hello: ClientHello = match read_frame_bounded(stream, 0) {
            Ok(Some((h, _))) => h,
            _ => return None,
        };
        if hello.protocol_version != PROTOCOL_VERSION
            || hello.client_nonce.len() < 16
            || hello.client_nonce.len() > 128
        {
            let _ = write_frame(
                stream,
                &AuthResult {
                    ok: false,
                    error: Some(RpcError::new(
                        ErrorCode::Unauthorized,
                        "invalid protocol version or client nonce",
                    )),
                },
                &[],
            );
            return None;
        }

        let server_nonce = random_hex(16).ok()?;
        let server_mac = server_auth_mac(&self.token, &hello.client_nonce, &server_nonce);
        let sh = ServerHello {
            protocol_version: PROTOCOL_VERSION,
            server_nonce: server_nonce.clone(),
            server_mac,
        };
        write_frame(stream, &sh, &[]).ok()?;

        let client_auth: ClientAuth = match read_frame_bounded(stream, 0) {
            Ok(Some((a, _))) => a,
            _ => return None,
        };
        let expected = client_auth_mac(&self.token, &hello.client_nonce, &server_nonce);
        let ok = constant_time_eq(client_auth.client_mac.as_bytes(), expected.as_bytes());
        let res = if ok {
            AuthResult {
                ok: true,
                error: None,
            }
        } else {
            AuthResult {
                ok: false,
                error: Some(RpcError::new(
                    ErrorCode::Unauthorized,
                    "mutual HMAC-SHA256 authentication failed",
                )),
            }
        };
        write_frame(stream, &res, &[]).ok()?;
        ok.then(|| {
            FrameSealer::new(
                session_key(&self.token, &hello.client_nonce, &server_nonce),
                Peer::Server,
            )
        })
    }

    /// Execute one UIA RPC on the worker, finishing by `deadline` (lock wait included).
    /// `is_mutation`: timed-out mutations are NEVER marked `retryable: true` because the worker
    /// may have already applied the side effect before the deadline elapsed.
    fn call_worker(
        &self,
        req: &RequestEnvelope,
        is_mutation: bool,
        deadline: Instant,
    ) -> Result<ResponseEnvelope, RpcError> {
        let mut guard = lock_until(&self.worker, deadline, "UIA worker")?;

        if guard.is_none() {
            if self.in_process_worker {
                *guard = Some(WorkerBackend::InProcess(InProcessWorker::spawn()?));
            } else {
                *guard = Some(WorkerBackend::Child(ChildWorker::spawn()?));
            }
        }

        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err(RpcError::new(
                ErrorCode::Timeout,
                "deadline expired before the UIA call started",
            )
            .retryable(true));
        }
        let mut req = req.clone();
        req.deadline_ms = Some(timeout.as_millis().max(1) as u64);

        match guard.as_mut().expect("worker initialized") {
            WorkerBackend::InProcess(inproc) => {
                let (reply_tx, reply_rx) = mpsc::channel();
                inproc
                    .tx
                    .send(InProcessJob {
                        req,
                        deadline,
                        reply_tx,
                    })
                    .map_err(|_| {
                        RpcError::new(
                            ErrorCode::ProviderHung,
                            "in-process UIA thread disconnected",
                        )
                    })?;
                reply_rx.recv_timeout(timeout).map_err(|_| {
                    RpcError::new(
                        ErrorCode::ProviderHung,
                        format!("in-process UIA call exceeded {}ms", timeout.as_millis()),
                    )
                    .retryable(!is_mutation)
                })
            }
            WorkerBackend::Child(_) => {
                let Some(WorkerBackend::Child(child)) = guard.take() else {
                    unreachable!("matched Child above");
                };

                let (tx, rx) = mpsc::channel();
                let mut child_stdin = child.stdin;
                let mut child_stdout = child.stdout;
                let mut child_proc = child.child;

                let io_thread = std::thread::spawn(move || {
                    let out = write_frame(&mut child_stdin, &req, &[])
                        .and_then(|()| read_frame::<_, ResponseEnvelope>(&mut child_stdout));
                    let _ = tx.send((out, child_stdin, child_stdout));
                });

                match rx.recv_timeout(timeout) {
                    Ok((Ok(Some((resp, _body))), stdin_back, stdout_back)) => {
                        let _ = io_thread.join();
                        *guard = Some(WorkerBackend::Child(ChildWorker {
                            child: child_proc,
                            stdin: stdin_back,
                            stdout: stdout_back,
                        }));
                        Ok(resp)
                    }
                    Ok((Ok(None), _, _)) | Ok((Err(_), _, _)) => {
                        let _ = child_proc.kill();
                        let _ = child_proc.wait();
                        self.worker_restarts.fetch_add(1, Ordering::Relaxed);
                        if let Ok(fresh) = ChildWorker::spawn() {
                            *guard = Some(WorkerBackend::Child(fresh));
                        }
                        Err(RpcError::new(
                            ErrorCode::ProviderHung,
                            "UIA worker exited unexpectedly and was restarted",
                        )
                        .retryable(!is_mutation))
                    }
                    Err(mpsc::RecvTimeoutError::Timeout)
                    | Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let _ = child_proc.kill();
                        let _ = child_proc.wait();
                        self.worker_restarts.fetch_add(1, Ordering::Relaxed);
                        if let Ok(fresh) = ChildWorker::spawn() {
                            *guard = Some(WorkerBackend::Child(fresh));
                        }
                        Err(RpcError::new(
                            ErrorCode::ProviderHung,
                            format!(
                                "UIA COM call exceeded {}ms hard deadline; killed and respawned child worker",
                                timeout.as_millis()
                            ),
                        )
                        .retryable(!is_mutation))
                    }
                }
            }
        }
    }

    /// Entry point for every authenticated request: refuses new work while draining for
    /// shutdown and tracks in-flight requests so `Shutdown` can wait for them.
    /// Returns `(ResponseEnvelope, binary_body, is_shutdown)`.
    pub fn handle_request(&self, req: &RequestEnvelope) -> (ResponseEnvelope, Vec<u8>, bool) {
        // Increment before checking `draining` (both SeqCst): Shutdown sets `draining` before it
        // counts in-flight requests, so every request either sees `draining` or is counted.
        self.inflight.fetch_add(1, Ordering::SeqCst);
        let out = if self.draining.load(Ordering::SeqCst) && !matches!(req.op, RequestOp::Shutdown)
        {
            (
                ResponseEnvelope::err(
                    req.id,
                    0,
                    RpcError::new(ErrorCode::ShuttingDown, "daemon is shutting down"),
                ),
                Vec::new(),
                false,
            )
        } else {
            let (mut resp, body, is_shutdown) = self.dispatch(req);
            add_default_hints(&mut resp);
            (resp, body, is_shutdown)
        };
        self.inflight.fetch_sub(1, Ordering::SeqCst);
        out
    }

    fn dispatch(&self, req: &RequestEnvelope) -> (ResponseEnvelope, Vec<u8>, bool) {
        let start = Instant::now();
        let mut others = Vec::new();
        let mut body = Vec::new();
        let mut is_shutdown = false;
        let res = match &req.op {
            RequestOp::Ping => Ok(ResponsePayload::Pong {
                protocol_version: PROTOCOL_VERSION,
                daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                instance_nonce: self.instance_nonce.clone(),
                pid: std::process::id(),
                session_id: self.session_id,
                worker_pid: self.worker_pid(),
                dpi_aware: self.dpi_aware,
                uptime_ms: self.started_at.elapsed().as_millis() as u64,
                integrity_level: self.integrity,
            }),
            RequestOp::Status => Ok(ResponsePayload::Status {
                pid: std::process::id(),
                session_id: self.session_id,
                worker_pid: self.worker_pid(),
                worker_restarts: self.worker_restarts.load(Ordering::Relaxed),
                last_human_input_ms_ago: self.monitor.ms_since_human_input(),
                degraded_capture_backends: self.capture.degraded_backends(),
                wgc_border_control_supported: self.capture.wgc_border_control_supported(),
                integrity_level: self.integrity,
            }),
            RequestOp::Displays => winhand_win::dpi::enumerate_displays()
                .map(|(virtual_desktop, displays)| ResponsePayload::Displays {
                    virtual_desktop,
                    displays,
                })
                .map_err(|e| RpcError::new(ErrorCode::Internal, e)),
            RequestOp::Windows { include_minimized } => {
                winhand_win::dpi::enumerate_windows(*include_minimized)
                    .map(|windows| ResponsePayload::Windows { windows })
                    .map_err(|e| RpcError::new(ErrorCode::Internal, e))
            }
            RequestOp::Observe(obs) => self
                .resolve_reachable(obs.hwnd, obs.window.as_ref(), &mut others)
                .and_then(|hwnd| {
                    let op = RequestOp::Observe(ObserveRequest {
                        hwnd,
                        window: None,
                        ..obs.clone()
                    });
                    self.worker_payload(req.id, op, self.request_deadline(start, req.deadline_ms))
                }),
            RequestOp::Find(find) => self
                .resolve_reachable(find.hwnd, find.window.as_ref(), &mut others)
                .and_then(|hwnd| {
                    let op = RequestOp::Find(winhand_proto::protocol::FindRequest {
                        hwnd,
                        window: None,
                        ..find.clone()
                    });
                    self.worker_payload(req.id, op, self.request_deadline(start, req.deadline_ms))
                }),
            RequestOp::FocusedRuntimeId => Err(RpcError::new(
                ErrorCode::InvalidRequest,
                "worker-only operation",
            )),
            RequestOp::Act(act) => self.prepare_act(act, &mut others).and_then(|act| {
                self.execute_act(
                    req.id,
                    &act,
                    self.request_deadline(start, req.deadline_ms),
                    false,
                )
            }),
            RequestOp::Batch(batch) => {
                self.execute_batch(req.id, batch, req.deadline_ms, start, &mut others)
            }
            RequestOp::WaitChange(wait) => self
                .resolve_reachable(wait.hwnd, wait.window.as_ref(), &mut others)
                .map(|hwnd| {
                    self.execute_wait_change(
                        req.id,
                        &WaitChangeRequest {
                            hwnd,
                            window: None,
                            ..wait.clone()
                        },
                    )
                }),
            RequestOp::Capture(cap) => {
                let resolved = match (cap.hwnd, &cap.window) {
                    (None, Some(sel)) => {
                        resolve_hwnd(0, Some(sel), &mut others).map(|hwnd| CaptureRequest {
                            hwnd: Some(hwnd),
                            window: None,
                            ..cap.clone()
                        })
                    }
                    _ => Ok(cap.clone()),
                };
                resolved
                    .and_then(|cap| self.capture.capture(&cap))
                    .map(|(payload, bytes)| {
                        body = bytes;
                        payload
                    })
            }
            RequestOp::Shutdown => {
                if self.draining.swap(true, Ordering::SeqCst) {
                    Err(RpcError::new(
                        ErrorCode::ShuttingDown,
                        "shutdown already in progress",
                    ))
                } else {
                    match self.drain_and_reap_worker() {
                        Ok(()) => {
                            is_shutdown = true;
                            Ok(ResponsePayload::ShutdownAck)
                        }
                        // Nothing was torn down: keep serving so the caller can retry.
                        Err(err) => {
                            self.draining.store(false, Ordering::SeqCst);
                            Err(err)
                        }
                    }
                }
            }
        };
        let elapsed = start.elapsed().as_millis() as u64;
        let mut resp = match res {
            Ok(payload) => ResponseEnvelope::ok(req.id, elapsed, payload),
            Err(err) => ResponseEnvelope::err(req.id, elapsed, err),
        };
        resp.other_matches = others;
        (resp, body, is_shutdown)
    }

    /// Let in-flight requests (other than the `Shutdown` itself) finish and settle any owed
    /// clipboard restore, then reap the worker. Fails, changing nothing, when either does not
    /// finish in time.
    fn drain_and_reap_worker(&self) -> Result<(), RpcError> {
        let drain_deadline = Instant::now() + SHUTDOWN_DRAIN;
        while self.inflight.load(Ordering::SeqCst) > 1 && Instant::now() < drain_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let still_running = self.inflight.load(Ordering::SeqCst).saturating_sub(1);
        if still_running > 0 {
            return Err(RpcError::new(
                ErrorCode::Timeout,
                format!("{still_running} request(s) still running; not shutting down"),
            )
            .retryable(true));
        }
        winhand_win::input::settle_clipboard_before_exit(Instant::now() + SHUTDOWN_DRAIN)?;
        let reap_deadline = Instant::now() + Duration::from_millis(self.worker_timeout_ms);
        match lock_until(&self.worker, reap_deadline, "UIA worker") {
            Ok(mut guard) => {
                if let Some(WorkerBackend::Child(mut c)) = guard.take() {
                    c.kill_hard();
                }
            }
            // The worker is in a kill-on-close job, so it still dies with this process.
            Err(err) => eprintln!(
                "winhand: shutdown could not reap the busy worker ({}); it exits with the supervisor",
                err.message
            ),
        }
        Ok(())
    }

    /// Whether this daemon runs at high (or system) integrity.
    fn elevated(&self) -> bool {
        self.integrity.is_some_and(|l| l >= IntegrityLevel::High)
    }

    /// Run a read-only UIA op on the worker and unwrap its payload.
    fn worker_payload(
        &self,
        req_id: u64,
        op: RequestOp,
        deadline: Instant,
    ) -> Result<ResponsePayload, RpcError> {
        let req = RequestEnvelope {
            id: req_id,
            deadline_ms: None,
            op,
        };
        let resp = self.call_worker(&req, false, deadline)?;
        if let Some(err) = resp.error {
            return Err(err);
        }
        resp.result
            .ok_or_else(|| RpcError::new(ErrorCode::Internal, "empty worker response"))
    }

    /// [`resolve_hwnd`], then refuse a window this daemon cannot drive.
    fn resolve_reachable(
        &self,
        hwnd: u64,
        window: Option<&WindowSelector>,
        others: &mut Vec<WindowMatch>,
    ) -> Result<u64, RpcError> {
        let hwnd = resolve_hwnd(hwnd, window, others)?;
        self.ensure_reachable(hwnd)?;
        Ok(hwnd)
    }

    /// Fail with `uipi_blocked` when `hwnd`'s process runs above this daemon's integrity level:
    /// UIPI would hand UIA a one-node tree and drop injected input without any error.
    fn ensure_reachable(&self, hwnd: u64) -> Result<(), RpcError> {
        let Some(own) = self.integrity else {
            return Ok(());
        };
        let Some((pid, process)) = winhand_win::dpi::window_process(hwnd) else {
            return Err(RpcError::new(
                ErrorCode::NotFound,
                format!("window 0x{hwnd:x} no longer exists"),
            )
            .hint("list windows again, or target the window by title or process"));
        };
        let blocked = match winhand_win::process::process_integrity_level(pid) {
            Ok(level) => level > own,
            // An elevated process denies a lower-integrity caller its token.
            Err(_) => own < IntegrityLevel::High,
        };
        if !blocked {
            return Ok(());
        }
        let name = if process.is_empty() {
            format!("pid {pid}")
        } else {
            process
        };
        let own = own.as_str();
        Err(RpcError::new(
            ErrorCode::UipiBlocked,
            format!(
                "{name} runs at a higher integrity level than the daemon ({own}); Windows blocks UI Automation and input into it"
            ),
        )
        .hint(format!(
            "{name} runs as administrator; the daemon runs at {own}: reinstall with `winhand install-task` from an elevated shell (it registers the task with highest privileges)"
        )))
    }

    /// Resolve the act's window and turn a window-local point target into screen coordinates.
    fn prepare_act(
        &self,
        act: &ActRequest,
        others: &mut Vec<WindowMatch>,
    ) -> Result<ActRequest, RpcError> {
        let hwnd = self.resolve_reachable(act.hwnd, act.window.as_ref(), others)?;
        let target = match &act.target {
            ElementTarget::Point { x, y, expect_frame } => {
                // Use the same origin we will verify under the input lock, even if the window
                // moves away and back while this request waits for the lock.
                let frame = expect_frame.or_else(|| winhand_win::dpi::window_visible_rect(hwnd)).ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::NotFound,
                        format!("could not read the bounds of window 0x{hwnd:x}"),
                    )
                })?;
                // The capture frame is checked under the input lock, right before injection.
                ElementTarget::Point {
                    x: frame.x.saturating_add(*x),
                    y: frame.y.saturating_add(*y),
                    expect_frame: *expect_frame,
                }
            }
            other => other.clone(),
        };
        Ok(ActRequest {
            hwnd,
            window: None,
            target,
            kind: act.kind.clone(),
            foreground_fallback: act.foreground_fallback,
            refind_stale_tokens: act.refind_stale_tokens,
            human_pause_ms: act.human_pause_ms,
        })
    }

    /// Resolve an element target to its live center through the worker's exact identity check;
    /// also reports whether that element holds keyboard focus.
    fn locate_target(
        &self,
        req_id: u64,
        act: &ActRequest,
        deadline: Instant,
    ) -> Result<(Point, bool), RpcError> {
        if let ElementTarget::Point { x, y, .. } = act.target {
            return Ok((Point::new(x, y), false));
        }
        let locate = ActRequest {
            kind: ActionKind::Locate,
            foreground_fallback: false,
            ..act.clone()
        };
        let req = RequestEnvelope {
            id: req_id,
            deadline_ms: None,
            op: RequestOp::Act(locate),
        };
        match self.call_worker(&req, false, deadline)? {
            ResponseEnvelope {
                ok: true,
                result:
                    Some(ResponsePayload::Act {
                        resolved_point: Some(point),
                        focus_verified,
                        ..
                    }),
                ..
            } => Ok((point, focus_verified)),
            ResponseEnvelope {
                error: Some(err), ..
            } => Err(err),
            _ => Err(RpcError::new(
                ErrorCode::NotFound,
                "could not resolve the target element's position",
            )),
        }
    }

    /// The foreground input lock, unless the caller (a batch after `focus_window`) holds it.
    fn foreground_guard(
        &self,
        held: bool,
        deadline: Instant,
    ) -> Result<Option<MutexGuard<'_, ()>>, RpcError> {
        if held {
            Ok(None)
        } else {
            lock_until(&self.foreground_lock, deadline, "foreground input").map(Some)
        }
    }

    fn focused_runtime_id(&self, req_id: u64, deadline: Instant) -> Result<Vec<i32>, RpcError> {
        match self.worker_payload(req_id, RequestOp::FocusedRuntimeId, deadline)? {
            ResponsePayload::FocusedRuntimeId { runtime_id } if !runtime_id.is_empty() => Ok(runtime_id),
            _ => Err(RpcError::new(ErrorCode::FocusNotVerified, "missing focused RuntimeId")),
        }
    }

    fn paste_focused(&self, req_id: u64, deadline: Instant, original: &[i32]) -> Result<bool, RpcError> {
        Ok(!original.is_empty() && self.focused_runtime_id(req_id, deadline)? == original)
    }

    /// `fg_held`: the caller already holds `foreground_lock` (a batch after `focus_window`).
    fn execute_act(
        &self,
        req_id: u64,
        act: &ActRequest,
        deadline: Instant,
        fg_held: bool,
    ) -> Result<ResponsePayload, RpcError> {
        if let ActionKind::Place {
            x,
            y,
            width,
            height,
        } = act.kind
        {
            // Window moves share the input lock, so no point click lands mid-move.
            let _fg = self.foreground_guard(fg_held, deadline)?;
            let frame = winhand_win::dpi::place_window(act.hwnd, Rect::new(x, y, width, height))?;
            return Ok(ResponsePayload::Act {
                tier_used: "window_place".into(),
                resolved_point: None,
                refound: false,
                detail: format!(
                    "visible frame now at ({}, {}) {}x{}",
                    frame.x, frame.y, frame.width, frame.height
                ),
                focus_verified: false,
            });
        }
        // Without an element target, window_state acts on the top-level window itself.
        if let (ActionKind::WindowState { state }, ElementTarget::Focused) =
            (&act.kind, &act.target)
        {
            // Window state changes share the input lock; focus also waits for the human.
            let _fg = self.foreground_guard(fg_held, deadline)?;
            if *state == WindowStateOp::Focus {
                self.monitor.ensure_human_idle(act.human_pause_ms)?;
            }
            set_window_state(act.hwnd, *state)?;
            return Ok(ResponsePayload::Act {
                tier_used: "window_state".into(),
                resolved_point: None,
                refound: false,
                detail: format!("window {state:?}"),
                focus_verified: false,
            });
        }
        let is_tier2_direct = matches!(
            act.kind,
            ActionKind::Click { .. }
                | ActionKind::Move
                | ActionKind::TypeText { .. }
                | ActionKind::Hotkey { .. }
                | ActionKind::Scroll { .. }
        );

        // Keep window moves out of point resolution, and hold the lock through a keyboard fallback.
        let targeted_type = matches!(act.kind, ActionKind::TypeText { .. })
            && matches!(act.target, ElementTarget::Token { .. } | ElementTarget::Locator { .. });
        let point_press = matches!(act.kind, ActionKind::Invoke)
            && matches!(act.target, ElementTarget::Point { .. });
        let _target_guard = if targeted_type || point_press {
            self.foreground_guard(fg_held, deadline)?
        } else {
            None
        };
        let mut type_target = None;
        if targeted_type {
            let insert = RequestEnvelope {
                id: req_id,
                deadline_ms: None,
                op: RequestOp::Act(act.clone()),
            };
            match self.call_worker(&insert, true, deadline)? {
                ResponseEnvelope { ok: true, result: Some(ResponsePayload::PasteTarget { runtime_id, point }), .. } => {
                    type_target = Some((runtime_id, point));
                }
                ResponseEnvelope { ok: true, result: Some(payload @ ResponsePayload::Act { .. }), .. } => return Ok(payload),
                ResponseEnvelope { ok: false, error: Some(e), .. } if e.code == ErrorCode::Unsupported => {}
                ResponseEnvelope { error: Some(e), .. } => return Err(e),
                _ => return Err(RpcError::new(ErrorCode::Internal, "invalid worker reply to type_text").retryable(false)),
            }
        }

        let paste = matches!(act.kind, ActionKind::PasteText { .. });
        let may_paste = paste || (act.foreground_fallback && matches!(act.kind, ActionKind::SetValue { .. }));
        // Hold the lock from the initial resolution through Enter. Other clients
        // can still observe the window, so carry the identity, never the locator.
        let _paste_guard = if may_paste { self.foreground_guard(fg_held, deadline)? } else { None };
        let mut pinned = None;
        if paste && matches!(act.target, ElementTarget::Focused) {
            winhand_win::input::verify_window_foreground(act.hwnd)?;
            pinned = Some((self.focused_runtime_id(req_id, deadline)?, None));
        } else if !is_tier2_direct {
            let submit = matches!(act.kind, ActionKind::SetValue { submit: true, .. });
            let fg_guard = if submit {
                let guard = self.foreground_guard(fg_held || may_paste, deadline)?;
                self.monitor.ensure_human_idle(act.human_pause_ms)?;
                guard
            } else {
                None
            };

            let worker_req = RequestEnvelope {
                id: req_id,
                deadline_ms: None,
                op: RequestOp::Act(if paste {
                    ActRequest {
                        kind: ActionKind::PasteText { text: String::new(), submit: false },
                        hwnd: act.hwnd,
                        window: None,
                        target: act.target.clone(),
                        foreground_fallback: false,
                        refind_stale_tokens: act.refind_stale_tokens,
                        human_pause_ms: act.human_pause_ms,
                    }
                } else {
                    act.clone()
                }),
            };
            let resp = self.call_worker(&worker_req, true, deadline)?;
            if let Some(ResponsePayload::PasteTarget { runtime_id, point }) = resp.result {
                if !resp.ok || !may_paste || runtime_id.is_empty() {
                    return Err(RpcError::new(ErrorCode::FocusNotVerified, "invalid paste target"));
                }
                pinned = Some((runtime_id, Some(point)));
            } else if resp.ok && let Some(payload) = resp.result {
                if submit {
                    let ResponsePayload::Act { focus_verified, .. } = &payload else {
                        return Err(RpcError::new(
                            ErrorCode::Internal,
                            "worker returned a non-Act payload for SetValue",
                        ));
                    };
                    if !*focus_verified {
                        return Err(RpcError::new(
                            ErrorCode::FocusNotVerified,
                            "value was set, but the element did not verifiably take keyboard focus; Enter was not sent",
                        )
                        .retryable(false));
                    }
                    ensure_before(deadline, false, "sending Enter")?;
                    send_hotkey(
                        act.hwnd,
                        &["Return".into()],
                        &self.monitor,
                        act.human_pause_ms,
                    )?;
                }
                drop(fg_guard);
                return Ok(payload);
            } else {
                let err = resp.error.unwrap_or_else(|| {
                    RpcError::new(ErrorCode::Internal, "empty worker response")
                });
                if may_paste || !act.foreground_fallback || err.code != ErrorCode::Unsupported {
                    return Err(err);
                }
            }
        }

        // Everything below is foreground input: take the lock before resolving the target, so
        // the resolution and the input happen without another client's input in between.
        let _fg_guard = self.foreground_guard(fg_held || may_paste || targeted_type || point_press, deadline)?;

        // Pointer actions and the semantic fallback need a point: either the explicit point, or
        // the element's live center from an exact identity match. Never a fuzzy guess.
        let needs_point = matches!(
            act.kind,
            ActionKind::Click { .. }
                | ActionKind::Move
                | ActionKind::Scroll { .. }
                | ActionKind::Invoke
                | ActionKind::Select
                | ActionKind::Toggle
        );
        let point = if matches!(act.kind, ActionKind::SetValue { .. }) {
            pinned.as_ref().and_then(|(_, point)| *point)
        } else if needs_point {
            Some(self.locate_target(req_id, act, deadline)?.0)
        } else {
            None
        };

        // Keyboard input with an element target goes only to that element: it must hold focus.
        if matches!(act.kind, ActionKind::TypeText { .. } | ActionKind::Hotkey { .. }) {
            match act.target {
                ElementTarget::Focused => {}
                ElementTarget::Point { .. } => {
                    return Err(RpcError::new(
                        ErrorCode::InvalidRequest,
                        "keyboard actions take an element target or none, not a point",
                    )
                    .hint("click the point first, then type without a target"));
                }
                _ => {
                    // A click can replace a field with another bearing the same label. Check the
                    // original identity, not a fresh locator match, whenever UIA supplied one.
                    let locate = || match &type_target {
                        Some((id, point)) => match self.paste_focused(req_id, deadline, id) {
                            Ok(focused) => Ok((*point, focused)),
                            Err(e) if e.code == ErrorCode::FocusNotVerified => Ok((*point, false)),
                            Err(e) => Err(e),
                        },
                        None => self.locate_target(req_id, act, deadline),
                    };
                    let (center, mut focused) = locate()?;
                    if !focused && targeted_type && act.foreground_fallback {
                        // Click into the field, then wait for the app to give it the keyboard.
                        let click = Some((MouseButton::Left, 1));
                        ensure_before(deadline, true, "clicking the field")?;
                        send_mouse(act.hwnd, center, click, &self.monitor, act.human_pause_ms)?;
                        for _ in 0..5 {
                            focused = locate().map_err(|e| e.retryable(false))?.1;
                            if focused {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                    if !focused {
                        return Err(RpcError::new(
                            ErrorCode::FocusNotVerified,
                            "the target element does not have keyboard focus; nothing was typed",
                        )
                        .retryable(!(targeted_type && act.foreground_fallback))
                        .hint("click the element first (a click act on it), then type"));
                    }
                }
            }
        }

        // A screenshot-derived point is valid only for the frame it was captured in: check it
        // under the lock, immediately before injecting.
        if let ElementTarget::Point {
            expect_frame: Some(expected),
            ..
        } = &act.target
        {
            let now = winhand_win::dpi::window_visible_rect(act.hwnd);
            if now != Some(*expected) {
                return Err(stale_capture(act.hwnd, *expected, now));
            }
        }

        let paste_focused = || {
            let Some((original, _)) = &pinned else { return Ok(false) };
            self.paste_focused(req_id, deadline, original)
        };
        ensure_before(deadline, true, "foreground input")?;
        let pause = act.human_pause_ms;
        let act_payload = |tier: &str, detail: String| ResponsePayload::Act {
            tier_used: tier.into(),
            resolved_point: point,
            refound: false,
            detail,
            focus_verified: false,
        };

        match (&act.kind, point) {
            (ActionKind::Click { button, count }, Some(p)) => {
                send_mouse(act.hwnd, p, Some((*button, *count)), &self.monitor, pause)?;
                Ok(act_payload(
                    "tier2_send_input_click",
                    format!("clicked {button:?} x{count} at ({}, {})", p.x, p.y),
                ))
            }
            (ActionKind::Invoke | ActionKind::Select | ActionKind::Toggle, Some(p)) => {
                send_mouse(
                    act.hwnd,
                    p,
                    Some((MouseButton::Left, 1)),
                    &self.monitor,
                    pause,
                )?;
                Ok(act_payload(
                    "tier2_semantic_fallback_click",
                    format!("fallback-clicked at ({}, {})", p.x, p.y),
                ))
            }
            (ActionKind::SetValue { value, submit }, Some(p)) => {
                send_mouse(
                    act.hwnd,
                    p,
                    Some((MouseButton::Left, 1)),
                    &self.monitor,
                    pause,
                )?;
                ensure_before(deadline, false, "pasting the value")?;
                paste_text_safe(act.hwnd, value, *submit, &self.monitor, pause, deadline, paste_focused)?;
                Ok(act_payload(
                    "tier2_semantic_fallback_paste",
                    format!(
                        "fallback-pasted {} chars (submit={submit})",
                        value.chars().count()
                    ),
                ))
            }
            (ActionKind::Move, Some(p)) => {
                send_mouse(act.hwnd, p, None, &self.monitor, pause)?;
                Ok(act_payload(
                    "tier2_send_input_move",
                    format!("moved cursor to ({}, {})", p.x, p.y),
                ))
            }
            (ActionKind::Scroll { delta_x, delta_y }, Some(p)) => {
                send_scroll(act.hwnd, p, *delta_x, *delta_y, &self.monitor, pause)?;
                Ok(act_payload(
                    "tier2_send_input_scroll",
                    format!("scrolled ({delta_x}, {delta_y})"),
                ))
            }
            (ActionKind::TypeText { text }, _) => {
                send_unicode_text(act.hwnd, text, &self.monitor, pause)?;
                Ok(act_payload(
                    "tier2_send_input_unicode",
                    format!("typed {} chars", text.chars().count()),
                ))
            }
            (ActionKind::PasteText { text, submit }, _) => {
                paste_text_safe(act.hwnd, text, *submit, &self.monitor, pause, deadline, paste_focused)?;
                Ok(act_payload(
                    "tier2_clipboard_excluded_paste",
                    format!(
                        "pasted {} chars (Win+V excluded, submit={submit})",
                        text.chars().count()
                    ),
                ))
            }
            (ActionKind::Hotkey { keys }, _) => {
                send_hotkey(act.hwnd, keys, &self.monitor, pause)?;
                Ok(act_payload(
                    "tier2_send_input_hotkey",
                    format!("hotkey {}", keys.join("+")),
                ))
            }
            _ => Err(RpcError::new(
                ErrorCode::Unsupported,
                "foreground fallback is not supported for this action kind",
            )),
        }
    }

    fn execute_batch(
        &self,
        req_id: u64,
        batch: &BatchRequest,
        deadline_ms: Option<u64>,
        start: Instant,
        others: &mut Vec<WindowMatch>,
    ) -> Result<ResponsePayload, RpcError> {
        if batch.steps.is_empty() || batch.steps.len() > 64 {
            return Err(RpcError::new(
                ErrorCode::InvalidRequest,
                "batch requires 1..=64 steps",
            ));
        }

        let batch_deadline =
            deadline_ms.map(|ms| start + Duration::from_millis(ms.clamp(1, MAX_BATCH_DEADLINE_MS)));
        // Each step gets the usual per-request budget, never past the batch's own deadline.
        let step_deadline = || capped(self.request_deadline(Instant::now(), None), batch_deadline);
        let batch_expired = || batch_deadline.is_some_and(|b| Instant::now() >= b);
        let mut default = BatchDefault {
            hwnd: (batch.hwnd != 0).then_some(batch.hwnd),
            window: batch.window.as_ref(),
            explicit: batch.hwnd != 0 || batch.window.is_some(),
        };

        let mut results = Vec::with_capacity(batch.steps.len());
        let mut completed = 0usize;
        let mut failed_step = None;
        // Taken by `focus_window` and held to the end of the batch, so the focus and the input
        // that follows are never split by another client's foreground input.
        let mut fg_guard: Option<MutexGuard<'_, ()>> = None;

        for (index, step) in batch.steps.iter().enumerate() {
            let kind = step.tag().to_string();
            if batch_expired() {
                failed_step = Some(index);
                results.push(BatchStepResult {
                    index,
                    kind,
                    ok: false,
                    result: None,
                    error: Some(
                        RpcError::new(ErrorCode::Timeout, "batch deadline exceeded")
                            .retryable(false),
                    ),
                });
                break;
            }

            default.before_step(step);
            match self.run_step(
                req_id,
                batch,
                step,
                &mut default,
                step_deadline(),
                batch_deadline,
                others,
                &mut fg_guard,
            ) {
                Ok(payload) => {
                    completed += 1;
                    default.after_step(&payload);
                    results.push(BatchStepResult {
                        index,
                        kind,
                        ok: true,
                        result: Some(payload),
                        error: None,
                    });
                    if let BatchStep::Act(act) = step
                        && act.delay_after_ms > 0
                    {
                        let delay = Duration::from_millis(act.delay_after_ms.min(2_000));
                        let delay = batch_deadline.map_or(delay, |b| {
                            delay.min(b.saturating_duration_since(Instant::now()))
                        });
                        std::thread::sleep(delay);
                    }
                }
                Err(err) => {
                    failed_step = Some(index);
                    results.push(BatchStepResult {
                        index,
                        kind,
                        ok: false,
                        result: None,
                        error: Some(err),
                    });
                    if batch.stop_on_error {
                        break;
                    }
                }
            }
        }

        // An expired batch deadline skips the final observation instead of granting it fresh time.
        let final_diff = if batch.final_observe_diff
            && !batch_expired()
            && let Ok(hwnd) = self.step_hwnd(0, None, &mut default, others)
        {
            let obs = ObserveRequest {
                diff: true,
                context: 2,
                ..ObserveRequest::for_hwnd(hwnd)
            };
            match self.worker_payload(req_id, RequestOp::Observe(obs), step_deadline()) {
                Ok(ResponsePayload::Observe { diff, .. }) => diff,
                _ => None,
            }
        } else {
            None
        };

        Ok(ResponsePayload::Batch {
            completed,
            total: batch.steps.len(),
            failed_step,
            steps: results,
            final_diff,
        })
    }

    /// Window for a batch step: its own `hwnd`/`window`, else the batch default (resolved once).
    fn step_hwnd(
        &self,
        hwnd: u64,
        window: Option<&WindowSelector>,
        default: &mut BatchDefault<'_>,
        others: &mut Vec<WindowMatch>,
    ) -> Result<u64, RpcError> {
        if hwnd != 0 || window.is_some() {
            return resolve_hwnd(hwnd, window, others);
        }
        if let Some(hwnd) = default.hwnd {
            return Ok(hwnd);
        }
        if let Some(sel) = default.window {
            let hwnd = resolve_hwnd(0, Some(sel), others)?;
            default.hwnd = Some(hwnd);
            return Ok(hwnd);
        }
        Err(RpcError::new(
            ErrorCode::InvalidRequest,
            "this step names no window and the batch has no default window",
        )
        .hint("add \"window\" to the step or to the batch"))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_step<'s>(
        &'s self,
        req_id: u64,
        batch: &BatchRequest,
        step: &BatchStep,
        default: &mut BatchDefault<'_>,
        deadline: Instant,
        batch_deadline: Option<Instant>,
        others: &mut Vec<WindowMatch>,
        fg: &mut Option<MutexGuard<'s, ()>>,
    ) -> Result<ResponsePayload, RpcError> {
        match step {
            BatchStep::Act(s) => {
                let hwnd = self.step_hwnd(s.hwnd, s.window.as_ref(), default, others)?;
                let act = ActRequest {
                    hwnd,
                    window: None,
                    target: s.target.clone(),
                    kind: s.kind.clone(),
                    foreground_fallback: s.foreground_fallback,
                    refind_stale_tokens: batch.refind_stale_tokens,
                    human_pause_ms: BATCH_HUMAN_PAUSE_MS,
                };
                let act = self.prepare_act(&act, others)?;
                self.execute_act(req_id, &act, deadline, fg.is_some())
            }
            BatchStep::Observe(o) => {
                let hwnd = self.step_hwnd(o.hwnd, o.window.as_ref(), default, others)?;
                self.ensure_reachable(hwnd)?;
                let op = RequestOp::Observe(ObserveRequest {
                    hwnd,
                    window: None,
                    ..o.clone()
                });
                self.worker_payload(req_id, op, deadline)
            }
            BatchStep::Find(f) => {
                let hwnd = self.step_hwnd(f.hwnd, f.window.as_ref(), default, others)?;
                self.ensure_reachable(hwnd)?;
                let op = RequestOp::Find(winhand_proto::protocol::FindRequest {
                    hwnd,
                    window: None,
                    ..f.clone()
                });
                self.worker_payload(req_id, op, deadline)
            }
            BatchStep::Wait(w) => {
                let hwnd = self.step_hwnd(w.hwnd, w.window.as_ref(), default, others)?;
                self.ensure_reachable(hwnd)?;
                let timeout_ms = batch_deadline.map_or(w.timeout_ms, |b| {
                    w.timeout_ms
                        .min(b.saturating_duration_since(Instant::now()).as_millis() as u64)
                });
                let wait = WaitChangeRequest {
                    hwnd,
                    window: None,
                    timeout_ms,
                    ..w.clone()
                };
                let payload = self.execute_wait_change(req_id, &wait);
                // Later steps assume the condition held, so an unmet wait fails the step.
                if let ResponsePayload::WaitChange {
                    satisfied: false,
                    wake_reason,
                    ..
                } = &payload
                {
                    return Err(RpcError::new(
                        ErrorCode::Timeout,
                        format!("wait condition not met within {timeout_ms}ms ({wake_reason})"),
                    )
                    .retryable(true));
                }
                Ok(payload)
            }
            BatchStep::FocusWindow(f) => {
                let hwnd = self.step_hwnd(f.hwnd, f.window.as_ref(), default, others)?;
                if fg.is_none() {
                    *fg = Some(lock_until(
                        &self.foreground_lock,
                        deadline,
                        "foreground input",
                    )?);
                }
                self.monitor.ensure_human_idle(BATCH_HUMAN_PAUSE_MS)?;
                focus_window(hwnd)?;
                Ok(ResponsePayload::FocusWindow {
                    hwnd,
                    title: window_title(hwnd),
                })
            }
            BatchStep::Launch(l) => {
                let wait = Duration::from_millis(l.timeout_ms.min(MAX_BATCH_DEADLINE_MS));
                self.launch(l, capped(Instant::now() + wait, batch_deadline), others)
            }
        }
    }

    /// Start `step.path` and wait until `deadline` for its window (see [`LaunchStep`]). An
    /// elevated daemon starts it through Explorer, so the app runs as the user, not as admin.
    fn launch(
        &self,
        step: &LaunchStep,
        deadline: Instant,
        others: &mut Vec<WindowMatch>,
    ) -> Result<ResponsePayload, RpcError> {
        let before: HashSet<u64> = winhand_win::dpi::enumerate_windows(true)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e))?
            .iter()
            .map(|w| w.hwnd)
            .collect();
        let pid = if self.elevated() {
            winhand_win::process::shell_launch_as_user(&step.path, &step.args)?;
            None
        } else {
            winhand_win::process::shell_launch(&step.path, &step.args)?
        };
        let image = WindowSelector {
            title: None,
            process: step.path.rsplit(['\\', '/']).next().map(str::to_string),
        };
        let launched =
            |w: &winhand_proto::protocol::WindowInfo, new_window: bool| ResponsePayload::Launch {
                new_window,
                pid,
                hwnd: Some(w.hwnd),
                title: Some(w.title.clone()),
                process_name: Some(w.process_name.clone()),
            };
        // A launcher (conhost, cmd, a stub exe) hands over to another process, whose window this
        // cannot tie to `path`. After a grace period report it, but never as verified.
        let settle = Instant::now() + Duration::from_secs(3);
        loop {
            let windows = winhand_win::dpi::enumerate_windows(false)
                .map_err(|e| RpcError::new(ErrorCode::Internal, e))?;
            let mut fresh = windows.iter().filter(|w| !before.contains(&w.hwnd));
            let found = match &step.wait_window {
                Some(sel) => fresh.find(|w| sel.matches(w)),
                None => {
                    let fresh: Vec<_> = fresh.collect();
                    fresh
                        .iter()
                        .find(|w| pid == Some(w.pid))
                        .or_else(|| fresh.iter().find(|w| image.matches(w)))
                        .copied()
                }
            };
            if let Some(w) = found {
                return Ok(launched(w, true));
            }
            if step.wait_window.is_none()
                && Instant::now() >= settle
                && let Some(w) = windows.iter().find(|w| !before.contains(&w.hwnd))
            {
                return Ok(launched(w, false));
            }
            if Instant::now() >= deadline {
                let Some(sel) = &step.wait_window else {
                    // The shell took it (e.g. handed to an already running app): no window.
                    return Ok(ResponsePayload::Launch {
                        new_window: false,
                        pid,
                        hwnd: None,
                        title: None,
                        process_name: None,
                    });
                };
                // A single-instance app may reuse an existing window: report it, but it is not
                // a verified new window, so it never becomes the batch default.
                return match resolve_window(&windows, sel) {
                    Ok((w, more)) => {
                        merge_others(others, more);
                        Ok(launched(w, false))
                    }
                    Err(_) => Err(RpcError::new(
                        ErrorCode::Timeout,
                        format!(
                            "started {:?} but no window matching wait_window appeared in time",
                            step.path
                        ),
                    )
                    .retryable(false)
                    .hint("check wait_window's title/process, or raise timeout_ms")),
                };
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn execute_wait_change(&self, req_id: u64, wait: &WaitChangeRequest) -> ResponsePayload {
        let start_seq = self.monitor.event_seq_for(wait.hwnd);
        match &wait.condition {
            WaitCondition::Changed => {
                let (events_seen, wake_reason) = self.monitor.wait_for_hwnd_events(
                    wait.hwnd,
                    start_seq,
                    wait.quiet_ms,
                    wait.timeout_ms,
                    true,
                );
                ResponsePayload::WaitChange {
                    satisfied: events_seen > 0,
                    events_seen,
                    wake_reason,
                }
            }
            WaitCondition::Stable => {
                let (events_seen, wake_reason) = self.monitor.wait_for_hwnd_events(
                    wait.hwnd,
                    start_seq,
                    wait.quiet_ms,
                    wait.timeout_ms,
                    false,
                );
                ResponsePayload::WaitChange {
                    satisfied: wake_reason == "quiet" || wake_reason == "event_settled",
                    events_seen,
                    wake_reason,
                }
            }
            WaitCondition::TextPresent { text } | WaitCondition::TextGone { text } => {
                let want_present = matches!(wait.condition, WaitCondition::TextPresent { .. });
                let needle = text.to_ascii_lowercase();
                let deadline = Instant::now() + Duration::from_millis(wait.timeout_ms);
                let mut total_events = 0u64;
                let mut last_seq = start_seq;

                while Instant::now() < deadline {
                    // Full-depth, document-traversing observation: `TextGone` is only claimed
                    // from a complete (non-truncated) tree.
                    let obs_req = RequestEnvelope {
                        id: req_id,
                        deadline_ms: None,
                        op: RequestOp::Observe(ObserveRequest {
                            hwnd: wait.hwnd,
                            window: None,
                            max_nodes: 5_000,
                            max_depth: 32,
                            diff: false,
                            context: 0,
                            filter: Some(needle.clone()),
                            role: None,
                            include_offscreen: true,
                            traverse_document: true,
                        }),
                    };
                    let observe_deadline =
                        deadline.min(Instant::now() + Duration::from_millis(1_500));
                    if let Ok(ResponseEnvelope {
                        ok: true,
                        result:
                            Some(ResponsePayload::Observe {
                                nodes, truncated, ..
                            }),
                        ..
                    }) = self.call_worker(&obs_req, false, observe_deadline)
                    {
                        let found = !nodes.is_empty();
                        if want_present && found {
                            return ResponsePayload::WaitChange {
                                satisfied: true,
                                events_seen: total_events,
                                wake_reason: "text_present".into(),
                            };
                        }
                        if !want_present && !found && !truncated {
                            return ResponsePayload::WaitChange {
                                satisfied: true,
                                events_seen: total_events,
                                wake_reason: "text_gone".into(),
                            };
                        }
                    }

                    let remaining = deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis() as u64;
                    let step_ms = remaining.min(250);
                    if step_ms == 0 {
                        break;
                    }
                    let (ev, _) = self.monitor.wait_for_hwnd_events(
                        wait.hwnd,
                        last_seq,
                        wait.quiet_ms.min(50),
                        step_ms,
                        true,
                    );
                    total_events += ev;
                    last_seq = self.monitor.event_seq_for(wait.hwnd);
                }

                ResponsePayload::WaitChange {
                    satisfied: false,
                    events_seen: total_events,
                    wake_reason: "timeout".into(),
                }
            }
        }
    }

    /// Write `resp`; on a shutdown acknowledgement, flip the shutdown flag even if the write
    /// failed (the drain already happened) and report the undelivered acknowledgement.
    fn finish_response(
        &self,
        written: Result<(), winhand_proto::wire::WireError>,
        is_shutdown: bool,
    ) -> bool {
        if is_shutdown {
            if let Err(e) = &written {
                eprintln!("winhand: shutdown acknowledgement not delivered: {e}");
            }
            self.shutdown.store(true, Ordering::Release);
            return false;
        }
        written.is_ok()
    }

    /// Serve requests on an authenticated stream. TCP passes the session's [`FrameSealer`];
    /// the SID-verified named pipe passes `None`.
    fn serve_authenticated_stream<S: Read + Write>(
        &self,
        mut stream: S,
        mut sealer: Option<FrameSealer>,
    ) {
        while !self.shutdown.load(Ordering::Acquire) {
            let next = match sealer.as_mut() {
                Some(s) => s.read::<_, RequestEnvelope>(&mut stream, 0),
                None => read_frame_bounded::<_, RequestEnvelope>(&mut stream, 0),
            };
            let req = match next {
                Ok(Some((r, _body))) => r,
                Ok(None) | Err(_) => break,
            };
            let (resp, body, is_shutdown) = self.handle_request(&req);
            let written = match sealer.as_mut() {
                Some(s) => s.write(&mut stream, &resp, &body),
                None => write_frame(&mut stream, &resp, &body),
            };
            if !self.finish_response(written, is_shutdown) {
                break;
            }
        }
    }
}

struct ConnGuard(Arc<Supervisor>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active_tcp_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bind the mutually-authenticated loopback TCP listener (and optional hardened Named Pipe)
/// and serve requests until `Shutdown` is received.
pub fn run_serve(args: &ServeArgs) -> Result<(), CliError> {
    // Bind before anything else: if another daemon already owns the port, fail without
    // spawning a worker or touching its token file.
    let listener = TcpListener::bind(("127.0.0.1", args.port))
        .map_err(|e| CliError::failed(format!("bind 127.0.0.1:{} failed: {e}", args.port)))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| CliError::failed(format!("local_addr failed: {e}")))?;

    let sup = Supervisor::new(args)?;
    sup.write_token_file(Path::new(&args.token_file))?;

    // The pipe authorizes by user SID, which the user's non-elevated token shares: an
    // elevated daemon serves TCP only (its token file is readable by elevated callers only).
    #[cfg(windows)]
    if args.pipe.is_some() && sup.elevated() {
        eprintln!("winhand: named pipe disabled: the daemon runs at high integrity");
    }
    #[cfg(windows)]
    if let Some(pipe_name) = args.pipe.as_ref().filter(|_| !sup.elevated()) {
        let sup_pipe = Arc::clone(&sup);
        let pipe = pipe_name.clone();
        let _ = std::thread::Builder::new()
            .name("cu-named-pipe".into())
            .spawn(move || {
                if let Err(err) = winhand_win::ipc::serve_named_pipe(&pipe, move |mut stream| {
                    // Per MSDN: read first frame BEFORE calling ImpersonateNamedPipeClient!
                    let first_req = match read_frame_bounded::<_, RequestEnvelope>(&mut stream, 0) {
                        Ok(Some((r, _))) => r,
                        _ => return,
                    };
                    if !stream.verify_peer_after_read() {
                        let _ = write_frame(
                            &mut stream,
                            &ResponseEnvelope::err(
                                first_req.id,
                                0,
                                RpcError::new(
                                    ErrorCode::Unauthorized,
                                    "named pipe peer SID verification failed",
                                ),
                            ),
                            &[],
                        );
                        return;
                    }
                    let (resp, body, is_shutdown) = sup_pipe.handle_request(&first_req);
                    let written = write_frame(&mut stream, &resp, &body);
                    if !sup_pipe.finish_response(written, is_shutdown) {
                        return;
                    }
                    sup_pipe.serve_authenticated_stream(stream, None);
                }) {
                    eprintln!("winhand: named pipe listener stopped: {err}");
                }
            });
    }

    eprintln!(
        "winhand listening on {} (session={} pid={} dpi_aware={} token_file={})",
        local_addr,
        sup.session_id,
        std::process::id(),
        sup.dpi_aware,
        args.token_file
    );

    listener
        .set_nonblocking(true)
        .map_err(|e| CliError::failed(format!("set_nonblocking failed: {e}")))?;

    while !sup.shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                // Enforce bounded TCP connection concurrency to prevent thread exhaustion DoS.
                let cur = sup.active_tcp_conns.fetch_add(1, Ordering::AcqRel);
                if cur >= MAX_TCP_CONNECTIONS {
                    sup.active_tcp_conns.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_write_timeout(Some(TCP_IO_TIMEOUT));
                let s = Arc::clone(&sup);
                let _ = std::thread::spawn(move || {
                    let _guard = ConnGuard(Arc::clone(&s));
                    handle_tcp_client(&s, stream);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                eprintln!("winhand: accept error: {err}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    Ok(())
}

fn handle_tcp_client(sup: &Supervisor, mut stream: TcpStream) {
    let sealer = {
        let mut handshake = DeadlineStream {
            inner: &mut stream,
            deadline: Instant::now() + HANDSHAKE_TIMEOUT,
        };
        sup.authenticate_tcp_stream(&mut handshake)
    };
    let Some(sealer) = sealer else {
        return;
    };
    if stream.set_read_timeout(Some(TCP_IO_TIMEOUT)).is_err() {
        return;
    }
    sup.serve_authenticated_stream(stream, Some(sealer));
}

#[cfg(test)]
mod tests {
    use super::*;
    use winhand_proto::auth::read_token_file;
    use winhand_proto::wire::MAX_BODY_BYTES;
    use std::net::TcpListener;

    fn test_supervisor(tag: &str) -> (Arc<Supervisor>, std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("winhand-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tok_path = dir.join("daemon.token");
        // A stale token on disk must be replaced, never reused.
        std::fs::write(&tok_path, "stale-token\n").unwrap();
        let args = ServeArgs {
            port: 0,
            token_file: tok_path.to_string_lossy().into_owned(),
            pipe: None,
            worker_timeout_ms: 2_000,
            in_process_worker: true,
        };
        let sup = Supervisor::new(&args).unwrap();
        sup.write_token_file(&tok_path).unwrap();
        let token = read_token_file(&tok_path).unwrap();
        assert_ne!(token, "stale-token");
        (sup, dir, token)
    }

    #[test]
    fn an_unfocused_hotkey_target_never_gets_a_fallback_click() {
        let (sup, dir, _) = test_supervisor("hotkey-no-click");
        let (tx, rx) = mpsc::channel::<InProcessJob>();
        *sup.worker.lock().unwrap() = Some(WorkerBackend::InProcess(InProcessWorker { tx }));
        let worker = std::thread::spawn(move || {
            let job = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let reply = ResponsePayload::Act {
                tier_used: "tier1_locate".into(),
                resolved_point: Some(Point::new(1, 1)),
                refound: false,
                detail: String::new(),
                focus_verified: false,
            };
            job.reply_tx.send(ResponseEnvelope::ok(job.req.id, 0, reply)).unwrap();
        });
        let act = serde_json::from_str(r#"{"target":{"by":"locator","name":"Save"},"kind":{"action":"hotkey","keys":["Enter"]},"foreground_fallback":true}"#).unwrap();
        let err = sup.execute_act(1, &act, Instant::now() + Duration::from_secs(2), false).unwrap_err();
        assert_eq!(err.code, ErrorCode::FocusNotVerified);
        worker.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn replacing_a_same_named_control_cannot_retarget_a_pending_paste() {
        let (sup, dir, _) = test_supervisor("paste-pin");
        let (tx, rx) = mpsc::channel::<InProcessJob>();
        *sup.worker.lock().unwrap() = Some(WorkerBackend::InProcess(InProcessWorker { tx }));
        let worker = std::thread::spawn(move || {
            // A replacement control now matches the original locator. A second
            // locator lookup would report it focused, but its RuntimeId differs.
            for runtime_id in [vec![42, 7], vec![42, 8], vec![]] {
                let job = rx.recv_timeout(Duration::from_secs(2)).unwrap();
                let reply = match job.req.op {
                    RequestOp::FocusedRuntimeId => ResponsePayload::FocusedRuntimeId { runtime_id },
                    _ => panic!("the focus check must not resolve a locator"),
                };
                job.reply_tx.send(ResponseEnvelope::ok(job.req.id, 0, reply)).unwrap();
            }
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        let original = [42, 7];
        assert!(sup.paste_focused(1, deadline, &original).unwrap());
        assert!(!sup.paste_focused(1, deadline, &original).unwrap());
        assert_eq!(sup.paste_focused(1, deadline, &original).unwrap_err().code, ErrorCode::FocusNotVerified);
        assert!(!sup.paste_focused(1, deadline, &[]).unwrap());
        worker.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Run the client half of the handshake and return the client's sealer.
    fn client_handshake(client: &mut TcpStream, token: &str) -> FrameSealer {
        let cnonce = random_hex(16).unwrap();
        write_frame(
            client,
            &ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_nonce: cnonce.clone(),
            },
            &[],
        )
        .unwrap();
        let (sh, _): (ServerHello, _) = read_frame_bounded(client, 0).unwrap().unwrap();
        assert!(constant_time_eq(
            sh.server_mac.as_bytes(),
            server_auth_mac(token, &cnonce, &sh.server_nonce).as_bytes()
        ));
        write_frame(
            client,
            &ClientAuth {
                client_mac: client_auth_mac(token, &cnonce, &sh.server_nonce),
            },
            &[],
        )
        .unwrap();
        let (ar, _): (AuthResult, _) = read_frame_bounded(client, 0).unwrap().unwrap();
        assert!(ar.ok);
        FrameSealer::new(session_key(token, &cnonce, &sh.server_nonce), Peer::Client)
    }

    fn ping(id: u64) -> RequestEnvelope {
        RequestEnvelope {
            id,
            deadline_ms: None,
            op: RequestOp::Ping,
        }
    }

    #[test]
    fn sealed_session_serves_requests_and_drops_unsealed_frames() {
        let (sup, dir, token) = test_supervisor("auth");
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let sup_clone = Arc::clone(&sup);
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (s, _) = listener.accept().unwrap();
                handle_tcp_client(&sup_clone, s);
            }
        });

        // 1. Valid handshake, then a sealed Ping round trip.
        let mut client = TcpStream::connect(addr).unwrap();
        let mut sealer = client_handshake(&mut client, &token);
        sealer.write(&mut client, &ping(9), &[]).unwrap();
        let (resp, _): (ResponseEnvelope, _) =
            sealer.read(&mut client, MAX_BODY_BYTES).unwrap().unwrap();
        assert!(resp.ok);
        assert_eq!(resp.id, 9);
        drop(client);

        // 2. After a valid handshake, an unsealed request is rejected: the server closes the
        //    connection without answering.
        let mut client = TcpStream::connect(addr).unwrap();
        let _sealer = client_handshake(&mut client, &token);
        write_frame(&mut client, &ping(10), &[]).unwrap();
        let reply = read_frame::<_, ResponseEnvelope>(&mut client);
        assert!(!matches!(reply, Ok(Some(_))));
        drop(client);

        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_drains_and_refuses_later_requests() {
        let (sup, dir, _token) = test_supervisor("drain");
        let (ack, _, is_shutdown) = sup.handle_request(&RequestEnvelope {
            id: 1,
            deadline_ms: None,
            op: RequestOp::Shutdown,
        });
        assert!(ack.ok && is_shutdown);

        let (late, _, late_shutdown) = sup.handle_request(&ping(2));
        assert!(!late.ok && !late_shutdown);
        assert_eq!(late.error.unwrap().code, ErrorCode::ShuttingDown);

        let (again, _, again_shutdown) = sup.handle_request(&RequestEnvelope {
            id: 3,
            deadline_ms: None,
            op: RequestOp::Shutdown,
        });
        assert!(!again.ok && !again_shutdown);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_verified_new_launch_window_becomes_the_implicit_default() {
        let launch = |new_window, hwnd| ResponsePayload::Launch {
            new_window,
            pid: None,
            hwnd,
            title: None,
            process_name: None,
        };
        let focus = ResponsePayload::FocusWindow {
            hwnd: 7,
            title: "a".into(),
        };
        let mut implicit = BatchDefault {
            hwnd: None,
            window: None,
            explicit: false,
        };
        let launch_step = BatchStep::Launch(LaunchStep {
            path: "x.exe".into(),
            args: Vec::new(),
            wait_window: None,
            timeout_ms: 1,
        });
        implicit.after_step(&focus);
        assert_eq!(implicit.hwnd, Some(7));
        // Entering a launch clears it even when the launch then fails (no after_step).
        implicit.before_step(&launch_step);
        assert_eq!(implicit.hwnd, None, "a failed launch leaves no default");
        implicit.after_step(&focus);
        implicit.before_step(&launch_step);
        implicit.after_step(&launch(false, Some(9)));
        assert_eq!(implicit.hwnd, None, "a reused window never becomes it");
        implicit.before_step(&launch_step);
        implicit.after_step(&launch(true, Some(11)));
        assert_eq!(implicit.hwnd, Some(11));

        let mut explicit = BatchDefault {
            hwnd: Some(3),
            window: None,
            explicit: true,
        };
        explicit.before_step(&launch_step);
        explicit.after_step(&launch(false, None));
        explicit.after_step(&focus);
        assert_eq!(explicit.hwnd, Some(3));
    }

    #[test]
    fn lock_until_times_out_without_executing() {
        let m = Mutex::new(());
        let _held = m.lock().unwrap();
        let err = lock_until(&m, Instant::now() + Duration::from_millis(20), "test").unwrap_err();
        assert_eq!(err.code, ErrorCode::Timeout);
        assert_eq!(err.retryable, Some(true));
    }

    #[test]
    fn serve_that_cannot_bind_leaves_the_running_daemons_token_alone() {
        let dir = std::env::temp_dir().join(format!("winhand-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tok_path = dir.join("daemon.token");
        std::fs::write(&tok_path, "running-daemon-token\n").unwrap();

        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let args = ServeArgs {
            port: occupied.local_addr().unwrap().port(),
            token_file: tok_path.to_string_lossy().into_owned(),
            pipe: None,
            worker_timeout_ms: 2_000,
            in_process_worker: true,
        };
        assert!(run_serve(&args).is_err());
        assert_eq!(read_token_file(&tok_path).unwrap(), "running-daemon-token");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
