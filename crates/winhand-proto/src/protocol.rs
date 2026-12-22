//! Typed RPC request/response/error protocol shared by `winhand` supervisor,
//! restartable MTA UIA worker, and CLI clients.

use crate::bad_uia::{AccessibilityStrategy, WindowToolkit};
use crate::geometry::{DisplayInfo, Point, Rect, VirtualDesktop};
use crate::tree::{AnnotatedNode, TreeDiff, UiNode};
use serde::{Deserialize, Serialize};

/// Protocol version checked during initial handshake. v2: window selectors, error hints and
/// candidates, integrity levels, step-tagged mixed batches, window-local point targets.
/// v3: capture `hwnd`, point `expect_frame`, batch act `hwnd`, launch `new_window`, strict
/// unknown-field rejection.
pub const PROTOCOL_VERSION: u32 = 3;

/// Most `candidates` an error carries.
pub const MAX_CANDIDATES: usize = 10;

/// Machine-readable error categories surfaced to agents so callers never parse prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthorized,
    InvalidRequest,
    NotFound,
    StaleToken,
    AmbiguousTarget,
    OutOfBounds,
    HumanInterrupted,
    UipiBlocked,
    ProviderHung,
    CaptureFailed,
    Timeout,
    Unsupported,
    /// The daemon is draining for shutdown and refuses new work.
    ShuttingDown,
    /// The intended control could not be verified before keyboard input.
    FocusNotVerified,
    /// The clipboard no longer contains the staged paste, or its sequence is unavailable.
    ClipboardChanged,
    /// A point target's `expect_frame` no longer matches the window's visible frame: the
    /// screenshot it came from is stale.
    StaleCapture,
    Internal,
}

/// Structured RPC error payload. `hint` is one actionable sentence; `candidates` (at most
/// [`MAX_CANDIDATES`]) are close alternatives the caller can retry with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
}

impl RpcError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: None,
            hint: None,
            candidates: Vec::new(),
        }
    }

    #[must_use]
    pub fn retryable(mut self, yes: bool) -> Self {
        self.retryable = Some(yes);
        self
    }

    #[must_use]
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub fn candidates(mut self, mut candidates: Vec<String>) -> Self {
        candidates.truncate(MAX_CANDIDATES);
        self.candidates = candidates;
        self
    }

    /// Fill the standard hint for codes whose remedy is always the same.
    #[must_use]
    pub fn with_default_hint(mut self) -> Self {
        if self.hint.is_none() {
            self.hint = match self.code {
                ErrorCode::StaleToken => Some("re-observe the window".into()),
                ErrorCode::ProviderHung => Some(
                    "the app may be busy or waiting on a dialog: list windows, then capture one and click a point in it"
                        .into(),
                ),
                _ => None,
            };
        }
        self
    }
}

/// Windows mandatory integrity level of a process token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityLevel {
    Low,
    Medium,
    High,
    System,
}

impl IntegrityLevel {
    /// Map the last sub-authority (RID) of a `TokenIntegrityLevel` SID. Untrusted folds into
    /// `Low`, medium-plus into `Medium`, protected-process into `System`.
    #[must_use]
    pub const fn from_rid(rid: u32) -> Self {
        match rid {
            0x4000.. => Self::System,
            0x3000.. => Self::High,
            0x2000.. => Self::Medium,
            _ => Self::Low,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::System => "system",
        }
    }
}

/// Top-level window selector: `title` is a case-insensitive substring, `process` an exact
/// case-insensitive image name with or without `.exe`. At least one must be set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Step 1 of TCP mutual authentication: client presents a fresh random nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol_version: u32,
    pub client_nonce: String,
}

/// Step 2 of TCP mutual authentication: server proves it holds the shared secret before
/// the client reveals any proof of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub protocol_version: u32,
    pub server_nonce: String,
    pub server_mac: String,
}

/// Step 3 of TCP mutual authentication: client proves it holds the shared secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAuth {
    pub client_mac: String,
}

/// Step 4 of TCP mutual authentication: server confirms authentication succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthResult {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

/// Request envelope sent over an authenticated TCP / Named Pipe / worker stdio channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    pub op: RequestOp,
}

/// A window a `window` selector also matched besides the one the daemon picked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMatch {
    pub hwnd: u64,
    pub title: String,
}

/// Response envelope returned for every [`RequestEnvelope`].
/// Binary payloads (e.g. JPEG/PNG screenshot bytes) travel in the frame's binary body.
/// On the wire, `other_matches` sits inside `result` (omitted when empty), next to the payload.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(from = "WireResponse")]
pub struct ResponseEnvelope {
    pub id: u64,
    pub ok: bool,
    pub elapsed_ms: u64,
    pub result: Option<ResponsePayload>,
    pub error: Option<RpcError>,
    /// Other windows the request's `window` selector(s) matched.
    pub other_matches: Vec<WindowMatch>,
}

impl ResponseEnvelope {
    #[must_use]
    pub fn ok(id: u64, elapsed_ms: u64, result: ResponsePayload) -> Self {
        Self {
            id,
            ok: true,
            elapsed_ms,
            result: Some(result),
            error: None,
            other_matches: Vec::new(),
        }
    }

    #[must_use]
    pub fn err(id: u64, elapsed_ms: u64, error: RpcError) -> Self {
        Self {
            id,
            ok: false,
            elapsed_ms,
            result: None,
            error: Some(error),
            other_matches: Vec::new(),
        }
    }
}

fn no_matches(m: &&[WindowMatch]) -> bool {
    m.is_empty()
}

impl Serialize for ResponseEnvelope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct ResultRef<'a> {
            #[serde(flatten)]
            payload: &'a ResponsePayload,
            #[serde(skip_serializing_if = "no_matches")]
            other_matches: &'a [WindowMatch],
        }
        #[derive(Serialize)]
        struct Wire<'a> {
            id: u64,
            ok: bool,
            elapsed_ms: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            result: Option<ResultRef<'a>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<&'a RpcError>,
        }
        Wire {
            id: self.id,
            ok: self.ok,
            elapsed_ms: self.elapsed_ms,
            result: self.result.as_ref().map(|payload| ResultRef {
                payload,
                other_matches: &self.other_matches,
            }),
            error: self.error.as_ref(),
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
struct WireResponse {
    id: u64,
    ok: bool,
    elapsed_ms: u64,
    #[serde(default)]
    result: Option<WireResult>,
    #[serde(default)]
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct WireResult {
    #[serde(flatten)]
    payload: ResponsePayload,
    #[serde(default)]
    other_matches: Vec<WindowMatch>,
}

impl From<WireResponse> for ResponseEnvelope {
    fn from(w: WireResponse) -> Self {
        let (result, other_matches) = match w.result {
            Some(r) => (Some(r.payload), r.other_matches),
            None => (None, Vec::new()),
        };
        Self {
            id: w.id,
            ok: w.ok,
            elapsed_ms: w.elapsed_ms,
            result,
            error: w.error,
            other_matches,
        }
    }
}

/// Supported daemon operations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestOp {
    Ping,
    Status,
    Displays,
    Windows {
        #[serde(default)]
        include_minimized: bool,
    },
    Observe(ObserveRequest),
    Find(FindRequest),
    Act(ActRequest),
    /// Worker-only query. The supervisor rejects it on the public transport.
    FocusedRuntimeId,
    Batch(BatchRequest),
    WaitChange(WaitChangeRequest),
    Capture(CaptureRequest),
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveRequest {
    /// Target window; `0` (omitted) means "use `window`".
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hwnd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
    #[serde(default = "default_max_nodes")]
    pub max_nodes: usize,
    #[serde(default = "default_max_depth")]
    pub max_depth: u16,
    #[serde(default)]
    pub diff: bool,
    #[serde(default)]
    pub context: u8,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub include_offscreen: bool,
    /// Read web content inside Chromium/Electron windows. `false` stops at the page's Document.
    #[serde(default = "default_true")]
    pub traverse_document: bool,
}

impl ObserveRequest {
    /// A plain observation of `hwnd` with the default node/depth budget.
    #[must_use]
    pub const fn for_hwnd(hwnd: u64) -> Self {
        Self {
            hwnd,
            window: None,
            max_nodes: default_max_nodes(),
            max_depth: default_max_depth(),
            diff: false,
            context: 0,
            filter: None,
            role: None,
            include_offscreen: false,
            traverse_document: true,
        }
    }
}

const fn default_max_nodes() -> usize {
    600
}

const fn default_max_depth() -> u16 {
    32
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindRequest {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hwnd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
    #[serde(default)]
    pub automation_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub exact: bool,
    #[serde(default = "default_find_limit")]
    pub limit: usize,
}

const fn default_find_limit() -> usize {
    25
}

/// Selector for an element target (freshness token or explicit locator). Omitted on an act,
/// it is `focused`: keyboard actions go to the focused control of the (foreground) window.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum ElementTarget {
    Token {
        token: String,
        #[serde(default)]
        expect_role: Option<String>,
        #[serde(default)]
        expect_name: Option<String>,
    },
    Locator {
        #[serde(default)]
        automation_id: Option<String>,
        #[serde(default)]
        role: Option<String>,
        #[serde(default)]
        name: Option<String>,
    },
    /// Window-local physical pixels of the target window's capture (origin = its
    /// `DWMWA_EXTENDED_FRAME_BOUNDS` top-left, the capture's `capture_origin`).
    /// `expect_frame`: the capture's `physical_rect`; the act is refused with `stale_capture`
    /// when the window's visible frame has moved or resized since.
    Point {
        x: i32,
        y: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_frame: Option<Rect>,
    },
    #[default]
    Focused,
}

/// Semantic Tier 1 (zero-focus UIA) and opt-in Tier 2 (coexistent foreground) actions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionKind {
    // Tier 1: zero-focus UIA provider calls
    /// Resolve the target element exactly (RuntimeId + identity) and report its live bounds
    /// without acting. Used for the Tier 2 semantic fallback and by callers that need a point.
    Locate,
    Invoke,
    SetValue {
        value: String,
        #[serde(default)]
        submit: bool,
    },
    Select,
    Toggle,
    Expand,
    Collapse,
    ScrollIntoView,
    SetRangeValue {
        value: f64,
    },
    WindowState {
        state: WindowStateOp,
    },
    /// Restore the window and put its visible frame at this virtual-desktop rect (physical
    /// pixels, the same space as captures). Needs no element target.
    Place {
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    },
    // Tier 2: coexistent foreground input (checks Raw Input human-activity pause)
    Click {
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "default_click_count")]
        count: u8,
    },
    Move,
    TypeText {
        text: String,
    },
    PasteText {
        text: String,
        #[serde(default)]
        submit: bool,
    },
    Hotkey {
        keys: Vec<String>,
    },
    Scroll {
        delta_x: i32,
        delta_y: i32,
    },
}

const fn default_click_count() -> u8 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    #[default]
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowStateOp {
    Focus,
    Minimize,
    Maximize,
    Restore,
    Close,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActRequest {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hwnd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
    #[serde(default)]
    pub target: ElementTarget,
    pub kind: ActionKind,
    /// Allow escalating a semantic action to foreground `SendInput` if UIA pattern is missing.
    #[serde(default)]
    pub foreground_fallback: bool,
    /// Allow one-shot refind by exact `(expect_role, expect_name)` when a token epoch is stale.
    #[serde(default = "default_true")]
    pub refind_stale_tokens: bool,
    /// Minimum idle time since last human Raw Input before injecting foreground input.
    #[serde(default = "default_human_pause_ms")]
    pub human_pause_ms: u64,
}

const fn default_human_pause_ms() -> u64 {
    1_500
}

/// Mixed batch. `hwnd`/`window` (both optional) name the default window for steps that name
/// none; without them, the window from the latest `launch`/`focus_window` step is the default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchRequest {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hwnd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
    pub steps: Vec<BatchStep>,
    #[serde(default = "default_true")]
    pub stop_on_error: bool,
    #[serde(default = "default_true")]
    pub refind_stale_tokens: bool,
    #[serde(default)]
    pub final_observe_diff: bool,
}

const fn default_true() -> bool {
    true
}

/// One batch step, tagged by `"step"`. Window-taking steps use their own `hwnd`/`window`,
/// else the batch default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum BatchStep {
    Act(ActStep),
    Observe(ObserveRequest),
    Find(FindRequest),
    Wait(WaitChangeRequest),
    FocusWindow(FocusWindowStep),
    Launch(LaunchStep),
}

impl BatchStep {
    /// The `"step"` tag, echoed as `kind` in the step's result.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Act(_) => "act",
            Self::Observe(_) => "observe",
            Self::Find(_) => "find",
            Self::Wait(_) => "wait",
            Self::FocusWindow(_) => "focus_window",
            Self::Launch(_) => "launch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActStep {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hwnd: u64,
    #[serde(default)]
    pub target: ElementTarget,
    pub kind: ActionKind,
    #[serde(default)]
    pub foreground_fallback: bool,
    #[serde(default)]
    pub delay_after_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FocusWindowStep {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hwnd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
}

/// Start `path` (an exe, an App Paths name like `chrome.exe`, a document or a URL) through
/// the shell, then wait up to `timeout_ms` for its window: the first new window matching
/// `wait_window`, else the first new window owned by the started process or its image name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchStep {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_window: Option<WindowSelector>,
    #[serde(default = "default_launch_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_launch_timeout_ms() -> u64 {
    10_000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitChangeRequest {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hwnd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
    pub condition: WaitCondition,
    #[serde(default = "default_quiet_ms")]
    pub quiet_ms: u64,
    #[serde(default = "default_wait_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_quiet_ms() -> u64 {
    120
}

const fn default_wait_timeout_ms() -> u64 {
    5_000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WaitCondition {
    Changed,
    Stable,
    TextPresent { text: String },
    TextGone { text: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    #[default]
    Jpeg,
    Png,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureRequest {
    #[serde(default)]
    pub hwnd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSelector>,
    #[serde(default)]
    pub monitor_index: Option<u32>,
    #[serde(default)]
    pub region: Option<Rect>,
    #[serde(default)]
    pub format: ImageFormat,
    #[serde(default = "default_jpeg_quality")]
    pub quality: u8,
    #[serde(default = "default_true")]
    pub hide_border: bool,
    #[serde(default = "default_true")]
    pub hide_cursor: bool,
    /// Must be explicitly `true` to allow falling back to desktop `BitBlt` for a `hwnd` capture.
    #[serde(default)]
    pub allow_desktop_fallback: bool,
}

const fn default_jpeg_quality() -> u8 {
    82
}

/// Top-level window metadata returned by `Windows`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowInfo {
    pub hwnd: u64,
    pub pid: u32,
    pub process_name: String,
    pub class_name: String,
    pub title: String,
    pub rect: Rect,
    pub visible_rect: Rect,
    pub is_minimized: bool,
    pub is_foreground: bool,
    pub is_hung: bool,
    pub strategy: AccessibilityStrategy,
    pub toolkit: WindowToolkit,
}

/// Typed response payloads corresponding to [`RequestOp`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponsePayload {
    Pong {
        protocol_version: u32,
        daemon_version: String,
        instance_nonce: String,
        pid: u32,
        session_id: u32,
        worker_pid: Option<u32>,
        dpi_aware: bool,
        uptime_ms: u64,
        /// The daemon's own integrity level (`null` off Windows).
        integrity_level: Option<IntegrityLevel>,
    },
    Status {
        pid: u32,
        session_id: u32,
        worker_pid: Option<u32>,
        worker_restarts: u64,
        last_human_input_ms_ago: Option<u64>,
        degraded_capture_backends: Vec<String>,
        wgc_border_control_supported: bool,
        integrity_level: Option<IntegrityLevel>,
    },
    Displays {
        virtual_desktop: VirtualDesktop,
        displays: Vec<DisplayInfo>,
    },
    Windows {
        windows: Vec<WindowInfo>,
    },
    /// `truncated` is true whenever the observation is incomplete: the node cap was hit, the
    /// depth limit cut a subtree, or a document boundary was not traversed.
    Observe {
        hwnd: u64,
        epoch: u32,
        title: String,
        truncated: bool,
        total_nodes: usize,
        strategy: AccessibilityStrategy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diff: Option<TreeDiff>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<AnnotatedNode>,
        compact_text: String,
    },
    Find {
        hwnd: u64,
        epoch: u32,
        matches: Vec<UiNode>,
    },
    /// Private worker replies. Never re-resolve a paste locator after this point.
    PasteTarget {
        runtime_id: Vec<i32>,
        point: Point,
    },
    FocusedRuntimeId {
        runtime_id: Vec<i32>,
    },
    Act {
        tier_used: String,
        resolved_point: Option<Point>,
        refound: bool,
        detail: String,
        /// `SetValue { submit: true }` only: the target element verifiably holds keyboard focus.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        focus_verified: bool,
    },
    Batch {
        completed: usize,
        total: usize,
        failed_step: Option<usize>,
        steps: Vec<BatchStepResult>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        final_diff: Option<TreeDiff>,
    },
    WaitChange {
        satisfied: bool,
        events_seen: u64,
        wake_reason: String,
    },
    Capture {
        backend: String,
        format: ImageFormat,
        width: u32,
        height: u32,
        /// Virtual-desktop top-left of the image; for a window capture, the window's DWM
        /// visible frame (the origin of window-local point targets).
        capture_origin: Point,
        physical_rect: Rect,
        bytes: usize,
        /// The captured window; `null` for monitor/region/desktop captures.
        hwnd: Option<u64>,
    },
    ShutdownAck,
    FocusWindow {
        hwnd: u64,
        title: String,
    },
    /// The shell accepted the start. `new_window` is true only when a window that did not
    /// exist before appeared (only then does it become the batch default). Without `hwnd`, no
    /// window was seen (e.g. handed off to an already running app). `pid` is absent when the
    /// shell does not report one (always when launched through Explorer).
    Launch {
        new_window: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hwnd: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_name: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchStepResult {
    pub index: usize,
    /// The step's `"step"` tag.
    pub kind: String,
    pub ok: bool,
    /// The step's normal result payload (e.g. observe's `compact_text`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ResponsePayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_batch_round_trips_with_step_tags() {
        let req = RequestEnvelope {
            id: 7,
            deadline_ms: Some(3000),
            op: RequestOp::Batch(BatchRequest {
                hwnd: 0,
                window: Some(WindowSelector {
                    title: Some("Turbo Power".into()),
                    process: None,
                }),
                steps: vec![
                    BatchStep::Launch(LaunchStep {
                        path: "notepad.exe".into(),
                        args: vec!["C:\\a b.txt".into()],
                        wait_window: None,
                        timeout_ms: 5_000,
                    }),
                    BatchStep::Act(ActStep {
                        hwnd: 0,
                        target: ElementTarget::Token {
                            token: "s00000001:4".into(),
                            expect_role: Some("Edit".into()),
                            expect_name: Some("Search".into()),
                        },
                        kind: ActionKind::SetValue {
                            value: "hello".into(),
                            submit: true,
                        },
                        foreground_fallback: false,
                        delay_after_ms: 0,
                        window: None,
                    }),
                    BatchStep::FocusWindow(FocusWindowStep {
                        hwnd: 0x42,
                        window: None,
                    }),
                ],
                stop_on_error: true,
                refind_stale_tokens: true,
                final_observe_diff: true,
            }),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""step":"launch""#) && json.contains(r#""step":"act""#));
        assert!(
            !json.contains(r#""hwnd":0"#),
            "an unset hwnd is omitted: {json}"
        );
        let back: RequestEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn parses_agent_written_batch_steps_with_defaults() {
        let op: RequestOp = serde_json::from_str(
            r#"{"method":"batch","window":{"process":"ThrottleStop.exe"},"steps":[
                {"step":"observe","filter":"turbo"},
                {"step":"act","target":{"by":"locator","name":"OK"},"kind":{"action":"invoke"}},
                {"step":"wait","window":{"title":"Turbo"},"condition":{"kind":"text_present","text":"Saved"}},
                {"step":"find","name":"Apply","role":"button"},
                {"step":"focus_window","window":{"title":"Notepad"}},
                {"step":"launch","path":"calc.exe","wait_window":{"process":"CalculatorApp"}}
            ]}"#,
        )
        .unwrap();
        let RequestOp::Batch(batch) = op else {
            panic!("not a batch");
        };
        let tags: Vec<_> = batch.steps.iter().map(BatchStep::tag).collect();
        assert_eq!(
            tags,
            ["observe", "act", "wait", "find", "focus_window", "launch"]
        );
        assert_eq!(batch.hwnd, 0);
        assert!(batch.stop_on_error);
        let BatchStep::Observe(obs) = &batch.steps[0] else {
            panic!()
        };
        assert_eq!(
            (obs.hwnd, obs.max_nodes, obs.window.is_none()),
            (0, 600, true)
        );
        let BatchStep::Launch(launch) = &batch.steps[5] else {
            panic!()
        };
        assert_eq!(launch.timeout_ms, 10_000);
        assert!(launch.args.is_empty());
    }

    #[test]
    fn rejects_untagged_and_unknown_batch_steps() {
        let untagged = r#"{"method":"batch","hwnd":1,"steps":[{"target":{"by":"point","x":1,"y":2},"kind":{"action":"invoke"}}]}"#;
        assert!(serde_json::from_str::<RequestOp>(untagged).is_err());
        let unknown = r#"{"method":"batch","hwnd":1,"steps":[{"step":"capture"}]}"#;
        assert!(serde_json::from_str::<RequestOp>(unknown).is_err());
    }

    #[test]
    fn hwnd_wins_and_window_selector_parses() {
        let op: RequestOp = serde_json::from_str(
            r#"{"method":"act","hwnd":99,"window":{"title":"x"},"target":{"by":"point","x":5,"y":6},"kind":{"action":"click"}}"#,
        )
        .unwrap();
        let RequestOp::Act(act) = op else { panic!() };
        assert_eq!(act.hwnd, 99);
        assert_eq!(act.window.unwrap().title.as_deref(), Some("x"));
    }

    #[test]
    fn error_hint_and_candidates_serialize_only_when_present() {
        let bare = serde_json::to_string(&RpcError::new(ErrorCode::NotFound, "x")).unwrap();
        assert_eq!(bare, r#"{"code":"not_found","message":"x"}"#);
        let many: Vec<String> = (0..15).map(|i| format!("n{i}")).collect();
        let full = RpcError::new(ErrorCode::NotFound, "x")
            .hint("pick one")
            .candidates(many);
        assert_eq!(full.candidates.len(), MAX_CANDIDATES);
        let back: RpcError = serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(back, full);
        let stale = RpcError::new(ErrorCode::StaleToken, "old").with_default_hint();
        assert_eq!(stale.hint.as_deref(), Some("re-observe the window"));
        let kept = RpcError::new(ErrorCode::StaleToken, "old")
            .hint("custom")
            .with_default_hint();
        assert_eq!(kept.hint.as_deref(), Some("custom"));
    }

    #[test]
    fn maps_integrity_rids() {
        assert_eq!(IntegrityLevel::from_rid(0x0000), IntegrityLevel::Low);
        assert_eq!(IntegrityLevel::from_rid(0x1000), IntegrityLevel::Low);
        assert_eq!(IntegrityLevel::from_rid(0x2000), IntegrityLevel::Medium);
        assert_eq!(IntegrityLevel::from_rid(0x2100), IntegrityLevel::Medium);
        assert_eq!(IntegrityLevel::from_rid(0x3000), IntegrityLevel::High);
        assert_eq!(IntegrityLevel::from_rid(0x4000), IntegrityLevel::System);
        assert_eq!(IntegrityLevel::from_rid(0x5000), IntegrityLevel::System);
        assert!(IntegrityLevel::Medium < IntegrityLevel::High);
        assert_eq!(
            serde_json::to_string(&IntegrityLevel::High).unwrap(),
            r#""high""#
        );
    }

    #[test]
    fn other_matches_ride_inside_result_and_round_trip() {
        let mut resp = ResponseEnvelope::ok(
            3,
            12,
            ResponsePayload::FocusWindow {
                hwnd: 7,
                title: "Turbo Power".into(),
            },
        );
        let plain = serde_json::to_string(&resp).unwrap();
        assert_eq!(
            plain,
            r#"{"id":3,"ok":true,"elapsed_ms":12,"result":{"kind":"focus_window","hwnd":7,"title":"Turbo Power"}}"#
        );
        resp.other_matches = vec![WindowMatch {
            hwnd: 9,
            title: "ThrottleStop".into(),
        }];
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains(
                r#""title":"Turbo Power","other_matches":[{"hwnd":9,"title":"ThrottleStop"}]}"#
            ),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<ResponseEnvelope>(&json).unwrap(),
            resp
        );

        let err = ResponseEnvelope::err(4, 1, RpcError::new(ErrorCode::UipiBlocked, "x").hint("y"));
        let json = serde_json::to_string(&err).unwrap();
        assert_eq!(
            json,
            r#"{"id":4,"ok":false,"elapsed_ms":1,"error":{"code":"uipi_blocked","message":"x","hint":"y"}}"#
        );
        assert_eq!(
            serde_json::from_str::<ResponseEnvelope>(&json).unwrap(),
            err
        );
    }

    #[test]
    fn act_without_target_types_into_the_focused_control() {
        let op: RequestOp = serde_json::from_str(
            r#"{"method":"act","window":{"title":"Notepad"},"kind":{"action":"type_text","text":"hi"}}"#,
        )
        .unwrap();
        let RequestOp::Act(act) = op else { panic!() };
        assert_eq!(act.target, ElementTarget::Focused);
        assert_eq!(act.hwnd, 0);
    }

    #[test]
    fn place_is_a_targetless_batch_act() {
        let op: RequestOp = serde_json::from_str(
            r#"{"method":"batch","steps":[{"step":"act","window":{"title":"Notepad"},"kind":{"action":"place","x":-1080,"y":-476,"width":1080,"height":960}}]}"#,
        )
        .unwrap();
        let RequestOp::Batch(batch) = op else {
            panic!()
        };
        let BatchStep::Act(step) = &batch.steps[0] else {
            panic!()
        };
        assert_eq!(step.target, ElementTarget::Focused);
        assert_eq!(
            step.kind,
            ActionKind::Place {
                x: -1080,
                y: -476,
                width: 1080,
                height: 960
            }
        );
    }

    #[test]
    fn rejects_unknown_targeting_fields_everywhere() {
        let bad = [
            // `hwnd` misspelled on an act step must not fall back to the batch default.
            r#"{"method":"batch","hwnd":1,"steps":[{"step":"act","hwnd_":5,"kind":{"action":"invoke"}}]}"#,
            r#"{"method":"act","hwnd":1,"windw":{"title":"x"},"kind":{"action":"invoke"}}"#,
            r#"{"method":"act","window":{"title":"x","pid":4},"kind":{"action":"invoke"}}"#,
            r#"{"method":"act","hwnd":1,"target":{"by":"locator","label":"OK"},"kind":{"action":"invoke"}}"#,
            r#"{"method":"act","hwnd":1,"kind":{"action":"click","x":5}}"#,
            r#"{"method":"observe","hwnd":1,"title":"x"}"#,
            r#"{"method":"capture","window":{"title":"x"},"crop":true}"#,
            r#"{"method":"windows","include_minimised":true}"#,
            r#"{"method":"batch","steps":[{"step":"launch","path":"a.exe","window":{"title":"x"}}]}"#,
        ];
        for json in bad {
            assert!(serde_json::from_str::<RequestOp>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn act_step_hwnd_parses() {
        let op: RequestOp = serde_json::from_str(
            r#"{"method":"batch","hwnd":1,"steps":[{"step":"act","hwnd":5,"kind":{"action":"window_state","state":"close"}}]}"#,
        )
        .unwrap();
        let RequestOp::Batch(batch) = op else {
            panic!()
        };
        let BatchStep::Act(step) = &batch.steps[0] else {
            panic!()
        };
        assert_eq!(step.hwnd, 5);
    }

    #[test]
    fn launch_result_omits_unknown_fields() {
        let accepted = ResponsePayload::Launch {
            new_window: false,
            pid: None,
            hwnd: None,
            title: None,
            process_name: None,
        };
        assert_eq!(
            serde_json::to_string(&accepted).unwrap(),
            r#"{"kind":"launch","new_window":false}"#
        );
    }

    #[test]
    fn point_targets_carry_the_capture_frame() {
        let op: RequestOp = serde_json::from_str(
            r#"{"method":"act","hwnd":9,"target":{"by":"point","x":10,"y":20,"expect_frame":{"x":-1080,"y":-476,"width":800,"height":600}},"kind":{"action":"click"}}"#,
        )
        .unwrap();
        let RequestOp::Act(act) = op else { panic!() };
        assert_eq!(
            act.target,
            ElementTarget::Point {
                x: 10,
                y: 20,
                expect_frame: Some(Rect::new(-1080, -476, 800, 600)),
            }
        );
        assert_eq!(
            serde_json::to_string(&ErrorCode::StaleCapture).unwrap(),
            r#""stale_capture""#
        );
    }
}
