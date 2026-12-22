//! Dedicated windowless MTA Windows UI Automation engine (`CUIAutomation8` / `IUIAutomation6`).
//!
//! Hardening:
//! - Strict MTA (`CoInitializeEx(COINIT_MULTITHREADED)` — rejects `RPC_E_CHANGED_MODE` STA).
//! - Uses `AutomationElementMode_Full` for live traversal and `FindAllBuildCache` roots so
//!   child cache refreshes and descendant searches always operate on live UIA references.
//! - Extracts exact `RuntimeId` into `UiNode.runtime_id`; a live element must match the
//!   recorded RuntimeId AND role/name/automation id, or (without a RuntimeId) be the unique
//!   identity match still covering the recorded position. Ambiguity fails closed.
//! - Routes observe, find and act through one window classification: UWP
//!   `ApplicationFrameWindow` -> inner `CoreWindow`, MSAA-only classes fail closed.
//! - `SetValue(submit=true)` focuses the element and reports `focus_verified` only when UIA
//!   confirms that exact element holds focus; the supervisor gates the call on human idle and
//!   sends Enter only when focus is verified.

#[cfg(windows)]
use winhand_proto::bad_uia::AccessibilityStrategy;
use winhand_proto::geometry::Rect;
use winhand_proto::protocol::{
    ActRequest, ElementTarget, ErrorCode, FindRequest, ObserveRequest, ResponsePayload, RpcError,
};
#[cfg(windows)]
use winhand_proto::protocol::{ActionKind, WindowStateOp};
use winhand_proto::select::name_candidates;
#[cfg(windows)]
use winhand_proto::tree::{
    AnnotatedNode, ObserveScope, diff_snapshots, project_context, render_compact_nodes,
};
use winhand_proto::tree::{DEFAULT_LEDGER_CAP, ElementLedger, SnapshotToken, UiNode, norm_role};

/// Everything a locator can name, including controls scrolled out of view.
fn whole_window(hwnd: u64) -> ObserveRequest {
    ObserveRequest {
        max_nodes: 5_000,
        include_offscreen: true,
        ..ObserveRequest::for_hwnd(hwnd)
    }
}

/// Result of a Tier 1 UIA execution.
#[derive(Debug, Clone)]
pub struct UiaActOutcome {
    pub tier_used: String,
    pub resolved_rect: Option<Rect>,
    pub refound: bool,
    pub detail: String,
    pub focus_verified: bool,
}

impl UiaActOutcome {
    /// Wire form returned by both the child worker and the in-process worker.
    #[must_use]
    pub fn into_payload(self) -> ResponsePayload {
        ResponsePayload::Act {
            tier_used: self.tier_used,
            resolved_point: self.resolved_rect.map(|r| r.center()),
            refound: self.refound,
            detail: self.detail,
            focus_verified: self.focus_verified,
        }
    }
}

/// Balances a successful `CoInitializeEx` on the owning thread. Declared as the LAST field of
/// [`UiaEngine`] so every COM interface is released before `CoUninitialize` runs.
#[cfg(windows)]
struct ComApartment;

#[cfg(windows)]
impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe { windows::Win32::System::Com::CoUninitialize() };
    }
}

/// Stateful MTA UIA engine owned exclusively by the dedicated MTA worker thread/process.
pub struct UiaEngine {
    ledger: ElementLedger,
    #[cfg(windows)]
    automation: windows::Win32::UI::Accessibility::IUIAutomation,
    #[cfg(windows)]
    _com: ComApartment,
}

impl UiaEngine {
    /// Initialize COM strictly as MTA (`COINIT_MULTITHREADED`) and create `CUIAutomation8`.
    pub fn new() -> Result<Self, RpcError> {
        #[cfg(windows)]
        {
            use windows::Win32::System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            };
            use windows::Win32::UI::Accessibility::{
                CUIAutomation, CUIAutomation8, CoalesceEventsOptions_Enabled,
                ConnectionRecoveryBehaviorOptions_Enabled, IUIAutomation, IUIAutomation6,
            };
            use windows::core::Interface;

            // Reject RPC_E_CHANGED_MODE so UIA never silently runs on an STA thread.
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_err() {
                return Err(RpcError::new(
                    ErrorCode::Internal,
                    format!("CoInitializeEx(COINIT_MULTITHREADED) failed: {hr:?}"),
                ));
            }
            // S_OK and S_FALSE both require a matching CoUninitialize, including on early return.
            let com = ComApartment;

            let automation: IUIAutomation = match unsafe {
                CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER)
            } {
                Ok(a) => a,
                Err(_) => unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|e| {
                    RpcError::new(
                        ErrorCode::Internal,
                        format!("CoCreateInstance(CUIAutomation) failed: {e}"),
                    )
                })?,
            };

            if let Ok(uia6) = automation.cast::<IUIAutomation6>() {
                let _ = unsafe { uia6.SetCoalesceEvents(CoalesceEventsOptions_Enabled) };
                let _ = unsafe {
                    uia6.SetConnectionRecoveryBehavior(ConnectionRecoveryBehaviorOptions_Enabled)
                };
            }

            Ok(Self {
                ledger: ElementLedger::new(DEFAULT_LEDGER_CAP),
                automation,
                _com: com,
            })
        }

        #[cfg(not(windows))]
        {
            Ok(Self {
                ledger: ElementLedger::new(DEFAULT_LEDGER_CAP),
            })
        }
    }

    #[must_use]
    pub fn ledger(&self) -> &ElementLedger {
        &self.ledger
    }

    /// Capture a bounded cached UIA snapshot for `req.hwnd`, publish it into [`ElementLedger`],
    /// and return either an incremental structural diff (only against a compatible scope)
    /// or a `--context`-projected tree.
    pub fn observe(&mut self, req: &ObserveRequest) -> Result<ResponsePayload, RpcError> {
        #[cfg(windows)]
        {
            if crate::dpi::is_window_hung(req.hwnd) {
                return Err(RpcError::new(
                    ErrorCode::ProviderHung,
                    format!("window 0x{:x} is marked hung by IsHungAppWindow", req.hwnd),
                )
                .retryable(true));
            }

            let scope = ObserveScope {
                max_nodes: req.max_nodes.clamp(1, 5_000),
                max_depth: req.max_depth.min(32),
                include_offscreen: req.include_offscreen,
                traverse_document: req.traverse_document,
            };

            let (title, pid, strategy, truncated, nodes) = self.walk_window_cached(req, scope)?;
            let total_nodes = nodes.len();
            let (snap, prev) =
                self.ledger
                    .publish(req.hwnd, pid, title.clone(), truncated, scope, nodes);

            if req.diff
                && let Some(prev_snap) = prev
            {
                let diff = diff_snapshots(&prev_snap, &snap, req.context);
                let compact_text = if diff.unchanged {
                    format!(
                        "unchanged (epoch s{:08x}, {} nodes)\n",
                        snap.epoch, total_nodes
                    )
                } else {
                    let mut text = format!(
                        "diff s{:08x} -> s{:08x} (+{} ~{} -{}):\n",
                        diff.prev_epoch,
                        diff.curr_epoch,
                        diff.added_indices.len(),
                        diff.changed_indices.len(),
                        diff.removed_ranges.join(",")
                    );
                    text.push_str(&render_compact_nodes(&diff.nodes));
                    text
                };
                return Ok(ResponsePayload::Observe {
                    hwnd: req.hwnd,
                    epoch: snap.epoch,
                    title,
                    truncated,
                    total_nodes,
                    strategy,
                    diff: Some(diff),
                    nodes: Vec::new(),
                    compact_text,
                });
            }

            let projected: Vec<AnnotatedNode> = if req.filter.is_some() || req.role.is_some() {
                project_context(
                    &snap,
                    req.filter.as_deref(),
                    req.role.as_deref(),
                    req.context,
                )
            } else {
                snap.nodes
                    .iter()
                    .map(|n| AnnotatedNode {
                        token: SnapshotToken::new(snap.epoch, n.index).format(),
                        mark: "node".into(),
                        node: n.clone(),
                    })
                    .collect()
            };
            let compact_text = render_compact_nodes(&projected);

            Ok(ResponsePayload::Observe {
                hwnd: req.hwnd,
                epoch: snap.epoch,
                title,
                truncated,
                total_nodes,
                strategy,
                diff: None,
                nodes: projected,
                compact_text,
            })
        }

        #[cfg(not(windows))]
        {
            let _ = req;
            Err(RpcError::new(
                ErrorCode::Unsupported,
                "UIA observation requires Windows",
            ))
        }
    }

    /// Fast native `PropertyCondition` + `FindAllBuildCache` search rooted at a live `ElementFromHandle`.
    /// Returns `epoch: 0` because search-local indices are not observation-ledger tokens.
    pub fn find(&mut self, req: &FindRequest) -> Result<ResponsePayload, RpcError> {
        #[cfg(windows)]
        {
            if crate::dpi::is_window_hung(req.hwnd) {
                return Err(RpcError::new(
                    ErrorCode::ProviderHung,
                    format!("window 0x{:x} is hung", req.hwnd),
                )
                .retryable(true));
            }
            let matches = self.find_native(req)?;
            Ok(ResponsePayload::Find {
                hwnd: req.hwnd,
                epoch: 0,
                matches,
            })
        }

        #[cfg(not(windows))]
        {
            let _ = req;
            Err(RpcError::new(
                ErrorCode::Unsupported,
                "UIA find requires Windows",
            ))
        }
    }

    /// Resolve a target node from the ledger (used by Tier 1 and Tier 2 semantic fallback).
    pub fn resolve_target_rect(&self, req: &ActRequest) -> Result<(Option<Rect>, bool), RpcError> {
        let (node, refound) = self.resolve_target_node(req, req.refind_stale_tokens)?;
        Ok((node.map(|n| n.rect), refound))
    }

    /// Read the current focus directly, independent of the observation ledger.
    pub fn focused_runtime_id(&self) -> Result<ResponsePayload, RpcError> {
        #[cfg(windows)]
        if let Ok(focused) = unsafe { self.automation.GetFocusedElement() } {
            let runtime_id = read_runtime_id(&focused);
            if !runtime_id.is_empty() {
                return Ok(ResponsePayload::FocusedRuntimeId { runtime_id });
            }
        }
        Err(RpcError::new(
            ErrorCode::FocusNotVerified,
            "cannot verify the focused control's RuntimeId",
        ))
    }

    /// Attempt Tier 1 zero-focus UIA execution for `req`.
    pub fn act_tier1(&mut self, req: &ActRequest) -> Result<ResponsePayload, RpcError> {
        match self.act_tier1_once(req) {
            // Only a token promises the element of one observation. A locator names a control, so
            // when the window changed under the snapshot, look the control up again. A stale
            // target is refused before anything is done to it, so this cannot act twice.
            Err(e)
                if e.code == ErrorCode::StaleToken
                    && matches!(req.target, ElementTarget::Locator { .. }) =>
            {
                self.observe(&whole_window(req.hwnd))?;
                self.act_tier1_once(req)
            }
            result => result,
        }
    }

    fn act_tier1_once(&mut self, req: &ActRequest) -> Result<ResponsePayload, RpcError> {
        #[cfg(windows)]
        {
            if crate::dpi::is_window_hung(req.hwnd) {
                return Err(RpcError::new(
                    ErrorCode::ProviderHung,
                    format!("window 0x{:x} is hung", req.hwnd),
                )
                .retryable(true));
            }

            // A locator searches the latest snapshot. Without one, or when it holds no match (it
            // may be old, partial or limited to what is on screen), read the whole window once.
            let by_locator = matches!(req.target, ElementTarget::Locator { .. });
            let had_snapshot = self.ledger.latest(req.hwnd).is_some();
            if by_locator && !had_snapshot {
                self.observe(&whole_window(req.hwnd))?;
            }
            let (resolved_node, refound) =
                match self.resolve_target_node(req, req.refind_stale_tokens) {
                    Err(e) if by_locator && had_snapshot && e.code == ErrorCode::NotFound => {
                        self.observe(&whole_window(req.hwnd))?;
                        self.resolve_target_node(req, req.refind_stale_tokens)?
                    }
                    resolved => resolved?,
                };
            let rect = resolved_node.as_ref().map(|n| n.rect);

            if matches!(req.kind, ActionKind::Locate)
                && let ElementTarget::Point { x, y, .. } = req.target
            {
                return Ok(UiaActOutcome {
                    tier_used: "tier1_locate_point".into(),
                    resolved_rect: rect,
                    refound: false,
                    detail: format!("point target ({x}, {y})"),
                    focus_verified: false,
                }.into_payload());
            }

            match &req.kind {
                ActionKind::Click { .. }
                | ActionKind::Move
                | ActionKind::TypeText { .. }
                | ActionKind::Hotkey { .. }
                | ActionKind::Scroll { .. } => {
                    return Err(RpcError::new(
                        ErrorCode::Unsupported,
                        "action requires Tier 2 foreground input",
                    ));
                }
                _ => {}
            }

            let target_node = resolved_node.ok_or_else(|| {
                RpcError::new(
                    ErrorCode::NotFound,
                    "Tier 1 UIA action requires an element token or locator",
                )
            })?;

            let execute = |kind| {
                self.execute_pattern_on_node(req.hwnd, &target_node, kind, refound, rect)
            };
            if !matches!(req.kind, ActionKind::PasteText { .. }) {
                match execute(&req.kind) {
                    Err(e) if req.foreground_fallback
                        && matches!(req.kind, ActionKind::SetValue { .. })
                        && e.code == ErrorCode::Unsupported => {}
                    result => return result.map(UiaActOutcome::into_payload),
                }
            }
            // The original node and its live center must come from one worker
            // turn. Locate verifies the live RuntimeId against this exact node.
            if target_node.runtime_id.is_empty() {
                return Err(RpcError::new(
                    ErrorCode::FocusNotVerified,
                    "cannot pin a paste target without a RuntimeId",
                ));
            }
            let located = execute(&ActionKind::Locate)?;
            let rect = located.resolved_rect.ok_or_else(|| {
                RpcError::new(ErrorCode::NotFound, "paste target has no live bounds")
            })?;
            Ok(ResponsePayload::PasteTarget {
                runtime_id: target_node.runtime_id,
                point: rect.center(),
            })
        }

        #[cfg(not(windows))]
        {
            let _ = req;
            Err(RpcError::new(
                ErrorCode::Unsupported,
                "UIA act requires Windows",
            ))
        }
    }

    fn resolve_target_node(
        &self,
        req: &ActRequest,
        refind_stale: bool,
    ) -> Result<(Option<UiNode>, bool), RpcError> {
        match &req.target {
            ElementTarget::Focused => Err(RpcError::new(
                ErrorCode::InvalidRequest,
                "this action needs an element target (token, locator or point)",
            )
            .hint("only type_text, paste_text and hotkey work on the focused control without a target")),
            ElementTarget::Point { x, y, .. } => Ok((
                Some(UiNode {
                    index: 0,
                    role: "Point".into(),
                    name: String::new(),
                    value: None,
                    automation_id: None,
                    class_name: None,
                    framework_id: None,
                    runtime_id: Vec::new(),
                    rect: Rect::new(*x, *y, 1, 1),
                    depth: 0,
                    enabled: true,
                    focused: false,
                    offscreen: false,
                    selected: None,
                    toggle_state: None,
                    actions: Vec::new(),
                }),
                false,
            )),
            ElementTarget::Token {
                token,
                expect_role,
                expect_name,
            } => {
                let parsed = SnapshotToken::parse(token).ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::InvalidRequest,
                        format!("invalid element token: {token}"),
                    )
                })?;
                match self.ledger.resolve(req.hwnd, parsed) {
                    Ok(node) => {
                        if let Some(er) = expect_role
                            && norm_role(&node.role) != norm_role(er)
                        {
                            return Err(RpcError::new(
                                ErrorCode::StaleToken,
                                format!(
                                    "token {token} role mismatch: expected {er}, found {}",
                                    node.role
                                ),
                            ));
                        }
                        if let Some(en) = expect_name
                            && node.name != *en
                        {
                            return Err(RpcError::new(
                                ErrorCode::StaleToken,
                                format!(
                                    "token {token} name mismatch: expected {:?}, found {:?}",
                                    en, node.name
                                ),
                            ));
                        }
                        Ok((Some(node.clone()), false))
                    }
                    Err(err) => {
                        if refind_stale
                            && let (Some(er), Some(en)) = (expect_role, expect_name)
                            && let Some((_new_tok, node)) =
                                self.ledger.refind_unique(req.hwnd, er, en, None)
                        {
                            return Ok((Some(node.clone()), true));
                        }
                        Err(RpcError::new(
                            ErrorCode::StaleToken,
                            format!("element token {token} is stale ({err:?}); observe again"),
                        )
                        .retryable(true))
                    }
                }
            }
            ElementTarget::Locator {
                automation_id,
                role,
                name,
            } => {
                if automation_id.is_none() && role.is_none() && name.is_none() {
                    return Err(RpcError::new(
                        ErrorCode::InvalidRequest,
                        "a locator needs automation_id, role or name",
                    )
                    .hint("omit target (or use {\"by\":\"focused\"}) to act on the window itself"));
                }
                let latest = self.ledger.latest(req.hwnd).ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::NotFound,
                        "no cached snapshot for window; call observe first",
                    )
                })?;
                let matching = |same_name: &dyn Fn(&str, &str) -> bool| -> Vec<&UiNode> {
                    latest
                        .nodes
                        .iter()
                        .filter(|n| {
                            automation_id
                                .as_deref()
                                .is_none_or(|id| n.automation_id.as_deref() == Some(id))
                                && role
                                    .as_deref()
                                    .is_none_or(|r| norm_role(&n.role) == norm_role(r))
                                && name.as_deref().is_none_or(|nm| same_name(&n.name, nm))
                        })
                        .collect()
                };
                let mut matches = matching(&|a, b| a == b);
                if matches.is_empty() {
                    matches =
                        matching(&|a, b| a.trim().to_lowercase() == b.trim().to_lowercase());
                }
                // A cached offscreen flag can change before dispatch. Never use it to break a tie.
                match matches.len() {
                    0 => {
                        // Rank names of same-role elements when the role exists in the window.
                        let same_role: Vec<&UiNode> = latest
                            .nodes
                            .iter()
                            .filter(|n| {
                                role.as_deref()
                                    .is_none_or(|r| norm_role(&n.role) == norm_role(r))
                            })
                            .collect();
                        let pool = if same_role.is_empty() {
                            latest.nodes.iter().collect()
                        } else {
                            same_role
                        };
                        let by_id = name.is_none() && automation_id.is_some();
                        let keys = pool.iter().map(|n| {
                            if by_id {
                                n.automation_id.as_deref().unwrap_or("")
                            } else {
                                n.name.as_str()
                            }
                        });
                        let wanted = name.as_deref().or(automation_id.as_deref()).unwrap_or("");
                        Err(RpcError::new(
                            ErrorCode::NotFound,
                            "locator matched 0 elements in the window's latest snapshot",
                        )
                        .hint("use a name from candidates, or observe the window again if it changed")
                        .candidates(name_candidates(keys, wanted)))
                    }
                    1 => Ok((Some(matches[0].clone()), false)),
                    n => Err(RpcError::new(
                        ErrorCode::AmbiguousTarget,
                        format!("locator matched {n} elements; narrow role/name/automation_id"),
                    )
                    .hint("act on one candidate by its token")
                    .candidates(
                        matches
                            .iter()
                            .take(winhand_proto::protocol::MAX_CANDIDATES)
                            .map(|m| {
                                let center = m.rect.center();
                                format!(
                                    "{} {} {:?} at {},{}",
                                    SnapshotToken::new(latest.epoch, m.index).format(),
                                    m.role,
                                    m.name,
                                    center.x,
                                    center.y
                                )
                            })
                            .collect(),
                    )),
                }
            }
        }
    }
}

#[cfg(windows)]
impl UiaEngine {
    fn build_read_cache_request(
        &self,
        include_children: bool,
        live_references: bool,
    ) -> Result<windows::Win32::UI::Accessibility::IUIAutomationCacheRequest, RpcError> {
        use windows::Win32::UI::Accessibility::*;
        let req = unsafe { self.automation.CreateCacheRequest() }.map_err(|e| {
            RpcError::new(
                ErrorCode::Internal,
                format!("CreateCacheRequest failed: {e}"),
            )
        })?;
        let props = [
            UIA_FrameworkIdPropertyId,
            UIA_AutomationIdPropertyId,
            UIA_ClassNamePropertyId,
            UIA_ControlTypePropertyId,
            UIA_ProcessIdPropertyId,
            UIA_IsEnabledPropertyId,
            UIA_IsOffscreenPropertyId,
            UIA_HasKeyboardFocusPropertyId,
            UIA_NamePropertyId,
            UIA_BoundingRectanglePropertyId,
            UIA_ValueValuePropertyId,
            UIA_ValueIsReadOnlyPropertyId,
            UIA_ToggleToggleStatePropertyId,
            UIA_SelectionItemIsSelectedPropertyId,
            UIA_IsInvokePatternAvailablePropertyId,
            UIA_IsValuePatternAvailablePropertyId,
            UIA_IsSelectionItemPatternAvailablePropertyId,
            UIA_IsTogglePatternAvailablePropertyId,
            UIA_IsExpandCollapsePatternAvailablePropertyId,
            UIA_IsRangeValuePatternAvailablePropertyId,
            UIA_IsScrollItemPatternAvailablePropertyId,
        ];
        for prop in props {
            let _ = unsafe { req.AddProperty(prop) };
        }
        let scope = if include_children {
            TreeScope(TreeScope_Element.0 | TreeScope_Children.0)
        } else {
            TreeScope_Element
        };
        let _ = unsafe { req.SetTreeScope(scope) };
        // Full references are required whenever we descend via BuildUpdatedCache or read GetRuntimeId.
        let mode = if live_references {
            AutomationElementMode_Full
        } else {
            AutomationElementMode_None
        };
        let _ = unsafe { req.SetAutomationElementMode(mode) };
        if let Ok(cond) = unsafe { self.automation.ControlViewCondition() } {
            let _ = unsafe { req.SetTreeFilter(&cond) };
        }
        Ok(req)
    }

    /// Classify `hwnd` and return the HWND UIA must be rooted at. UWP `ApplicationFrameWindow`
    /// resolves to its inner `CoreWindow`; MSAA-only classes fail closed (native UIA can hang them).
    fn classify_target(&self, hwnd: u64) -> Result<(u64, AccessibilityStrategy), RpcError> {
        use winhand_proto::bad_uia::classify_window;
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{GWL_EXSTYLE, GetClassNameW, GetWindowLongW};

        let win = HWND(hwnd as usize as *mut _);
        let mut class_buf = [0u16; 256];
        let clen = unsafe { GetClassNameW(win, &mut class_buf) } as usize;
        let class_name = OsString::from_wide(&class_buf[..clen])
            .to_string_lossy()
            .into_owned();
        let ex_style = unsafe { GetWindowLongW(win, GWL_EXSTYLE) } as u32;
        let (strategy, _toolkit) = classify_window(&class_name, None, "", ex_style);
        if strategy == AccessibilityStrategy::MsaaFallback {
            return Err(RpcError::new(
                ErrorCode::Unsupported,
                format!(
                    "window class {class_name:?} requires MSAA fallback (skipped native UIA to avoid provider hang)"
                ),
            ));
        }
        Ok((self.resolve_effective_hwnd(hwnd, strategy), strategy))
    }

    /// Resolve the effective target HWND: for UWP `ApplicationFrameWindow`, locate the inner
    /// `Windows.UI.Core.CoreWindow` child owned by the app's PID.
    fn resolve_effective_hwnd(&self, hwnd: u64, strategy: AccessibilityStrategy) -> u64 {
        if strategy != AccessibilityStrategy::UwpCoreWindowByPid {
            return hwnd;
        }
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::{HWND, LPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{EnumChildWindows, GetClassNameW};
        use windows::core::BOOL;

        let mut found: u64 = hwnd;
        unsafe extern "system" fn enum_cb(child: HWND, lparam: LPARAM) -> BOOL {
            let mut buf = [0u16; 128];
            let len = unsafe { GetClassNameW(child, &mut buf) } as usize;
            let cls = OsString::from_wide(&buf[..len]);
            if cls == "Windows.UI.Core.CoreWindow" {
                unsafe {
                    *(lparam.0 as *mut u64) = child.0 as usize as u64;
                }
                return BOOL(0);
            }
            BOOL(1)
        }
        let _ = unsafe {
            EnumChildWindows(
                Some(HWND(hwnd as usize as *mut _)),
                Some(enum_cb),
                LPARAM((&mut found as *mut u64) as isize),
            )
        };
        found
    }

    fn root_live_with_retry(
        &self,
        hwnd: u64,
    ) -> Result<windows::Win32::UI::Accessibility::IUIAutomationElement, RpcError> {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::Accessibility::UIA_E_TIMEOUT;

        let win_hwnd = HWND(hwnd as usize as *mut _);
        let mut last_err = String::new();
        for attempt in 0..3 {
            match unsafe { self.automation.ElementFromHandle(win_hwnd) } {
                Ok(elem) => return Ok(elem),
                // The app did not answer within UIA's own timeout; asking again only waits longer.
                Err(e) if e.code().0 as u32 == UIA_E_TIMEOUT => {
                    return Err(RpcError::new(
                        ErrorCode::ProviderHung,
                        format!("window 0x{hwnd:x} is not answering UI Automation"),
                    ));
                }
                Err(e) => last_err = format!("ElementFromHandle: {e}"),
            }
            if attempt < 2 {
                std::thread::sleep(std::time::Duration::from_millis(40));
            }
        }
        Err(RpcError::new(
            ErrorCode::NotFound,
            format!("failed to acquire UIA root for hwnd 0x{hwnd:x}: {last_err}"),
        ))
    }

    fn walk_window_cached(
        &self,
        req: &ObserveRequest,
        scope: ObserveScope,
    ) -> Result<(String, u32, AccessibilityStrategy, bool, Vec<UiNode>), RpcError> {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{GetWindowTextW, GetWindowThreadProcessId};

        let hwnd = HWND(req.hwnd as usize as *mut _);
        let mut title_buf = [0u16; 512];
        let tlen = unsafe { GetWindowTextW(hwnd, &mut title_buf) } as usize;
        let title = OsString::from_wide(&title_buf[..tlen])
            .to_string_lossy()
            .into_owned();
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }

        let (eff_hwnd, strategy) = self.classify_target(req.hwnd)?;
        // Full mode required so child.BuildUpdatedCache and GetRuntimeId work cleanly.
        let cache = self.build_read_cache_request(true, true)?;
        let live_root = self.root_live_with_retry(eff_hwnd)?;
        let root = unsafe { live_root.BuildUpdatedCache(&cache) }.map_err(|e| {
            RpcError::new(
                ErrorCode::Internal,
                format!("BuildUpdatedCache on root failed: {e}"),
            )
        })?;

        let mut nodes = Vec::with_capacity(scope.max_nodes.min(256));
        let mut truncated = false;
        let mut stack = vec![(root, 0u16)];

        while let Some((elem, depth)) = stack.pop() {
            if nodes.len() >= scope.max_nodes {
                truncated = true;
                break;
            }
            let node = extract_cached_node(&elem, nodes.len(), depth);
            if node.offscreen && !scope.include_offscreen && depth > 0 {
                continue;
            }
            let is_document = node.role == "Document";
            nodes.push(node);

            if depth >= scope.max_depth {
                // Children below the depth limit were not visited: the observation is incomplete.
                truncated = true;
                continue;
            }
            if is_document
                && strategy == AccessibilityStrategy::ChromiumDocumentBoundary
                && !scope.traverse_document
            {
                truncated = true;
                continue;
            }

            // A null cached-children array (empty error code) means "no children"; any real
            // failure leaves this branch unread, so the observation is marked incomplete.
            let children = match unsafe { elem.GetCachedChildren() } {
                Ok(children) => children,
                Err(e) => {
                    if e.code().is_err() {
                        truncated = true;
                    }
                    continue;
                }
            };
            let len = match unsafe { children.Length() } {
                Ok(len) => len,
                Err(_) => {
                    truncated = true;
                    continue;
                }
            };
            for i in (0..len).rev() {
                let Ok(child) = (unsafe { children.GetElement(i) }) else {
                    truncated = true;
                    continue;
                };
                let next_elem = if depth + 1 < scope.max_depth {
                    match unsafe { child.BuildUpdatedCache(&cache) } {
                        Ok(updated) => updated,
                        Err(_) => {
                            // Its subtree cannot be read: the observation is incomplete.
                            truncated = true;
                            child
                        }
                    }
                } else {
                    child
                };
                stack.push((next_elem, depth + 1));
            }
        }

        Ok((title, pid, strategy, truncated, nodes))
    }

    fn find_native(&self, req: &FindRequest) -> Result<Vec<UiNode>, RpcError> {
        use windows::Win32::System::Variant::VARIANT;
        use windows::Win32::UI::Accessibility::*;

        // Root MUST be a live element (ElementFromHandle), never AutomationElementMode_None!
        let (eff_hwnd, _) = self.classify_target(req.hwnd)?;
        let root = self.root_live_with_retry(eff_hwnd)?;
        let cache = self.build_read_cache_request(false, true)?;

        let mut conds: Vec<IUIAutomationCondition> = Vec::new();
        if let Some(aid) = &req.automation_id {
            let var = VARIANT::from(aid.as_str());
            if let Ok(c) = unsafe {
                self.automation
                    .CreatePropertyCondition(UIA_AutomationIdPropertyId, &var)
            } {
                conds.push(c);
            }
        }
        if let Some(name) = &req.name
            && req.exact
        {
            let var = VARIANT::from(name.as_str());
            if let Ok(c) = unsafe {
                self.automation
                    .CreatePropertyCondition(UIA_NamePropertyId, &var)
            } {
                conds.push(c);
            }
        }

        let condition: IUIAutomationCondition = match conds.len() {
            0 => unsafe { self.automation.ControlViewCondition() }.map_err(|e| {
                RpcError::new(
                    ErrorCode::Internal,
                    format!("ControlViewCondition failed: {e}"),
                )
            })?,
            1 => conds.remove(0),
            _ => unsafe { self.automation.CreateAndCondition(&conds[0], &conds[1]) }.map_err(
                |e| {
                    RpcError::new(
                        ErrorCode::Internal,
                        format!("CreateAndCondition failed: {e}"),
                    )
                },
            )?,
        };

        let found = unsafe { root.FindAllBuildCache(TreeScope_Descendants, &condition, &cache) }
            .map_err(|e| {
                RpcError::new(
                    ErrorCode::Internal,
                    format!("FindAllBuildCache failed: {e}"),
                )
            })?;
        let count = unsafe { found.Length() }.unwrap_or(0);
        let limit = req.limit.clamp(1, 200);
        let want_role = req.role.as_deref().map(norm_role);
        let want_name_sub = if req.exact {
            None
        } else {
            req.name.as_deref().map(|s| s.to_ascii_lowercase())
        };

        let mut out = Vec::new();
        for i in 0..count {
            if out.len() >= limit {
                break;
            }
            if let Ok(elem) = unsafe { found.GetElement(i) } {
                let node = extract_cached_node(&elem, out.len(), 0);
                if let Some(r) = &want_role
                    && norm_role(&node.role) != *r
                {
                    continue;
                }
                if let Some(sub) = &want_name_sub
                    && !node.name.to_ascii_lowercase().contains(sub)
                {
                    continue;
                }
                out.push(node);
            }
        }
        Ok(out)
    }

    /// Re-acquire the exact live UIA element for `node`.
    /// With a recorded `RuntimeId`: the candidate must carry that RuntimeId AND the same
    /// role/name/automation id (RuntimeIds can be reused after an element is destroyed).
    /// Without one: the candidate must be the unique identity match whose current bounds still
    /// cover the recorded element's center, so a lookalike elsewhere in the window never matches.
    /// An element recorded without bounds has only its identity, which must then be unique.
    fn find_live_element_for_node(
        &self,
        hwnd: u64,
        node: &UiNode,
    ) -> Result<windows::Win32::UI::Accessibility::IUIAutomationElement, RpcError> {
        use windows::Win32::System::Variant::VARIANT;
        use windows::Win32::UI::Accessibility::*;

        let (eff_hwnd, _) = self.classify_target(hwnd)?;
        let root = self.root_live_with_retry(eff_hwnd)?;
        let cache = self.build_read_cache_request(false, true)?;

        let cond = if let Some(aid) = &node.automation_id
            && !aid.is_empty()
        {
            let var = VARIANT::from(aid.as_str());
            unsafe {
                self.automation
                    .CreatePropertyCondition(UIA_AutomationIdPropertyId, &var)
            }
        } else if !node.name.is_empty() {
            let var = VARIANT::from(node.name.as_str());
            unsafe {
                self.automation
                    .CreatePropertyCondition(UIA_NamePropertyId, &var)
            }
        } else {
            unsafe { self.automation.ControlViewCondition() }
        }
        .map_err(|e| {
            RpcError::new(
                ErrorCode::Internal,
                format!("CreatePropertyCondition failed: {e}"),
            )
        })?;

        let candidates = unsafe { root.FindAllBuildCache(TreeScope_Descendants, &cond, &cache) }
            .map_err(|e| {
                RpcError::new(
                    ErrorCode::StaleToken,
                    format!("live element search failed ({e}); observe again"),
                )
            })?;
        let len = unsafe { candidates.Length() }.unwrap_or(0);
        // A list row scrolled out of view may have neither a RuntimeId nor bounds. It then has to
        // be the only element of its role, name and automation id in the window.
        let placed = !node.rect.is_empty();
        let recorded_center = node.rect.center();

        let mut verified: Vec<IUIAutomationElement> = Vec::new();
        for i in 0..len {
            let cand = unsafe { candidates.GetElement(i) }.map_err(|e| {
                RpcError::new(ErrorCode::StaleToken, format!("cannot verify all candidates: {e}"))
            })?;
            let cand_node = extract_cached_node(&cand, 0, 0);
            let same_identity = norm_role(&cand_node.role) == norm_role(&node.role)
                && cand_node.name == node.name
                && cand_node.automation_id == node.automation_id;
            if !node.runtime_id.is_empty() {
                if read_runtime_id(&cand) != node.runtime_id {
                    continue;
                }
                if same_identity {
                    return Ok(cand);
                }
                return Err(RpcError::new(
                    ErrorCode::StaleToken,
                    "element RuntimeId was reused by a different control; observe again",
                ));
            }
            let still_in_place = !placed || cand_node.rect.contains(recorded_center);
            if same_identity && still_in_place {
                verified.push(cand);
            }
        }

        match verified.len() {
            1 => Ok(verified.remove(0)),
            0 => Err(RpcError::new(
                ErrorCode::StaleToken,
                "target element no longer matches its RuntimeId/identity; observe again",
            )),
            n => Err(RpcError::new(
                ErrorCode::AmbiguousTarget,
                format!("live lookup matched {n} identical candidates without a unique RuntimeId"),
            )),
        }
    }

    fn execute_pattern_on_node(
        &self,
        hwnd: u64,
        node: &UiNode,
        kind: &ActionKind,
        refound: bool,
        rect: Option<Rect>,
    ) -> Result<UiaActOutcome, RpcError> {
        use windows::Win32::UI::Accessibility::*;
        use windows::core::BSTR;

        let elem = self.find_live_element_for_node(hwnd, node)?;

        if let Ok(virt) = unsafe {
            elem.GetCurrentPatternAs::<IUIAutomationVirtualizedItemPattern>(
                UIA_VirtualizedItemPatternId,
            )
        } {
            let _ = unsafe { virt.Realize() };
        }

        if matches!(
            kind,
            ActionKind::Invoke
                | ActionKind::SetValue { .. }
                | ActionKind::Toggle
                | ActionKind::Select
                | ActionKind::Expand
                | ActionKind::Collapse
                | ActionKind::SetRangeValue { .. }
        ) && unsafe { elem.CurrentIsEnabled() }.is_ok_and(|enabled| !enabled.as_bool())
        {
            return Err(RpcError::new(
                ErrorCode::InvalidRequest,
                format!("{} {:?} is disabled", node.role, node.name),
            ));
        }

        match kind {
            ActionKind::Locate => {
                let live = unsafe { elem.CurrentBoundingRectangle() }.map_err(|e| {
                    RpcError::new(
                        ErrorCode::StaleToken,
                        format!("CurrentBoundingRectangle failed ({e}); observe again"),
                    )
                })?;
                let live_rect = Rect::from_ltrb(live.left, live.top, live.right, live.bottom);
                if live_rect.is_empty() {
                    return Err(RpcError::new(
                        ErrorCode::NotFound,
                        "target element has empty live bounds (offscreen or collapsed)",
                    ));
                }
                // Keyboard input aimed at this element is sent only when it holds focus.
                let focus_verified = match unsafe { self.automation.GetFocusedElement() } {
                    Ok(focused) => unsafe { self.automation.CompareElements(&elem, &focused) }
                        .map(|b| b.as_bool())
                        .unwrap_or(false),
                    Err(_) => false,
                };
                Ok(UiaActOutcome {
                    tier_used: "tier1_locate".into(),
                    resolved_rect: Some(live_rect),
                    refound,
                    detail: format!("located {:?}", node.name),
                    focus_verified,
                })
            }
            ActionKind::Invoke => {
                let (tier, done) = press(hwnd, &elem)?;
                Ok(UiaActOutcome {
                    tier_used: tier.into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("{done} {:?}", node.name),
                    focus_verified: false,
                })
            }
            ActionKind::SetValue { value, submit } => {
                let pat: IUIAutomationValuePattern =
                    unsafe { elem.GetCurrentPatternAs(UIA_ValuePatternId) }.map_err(|e| {
                        RpcError::new(
                            ErrorCode::Unsupported,
                            format!("ValuePattern unavailable: {e}"),
                        )
                    })?;
                let bstr = BSTR::from(value.as_str());
                unsafe { pat.SetValue(&bstr) }.map_err(|e| {
                    RpcError::new(ErrorCode::Internal, format!("SetValue failed: {e}"))
                })?;
                // Enter is delivered by the supervisor, and only when focus is verified here.
                let focus_verified = if *submit {
                    let _ = unsafe { elem.SetFocus() };
                    match unsafe { self.automation.GetFocusedElement() } {
                        Ok(focused) => unsafe { self.automation.CompareElements(&elem, &focused) }
                            .map(|b| b.as_bool())
                            .unwrap_or(false),
                        Err(_) => false,
                    }
                } else {
                    false
                };
                Ok(UiaActOutcome {
                    tier_used: "tier1_uia_value".into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("set value on {:?} (submit_requested={submit})", node.name),
                    focus_verified,
                })
            }
            ActionKind::Select => {
                let pat: IUIAutomationSelectionItemPattern =
                    unsafe { elem.GetCurrentPatternAs(UIA_SelectionItemPatternId) }.map_err(
                        |e| {
                            RpcError::new(
                                ErrorCode::Unsupported,
                                format!("SelectionItemPattern unavailable: {e}"),
                            )
                        },
                    )?;
                unsafe { pat.Select() }.map_err(|e| {
                    RpcError::new(ErrorCode::Internal, format!("Select failed: {e}"))
                })?;
                Ok(UiaActOutcome {
                    tier_used: "tier1_uia_select".into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("selected {:?}", node.name),
                    focus_verified: false,
                })
            }
            ActionKind::Toggle => {
                let pat: IUIAutomationTogglePattern =
                    unsafe { elem.GetCurrentPatternAs(UIA_TogglePatternId) }.map_err(|e| {
                        RpcError::new(
                            ErrorCode::Unsupported,
                            format!("TogglePattern unavailable: {e}"),
                        )
                    })?;
                unsafe { pat.Toggle() }.map_err(|e| {
                    RpcError::new(ErrorCode::Internal, format!("Toggle failed: {e}"))
                })?;
                Ok(UiaActOutcome {
                    tier_used: "tier1_uia_toggle".into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("toggled {:?}", node.name),
                    focus_verified: false,
                })
            }
            ActionKind::Expand | ActionKind::Collapse => {
                let pat: IUIAutomationExpandCollapsePattern =
                    unsafe { elem.GetCurrentPatternAs(UIA_ExpandCollapsePatternId) }.map_err(
                        |e| {
                            RpcError::new(
                                ErrorCode::Unsupported,
                                format!("ExpandCollapsePattern unavailable: {e}"),
                            )
                        },
                    )?;
                if matches!(kind, ActionKind::Expand) {
                    unsafe { pat.Expand() }
                } else {
                    unsafe { pat.Collapse() }
                }
                .map_err(|e| {
                    RpcError::new(ErrorCode::Internal, format!("ExpandCollapse failed: {e}"))
                })?;
                Ok(UiaActOutcome {
                    tier_used: "tier1_uia_expand_collapse".into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("{kind:?} on {:?}", node.name),
                    focus_verified: false,
                })
            }
            ActionKind::ScrollIntoView => {
                let pat: IUIAutomationScrollItemPattern =
                    unsafe { elem.GetCurrentPatternAs(UIA_ScrollItemPatternId) }.map_err(|e| {
                        RpcError::new(
                            ErrorCode::Unsupported,
                            format!("ScrollItemPattern unavailable: {e}"),
                        )
                    })?;
                unsafe { pat.ScrollIntoView() }.map_err(|e| {
                    RpcError::new(ErrorCode::Internal, format!("ScrollIntoView failed: {e}"))
                })?;
                Ok(UiaActOutcome {
                    tier_used: "tier1_uia_scroll_into_view".into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("scrolled {:?} into view", node.name),
                    focus_verified: false,
                })
            }
            ActionKind::SetRangeValue { value } => {
                let pat: IUIAutomationRangeValuePattern =
                    unsafe { elem.GetCurrentPatternAs(UIA_RangeValuePatternId) }.map_err(|e| {
                        RpcError::new(
                            ErrorCode::Unsupported,
                            format!("RangeValuePattern unavailable: {e}"),
                        )
                    })?;
                unsafe { pat.SetValue(*value) }.map_err(|e| {
                    RpcError::new(
                        ErrorCode::Internal,
                        format!("RangeValue::SetValue failed: {e}"),
                    )
                })?;
                Ok(UiaActOutcome {
                    tier_used: "tier1_uia_range_value".into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("set range {value} on {:?}", node.name),
                    focus_verified: false,
                })
            }
            ActionKind::WindowState { state } => {
                let pat: IUIAutomationWindowPattern =
                    unsafe { elem.GetCurrentPatternAs(UIA_WindowPatternId) }.map_err(|e| {
                        RpcError::new(
                            ErrorCode::Unsupported,
                            format!("WindowPattern unavailable: {e}"),
                        )
                    })?;
                match state {
                    WindowStateOp::Close => unsafe { pat.Close() },
                    WindowStateOp::Minimize => unsafe {
                        pat.SetWindowVisualState(WindowVisualState_Minimized)
                    },
                    WindowStateOp::Maximize => unsafe {
                        pat.SetWindowVisualState(WindowVisualState_Maximized)
                    },
                    WindowStateOp::Restore => unsafe {
                        pat.SetWindowVisualState(WindowVisualState_Normal)
                    },
                    WindowStateOp::Focus => unsafe { elem.SetFocus() },
                }
                .map_err(|e| {
                    RpcError::new(
                        ErrorCode::Internal,
                        format!("WindowState {state:?} failed: {e}"),
                    )
                })?;
                Ok(UiaActOutcome {
                    tier_used: "tier1_uia_window".into(),
                    resolved_rect: rect,
                    refound,
                    detail: format!("window state {state:?}"),
                    focus_verified: false,
                })
            }
            _ => Err(RpcError::new(
                ErrorCode::Unsupported,
                "not a Tier 1 UIA action",
            )),
        }
    }
}

/// How long a control may take to handle a press before the act answers without it.
#[cfg(windows)]
const PRESS_WAIT: std::time::Duration = std::time::Duration::from_millis(1_500);

/// Run a UIA pattern call that enters the app's own handler. A handler that opens a modal dialog
/// returns only when the dialog closes. An outstanding call has an unknown outcome, not success:
/// stop the default batch and never try a foreground click in its place.
#[cfg(windows)]
fn call_handler<P: Send + 'static>(
    hwnd: u64,
    pattern: P,
    call: fn(&P) -> windows::core::Result<()>,
) -> Result<(), RpcError> {
    use std::sync::{Mutex, mpsc};
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
    use windows::Win32::UI::Accessibility::UIA_E_ELEMENTNOTENABLED;

    // Keep modal windows usable, but bound the number of stuck providers in this worker.
    static ACTIVE: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    struct Slot(u64);
    impl Drop for Slot {
        fn drop(&mut self) {
            ACTIVE.lock().unwrap().retain(|w| *w != self.0);
        }
    }
    let mut active = ACTIVE.lock().unwrap();
    if active.contains(&hwnd) || active.len() >= 8 {
        return Err(RpcError::new(ErrorCode::ProviderHung, "a previous press is still pending; no new press sent")
            .retryable(false).hint("inspect the open windows for a dialog"));
    }
    active.push(hwnd);
    drop(active);
    let slot = Slot(hwnd);
    // Hand off the interface only after COM initialization. If startup fails the caller releases it.
    let start = std::time::Instant::now();
    let (ready, init) = mpsc::channel();
    let (submit, incoming) = mpsc::channel();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let _ = ready.send(hr);
        if hr.is_err() {
            return;
        }
        let _com = ComApartment;
        let Ok(pattern) = incoming.recv() else { return };
        let result = call(&pattern).map_err(|e| {
            if e.code().0 as u32 == UIA_E_ELEMENTNOTENABLED {
                return RpcError::new(ErrorCode::InvalidRequest, "the control or its window is disabled")
                    .hint("an open dialog disables its owner: list windows and answer the dialog first");
            }
            RpcError::new(ErrorCode::Internal, format!("the control refused the press: {e}")).retryable(false)
        });
        drop(slot);
        let _ = tx.send(result);
    }).map_err(|e| RpcError::new(ErrorCode::Internal, format!("cannot start press thread: {e}")))?;
    let hr = init.recv_timeout(PRESS_WAIT).map_err(|_| {
        RpcError::new(ErrorCode::Timeout, "press thread did not start; no press sent")
    })?;
    if hr.is_err() {
        return Err(RpcError::new(ErrorCode::Internal, format!("press COM initialization failed: {hr:?}")));
    }
    let _ = submit.send(pattern);
    rx.recv_timeout(PRESS_WAIT.saturating_sub(start.elapsed())).map_err(|_| {
        RpcError::new(ErrorCode::Timeout, "press outcome unknown; the handler did not return")
            .retryable(false).hint("inspect the window and any open dialog before sending more input")
    })?
}

/// A UIA pattern used from another thread of the same multithreaded apartment.
#[cfg(windows)]
struct MtaPattern<T>(T);

// SAFETY: Only these UIA client interfaces cross threads, within the process MTA.
#[cfg(windows)]
const _: () = {
    use windows::Win32::UI::Accessibility::*;
    unsafe impl Send for MtaPattern<IUIAutomationInvokePattern> {}
    unsafe impl Send for MtaPattern<IUIAutomationTogglePattern> {}
    unsafe impl Send for MtaPattern<IUIAutomationSelectionItemPattern> {}
    unsafe impl Send for MtaPattern<IUIAutomationExpandCollapsePattern> {}
    unsafe impl Send for MtaPattern<IUIAutomationLegacyIAccessiblePattern> {}
};

/// Press a control the way a click would: its Invoke pattern, or else the one thing the control
/// does (toggle, select, open or close, its accessible default action).
/// Returns the tier and the verb for the receipt.
#[cfg(windows)]
fn press(
    window: u64,
    elem: &windows::Win32::UI::Accessibility::IUIAutomationElement,
) -> Result<(&'static str, &'static str), RpcError> {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::Accessibility::*;
    use windows::Win32::UI::WindowsAndMessaging::{BM_CLICK, GA_ROOTOWNER, GetAncestor, GetClassNameW, PostMessageW};

    // Win32's own button provider runs the click handler inside the UIA call. If that opens a
    // dialog, UIA stops answering for the whole app until the dialog closes, so post the click.
    if let Ok(hwnd) = unsafe { elem.CurrentNativeWindowHandle() }
        && !hwnd.is_invalid()
    {
        let mut buf = [0u16; 128];
        let len = unsafe { GetClassNameW(hwnd, &mut buf) } as usize;
        let class = String::from_utf16_lossy(&buf[..len]).to_ascii_lowercase();
        if class == "button" || class.starts_with("windowsforms10.button.") {
            // UIA lists an owned dialog under its owner, so compare owners, not parents.
            let root_owner = |w| unsafe { GetAncestor(w, GA_ROOTOWNER) };
            if root_owner(hwnd) != root_owner(HWND(window as usize as *mut _)) {
                return Err(RpcError::new(ErrorCode::StaleToken, "button is not in the target window"));
            }
            unsafe { PostMessageW(Some(hwnd), BM_CLICK, WPARAM(0), LPARAM(0)) }.map_err(|e| {
                RpcError::new(ErrorCode::Internal, format!("could not post the click: {e}"))
            })?;
            return Ok(("tier1_button_click", "posted click to"));
        }
    }

    if let Ok(p) = unsafe {
        elem.GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
    } {
        call_handler(window, MtaPattern(p), |p| unsafe { p.0.Invoke() })?;
        return Ok(("tier1_uia_invoke", "invoked"));
    }
    if let Ok(p) = unsafe {
        elem.GetCurrentPatternAs::<IUIAutomationTogglePattern>(UIA_TogglePatternId)
    } {
        call_handler(window, MtaPattern(p), |p| unsafe { p.0.Toggle() })?;
        return Ok(("tier1_uia_toggle", "toggled"));
    }
    if let Ok(p) = unsafe {
        elem.GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
    } {
        call_handler(window, MtaPattern(p), |p| unsafe { p.0.Select() })?;
        return Ok(("tier1_uia_select", "selected"));
    }
    if let Ok(p) = unsafe {
        elem.GetCurrentPatternAs::<IUIAutomationExpandCollapsePattern>(
            UIA_ExpandCollapsePatternId,
        )
    } {
        let open = unsafe { p.CurrentExpandCollapseState() }
            .is_ok_and(|state| state == ExpandCollapseState_Expanded);
        if open {
            call_handler(window, MtaPattern(p), |p| unsafe { p.0.Collapse() })?;
        } else {
            call_handler(window, MtaPattern(p), |p| unsafe { p.0.Expand() })?;
        }
        let verb = if open { "closed" } else { "opened" };
        return Ok(("tier1_uia_expand_collapse", verb));
    }
    if let Ok(p) = unsafe {
        elem.GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(
            UIA_LegacyIAccessiblePatternId,
        )
    } && unsafe { p.CurrentDefaultAction() }.is_ok_and(|action| !action.is_empty())
    {
        call_handler(window, MtaPattern(p), |p| unsafe { p.0.DoDefaultAction() })?;
        return Ok(("tier1_default_action", "pressed"));
    }
    Err(RpcError::new(
        ErrorCode::Unsupported,
        "the control has no action to press",
    )
    .hint("click its position in a window capture instead"))
}

#[cfg(windows)]
fn read_runtime_id(elem: &windows::Win32::UI::Accessibility::IUIAutomationElement) -> Vec<i32> {
    use windows::Win32::System::Ole::{
        SafeArrayAccessData, SafeArrayDestroy, SafeArrayGetLBound, SafeArrayGetUBound,
        SafeArrayUnaccessData,
    };

    let Ok(psa) = (unsafe { elem.GetRuntimeId() }) else {
        return Vec::new();
    };
    if psa.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let (Ok(lb), Ok(ub)) = (unsafe { SafeArrayGetLBound(psa, 1) }, unsafe {
        SafeArrayGetUBound(psa, 1)
    }) && ub >= lb
    {
        let count = (ub - lb + 1) as usize;
        if count <= 32 {
            let mut data: *mut std::ffi::c_void = std::ptr::null_mut();
            if unsafe { SafeArrayAccessData(psa, &mut data) }.is_ok() && !data.is_null() {
                let slice = unsafe { std::slice::from_raw_parts(data as *const i32, count) };
                out.extend_from_slice(slice);
                let _ = unsafe { SafeArrayUnaccessData(psa) };
            }
        }
    }
    let _ = unsafe { SafeArrayDestroy(psa) };
    out
}

#[cfg(windows)]
fn extract_cached_node(
    elem: &windows::Win32::UI::Accessibility::IUIAutomationElement,
    index: usize,
    depth: u16,
) -> UiNode {
    use windows::Win32::UI::Accessibility::*;

    let name = unsafe { elem.CachedName() }
        .map(|s| s.to_string())
        .unwrap_or_default();
    let control_type = unsafe { elem.CachedControlType() }.unwrap_or(UIA_CustomControlTypeId);
    let role = control_type_name(control_type).to_string();
    let automation_id = unsafe { elem.CachedAutomationId() }
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let class_name = unsafe { elem.CachedClassName() }
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let framework_id = unsafe { elem.CachedFrameworkId() }
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let enabled = unsafe { elem.CachedIsEnabled() }
        .map(|b| b.as_bool())
        .unwrap_or(true);
    let focused = unsafe { elem.CachedHasKeyboardFocus() }
        .map(|b| b.as_bool())
        .unwrap_or(false);
    let offscreen = unsafe { elem.CachedIsOffscreen() }
        .map(|b| b.as_bool())
        .unwrap_or(false);
    let rect = unsafe { elem.CachedBoundingRectangle() }
        .map(|r| Rect::from_ltrb(r.left, r.top, r.right, r.bottom))
        .unwrap_or_default();
    let runtime_id = read_runtime_id(elem);

    let value = cached_string_prop(elem, UIA_ValueValuePropertyId);
    let selected = cached_bool_prop(elem, UIA_SelectionItemIsSelectedPropertyId);
    let toggle_state = cached_i32_prop(elem, UIA_ToggleToggleStatePropertyId).map(|v| match v {
        0 => "off".to_string(),
        1 => "on".to_string(),
        _ => "indeterminate".to_string(),
    });

    let mut actions = Vec::new();
    if cached_bool_prop(elem, UIA_IsInvokePatternAvailablePropertyId) == Some(true) {
        actions.push("invoke".into());
    }
    if cached_bool_prop(elem, UIA_IsValuePatternAvailablePropertyId) == Some(true)
        && cached_bool_prop(elem, UIA_ValueIsReadOnlyPropertyId) != Some(true)
    {
        actions.push("set_value".into());
    }
    if cached_bool_prop(elem, UIA_IsSelectionItemPatternAvailablePropertyId) == Some(true) {
        actions.push("select".into());
    }
    if cached_bool_prop(elem, UIA_IsTogglePatternAvailablePropertyId) == Some(true) {
        actions.push("toggle".into());
    }
    if cached_bool_prop(elem, UIA_IsExpandCollapsePatternAvailablePropertyId) == Some(true) {
        actions.push("expand_collapse".into());
    }
    if cached_bool_prop(elem, UIA_IsRangeValuePatternAvailablePropertyId) == Some(true) {
        actions.push("range_value".into());
    }
    if cached_bool_prop(elem, UIA_IsScrollItemPatternAvailablePropertyId) == Some(true) {
        actions.push("scroll_into_view".into());
    }

    UiNode {
        index,
        role,
        name,
        value,
        automation_id,
        class_name,
        framework_id,
        runtime_id,
        rect,
        depth,
        enabled,
        focused,
        offscreen,
        selected,
        toggle_state,
        actions,
    }
}

#[cfg(windows)]
fn cached_bool_prop(
    elem: &windows::Win32::UI::Accessibility::IUIAutomationElement,
    prop: windows::Win32::UI::Accessibility::UIA_PROPERTY_ID,
) -> Option<bool> {
    let var = unsafe { elem.GetCachedPropertyValue(prop) }.ok()?;
    bool::try_from(&var).ok()
}

#[cfg(windows)]
fn cached_i32_prop(
    elem: &windows::Win32::UI::Accessibility::IUIAutomationElement,
    prop: windows::Win32::UI::Accessibility::UIA_PROPERTY_ID,
) -> Option<i32> {
    let var = unsafe { elem.GetCachedPropertyValue(prop) }.ok()?;
    i32::try_from(&var).ok()
}

#[cfg(windows)]
fn cached_string_prop(
    elem: &windows::Win32::UI::Accessibility::IUIAutomationElement,
    prop: windows::Win32::UI::Accessibility::UIA_PROPERTY_ID,
) -> Option<String> {
    let var = unsafe { elem.GetCachedPropertyValue(prop) }.ok()?;
    let s = windows::core::BSTR::try_from(&var).ok()?.to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(windows)]
#[allow(non_upper_case_globals)]
fn control_type_name(id: windows::Win32::UI::Accessibility::UIA_CONTROLTYPE_ID) -> &'static str {
    use windows::Win32::UI::Accessibility::*;
    match id {
        UIA_ButtonControlTypeId => "Button",
        UIA_CalendarControlTypeId => "Calendar",
        UIA_CheckBoxControlTypeId => "CheckBox",
        UIA_ComboBoxControlTypeId => "ComboBox",
        UIA_EditControlTypeId => "Edit",
        UIA_HyperlinkControlTypeId => "Hyperlink",
        UIA_ImageControlTypeId => "Image",
        UIA_ListItemControlTypeId => "ListItem",
        UIA_ListControlTypeId => "List",
        UIA_MenuControlTypeId => "Menu",
        UIA_MenuBarControlTypeId => "MenuBar",
        UIA_MenuItemControlTypeId => "MenuItem",
        UIA_ProgressBarControlTypeId => "ProgressBar",
        UIA_RadioButtonControlTypeId => "RadioButton",
        UIA_ScrollBarControlTypeId => "ScrollBar",
        UIA_SliderControlTypeId => "Slider",
        UIA_SpinnerControlTypeId => "Spinner",
        UIA_StatusBarControlTypeId => "StatusBar",
        UIA_TabControlTypeId => "Tab",
        UIA_TabItemControlTypeId => "TabItem",
        UIA_TextControlTypeId => "Text",
        UIA_ToolBarControlTypeId => "ToolBar",
        UIA_ToolTipControlTypeId => "ToolTip",
        UIA_TreeControlTypeId => "Tree",
        UIA_TreeItemControlTypeId => "TreeItem",
        UIA_GroupControlTypeId => "Group",
        UIA_ThumbControlTypeId => "Thumb",
        UIA_DataGridControlTypeId => "DataGrid",
        UIA_DataItemControlTypeId => "DataItem",
        UIA_DocumentControlTypeId => "Document",
        UIA_SplitButtonControlTypeId => "SplitButton",
        UIA_WindowControlTypeId => "Window",
        UIA_PaneControlTypeId => "Pane",
        UIA_HeaderControlTypeId => "Header",
        UIA_HeaderItemControlTypeId => "HeaderItem",
        UIA_TableControlTypeId => "Table",
        UIA_TitleBarControlTypeId => "TitleBar",
        UIA_SeparatorControlTypeId => "Separator",
        _ => "Custom",
    }
}
