//! Dedicated message-loop coexistence & WinEvent monitor + Tier 2 foreground input engine.
//!
//! Security & correctness invariants:
//! - Asynchronous Raw Input (`RIDEV_INPUTSINK`) on a hidden message-only window (`hwndTarget`)
//!   observes human mouse/keyboard activity without ever lagging the cursor.
//! - `SetWinEventHook(WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)` records per-HWND
//!   invalidation counters so `WaitChange` filters strictly to the requested window.
//! - Every Tier 2 keyboard/mouse action checks `verify_window_foreground(hwnd)` and
//!   `validate_monitor_point` (rejecting monitor gaps), pointer actions additionally require
//!   `WindowFromPoint` to land in the target's root window, and `SendInput` must report
//!   `sent == inputs.len()`.
//! - Safe clipboard paste uses the hidden coexistence window as clipboard owner. One open
//!   clipboard session snapshots every format (bounded by `GlobalSize`; any format that cannot be
//!   copied fails the paste before anything changes), empties, and writes the text plus Win+V /
//!   cloud exclusion formats; a staging failure restores the snapshot inside the same session.
//!   After the paste, restore reopens the clipboard and compares the sequence number while the
//!   clipboard is held, so a newer user copy is never overwritten.

use winhand_proto::geometry::{Point, normalize_virtual_desktop_point};
use winhand_proto::protocol::{ErrorCode, MouseButton, RpcError, WindowStateOp};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Shared coexistence and per-HWND invalidation telemetry updated by the message-loop thread.
#[derive(Debug)]
pub struct CoexistenceMonitor {
    last_human_input_epoch_ms: AtomicU64,
    global_event_seq: AtomicU64,
    hwnd_event_seqs: Mutex<HashMap<u64, u64>>,
    owner_hwnd: AtomicUsize,
    running: AtomicBool,
    /// Raw Input is registered: it alone decides human activity (`GetLastInputInfo` would
    /// also count this daemon's own injected input).
    raw_input_active: AtomicBool,
}

impl Default for CoexistenceMonitor {
    fn default() -> Self {
        Self {
            last_human_input_epoch_ms: AtomicU64::new(0),
            global_event_seq: AtomicU64::new(0),
            hwnd_event_seqs: Mutex::new(HashMap::new()),
            owner_hwnd: AtomicUsize::new(0),
            running: AtomicBool::new(false),
            raw_input_active: AtomicBool::new(false),
        }
    }
}

impl CoexistenceMonitor {
    /// Start the background Raw Input (`RIDEV_INPUTSINK`) + `SetWinEventHook` message-loop thread.
    #[must_use]
    pub fn start() -> Arc<Self> {
        let monitor = Arc::new(Self::default());
        monitor.running.store(true, Ordering::Release);

        #[cfg(windows)]
        {
            let m = Arc::clone(&monitor);
            let _ = std::thread::Builder::new()
                .name("cu-coexist-loop".into())
                .spawn(move || run_windows_message_loop(m));
        }

        monitor
    }

    /// Hidden message-only window handle used as `OpenClipboard` owner on Windows.
    #[must_use]
    pub fn owner_hwnd(&self) -> usize {
        self.owner_hwnd.load(Ordering::Acquire)
    }

    /// Record a human input timestamp (used by the Raw Input `WM_INPUT` handler and tests).
    pub fn note_human_input(&self) {
        self.last_human_input_epoch_ms
            .store(now_epoch_ms(), Ordering::Relaxed);
    }

    /// Record a WinEvent invalidation hint for `hwnd` (and its root window).
    pub fn note_win_event(&self, hwnd: u64) {
        self.global_event_seq.fetch_add(1, Ordering::Release);
        if hwnd != 0
            && let Ok(mut map) = self.hwnd_event_seqs.lock()
        {
            let entry = map.entry(hwnd).or_insert(0);
            *entry = entry.wrapping_add(1);
            if map.len() > 2_048 {
                map.clear();
            }
        }
    }

    /// Current monotonic event sequence for a specific window (or global when `hwnd == 0`).
    #[must_use]
    pub fn event_seq_for(&self, hwnd: u64) -> u64 {
        if hwnd == 0 {
            return self.global_event_seq.load(Ordering::Acquire);
        }
        self.hwnd_event_seqs
            .lock()
            .ok()
            .and_then(|m| m.get(&hwnd).copied())
            .unwrap_or(0)
    }

    /// Milliseconds elapsed since the last observed human input, if any.
    #[must_use]
    pub fn ms_since_human_input(&self) -> Option<u64> {
        let raw_ts = self.last_human_input_epoch_ms.load(Ordering::Relaxed);
        if raw_ts > 0 {
            return Some(now_epoch_ms().saturating_sub(raw_ts));
        }
        if self.raw_input_active.load(Ordering::Acquire) {
            return None;
        }
        #[cfg(windows)]
        {
            get_last_input_idle_ms()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Fail closed with `ErrorCode::HumanInterrupted` if the user moved the mouse or typed
    /// within `pause_ms` before a Tier 2 foreground injection.
    pub fn ensure_human_idle(&self, pause_ms: u64) -> Result<(), RpcError> {
        if pause_ms == 0 {
            return Ok(());
        }
        if let Some(ago) = self.ms_since_human_input()
            && ago < pause_ms
        {
            return Err(RpcError::new(
                ErrorCode::HumanInterrupted,
                format!(
                    "human input detected {ago}ms ago (< {pause_ms}ms coexistence pause); aborting foreground input"
                ),
            )
            .retryable(true));
        }
        Ok(())
    }

    /// Wait for the WinEvent sequence on `hwnd` to advance (and settle for `quiet_ms`)
    /// up to `timeout_ms`. Returns `(events_seen, wake_reason)`.
    pub fn wait_for_hwnd_events(
        &self,
        hwnd: u64,
        start_seq: u64,
        quiet_ms: u64,
        timeout_ms: u64,
        require_change: bool,
    ) -> (u64, String) {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut last_seq = start_seq;
        let mut last_change = Instant::now();
        let mut saw_change = false;

        while Instant::now() < deadline {
            let cur = self.event_seq_for(hwnd);
            if cur != last_seq {
                last_seq = cur;
                last_change = Instant::now();
                saw_change = true;
            }
            if saw_change && last_change.elapsed() >= Duration::from_millis(quiet_ms) {
                return (cur.wrapping_sub(start_seq), "event_settled".into());
            }
            if !require_change && last_change.elapsed() >= Duration::from_millis(quiet_ms) {
                return (cur.wrapping_sub(start_seq), "quiet".into());
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        let delta = self.event_seq_for(hwnd).wrapping_sub(start_seq);
        let reason = if saw_change {
            "timeout_after_events"
        } else {
            "timeout"
        };
        (delta, reason.into())
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Verify that `hwnd` (or one of its owned/child windows) is currently the foreground window.
/// Prevents Tier 2 keyboard/mouse actions from leaking into an unrelated user window.
pub fn verify_window_foreground(hwnd: u64) -> Result<(), RpcError> {
    if hwnd == 0 {
        return Err(RpcError::new(
            ErrorCode::InvalidRequest,
            "Tier 2 foreground action requires a non-zero target hwnd",
        ));
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{
            GA_ROOT, GetAncestor, GetForegroundWindow, IsChild,
        };
        let target = HWND(hwnd as usize as *mut _);
        let fg = unsafe { GetForegroundWindow() };
        if fg == target {
            return Ok(());
        }
        let fg_root = unsafe { GetAncestor(fg, GA_ROOT) };
        if fg_root == target || unsafe { IsChild(target, fg).as_bool() } {
            return Ok(());
        }
        Err(RpcError::new(
            ErrorCode::HumanInterrupted,
            format!(
                "target window 0x{hwnd:x} is not foreground (foreground=0x{:x}); refusing Tier 2 input",
                fg.0 as usize
            ),
        )
        .hint("this needs the real mouse or keyboard: batch a focus_window step before it"))
    }
    #[cfg(not(windows))]
    {
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "foreground verification requires Windows",
        ))
    }
}

/// Bring `hwnd` to the foreground (restoring it when minimized) and verify that
/// `GetForegroundWindow` is it. Escalates past the foreground lock: plain
/// `SetForegroundWindow`, then with the foreground thread's input attached, then after a
/// lone Alt press (which makes this process the last to have sent input).
pub fn focus_window(hwnd: u64) -> Result<(), RpcError> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
        use windows::Win32::UI::Input::KeyboardAndMouse::{
            KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP, VK_MENU,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            BringWindowToTop, GA_ROOT, GetAncestor, GetForegroundWindow, GetWindowThreadProcessId,
            IsIconic, MSG, PM_NOREMOVE, PeekMessageW, SW_RESTORE, SetForegroundWindow, ShowWindow,
        };
        let win = HWND(hwnd as usize as *mut _);
        let settled = || {
            let deadline = Instant::now() + Duration::from_millis(150);
            loop {
                let fg = unsafe { GetForegroundWindow() };
                if fg == win || unsafe { GetAncestor(fg, GA_ROOT) } == win {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        };
        if unsafe { IsIconic(win) }.as_bool() {
            let _ = unsafe { ShowWindow(win, SW_RESTORE) };
        }
        let _ = unsafe { SetForegroundWindow(win) };
        if settled() {
            return Ok(());
        }

        // AttachThreadInput needs this thread to own a message queue; PeekMessage creates one.
        let mut msg = MSG::default();
        let _ = unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE) };
        let own = unsafe { GetCurrentThreadId() };
        let fg_thread = unsafe { GetWindowThreadProcessId(GetForegroundWindow(), None) };
        let attached = fg_thread != 0
            && fg_thread != own
            && unsafe { AttachThreadInput(own, fg_thread, true) }.as_bool();
        let _ = unsafe { BringWindowToTop(win) };
        let _ = unsafe { SetForegroundWindow(win) };
        if attached {
            let _ = unsafe { AttachThreadInput(own, fg_thread, false) };
        }
        if settled() {
            return Ok(());
        }

        send_inputs(&[
            vk_input(VK_MENU, KEYBD_EVENT_FLAGS(0)),
            vk_input(VK_MENU, KEYEVENTF_KEYUP),
        ])?;
        let _ = unsafe { BringWindowToTop(win) };
        let _ = unsafe { SetForegroundWindow(win) };
        if settled() {
            return Ok(());
        }
        let fg = unsafe { GetForegroundWindow() };
        Err(RpcError::new(
            ErrorCode::Internal,
            format!(
                "Windows refused to focus window 0x{hwnd:x} (foreground stays 0x{:x})",
                fg.0 as usize
            ),
        )
        .retryable(true)
        .hint(
            "retry once; if it keeps failing, act on the window without focus (invoke, set_value)",
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "focusing a window requires Windows",
        ))
    }
}

/// Minimize, maximize, restore or close the top-level window `hwnd` itself (no UIA element).
/// `Focus` is [`focus_window`].
pub fn set_window_state(hwnd: u64, state: WindowStateOp) -> Result<(), RpcError> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            PostMessageW, SC_CLOSE, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, ShowWindow, WM_SYSCOMMAND,
        };
        let win = HWND(hwnd as usize as *mut _);
        let show = match state {
            WindowStateOp::Focus => return focus_window(hwnd),
            // What the close button and Alt+F4 send: apps that only handle a user close as
            // SC_CLOSE would let a raw WM_CLOSE destroy the window and keep running headless.
            WindowStateOp::Close => {
                return unsafe {
                    PostMessageW(
                        Some(win),
                        WM_SYSCOMMAND,
                        WPARAM(SC_CLOSE as usize),
                        LPARAM(0),
                    )
                }
                .map_err(|e| {
                    RpcError::new(
                        ErrorCode::Internal,
                        format!("WM_SYSCOMMAND(SC_CLOSE) failed: {e}"),
                    )
                });
            }
            WindowStateOp::Minimize => SW_MINIMIZE,
            WindowStateOp::Maximize => SW_MAXIMIZE,
            WindowStateOp::Restore => SW_RESTORE,
        };
        // ShowWindow's return value is the previous visibility, not success.
        let _ = unsafe { ShowWindow(win, show) };
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, state);
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "window state changes require Windows",
        ))
    }
}

/// Verify that a physical screen point falls within `hwnd`'s visible window bounds.
pub fn verify_point_in_window(hwnd: u64, point: Point) -> Result<(), RpcError> {
    if hwnd == 0 {
        return Err(RpcError::new(
            ErrorCode::InvalidRequest,
            "Tier 2 pointer action requires a non-zero target hwnd",
        ));
    }
    #[cfg(windows)]
    {
        use winhand_proto::geometry::Rect;
        use windows::Win32::Foundation::{HWND, RECT};
        use windows::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
        use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;

        let win_hwnd = HWND(hwnd as usize as *mut _);
        let mut rc = RECT::default();
        unsafe { GetWindowRect(win_hwnd, &mut rc) }.map_err(|e| {
            RpcError::new(ErrorCode::NotFound, format!("GetWindowRect failed: {e}"))
        })?;
        let mut vis = rc;
        let _ = unsafe {
            DwmGetWindowAttribute(
                win_hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&mut vis as *mut RECT).cast(),
                std::mem::size_of::<RECT>() as u32,
            )
        };
        let rect = Rect::from_ltrb(vis.left, vis.top, vis.right, vis.bottom);
        if !rect.contains(point) {
            return Err(RpcError::new(
                ErrorCode::OutOfBounds,
                format!(
                    "point ({}, {}) is outside target window 0x{hwnd:x} visible bounds ({}, {} {}x{})",
                    point.x, point.y, rect.x, rect.y, rect.width, rect.height
                ),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = point;
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "window bounds check requires Windows",
        ))
    }
}

/// Verify that the window under `point` belongs to `hwnd`'s root window, so a pointer action
/// never lands on a popup, overlay or other app covering the target.
pub fn verify_hit_window(hwnd: u64, point: Point) -> Result<(), RpcError> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{HWND, POINT};
        use windows::Win32::UI::WindowsAndMessaging::{GA_ROOT, GetAncestor, WindowFromPoint};
        let target = HWND(hwnd as usize as *mut _);
        let hit = unsafe {
            WindowFromPoint(POINT {
                x: point.x,
                y: point.y,
            })
        };
        let hit_root = unsafe { GetAncestor(hit, GA_ROOT) };
        let target_root = unsafe { GetAncestor(target, GA_ROOT) };
        if hit.0.is_null() || hit_root != target_root {
            return Err(RpcError::new(
                ErrorCode::OutOfBounds,
                format!(
                    "point ({}, {}) hits window 0x{:x}, not target 0x{hwnd:x}; refusing pointer input",
                    point.x, point.y, hit.0 as usize
                ),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, point);
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "hit testing requires Windows",
        ))
    }
}

/// Move cursor and optionally click at a validated physical pixel inside `hwnd`.
pub fn send_mouse(
    hwnd: u64,
    point: Point,
    button: Option<(MouseButton, u8)>,
    monitor: &CoexistenceMonitor,
    human_pause_ms: u64,
) -> Result<(), RpcError> {
    monitor.ensure_human_idle(human_pause_ms)?;
    verify_window_foreground(hwnd)?;
    verify_point_in_window(hwnd, point)?;
    verify_hit_window(hwnd, point)?;
    #[cfg(windows)]
    {
        use winhand_proto::geometry::validate_monitor_point;
        use windows::Win32::UI::Input::KeyboardAndMouse::*;

        let (vd, displays) =
            crate::dpi::enumerate_displays().map_err(|e| RpcError::new(ErrorCode::Internal, e))?;
        validate_monitor_point(point, vd, &displays)
            .map_err(|e| RpcError::new(ErrorCode::OutOfBounds, e.to_string()))?;
        let (dx, dy) = normalize_virtual_desktop_point(point, vd)
            .map_err(|e| RpcError::new(ErrorCode::OutOfBounds, e.to_string()))?;

        let mut inputs: Vec<INPUT> = Vec::new();
        inputs.push(mouse_input(
            dx,
            dy,
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        ));

        if let Some((btn, count)) = button {
            let (down, up) = match btn {
                MouseButton::Left => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
                MouseButton::Right => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
                MouseButton::Middle => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
            };
            for _ in 0..count.clamp(1, 3) {
                inputs.push(mouse_input(
                    dx,
                    dy,
                    0,
                    down | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                ));
                inputs.push(mouse_input(
                    dx,
                    dy,
                    0,
                    up | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                ));
            }
        }

        send_inputs(&inputs)
    }

    #[cfg(not(windows))]
    {
        let _ = (point, button, normalize_virtual_desktop_point);
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "SendInput requires Windows",
        ))
    }
}

/// Inject mouse wheel scroll at `point` inside foreground window `hwnd`.
pub fn send_scroll(
    hwnd: u64,
    point: Point,
    delta_x: i32,
    delta_y: i32,
    monitor: &CoexistenceMonitor,
    human_pause_ms: u64,
) -> Result<(), RpcError> {
    monitor.ensure_human_idle(human_pause_ms)?;
    verify_window_foreground(hwnd)?;
    verify_point_in_window(hwnd, point)?;
    verify_hit_window(hwnd, point)?;
    #[cfg(windows)]
    {
        use winhand_proto::geometry::validate_monitor_point;
        use windows::Win32::UI::Input::KeyboardAndMouse::*;
        let (vd, displays) =
            crate::dpi::enumerate_displays().map_err(|e| RpcError::new(ErrorCode::Internal, e))?;
        validate_monitor_point(point, vd, &displays)
            .map_err(|e| RpcError::new(ErrorCode::OutOfBounds, e.to_string()))?;
        let (dx, dy) = normalize_virtual_desktop_point(point, vd)
            .map_err(|e| RpcError::new(ErrorCode::OutOfBounds, e.to_string()))?;

        let mut inputs = vec![mouse_input(
            dx,
            dy,
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        )];
        if delta_y != 0 {
            inputs.push(mouse_input(
                dx,
                dy,
                (delta_y * 120) as u32,
                MOUSEEVENTF_WHEEL,
            ));
        }
        if delta_x != 0 {
            inputs.push(mouse_input(
                dx,
                dy,
                (delta_x * 120) as u32,
                MOUSEEVENTF_HWHEEL,
            ));
        }
        send_inputs(&inputs)
    }

    #[cfg(not(windows))]
    {
        let _ = (point, delta_x, delta_y);
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "SendInput scroll requires Windows",
        ))
    }
}

/// Type Unicode text into the foreground window `hwnd` via `KEYEVENTF_UNICODE`.
pub fn send_unicode_text(
    hwnd: u64,
    text: &str,
    monitor: &CoexistenceMonitor,
    human_pause_ms: u64,
) -> Result<(), RpcError> {
    monitor.ensure_human_idle(human_pause_ms)?;
    verify_window_foreground(hwnd)?;

    #[cfg(windows)]
    {
        use windows::Win32::UI::Input::KeyboardAndMouse::*;
        let mut inputs = Vec::with_capacity(text.len() * 2);
        for unit in text.encode_utf16() {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: unit,
                        dwFlags: KEYEVENTF_UNICODE,
                        time: 0,
                        dwExtraInfo: OWN_INPUT_TAG as usize,
                    },
                },
            });
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: unit,
                        dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: OWN_INPUT_TAG as usize,
                    },
                },
            });
        }
        send_inputs(&inputs)
    }

    #[cfg(not(windows))]
    {
        let _ = text;
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "Unicode SendInput requires Windows",
        ))
    }
}

/// Press a hotkey chord into foreground window `hwnd`.
pub fn send_hotkey(
    hwnd: u64,
    keys: &[String],
    monitor: &CoexistenceMonitor,
    human_pause_ms: u64,
) -> Result<(), RpcError> {
    if keys.is_empty() {
        return Err(RpcError::new(
            ErrorCode::InvalidRequest,
            "hotkey requires at least one key",
        ));
    }
    monitor.ensure_human_idle(human_pause_ms)?;
    verify_window_foreground(hwnd)?;

    #[cfg(windows)]
    {
        send_inputs(&hotkey_inputs(keys)?)
    }

    #[cfg(not(windows))]
    {
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "SendInput hotkey requires Windows",
        ))
    }
}

#[cfg(windows)]
fn hotkey_inputs(keys: &[String]) -> Result<Vec<windows::Win32::UI::Input::KeyboardAndMouse::INPUT>, RpcError> {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    let vks: Vec<VIRTUAL_KEY> = keys.iter().map(|k| parse_vk(k)).collect::<Result<_, _>>()?;
    let mut inputs = Vec::with_capacity(vks.len() * 2);
    for &vk in &vks {
        inputs.push(vk_input(vk, KEYBD_EVENT_FLAGS(0)));
    }
    for &vk in vks.iter().rev() {
        inputs.push(vk_input(vk, KEYEVENTF_KEYUP));
    }
    Ok(inputs)
}

// A click does not prove focus. Clipboard staging and processing Ctrl+V can both
// give another control time to take focus, even within the same window.
fn require_paste_focus(
    focused: &impl Fn() -> Result<bool, RpcError>,
    pasted: bool,
) -> Result<(), RpcError> {
    let reason = match focused() {
        Ok(true) => return Ok(()),
        Ok(false) => "the intended control does not have keyboard focus".into(),
        Err(e) => e.message,
    };
    let detail = if pasted {
        "text was pasted, but Enter was not sent"
    } else {
        "nothing was pasted"
    };
    Err(RpcError::new(ErrorCode::FocusNotVerified, format!("{reason}; {detail}"))
        .retryable(false))
}

// Re-check the sequence *after* the potentially slow focus query, with the
// keystrokes already prepared. A new clipboard belongs to the other writer.
#[cfg(any(windows, test))]
fn send_staged_key(
    staged: u32,
    pasted: bool,
    recheck: impl FnOnce() -> Result<(), RpcError>,
    sequence: impl FnOnce() -> u32,
    send: impl FnOnce() -> Result<(), RpcError>,
) -> Result<(), RpcError> {
    recheck()?;
    if staged == 0 || sequence() != staged {
        let message = if pasted {
            "clipboard changed after Ctrl+V; Enter was not sent"
        } else {
            "clipboard changed before Ctrl+V; nothing was pasted"
        };
        return Err(RpcError::new(ErrorCode::ClipboardChanged, message).retryable(false));
    }
    send()
}

/// Race-safe & Win+V-excluded clipboard paste bound to foreground window `hwnd`.
///
/// Stages the clipboard in one open session (snapshot, empty, write; restore on any staging
/// failure). Staging can block on clipboard readers, so idle, foreground and `deadline` are
/// re-checked immediately before `Ctrl+V` and again before `Enter`. The snapshot is restored
/// afterwards unless another app wrote to the clipboard in between; a restore that cannot
/// complete is returned as an error instead of being reported as success.
pub fn paste_text_safe(
    hwnd: u64,
    text: &str,
    submit: bool,
    monitor: &CoexistenceMonitor,
    human_pause_ms: u64,
    deadline: Instant,
    focused: impl Fn() -> Result<bool, RpcError>,
) -> Result<(), RpcError> {
    monitor.ensure_human_idle(human_pause_ms)?;
    verify_window_foreground(hwnd)?;
    require_paste_focus(&focused, false)?;

    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;

        let owner_raw = monitor.owner_hwnd();
        if owner_raw == 0 {
            return Err(RpcError::new(
                ErrorCode::Internal,
                "coexistence clipboard owner window is not initialized",
            ));
        }
        let owner = HWND(owner_raw as *mut _);

        // A previous paste may still owe the user their original clipboard. Restore it first;
        // staging over it would snapshot our own temporary text and lose the original.
        settle_pending_restore()?;
        let (saved, seq_after_write) = stage_clipboard_text(owner, text)?;

        /// Restores on every exit path; `finish` reports the outcome on the normal path. If the
        /// clipboard stays busy, the snapshot moves to a background retrier instead of being
        /// dropped.
        struct RestoreGuard {
            owner: HWND,
            expected_seq: u32,
            saved: Option<ClipboardSnapshot>,
        }
        impl RestoreGuard {
            fn finish(&mut self) -> Result<(), RpcError> {
                let Some(saved) = self.saved.take() else {
                    return Ok(());
                };
                match restore_clipboard_if_unchanged(self.owner, self.expected_seq, &saved) {
                    RestoreOutcome::Done => Ok(()),
                    // The user's clipboard is still owed: keep the snapshot for a retry.
                    RestoreOutcome::Failed(err, seq_now) => {
                        park_pending_restore(self.owner, seq_now, saved);
                        Err(err)
                    }
                    RestoreOutcome::Busy(err) => {
                        park_pending_restore(self.owner, self.expected_seq, saved);
                        Err(RpcError::new(
                            ErrorCode::Internal,
                            format!(
                                "{}; the user's clipboard will be restored as soon as it is free",
                                err.message
                            ),
                        ))
                    }
                }
            }
        }
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                if let Err(e) = self.finish() {
                    eprintln!("winhand: clipboard restore: {}", e.message);
                }
            }
        }
        let mut guard = RestoreGuard {
            owner,
            expected_seq: seq_after_write,
            saved: Some(saved),
        };

        let recheck = |what: &str, applied: bool| -> Result<(), RpcError> {
            require_paste_focus(&focused, applied)?;
            if Instant::now() >= deadline {
                return Err(RpcError::new(
                    ErrorCode::Timeout,
                    format!("deadline expired before {what}"),
                )
                .retryable(!applied));
            }
            monitor.ensure_human_idle(human_pause_ms)?;
            verify_window_foreground(hwnd)
        };
        let sequence = || unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() };
        let mut pasted = false;
        let injected = (|| -> Result<(), RpcError> {
            let paste = hotkey_inputs(&["Ctrl".into(), "V".into()])?;
            send_staged_key(seq_after_write, false, || recheck("pasting", false), sequence, || send_inputs(&paste))?;
            pasted = true;
            if submit {
                std::thread::sleep(Duration::from_millis(25));
                let enter = hotkey_inputs(&["Return".into()])?;
                send_staged_key(seq_after_write, true, || recheck("sending Enter after the paste", true), sequence, || send_inputs(&enter))?;
            }
            Ok(())
        })();
        if pasted {
            // Give the target time to read the clipboard before the user's contents come back.
            std::thread::sleep(Duration::from_millis(150));
        }
        let restored = guard.finish();

        match (injected, restored) {
            (Ok(()), Ok(())) => Ok(()),
            (Ok(()), Err(r)) => Err(RpcError::new(
                ErrorCode::Internal,
                format!(
                    "text was pasted, but the user's clipboard could not be restored: {}",
                    r.message
                ),
            )
            .retryable(false)),
            (Err(e), Ok(())) => Err(e),
            (Err(e), Err(r)) => Err(RpcError {
                message: format!(
                    "{}; restoring the user's clipboard also failed: {}",
                    e.message, r.message
                ),
                retryable: Some(false),
                ..e
            }),
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (text, submit, deadline);
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "clipboard paste requires Windows",
        ))
    }
}

/// Every clipboard format as `(format id, bytes)`, in enumeration order.
#[cfg(windows)]
type ClipboardSnapshot = Vec<(u32, Vec<u8>)>;

/// Holds the clipboard open for the lifetime of the value.
#[cfg(windows)]
struct ClipboardSession;

#[cfg(windows)]
impl ClipboardSession {
    /// Open the clipboard, retrying while another process holds it, for up to `patience`.
    fn open(owner: windows::Win32::Foundation::HWND, patience: Duration) -> Result<Self, RpcError> {
        use windows::Win32::System::DataExchange::OpenClipboard;
        let give_up = Instant::now() + patience;
        loop {
            match unsafe { OpenClipboard(Some(owner)) } {
                Ok(()) => return Ok(Self),
                Err(e) if Instant::now() >= give_up => {
                    return Err(RpcError::new(
                        ErrorCode::Internal,
                        format!("OpenClipboard failed (clipboard held by another process): {e}"),
                    )
                    .retryable(true));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

#[cfg(windows)]
impl Drop for ClipboardSession {
    fn drop(&mut self) {
        let _ = unsafe { windows::Win32::System::DataExchange::CloseClipboard() };
    }
}

// Closing the clipboard can publish synthesized text formats and advance its
// sequence. Sample only after close, then check ownership so a competing copy
// in the gap can never become the baseline for a paste or a restore.
#[cfg(any(windows, test))]
fn published_sequence<S>(
    session: S,
    sequence: impl FnOnce() -> u32,
    still_owned: impl FnOnce() -> bool,
) -> Result<u32, RpcError> {
    drop(session);
    let seq = sequence();
    if !still_owned() {
        return Err(RpcError::new(
            ErrorCode::ClipboardChanged,
            "another writer took clipboard ownership during staging; nothing was pasted",
        )
        .retryable(false));
    }
    Ok(seq)
}

/// Snapshot, empty and write the clipboard in one session. Return the sequence
/// after publishing. If writing fails, restore the saved formats before close.
#[cfg(windows)]
fn stage_clipboard_text(
    owner: windows::Win32::Foundation::HWND,
    text: &str,
) -> Result<(ClipboardSnapshot, u32), RpcError> {
    use windows::Win32::System::DataExchange::{
        EmptyClipboard, GetClipboardOwner, GetClipboardSequenceNumber,
    };

    let session = ClipboardSession::open(owner, Duration::from_millis(200))?;
    let saved = snapshot_open_clipboard()?;
    unsafe { EmptyClipboard() }
        .map_err(|e| RpcError::new(ErrorCode::Internal, format!("EmptyClipboard failed: {e}")))?;
    if let Err(err) = write_excluded_unicode_open(text) {
        let _ = unsafe { EmptyClipboard() };
        if let Err(restore_err) = write_formats_open(&saved) {
            return Err(RpcError::new(
                ErrorCode::Internal,
                format!(
                    "{}; restoring the user's clipboard also failed: {}",
                    err.message, restore_err.message
                ),
            ));
        }
        return Err(err);
    }
    let seq = published_sequence(
        session,
        || unsafe { GetClipboardSequenceNumber() },
        || unsafe { GetClipboardOwner() }.ok() == Some(owner),
    )?;
    Ok((saved, seq))
}

/// Result of one restore attempt.
#[cfg(windows)]
enum RestoreOutcome {
    /// Restored, or another app wrote to the clipboard since (its data must win).
    Done,
    /// The clipboard could not be opened; nothing changed and the snapshot is still needed.
    Busy(RpcError),
    /// The clipboard was emptied but some formats could not be written back. Carries the
    /// clipboard sequence number read right after, while the clipboard was still held, so a
    /// retry recognises this partial write as its own and not as a newer user copy.
    Failed(RpcError, u32),
}

/// Put `saved` back unless another app wrote to the clipboard after our staging write.
/// The sequence number is compared while the clipboard is held open, so no write can slip in
/// between the check and the restore.
#[cfg(windows)]
fn restore_clipboard_if_unchanged(
    owner: windows::Win32::Foundation::HWND,
    expected_seq: u32,
    saved: &[(u32, Vec<u8>)],
) -> RestoreOutcome {
    use windows::Win32::System::DataExchange::{EmptyClipboard, GetClipboardSequenceNumber};

    // A clipboard viewer reading our pasted text can hold the clipboard briefly: wait for it.
    let _session = match ClipboardSession::open(owner, Duration::from_millis(1_000)) {
        Ok(s) => s,
        Err(e) => return RestoreOutcome::Busy(e),
    };
    if unsafe { GetClipboardSequenceNumber() } != expected_seq {
        return RestoreOutcome::Done;
    }
    if let Err(e) = unsafe { EmptyClipboard() } {
        return RestoreOutcome::Busy(RpcError::new(
            ErrorCode::Internal,
            format!("EmptyClipboard(restore) failed: {e}"),
        ));
    }
    match write_formats_open(saved) {
        Ok(()) => RestoreOutcome::Done,
        Err(e) => RestoreOutcome::Failed(e, unsafe { GetClipboardSequenceNumber() }),
    }
}

/// A clipboard restore that found the clipboard busy and is still owed to the user.
#[cfg(windows)]
struct PendingRestore {
    owner_raw: usize,
    expected_seq: u32,
    saved: ClipboardSnapshot,
}

/// At most one owed restore exists at a time: every paste settles it before staging.
#[cfg(windows)]
static PENDING_RESTORE: Mutex<Option<PendingRestore>> = Mutex::new(None);

/// How long the background retrier polls before leaving the restore to the next paste.
#[cfg(windows)]
const RESTORE_RETRY_WINDOW: Duration = Duration::from_secs(30);

/// Try to complete an owed restore. `Ok` when nothing is owed any more (restored, or the user
/// copied something new since, which must win). A still-busy clipboard keeps the snapshot and
/// returns a retryable error, so no paste stages over the user's unrestored original.
#[cfg(windows)]
fn settle_pending_restore() -> Result<(), RpcError> {
    let mut slot = PENDING_RESTORE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(pending) = slot.take() else {
        return Ok(());
    };
    let owner = windows::Win32::Foundation::HWND(pending.owner_raw as *mut _);
    match restore_clipboard_if_unchanged(owner, pending.expected_seq, &pending.saved) {
        RestoreOutcome::Done => Ok(()),
        // Keep the snapshot: the user's clipboard is still owed, and a later try may succeed.
        RestoreOutcome::Failed(e, seq_now) => {
            *slot = Some(PendingRestore {
                expected_seq: seq_now,
                ..pending
            });
            Err(RpcError::new(
                ErrorCode::Internal,
                format!("restoring the user's clipboard failed: {}", e.message),
            )
            .retryable(true))
        }
        RestoreOutcome::Busy(e) => {
            *slot = Some(pending);
            Err(RpcError::new(
                ErrorCode::HumanInterrupted,
                format!(
                    "the user's clipboard from an earlier paste is not restored yet ({}); refusing to paste over it",
                    e.message
                ),
            )
            .retryable(true))
        }
    }
}

/// Before the daemon exits: keep trying an owed clipboard restore until `deadline`, so the
/// user's clipboard is not lost with the in-memory snapshot.
pub fn settle_clipboard_before_exit(deadline: Instant) -> Result<(), RpcError> {
    #[cfg(windows)]
    loop {
        match settle_pending_restore() {
            Ok(()) => return Ok(()),
            Err(e) if Instant::now() >= deadline => {
                return Err(RpcError::new(
                    ErrorCode::Timeout,
                    format!("the user's clipboard is not restored yet: {}", e.message),
                )
                .retryable(true)
                .hint("retry the shutdown once the clipboard is free"));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Ok(())
    }
}

/// Record an owed restore and start a retrier that settles it once the clipboard is free.
/// The snapshot stays in [`PENDING_RESTORE`] after the retry window, so the next paste still
/// restores it; it is only dropped once restored or superseded by a newer user copy.
#[cfg(windows)]
fn park_pending_restore(
    owner: windows::Win32::Foundation::HWND,
    expected_seq: u32,
    saved: ClipboardSnapshot,
) {
    *PENDING_RESTORE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(PendingRestore {
        owner_raw: owner.0 as usize,
        expected_seq,
        saved,
    });
    let spawned = std::thread::Builder::new()
        .name("cu-clipboard-restore".into())
        .spawn(|| {
            let give_up = Instant::now() + RESTORE_RETRY_WINDOW;
            while Instant::now() < give_up {
                std::thread::sleep(Duration::from_millis(250));
                if settle_pending_restore().is_ok() {
                    return;
                }
            }
            eprintln!(
                "winhand: clipboard still busy after {}s; the next paste will restore it first",
                RESTORE_RETRY_WINDOW.as_secs()
            );
        });
    if let Err(e) = spawned {
        eprintln!("winhand: could not start clipboard restore retrier: {e}");
    }
}

/// Copy every clipboard format out of the open clipboard. Fails (changing nothing) if any
/// format is a non-`HGLOBAL` handle, cannot be read or locked, or the total exceeds 4 MiB.
#[cfg(windows)]
fn snapshot_open_clipboard() -> Result<ClipboardSnapshot, RpcError> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::*;
    use windows::Win32::System::Memory::*;
    use windows::Win32::System::Ole::{
        CF_BITMAP, CF_DSPBITMAP, CF_DSPENHMETAFILE, CF_DSPMETAFILEPICT, CF_ENHMETAFILE,
        CF_METAFILEPICT, CF_PALETTE,
    };

    const MAX_TOTAL_SNAPSHOT: usize = 4 * 1024 * 1024;
    const CF_HDROP_ID: u32 = 15;
    let refuse = |why: String| {
        RpcError::new(
            ErrorCode::HumanInterrupted,
            format!("refusing clipboard paste: {why}; use type_text instead"),
        )
    };

    let mut saved = Vec::new();
    let mut total_bytes = 0usize;
    let mut fmt = 0u32;
    loop {
        fmt = unsafe { EnumClipboardFormats(fmt) };
        if fmt == 0 {
            break;
        }
        if fmt == u32::from(CF_BITMAP.0)
            || fmt == u32::from(CF_PALETTE.0)
            || fmt == u32::from(CF_METAFILEPICT.0)
            || fmt == u32::from(CF_ENHMETAFILE.0)
            || fmt == u32::from(CF_DSPBITMAP.0)
            || fmt == u32::from(CF_DSPMETAFILEPICT.0)
            || fmt == u32::from(CF_DSPENHMETAFILE.0)
            || fmt == CF_HDROP_ID
        {
            return Err(refuse(format!(
                "user clipboard contains non-text handle format {fmt}"
            )));
        }
        let handle = unsafe { GetClipboardData(fmt) }
            .map_err(|e| refuse(format!("clipboard format {fmt} could not be read ({e})")))?;
        let hg = HGLOBAL(handle.0);
        let size = unsafe { GlobalSize(hg) };
        if size == 0 {
            return Err(refuse(format!(
                "clipboard format {fmt} has no readable data"
            )));
        }
        if total_bytes.saturating_add(size) > MAX_TOTAL_SNAPSHOT {
            return Err(refuse("user clipboard exceeds the 4 MiB safety cap".into()));
        }
        let ptr = unsafe { GlobalLock(hg) };
        if ptr.is_null() {
            return Err(refuse(format!(
                "clipboard format {fmt} could not be locked"
            )));
        }
        // Strictly bounded by GlobalSize(hg): zero out-of-bounds reads.
        let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) }.to_vec();
        let _ = unsafe { GlobalUnlock(hg) };
        total_bytes += bytes.len();
        saved.push((fmt, bytes));
    }
    Ok(saved)
}

/// Write `formats` into the already-open, already-emptied clipboard. Reports every format
/// that could not be written.
#[cfg(windows)]
fn write_formats_open(formats: &[(u32, Vec<u8>)]) -> Result<(), RpcError> {
    let mut failed = Vec::new();
    for (fmt, bytes) in formats {
        if set_global_format(*fmt, bytes).is_err() {
            failed.push(fmt.to_string());
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(RpcError::new(
            ErrorCode::Internal,
            format!("could not restore clipboard formats {}", failed.join(",")),
        ))
    }
}

/// Allocate an `HGLOBAL` holding `bytes` and hand it to the open clipboard.
#[cfg(windows)]
fn set_global_format(fmt: u32, bytes: &[u8]) -> Result<(), RpcError> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::SetClipboardData;
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) }
        .map_err(|e| RpcError::new(ErrorCode::Internal, format!("GlobalAlloc failed: {e}")))?;
    let ptr = unsafe { GlobalLock(hmem) };
    if ptr.is_null() {
        let _ = unsafe { GlobalFree(Some(hmem)) };
        return Err(RpcError::new(ErrorCode::Internal, "GlobalLock failed"));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
        let _ = GlobalUnlock(hmem);
    }
    // On success the clipboard owns `hmem`; on failure it is still ours to free.
    if unsafe { SetClipboardData(fmt, Some(HANDLE(hmem.0))) }.is_err() {
        let _ = unsafe { GlobalFree(Some(hmem)) };
        return Err(RpcError::new(
            ErrorCode::Internal,
            format!("SetClipboardData({fmt}) failed"),
        ));
    }
    Ok(())
}

/// Write `text` as `CF_UNICODETEXT` plus the formats that keep it out of Win+V clipboard
/// history and cloud sync, into the already-open, already-emptied clipboard.
#[cfg(windows)]
fn write_excluded_unicode_open(text: &str) -> Result<(), RpcError> {
    use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    use windows::core::w;

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes: Vec<u8> = wide.iter().flat_map(|u| u.to_le_bytes()).collect();
    set_global_format(u32::from(CF_UNICODETEXT.0), &bytes)?;

    for fmt_name in [
        w!("ExcludeClipboardContentFromMonitorProcessing"),
        w!("CanIncludeInClipboardHistory"),
        w!("CanUploadToCloudClipboard"),
    ] {
        let fmt_id = unsafe { RegisterClipboardFormatW(fmt_name) };
        if fmt_id == 0 {
            return Err(RpcError::new(
                ErrorCode::Internal,
                "RegisterClipboardFormatW failed for a clipboard-history exclusion format",
            ));
        }
        set_global_format(fmt_id, &0u32.to_le_bytes())?;
    }
    Ok(())
}

#[cfg(windows)]
fn mouse_input(
    dx: i32,
    dy: i32,
    mouse_data: u32,
    flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
) -> windows::Win32::UI::Input::KeyboardAndMouse::INPUT {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: OWN_INPUT_TAG as usize,
            },
        },
    }
}

#[cfg(windows)]
fn vk_input(
    vk: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY,
    flags: windows::Win32::UI::Input::KeyboardAndMouse::KEYBD_EVENT_FLAGS,
) -> windows::Win32::UI::Input::KeyboardAndMouse::INPUT {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: OWN_INPUT_TAG as usize,
            },
        },
    }
}

#[cfg(windows)]
fn send_inputs(
    inputs: &[windows::Win32::UI::Input::KeyboardAndMouse::INPUT],
) -> Result<(), RpcError> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{INPUT, SendInput};
    if inputs.is_empty() {
        return Ok(());
    }
    let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) } as usize;
    if sent != inputs.len() {
        return Err(RpcError::new(
            ErrorCode::UipiBlocked,
            format!(
                "SendInput delivered {sent}/{} events (blocked by UIPI or desktop lock)",
                inputs.len()
            ),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn parse_vk(
    key: &str,
) -> Result<windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY, RpcError> {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    let upper = key.trim().to_ascii_uppercase();
    let vk = match upper.as_str() {
        "CTRL" | "CONTROL" => VK_CONTROL,
        "ALT" | "MENU" => VK_MENU,
        "SHIFT" => VK_SHIFT,
        "WIN" | "LWIN" | "SUPER" | "META" => VK_LWIN,
        "RETURN" | "ENTER" => VK_RETURN,
        "TAB" => VK_TAB,
        "ESC" | "ESCAPE" => VK_ESCAPE,
        "SPACE" => VK_SPACE,
        "BACKSPACE" | "BACK" => VK_BACK,
        "DELETE" | "DEL" => VK_DELETE,
        "UP" => VK_UP,
        "DOWN" => VK_DOWN,
        "LEFT" => VK_LEFT,
        "RIGHT" => VK_RIGHT,
        "HOME" => VK_HOME,
        "END" => VK_END,
        "PAGEUP" | "PGUP" => VK_PRIOR,
        "PAGEDOWN" | "PGDN" => VK_NEXT,
        "F1" => VK_F1,
        "F2" => VK_F2,
        "F3" => VK_F3,
        "F4" => VK_F4,
        "F5" => VK_F5,
        "F6" => VK_F6,
        "F7" => VK_F7,
        "F8" => VK_F8,
        "F9" => VK_F9,
        "F10" => VK_F10,
        "F11" => VK_F11,
        "F12" => VK_F12,
        s if s.len() == 1 => {
            let b = s.as_bytes()[0];
            if b.is_ascii_alphanumeric() {
                VIRTUAL_KEY(u16::from(b))
            } else {
                return Err(RpcError::new(
                    ErrorCode::InvalidRequest,
                    format!("unsupported hotkey token: {key}"),
                ));
            }
        }
        _ => {
            return Err(RpcError::new(
                ErrorCode::InvalidRequest,
                format!("unsupported hotkey token: {key}"),
            ));
        }
    };
    Ok(vk)
}

#[cfg(windows)]
fn get_last_input_idle_ms() -> Option<u64> {
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    if unsafe { GetLastInputInfo(&mut info).as_bool() } {
        let now = unsafe { GetTickCount() };
        Some(u64::from(now.wrapping_sub(info.dwTime)))
    } else {
        None
    }
}

#[cfg(windows)]
static GLOBAL_MONITOR: std::sync::OnceLock<Arc<CoexistenceMonitor>> = std::sync::OnceLock::new();

/// Tag in `dwExtraInfo` of every event this daemon injects; raw input carrying it (in
/// `RAWMOUSE::ulExtraInformation` / `RAWKEYBOARD::ExtraInformation`) is the daemon's own.
const OWN_INPUT_TAG: u32 = 0x4643_5731;

/// Whether a raw event's extra information marks it as this daemon's own injected input.
#[must_use]
pub fn is_own_input(extra_information: u32) -> bool {
    extra_information == OWN_INPUT_TAG
}

/// Whether a `WM_INPUT` event is the human's: everything except input positively tagged as
/// this daemon's own (an unreadable event counts, so a failure never hides the human).
#[cfg(windows)]
fn raw_input_is_human(lparam: windows::Win32::Foundation::LPARAM) -> bool {
    use windows::Win32::UI::Input::{
        GetRawInputData, HRAWINPUT, RAWINPUT, RAWINPUTHEADER, RID_INPUT, RIM_TYPEKEYBOARD,
        RIM_TYPEMOUSE,
    };
    let mut raw = RAWINPUT::default();
    let mut size = std::mem::size_of::<RAWINPUT>() as u32;
    let read = unsafe {
        GetRawInputData(
            HRAWINPUT(lparam.0 as *mut _),
            RID_INPUT,
            Some((&mut raw as *mut RAWINPUT).cast()),
            &mut size,
            std::mem::size_of::<RAWINPUTHEADER>() as u32,
        )
    };
    if read == u32::MAX {
        return true;
    }
    let extra = match raw.header.dwType {
        t if t == RIM_TYPEMOUSE.0 => unsafe { raw.data.mouse.ulExtraInformation },
        t if t == RIM_TYPEKEYBOARD.0 => unsafe { raw.data.keyboard.ExtraInformation },
        _ => return true,
    };
    !is_own_input(extra)
}

#[cfg(windows)]
fn run_windows_message_loop(monitor: Arc<CoexistenceMonitor>) {
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
    use windows::Win32::UI::Input::{RAWINPUTDEVICE, RIDEV_INPUTSINK, RegisterRawInputDevices};
    use windows::Win32::UI::WindowsAndMessaging::*;
    use windows::core::w;

    let _ = GLOBAL_MONITOR.set(Arc::clone(&monitor));

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_INPUT {
            if let Some(m) = GLOBAL_MONITOR.get()
                && raw_input_is_human(lparam)
            {
                m.note_human_input();
            }
            return LRESULT(0);
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    unsafe extern "system" fn win_event_proc(
        _hook: HWINEVENTHOOK,
        _event: u32,
        hwnd: HWND,
        _id_object: i32,
        _id_child: i32,
        _id_event_thread: u32,
        _dwms_event_time: u32,
    ) {
        if let Some(m) = GLOBAL_MONITOR.get() {
            let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
            m.note_win_event(hwnd.0 as usize as u64);
            if root != hwnd && !root.0.is_null() {
                m.note_win_event(root.0 as usize as u64);
            }
        }
    }

    let class_name = w!("WinhandCoexistWindow");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wnd_proc),
        lpszClassName: class_name,
        ..Default::default()
    };
    unsafe { RegisterClassW(&wc) };

    if let Ok(hwnd) = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            w!("winhand-coexist"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            None,
            None,
        )
    } {
        monitor.owner_hwnd.store(hwnd.0 as usize, Ordering::Release);
        let devices = [
            RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x02,
                dwFlags: RIDEV_INPUTSINK,
                hwndTarget: hwnd,
            },
            RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x06,
                dwFlags: RIDEV_INPUTSINK,
                hwndTarget: hwnd,
            },
        ];
        if unsafe {
            RegisterRawInputDevices(&devices, std::mem::size_of::<RAWINPUTDEVICE>() as u32)
        }
        .is_ok()
        {
            monitor.raw_input_active.store(true, Ordering::Release);
        }
    }

    let flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
    let hook_fg = unsafe {
        SetWinEventHook(
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_FOREGROUND,
            None,
            Some(win_event_proc),
            0,
            0,
            flags,
        )
    };
    let hook_obj = unsafe {
        SetWinEventHook(
            EVENT_OBJECT_LOCATIONCHANGE,
            EVENT_OBJECT_VALUECHANGE,
            None,
            Some(win_event_proc),
            0,
            0,
            flags,
        )
    };

    let mut msg = MSG::default();
    while monitor.running.load(Ordering::Acquire) {
        let got = unsafe { GetMessageW(&mut msg, None, 0, 0) };
        if got.0 <= 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if !hook_fg.is_invalid() {
        let _ = unsafe { UnhookWinEvent(hook_fg) };
    }
    if !hook_obj.is_invalid() {
        let _ = unsafe { UnhookWinEvent(hook_obj) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_post_close_sequence_can_become_the_paste_baseline() {
        use std::cell::Cell;
        struct PublishingSession<'a>(&'a Cell<u32>);
        impl Drop for PublishingSession<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 3);
            }
        }
        let seq = Cell::new(54);
        let publish = |owned| published_sequence(PublishingSession(&seq), || seq.get(), || owned);
        assert_eq!(publish(true).unwrap(), 57);
        assert_eq!(publish(false).unwrap_err().code, ErrorCode::ClipboardChanged);
    }

    #[test]
    fn a_copy_during_focus_verification_blocks_paste_and_submit() {
        for pasted in [false, true] {
            let sequence = std::cell::Cell::new(41);
            let err = send_staged_key(
                41,
                pasted,
                || { sequence.set(42); Ok(()) },
                || sequence.get(),
                || panic!("must not send Ctrl+V or Enter after a competing copy"),
            ).unwrap_err();
            assert_eq!(err.code, ErrorCode::ClipboardChanged);
            assert_eq!(err.retryable, Some(false));
            assert_eq!(err.message.contains("Enter"), pasted);
        }
    }

    #[test]
    fn only_a_verified_nonzero_clipboard_sequence_can_send() {
        let sends = std::cell::Cell::new(0);
        for seq in [0, 42] {
            let result = send_staged_key(seq, false, || Ok(()), || seq, || {
                sends.set(sends.get() + 1);
                Ok(())
            });
            assert_eq!(result.is_ok(), seq != 0);
        }
        assert_eq!(sends.get(), 1);
    }

    #[test]
    fn paste_fails_closed_when_focus_moves_or_cannot_be_checked() {
        let focus = std::cell::Cell::new(true);
        let check = || Ok(focus.get());
        require_paste_focus(&check, false).unwrap();
        focus.set(false);
        let before = require_paste_focus(&check, false).unwrap_err();
        assert_eq!(before.code, ErrorCode::FocusNotVerified);
        assert!(before.message.contains("nothing was pasted"));
        let after = require_paste_focus(&check, true).unwrap_err();
        assert!(after.message.contains("Enter was not sent"));
        assert_eq!(after.retryable, Some(false));
        let stale = || Err(RpcError::new(ErrorCode::StaleToken, "control disappeared"));
        let err = require_paste_focus(&stale, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::FocusNotVerified);
        assert_eq!(err.retryable, Some(false));
    }

    #[test]
    fn only_tagged_input_is_the_daemons_own() {
        assert!(is_own_input(OWN_INPUT_TAG));
        assert!(!is_own_input(0));
        assert!(!is_own_input(OWN_INPUT_TAG ^ 1));
    }

    #[test]
    fn pauses_when_recent_human_input_observed() {
        let m = CoexistenceMonitor::default();
        assert!(m.ensure_human_idle(1_500).is_ok());
        m.note_human_input();
        let err = m.ensure_human_idle(1_500).unwrap_err();
        assert_eq!(err.code, ErrorCode::HumanInterrupted);
        assert!(m.ensure_human_idle(0).is_ok());
    }

    #[test]
    fn wait_for_hwnd_events_filters_by_requested_window() {
        let m = Arc::new(CoexistenceMonitor::default());
        let start = m.event_seq_for(0x1234);
        let m2 = Arc::clone(&m);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            m2.note_win_event(0x9999); // unrelated window must NOT wake 0x1234
            std::thread::sleep(Duration::from_millis(15));
            m2.note_win_event(0x1234);
        });
        let (seen, reason) = m.wait_for_hwnd_events(0x1234, start, 25, 500, true);
        assert_eq!(seen, 1);
        assert_eq!(reason, "event_settled");
    }
}
