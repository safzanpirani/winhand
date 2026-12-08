//! Per-Monitor-V2 DPI awareness, session ID lookup, fast COM-free multi-monitor inventory
//! (`EnumDisplayMonitors` + `GetDpiForMonitor`), and top-level window enumeration with
//! `DWMWA_EXTENDED_FRAME_BOUNDS` and `IsHungAppWindow`.

use winhand_proto::geometry::{DisplayInfo, VirtualDesktop};
use winhand_proto::protocol::WindowInfo;

/// Enable `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` at process startup.
pub fn init_dpi_awareness() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::UI::HiDpi::{
            AreDpiAwarenessContextsEqual, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
            GetThreadDpiAwarenessContext, SetProcessDpiAwarenessContext,
        };
        if unsafe {
            SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2).is_ok()
        } {
            return true;
        }
        // Already set via manifest or earlier call: verify PMv2 is actually active.
        let cur = unsafe { GetThreadDpiAwarenessContext() };
        unsafe {
            AreDpiAwarenessContextsEqual(cur, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2).as_bool()
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}
/// Return the current Windows Terminal Services session ID (`0` = non-interactive service/SSH).
#[must_use]
pub fn current_session_id() -> u32 {
    #[cfg(windows)]
    {
        use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
        let mut session_id = 0u32;
        // SAFETY: Output pointer is valid stack memory.
        let ok = unsafe { ProcessIdToSessionId(std::process::id(), &mut session_id).is_ok() };
        if ok { session_id } else { 0 }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Query the physical Windows virtual desktop bounding rect (`SM_*VIRTUALSCREEN`).
pub fn virtual_desktop() -> Result<VirtualDesktop, String> {
    #[cfg(windows)]
    {
        use windows::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
            SM_YVIRTUALSCREEN,
        };
        // SAFETY: `GetSystemMetrics` is a pure read-only Win32 query.
        let (left, top, width, height) = unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        };
        Ok(VirtualDesktop::new(left, top, width, height))
    }
    #[cfg(not(windows))]
    {
        Err("virtual_desktop is only supported on Windows".into())
    }
}

/// Enumerate all active physical displays with DPI, scale, work area, and orientation.
pub fn enumerate_displays() -> Result<(VirtualDesktop, Vec<DisplayInfo>), String> {
    #[cfg(windows)]
    {
        use winhand_proto::geometry::Rect;
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::{LPARAM, RECT};
        use windows::Win32::Graphics::Gdi::{
            DEVMODEW, ENUM_CURRENT_SETTINGS, EnumDisplayMonitors, EnumDisplaySettingsW,
            GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW,
        };
        use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
        use windows::core::{BOOL, PCWSTR};

        const MONITORINFOF_PRIMARY: u32 = 1;

        unsafe extern "system" fn callback(
            hmon: HMONITOR,
            _hdc: HDC,
            _rect: *mut RECT,
            data: LPARAM,
        ) -> BOOL {
            let out = unsafe { &mut *(data.0 as *mut Vec<DisplayInfo>) };
            let mut info = MONITORINFOEXW::default();
            info.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
            if unsafe { GetMonitorInfoW(hmon, (&mut info.monitorInfo) as *mut _).as_bool() } {
                let nul = info
                    .szDevice
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(info.szDevice.len());
                let device_name = OsString::from_wide(&info.szDevice[..nul])
                    .to_string_lossy()
                    .into_owned();

                let mut dpi_x = 96u32;
                let mut dpi_y = 96u32;
                let _ =
                    unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };

                let mut dm = DEVMODEW {
                    dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                    ..Default::default()
                };
                let mut orientation_deg = 0u16;
                if unsafe {
                    EnumDisplaySettingsW(
                        PCWSTR(info.szDevice.as_ptr()),
                        ENUM_CURRENT_SETTINGS,
                        &mut dm,
                    )
                    .as_bool()
                } {
                    let orient = unsafe { dm.Anonymous1.Anonymous2.dmDisplayOrientation.0 };
                    orientation_deg = match orient {
                        1 => 90,
                        2 => 180,
                        3 => 270,
                        _ => 0,
                    };
                }

                let rc = info.monitorInfo.rcMonitor;
                let work = info.monitorInfo.rcWork;
                let index = out.len() as u32;
                out.push(DisplayInfo {
                    index,
                    device_name,
                    is_primary: (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
                    bounds: Rect::from_ltrb(rc.left, rc.top, rc.right, rc.bottom),
                    work_area: Rect::from_ltrb(work.left, work.top, work.right, work.bottom),
                    dpi_x,
                    dpi_y,
                    scale: dpi_x as f32 / 96.0,
                    orientation_deg,
                });
            }
            BOOL(1)
        }

        let vd = virtual_desktop()?;
        let mut displays: Vec<DisplayInfo> = Vec::new();
        // SAFETY: `displays` outlives the synchronous `EnumDisplayMonitors` call.
        let ok = unsafe {
            EnumDisplayMonitors(
                None,
                None,
                Some(callback),
                LPARAM((&mut displays as *mut Vec<DisplayInfo>) as isize),
            )
            .as_bool()
        };
        if !ok {
            return Err("EnumDisplayMonitors failed".into());
        }
        Ok((vd, displays))
    }

    #[cfg(not(windows))]
    {
        Err("enumerate_displays is only supported on Windows".into())
    }
}

/// Image file name (e.g. `ThrottleStop.exe`) of `pid`, or empty when it cannot be read.
#[cfg(windows)]
fn process_basename(pid: u32) -> String {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;

    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return String::new();
    };
    let mut buf = vec![0u16; 512];
    let mut size = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
    };
    let _ = unsafe { CloseHandle(handle) };
    if !ok || size == 0 {
        return String::new();
    }
    let full = OsString::from_wide(&buf[..size as usize])
        .to_string_lossy()
        .into_owned();
    full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string()
}

/// Owning process id and image name of `hwnd`, or `None` when it is not a live window.
#[must_use]
pub fn window_process(hwnd: u64) -> Option<(u32, String)> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, IsWindow};
        let win = HWND(hwnd as usize as *mut _);
        if !unsafe { IsWindow(Some(win)) }.as_bool() {
            return None;
        }
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(win, Some(&mut pid)) };
        (pid != 0).then(|| (pid, process_basename(pid)))
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        None
    }
}

/// Visible bounds of `hwnd` (`DWMWA_EXTENDED_FRAME_BOUNDS`, physical pixels): the origin of
/// its captures and of window-local point targets.
#[must_use]
pub fn window_visible_rect(hwnd: u64) -> Option<winhand_proto::geometry::Rect> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{HWND, RECT};
        use windows::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
        let mut rc = RECT::default();
        unsafe {
            DwmGetWindowAttribute(
                HWND(hwnd as usize as *mut _),
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&mut rc as *mut RECT).cast(),
                std::mem::size_of::<RECT>() as u32,
            )
        }
        .ok()?;
        Some(winhand_proto::geometry::Rect::from_ltrb(
            rc.left, rc.top, rc.right, rc.bottom,
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        None
    }
}

/// Restore `hwnd` (from minimized or maximized) and move it so its visible frame covers
/// `target` (virtual-desktop physical pixels). Returns the visible frame afterwards.
pub fn place_window(
    hwnd: u64,
    target: winhand_proto::geometry::Rect,
) -> Result<winhand_proto::geometry::Rect, winhand_proto::protocol::RpcError> {
    use winhand_proto::protocol::{ErrorCode, RpcError};
    if target.width <= 0 || target.height <= 0 {
        return Err(RpcError::new(
            ErrorCode::InvalidRequest,
            "place needs a positive width and height",
        ));
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{HWND, RECT};
        use windows::Win32::UI::WindowsAndMessaging::{
            GetWindowRect, IsIconic, IsZoomed, SW_RESTORE, SWP_NOACTIVATE, SWP_NOZORDER,
            SetWindowPos, ShowWindow,
        };
        let win = HWND(hwnd as usize as *mut _);
        if unsafe { IsIconic(win) }.as_bool() || unsafe { IsZoomed(win) }.as_bool() {
            let _ = unsafe { ShowWindow(win, SW_RESTORE) };
        }
        let unreadable = || {
            RpcError::new(
                ErrorCode::NotFound,
                format!("could not read the bounds of window 0x{hwnd:x}"),
            )
        };
        // SetWindowPos takes the window rect, which includes invisible resize borders; a move
        // onto a monitor with another DPI can rescale the window, so correct once more.
        for _ in 0..2 {
            let mut raw = RECT::default();
            unsafe { GetWindowRect(win, &mut raw) }.map_err(|_| unreadable())?;
            let vis = window_visible_rect(hwnd).ok_or_else(unreadable)?;
            if vis == target {
                break;
            }
            let (left, top) = (vis.x - raw.left, vis.y - raw.top);
            let (right, bottom) = (
                raw.right - (vis.x + vis.width),
                raw.bottom - (vis.y + vis.height),
            );
            unsafe {
                SetWindowPos(
                    win,
                    None,
                    target.x - left,
                    target.y - top,
                    target.width + left + right,
                    target.height + top + bottom,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                )
            }
            .map_err(|e| RpcError::new(ErrorCode::Internal, format!("SetWindowPos failed: {e}")))?;
        }
        window_visible_rect(hwnd).ok_or_else(unreadable)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        Err(RpcError::new(
            ErrorCode::Unsupported,
            "placing a window requires Windows",
        ))
    }
}

/// Enumerate visible top-level windows with visible DWM bounds, hung-window state, and toolkit routing.
pub fn enumerate_windows(include_minimized: bool) -> Result<Vec<WindowInfo>, String> {
    #[cfg(windows)]
    {
        use winhand_proto::bad_uia::classify_window;
        use winhand_proto::geometry::Rect;
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::{HWND, LPARAM, RECT};
        use windows::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GWL_EXSTYLE, GetClassNameW, GetForegroundWindow, GetWindowLongW,
            GetWindowRect, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
            IsHungAppWindow, IsIconic, IsWindowVisible,
        };
        use windows::core::BOOL;

        struct State {
            include_minimized: bool,
            foreground: HWND,
            out: Vec<WindowInfo>,
        }

        unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let state = unsafe { &mut *(lparam.0 as *mut State) };
            if !unsafe { IsWindowVisible(hwnd).as_bool() } {
                return BOOL(1);
            }
            let is_minimized = unsafe { IsIconic(hwnd).as_bool() };
            if is_minimized && !state.include_minimized {
                return BOOL(1);
            }
            let title_len = unsafe { GetWindowTextLengthW(hwnd) };
            if title_len <= 0 {
                return BOOL(1);
            }
            let mut title_buf = vec![0u16; (title_len as usize) + 1];
            let read_len = unsafe { GetWindowTextW(hwnd, &mut title_buf) } as usize;
            let title = OsString::from_wide(&title_buf[..read_len])
                .to_string_lossy()
                .into_owned();

            let mut class_buf = [0u16; 256];
            let class_len = unsafe { GetClassNameW(hwnd, &mut class_buf) } as usize;
            let class_name = OsString::from_wide(&class_buf[..class_len])
                .to_string_lossy()
                .into_owned();

            let mut raw_rc = RECT::default();
            let _ = unsafe { GetWindowRect(hwnd, &mut raw_rc) };
            let rect = Rect::from_ltrb(raw_rc.left, raw_rc.top, raw_rc.right, raw_rc.bottom);

            let mut vis_rc = raw_rc;
            let _ = unsafe {
                DwmGetWindowAttribute(
                    hwnd,
                    DWMWA_EXTENDED_FRAME_BOUNDS,
                    (&mut vis_rc as *mut RECT).cast(),
                    std::mem::size_of::<RECT>() as u32,
                )
            };
            let visible_rect =
                Rect::from_ltrb(vis_rc.left, vis_rc.top, vis_rc.right, vis_rc.bottom);

            let mut pid = 0u32;
            unsafe {
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
            }
            let process_name = process_basename(pid);
            let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
            let is_hung = unsafe { IsHungAppWindow(hwnd).as_bool() };
            let (strategy, toolkit) = classify_window(&class_name, None, &process_name, ex_style);

            state.out.push(WindowInfo {
                hwnd: hwnd.0 as usize as u64,
                pid,
                process_name,
                class_name,
                title,
                rect,
                visible_rect,
                is_minimized,
                is_foreground: hwnd == state.foreground,
                is_hung,
                strategy,
                toolkit,
            });
            BOOL(1)
        }

        let mut state = State {
            include_minimized,
            foreground: unsafe { GetForegroundWindow() },
            out: Vec::new(),
        };
        let ok = unsafe {
            EnumWindows(Some(callback), LPARAM((&mut state as *mut State) as isize)).is_ok()
        };
        if !ok {
            return Err("EnumWindows failed".into());
        }
        Ok(state.out)
    }

    #[cfg(not(windows))]
    {
        let _ = include_minimized;
        Err("enumerate_windows is only supported on Windows".into())
    }
}

/// Check if a specific window handle is currently hung (`IsHungAppWindow`).
#[must_use]
pub fn is_window_hung(hwnd: u64) -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::IsHungAppWindow;
        unsafe { IsHungAppWindow(HWND(hwnd as usize as *mut _)).as_bool() }
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        false
    }
}
