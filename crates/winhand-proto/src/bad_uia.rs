//! Windows UIA class routing and toolkit detection.
//!
//! Avoids known provider hangs (LibreOffice `SAL`, Wails layered toolwindows, MMC
//! `SysListView32` inside `AfxWnd42u`) and identifies UWP `ApplicationFrameHost` /
//! Chromium `Document` boundaries cleanly before touching UIA COM.

use serde::{Deserialize, Serialize};

/// How the UIA worker should acquire and traverse a target window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessibilityStrategy {
    /// Standard native UIA via `ElementFromHandle` + `BuildUpdatedCache`.
    NativeUia,
    /// Known-good modern UIA host (WinUI 3, Windows Terminal, RAIL).
    NativeUiaPreferred,
    /// UWP container (`ApplicationFrameHost.exe`); walk child `CoreWindow` by PID.
    UwpCoreWindowByPid,
    /// Chromium/Electron/WebView2: stop native UIA chrome walk at `Document` unless explicitly requested.
    ChromiumDocumentBoundary,
    /// Known broken/hanging UIA provider; route to MSAA / `LegacyIAccessible` fallback.
    MsaaFallback,
}

/// High-level toolkit hint exposed in `windows` inventory so callers know when CDP or MSAA applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowToolkit {
    Chromium,
    Electron,
    WinUi3,
    Uwp,
    Wpf,
    Firefox,
    LibreOffice,
    Mmc,
    Win32,
}

/// Window classes whose UIA bridges are known to be incomplete or to hang.
const BAD_UIA_CLASSES: &[&str] = &[
    "Microsoft.IME.CandidateWindow.View",
    "SysTreeView32",
    "WuDuiListView",
    "ComboBox",
    "msctls_progress32",
    "msctls_trackbar32",
    "Edit",
    "CommonPlacesWrapperWndClass",
    "SysMonthCal32",
    "SUPERGRID",
    "RichEdit",
    "RichEdit20A",
    "RichEdit20W",
    "RICHEDIT50W",
    "Button",
    "FoxitDocWnd",
    "MozillaWindowClass",
    "MozillaDropShadowWindowClass",
    "MozillaDialogClass",
    "MozillaContentWindowClass",
];

/// Window classes known to be native, well-behaved UIA hosts.
const GOOD_UIA_CLASSES: &[&str] = &[
    "RAIL_WINDOW",
    "Microsoft.UI.Content.DesktopChildSiteBridge",
    "CASCADIA_HOSTING_WINDOW_CLASS",
];

/// Classify a window's accessibility routing strategy from its Win32 class name,
/// parent class name, process name, and extended style flags (`WS_EX_LAYERED`, `WS_EX_NOACTIVATE`, `WS_EX_TOOLWINDOW`).
#[must_use]
pub fn classify_window(
    class_name: &str,
    parent_class: Option<&str>,
    process_name: &str,
    ex_style: u32,
) -> (AccessibilityStrategy, WindowToolkit) {
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_LAYERED: u32 = 0x0008_0000;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

    let proc_lower = process_name.to_ascii_lowercase();

    // UWP ApplicationFrameHost outer frame -> resolve inner CoreWindow by PID.
    if class_name == "ApplicationFrameWindow" || proc_lower == "applicationframehost.exe" {
        return (
            AccessibilityStrategy::UwpCoreWindowByPid,
            WindowToolkit::Uwp,
        );
    }

    // Known good native UIA hosts.
    if GOOD_UIA_CLASSES.contains(&class_name) {
        let toolkit = if class_name == "Microsoft.UI.Content.DesktopChildSiteBridge" {
            WindowToolkit::WinUi3
        } else {
            WindowToolkit::Win32
        };
        return (AccessibilityStrategy::NativeUiaPreferred, toolkit);
    }

    // LibreOffice SAL windows hang `ElementFromHandleBuildCache`.
    if class_name.starts_with("SALFRAME")
        || class_name.starts_with("SALSUBFRAME")
        || class_name == "SALTMPSUBFRAME"
        || proc_lower.starts_with("soffice")
    {
        return (
            AccessibilityStrategy::MsaaFallback,
            WindowToolkit::LibreOffice,
        );
    }

    // MMC (`services.msc`) SysListView32 inside AfxWnd42u.
    if proc_lower == "mmc.exe"
        || (class_name == "SysListView32" && parent_class.is_some_and(|p| p.starts_with("AfxWnd")))
    {
        return (AccessibilityStrategy::MsaaFallback, WindowToolkit::Mmc);
    }

    // Layered + no-activate + toolwindow overlay (crashes Wails apps).
    let is_wails_style_overlay = (ex_style & WS_EX_LAYERED) != 0
        && (ex_style & WS_EX_NOACTIVATE) != 0
        && (ex_style & WS_EX_TOOLWINDOW) != 0;
    if is_wails_style_overlay {
        return (AccessibilityStrategy::MsaaFallback, WindowToolkit::Win32);
    }

    // Firefox / Gecko windows.
    if class_name.starts_with("Mozilla") || proc_lower == "firefox.exe" {
        return (AccessibilityStrategy::MsaaFallback, WindowToolkit::Firefox);
    }

    // Win32 control classes with broken UIA providers.
    if BAD_UIA_CLASSES.contains(&class_name) {
        return (AccessibilityStrategy::MsaaFallback, WindowToolkit::Win32);
    }

    // Chromium / Edge / Electron windows -> stop chrome walks at Document nodes unless asked.
    if class_name.starts_with("Chrome_WidgetWin") || class_name == "Chrome_RenderWidgetHostHWND" {
        let toolkit = if matches!(
            proc_lower.as_str(),
            "chrome.exe"
                | "msedge.exe"
                | "brave.exe"
                | "vivaldi.exe"
                | "opera.exe"
                | "chromium.exe"
        ) {
            WindowToolkit::Chromium
        } else {
            WindowToolkit::Electron
        };
        return (AccessibilityStrategy::ChromiumDocumentBoundary, toolkit);
    }

    if class_name.starts_with("HwndWrapper[") {
        return (AccessibilityStrategy::NativeUia, WindowToolkit::Wpf);
    }

    if class_name == "WinUIDesktopWin32WindowClass" {
        return (
            AccessibilityStrategy::NativeUiaPreferred,
            WindowToolkit::WinUi3,
        );
    }

    (AccessibilityStrategy::NativeUia, WindowToolkit::Win32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_libreoffice_and_mmc_to_msaa() {
        assert_eq!(
            classify_window("SALFRAME", None, "soffice.bin", 0),
            (
                AccessibilityStrategy::MsaaFallback,
                WindowToolkit::LibreOffice
            )
        );
        assert_eq!(
            classify_window("SysListView32", Some("AfxWnd42u"), "mmc.exe", 0),
            (AccessibilityStrategy::MsaaFallback, WindowToolkit::Mmc)
        );
    }

    #[test]
    fn routes_uwp_and_chromium_and_electron_cleanly() {
        assert_eq!(
            classify_window(
                "ApplicationFrameWindow",
                None,
                "ApplicationFrameHost.exe",
                0
            ),
            (
                AccessibilityStrategy::UwpCoreWindowByPid,
                WindowToolkit::Uwp
            )
        );
        assert_eq!(
            classify_window("Chrome_WidgetWin_1", None, "chrome.exe", 0),
            (
                AccessibilityStrategy::ChromiumDocumentBoundary,
                WindowToolkit::Chromium
            )
        );
        assert_eq!(
            classify_window("Chrome_WidgetWin_1", None, "Code.exe", 0),
            (
                AccessibilityStrategy::ChromiumDocumentBoundary,
                WindowToolkit::Electron
            )
        );
    }

    #[test]
    fn routes_wails_layered_toolwindow_to_msaa() {
        let ex = 0x0008_0000 | 0x0800_0000 | 0x0000_0080;
        assert_eq!(
            classify_window("WebViewHost", None, "myapp.exe", ex),
            (AccessibilityStrategy::MsaaFallback, WindowToolkit::Win32)
        );
    }

    #[test]
    fn recognizes_good_winui3_and_terminal_classes() {
        assert_eq!(
            classify_window(
                "CASCADIA_HOSTING_WINDOW_CLASS",
                None,
                "WindowsTerminal.exe",
                0
            ),
            (
                AccessibilityStrategy::NativeUiaPreferred,
                WindowToolkit::Win32
            )
        );
        assert_eq!(
            classify_window(
                "Microsoft.UI.Content.DesktopChildSiteBridge",
                None,
                "App.exe",
                0
            ),
            (
                AccessibilityStrategy::NativeUiaPreferred,
                WindowToolkit::WinUi3
            )
        );
    }
}
