//! Native Windows 10/11 computer-use engine built on raw `windows = "0.62.2"` bindings:
//! PMv2 DPI + monitor/window inventory, MTA `CUIAutomation8` + `IUIAutomationCacheRequest`,
//! free-threaded WGC capture with fallback ladder, Raw Input + WinEvent coexistence thread,
//! Win+V-excluded clipboard paste, and SDDL impersonating Named Pipes.

pub mod capture;
pub mod dpi;
pub mod encode;
pub mod input;
pub mod install;
pub mod ipc;
pub mod process;
pub mod uia;
