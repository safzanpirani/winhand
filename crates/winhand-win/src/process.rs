//! Process integrity levels (UIPI: a lower-integrity daemon cannot read or drive an elevated
//! window) and shell launches for the batch `launch` step.

use winhand_proto::protocol::{ErrorCode, IntegrityLevel, RpcError};

/// Integrity level of this process.
#[must_use]
pub fn own_integrity_level() -> Option<IntegrityLevel> {
    #[cfg(windows)]
    {
        use windows::Win32::System::Threading::GetCurrentProcess;
        token_integrity_of(unsafe { GetCurrentProcess() })
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Integrity level of `pid`. `Err` when the process or its token cannot be opened (an
/// elevated process denies a medium-integrity caller its token).
pub fn process_integrity_level(pid: u32) -> Result<IntegrityLevel, String> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(|e| format!("OpenProcess({pid}): {e}"))?;
        let level = token_integrity_of(process);
        let _ = unsafe { CloseHandle(process) };
        level.ok_or_else(|| format!("integrity level of pid {pid} is unreadable"))
    }
    #[cfg(not(windows))]
    {
        Err(format!("integrity levels need Windows (pid {pid})"))
    }
}

#[cfg(windows)]
fn token_integrity_of(process: windows::Win32::Foundation::HANDLE) -> Option<IntegrityLevel> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
        TOKEN_QUERY, TokenIntegrityLevel,
    };
    use windows::Win32::System::Threading::OpenProcessToken;

    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
    let mut len = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut len) };
    // u64 storage keeps the TOKEN_MANDATORY_LABEL (pointer-aligned) correctly aligned.
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut len,
        )
    };
    let level = read.ok().and_then(|()| {
        let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
        let sid = label.Label.Sid;
        let count = unsafe { *GetSidSubAuthorityCount(sid) };
        (count > 0).then(|| {
            IntegrityLevel::from_rid(unsafe { *GetSidSubAuthority(sid, u32::from(count) - 1) })
        })
    });
    let _ = unsafe { CloseHandle(token) };
    level
}

/// Join `args` into one Windows command line (`CommandLineToArgvW` quoting rules).
#[cfg_attr(not(windows), allow(dead_code))]
fn join_args(args: &[String]) -> String {
    let mut out = String::new();
    for arg in args {
        if !out.is_empty() {
            out.push(' ');
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', backslashes));
                    out.push(ch);
                    backslashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
    }
    out
}

/// Start `path` with `args` through `ShellExecuteExW` (exe, App Paths name, document or
/// URL), without any shell error dialog. Returns the started process id when the shell
/// created a process.
pub fn shell_launch(path: &str, args: &[String]) -> Result<Option<u32>, RpcError> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
        };
        use windows::Win32::System::Threading::GetProcessId;
        use windows::Win32::UI::Shell::{
            SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        };
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::{HSTRING, PCWSTR, w};

        let file = HSTRING::from(path);
        let params = HSTRING::from(join_args(args));
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC,
            lpVerb: w!("open"),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: if args.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(params.as_ptr())
            },
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        // Shell extensions may need COM; balance only an initialization this call made.
        let com =
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        let launched = unsafe { ShellExecuteExW(&mut info) };
        if com.is_ok() {
            unsafe { CoUninitialize() };
        }
        launched.map_err(|e| {
            RpcError::new(ErrorCode::NotFound, format!("could not start {path:?}: {e}"))
                .hint("pass a full path, a name registered in App Paths (e.g. chrome.exe), a document or a URL")
        })?;
        if info.hProcess.is_invalid() {
            return Ok(None);
        }
        let pid = unsafe { GetProcessId(info.hProcess) };
        let _ = unsafe { CloseHandle(info.hProcess) };
        Ok((pid != 0).then_some(pid))
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        Err(RpcError::new(
            ErrorCode::Unsupported,
            format!("launching {path:?} requires Windows"),
        ))
    }
}

/// A URI can have slashes without `://` (e.g. `file:/C:/notes.txt`). A drive is not a scheme.
#[cfg(any(windows, test))]
fn shell_name(path: &str) -> bool {
    path.split_once(':').is_some_and(|(prefix, _)| {
        prefix.len() != 1 && !prefix.contains(['\\', '/'])
    })
}

/// Whether the shell can find `path`: an existing full path, or a bare name on the search path
/// or in App Paths. URLs and shell names (anything with another `:`) are left to the shell.
#[cfg(windows)]
fn can_start(path: &str) -> bool {
    use windows::Win32::Storage::FileSystem::SearchPathW;
    use windows::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_ANY, RegGetValueW,
    };
    use windows::core::{HSTRING, PCWSTR, w};

    if shell_name(path) {
        return true;
    }
    if path.contains(['\\', '/']) {
        let file = std::path::Path::new(path);
        return path.contains('%') || file.exists()
            || (file.extension().is_none() && file.with_extension("exe").is_file());
    }
    if path.contains(':') {
        return true;
    }
    let found = unsafe {
        SearchPathW(PCWSTR::null(), &HSTRING::from(path), w!(".exe"), None, None)
    };
    let exe = if path.contains('.') { path.to_string() } else { format!("{path}.exe") };
    let key = HSTRING::from(format!(
        r"Software\Microsoft\Windows\CurrentVersion\App Paths\{exe}"
    ));
    found != 0
        || [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE].into_iter().any(|root| {
            unsafe {
                RegGetValueW(root, &key, PCWSTR::null(), RRF_RT_ANY, None, None, None)
            }
            .is_ok()
        })
}

/// Start `path` with `args` through the desktop Explorer's `IShellDispatch2::ShellExecute`, so
/// it runs with the signed-in user's normal (medium-integrity) token even when this process is
/// elevated. Same lookup as [`shell_launch`] (App Paths, documents, URLs); no process id.
/// Refuses unless the process behind the desktop window `FindWindowSW` returns is the
/// interactive shell (`GetShellWindow`'s process), runs at medium integrity and is not elevated.
pub fn shell_launch_as_user(path: &str, args: &[String]) -> Result<(), RpcError> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::System::Com::{
            CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize, IDispatch, IServiceProvider,
        };
        use windows::Win32::System::Variant::VARIANT;
        use windows::Win32::UI::Shell::{
            CSIDL_DESKTOP, IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellView,
            IShellWindows, SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH,
            ShellWindows,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            GetShellWindow, GetWindowThreadProcessId, SW_SHOWNORMAL,
        };
        use windows::core::{BSTR, Interface};

        // Explorer answers a missing program with a modal error box on the person's screen and
        // holds this call until someone closes it.
        if !can_start(path) {
            return Err(RpcError::new(ErrorCode::NotFound, format!("{path:?} was not found"))
                .hint("pass a full path, a name registered in App Paths (e.g. chrome.exe), a document or a URL"));
        }

        let window_pid = |hwnd: HWND| {
            let mut pid = 0u32;
            if !hwnd.is_invalid() {
                unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
            }
            pid
        };
        let com_err = |e: windows::core::Error| {
            RpcError::new(
                ErrorCode::Internal,
                format!("could not start {path:?} through Explorer: {e}"),
            )
            .hint("Explorer must be running in the signed-in session; the daemon does not start apps elevated")
        };

        let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let run = || -> Result<(), RpcError> {
            let windows: IShellWindows =
                unsafe { CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER) }
                    .map_err(com_err)?;
            let desktop = VARIANT::from(CSIDL_DESKTOP as i32);
            let empty = VARIANT::default();
            let mut desktop_hwnd = 0i32;
            let disp = unsafe {
                windows.FindWindowSW(
                    &desktop,
                    &empty,
                    SWC_DESKTOP,
                    &mut desktop_hwnd,
                    SWFO_NEEDDISPATCH,
                )
            }
            .map_err(com_err)?;

            // The launch runs in the process behind this desktop window: it must be the
            // interactive shell, at medium integrity, not elevated.
            let target_pid = window_pid(HWND(desktop_hwnd as isize as *mut _));
            let shell_pid = window_pid(unsafe { GetShellWindow() });
            let refuse = |why: String| {
                RpcError::new(
                    ErrorCode::UipiBlocked,
                    format!("refusing to start {path:?} through Explorer: {why}"),
                )
                .hint("sign in normally (Explorer not elevated) so launched apps run as the user")
            };
            if target_pid == 0 || target_pid != shell_pid {
                return Err(refuse(format!(
                    "the desktop window's process (pid {target_pid}) is not the interactive shell (pid {shell_pid})"
                )));
            }
            match (
                process_integrity_level(target_pid),
                process_is_elevated(target_pid),
            ) {
                (Ok(IntegrityLevel::Medium), Ok(false)) => {}
                (level, elevated) => {
                    return Err(refuse(format!(
                        "the shell (pid {target_pid}) is not a plain medium-integrity process (integrity {level:?}, elevated {elevated:?})"
                    )));
                }
            }

            let provider: IServiceProvider = disp.cast().map_err(com_err)?;
            let browser: IShellBrowser =
                unsafe { provider.QueryService(&SID_STopLevelBrowser) }.map_err(com_err)?;
            let view: IShellView = unsafe { browser.QueryActiveShellView() }.map_err(com_err)?;
            let background: IDispatch =
                unsafe { view.GetItemObject(SVGIO_BACKGROUND) }.map_err(com_err)?;
            let folder: IShellFolderViewDual = background.cast().map_err(com_err)?;
            let shell: IShellDispatch2 = unsafe { folder.Application() }
                .and_then(|app| app.cast())
                .map_err(com_err)?;
            unsafe {
                shell.ShellExecute(
                    &BSTR::from(path),
                    &VARIANT::from(join_args(args).as_str()),
                    &VARIANT::default(),
                    &VARIANT::from("open"),
                    &VARIANT::from(SW_SHOWNORMAL.0),
                )
            }
            .map_err(com_err)
        };
        let launched = run();
        if com.is_ok() {
            unsafe { CoUninitialize() };
        }
        launched
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        Err(RpcError::new(
            ErrorCode::Unsupported,
            format!("launching {path:?} requires Windows"),
        ))
    }
}

/// Whether `pid`'s token is elevated (`TokenElevation`). `Err` when it cannot be read.
#[cfg(windows)]
fn process_is_elevated(pid: u32) -> Result<bool, String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess({pid}): {e}"))?;
    let mut token = HANDLE::default();
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    let _ = unsafe { CloseHandle(process) };
    opened.map_err(|e| format!("OpenProcessToken({pid}): {e}"))?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    let _ = unsafe { CloseHandle(token) };
    read.map_err(|e| format!("TokenElevation({pid}): {e}"))?;
    Ok(elevation.TokenIsElevated != 0)
}

#[cfg(test)]
mod tests {
    use super::join_args;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn shell_names_are_not_drive_paths() {
        for name in ["file:/C:/notes.txt", "mailto:a@example.org?body=a/b", r"Shell:AppsFolder\app"] {
            assert!(super::shell_name(name));
        }
        for file in [r"C:\missing.exe", "C:/missing.exe", r".\app.exe", "chrome"] {
            assert!(!super::shell_name(file));
        }
    }

    #[test]
    fn quotes_args_like_command_line_to_argv() {
        assert_eq!(join_args(&s(&["a", "b"])), "a b");
        assert_eq!(join_args(&s(&[r"C:\a b\x.txt"])), r#""C:\a b\x.txt""#);
        assert_eq!(join_args(&s(&[""])), r#""""#);
        assert_eq!(join_args(&s(&[r#"say "hi""#])), r#""say \"hi\"""#);
        assert_eq!(
            join_args(&s(&[r"C:\dir with space\"])),
            r#""C:\dir with space\\""#
        );
    }
}
