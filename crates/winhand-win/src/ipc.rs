//! Hardened Windows Named Pipe listener with a narrow per-user SDDL DACL, a first instance
//! created with `FILE_FLAG_FIRST_PIPE_INSTANCE` (the namespace always holds a listening
//! instance we own), and post-read `ImpersonateNamedPipeClient` + `OpenThreadToken` +
//! `RevertToSelf` peer SID verification.
//!
//! Checks the peer without `OpenProcess(client_pid)` (which fails with `ACCESS_DENIED`
//! against elevated SSH shells), while honoring MSDN's contract that
//! `ImpersonateNamedPipeClient` runs only after reading at least one message from the pipe.

use std::io;

/// Serve length-prefixed frames over a hardened Windows Named Pipe.
///
/// The handler MUST call [`PipeStream::verify_peer_after_read`] immediately after reading
/// the first frame and BEFORE executing any privileged operation.
#[cfg(windows)]
pub fn serve_named_pipe<F>(pipe_name: &str, handler: F) -> io::Result<()>
where
    F: Fn(PipeStream) + Send + Sync + 'static,
{
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Arc;
    use windows::Win32::Foundation::{
        ERROR_PIPE_CONNECTED, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::core::PCWSTR;

    let own_sid = current_user_sid_string()?;
    // Grant FILE_GENERIC_READ | FILE_GENERIC_WRITE (0x12019f, which includes
    // FILE_CREATE_PIPE_INSTANCE 0x0004) ONLY to the current user SID. The daemon needs
    // create-instance to add instances after the anchor; any other user gets nothing. Same-user
    // processes are outside the threat model (they can already read the token file).
    // WRITE_DAC, WRITE_OWNER and GENERIC_ALL are never granted.
    let sddl = format!("D:P(A;;0x12019f;;;{own_sid})");
    let sddl_wide: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();
    let pipe_wide: Vec<u16> = OsStr::new(pipe_name).encode_wide().chain(Some(0)).collect();
    let handler = Arc::new(handler);

    let create_instance = |first_instance: bool| -> io::Result<windows::Win32::Foundation::HANDLE> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| io::Error::other(format!("SDDL parse failed: {e}")))?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }

        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_wide.as_ptr()),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&sa),
            )
        };
        // Save last OS error BEFORE LocalFree can clobber GetLastError().
        let last_err = io::Error::last_os_error();
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };

        if handle == INVALID_HANDLE_VALUE {
            return Err(last_err);
        }
        Ok(handle)
    };

    // The first instance claims the namespace (FILE_FLAG_FIRST_PIPE_INSTANCE). Before a
    // connected instance is handed to its handler, the next listening instance is created, so
    // the namespace is never empty and every instance a client can reach is serviced.
    // Concurrent sessions are capped well below the OS instance limit; at the cap the listener
    // waits for a session to end instead of failing, and a failed instance creation is retried
    // with backoff rather than stopping the listener.
    let active = Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
    let mut listening = create_instance(true)?;

    loop {
        let connected = match unsafe { ConnectNamedPipe(listening, None) } {
            Ok(()) => true,
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => true,
            Err(_) => false,
        };
        if !connected {
            // Reuse the same instance for the next client.
            let _ = unsafe { DisconnectNamedPipe(listening) };
            continue;
        }

        // Wait for a free session slot before creating the next instance.
        {
            let (lock, cvar) = &*active;
            let mut n = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while *n >= MAX_PIPE_SESSIONS {
                n = cvar
                    .wait(n)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            *n += 1;
        }

        let next = loop {
            match create_instance(false) {
                Ok(h) => break h,
                Err(err) => {
                    eprintln!("winhand: pipe instance creation failed ({err}); retrying");
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            }
        };
        let current = std::mem::replace(&mut listening, next);

        let h = Arc::clone(&handler);
        let slots = Arc::clone(&active);
        let raw_val = current.0 as usize;
        let _ = std::thread::spawn(move || {
            let stream = PipeStream {
                handle: windows::Win32::Foundation::HANDLE(raw_val as *mut _),
            };
            h(stream);
            let (lock, cvar) = &*slots;
            let mut n = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *n -= 1;
            cvar.notify_one();
        });
    }
}

/// Maximum concurrently served named-pipe sessions.
#[cfg(windows)]
const MAX_PIPE_SESSIONS: usize = 8;

#[cfg(windows)]
fn read_token_user_aligned(token: windows::Win32::Foundation::HANDLE) -> Option<Vec<u64>> {
    use windows::Win32::Security::{GetTokenInformation, TokenUser};
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    let words = (needed as usize).div_ceil(8).max(16);
    let mut buf = vec![0u64; words];
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    }
    .ok()?;
    Some(buf)
}

#[cfg(windows)]
fn current_user_sid_string() -> io::Result<String> {
    use windows::Win32::Foundation::{CloseHandle, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PWSTR;

    let mut token = windows::Win32::Foundation::HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| io::Error::other(format!("OpenProcessToken: {e}")))?;

    let buf = read_token_user_aligned(token);
    let _ = unsafe { CloseHandle(token) };
    let buf = buf.ok_or_else(|| io::Error::other("GetTokenInformation(TokenUser) failed"))?;

    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_str = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_str) }
        .map_err(|e| io::Error::other(format!("ConvertSidToStringSidW: {e}")))?;
    let rust_str = unsafe { sid_str.to_string() }.unwrap_or_default();
    let _ = unsafe { LocalFree(Some(HLOCAL(sid_str.0.cast()))) };
    Ok(rust_str)
}

#[cfg(windows)]
fn verify_pipe_client_matches_current_user(pipe: windows::Win32::Foundation::HANDLE) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{EqualSid, RevertToSelf, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    let mut self_tok = windows::Win32::Foundation::HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut self_tok) }.is_err() {
        return false;
    }
    let self_buf = read_token_user_aligned(self_tok);
    let _ = unsafe { CloseHandle(self_tok) };
    let Some(self_buf) = self_buf else {
        return false;
    };

    // Per MSDN: call ImpersonateNamedPipeClient ONLY after reading from the pipe.
    if unsafe { ImpersonateNamedPipeClient(pipe) }.is_err() {
        return false;
    }
    let mut client_tok = windows::Win32::Foundation::HANDLE::default();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut client_tok) };

    // Security invariant: if RevertToSelf ever fails, terminate immediately so this thread
    // can never continue executing under an impersonated security context.
    if unsafe { RevertToSelf() }.is_err() {
        std::process::abort();
    }

    if opened.is_err() {
        return false;
    }

    let client_buf = read_token_user_aligned(client_tok);
    let _ = unsafe { CloseHandle(client_tok) };
    let Some(client_buf) = client_buf else {
        return false;
    };

    let self_user = unsafe { &*(self_buf.as_ptr() as *const TOKEN_USER) };
    let client_user = unsafe { &*(client_buf.as_ptr() as *const TOKEN_USER) };
    unsafe { EqualSid(self_user.User.Sid, client_user.User.Sid).is_ok() }
}

/// Owned Windows Named Pipe handle implementing `std::io::Read` and `std::io::Write`.
#[cfg(windows)]
pub struct PipeStream {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl PipeStream {
    /// Verify that the connected pipe client matches the current user's SID via
    /// `ImpersonateNamedPipeClient` + `OpenThreadToken` + `RevertToSelf`.
    /// Must be called AFTER reading the first frame from the pipe.
    #[must_use]
    pub fn verify_peer_after_read(&self) -> bool {
        verify_pipe_client_matches_current_user(self.handle)
    }
}

#[cfg(windows)]
impl io::Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use windows::Win32::Foundation::ERROR_BROKEN_PIPE;
        use windows::Win32::Storage::FileSystem::ReadFile;
        let mut n = 0u32;
        match unsafe { ReadFile(self.handle, Some(buf), Some(&mut n), None) } {
            Ok(()) => Ok(n as usize),
            Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => Ok(0),
            Err(e) => Err(io::Error::other(format!("ReadFile(pipe): {e}"))),
        }
    }
}

#[cfg(windows)]
impl io::Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use windows::Win32::Storage::FileSystem::WriteFile;
        let mut n = 0u32;
        unsafe { WriteFile(self.handle, Some(buf), Some(&mut n), None) }
            .map_err(|e| io::Error::other(format!("WriteFile(pipe): {e}")))?;
        Ok(n as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        use windows::Win32::Storage::FileSystem::FlushFileBuffers;
        let _ = unsafe { FlushFileBuffers(self.handle) };
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for PipeStream {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Pipes::DisconnectNamedPipe;
        let _ = unsafe { DisconnectNamedPipe(self.handle) };
        let _ = unsafe { CloseHandle(self.handle) };
    }
}

/// Non-Windows stub for workspace portability.
#[cfg(not(windows))]
pub fn serve_named_pipe<F>(_pipe_name: &str, _handler: F) -> io::Result<()>
where
    F: Fn(()) + Send + Sync + 'static,
{
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows Named Pipes are only supported on Windows",
    ))
}
