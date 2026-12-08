//! Interactive-session Windows Scheduled Task XML generator (`TASK_LOGON_INTERACTIVE_TOKEN`).
//!
//! Launches `winhand serve` inside the logged-on user's interactive desktop session
//! (never `TASK_LOGON_S4U` / Session 0) so UIA, WGC, Raw Input, and WinEvent hooks work.
//! The task runs with highest privileges (UIPI blocks a medium-integrity daemon from elevated
//! windows) under a headless `conhost.exe`, so no console window ever appears.

/// Console host that gives `serve` a console without a visible window (Windows 10 1809+).
const HEADLESS_CONHOST: &str = r"%SystemRoot%\System32\conhost.exe";

/// Escape minimal XML special characters for task command/argument strings.
fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a Windows Task Scheduler 1.2 XML definition that runs
/// `conhost.exe --headless "exe_path" serve ...` with `<LogonType>InteractiveToken</LogonType>`
/// (enum value 3) and `<RunLevel>HighestAvailable</RunLevel>` on user logon.
///
/// Uses Windows Task Scheduler schema-valid `<Interval>PT1M</Interval>` (minimum 1 minute)
/// and `<Count>255</Count>` (`xs:unsignedByte` max).
#[must_use]
pub fn render_interactive_task_xml(
    exe_path: &str,
    port: u16,
    token_file: &str,
    pipe_name: Option<&str>,
) -> String {
    let mut args =
        format!("--headless \"{exe_path}\" serve --port {port} --token-file \"{token_file}\"");
    if let Some(pipe) = pipe_name {
        args.push_str(&format!(" --pipe \"{pipe}\""));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>winhand interactive desktop computer-use supervisor</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>255</Count>
    </RestartOnFailure>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        cmd = xml_escape(HEADLESS_CONHOST),
        args = xml_escape(&args),
    )
}

/// Protected DACL for the install directory (exe, token, task XML): owner Administrators,
/// SYSTEM and Administrators full control, Users read+execute, nothing inherited from above.
#[cfg_attr(not(windows), allow(dead_code))]
const INSTALL_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// Same policy for the exe itself (not inherited, so a pre-set ACL on the file cannot survive).
#[cfg_attr(not(windows), allow(dead_code))]
const INSTALL_EXE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";

/// The only exe `install-task` registers: `<ProgramData>\winhand\winhand.exe`.
#[must_use]
pub fn protected_exe_path(program_data: &str) -> String {
    format!(
        r"{}\winhand\winhand.exe",
        program_data.trim_end_matches(['\\', '/'])
    )
}

/// Whether `exe_path` is the protected install location (case-insensitive, like NTFS).
#[must_use]
pub fn is_protected_exe(exe_path: &str, program_data: &str) -> bool {
    exe_path.eq_ignore_ascii_case(&protected_exe_path(program_data))
}

/// The task definition lives next to the exe, in the protected install directory.
#[must_use]
pub fn task_xml_path(exe_path: &str) -> std::path::PathBuf {
    let dir_end = exe_path.rfind(['\\', '/']).map_or(0, |i| i + 1);
    format!("{}task.xml", &exe_path[..dir_end]).into()
}

/// Register the interactive scheduled task via `schtasks.exe` on Windows. The exe's directory
/// (e.g. `C:\ProgramData\winhand`) is checked and given [`INSTALL_DIR_SDDL`] first, and the task is
/// registered from `task.xml` written there, so nothing the elevated task reads is writable by
/// a non-elevated process.
pub fn install_interactive_task(
    task_name: &str,
    exe_path: &str,
    port: u16,
    token_file: &str,
    pipe_name: Option<&str>,
) -> Result<(), String> {
    let xml = render_interactive_task_xml(exe_path, port, token_file, pipe_name);
    let xml_path = task_xml_path(exe_path);

    #[cfg(windows)]
    {
        let program_data =
            std::env::var("ProgramData").map_err(|e| format!("%ProgramData% is unset: {e}"))?;
        if !is_protected_exe(exe_path, &program_data) {
            return Err(format!(
                "install-task only registers {}; copy the exe there (from an elevated shell) first",
                protected_exe_path(&program_data)
            ));
        }
        let exe = std::path::Path::new(exe_path);
        let dir = exe
            .parent()
            .ok_or_else(|| format!("--exe {exe_path:?} has no parent directory"))?;
        // Nothing on the path may redirect elsewhere; then the directory and the exe must be
        // owned by Administrators or SYSTEM before their ACLs are (re)applied.
        refuse_reparse_point(std::path::Path::new(&program_data))?;
        secure_trusted(dir, INSTALL_DIR_SDDL, true)?;
        secure_trusted(exe, INSTALL_EXE_SDDL, false)?;
        match std::fs::remove_file(&xml_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove old {}: {e}", xml_path.display())),
        }
        write_utf16le_bom(&xml_path, &xml)
            .map_err(|e| format!("write {} failed: {e}", xml_path.display()))?;
        let status = std::process::Command::new("schtasks.exe")
            .args(["/Create", "/F", "/TN", task_name, "/XML"])
            .arg(&xml_path)
            .status()
            .map_err(|e| format!("failed to launch schtasks.exe: {e}"))?;
        if !status.success() {
            return Err(format!("schtasks.exe exited with {status}"));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (task_name, xml, xml_path);
        Err("install-task requires Windows (use --print-xml to inspect the task XML)".into())
    }
}

/// Refuse `path` when it is a link or junction (or missing).
#[cfg(windows)]
fn refuse_reparse_point(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "{} is a link or junction; refusing to install through it",
            path.display()
        ));
    }
    Ok(())
}

/// Give `path` the security descriptor `sddl`. A missing directory (`is_dir`) is created with
/// it in one call. An existing path is checked before anything touches it: no link or
/// junction, the expected kind (directory or file), owned by Administrators or SYSTEM; else it
/// is refused untouched.
#[cfg(windows)]
fn secure_trusted(path_ref: &std::path::Path, sddl: &str, is_dir: bool) -> Result<(), String> {
    let dir = path_ref;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    };
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;
    use windows::core::{BOOL, PCWSTR};
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    let path: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| format!("install directory SDDL: {e}"))?;
    let applied = (|| {
        let meta = match std::fs::symlink_metadata(dir) {
            Err(e) if is_dir && e.kind() == std::io::ErrorKind::NotFound => {
                let sa = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd.0,
                    bInheritHandle: false.into(),
                };
                return unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&sa)) }.map_err(
                    |e| {
                        format!(
                            "creating {} failed ({e}); run install-task from an elevated shell",
                            dir.display()
                        )
                    },
                );
            }
            other => other.map_err(|e| format!("install directory {}: {e}", dir.display()))?,
        };
        if meta.is_dir() != is_dir || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "{} is a link, junction or the wrong kind of entry; refusing to touch it",
                dir.display()
            ));
        }

        let mut current = PSECURITY_DESCRIPTOR::default();
        let mut owner = PSID::default();
        let read = unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(path.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                &mut current,
            )
        };
        let trusted = read.is_ok()
            && (unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) }.as_bool()
                || unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool());
        if !current.0.is_null() {
            let _ = unsafe { LocalFree(Some(HLOCAL(current.0))) };
        }
        if !trusted {
            return Err(format!(
                "{} is not owned by Administrators or SYSTEM; refusing to touch it (delete it from an elevated shell and install again)",
                dir.display()
            ));
        }

        let mut new_owner = PSID::default();
        let mut defaulted = BOOL(0);
        unsafe { GetSecurityDescriptorOwner(sd, &mut new_owner, &mut defaulted) }
            .map_err(|e| format!("GetSecurityDescriptorOwner: {e}"))?;
        let mut present = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
            .map_err(|e| format!("GetSecurityDescriptorDacl: {e}"))?;
        let err = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                Some(new_owner),
                None,
                Some(dacl),
                None,
            )
        };
        if err.is_err() {
            return Err(format!(
                "securing {} failed ({err:?}); run install-task from an elevated shell",
                dir.display()
            ));
        }
        Ok(())
    })();
    let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    applied
}

#[cfg(windows)]
fn write_utf16le_bom(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_schema_valid_interactive_token_task_xml() {
        let xml = render_interactive_task_xml(
            r"C:\Program Files\winhand\winhand.exe",
            47935,
            r"C:\Users\alice\.config\winhand\daemon.token",
            Some(r"\\.\pipe\winhand"),
        );
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(!xml.contains("S4U"));
        assert!(xml.contains("<Interval>PT1M</Interval>"));
        assert!(xml.contains("<Count>255</Count>"));
        assert!(xml.contains("--port 47935"));
        assert!(is_protected_exe(
            r"c:\programdata\WINHAND\winhand.exe",
            r"C:\ProgramData\"
        ));
        assert!(!is_protected_exe(
            r"C:\Users\alice\AppData\Local\winhand\winhand.exe",
            r"C:\ProgramData"
        ));
        assert!(!is_protected_exe(
            r"C:\ProgramData\winhand\..\x\winhand.exe",
            r"C:\ProgramData"
        ));
        assert_eq!(
            task_xml_path(r"C:\ProgramData\winhand\winhand.exe"),
            std::path::Path::new(r"C:\ProgramData\winhand\task.xml")
        );
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains(r"<Command>%SystemRoot%\System32\conhost.exe</Command>"));
        assert!(xml.contains(
            r"<Arguments>--headless &quot;C:\Program Files\winhand\winhand.exe&quot; serve"
        ));
    }
}
