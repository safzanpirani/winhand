//! Constant-time comparisons, pure-Rust SHA-256 + HMAC-SHA256 mutual-authentication tags,
//! OS-CSPRNG secrets, and user-only protected token files (`0600` on Unix, explicit current-user
//! DACL on Windows).

use std::fs;
use std::io;
use std::path::Path;

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(windows)]
    {
        use windows::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let status = unsafe { BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if status.is_err() {
            return Err(io::Error::other(format!(
                "BCryptGenRandom failed: {:?}",
                status
            )));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut f = fs::File::open("/dev/urandom")?;
        f.read_exact(buf)
    }
}

/// Generate a non-zero random `u32` (used for initial ledger epochs so restarts never alias tokens).
#[must_use]
pub fn random_nonzero_u32() -> u32 {
    let mut b = [0u8; 4];
    if fill_random(&mut b).is_ok() {
        let v = u32::from_le_bytes(b);
        if v != 0 {
            return v;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1);
    (nanos ^ std::process::id()).max(1)
}

/// Generate a `bytes * 2`-character lowercase hex secret from the OS CSPRNG.
pub fn random_hex(bytes: usize) -> io::Result<String> {
    let mut raw = vec![0u8; bytes];
    fill_random(&mut raw)?;
    Ok(encode_hex(&raw))
}

/// Encode bytes as lowercase hex without pulling an external crate.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time comparison for authentication tags and secrets.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Compact, zero-dependency FIPS 180-4 SHA-256.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// RFC 2104 HMAC-SHA256 returning the raw 32-byte tag.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// RFC 2104 HMAC-SHA256 returning lowercase hex.
#[must_use]
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    encode_hex(&hmac_sha256(key, message))
}

/// Per-connection frame-integrity key derived from the shared secret and both handshake nonces.
/// Every post-handshake frame carries an HMAC under this key, so a relay that forwards the
/// handshake cannot inject, alter, reorder or replay requests and responses.
#[must_use]
pub fn session_key(token: &str, client_nonce: &str, server_nonce: &str) -> [u8; 32] {
    let msg = format!("winhand:session:v1:{client_nonce}:{server_nonce}");
    hmac_sha256(token.as_bytes(), msg.as_bytes())
}

/// Server-to-client mutual-authentication proof (`ServerHello.server_mac`).
/// Proves the loopback listener holds the shared secret before the client sends any client MAC.
#[must_use]
pub fn server_auth_mac(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("winhand:server:v1:{client_nonce}:{server_nonce}");
    hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

/// Client-to-server mutual-authentication proof (`ClientAuth.client_mac`).
#[must_use]
pub fn client_auth_mac(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("winhand:client:v1:{client_nonce}:{server_nonce}");
    hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

/// Write a fresh secret token file with user-only permissions (`0600` on Unix, explicit
/// current-user protected DACL on Windows). With `admin_only` (a high-integrity daemon) the
/// Windows file is owned by Administrators, readable only by SYSTEM and Administrators, and
/// labelled high integrity, so the medium-integrity token of the same user cannot read or
/// replace it. Any existing file at `path` is replaced by a newly created file, so a
/// pre-existing file's permissions or ACL are never inherited.
pub fn write_token_file(path: &Path, token: &str, admin_only: bool) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("token"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    // A stale temp file from a crashed run may carry weaker permissions: never reuse it.
    match fs::remove_file(&tmp_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    #[cfg(not(windows))]
    let _ = admin_only;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(token.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&tmp_path, path)?;
    }

    #[cfg(windows)]
    {
        write_windows_private_file(&tmp_path, format!("{token}\n").as_bytes(), admin_only)?;
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
        fs::rename(&tmp_path, path)?;
    }

    #[cfg(not(any(unix, windows)))]
    {
        fs::write(&tmp_path, format!("{token}\n"))?;
        fs::rename(&tmp_path, path)?;
    }

    Ok(())
}

#[cfg(windows)]
fn write_windows_private_file(path: &Path, bytes: &[u8], admin_only: bool) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{CloseHandle, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
        WriteFile,
    };
    use windows::core::PCWSTR;

    let sddl = if admin_only {
        ADMIN_ONLY_TOKEN_SDDL.to_string()
    } else {
        // Protected DACL granting full file access ONLY to the current user (no inheritance).
        format!("D:P(A;;FA;;;{})", current_user_sid_string()?)
    };
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| io::Error::other(format!("SDDL failed: {e}")))?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let handle_res = unsafe {
        CreateFileW(
            PCWSTR(path_wide.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&sa),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    let handle = handle_res.map_err(|e| io::Error::other(format!("CreateFileW: {e}")))?;

    let mut written = 0u32;
    let wr = unsafe { WriteFile(handle, Some(bytes), Some(&mut written), None) };
    let _ = unsafe { CloseHandle(handle) };
    wr.map_err(|e| io::Error::other(format!("WriteFile: {e}")))?;
    if written as usize != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write creating token file",
        ));
    }
    Ok(())
}

/// Owner Administrators; SYSTEM and Administrators only; high-integrity no-read/write-up label.
#[cfg(windows)]
const ADMIN_ONLY_TOKEN_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)S:(ML;;NWNRNX;;;HI)";

#[cfg(windows)]
fn current_user_sid_string() -> io::Result<String> {
    use windows::Win32::Foundation::{CloseHandle, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PWSTR;

    // Query current user SID with properly aligned u64 backing storage.
    let mut tok = windows::Win32::Foundation::HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) }
        .map_err(|e| io::Error::other(format!("OpenProcessToken: {e}")))?;
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(tok, TokenUser, None, 0, &mut needed) };
    let words = (needed as usize).div_ceil(8).max(16);
    let mut buf = vec![0u64; words];
    let info_res = unsafe {
        GetTokenInformation(
            tok,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    };
    let _ = unsafe { CloseHandle(tok) };
    info_res.map_err(|e| io::Error::other(format!("GetTokenInformation: {e}")))?;

    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_ptr = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) }
        .map_err(|e| io::Error::other(format!("ConvertSidToStringSidW: {e}")))?;
    let sid_str = unsafe { sid_ptr.to_string() }.unwrap_or_default();
    let _ = unsafe { LocalFree(Some(HLOCAL(sid_ptr.0.cast()))) };
    Ok(sid_str)
}

/// Read and trim a bearer token from disk.
pub fn read_token_file(path: &Path) -> io::Result<String> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "token file is empty",
        ));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_256_bit_hex_tokens() {
        let a = random_hex(32).unwrap();
        let b = random_hex(32).unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn constant_time_eq_checks_exact_bytes() {
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret-123", b"secret-12"));
    }

    #[test]
    fn matches_rfc4231_hmac_sha256_vector() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn mutual_auth_tags_are_domain_separated() {
        let s = server_auth_mac("tok", "cn", "sn");
        let c = client_auth_mac("tok", "cn", "sn");
        assert_ne!(s, c);
        assert_eq!(s.len(), 64);
        assert_eq!(c.len(), 64);
        assert_ne!(
            session_key("tok", "cn", "sn"),
            session_key("tok", "cn", "sn2")
        );
    }

    #[cfg(unix)]
    #[test]
    fn token_file_replaces_existing_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cu-tok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        fs::write(&path, "old\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_token_file(&path, "fresh", false).unwrap();
        assert_eq!(read_token_file(&path).unwrap(), "fresh");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
