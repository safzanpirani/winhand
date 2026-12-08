//! Bounded length-prefixed framing (`[u32le header_len][JSON header][u32le body_len][binary body]`)
//! used over authenticated loopback TCP, hardened Named Pipes, and supervisor↔worker stdio IPC.

use crate::auth::{constant_time_eq, hmac_sha256};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::{self, Read, Write};

/// Maximum JSON header size accepted on the wire (2 MiB).
pub const MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;

/// Maximum binary payload size accepted on the wire (64 MiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Framing and I/O errors.
#[derive(Debug)]
pub enum WireError {
    Io(io::Error),
    Json(serde_json::Error),
    HeaderTooLarge(usize),
    BodyTooLarge(usize),
    EmptyHeader,
    Eof,
    /// A sealed frame's integrity tag did not verify (tampered, injected, reordered or replayed).
    BadMac,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "wire i/o error: {err}"),
            Self::Json(err) => write!(f, "wire json error: {err}"),
            Self::HeaderTooLarge(n) => {
                write!(f, "header length {n} exceeds limit {MAX_HEADER_BYTES}")
            }
            Self::BodyTooLarge(n) => write!(f, "body length {n} exceeds limit {MAX_BODY_BYTES}"),
            Self::EmptyHeader => write!(f, "empty frame header"),
            Self::Eof => write!(f, "unexpected end of stream"),
            Self::BadMac => write!(f, "frame integrity check failed"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<io::Error> for WireError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::Eof
        } else {
            Self::Io(err)
        }
    }
}

impl From<serde_json::Error> for WireError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// Write a single `[u32le header_len][JSON header][u32le body_len][binary body]` frame and flush.
pub fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    header: &T,
    body: &[u8],
) -> Result<(), WireError> {
    let header_bytes = serde_json::to_vec(header)?;
    write_raw_frame(writer, &header_bytes, body, None)
}

fn write_raw_frame<W: Write>(
    writer: &mut W,
    header_bytes: &[u8],
    body: &[u8],
    trailer: Option<&[u8; MAC_LEN]>,
) -> Result<(), WireError> {
    if header_bytes.is_empty() {
        return Err(WireError::EmptyHeader);
    }
    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err(WireError::HeaderTooLarge(header_bytes.len()));
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(WireError::BodyTooLarge(body.len()));
    }
    let total_body = body.len() + trailer.map_or(0, |t| t.len());

    let hlen = u32::try_from(header_bytes.len())
        .map_err(|_| WireError::HeaderTooLarge(header_bytes.len()))?;
    let blen = u32::try_from(total_body).map_err(|_| WireError::BodyTooLarge(total_body))?;

    writer.write_all(&hlen.to_le_bytes())?;
    writer.write_all(header_bytes)?;
    writer.write_all(&blen.to_le_bytes())?;
    if !body.is_empty() {
        writer.write_all(body)?;
    }
    if let Some(tag) = trailer {
        writer.write_all(tag)?;
    }
    writer.flush()?;
    Ok(())
}

/// Read a single bounded length-prefixed frame with the default body limit ([`MAX_BODY_BYTES`]).
/// Returns `Ok(None)` on a clean EOF before any header byte.
pub fn read_frame<R: Read, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<(T, Vec<u8>)>, WireError> {
    read_frame_bounded(reader, MAX_BODY_BYTES)
}

/// Read a single length-prefixed frame with a caller-specified maximum binary body length.
/// Pass `0` on client RPC inputs that never carry binary bodies to block unauthenticated DoS allocations.
pub fn read_frame_bounded<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<Option<(T, Vec<u8>)>, WireError> {
    let Some((header_bytes, body)) = read_raw_frame(reader, max_body_bytes.min(MAX_BODY_BYTES))?
    else {
        return Ok(None);
    };
    let header: T = serde_json::from_slice(&header_bytes)?;
    Ok(Some((header, body)))
}

/// `(header_bytes, body)` of one frame before the header is parsed.
type RawFrameBytes = (Vec<u8>, Vec<u8>);

fn read_raw_frame<R: Read>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<Option<RawFrameBytes>, WireError> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..]) {
            Ok(0) if read_so_far == 0 => return Ok(None),
            Ok(0) => return Err(WireError::Eof),
            Ok(n) => read_so_far += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(WireError::Io(err)),
        }
    }

    let header_len = u32::from_le_bytes(len_buf) as usize;
    if header_len == 0 {
        return Err(WireError::EmptyHeader);
    }
    if header_len > MAX_HEADER_BYTES {
        return Err(WireError::HeaderTooLarge(header_len));
    }

    let mut header_bytes = vec![0u8; header_len];
    reader.read_exact(&mut header_bytes)?;

    let mut body_len_buf = [0u8; 4];
    reader.read_exact(&mut body_len_buf)?;
    let body_len = u32::from_le_bytes(body_len_buf) as usize;
    if body_len > max_body_bytes {
        return Err(WireError::BodyTooLarge(body_len));
    }

    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some((header_bytes, body)))
}

/// Length of the HMAC-SHA256 trailer appended to every sealed frame body.
pub const MAC_LEN: usize = 32;

/// Which end of a connection a [`FrameSealer`] belongs to; each direction has its own sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    Client,
    Server,
}

/// Post-handshake frame integrity: every frame body carries a trailing
/// `HMAC-SHA256(session_key, "fcw-frame-v1" || direction || seq || header_len || header || body)`.
/// The per-direction sequence number rejects replayed, dropped or reordered frames, and the
/// direction byte rejects frames reflected back to their sender.
#[derive(Debug)]
pub struct FrameSealer {
    key: [u8; 32],
    send_dir: u8,
    recv_dir: u8,
    send_seq: u64,
    recv_seq: u64,
}

impl FrameSealer {
    #[must_use]
    pub fn new(key: [u8; 32], me: Peer) -> Self {
        let (send_dir, recv_dir) = match me {
            Peer::Client => (b'C', b'S'),
            Peer::Server => (b'S', b'C'),
        };
        Self {
            key,
            send_dir,
            recv_dir,
            send_seq: 0,
            recv_seq: 0,
        }
    }

    fn tag(&self, dir: u8, seq: u64, header: &[u8], body: &[u8]) -> [u8; MAC_LEN] {
        let mut msg = Vec::with_capacity(12 + 1 + 8 + 4 + header.len() + body.len());
        msg.extend_from_slice(b"fcw-frame-v1");
        msg.push(dir);
        msg.extend_from_slice(&seq.to_le_bytes());
        msg.extend_from_slice(&(header.len() as u32).to_le_bytes());
        msg.extend_from_slice(header);
        msg.extend_from_slice(body);
        hmac_sha256(&self.key, &msg)
    }

    /// Serialize, seal and write one frame.
    pub fn write<W: Write, T: Serialize>(
        &mut self,
        writer: &mut W,
        header: &T,
        body: &[u8],
    ) -> Result<(), WireError> {
        let header_bytes = serde_json::to_vec(header)?;
        let tag = self.tag(self.send_dir, self.send_seq, &header_bytes, body);
        write_raw_frame(writer, &header_bytes, body, Some(&tag))?;
        self.send_seq += 1;
        Ok(())
    }

    /// Read one sealed frame, verify its tag BEFORE parsing the header, and return it.
    /// `max_body_bytes` bounds the application body (the trailer is accounted for separately).
    pub fn read<R: Read, T: DeserializeOwned>(
        &mut self,
        reader: &mut R,
        max_body_bytes: usize,
    ) -> Result<Option<(T, Vec<u8>)>, WireError> {
        let limit = max_body_bytes.min(MAX_BODY_BYTES) + MAC_LEN;
        let Some((header_bytes, mut body)) = read_raw_frame(reader, limit)? else {
            return Ok(None);
        };
        if body.len() < MAC_LEN {
            return Err(WireError::BadMac);
        }
        let tag = body.split_off(body.len() - MAC_LEN);
        let expected = self.tag(self.recv_dir, self.recv_seq, &header_bytes, &body);
        if !constant_time_eq(&tag, &expected) {
            return Err(WireError::BadMac);
        }
        self.recv_seq += 1;
        let header: T = serde_json::from_slice(&header_bytes)?;
        Ok(Some((header, body)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::io::Cursor;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        id: u64,
        op: String,
    }

    #[test]
    fn round_trips_header_and_binary_body() {
        let mut buf = Vec::new();
        let msg = Sample {
            id: 42,
            op: "capture".into(),
        };
        let payload = vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4];
        write_frame(&mut buf, &msg, &payload).unwrap();

        let mut cursor = Cursor::new(buf);
        let (decoded, body) = read_frame::<_, Sample>(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert_eq!(body, payload);
        assert!(read_frame::<_, Sample>(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized_header() {
        let mut buf = Vec::new();
        let bad_len = (MAX_HEADER_BYTES as u32) + 1;
        buf.extend_from_slice(&bad_len.to_le_bytes());
        let mut cursor = Cursor::new(buf);
        let err = read_frame::<_, Sample>(&mut cursor).unwrap_err();
        assert!(matches!(err, WireError::HeaderTooLarge(_)));
    }

    #[test]
    fn rejects_zero_length_header() {
        let mut cursor = Cursor::new(0u32.to_le_bytes().to_vec());
        let err = read_frame::<_, Sample>(&mut cursor).unwrap_err();
        assert!(matches!(err, WireError::EmptyHeader));
    }

    #[test]
    fn detects_truncated_length_prefix() {
        let mut cursor = Cursor::new(vec![1u8, 2u8]);
        let err = read_frame::<_, Sample>(&mut cursor).unwrap_err();
        assert!(matches!(err, WireError::Eof));
    }

    #[test]
    fn sealed_frames_round_trip_and_reject_tamper_replay_and_reflection() {
        let key = [7u8; 32];
        let mut client = FrameSealer::new(key, Peer::Client);
        let mut server = FrameSealer::new(key, Peer::Server);
        let msg = Sample {
            id: 1,
            op: "ping".into(),
        };

        let mut first = Vec::new();
        client.write(&mut first, &msg, b"abc").unwrap();
        let (got, body) = server
            .read::<_, Sample>(&mut Cursor::new(first.clone()), 16)
            .unwrap()
            .unwrap();
        assert_eq!(got, msg);
        assert_eq!(body, b"abc");

        // Replaying the first frame fails: the server now expects sequence 1.
        assert!(matches!(
            server.read::<_, Sample>(&mut Cursor::new(first.clone()), 16),
            Err(WireError::BadMac)
        ));

        // A flipped header byte fails before the header is parsed.
        let mut second = Vec::new();
        client.write(&mut second, &msg, b"").unwrap();
        second[6] ^= 0x01;
        assert!(matches!(
            server.read::<_, Sample>(&mut Cursor::new(second), 16),
            Err(WireError::BadMac)
        ));

        // A client frame reflected back to the client fails the direction check.
        let mut fresh_client = FrameSealer::new(key, Peer::Client);
        assert!(matches!(
            fresh_client.read::<_, Sample>(&mut Cursor::new(first), 16),
            Err(WireError::BadMac)
        ));

        // An unsealed frame has no trailer and fails.
        let mut plain = Vec::new();
        write_frame(&mut plain, &msg, &[]).unwrap();
        let mut fresh_server = FrameSealer::new(key, Peer::Server);
        assert!(matches!(
            fresh_server.read::<_, Sample>(&mut Cursor::new(plain), 16),
            Err(WireError::BadMac)
        ));
    }
}
