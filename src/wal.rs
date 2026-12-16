//! Binary framing and CRC32C integrity checks for Write-Ahead Logs (WAL),
//! atomic snapshots, projection offset checkpoints, and path-safe filename stems.
//!
//! ## WAL Segment Wire Format (v1)
//!
//! ```text
//! Segment Header (16 bytes):
//!   [0..8]   magic          = b"GACTWAL1"
//!   [8..12]  version        = 1u32 (LE)
//!   [12..16] header_crc32c  = crc32c(&header[0..12]) (LE)
//!
//! Record Frame (8 + body_len bytes):
//!   [0..4]   body_len       = u32 (LE)
//!   [4..8]   body_crc32c    = crc32c(&body[0..body_len]) (LE)
//!   Body:
//!     [0]             record_kind  = 1u8 (Event) | 2u8 (DeleteTo) | 3u8 (TaggedEvent)
//!     [1]             flags        = 0u8 (reserved)
//!     [2..4]          id_len       = u16 (LE, > 0)
//!     [4..12]         seq_nr       = u64 (LE, >= 1)
//!     [12..20]        timestamp_ns = u64 (LE)
//!     [20..20+id_len] persistence_id (UTF-8)
//!     [20+id_len..]   optional tag section (kind == 3) + event payload bytes
//! ```
//!
//! ## Snapshot File Wire Format (v1)
//!
//! ```text
//! Header (16 bytes):
//!   [0..8]   magic         = b"GACTSNP1"
//!   [8..12]  version       = 1u32 (LE)
//!   [12..16] body_crc32c   = crc32c(&bytes[16..]) (LE)
//! Body (18 + id_len + payload_len bytes):
//!   [16..24] seq_nr        = u64 (LE)
//!   [24..32] timestamp_ns  = u64 (LE)
//!   [32..34] id_len        = u16 (LE, > 0)
//!   [34..34+id_len] persistence_id (UTF-8)
//!   [34+id_len..]   snapshot payload bytes
//! ```

use alloc::{string::String, vec::Vec};
use core::fmt;

/// Magic header for v1 WAL segment files.
pub const WAL_MAGIC: [u8; 8] = *b"GACTWAL1";

/// Current WAL segment format version.
pub const WAL_VERSION: u32 = 1;

/// Byte length of the WAL segment header.
pub const WAL_SEGMENT_HEADER_LEN: usize = 16;

/// Byte length of each WAL record frame header (`body_len` + `crc32c`).
pub const WAL_FRAME_HEADER_LEN: usize = 8;

/// Byte length of fixed metadata inside a WAL record body before `persistence_id`.
pub const WAL_RECORD_META_LEN: usize = 20;

/// Record kind byte for an event record.
pub const WAL_RECORD_KIND_EVENT: u8 = 1;

/// Record kind byte for a durable `delete_events_to` retention watermark.
pub const WAL_RECORD_KIND_DELETE_TO: u8 = 2;

/// Record kind byte for a tagged event record (`eventsByTag` projection support).
pub const WAL_RECORD_KIND_TAGGED_EVENT: u8 = 3;

/// Maximum number of tags allowed on a single WAL event record.
pub const MAX_WAL_EVENT_TAGS: usize = 64;

/// Maximum UTF-8 byte length of a single WAL event tag.
pub const MAX_WAL_TAG_BYTES: usize = 256;

/// Magic header for atomic CRC32C-verified projection offset checkpoint files.
pub const OFFSET_MAGIC: [u8; 8] = *b"GACTOFF1";

/// Current projection offset file format version.
pub const OFFSET_VERSION: u32 = 1;

/// Exact byte length of an encoded projection offset file.
pub const OFFSET_FILE_LEN: usize = 32;

/// Default maximum allowed single WAL frame body size (16 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Magic header for v1 atomic snapshot files.
pub const SNAPSHOT_MAGIC: [u8; 8] = *b"GACTSNP1";

/// Current snapshot format version.
pub const SNAPSHOT_VERSION: u32 = 1;

/// Byte length of the snapshot file header.
pub const SNAPSHOT_HEADER_LEN: usize = 16;

/// Byte length of fixed metadata inside a snapshot body before `persistence_id`.
pub const SNAPSHOT_META_LEN: usize = 18;

/// Kind of record stored in a v1 WAL frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalRecordKind {
    /// Persisted domain event payload.
    Event,
    /// Durable high-water deletion marker (`seq_nr == to_seq_nr`, empty payload).
    DeleteTo,
    /// Persisted domain event carrying one or more UTF-8 projection tags.
    TaggedEvent,
}

const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Compile-time slicing-by-16 lookup tables for reflected Castagnoli CRC-32C (16 KiB).
const CRC32C_TABLES: [[u32; 256]; 16] = {
    let mut tables = [[0u32; 256]; 16];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }

    let mut t = 1usize;
    while t < 16 {
        let mut idx = 0usize;
        while idx < 256 {
            let prev = tables[t - 1][idx];
            tables[t][idx] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            idx += 1;
        }
        t += 1;
    }
    tables
};

/// Extends a previously computed Castagnoli CRC-32C checksum over additional `bytes`
/// without copying or allocating (pass `0` for the initial chunk).
#[inline]
pub fn crc32c_update(current: u32, bytes: &[u8]) -> u32 {
    let mut crc = !current;
    let (chunks, mut rem) = bytes.as_chunks::<16>();
    for chunk in chunks {
        let w0 = crc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let w1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let w2 = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
        let w3 = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
        let p3 = (CRC32C_TABLES[3][(w3 & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((w3 >> 8) & 0xFF) as usize])
            ^ (CRC32C_TABLES[1][((w3 >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[0][(w3 >> 24) as usize]);
        let p2 = (CRC32C_TABLES[7][(w2 & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((w2 >> 8) & 0xFF) as usize])
            ^ (CRC32C_TABLES[5][((w2 >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[4][(w2 >> 24) as usize]);
        let p1 = (CRC32C_TABLES[11][(w1 & 0xFF) as usize]
            ^ CRC32C_TABLES[10][((w1 >> 8) & 0xFF) as usize])
            ^ (CRC32C_TABLES[9][((w1 >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[8][(w1 >> 24) as usize]);
        let hi = (p3 ^ p2) ^ p1;
        let lo = (CRC32C_TABLES[15][(w0 & 0xFF) as usize]
            ^ CRC32C_TABLES[14][((w0 >> 8) & 0xFF) as usize])
            ^ (CRC32C_TABLES[13][((w0 >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[12][(w0 >> 24) as usize]);
        crc = lo ^ hi;
    }
    if let Some((head, tail)) = rem.split_at_checked(8) {
        let w0 = crc ^ u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let w1 = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        let hi = (CRC32C_TABLES[3][(w1 & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((w1 >> 8) & 0xFF) as usize])
            ^ (CRC32C_TABLES[1][((w1 >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[0][(w1 >> 24) as usize]);
        let lo = (CRC32C_TABLES[7][(w0 & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((w0 >> 8) & 0xFF) as usize])
            ^ (CRC32C_TABLES[5][((w0 >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[4][(w0 >> 24) as usize]);
        crc = lo ^ hi;
        rem = tail;
    }
    if let Some((head, tail)) = rem.split_at_checked(4) {
        let w0 = crc ^ u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        crc = (CRC32C_TABLES[3][(w0 & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((w0 >> 8) & 0xFF) as usize])
            ^ (CRC32C_TABLES[1][((w0 >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[0][(w0 >> 24) as usize]);
        rem = tail;
    }
    for &b in rem {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
    }
    !crc
}

/// Computes the Castagnoli CRC-32C checksum (RFC 3720 / iSCSI polynomial `0x82F63B78`).
#[inline]
pub fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Controls how [`scan_segment`] handles truncated or checksum-mismatched frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RecoveryMode {
    /// Active WAL segment recovery: treat a torn or CRC-corrupted tail frame as
    /// an incomplete crash write and return `valid_end_offset` for truncation.
    #[default]
    TruncateTail,
    /// Sealed historical segment recovery: any truncation or checksum mismatch
    /// returns an explicit [`WalFormatError`].
    Strict,
}

/// Errors produced when encoding or decoding WAL segments, snapshots, offsets, or reminders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalFormatError {
    /// `persistence_id` was empty or exceeded `u16::MAX` bytes.
    InvalidPersistenceId,
    /// Sequence number must be `>= 1` for WAL event records.
    InvalidSequenceNumber,
    /// Record or snapshot exceeded configured size limit.
    FrameTooLarge {
        /// Encoded byte length.
        len: usize,
        /// Configured limit.
        max: usize,
    },
    /// Segment or snapshot file was shorter than its fixed header.
    TruncatedHeader,
    /// Segment or snapshot magic bytes did not match expected format.
    BadMagic,
    /// Format version is unsupported.
    UnsupportedVersion(u32),
    /// Header CRC32C verification failed.
    BadHeaderChecksum,
    /// Record frame was truncated at `offset`.
    TruncatedFrame {
        /// Byte offset of the truncated frame.
        offset: usize,
    },
    /// Record or snapshot body CRC32C verification failed.
    BadChecksum {
        /// Byte offset of the corrupted frame (`0` for snapshots).
        offset: usize,
    },
    /// Unknown record kind or unsupported non-zero flags.
    InvalidFrameMeta {
        /// Byte offset of the malformed frame.
        offset: usize,
    },
    /// Embedded `persistence_id` was empty, out of bounds, or invalid UTF-8.
    InvalidUtf8Id {
        /// Byte offset of the malformed frame (`0` for snapshots).
        offset: usize,
    },
    /// One or more event tags were empty, exceeded limits, or contained invalid UTF-8.
    InvalidTag {
        /// Byte offset of the malformed frame (`0` when encoding).
        offset: usize,
    },
}

impl fmt::Display for WalFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPersistenceId => {
                f.write_str("persistence id must be non-empty and at most 65535 UTF-8 bytes")
            }
            Self::InvalidSequenceNumber => f.write_str("event sequence number must be >= 1"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame body size {len} exceeds maximum {max}")
            }
            Self::TruncatedHeader => f.write_str("truncated WAL/snapshot header"),
            Self::BadMagic => f.write_str("invalid WAL/snapshot magic bytes"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported WAL/snapshot version {v}"),
            Self::BadHeaderChecksum => f.write_str("WAL segment header checksum mismatch"),
            Self::TruncatedFrame { offset } => write!(f, "truncated WAL frame at offset {offset}"),
            Self::BadChecksum { offset } => {
                write!(f, "CRC32C checksum mismatch at offset {offset}")
            }
            Self::InvalidFrameMeta { offset } => {
                write!(f, "malformed WAL frame metadata at offset {offset}")
            }
            Self::InvalidUtf8Id { offset } => {
                write!(f, "invalid UTF-8 persistence id at offset {offset}")
            }
            Self::InvalidTag { offset } => {
                write!(f, "invalid WAL event tag at offset {offset}")
            }
        }
    }
}

impl core::error::Error for WalFormatError {}

/// Encodes the 16-byte v1 WAL segment file header.
pub fn encode_segment_header() -> [u8; WAL_SEGMENT_HEADER_LEN] {
    let mut header = [0u8; WAL_SEGMENT_HEADER_LEN];
    header[0..8].copy_from_slice(&WAL_MAGIC);
    header[8..12].copy_from_slice(&WAL_VERSION.to_le_bytes());
    let crc = crc32c(&header[0..12]);
    header[12..16].copy_from_slice(&crc.to_le_bytes());
    header
}

/// Validates a 16-byte v1 WAL segment file header.
pub fn decode_segment_header(bytes: &[u8]) -> Result<(), WalFormatError> {
    if bytes.len() < WAL_SEGMENT_HEADER_LEN {
        return Err(WalFormatError::TruncatedHeader);
    }
    if bytes[0..8] != WAL_MAGIC {
        return Err(WalFormatError::BadMagic);
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != WAL_VERSION {
        return Err(WalFormatError::UnsupportedVersion(version));
    }
    let expected_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let actual_crc = crc32c(&bytes[0..12]);
    if expected_crc != actual_crc {
        return Err(WalFormatError::BadHeaderChecksum);
    }
    Ok(())
}

/// Appends one checksummed v1 WAL event record frame to `out`.
pub fn encode_event_frame(
    persistence_id: &str,
    seq_nr: u64,
    timestamp_ns: u64,
    payload: &[u8],
    max_frame_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<usize, WalFormatError> {
    encode_frame_with_kind(
        WAL_RECORD_KIND_EVENT,
        persistence_id,
        seq_nr,
        timestamp_ns,
        payload,
        max_frame_bytes,
        out,
    )
}

/// Appends one checksummed v1 WAL tagged event record frame (`eventsByTag`) to `out`.
///
/// If `tags` is empty, encodes a standard untagged [`WalRecordKind::Event`] frame with
/// zero tag overhead. Duplicate tags are preserved only once in first-seen order.
pub fn encode_tagged_event_frame<T: AsRef<str>>(
    persistence_id: &str,
    seq_nr: u64,
    timestamp_ns: u64,
    tags: &[T],
    payload: &[u8],
    max_frame_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<usize, WalFormatError> {
    if tags.is_empty() {
        return encode_event_frame(
            persistence_id,
            seq_nr,
            timestamp_ns,
            payload,
            max_frame_bytes,
            out,
        );
    }
    if persistence_id.is_empty() || persistence_id.len() > usize::from(u16::MAX) {
        return Err(WalFormatError::InvalidPersistenceId);
    }
    if seq_nr == 0 {
        return Err(WalFormatError::InvalidSequenceNumber);
    }

    let mut unique_tags: Vec<&str> = Vec::with_capacity(tags.len());
    for t in tags {
        let s = t.as_ref();
        if s.is_empty() || s.len() > MAX_WAL_TAG_BYTES {
            return Err(WalFormatError::InvalidTag { offset: 0 });
        }
        if !unique_tags.contains(&s) {
            unique_tags.push(s);
        }
    }
    if unique_tags.len() > MAX_WAL_EVENT_TAGS {
        return Err(WalFormatError::InvalidTag { offset: 0 });
    }

    let mut tags_section_len: usize = 2;
    for s in &unique_tags {
        tags_section_len = tags_section_len
            .checked_add(2)
            .and_then(|n| n.checked_add(s.len()))
            .ok_or(WalFormatError::FrameTooLarge {
                len: usize::MAX,
                max: max_frame_bytes,
            })?;
    }

    let id_bytes = persistence_id.as_bytes();
    let body_len = WAL_RECORD_META_LEN
        .checked_add(id_bytes.len())
        .and_then(|n| n.checked_add(tags_section_len))
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(WalFormatError::FrameTooLarge {
            len: usize::MAX,
            max: max_frame_bytes,
        })?;
    if body_len > max_frame_bytes || body_len > u32::MAX as usize {
        return Err(WalFormatError::FrameTooLarge {
            len: body_len,
            max: max_frame_bytes,
        });
    }

    let start = out.len();
    let total_len = WAL_FRAME_HEADER_LEN + body_len;
    out.reserve(total_len);
    let mut prefix = [0u8; WAL_FRAME_HEADER_LEN + WAL_RECORD_META_LEN];
    prefix[0..4].copy_from_slice(&(body_len as u32).to_le_bytes());
    prefix[8] = WAL_RECORD_KIND_TAGGED_EVENT;
    prefix[9] = 0u8;
    prefix[10..12].copy_from_slice(&(id_bytes.len() as u16).to_le_bytes());
    prefix[12..20].copy_from_slice(&seq_nr.to_le_bytes());
    prefix[20..28].copy_from_slice(&timestamp_ns.to_le_bytes());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(&(unique_tags.len() as u16).to_le_bytes());
    for s in &unique_tags {
        out.extend_from_slice(&(s.len() as u16).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out.extend_from_slice(payload);

    let crc = crc32c(&out[start + WAL_FRAME_HEADER_LEN..]);
    out[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
    debug_assert_eq!(out.len() - start, total_len);
    Ok(total_len)
}

/// Appends one checksummed v1 WAL `DeleteTo` retention watermark frame to `out`.
pub fn encode_delete_marker_frame(
    persistence_id: &str,
    to_seq_nr: u64,
    timestamp_ns: u64,
    max_frame_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<usize, WalFormatError> {
    encode_frame_with_kind(
        WAL_RECORD_KIND_DELETE_TO,
        persistence_id,
        to_seq_nr,
        timestamp_ns,
        &[],
        max_frame_bytes,
        out,
    )
}

fn encode_frame_with_kind(
    kind: u8,
    persistence_id: &str,
    seq_nr: u64,
    timestamp_ns: u64,
    payload: &[u8],
    max_frame_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<usize, WalFormatError> {
    if persistence_id.is_empty() || persistence_id.len() > usize::from(u16::MAX) {
        return Err(WalFormatError::InvalidPersistenceId);
    }
    if seq_nr == 0 {
        return Err(WalFormatError::InvalidSequenceNumber);
    }
    let id_bytes = persistence_id.as_bytes();
    let body_len = WAL_RECORD_META_LEN
        .checked_add(id_bytes.len())
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(WalFormatError::FrameTooLarge {
            len: usize::MAX,
            max: max_frame_bytes,
        })?;
    if body_len > max_frame_bytes || body_len > u32::MAX as usize {
        return Err(WalFormatError::FrameTooLarge {
            len: body_len,
            max: max_frame_bytes,
        });
    }

    let start = out.len();
    let total_len = WAL_FRAME_HEADER_LEN + body_len;
    out.reserve(total_len);
    let mut prefix = [0u8; WAL_FRAME_HEADER_LEN + WAL_RECORD_META_LEN];
    prefix[0..4].copy_from_slice(&(body_len as u32).to_le_bytes());
    prefix[8] = kind;
    prefix[9] = 0u8;
    prefix[10..12].copy_from_slice(&(id_bytes.len() as u16).to_le_bytes());
    prefix[12..20].copy_from_slice(&seq_nr.to_le_bytes());
    prefix[20..28].copy_from_slice(&timestamp_ns.to_le_bytes());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(payload);

    let crc = crc32c(&out[start + WAL_FRAME_HEADER_LEN..]);
    out[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
    debug_assert_eq!(out.len() - start, total_len);
    Ok(total_len)
}

/// Zero-copy iterator over validated UTF-8 tags attached to a [`DecodedWalFrame`].
#[derive(Clone, Debug)]
pub struct WalTagIter<'a> {
    remaining: u16,
    bytes: &'a [u8],
}

impl<'a> Iterator for WalTagIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.bytes.len() < 2 {
            return None;
        }
        let len = u16::from_le_bytes([self.bytes[0], self.bytes[1]]) as usize;
        if self.bytes.len() < 2 + len {
            self.remaining = 0;
            return None;
        }
        let tag_bytes = &self.bytes[2..2 + len];
        self.bytes = &self.bytes[2 + len..];
        self.remaining -= 1;
        core::str::from_utf8(tag_bytes).ok()
    }
}

/// Zero-copy view of one decoded WAL record frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedWalFrame<'a> {
    /// Record kind (`Event`, `TaggedEvent`, or `DeleteTo` watermark).
    pub kind: WalRecordKind,
    /// UTF-8 persistence identifier of the owning entity.
    pub persistence_id: &'a str,
    /// Monotonic 1-based entity sequence number.
    pub seq_nr: u64,
    /// Event timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Raw validated tag section bytes (empty for untagged records).
    pub tags_bytes: &'a [u8],
    /// Raw encoded event payload bytes.
    pub payload: &'a [u8],
    /// Byte offset of the start of this frame within the segment file.
    pub frame_offset: usize,
    /// Total byte length of this frame (`8 + body_len`).
    pub frame_len: usize,
}

impl<'a> DecodedWalFrame<'a> {
    /// Iterates over the validated UTF-8 projection tags attached to this frame.
    pub fn tags(&self) -> WalTagIter<'a> {
        if self.tags_bytes.len() < 2 {
            return WalTagIter {
                remaining: 0,
                bytes: &[],
            };
        }
        let count = u16::from_le_bytes([self.tags_bytes[0], self.tags_bytes[1]]);
        WalTagIter {
            remaining: count,
            bytes: &self.tags_bytes[2..],
        }
    }
}

/// Outcome of scanning a full WAL segment buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalScanResult<'a> {
    /// All valid frames decoded in file order.
    pub frames: Vec<DecodedWalFrame<'a>>,
    /// Byte offset immediately following the last valid frame (or segment header if empty).
    pub valid_end_offset: usize,
    /// Number of torn/corrupted trailing bytes discarded under [`RecoveryMode::TruncateTail`].
    pub truncated_tail_bytes: usize,
}

/// Decodes a single standalone frame slice (used for indexed random reads by offset & length).
pub fn decode_single_frame<'a>(
    frame_bytes: &'a [u8],
    frame_offset: usize,
    max_frame_bytes: usize,
) -> Result<DecodedWalFrame<'a>, WalFormatError> {
    if frame_bytes.len() < WAL_FRAME_HEADER_LEN {
        return Err(WalFormatError::TruncatedFrame {
            offset: frame_offset,
        });
    }
    let body_len = u32::from_le_bytes([
        frame_bytes[0],
        frame_bytes[1],
        frame_bytes[2],
        frame_bytes[3],
    ]) as usize;
    if body_len > max_frame_bytes {
        return Err(WalFormatError::FrameTooLarge {
            len: body_len,
            max: max_frame_bytes,
        });
    }
    if body_len < WAL_RECORD_META_LEN {
        return Err(WalFormatError::InvalidFrameMeta {
            offset: frame_offset,
        });
    }
    let total_len = WAL_FRAME_HEADER_LEN
        .checked_add(body_len)
        .ok_or(WalFormatError::FrameTooLarge {
            len: body_len,
            max: max_frame_bytes,
        })?;
    if frame_bytes.len() < total_len {
        return Err(WalFormatError::TruncatedFrame {
            offset: frame_offset,
        });
    }

    let expected_crc = u32::from_le_bytes([
        frame_bytes[4],
        frame_bytes[5],
        frame_bytes[6],
        frame_bytes[7],
    ]);
    let body = &frame_bytes[WAL_FRAME_HEADER_LEN..total_len];
    if crc32c(body) != expected_crc {
        return Err(WalFormatError::BadChecksum {
            offset: frame_offset,
        });
    }

    let kind = match body[0] {
        WAL_RECORD_KIND_EVENT => WalRecordKind::Event,
        WAL_RECORD_KIND_DELETE_TO => WalRecordKind::DeleteTo,
        WAL_RECORD_KIND_TAGGED_EVENT => WalRecordKind::TaggedEvent,
        _ => {
            return Err(WalFormatError::InvalidFrameMeta {
                offset: frame_offset,
            });
        }
    };
    let flags = body[1];
    if flags != 0 {
        return Err(WalFormatError::InvalidFrameMeta {
            offset: frame_offset,
        });
    }
    let id_len = u16::from_le_bytes([body[2], body[3]]) as usize;
    if id_len == 0 {
        return Err(WalFormatError::InvalidUtf8Id {
            offset: frame_offset,
        });
    }
    let id_end = WAL_RECORD_META_LEN
        .checked_add(id_len)
        .ok_or(WalFormatError::InvalidFrameMeta {
            offset: frame_offset,
        })?;
    if id_end > body.len() {
        return Err(WalFormatError::InvalidFrameMeta {
            offset: frame_offset,
        });
    }

    let seq_nr = u64::from_le_bytes([
        body[4], body[5], body[6], body[7], body[8], body[9], body[10], body[11],
    ]);
    if seq_nr == 0 {
        return Err(WalFormatError::InvalidFrameMeta {
            offset: frame_offset,
        });
    }
    let timestamp_ns = u64::from_le_bytes([
        body[12], body[13], body[14], body[15], body[16], body[17], body[18], body[19],
    ]);
    let persistence_id = core::str::from_utf8(&body[WAL_RECORD_META_LEN..id_end]).map_err(|_| {
        WalFormatError::InvalidUtf8Id {
            offset: frame_offset,
        }
    })?;

    let (tags_bytes, payload) = if kind == WalRecordKind::TaggedEvent {
        let rem = &body[id_end..];
        if rem.len() < 2 {
            return Err(WalFormatError::InvalidFrameMeta {
                offset: frame_offset,
            });
        }
        let tag_count = u16::from_le_bytes([rem[0], rem[1]]) as usize;
        if tag_count > MAX_WAL_EVENT_TAGS {
            return Err(WalFormatError::InvalidTag {
                offset: frame_offset,
            });
        }
        let mut cursor = 2usize;
        for _ in 0..tag_count {
            let next_len_end = cursor
                .checked_add(2)
                .ok_or(WalFormatError::InvalidFrameMeta {
                    offset: frame_offset,
                })?;
            if next_len_end > rem.len() {
                return Err(WalFormatError::InvalidFrameMeta {
                    offset: frame_offset,
                });
            }
            let tag_len = u16::from_le_bytes([rem[cursor], rem[cursor + 1]]) as usize;
            if tag_len == 0 || tag_len > MAX_WAL_TAG_BYTES {
                return Err(WalFormatError::InvalidTag {
                    offset: frame_offset,
                });
            }
            let tag_end = next_len_end
                .checked_add(tag_len)
                .ok_or(WalFormatError::InvalidFrameMeta {
                    offset: frame_offset,
                })?;
            if tag_end > rem.len() {
                return Err(WalFormatError::InvalidFrameMeta {
                    offset: frame_offset,
                });
            }
            if core::str::from_utf8(&rem[next_len_end..tag_end]).is_err() {
                return Err(WalFormatError::InvalidTag {
                    offset: frame_offset,
                });
            }
            cursor = tag_end;
        }
        (&rem[..cursor], &rem[cursor..])
    } else {
        (&[][..], &body[id_end..])
    };

    Ok(DecodedWalFrame {
        kind,
        persistence_id,
        seq_nr,
        timestamp_ns,
        tags_bytes,
        payload,
        frame_offset,
        frame_len: total_len,
    })
}

/// Scans an entire WAL segment buffer from offset 0.
///
/// Under [`RecoveryMode::TruncateTail`], any truncated or CRC-mismatched frame stops
/// scanning cleanly at the last valid frame boundary so the active segment can be
/// truncated safely. Under [`RecoveryMode::Strict`], any error fails immediately.
pub fn scan_segment<'a>(
    bytes: &'a [u8],
    max_frame_bytes: usize,
    mode: RecoveryMode,
) -> Result<WalScanResult<'a>, WalFormatError> {
    decode_segment_header(bytes)?;

    let mut frames = Vec::new();
    let mut offset = WAL_SEGMENT_HEADER_LEN;

    while offset < bytes.len() {
        match decode_single_frame(&bytes[offset..], offset, max_frame_bytes) {
            Ok(frame) => {
                offset += frame.frame_len;
                frames.push(frame);
            }
            Err(err) => match mode {
                RecoveryMode::TruncateTail => {
                    return Ok(WalScanResult {
                        frames,
                        valid_end_offset: offset,
                        truncated_tail_bytes: bytes.len() - offset,
                    });
                }
                RecoveryMode::Strict => return Err(err),
            },
        }
    }

    Ok(WalScanResult {
        frames,
        valid_end_offset: offset,
        truncated_tail_bytes: 0,
    })
}

/// Encodes one checksummed v1 snapshot file into `out`.
pub fn encode_snapshot(
    persistence_id: &str,
    seq_nr: u64,
    timestamp_ns: u64,
    payload: &[u8],
    max_snapshot_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<usize, WalFormatError> {
    if persistence_id.is_empty() || persistence_id.len() > usize::from(u16::MAX) {
        return Err(WalFormatError::InvalidPersistenceId);
    }
    let id_bytes = persistence_id.as_bytes();
    let body_len = SNAPSHOT_META_LEN
        .checked_add(id_bytes.len())
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(WalFormatError::FrameTooLarge {
            len: usize::MAX,
            max: max_snapshot_bytes,
        })?;
    if body_len > max_snapshot_bytes {
        return Err(WalFormatError::FrameTooLarge {
            len: body_len,
            max: max_snapshot_bytes,
        });
    }

    let start = out.len();
    out.reserve(SNAPSHOT_HEADER_LEN + body_len);
    let mut prefix = [0u8; SNAPSHOT_HEADER_LEN + SNAPSHOT_META_LEN];
    prefix[0..8].copy_from_slice(&SNAPSHOT_MAGIC);
    prefix[8..12].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    prefix[16..24].copy_from_slice(&seq_nr.to_le_bytes());
    prefix[24..32].copy_from_slice(&timestamp_ns.to_le_bytes());
    prefix[32..34].copy_from_slice(&(id_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(payload);

    let crc = crc32c(&out[start + SNAPSHOT_HEADER_LEN..]);
    out[start + 12..start + 16].copy_from_slice(&crc.to_le_bytes());
    Ok(out.len() - start)
}

/// Zero-copy view of one decoded v1 snapshot file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedSnapshot<'a> {
    /// UTF-8 persistence identifier embedded inside the snapshot.
    pub persistence_id: &'a str,
    /// Sequence number at which this snapshot was taken.
    pub seq_nr: u64,
    /// Snapshot creation timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Raw encoded snapshot state bytes.
    pub payload: &'a [u8],
}

/// Decodes and checksum-verifies a v1 snapshot file buffer.
pub fn decode_snapshot<'a>(
    bytes: &'a [u8],
    max_snapshot_bytes: usize,
) -> Result<DecodedSnapshot<'a>, WalFormatError> {
    if bytes.len() < SNAPSHOT_HEADER_LEN {
        return Err(WalFormatError::TruncatedHeader);
    }
    if bytes[0..8] != SNAPSHOT_MAGIC {
        return Err(WalFormatError::BadMagic);
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != SNAPSHOT_VERSION {
        return Err(WalFormatError::UnsupportedVersion(version));
    }
    let body = &bytes[SNAPSHOT_HEADER_LEN..];
    if body.len() > max_snapshot_bytes {
        return Err(WalFormatError::FrameTooLarge {
            len: body.len(),
            max: max_snapshot_bytes,
        });
    }
    if body.len() < SNAPSHOT_META_LEN {
        return Err(WalFormatError::TruncatedFrame { offset: 0 });
    }
    let expected_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if crc32c(body) != expected_crc {
        return Err(WalFormatError::BadChecksum { offset: 0 });
    }
    let seq_nr = u64::from_le_bytes([
        body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
    ]);
    let timestamp_ns = u64::from_le_bytes([
        body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
    ]);
    let id_len = u16::from_le_bytes([body[16], body[17]]) as usize;
    if id_len == 0 {
        return Err(WalFormatError::InvalidUtf8Id { offset: 0 });
    }
    let id_end = SNAPSHOT_META_LEN
        .checked_add(id_len)
        .ok_or(WalFormatError::InvalidFrameMeta { offset: 0 })?;
    if id_end > body.len() {
        return Err(WalFormatError::InvalidFrameMeta { offset: 0 });
    }
    let persistence_id =
        core::str::from_utf8(&body[SNAPSHOT_META_LEN..id_end]).map_err(|_| {
            WalFormatError::InvalidUtf8Id { offset: 0 }
        })?;
    Ok(DecodedSnapshot {
        persistence_id,
        seq_nr,
        timestamp_ns,
        payload: &body[id_end..],
    })
}

/// Encodes an identifier into an injective, path-traversal-safe lowercase hex string.
pub fn encode_id_hex(id: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(id.len() * 2);
    for &b in id.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Encodes a 32-byte CRC32C-verified projection offset checkpoint `(segment_id, position)`.
pub fn encode_offset_file(segment_id: u64, position: u64) -> [u8; OFFSET_FILE_LEN] {
    let mut buf = [0u8; OFFSET_FILE_LEN];
    buf[0..8].copy_from_slice(&OFFSET_MAGIC);
    buf[8..12].copy_from_slice(&OFFSET_VERSION.to_le_bytes());
    buf[12..20].copy_from_slice(&segment_id.to_le_bytes());
    buf[20..28].copy_from_slice(&position.to_le_bytes());
    let crc = crc32c(&buf[0..28]);
    buf[28..32].copy_from_slice(&crc.to_le_bytes());
    buf
}

/// Decodes and CRC32C-verifies a 32-byte projection offset checkpoint file.
pub fn decode_offset_file(bytes: &[u8]) -> Result<(u64, u64), WalFormatError> {
    if bytes.len() < OFFSET_FILE_LEN {
        return Err(WalFormatError::TruncatedHeader);
    }
    if bytes.len() > OFFSET_FILE_LEN {
        return Err(WalFormatError::FrameTooLarge {
            len: bytes.len(),
            max: OFFSET_FILE_LEN,
        });
    }
    if bytes[0..8] != OFFSET_MAGIC {
        return Err(WalFormatError::BadMagic);
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != OFFSET_VERSION {
        return Err(WalFormatError::UnsupportedVersion(version));
    }
    let expected_crc = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
    if crc32c(&bytes[0..28]) != expected_crc {
        return Err(WalFormatError::BadChecksum { offset: 0 });
    }
    let segment_id = u64::from_le_bytes([
        bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
    ]);
    let position = u64::from_le_bytes([
        bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
    ]);
    Ok((segment_id, position))
}

/// Produces a path-traversal-safe, bounded-length filename stem for a projection offset checkpoint.
pub fn offset_filename_stem(projection_name: &str) -> String {
    if projection_name.len() <= 100 {
        let mut s = String::with_capacity(4 + projection_name.len() * 2);
        s.push_str("off-");
        s.push_str(&encode_id_hex(projection_name));
        return s;
    }

    let h1 = fnv1a_64_seeded(projection_name.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let h2 = fnv1a_64_seeded(projection_name.as_bytes(), 0x1000_0000_01b3_9e37);
    let mut s = String::with_capacity(48);
    s.push_str("off-h-");
    push_hex_u64(&mut s, h1);
    push_hex_u64(&mut s, h2);
    s.push('-');
    push_hex_u64(&mut s, projection_name.len() as u64);
    s
}

/// Produces a path-traversal-safe, bounded-length (`<= 210` bytes) filename stem for `id`
/// so snapshot files never hit Linux `NAME_MAX` (`255` bytes) even for very long IDs.
pub fn snapshot_filename_stem(id: &str) -> String {
    if id.len() <= 100 {
        let mut s = String::with_capacity(5 + id.len() * 2);
        s.push_str("snap-");
        s.push_str(&encode_id_hex(id));
        return s;
    }

    let h1 = fnv1a_64_seeded(id.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let h2 = fnv1a_64_seeded(id.as_bytes(), 0x1000_0000_01b3_9e37);
    let mut s = String::with_capacity(48);
    s.push_str("snap-h-");
    push_hex_u64(&mut s, h1);
    push_hex_u64(&mut s, h2);
    s.push('-');
    push_hex_u64(&mut s, id.len() as u64);
    s
}

fn fnv1a_64_seeded(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn push_hex_u64(out: &mut String, val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in (0..16).rev() {
        let nibble = ((val >> (shift * 4)) & 0x0F) as usize;
        out.push(HEX[nibble] as char);
    }
}
