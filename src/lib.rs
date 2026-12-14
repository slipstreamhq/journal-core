//! Pure-Rust, runtime-agnostic `#![no_std]` + `alloc` event-sourcing WAL framing,
//! Orleans-style durable reminders, and sequential CQRS `eventsByTag` projections.
//!
//! - [`wal`]: Zero-copy CRC32C WAL segment/frame/snapshot/offset codecs, torn-tail
//!   recovery, and path-traversal-safe bounded filename stems.
//! - [`reminders`]: Durable reminder records, CRC32C snapshot codec, zero-catchup-storm
//!   periodic cadence advancement, and `!Send`-friendly [`ReminderScheduler`].
//! - [`projection`]: Monotonic [`ProjectionOffset`], tagged event envelopes, offset
//!   checkpoints, and at-least-once sequential [`ProjectionRunner`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod projection;
pub mod reminders;
pub mod wal;

pub use crate::{
    projection::{
        InMemoryOffsetStore, ProjectionConfig, ProjectionError, ProjectionHandler,
        ProjectionOffset, ProjectionOffsetStore, ProjectionRunner, TaggedEventEnvelope,
        TaggedEventStream,
    },
    reminders::{
        InMemoryReminderStore, MAX_REMINDER_KEY_BYTES, MAX_REMINDER_NAME_BYTES,
        MAX_REMINDER_PAYLOAD_BYTES, MAX_REMINDERS_PER_STORE, REMINDER_FILE_MAGIC,
        REMINDER_FILE_VERSION, REMINDER_HEADER_LEN, ReminderRecord, ReminderScheduler,
        ReminderStore, ReminderStoreError, ReminderTick, advance_periodic_due,
        decode_reminders_snapshot, encode_reminders_snapshot,
    },
    wal::{
        DEFAULT_MAX_FRAME_BYTES, DecodedSnapshot, DecodedWalFrame, MAX_WAL_EVENT_TAGS,
        MAX_WAL_TAG_BYTES, OFFSET_FILE_LEN, OFFSET_MAGIC, OFFSET_VERSION, RecoveryMode,
        SNAPSHOT_HEADER_LEN, SNAPSHOT_MAGIC, SNAPSHOT_META_LEN, SNAPSHOT_VERSION,
        WAL_FRAME_HEADER_LEN, WAL_MAGIC, WAL_RECORD_KIND_DELETE_TO, WAL_RECORD_KIND_EVENT,
        WAL_RECORD_KIND_TAGGED_EVENT, WAL_RECORD_META_LEN, WAL_SEGMENT_HEADER_LEN, WAL_VERSION,
        WalFormatError, WalRecordKind, WalScanResult, WalTagIter, crc32c, crc32c_update,
        decode_offset_file, decode_segment_header, decode_single_frame, decode_snapshot,
        encode_delete_marker_frame, encode_event_frame, encode_id_hex, encode_offset_file,
        encode_segment_header, encode_snapshot, encode_tagged_event_frame, offset_filename_stem,
        scan_segment, snapshot_filename_stem,
    },
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(32)]
    fn kani_wal_frame_and_segment_header_bounds() {
        let short_buf: [u8; 27] = kani::any();
        let short_len: usize = kani::any();
        kani::assume(short_len <= short_buf.len());
        let offset: usize = kani::any();
        let max_frame_bytes: usize = kani::any();
        kani::assume(max_frame_bytes <= DEFAULT_MAX_FRAME_BYTES);
        assert!(decode_single_frame(&short_buf[..short_len], offset, max_frame_bytes).is_err());

        let short_seg: [u8; WAL_SEGMENT_HEADER_LEN - 1] = kani::any();
        let seg_len: usize = kani::any();
        kani::assume(seg_len <= short_seg.len());
        assert!(decode_segment_header(&short_seg[..seg_len]).is_err());

        let valid_seg = encode_segment_header();
        assert!(decode_segment_header(&valid_seg).is_ok());

        let flip_idx: usize = kani::any();
        let flip_bit: u8 = kani::any();
        kani::assume(flip_idx < WAL_SEGMENT_HEADER_LEN && flip_bit < 8);
        let mut corrupted = valid_seg;
        corrupted[flip_idx] ^= 1u8 << flip_bit;
        assert!(decode_segment_header(&corrupted).is_err());
    }

    #[kani::proof]
    #[kani::unwind(36)]
    fn kani_wal_offset_file_codec_soundness() {
        let short: [u8; OFFSET_FILE_LEN - 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= short.len());
        assert!(decode_offset_file(&short[..len]).is_err());

        let encoded = encode_offset_file(7, 4096);
        assert_eq!(decode_offset_file(&encoded), Ok((7, 4096)));

        let idx: usize = kani::any();
        let bit: u8 = kani::any();
        kani::assume(idx < OFFSET_FILE_LEN && bit < 8);
        let mut corrupted = encoded;
        corrupted[idx] ^= 1u8 << bit;
        assert!(decode_offset_file(&corrupted).is_err());
    }

    #[kani::proof]
    fn kani_reminder_periodic_cadence_no_catchup_storm() {
        let prev_zero: u64 = kani::any();
        let now_zero: u64 = kani::any();
        assert_eq!(
            advance_periodic_due(prev_zero, 0, now_zero),
            now_zero.saturating_add(1)
        );

        let prev: u8 = kani::any();
        let now: u8 = kani::any();
        let period: u8 = kani::any();
        kani::assume(period >= 1 && period <= 16);
        let next = advance_periodic_due(u64::from(prev), u64::from(period), u64::from(now));
        assert!(next > u64::from(now));
        if now >= prev {
            assert!(next <= u64::from(now) + u64::from(period));
            assert_eq!((next - u64::from(prev)) % u64::from(period), 0);
        } else {
            assert_eq!(next, u64::from(prev) + u64::from(period));
        }
    }
}
