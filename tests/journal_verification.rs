//! Unit, hostile-fuzz, async scheduler/projection recovery, and Stateright BFS tests
//! for `journal-core`.

use std::{cell::RefCell, convert::Infallible, rc::Rc};

use futures_lite::future::block_on;
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, InMemoryOffsetStore, InMemoryReminderStore, ProjectionConfig,
    ProjectionError, ProjectionHandler, ProjectionOffset, ProjectionRunner, RecoveryMode,
    ReminderRecord, ReminderScheduler, TaggedEventEnvelope, TaggedEventStream, WalFormatError,
    WalRecordKind, advance_periodic_due, crc32c, crc32c_update, decode_offset_file,
    decode_reminders_snapshot, decode_single_frame, decode_snapshot, encode_delete_marker_frame,
    encode_event_frame, encode_offset_file, encode_reminders_snapshot, encode_segment_header,
    encode_snapshot, encode_tagged_event_frame, offset_filename_stem, scan_segment,
    snapshot_filename_stem,
};
use stateright::{Checker, Model, Property};

#[test]
fn crc32c_slicing_matches_rfc3720_vectors_and_bitwise_oracle() {
    fn bitwise_crc32c_update(current: u32, bytes: &[u8]) -> u32 {
        const POLY: u32 = 0x82F6_3B78;
        let mut crc = !current;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ POLY;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    // RFC 3720 Appendix B.4 / standard Castagnoli test vectors.
    assert_eq!(crc32c(b""), 0x0000_0000);
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(crc32c(&[0x00u8; 32]), 0x8a91_36aa);
    assert_eq!(crc32c(&[0xffu8; 32]), 0x62a8_ab43);
    let ascending: Vec<u8> = (0u8..32).collect();
    assert_eq!(crc32c(&ascending), 0x46dd_794e);
    let descending: Vec<u8> = (0u8..32).rev().collect();
    assert_eq!(crc32c(&descending), 0x113f_db5c);
    let iscsi_pdu: [u8; 48] = [
        0x01, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00,
        0x00, 0x18, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    assert_eq!(crc32c(&iscsi_pdu), 0xd996_3a56);

    // Deterministic pseudo-random buffer for differential oracle checks.
    let mut seed: u64 = 0x517c_c1b7_2722_0a95;
    let mut buf = vec![0u8; 8192 + 16];
    for b in &mut buf {
        seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        *b = (seed >> 24) as u8;
    }

    // Check every length 0..=129 across all 8 sub-word alignments and non-zero initial states.
    for align in 0..8 {
        for len in 0..=129 {
            let slice = &buf[align..align + len];
            let expected = bitwise_crc32c_update(0, slice);
            assert_eq!(crc32c(slice), expected, "align={align} len={len}");

            let init = ((align as u32) << 24) ^ ((len as u32).wrapping_mul(0x9e37_79b9));
            assert_eq!(
                crc32c_update(init, slice),
                bitwise_crc32c_update(init, slice),
                "init={init:#x} align={align} len={len}"
            );
        }
    }

    // Check 8 KiB payload and incremental chunked updates across odd split sizes.
    let full = &buf[3..3 + 8192];
    let expected_full = bitwise_crc32c_update(0, full);
    assert_eq!(crc32c(full), expected_full);
    for split in [1usize, 3, 4, 5, 7, 8, 9, 13, 16, 31, 64, 127] {
        let mut acc = 0u32;
        for chunk in full.chunks(split) {
            acc = crc32c_update(acc, chunk);
        }
        assert_eq!(acc, expected_full, "chunk split={split}");
    }
}

#[test]
fn wal_crc32c_segments_torn_tail_snapshots_offsets_and_stems() {
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(
        crc32c_update(crc32c_update(0, b"1234"), b"56789"),
        0xe306_9283
    );

    let mut seg = Vec::new();
    seg.extend_from_slice(&encode_segment_header());
    encode_event_frame("acct:1", 1, 100, b"open", DEFAULT_MAX_FRAME_BYTES, &mut seg).unwrap();
    encode_tagged_event_frame(
        "acct:1",
        2,
        200,
        &["orders", "vip", "orders"],
        b"deposit",
        DEFAULT_MAX_FRAME_BYTES,
        &mut seg,
    )
    .unwrap();
    encode_delete_marker_frame("acct:1", 1, 300, DEFAULT_MAX_FRAME_BYTES, &mut seg).unwrap();

    let clean = scan_segment(&seg, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::Strict).unwrap();
    assert_eq!(clean.frames.len(), 3);
    assert_eq!(clean.frames[0].kind, WalRecordKind::Event);
    assert_eq!(clean.frames[1].kind, WalRecordKind::TaggedEvent);
    assert_eq!(
        clean.frames[1].tags().collect::<Vec<_>>(),
        vec!["orders", "vip"]
    );
    assert_eq!(clean.frames[2].kind, WalRecordKind::DeleteTo);
    assert_eq!(clean.truncated_tail_bytes, 0);

    // Torn tail truncates cleanly under TruncateTail and errors under Strict.
    let mut torn = seg.clone();
    torn.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let rec = scan_segment(&torn, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail).unwrap();
    assert_eq!(rec.frames.len(), 3);
    assert_eq!(rec.valid_end_offset, seg.len());
    assert_eq!(rec.truncated_tail_bytes, 4);
    assert!(scan_segment(&torn, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::Strict).is_err());

    // Snapshot round-trip & corruption check.
    let mut snap = Vec::new();
    encode_snapshot("acct:1", 42, 999, b"state-bytes", DEFAULT_MAX_FRAME_BYTES, &mut snap)
        .unwrap();
    let dec_snap = decode_snapshot(&snap, DEFAULT_MAX_FRAME_BYTES).unwrap();
    assert_eq!(dec_snap.persistence_id, "acct:1");
    assert_eq!(dec_snap.seq_nr, 42);
    assert_eq!(dec_snap.payload, b"state-bytes");
    snap[20] ^= 1;
    assert!(matches!(
        decode_snapshot(&snap, DEFAULT_MAX_FRAME_BYTES),
        Err(WalFormatError::BadChecksum { .. })
    ));

    // Offset file round-trip.
    let off = encode_offset_file(9, 8192);
    assert_eq!(decode_offset_file(&off), Ok((9, 8192)));

    // Safe filename stems are bounded even for adversarial paths.
    let long_id = "../".repeat(200);
    let snap_stem = snapshot_filename_stem(&long_id);
    let off_stem = offset_filename_stem(&long_id);
    assert!(snap_stem.len() <= 210 && !snap_stem.contains('/'));
    assert!(off_stem.len() <= 210 && !off_stem.contains('/'));
}

#[test]
fn reminders_snapshot_codec_and_scheduler_recovery() {
    let records = vec![
        ReminderRecord {
            entity_key: b"k1".to_vec(),
            name: String::from("once"),
            due_at_ms: 100,
            period_ms: None,
            payload: b"p1".to_vec(),
        },
        ReminderRecord {
            entity_key: b"k2".to_vec(),
            name: String::from("periodic"),
            due_at_ms: 50,
            period_ms: Some(25),
            payload: b"p2".to_vec(),
        },
    ];
    let mut encoded = Vec::new();
    encode_reminders_snapshot(&records, &mut encoded).unwrap();
    assert_eq!(decode_reminders_snapshot(&encoded).unwrap(), records);

    // Zero catch-up storm: 1000ms downtime jumps directly to next phase-locked future slot.
    assert_eq!(advance_periodic_due(50, 25, 1_000), 1_025);

    let store = InMemoryReminderStore::new();
    block_on(async {
        let mut sched = ReminderScheduler::open(store.clone()).await.unwrap();
        sched
            .register_once(b"e1".to_vec(), "billing", 100, b"inv1".to_vec())
            .await
            .unwrap();
        sched
            .register_periodic(b"e2".to_vec(), "heartbeat", 100, 50, b"hb".to_vec())
            .await
            .unwrap();

        // Fail delivery for e1 -> must remain persisted for retry; e2 succeeds and reschedules.
        let mut delivered = Vec::new();
        let n = sched
            .poll_due(210, |key, tick| {
                let fail = key == b"e1";
                if !fail {
                    delivered.push((key.to_vec(), tick.name.clone()));
                }
                async move { if fail { Err("transient") } else { Ok(()) } }
            })
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(delivered.len(), 1);

        // Cold restart reloads both: e1 still due at 100, e2 rescheduled to 250.
        let mut restarted = ReminderScheduler::open(store).await.unwrap();
        assert_eq!(restarted.len(), 2);
        assert_eq!(restarted.list_for_entity(b"e2")[0].due_at_ms, 250);
        let n2 = restarted
            .poll_due(150, |_, _| async { Ok::<(), ()>(()) })
            .await
            .unwrap();
        assert_eq!(n2, 1);
        assert_eq!(restarted.len(), 1);
    });
}

#[derive(Clone)]
struct VecStream {
    events: Rc<RefCell<Vec<TaggedEventEnvelope<String, u32>>>>,
}

impl TaggedEventStream<String, u32> for VecStream {
    type Error = Infallible;

    async fn load_events_by_tag(
        &self,
        tag: &str,
        after_offset: Option<ProjectionOffset>,
        limit: usize,
    ) -> Result<Vec<TaggedEventEnvelope<String, u32>>, Infallible> {
        Ok(self
            .events
            .borrow()
            .iter()
            .filter(|e| {
                e.tags.iter().any(|t| t == tag) && after_offset.is_none_or(|a| e.offset > a)
            })
            .take(limit)
            .cloned()
            .collect())
    }
}

struct FailOnValueHandler {
    fail_value: Option<u32>,
    seen: Vec<u32>,
}

impl ProjectionHandler<String, u32> for FailOnValueHandler {
    type Error = &'static str;

    async fn handle(
        &mut self,
        envelope: TaggedEventEnvelope<String, u32>,
    ) -> Result<(), &'static str> {
        if self.fail_value == Some(envelope.event) {
            return Err("boom");
        }
        self.seen.push(envelope.event);
        Ok(())
    }
}

#[test]
fn projection_runner_checkpoints_before_failure_and_recovers_cleanly() {
    let events = Rc::new(RefCell::new(vec![
        TaggedEventEnvelope {
            offset: ProjectionOffset::new(1, 16),
            persistence_id: String::from("e1"),
            seq_nr: 1,
            timestamp_ns: 1,
            tags: vec![String::from("orders")],
            event: 10,
        },
        TaggedEventEnvelope {
            offset: ProjectionOffset::new(1, 64),
            persistence_id: String::from("e1"),
            seq_nr: 2,
            timestamp_ns: 2,
            tags: vec![String::from("orders")],
            event: 20,
        },
        TaggedEventEnvelope {
            offset: ProjectionOffset::new(1, 112),
            persistence_id: String::from("e2"),
            seq_nr: 1,
            timestamp_ns: 3,
            tags: vec![String::from("orders")],
            event: 30,
        },
    ]));

    let offsets = InMemoryOffsetStore::new();
    let stream = VecStream { events };

    block_on(async {
        let mut runner = ProjectionRunner::new(
            "orders-view",
            "orders",
            stream.clone(),
            offsets.clone(),
            FailOnValueHandler {
                fail_value: Some(20),
                seen: Vec::new(),
            },
            ProjectionConfig::default().with_save_offset_every(4),
        );
        let err = runner.run_until_idle().await.unwrap_err();
        assert_eq!(
            err,
            ProjectionError::Handler {
                offset: ProjectionOffset::new(1, 64),
                error: "boom",
            }
        );
        // Event 10 was checkpointed before returning Handler error on 20!
        assert_eq!(offsets.get("orders-view"), Some(ProjectionOffset::new(1, 16)));

        // Restart without fault: resumes cleanly at 20 and processes 20 + 30.
        let mut recovered = ProjectionRunner::new(
            "orders-view",
            "orders",
            stream,
            offsets.clone(),
            FailOnValueHandler {
                fail_value: None,
                seen: Vec::new(),
            },
            ProjectionConfig::default(),
        );
        assert_eq!(recovered.run_until_idle().await.unwrap(), 2);
        assert_eq!(recovered.handler().seen, vec![20, 30]);
        assert_eq!(
            offsets.get("orders-view"),
            Some(ProjectionOffset::new(1, 112))
        );
    });
}

#[test]
fn hostile_binary_fuzz_wal_snapshot_offset_and_reminders() {
    let mut seed: u64 = 0x1002_FA11;
    for _ in 0..20_000 {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let len = (seed as usize) % 128;
        let mut raw = vec![0u8; len];
        for b in &mut raw {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            *b = (seed >> 24) as u8;
        }
        let _ = decode_single_frame(&raw, 0, DEFAULT_MAX_FRAME_BYTES);
        let _ = scan_segment(&raw, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail);
        let _ = scan_segment(&raw, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::Strict);
        let _ = decode_snapshot(&raw, DEFAULT_MAX_FRAME_BYTES);
        let _ = decode_offset_file(&raw);
        let _ = decode_reminders_snapshot(&raw);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct WalRecoveryState {
    committed_frames: u8,
    torn_bytes: u8,
    recovered_ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WalRecoveryAction {
    AppendFrame,
    InjectTornTail(u8),
    CrashAndRecover,
}

struct WalTornTailModel;

impl Model for WalTornTailModel {
    type State = WalRecoveryState;
    type Action = WalRecoveryAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![WalRecoveryState {
            committed_frames: 0,
            torn_bytes: 0,
            recovered_ok: true,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.committed_frames < 3 && state.torn_bytes == 0 {
            actions.push(WalRecoveryAction::AppendFrame);
        }
        if state.torn_bytes == 0 {
            actions.push(WalRecoveryAction::InjectTornTail(1));
            actions.push(WalRecoveryAction::InjectTornTail(7));
            actions.push(WalRecoveryAction::InjectTornTail(19));
        }
        actions.push(WalRecoveryAction::CrashAndRecover);
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = last.clone();
        match action {
            WalRecoveryAction::AppendFrame => {
                next.committed_frames += 1;
            }
            WalRecoveryAction::InjectTornTail(n) => {
                next.torn_bytes = n;
            }
            WalRecoveryAction::CrashAndRecover => {
                let mut seg = Vec::new();
                seg.extend_from_slice(&encode_segment_header());
                for seq in 1..=u64::from(next.committed_frames) {
                    encode_event_frame(
                        "e1",
                        seq,
                        seq * 10,
                        &[seq as u8],
                        DEFAULT_MAX_FRAME_BYTES,
                        &mut seg,
                    )
                    .unwrap();
                }
                let valid_len = seg.len();
                if next.torn_bytes > 0 {
                    let mut extra = Vec::new();
                    encode_event_frame(
                        "e1",
                        u64::from(next.committed_frames) + 1,
                        999,
                        b"torn-payload-data",
                        DEFAULT_MAX_FRAME_BYTES,
                        &mut extra,
                    )
                    .unwrap();
                    let cut = usize::from(next.torn_bytes).min(extra.len() - 1);
                    seg.extend_from_slice(&extra[..cut]);
                }
                let scan =
                    scan_segment(&seg, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail).ok()?;
                if scan.frames.len() != usize::from(next.committed_frames)
                    || scan.valid_end_offset != valid_len
                {
                    next.recovered_ok = false;
                }
                next.torn_bytes = 0;
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always(
                "all committed frames survive crash recovery with exact valid_end_offset",
                |_, s| s.recovered_ok,
            ),
            Property::<Self>::sometimes("recovers all 3 frames cleanly after torn tail", |_, s| {
                s.committed_frames == 3 && s.torn_bytes == 0 && s.recovered_ok
            }),
        ]
    }
}

#[test]
fn stateright_wal_torn_tail_crash_recovery() {
    WalTornTailModel
        .checker()
        .threads(4)
        .spawn_bfs()
        .join()
        .assert_properties();
}
