# `journal-core`

> [!WARNING]
> **NB: Beta software — use with caution.** This crate is in beta and under active development; public APIs and interfaces may change without further notice prior to `1.0`.

Pure-Rust, runtime-agnostic, **`#![no_std]` + `alloc`**, **zero-dependency** event-sourcing storage & durability core: CRC32C-verified WAL framing, atomic snapshots, projection offset checkpoints, Orleans-style durable reminders, and sequential CQRS `eventsByTag` projections.

`#![forbid(unsafe_code)]` · Zero runtime dependencies · `!Send`-friendly async storage seams · Ready for Glommio `io_uring`, Tokio, `smol`, embedded targets, Stateright exhaustive model checking, and Kani SMT verification.

---

## Modules & Features

- **[`wal`]:** Zero-copy v1 WAL segment framing (`GACTWAL1` headers, `Event` / `TaggedEvent` / `DeleteTo` records, zero-copy `WalTagIter`, `RecoveryMode::TruncateTail` vs `Strict` scanning), atomic snapshot codec (`GACTSNP1`), 32-byte projection offset checkpoint codec (`GACTOFF1`), table-driven Castagnoli `crc32c` / `crc32c_update`, and path-traversal-safe bounded filename stems (`snapshot_filename_stem`, `offset_filename_stem`).
- **[`reminders`]:** Orleans-style durable reminders (`ReminderRecord`, `ReminderTick`), CRC32C snapshot codec (`GACTREM1`), zero-catchup-storm periodic rescheduling (`advance_periodic_due`), pluggable `ReminderStore` + `InMemoryReminderStore`, and `ReminderScheduler` with at-least-once delivery retry.
- **[`projection`]:** Sequential CQRS `eventsByTag` projection runner (`ProjectionOffset`, `TaggedEventEnvelope<P, E>`, `TaggedEventStream`, `ProjectionOffsetStore`, `InMemoryOffsetStore`, `ProjectionHandler`, `ProjectionRunner`) with fail-before-checkpoint at-least-once recovery semantics.

---

## Quick Start

```rust
use journal_core::wal::{
    DEFAULT_MAX_FRAME_BYTES, RecoveryMode, encode_event_frame, encode_segment_header, scan_segment,
};

let mut segment = Vec::new();
segment.extend_from_slice(&encode_segment_header());
encode_event_frame("wallet:42", 1, 1_000, b"deposited:100", DEFAULT_MAX_FRAME_BYTES, &mut segment)
    .unwrap();

// Simulate a torn tail write at the end of an active segment:
segment.extend_from_slice(&[0xde, 0xad, 0xbe]);

let scan = scan_segment(&segment, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail).unwrap();
assert_eq!(scan.frames.len(), 1);
assert_eq!(scan.frames[0].persistence_id, "wallet:42");
assert_eq!(scan.frames[0].payload, b"deposited:100");
assert_eq!(scan.truncated_tail_bytes, 3);
```

---

## Verification

```bash
cargo test
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Includes RFC 3720 CRC32C check vectors, WAL torn-tail/strict/snapshot/offset/reminder round-trip tests, 20k hostile binary fuzz iterations, async `ReminderScheduler` & `ProjectionRunner` recovery tests, an exhaustive **Stateright BFS** projection crash-recovery model, and `#[cfg(kani)]` bit-flip & cadence proofs.

---

## License

Dual-licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at your option.
