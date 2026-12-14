//! Orleans-style Durable Reminders (`#![no_std]` + `alloc`).
//!
//! Persisted externally via [`ReminderStore`] so scheduled wakeups survive entity
//! passivation, crashes, and cold node restarts. Periodic reminders advance via
//! [`advance_periodic_due`] with zero catch-up firing storms after downtime.

use alloc::{collections::BTreeMap, rc::Rc, string::String, vec::Vec};
use core::{cell::RefCell, fmt, future::Future};

use crate::wal::{WalFormatError, crc32c};

/// Magic header for CRC32C-verified durable reminder store files.
pub const REMINDER_FILE_MAGIC: [u8; 8] = *b"GACTREM1";

/// Current durable reminder file format version.
pub const REMINDER_FILE_VERSION: u32 = 1;

/// Byte length of the reminder snapshot file header (`magic` + `version` + `crc32c`).
pub const REMINDER_HEADER_LEN: usize = 16;

/// Maximum UTF-8 byte length of a reminder name.
pub const MAX_REMINDER_NAME_BYTES: usize = 256;

/// Maximum byte length of an encoded target entity key.
pub const MAX_REMINDER_KEY_BYTES: usize = 1024;

/// Maximum byte length of a reminder payload (64 KiB).
pub const MAX_REMINDER_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum number of durable reminders stored in one reminder store file.
pub const MAX_REMINDERS_PER_STORE: usize = 100_000;

/// One persisted reminder targeting an entity identified by `entity_key`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReminderRecord {
    /// Encoded target entity identifier bytes.
    pub entity_key: Vec<u8>,
    /// Logical reminder name, unique per `entity_key`.
    pub name: String,
    /// Scheduled firing timestamp in milliseconds (epoch ms or virtual clock ms).
    pub due_at_ms: u64,
    /// Optional recurrence period in milliseconds (`Some(p)` where `p >= 1`, or `None` for one-shot).
    pub period_ms: Option<u64>,
    /// Opaque user payload delivered to the entity when the reminder fires.
    pub payload: Vec<u8>,
}

impl ReminderRecord {
    /// Validates field bounds (`name`, `entity_key`, `payload`, non-zero `period_ms`).
    pub fn validate(&self) -> Result<(), WalFormatError> {
        if self.name.is_empty() || self.name.len() > MAX_REMINDER_NAME_BYTES {
            return Err(WalFormatError::InvalidFrameMeta { offset: 0 });
        }
        if self.entity_key.len() > MAX_REMINDER_KEY_BYTES {
            return Err(WalFormatError::FrameTooLarge {
                len: self.entity_key.len(),
                max: MAX_REMINDER_KEY_BYTES,
            });
        }
        if self.payload.len() > MAX_REMINDER_PAYLOAD_BYTES {
            return Err(WalFormatError::FrameTooLarge {
                len: self.payload.len(),
                max: MAX_REMINDER_PAYLOAD_BYTES,
            });
        }
        if self.period_ms == Some(0) {
            return Err(WalFormatError::InvalidFrameMeta { offset: 0 });
        }
        Ok(())
    }
}

/// Payload delivered to a target entity when a durable reminder fires.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReminderTick {
    /// Logical reminder name.
    pub name: String,
    /// Originally scheduled firing timestamp in milliseconds.
    pub scheduled_at_ms: u64,
    /// Actual clock timestamp at which delivery was triggered.
    pub fired_at_ms: u64,
    /// User payload stored with the reminder.
    pub payload: Vec<u8>,
}

/// Encodes a set of [`ReminderRecord`]s into a CRC32C-verified binary snapshot.
pub fn encode_reminders_snapshot(
    records: &[ReminderRecord],
    out: &mut Vec<u8>,
) -> Result<usize, WalFormatError> {
    if records.len() > MAX_REMINDERS_PER_STORE {
        return Err(WalFormatError::FrameTooLarge {
            len: records.len(),
            max: MAX_REMINDERS_PER_STORE,
        });
    }
    for rec in records {
        rec.validate()?;
    }

    let start = out.len();
    out.extend_from_slice(&REMINDER_FILE_MAGIC);
    out.extend_from_slice(&REMINDER_FILE_VERSION.to_le_bytes());
    let crc_pos = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());

    let body_start = out.len();
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for rec in records {
        out.extend_from_slice(&(rec.entity_key.len() as u16).to_le_bytes());
        out.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&rec.due_at_ms.to_le_bytes());
        match rec.period_ms {
            Some(p) => {
                out.push(1u8);
                out.extend_from_slice(&p.to_le_bytes());
            }
            None => {
                out.push(0u8);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        out.extend_from_slice(&(rec.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&rec.entity_key);
        out.extend_from_slice(rec.name.as_bytes());
        out.extend_from_slice(&rec.payload);
    }

    let crc = crc32c(&out[body_start..]);
    out[crc_pos..crc_pos + 4].copy_from_slice(&crc.to_le_bytes());
    Ok(out.len() - start)
}

/// Decodes and CRC32C-verifies a binary reminder snapshot produced by [`encode_reminders_snapshot`].
pub fn decode_reminders_snapshot(bytes: &[u8]) -> Result<Vec<ReminderRecord>, WalFormatError> {
    if bytes.len() < REMINDER_HEADER_LEN {
        return Err(WalFormatError::TruncatedHeader);
    }
    if bytes[0..8] != REMINDER_FILE_MAGIC {
        return Err(WalFormatError::BadMagic);
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != REMINDER_FILE_VERSION {
        return Err(WalFormatError::UnsupportedVersion(version));
    }
    let expected_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let body = &bytes[REMINDER_HEADER_LEN..];
    if crc32c(body) != expected_crc {
        return Err(WalFormatError::BadChecksum { offset: 0 });
    }
    if body.len() < 4 {
        return Err(WalFormatError::TruncatedFrame { offset: 0 });
    }

    let count = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if count > MAX_REMINDERS_PER_STORE {
        return Err(WalFormatError::FrameTooLarge {
            len: count,
            max: MAX_REMINDERS_PER_STORE,
        });
    }

    let mut cursor = 4usize;
    let mut records = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let fixed_end = cursor
            .checked_add(25)
            .ok_or(WalFormatError::InvalidFrameMeta { offset: cursor })?;
        if fixed_end > body.len() {
            return Err(WalFormatError::TruncatedFrame { offset: cursor });
        }
        let key_len = u16::from_le_bytes([body[cursor], body[cursor + 1]]) as usize;
        let name_len = u16::from_le_bytes([body[cursor + 2], body[cursor + 3]]) as usize;
        let due_at_ms = u64::from_le_bytes([
            body[cursor + 4],
            body[cursor + 5],
            body[cursor + 6],
            body[cursor + 7],
            body[cursor + 8],
            body[cursor + 9],
            body[cursor + 10],
            body[cursor + 11],
        ]);
        let has_period = body[cursor + 12];
        let period_val = u64::from_le_bytes([
            body[cursor + 13],
            body[cursor + 14],
            body[cursor + 15],
            body[cursor + 16],
            body[cursor + 17],
            body[cursor + 18],
            body[cursor + 19],
            body[cursor + 20],
        ]);
        let payload_len = u32::from_le_bytes([
            body[cursor + 21],
            body[cursor + 22],
            body[cursor + 23],
            body[cursor + 24],
        ]) as usize;

        if key_len > MAX_REMINDER_KEY_BYTES
            || name_len == 0
            || name_len > MAX_REMINDER_NAME_BYTES
            || payload_len > MAX_REMINDER_PAYLOAD_BYTES
        {
            return Err(WalFormatError::InvalidFrameMeta { offset: cursor });
        }
        let period_ms = match has_period {
            0 => None,
            1 if period_val > 0 => Some(period_val),
            _ => return Err(WalFormatError::InvalidFrameMeta { offset: cursor }),
        };

        let key_end = fixed_end
            .checked_add(key_len)
            .ok_or(WalFormatError::InvalidFrameMeta { offset: cursor })?;
        let name_end = key_end
            .checked_add(name_len)
            .ok_or(WalFormatError::InvalidFrameMeta { offset: cursor })?;
        let payload_end = name_end
            .checked_add(payload_len)
            .ok_or(WalFormatError::InvalidFrameMeta { offset: cursor })?;
        if payload_end > body.len() {
            return Err(WalFormatError::TruncatedFrame { offset: cursor });
        }

        let entity_key = body[fixed_end..key_end].to_vec();
        let name = core::str::from_utf8(&body[key_end..name_end])
            .map_err(|_| WalFormatError::InvalidUtf8Id { offset: key_end })?;
        let payload = body[name_end..payload_end].to_vec();

        records.push(ReminderRecord {
            entity_key,
            name: String::from(name),
            due_at_ms,
            period_ms,
            payload,
        });
        cursor = payload_end;
    }

    if cursor != body.len() {
        return Err(WalFormatError::InvalidFrameMeta { offset: cursor });
    }
    Ok(records)
}

/// Errors returned by [`InMemoryReminderStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReminderStoreError {
    /// Reminder record failed validation or binary decoding.
    Format(WalFormatError),
    /// Store reached [`MAX_REMINDERS_PER_STORE`].
    CapacityExceeded,
}

impl From<WalFormatError> for ReminderStoreError {
    #[inline]
    fn from(err: WalFormatError) -> Self {
        Self::Format(err)
    }
}

impl fmt::Display for ReminderStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(err) => write!(f, "reminder format error: {err}"),
            Self::CapacityExceeded => f.write_str("reminder store capacity exceeded"),
        }
    }
}

impl core::error::Error for ReminderStoreError {}

/// Pluggable `!Send`-friendly durable storage backend for [`ReminderScheduler`].
pub trait ReminderStore: 'static {
    /// Storage error type (must accept [`WalFormatError`] from validation).
    type Error: From<WalFormatError>;

    /// Loads all persisted [`ReminderRecord`]s on startup or recovery.
    fn load_all(&self) -> impl Future<Output = Result<Vec<ReminderRecord>, Self::Error>>;

    /// Durably inserts or updates a reminder keyed by `(record.entity_key, record.name)`.
    fn upsert(&self, record: ReminderRecord) -> impl Future<Output = Result<(), Self::Error>>;

    /// Durably removes the reminder keyed by `(entity_key, name)`, returning `true` if present.
    fn remove(
        &self,
        entity_key: &[u8],
        name: &str,
    ) -> impl Future<Output = Result<bool, Self::Error>>;
}

type ReminderKey = (Vec<u8>, String);

/// Deterministic `#![no_std]` in-memory [`ReminderStore`] for unit tests and DST.
#[derive(Clone, Default)]
pub struct InMemoryReminderStore {
    records: Rc<RefCell<BTreeMap<ReminderKey, ReminderRecord>>>,
}

impl fmt::Debug for InMemoryReminderStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryReminderStore")
            .field("count", &self.records.borrow().len())
            .finish()
    }
}

impl InMemoryReminderStore {
    /// Creates an empty in-memory reminder store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current number of stored reminders.
    pub fn len(&self) -> usize {
        self.records.borrow().len()
    }

    /// Returns `true` if no reminders are stored.
    pub fn is_empty(&self) -> bool {
        self.records.borrow().is_empty()
    }
}

impl ReminderStore for InMemoryReminderStore {
    type Error = ReminderStoreError;

    async fn load_all(&self) -> Result<Vec<ReminderRecord>, ReminderStoreError> {
        Ok(self.records.borrow().values().cloned().collect())
    }

    async fn upsert(&self, record: ReminderRecord) -> Result<(), ReminderStoreError> {
        record.validate()?;
        let key = (record.entity_key.clone(), record.name.clone());
        let mut map = self.records.borrow_mut();
        if !map.contains_key(&key) && map.len() >= MAX_REMINDERS_PER_STORE {
            return Err(ReminderStoreError::CapacityExceeded);
        }
        map.insert(key, record);
        Ok(())
    }

    async fn remove(&self, entity_key: &[u8], name: &str) -> Result<bool, ReminderStoreError> {
        Ok(self
            .records
            .borrow_mut()
            .remove(&(entity_key.to_vec(), String::from(name)))
            .is_some())
    }
}

/// Computes the next strictly-future periodic firing timestamp (`> now_ms`) without
/// triggering a catch-up firing storm after downtime.
#[inline]
pub const fn advance_periodic_due(prev_due_ms: u64, period_ms: u64, now_ms: u64) -> u64 {
    if period_ms == 0 {
        return now_ms.saturating_add(1);
    }
    let elapsed = now_ms.saturating_sub(prev_due_ms);
    let steps = (elapsed / period_ms).saturating_add(1);
    prev_due_ms.saturating_add(steps.saturating_mul(period_ms))
}

/// Durable reminder scheduler that persists registrations via `S: ReminderStore` and
/// fires due reminders in deterministic `(due_at_ms, entity_key, name)` order.
pub struct ReminderScheduler<S> {
    store: S,
    reminders: BTreeMap<(Vec<u8>, String), ReminderRecord>,
}

impl<S> fmt::Debug for ReminderScheduler<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReminderScheduler")
            .field("active_reminders", &self.reminders.len())
            .field("next_due_ms", &self.next_due_ms())
            .finish()
    }
}

impl<S> ReminderScheduler<S> {
    /// Returns the number of currently registered reminders.
    #[inline]
    pub fn len(&self) -> usize {
        self.reminders.len()
    }

    /// Returns `true` if no reminders are registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.reminders.is_empty()
    }

    /// Returns the earliest scheduled `due_at_ms` across all reminders, if any.
    pub fn next_due_ms(&self) -> Option<u64> {
        self.reminders.values().map(|r| r.due_at_ms).min()
    }

    /// Lists all active reminders registered for `entity_key`.
    pub fn list_for_entity(&self, entity_key: &[u8]) -> Vec<ReminderRecord> {
        self.reminders
            .values()
            .filter(|r| r.entity_key.as_slice() == entity_key)
            .cloned()
            .collect()
    }
}

impl<S: ReminderStore> ReminderScheduler<S> {
    /// Opens the scheduler and reloads all persisted reminders from `store`.
    pub async fn open(store: S) -> Result<Self, S::Error> {
        let loaded = store.load_all().await?;
        let mut reminders = BTreeMap::new();
        for rec in loaded {
            rec.validate().map_err(S::Error::from)?;
            reminders.insert((rec.entity_key.clone(), rec.name.clone()), rec);
        }
        Ok(Self { store, reminders })
    }

    /// Durably registers (or replaces) a one-shot reminder firing at `due_at_ms`.
    pub async fn register_once(
        &mut self,
        entity_key: Vec<u8>,
        name: impl Into<String>,
        due_at_ms: u64,
        payload: Vec<u8>,
    ) -> Result<(), S::Error> {
        let record = ReminderRecord {
            entity_key,
            name: name.into(),
            due_at_ms,
            period_ms: None,
            payload,
        };
        record.validate().map_err(S::Error::from)?;
        self.store.upsert(record.clone()).await?;
        self.reminders
            .insert((record.entity_key.clone(), record.name.clone()), record);
        Ok(())
    }

    /// Durably registers (or replaces) a periodic reminder starting at `due_at_ms`
    /// and recurring every `period_ms` (`>= 1`).
    pub async fn register_periodic(
        &mut self,
        entity_key: Vec<u8>,
        name: impl Into<String>,
        due_at_ms: u64,
        period_ms: u64,
        payload: Vec<u8>,
    ) -> Result<(), S::Error> {
        let record = ReminderRecord {
            entity_key,
            name: name.into(),
            due_at_ms,
            period_ms: Some(period_ms),
            payload,
        };
        record.validate().map_err(S::Error::from)?;
        self.store.upsert(record.clone()).await?;
        self.reminders
            .insert((record.entity_key.clone(), record.name.clone()), record);
        Ok(())
    }

    /// Durably cancels and deletes the reminder `(entity_key, name)`, returning `true` if existed.
    pub async fn cancel(&mut self, entity_key: &[u8], name: &str) -> Result<bool, S::Error> {
        let removed = self.store.remove(entity_key, name).await?;
        self.reminders
            .remove(&(entity_key.to_vec(), String::from(name)));
        Ok(removed)
    }

    /// Fires all reminders with `due_at_ms <= now_ms` in deterministic
    /// `(due_at_ms, entity_key, name)` order.
    ///
    /// For each reminder where `deliver(&entity_key, tick)` returns `Ok(())`:
    /// - One-shot reminders are durably deleted.
    /// - Periodic reminders are durably rescheduled to the next future cadence (`> now_ms`).
    ///
    /// If `deliver` returns `Err(_)`, the reminder remains durably persisted for retry on
    /// a subsequent poll (at-least-once wakeup). Returns the count of successfully delivered ticks.
    pub async fn poll_due<F, Fut, E>(
        &mut self,
        now_ms: u64,
        mut deliver: F,
    ) -> Result<usize, S::Error>
    where
        F: FnMut(&[u8], ReminderTick) -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        let mut due: Vec<ReminderRecord> = self
            .reminders
            .values()
            .filter(|r| r.due_at_ms <= now_ms)
            .cloned()
            .collect();
        due.sort_by(|a, b| {
            a.due_at_ms
                .cmp(&b.due_at_ms)
                .then_with(|| a.entity_key.cmp(&b.entity_key))
                .then_with(|| a.name.cmp(&b.name))
        });

        let mut delivered = 0usize;
        for rec in due {
            let tick = ReminderTick {
                name: rec.name.clone(),
                scheduled_at_ms: rec.due_at_ms,
                fired_at_ms: now_ms,
                payload: rec.payload.clone(),
            };
            if deliver(&rec.entity_key, tick).await.is_ok() {
                delivered += 1;
                let key = (rec.entity_key.clone(), rec.name.clone());
                if let Some(period) = rec.period_ms {
                    let mut next_rec = rec;
                    next_rec.due_at_ms = advance_periodic_due(next_rec.due_at_ms, period, now_ms);
                    self.store.upsert(next_rec.clone()).await?;
                    self.reminders.insert(key, next_rec);
                } else {
                    let _ = self.store.remove(&rec.entity_key, &rec.name).await?;
                    self.reminders.remove(&key);
                }
            }
        }
        Ok(delivered)
    }
}
