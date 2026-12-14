//! Sequential CQRS Projections (`eventsByTag`) and durable offset checkpointing
//! (`#![no_std]` + `alloc`).
//!
//! Enables read-side projections, analytics feeds, and outbox publishers to tail
//! tagged events in strict monotonic offset order with fail-before-checkpoint
//! at-least-once recovery semantics.

use alloc::{collections::BTreeMap, rc::Rc, string::String, vec::Vec};
use core::{cell::RefCell, convert::Infallible, fmt, future::Future, marker::PhantomData};

/// Monotonic, restart- and pruning-invariant position in a tagged event stream.
///
/// Ordered lexicographically by `(segment_id, position)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectionOffset {
    /// WAL segment identifier (`0` for in-memory journals, `>= 1` for disk WAL segments).
    pub segment_id: u64,
    /// Byte offset inside `segment_id` (or monotonic global sequence for in-memory journals).
    pub position: u64,
}

impl ProjectionOffset {
    /// Initial sentinel offset strictly less than every valid emitted event offset.
    pub const ZERO: Self = Self {
        segment_id: 0,
        position: 0,
    };

    /// Creates a new [`ProjectionOffset`].
    #[inline]
    pub const fn new(segment_id: u64, position: u64) -> Self {
        Self {
            segment_id,
            position,
        }
    }
}

impl fmt::Display for ProjectionOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.segment_id, self.position)
    }
}

/// One tagged domain event yielded by a [`TaggedEventStream`] (`eventsByTag`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TaggedEventEnvelope<P, E> {
    /// Monotonic stream offset used for durable projection checkpointing.
    pub offset: ProjectionOffset,
    /// Owning entity's logical identifier.
    pub persistence_id: P,
    /// Monotonic 1-based sequence number within the owning entity's event stream.
    pub seq_nr: u64,
    /// Persistence timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Tags attached to this event.
    pub tags: Vec<String>,
    /// Decoded domain event payload.
    pub event: E,
}

/// Pluggable `!Send`-friendly read-side stream querying tagged persisted events in strict offset order.
pub trait TaggedEventStream<P, E>: 'static {
    /// Backend storage error type.
    type Error;

    /// Loads up to `limit` events tagged with `tag` having `offset > after_offset`
    /// (or from the beginning when `after_offset` is `None`), in strict ascending offset order.
    fn load_events_by_tag(
        &self,
        tag: &str,
        after_offset: Option<ProjectionOffset>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<TaggedEventEnvelope<P, E>>, Self::Error>>;
}

/// Durable checkpoint store persisting each named projection's latest processed [`ProjectionOffset`].
pub trait ProjectionOffsetStore: 'static {
    /// Backend storage error type.
    type Error;

    /// Loads the latest saved [`ProjectionOffset`] for `projection_name`, if any.
    fn load_offset(
        &self,
        projection_name: &str,
    ) -> impl Future<Output = Result<Option<ProjectionOffset>, Self::Error>>;

    /// Durably persists `offset` as the checkpoint for `projection_name`.
    fn save_offset(
        &self,
        projection_name: &str,
        offset: ProjectionOffset,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}

/// Deterministic `#![no_std]` in-memory [`ProjectionOffsetStore`] for unit tests and DST.
#[derive(Clone, Default)]
pub struct InMemoryOffsetStore {
    offsets: Rc<RefCell<BTreeMap<String, ProjectionOffset>>>,
}

impl fmt::Debug for InMemoryOffsetStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryOffsetStore")
            .field("count", &self.offsets.borrow().len())
            .finish()
    }
}

impl InMemoryOffsetStore {
    /// Creates an empty in-memory offset store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Synchronously inspects the stored offset for `projection_name`.
    pub fn get(&self, projection_name: &str) -> Option<ProjectionOffset> {
        self.offsets.borrow().get(projection_name).copied()
    }
}

impl ProjectionOffsetStore for InMemoryOffsetStore {
    type Error = Infallible;

    async fn load_offset(
        &self,
        projection_name: &str,
    ) -> Result<Option<ProjectionOffset>, Infallible> {
        Ok(self.offsets.borrow().get(projection_name).copied())
    }

    async fn save_offset(
        &self,
        projection_name: &str,
        offset: ProjectionOffset,
    ) -> Result<(), Infallible> {
        self.offsets
            .borrow_mut()
            .insert(String::from(projection_name), offset);
        Ok(())
    }
}

/// Async read-side handler invoked sequentially for each [`TaggedEventEnvelope<P, E>`].
pub trait ProjectionHandler<P, E>: 'static {
    /// Domain/downstream error type surfaced when processing an event fails.
    type Error: fmt::Display + 'static;

    /// Processes one tagged event. Returning `Err` aborts the current batch BEFORE
    /// advancing the durable offset so the failed event will be retried on the next run.
    fn handle(
        &mut self,
        envelope: TaggedEventEnvelope<P, E>,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}

/// Configuration for [`ProjectionRunner`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProjectionConfig {
    /// Maximum tagged events fetched per [`ProjectionRunner::step_once`] call (default `64`).
    pub batch_size: usize,
    /// Checkpoint frequency in processed events (default `1`; also always checkpoints at
    /// the end of any non-empty batch).
    pub save_offset_every: usize,
}

impl Default for ProjectionConfig {
    fn default() -> Self {
        Self {
            batch_size: 64,
            save_offset_every: 1,
        }
    }
}

impl ProjectionConfig {
    /// Sets the batch fetch size (`>= 1`).
    #[must_use]
    pub const fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = if batch_size == 0 { 1 } else { batch_size };
        self
    }

    /// Sets how many events to process before checkpointing (`>= 1`).
    #[must_use]
    pub const fn with_save_offset_every(mut self, every: usize) -> Self {
        self.save_offset_every = if every == 0 { 1 } else { every };
        self
    }
}

/// Errors returned by [`ProjectionRunner::step_once`] and [`ProjectionRunner::run_until_idle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectionError<J, E> {
    /// Reading from the tagged event stream or loading/saving the offset failed.
    Journal(J),
    /// User [`ProjectionHandler::handle`] returned an error at `offset`.
    Handler {
        /// Stream offset of the event whose handler failed (not yet checkpointed).
        offset: ProjectionOffset,
        /// Handler-reported error.
        error: E,
    },
}

impl<J: fmt::Display, E: fmt::Display> fmt::Display for ProjectionError<J, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Journal(err) => write!(f, "projection journal error: {err}"),
            Self::Handler { offset, error } => {
                write!(f, "projection handler failed at offset {offset}: {error}")
            }
        }
    }
}

impl<J: core::error::Error, E: core::error::Error> core::error::Error for ProjectionError<J, E> {}

/// Sequential at-least-once projection driver tailing a [`TaggedEventStream<P, E>`] with
/// durable [`ProjectionOffsetStore`] checkpoints.
pub struct ProjectionRunner<S, O, H, P, E> {
    name: String,
    tag: String,
    stream: S,
    offsets: O,
    handler: H,
    config: ProjectionConfig,
    loaded: bool,
    last_offset: Option<ProjectionOffset>,
    _marker: PhantomData<fn(P, E)>,
}

impl<S, O, H, P, E> fmt::Debug for ProjectionRunner<S, O, H, P, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectionRunner")
            .field("name", &self.name)
            .field("tag", &self.tag)
            .field("loaded", &self.loaded)
            .field("last_offset", &self.last_offset)
            .finish()
    }
}

impl<S, O, H, P, E> ProjectionRunner<S, O, H, P, E>
where
    P: 'static,
    E: 'static,
    S: TaggedEventStream<P, E>,
    O: ProjectionOffsetStore,
    O::Error: Into<S::Error>,
    H: ProjectionHandler<P, E>,
{
    /// Constructs a new [`ProjectionRunner`] for `name` tailing events tagged with `tag`.
    pub fn new(
        name: impl Into<String>,
        tag: impl Into<String>,
        stream: S,
        offsets: O,
        handler: H,
        config: ProjectionConfig,
    ) -> Self {
        Self {
            name: name.into(),
            tag: tag.into(),
            stream,
            offsets,
            handler,
            config,
            loaded: false,
            last_offset: None,
            _marker: PhantomData,
        }
    }

    /// Returns this projection's logical checkpoint name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the event tag tailed by this projection.
    #[inline]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Returns the latest committed [`ProjectionOffset`] observed by this runner.
    #[inline]
    pub const fn last_offset(&self) -> Option<ProjectionOffset> {
        self.last_offset
    }

    /// Borrows the underlying [`ProjectionHandler`].
    #[inline]
    pub const fn handler(&self) -> &H {
        &self.handler
    }

    /// Mutably borrows the underlying [`ProjectionHandler`].
    #[inline]
    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    /// Fetches and processes up to `config.batch_size` tagged events, checkpointing
    /// progress durably via `offsets` and returning the number of events processed.
    ///
    /// If `handler.handle` fails on an event, the runner saves any previously processed
    /// events' offset in the current batch and returns `Err(ProjectionError::Handler)`
    /// without advancing past the failing event.
    pub async fn step_once(&mut self) -> Result<usize, ProjectionError<S::Error, H::Error>> {
        if !self.loaded {
            self.last_offset = self
                .offsets
                .load_offset(&self.name)
                .await
                .map_err(|e| ProjectionError::Journal(e.into()))?;
            self.loaded = true;
        }

        let batch = self
            .stream
            .load_events_by_tag(&self.tag, self.last_offset, self.config.batch_size.max(1))
            .await
            .map_err(ProjectionError::Journal)?;

        if batch.is_empty() {
            return Ok(0);
        }

        let save_every = self.config.save_offset_every.max(1);
        let mut processed = 0usize;
        let mut since_save = 0usize;

        for env in batch {
            let offset = env.offset;
            if let Err(error) = self.handler.handle(env).await {
                if since_save > 0
                    && let Some(prev) = self.last_offset
                {
                    let _ = self.offsets.save_offset(&self.name, prev).await;
                }
                return Err(ProjectionError::Handler { offset, error });
            }
            self.last_offset = Some(offset);
            processed += 1;
            since_save += 1;

            if since_save >= save_every {
                self.offsets
                    .save_offset(&self.name, offset)
                    .await
                    .map_err(|e| ProjectionError::Journal(e.into()))?;
                since_save = 0;
            }
        }

        if since_save > 0
            && let Some(latest) = self.last_offset
        {
            self.offsets
                .save_offset(&self.name, latest)
                .await
                .map_err(|e| ProjectionError::Journal(e.into()))?;
        }

        Ok(processed)
    }

    /// Repeatedly invokes [`Self::step_once`] until no more tagged events are available,
    /// returning the total number of events processed.
    pub async fn run_until_idle(&mut self) -> Result<usize, ProjectionError<S::Error, H::Error>> {
        let mut total = 0usize;
        loop {
            let n = self.step_once().await?;
            total = total.saturating_add(n);
            if n == 0 {
                return Ok(total);
            }
        }
    }
}
