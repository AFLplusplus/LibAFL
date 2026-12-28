//! The [`Testcase`] is a struct embedded in each [`Corpus`].
//! It will contain a respective input, and metadata.

#[cfg(feature = "track_hit_feedbacks")]
use alloc::{borrow::Cow, vec::Vec};
use alloc::{boxed::Box, string::String};
#[cfg(feature = "std")]
use core::cell::{Cell, RefCell};
use core::{
    any::type_name,
    cell::{Ref, RefMut},
    time::Duration,
};
#[cfg(feature = "std")]
use std::path::PathBuf;

use libafl_bolts::{
    HasLen,
    serdeany::{SerdeAny, SerdeAnyMap},
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "std")]
use serde::{Serializer, ser::Error as _};

use super::Corpus;
use crate::{Error, HasMetadata, corpus::CorpusId};

/// Shorthand to receive a [`Ref`] or [`RefMut`] to a stored [`Testcase`], by [`CorpusId`].
/// For a normal state, this should return a [`Testcase`] in the corpus, not the objectives.
pub trait HasTestcase<I> {
    /// Shorthand to receive a [`Ref`] to a stored [`Testcase`], by [`CorpusId`].
    /// For a normal state, this should return a [`Testcase`] in the corpus, not the objectives.
    fn testcase(&self, id: CorpusId) -> Result<Ref<'_, Testcase<I>>, Error>;

    /// Shorthand to receive a [`RefMut`] to a stored [`Testcase`], by [`CorpusId`].
    /// For a normal state, this should return a [`Testcase`] in the corpus, not the objectives.
    fn testcase_mut(&self, id: CorpusId) -> Result<RefMut<'_, Testcase<I>>, Error>;
}

/// Residency and dirty state of a [`Testcase`]'s in-memory metadata map relative to disk.
#[cfg(feature = "std")]
#[derive(Serialize, Deserialize, Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum MetadataState {
    /// Metadata is in memory and matches disk (or has not been written yet).
    Clean,
    /// Metadata is in memory and may have been modified since the last save or load.
    Dirty,
    /// Metadata was evicted to [`Testcase::metadata_path`]; the in-memory map is empty.
    Offloaded,
}

/// Second-chance (CLOCK) cache membership state for [`Testcase`] metadata.
#[cfg(feature = "std")]
#[derive(Serialize, Deserialize, Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum MetadataCacheFlag {
    /// Not currently queued in a corpus metadata cache.
    Untracked,
    /// Queued in a corpus metadata cache without a recent hit.
    Resident,
    /// Queued in a corpus metadata cache and accessed since insertion or the last sweep.
    Referenced,
}

/// An entry in the [`Testcase`] Corpus
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Testcase<I> {
    /// The input of this [`Testcase`], or `None`, if it is not currently in memory
    input: Option<I>,
    /// The filename for this [`Testcase`]
    filename: Option<String>,
    /// Complete path to the input on disk, if this [`Testcase`] is backed by a file in the filesystem
    #[cfg(feature = "std")]
    file_path: Option<PathBuf>,
    /// If `file_path` holds exactly the current `input`
    #[cfg(feature = "std")]
    #[serde(skip)]
    input_on_disk: Cell<bool>,
    /// Map of metadata associated with this [`Testcase`]
    metadata: SerdeAnyMap,
    /// Complete path to the metadata [`SerdeAnyMap`] on disk, if this [`Testcase`] is backed by a file in the filesystem
    #[cfg(feature = "std")]
    metadata_path: Option<PathBuf>,
    /// Residency and dirty state of `metadata` when backed by an on-disk corpus
    #[cfg(feature = "std")]
    metadata_state: MetadataState,
    /// CLOCK cache membership state used by `CachedOnDiskCorpus`
    #[cfg(feature = "std")]
    metadata_cache_flag: Cell<MetadataCacheFlag>,
    /// Time needed to execute the input
    exec_time: Option<Duration>,
    /// Cached len of the input, if any
    cached_len: Option<usize>,
    /// Number of fuzzing iterations of this particular input updated in `perform_mutational`
    scheduled_count: usize,
    /// Number of executions done at discovery time
    executions: u64,
    /// The [`CorpusId`], if added to a corpus
    corpus_id: Option<CorpusId>,
    /// Parent [`CorpusId`], if known
    parent_id: Option<CorpusId>,
    /// If the testcase is "disabled"
    disabled: bool,
    /// has found crash (or timeout) or not
    objectives_found: usize,
    /// Vector of `Feedback` names that deemed this `Testcase` as corpus worthy
    #[cfg(feature = "track_hit_feedbacks")]
    hit_feedbacks: Vec<Cow<'static, str>>,
    /// Vector of `Feedback` names that deemed this `Testcase` as solution worthy
    #[cfg(feature = "track_hit_feedbacks")]
    hit_objectives: Vec<Cow<'static, str>>,
}

/// The fields of a [`Testcase`] in a snapshot, in the same order, so that it can be deserialized.
#[cfg(feature = "std")]
#[derive(Serialize)]
#[serde(rename = "Testcase")]
struct TestcaseSnapshot<'a, I> {
    input: Option<&'a I>,
    filename: &'a Option<String>,
    file_path: &'a Option<PathBuf>,
    metadata: &'a SerdeAnyMap,
    metadata_path: &'a Option<PathBuf>,
    metadata_state: MetadataState,
    metadata_cache_flag: MetadataCacheFlag,
    exec_time: &'a Option<Duration>,
    cached_len: &'a Option<usize>,
    scheduled_count: &'a usize,
    executions: &'a u64,
    corpus_id: &'a Option<CorpusId>,
    parent_id: &'a Option<CorpusId>,
    disabled: &'a bool,
    objectives_found: &'a usize,
    #[cfg(feature = "track_hit_feedbacks")]
    hit_feedbacks: &'a Vec<Cow<'static, str>>,
    #[cfg(feature = "track_hit_feedbacks")]
    hit_objectives: &'a Vec<Cow<'static, str>>,
}

#[cfg(feature = "std")]
impl<I: Serialize> Testcase<I> {
    /// Serializes a testcase in a corpus, without what the corpus can load from disk again: an
    /// input that is unchanged on disk, and clean metadata that is tracked by a metadata cache.
    pub(crate) fn serialize_snapshot<S: Serializer>(
        cell: &RefCell<Self>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let testcase = cell.try_borrow().map_err(S::Error::custom)?;
        // Names every field, so that adding one to `Testcase` does not compile until it is here.
        let Self {
            input,
            input_on_disk,
            filename,
            file_path,
            metadata,
            metadata_path,
            metadata_state,
            metadata_cache_flag,
            exec_time,
            cached_len,
            scheduled_count,
            executions,
            corpus_id,
            parent_id,
            disabled,
            objectives_found,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_feedbacks,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_objectives,
        } = &*testcase;
        let mut snapshot = TestcaseSnapshot {
            input: input.as_ref().filter(|_| !input_on_disk.get()),
            filename,
            file_path,
            metadata,
            metadata_path,
            metadata_state: *metadata_state,
            metadata_cache_flag: metadata_cache_flag.get(),
            exec_time,
            cached_len,
            scheduled_count,
            executions,
            corpus_id,
            parent_id,
            disabled,
            objectives_found,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_feedbacks,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_objectives,
        };
        let no_metadata = SerdeAnyMap::new();
        if testcase.is_metadata_reloadable() {
            if !metadata.is_empty() {
                snapshot.metadata_state = MetadataState::Offloaded;
            }
            snapshot.metadata = &no_metadata;
            snapshot.metadata_cache_flag = MetadataCacheFlag::Untracked;
        }
        snapshot.serialize(serializer)
    }
}

impl<I> Testcase<I> {
    #[inline]
    #[cfg_attr(not(feature = "std"), expect(clippy::unused_self))]
    fn assert_metadata_resident(&self, action: &str) {
        #[cfg(feature = "std")]
        assert_ne!(
            self.metadata_state,
            MetadataState::Offloaded,
            "Testcase metadata {action} while offloaded; load it through the owning Corpus first"
        );
        #[cfg(not(feature = "std"))]
        let _ = action;
    }

    /// Like [`Self::assert_metadata_resident`], for accessors that can return an error.
    #[inline]
    #[cfg_attr(
        not(feature = "std"),
        expect(clippy::unused_self, clippy::unnecessary_wraps)
    )]
    fn check_metadata_resident(&self) -> Result<(), Error> {
        #[cfg(feature = "std")]
        if self.metadata_state == MetadataState::Offloaded {
            return Err(Error::illegal_state(
                "Testcase metadata is offloaded; load it through the owning Corpus first",
            ));
        }
        Ok(())
    }

    #[inline]
    #[cfg_attr(not(feature = "std"), expect(clippy::unused_self))]
    fn mark_metadata_dirty(&mut self) {
        #[cfg(feature = "std")]
        {
            self.metadata_state = MetadataState::Dirty;
        }
    }
}

impl<I> HasMetadata for Testcase<I> {
    /// Get all the metadata into an [`hashbrown::HashMap`]
    #[inline]
    fn metadata_map(&self) -> &SerdeAnyMap {
        self.assert_metadata_resident("accessed");
        &self.metadata
    }

    /// Get all the metadata into an [`hashbrown::HashMap`] (mutable)
    #[inline]
    fn metadata_map_mut(&mut self) -> &mut SerdeAnyMap {
        self.assert_metadata_resident("mutated");
        self.mark_metadata_dirty();
        &mut self.metadata
    }

    /// Add a metadata to the metadata map without marking clean metadata dirty on duplicate error.
    #[inline]
    fn try_add_metadata<M>(&mut self, meta: M) -> Result<(), Error>
    where
        M: SerdeAny,
    {
        self.check_metadata_resident()?;
        self.metadata.try_insert(meta)?;
        self.mark_metadata_dirty();
        Ok(())
    }

    /// Remove a metadata from the metadata map without marking clean metadata dirty when absent.
    #[inline]
    fn remove_metadata<M>(&mut self) -> Option<Box<M>>
    where
        M: SerdeAny,
    {
        self.assert_metadata_resident("mutated");
        let removed = self.metadata.remove::<M>();
        if removed.is_some() {
            self.mark_metadata_dirty();
        }
        removed
    }

    /// Get metadata, or an error if it is not found or offloaded.
    #[inline]
    fn metadata<M>(&self) -> Result<&M, Error>
    where
        M: SerdeAny,
    {
        self.check_metadata_resident()?;
        self.metadata
            .get::<M>()
            .ok_or_else(|| Error::key_not_found(format!("{} not found", type_name::<M>())))
    }

    /// Get mutable metadata without marking clean metadata dirty when the key is not found.
    #[inline]
    fn metadata_mut<M>(&mut self) -> Result<&mut M, Error>
    where
        M: SerdeAny,
    {
        self.check_metadata_resident()?;
        let meta = self
            .metadata
            .get_mut::<M>()
            .ok_or_else(|| Error::key_not_found(format!("{} not found", type_name::<M>())))?;
        #[cfg(feature = "std")]
        {
            self.metadata_state = MetadataState::Dirty;
        }
        Ok(meta)
    }
}

/// Impl of a testcase
impl<I> Testcase<I> {
    /// Returns this [`Testcase`] with a loaded `Input`]
    pub fn load_input<C: Corpus<I>>(&mut self, corpus: &C) -> Result<&I, Error> {
        corpus.load_input_into(self)?;
        Ok(self.input.as_ref().unwrap())
    }

    /// Get the input, if available any
    #[inline]
    pub fn input(&self) -> &Option<I> {
        &self.input
    }

    /// Get the input, if any (mutable)
    #[inline]
    pub fn input_mut(&mut self) -> &mut Option<I> {
        // self.cached_len = None;
        #[cfg(feature = "std")]
        self.set_input_on_disk(false);
        &mut self.input
    }

    /// Set the input
    #[inline]
    pub fn set_input(&mut self, input: I) {
        #[cfg(feature = "std")]
        self.set_input_on_disk(false);
        self.input = Some(input);
    }

    /// Forgets what an on-disk corpus knows about this testcase, so serializing it is complete.
    #[inline]
    #[cfg_attr(not(feature = "std"), expect(clippy::unused_self))]
    pub(crate) fn detach_from_disk(&self) {
        #[cfg(feature = "std")]
        {
            self.set_input_on_disk(false);
            self.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        }
    }

    /// Sets if `file_path` holds exactly the current input. Every mutable access resets this.
    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn set_input_on_disk(&self, on_disk: bool) {
        self.input_on_disk.set(on_disk);
    }

    /// If `file_path` holds exactly the current input.
    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn is_input_on_disk(&self) -> bool {
        self.input_on_disk.get()
    }

    /// Drops the input from memory, unless it cannot be loaded from disk again.
    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn evict_input(&mut self) {
        if self.is_input_on_disk() {
            self.input = None;
        }
    }

    /// If a metadata cache tracks this testcase, and can load the current metadata from disk.
    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn is_metadata_reloadable(&self) -> bool {
        self.metadata_cache_flag.get() != MetadataCacheFlag::Untracked
            && self.metadata_state != MetadataState::Dirty
            && self.metadata_path.is_some()
    }

    /// Get the filename, if any
    #[inline]
    pub fn filename(&self) -> &Option<String> {
        &self.filename
    }

    /// Get the filename, if any (mutable)
    #[inline]
    pub fn filename_mut(&mut self) -> &mut Option<String> {
        &mut self.filename
    }

    /// Get the filename path, if any
    #[inline]
    #[cfg(feature = "std")]
    pub fn file_path(&self) -> &Option<PathBuf> {
        &self.file_path
    }

    /// Get the filename path, if any (mutable)
    #[inline]
    #[cfg(feature = "std")]
    pub fn file_path_mut(&mut self) -> &mut Option<PathBuf> {
        self.set_input_on_disk(false);
        &mut self.file_path
    }

    /// Get the metadata path, if any
    #[inline]
    #[cfg(feature = "std")]
    pub fn metadata_path(&self) -> &Option<PathBuf> {
        &self.metadata_path
    }

    /// Get the metadata path, if any (mutable)
    #[inline]
    #[cfg(feature = "std")]
    pub fn metadata_path_mut(&mut self) -> &mut Option<PathBuf> {
        &mut self.metadata_path
    }

    /// Returns `true` if this testcase's metadata is currently evicted to disk.
    #[inline]
    #[must_use]
    #[cfg(feature = "std")]
    pub const fn is_metadata_offloaded(&self) -> bool {
        matches!(self.metadata_state, MetadataState::Offloaded)
    }

    #[inline]
    #[cfg(feature = "std")]
    pub(crate) const fn is_metadata_dirty(&self) -> bool {
        matches!(self.metadata_state, MetadataState::Dirty)
    }

    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn mark_metadata_clean(&mut self) {
        self.metadata_state = MetadataState::Clean;
    }

    /// Drop the in-memory metadata map (including its backing bucket allocation).
    /// Empty maps stay [`MetadataState::Clean`] so subsequent reads skip disk I/O.
    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn offload_metadata(&mut self) {
        debug_assert_ne!(self.metadata_state, MetadataState::Dirty);
        if self.metadata_state == MetadataState::Offloaded {
            return;
        }
        let was_empty = self.metadata.is_empty();
        self.metadata = SerdeAnyMap::new();
        self.metadata_state = if was_empty {
            MetadataState::Clean
        } else {
            MetadataState::Offloaded
        };
    }

    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn restore_metadata(&mut self, metadata: SerdeAnyMap) {
        self.metadata = metadata;
        self.metadata_state = MetadataState::Clean;
    }

    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn metadata_cache_flag(&self) -> MetadataCacheFlag {
        self.metadata_cache_flag.get()
    }

    #[inline]
    #[cfg(feature = "std")]
    pub(crate) fn set_metadata_cache_flag(&self, flag: MetadataCacheFlag) {
        self.metadata_cache_flag.set(flag);
    }

    /// Get the executions
    #[inline]
    pub fn executions(&self) -> &u64 {
        &self.executions
    }

    /// Get the executions (mutable)
    #[inline]
    pub fn executions_mut(&mut self) -> &mut u64 {
        &mut self.executions
    }

    /// Set the executions
    #[inline]
    pub fn set_executions(&mut self, executions: u64) {
        self.executions = executions;
    }

    /// Get the execution time of the testcase
    #[inline]
    pub fn exec_time(&self) -> &Option<Duration> {
        &self.exec_time
    }

    /// Get the execution time of the testcase (mutable)
    #[inline]
    pub fn exec_time_mut(&mut self) -> &mut Option<Duration> {
        &mut self.exec_time
    }

    /// Sets the execution time of the current testcase
    #[inline]
    pub fn set_exec_time(&mut self, time: Duration) {
        self.exec_time = Some(time);
    }

    /// Get the `scheduled_count`
    #[inline]
    pub fn scheduled_count(&self) -> usize {
        self.scheduled_count
    }

    /// Set the `scheduled_count`
    #[inline]
    pub fn set_scheduled_count(&mut self, scheduled_count: usize) {
        self.scheduled_count = scheduled_count;
    }

    /// Get `disabled`
    #[inline]
    pub fn disabled(&self) -> bool {
        self.disabled
    }

    /// Set the testcase as disabled
    #[inline]
    pub fn set_disabled(&mut self, disabled: bool) {
        self.disabled = disabled;
    }

    /// Get the corpus id of the testcase
    #[inline]
    pub fn corpus_id(&self) -> Option<CorpusId> {
        self.corpus_id
    }

    /// Set the corpus id of the testcase
    #[inline]
    pub fn set_corpus_id(&mut self, id: Option<CorpusId>) {
        self.corpus_id = id;
    }

    /// Get the hit feedbacks
    #[inline]
    #[cfg(feature = "track_hit_feedbacks")]
    pub fn hit_feedbacks(&self) -> &Vec<Cow<'static, str>> {
        &self.hit_feedbacks
    }

    /// Get the hit feedbacks (mutable)
    #[inline]
    #[cfg(feature = "track_hit_feedbacks")]
    pub fn hit_feedbacks_mut(&mut self) -> &mut Vec<Cow<'static, str>> {
        &mut self.hit_feedbacks
    }

    /// Get the hit objectives
    #[inline]
    #[cfg(feature = "track_hit_feedbacks")]
    pub fn hit_objectives(&self) -> &Vec<Cow<'static, str>> {
        &self.hit_objectives
    }

    /// Get the hit objectives (mutable)
    #[inline]
    #[cfg(feature = "track_hit_feedbacks")]
    pub fn hit_objectives_mut(&mut self) -> &mut Vec<Cow<'static, str>> {
        &mut self.hit_objectives
    }

    /// Create a new Testcase instance given an input
    #[inline]
    pub fn new(input: I) -> Self {
        Self {
            input: Some(input),
            filename: None,
            #[cfg(feature = "std")]
            file_path: None,
            #[cfg(feature = "std")]
            input_on_disk: Cell::new(false),
            metadata: SerdeAnyMap::default(),
            #[cfg(feature = "std")]
            metadata_path: None,
            #[cfg(feature = "std")]
            metadata_state: MetadataState::Clean,
            #[cfg(feature = "std")]
            metadata_cache_flag: Cell::new(MetadataCacheFlag::Untracked),
            exec_time: None,
            cached_len: None,
            executions: 0,
            scheduled_count: 0,
            corpus_id: None,
            parent_id: None,
            disabled: false,
            objectives_found: 0,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_feedbacks: Vec::new(),
            #[cfg(feature = "track_hit_feedbacks")]
            hit_objectives: Vec::new(),
        }
    }

    /// Creates a testcase, attaching the id of the parent
    /// that this [`Testcase`] was derived from on creation
    pub fn with_parent_id(input: I, parent_id: CorpusId) -> Self {
        Testcase {
            input: Some(input),
            filename: None,
            #[cfg(feature = "std")]
            file_path: None,
            #[cfg(feature = "std")]
            input_on_disk: Cell::new(false),
            metadata: SerdeAnyMap::default(),
            #[cfg(feature = "std")]
            metadata_path: None,
            #[cfg(feature = "std")]
            metadata_state: MetadataState::Clean,
            #[cfg(feature = "std")]
            metadata_cache_flag: Cell::new(MetadataCacheFlag::Untracked),
            exec_time: None,
            cached_len: None,
            executions: 0,
            scheduled_count: 0,
            corpus_id: None,
            parent_id: Some(parent_id),
            disabled: false,
            objectives_found: 0,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_feedbacks: Vec::new(),
            #[cfg(feature = "track_hit_feedbacks")]
            hit_objectives: Vec::new(),
        }
    }

    /// Create a new Testcase instance given an input and a `filename`
    /// If locking is enabled, make sure that testcases with the same input have the same filename
    /// to prevent ending up with duplicate testcases
    #[inline]
    pub fn with_filename(input: I, filename: String) -> Self {
        Self {
            input: Some(input),
            filename: Some(filename),
            #[cfg(feature = "std")]
            file_path: None,
            #[cfg(feature = "std")]
            input_on_disk: Cell::new(false),
            metadata: SerdeAnyMap::default(),
            #[cfg(feature = "std")]
            metadata_path: None,
            #[cfg(feature = "std")]
            metadata_state: MetadataState::Clean,
            #[cfg(feature = "std")]
            metadata_cache_flag: Cell::new(MetadataCacheFlag::Untracked),
            exec_time: None,
            cached_len: None,
            executions: 0,
            scheduled_count: 0,
            corpus_id: None,
            parent_id: None,
            disabled: false,
            objectives_found: 0,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_feedbacks: Vec::new(),
            #[cfg(feature = "track_hit_feedbacks")]
            hit_objectives: Vec::new(),
        }
    }

    /// Get the id of the parent, that this testcase was derived from
    #[must_use]
    pub fn parent_id(&self) -> Option<CorpusId> {
        self.parent_id
    }

    /// Sets the id of the parent, that this testcase was derived from
    pub fn set_parent_id(&mut self, parent_id: CorpusId) {
        self.parent_id = Some(parent_id);
    }

    /// Sets the id of the parent, that this testcase was derived from
    pub fn set_parent_id_optional(&mut self, parent_id: Option<CorpusId>) {
        self.parent_id = parent_id;
    }

    /// Gets how many objectives were found by mutating this testcase
    pub fn objectives_found(&self) -> usize {
        self.objectives_found
    }

    /// Adds one objectives to the `objectives_found` counter. Mostly called from crash handler or executor.
    pub fn found_objective(&mut self) {
        self.objectives_found = self.objectives_found.saturating_add(1);
    }
}

impl<I> Default for Testcase<I> {
    /// Create a new default Testcase
    #[inline]
    fn default() -> Self {
        Testcase {
            input: None,
            filename: None,
            metadata: SerdeAnyMap::new(),
            exec_time: None,
            cached_len: None,
            scheduled_count: 0,
            corpus_id: None,
            parent_id: None,
            #[cfg(feature = "std")]
            file_path: None,
            #[cfg(feature = "std")]
            input_on_disk: Cell::new(false),
            #[cfg(feature = "std")]
            metadata_path: None,
            #[cfg(feature = "std")]
            metadata_state: MetadataState::Clean,
            #[cfg(feature = "std")]
            metadata_cache_flag: Cell::new(MetadataCacheFlag::Untracked),
            disabled: false,
            executions: 0,
            objectives_found: 0,
            #[cfg(feature = "track_hit_feedbacks")]
            hit_feedbacks: Vec::new(),
            #[cfg(feature = "track_hit_feedbacks")]
            hit_objectives: Vec::new(),
        }
    }
}

/// Impl of a testcase when the input has len
impl<I> Testcase<I>
where
    I: HasLen,
{
    /// Get the cached `len`. Will `Error::EmptyOptional` if `len` is not yet cached.
    #[inline]
    pub fn cached_len(&mut self) -> Option<usize> {
        self.cached_len
    }

    /// Get the `len` or calculate it, if not yet calculated.
    pub fn load_len<C: Corpus<I>>(&mut self, corpus: &C) -> Result<usize, Error> {
        match &self.input {
            Some(i) => {
                let l = i.len();
                self.cached_len = Some(l);
                Ok(l)
            }
            None => {
                if let Some(l) = self.cached_len {
                    Ok(l)
                } else {
                    corpus.load_input_into(self)?;
                    self.load_len(corpus)
                }
            }
        }
    }
}

/// Create a testcase from an input
impl<I> From<I> for Testcase<I> {
    fn from(input: I) -> Self {
        Testcase::new(input)
    }
}

/// The Metadata for each testcase used in power schedules.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(
    any(not(feature = "serdeany_autoreg"), miri),
    expect(clippy::unsafe_derive_deserialize)
)] // for SerdeAny
pub struct SchedulerTestcaseMetadata {
    /// Number of bits set in bitmap, updated in `calibrate_case`
    bitmap_size: u64,
    /// Number of queue cycles behind
    handicap: u64,
    /// Path depth, initialized in `on_add`
    depth: u64,
    /// Offset in `n_fuzz`
    n_fuzz_entry: usize,
    /// Cycles used to calibrate this (not really needed if it were not for `on_replace` and `on_remove`)
    cycle_and_time: (Duration, usize),
}

impl SchedulerTestcaseMetadata {
    /// Create new [`struct@SchedulerTestcaseMetadata`]
    #[must_use]
    pub fn new(depth: u64) -> Self {
        Self {
            bitmap_size: 0,
            handicap: 0,
            depth,
            n_fuzz_entry: 0,
            cycle_and_time: (Duration::default(), 0),
        }
    }

    /// Create new [`struct@SchedulerTestcaseMetadata`] given `n_fuzz_entry`
    #[must_use]
    pub fn with_n_fuzz_entry(depth: u64, n_fuzz_entry: usize) -> Self {
        Self {
            bitmap_size: 0,
            handicap: 0,
            depth,
            n_fuzz_entry,
            cycle_and_time: (Duration::default(), 0),
        }
    }

    /// Get the bitmap size
    #[inline]
    #[must_use]
    pub fn bitmap_size(&self) -> u64 {
        self.bitmap_size
    }

    /// Set the bitmap size
    #[inline]
    pub fn set_bitmap_size(&mut self, val: u64) {
        self.bitmap_size = val;
    }

    /// Get the handicap
    #[inline]
    #[must_use]
    pub fn handicap(&self) -> u64 {
        self.handicap
    }

    /// Set the handicap
    #[inline]
    pub fn set_handicap(&mut self, val: u64) {
        self.handicap = val;
    }

    /// Get the depth
    #[inline]
    #[must_use]
    pub fn depth(&self) -> u64 {
        self.depth
    }

    /// Set the depth
    #[inline]
    pub fn set_depth(&mut self, val: u64) {
        self.depth = val;
    }

    /// Get the `n_fuzz_entry`
    #[inline]
    #[must_use]
    pub fn n_fuzz_entry(&self) -> usize {
        self.n_fuzz_entry
    }

    /// Set the `n_fuzz_entry`
    #[inline]
    pub fn set_n_fuzz_entry(&mut self, val: usize) {
        self.n_fuzz_entry = val;
    }

    /// Get the cycles
    #[inline]
    #[must_use]
    pub fn cycle_and_time(&self) -> (Duration, usize) {
        self.cycle_and_time
    }

    #[inline]
    /// Setter for cycles
    pub fn set_cycle_and_time(&mut self, cycle_and_time: (Duration, usize)) {
        self.cycle_and_time = cycle_and_time;
    }
}

libafl_bolts::impl_serdeany!(SchedulerTestcaseMetadata);

#[cfg(feature = "std")]
impl<I> Drop for Testcase<I> {
    fn drop(&mut self) {
        if let Some(filename) = &self.filename {
            let mut path = PathBuf::from(filename);
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let lockname = format!(".{name}.lafl_lock");
                path.set_file_name(lockname);
                if let Err(err) = std::fs::remove_file(&path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    log::warn!(
                        "Failed to remove testcase lockfile {}: {err}",
                        path.display()
                    );
                }
            }
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use core::cell::RefCell;

    use super::Testcase;
    use crate::inputs::BytesInput;

    #[test]
    fn snapshot_has_the_fields_of_the_testcase_in_order() {
        let testcase = RefCell::new(Testcase::new(BytesInput::new(vec![1, 2, 3])));
        let mut snapshot = vec![];
        Testcase::serialize_snapshot(&testcase, &mut serde_json::Serializer::new(&mut snapshot))
            .unwrap();
        assert_eq!(snapshot, serde_json::to_vec(&testcase).unwrap());
    }
}
