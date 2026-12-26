//! The [`CachedOnDiskCorpus`] stores [`Testcase`]s to disk, keeping a subset of them in memory/cache, evicting in a FIFO manner.

use alloc::{collections::vec_deque::VecDeque, string::String, vec::Vec};
use core::{
    cell::{Ref, RefCell, RefMut},
    num::NonZeroUsize,
};
use std::path::Path;

use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};

use crate::{
    Error,
    corpus::{
        Corpus, CorpusId, EnableDisableCorpus, HasTestcase, Testcase,
        inmemory_ondisk::{EntryState, InMemoryOnDiskCorpus, InputRetention},
        ondisk::OnDiskMetadataFormat,
        testcase::MetadataCacheFlag,
    },
    inputs::Input,
};

/// Number of serialized fields in [`CachedOnDiskCorpus`], matching its derived `Deserialize`.
const CACHED_ON_DISK_CORPUS_FIELDS: usize = 5;

/// A corpus that keeps a maximum number of [`Testcase`] inputs (and optionally metadata maps) in
/// memory and loads them from disk when used.
///
/// Inputs are evicted in FIFO order. When metadata caching is enabled via
/// [`Self::with_metadata_cache_max_len`], metadata maps are evicted with a second-chance (CLOCK)
/// policy and dirty maps are flushed atomically before eviction. Serializing the corpus (for
/// example during state snapshotting or restarts) drops unborrowed cached inputs and clean,
/// unborrowed resident metadata maps without disk I/O so snapshots stay small while dirty maps
/// remain preserved in the snapshot.
#[derive(Default, Deserialize, Clone, Debug)]
pub struct CachedOnDiskCorpus<I> {
    inner: InMemoryOnDiskCorpus<I>,
    cached_indexes: RefCell<VecDeque<CorpusId>>,
    cache_max_len: usize,
    cached_metadata: RefCell<VecDeque<CorpusId>>,
    metadata_cache_max_len: Option<NonZeroUsize>,
}

impl<I: Serialize> Serialize for CachedOnDiskCorpus<I> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.evict_cached_inputs();
        self.evict_clean_metadata();
        let Self {
            inner,
            cached_indexes,
            cache_max_len,
            cached_metadata,
            metadata_cache_max_len,
        } = self;
        let mut state =
            serializer.serialize_struct("CachedOnDiskCorpus", CACHED_ON_DISK_CORPUS_FIELDS)?;
        state.serialize_field("inner", inner)?;
        state.serialize_field("cached_indexes", cached_indexes)?;
        state.serialize_field("cache_max_len", cache_max_len)?;
        state.serialize_field("cached_metadata", cached_metadata)?;
        state.serialize_field("metadata_cache_max_len", metadata_cache_max_len)?;
        state.end()
    }
}

impl<I> CachedOnDiskCorpus<I>
where
    I: Input,
{
    fn cache_testcase_input<'a>(&'a self, testcase: &'a mut Testcase<I>) -> Result<(), Error> {
        let id = testcase
            .corpus_id()
            .ok_or_else(|| Error::unknown("The testcase is not associated with an id"))?;
        if testcase.input().is_none() {
            self.inner.load_input_into(testcase)?;
            let mut borrowed_num = 0;
            while self.cached_indexes.borrow().len() >= self.cache_max_len {
                let to_be_evicted = self.cached_indexes.borrow_mut().pop_front().unwrap();

                if let Ok(mut borrowed) = self.inner.get_from_all(to_be_evicted)?.try_borrow_mut() {
                    *borrowed.input_mut() = None;
                } else {
                    self.cached_indexes.borrow_mut().push_back(to_be_evicted);
                    borrowed_num += 1;
                    if self.cache_max_len == borrowed_num {
                        break;
                    }
                }
            }
            self.cached_indexes.borrow_mut().push_back(id);
        }
        Ok(())
    }

    #[inline]
    fn ensure_metadata_cached(
        &self,
        id: CorpusId,
        cell: &RefCell<Testcase<I>>,
    ) -> Result<(), Error> {
        let Some(max_len) = self.metadata_cache_max_len else {
            return Ok(());
        };
        let Ok(tc) = cell.try_borrow() else {
            // Already mutably borrowed via `get`/`get_from_all`, so its metadata is resident.
            return Ok(());
        };
        match tc.metadata_cache_flag() {
            MetadataCacheFlag::Referenced => return Ok(()),
            MetadataCacheFlag::Resident => {
                tc.set_metadata_cache_flag(MetadataCacheFlag::Referenced);
                return Ok(());
            }
            MetadataCacheFlag::Untracked => {}
        }
        let needs_load = tc.is_metadata_offloaded();
        drop(tc);
        self.load_and_track_metadata(id, cell, max_len, needs_load)
    }

    #[cold]
    #[inline(never)]
    fn load_and_track_metadata(
        &self,
        id: CorpusId,
        cell: &RefCell<Testcase<I>>,
        max_len: NonZeroUsize,
        needs_load: bool,
    ) -> Result<(), Error> {
        if needs_load {
            let mut tc = cell.try_borrow_mut().map_err(|err| {
                Error::illegal_state(format!(
                    "Cannot reload offloaded metadata for borrowed testcase {id:?}: {err}"
                ))
            })?;
            self.inner.load_metadata_into(&mut tc)?;
        }
        if let Err(err) = self.evict_metadata_to_fit(max_len.get() - 1) {
            // Keep the already-loaded/inserted entry tracked and avoid failing the caller's
            // operation because an unrelated dirty victim could not be flushed (that victim stays
            // resident in RAM and `flush_metadata` / `evict_all_metadata` will surface the error).
            log::warn!("Failed to evict cached testcase metadata: {err}");
        }
        cell.borrow()
            .set_metadata_cache_flag(MetadataCacheFlag::Resident);
        self.cached_metadata.borrow_mut().push_back(id);
        Ok(())
    }

    #[inline]
    fn is_metadata_tracked(&self, id: CorpusId) -> bool {
        self.metadata_cache_max_len.is_some()
            && self.inner.get_from_all_raw(id).is_ok_and(|cell| {
                cell.borrow().metadata_cache_flag() != MetadataCacheFlag::Untracked
            })
    }
}

impl<I> Corpus<I> for CachedOnDiskCorpus<I>
where
    I: Input,
{
    /// Returns the number of all enabled entries
    #[inline]
    fn count(&self) -> usize {
        self.inner.count()
    }

    /// Returns the number of all disabled entries
    fn count_disabled(&self) -> usize {
        self.inner.count_disabled()
    }

    /// Returns the number of elements including disabled entries
    #[inline]
    fn count_all(&self) -> usize {
        self.inner.count_all()
    }

    /// Add an enabled testcase to the corpus and return its index
    #[inline]
    fn add(&mut self, testcase: Testcase<I>) -> Result<CorpusId, Error> {
        let id = self
            .inner
            .add_inner(testcase, EntryState::Enabled, InputRetention::Clear)?;
        if let Some(max_len) = self.metadata_cache_max_len {
            let cell = self.inner.get(id)?;
            self.load_and_track_metadata(id, cell, max_len, false)?;
        }
        Ok(id)
    }

    /// Add a disabled testcase to the corpus and return its index
    #[inline]
    fn add_disabled(&mut self, testcase: Testcase<I>) -> Result<CorpusId, Error> {
        let id = self
            .inner
            .add_inner(testcase, EntryState::Disabled, InputRetention::Clear)?;
        if self.metadata_cache_max_len.is_some() {
            let mut tc = self.inner.get_from_all(id)?.borrow_mut();
            self.inner.evict_metadata_from(&mut tc)?;
        }
        Ok(id)
    }

    /// Replaces the testcase at `id` (same id, new testcase).
    /// Inner save clears the in-memory input, drop `id` from `cached_indexes` so the RAM cache list matches.
    fn replace(&mut self, id: CorpusId, testcase: Testcase<I>) -> Result<Testcase<I>, Error> {
        let was_meta_tracked = self.is_metadata_tracked(id);
        let (res, slot_replaced) = self
            .inner
            .replace_inner(id, testcase, InputRetention::Clear);
        if slot_replaced {
            self.cached_indexes.borrow_mut().retain(|e| *e != id);
            if was_meta_tracked {
                self.cached_metadata.borrow_mut().retain(|e| *e != id);
            }
            if let Some(max_len) = self.metadata_cache_max_len {
                match self.inner.get(id) {
                    Ok(cell) => {
                        let track_res = self.load_and_track_metadata(id, cell, max_len, false);
                        if res.is_ok() {
                            track_res?;
                        } else if let Err(err) = track_res {
                            log::warn!(
                                "Failed to track replaced testcase {id:?} after error: {err}"
                            );
                        }
                    }
                    Err(err) if res.is_ok() => return Err(err),
                    Err(get_err) => {
                        log::warn!(
                            "Failed to look up replaced testcase {id:?} after error: {get_err}"
                        );
                    }
                }
            }
        }
        res
    }

    /// Removes an entry from the corpus, returning it if it was present; considers both enabled and disabled testcases.
    fn remove(&mut self, id: CorpusId) -> Result<Testcase<I>, Error> {
        let was_meta_tracked = self.is_metadata_tracked(id);
        let res = self.inner.remove(id);
        if res.is_ok() || self.inner.get_from_all_raw(id).is_err() {
            self.cached_indexes.borrow_mut().retain(|e| *e != id);
            if was_meta_tracked {
                self.cached_metadata.borrow_mut().retain(|e| *e != id);
            }
        }
        res
    }

    /// Get by id; considers only enabled testcases
    #[inline]
    fn get(&self, id: CorpusId) -> Result<&RefCell<Testcase<I>>, Error> {
        let cell = self.inner.get(id)?;
        self.ensure_metadata_cached(id, cell)?;
        Ok(cell)
    }
    /// Get by id; considers both enabled and disabled testcases
    #[inline]
    fn get_from_all(&self, id: CorpusId) -> Result<&RefCell<Testcase<I>>, Error> {
        let cell = self.inner.get_from_all(id)?;
        self.ensure_metadata_cached(id, cell)?;
        Ok(cell)
    }

    /// Current testcase scheduled
    #[inline]
    fn current(&self) -> &Option<CorpusId> {
        self.inner.current()
    }

    /// Current testcase scheduled (mutable)
    #[inline]
    fn current_mut(&mut self) -> &mut Option<CorpusId> {
        self.inner.current_mut()
    }

    #[inline]
    fn next(&self, id: CorpusId) -> Option<CorpusId> {
        self.inner.next(id)
    }

    /// Peek the next free corpus id
    #[inline]
    fn peek_free_id(&self) -> CorpusId {
        self.inner.peek_free_id()
    }

    #[inline]
    fn prev(&self, id: CorpusId) -> Option<CorpusId> {
        self.inner.prev(id)
    }

    #[inline]
    fn first(&self) -> Option<CorpusId> {
        self.inner.first()
    }

    #[inline]
    fn last(&self) -> Option<CorpusId> {
        self.inner.last()
    }

    /// Get the nth corpus id; considers only enabled testcases
    #[inline]
    fn nth(&self, nth: usize) -> CorpusId {
        self.inner.nth(nth)
    }
    /// Get the nth corpus id; considers both enabled and disabled testcases
    #[inline]
    fn nth_from_all(&self, nth: usize) -> CorpusId {
        self.inner.nth_from_all(nth)
    }

    #[inline]
    fn load_input_into(&self, testcase: &mut Testcase<I>) -> Result<(), Error> {
        self.cache_testcase_input(testcase)?;
        Ok(())
    }

    #[inline]
    fn store_input_from(&self, testcase: &Testcase<I>) -> Result<(), Error> {
        self.inner.store_input_from(testcase)
    }

    #[inline]
    fn cloned_input_for_id(&self, id: CorpusId) -> Result<I, Error> {
        let mut testcase = self.inner.get(id)?.borrow_mut();
        self.cache_testcase_input(&mut testcase)?;
        testcase.input().clone().ok_or_else(|| {
            Error::illegal_state(format!("Input for testcase {id:?} missing after caching"))
        })
    }
}

impl<I> HasTestcase<I> for CachedOnDiskCorpus<I>
where
    I: Input,
{
    fn testcase(&self, id: CorpusId) -> Result<Ref<'_, Testcase<I>>, Error> {
        Ok(self.get(id)?.borrow())
    }

    fn testcase_mut(&self, id: CorpusId) -> Result<RefMut<'_, Testcase<I>>, Error> {
        Ok(self.get(id)?.borrow_mut())
    }
}

impl<I> EnableDisableCorpus for CachedOnDiskCorpus<I>
where
    I: Input,
{
    #[inline]
    fn disable(&mut self, id: CorpusId) -> Result<(), Error> {
        self.inner.disable(id)?;
        self.cached_indexes.borrow_mut().retain(|e| *e != id);
        if self.metadata_cache_max_len.is_some() {
            let was_tracked = {
                let mut tc = self.inner.get_from_all(id)?.borrow_mut();
                self.inner.evict_metadata_from(&mut tc)?;
                let tracked = tc.metadata_cache_flag() != MetadataCacheFlag::Untracked;
                tc.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
                tracked
            };
            if was_tracked {
                self.cached_metadata.borrow_mut().retain(|e| *e != id);
            }
        }
        Ok(())
    }

    #[inline]
    fn enable(&mut self, id: CorpusId) -> Result<(), Error> {
        self.inner.enable(id)?;
        self.cached_indexes.borrow_mut().retain(|e| *e != id);
        Ok(())
    }
}

impl<I> CachedOnDiskCorpus<I> {
    /// Creates the [`CachedOnDiskCorpus`].
    ///
    /// This corpus stores (and reads) all testcases to/from disk
    ///
    /// By default, it stores metadata for each [`Testcase`] as prettified json.
    /// Metadata will be written to a file named `.<testcase>.metadata`
    /// the metadata may include objective reason, specific information for a fuzz job, and more.
    ///
    /// If you don't want metadata, use [`CachedOnDiskCorpus::no_meta`].
    /// to pick a different metadata format, use [`CachedOnDiskCorpus::with_meta_format`].
    ///
    /// Will error, if [`std::fs::create_dir_all()`] failed for `dir_path`.
    pub fn new<P>(dir_path: P, cache_max_len: usize) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(InMemoryOnDiskCorpus::new(dir_path)?, cache_max_len)
    }

    /// Creates an [`CachedOnDiskCorpus`] that does not store [`Testcase`] metadata to disk.
    pub fn no_meta<P>(dir_path: P, cache_max_len: usize) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(InMemoryOnDiskCorpus::no_meta(dir_path)?, cache_max_len)
    }

    /// Creates the [`CachedOnDiskCorpus`] specifying the format in which `Metadata` will be saved to disk.
    ///
    /// Will error, if [`std::fs::create_dir_all()`] failed for `dir_path`.
    pub fn with_meta_format<P>(
        dir_path: P,
        cache_max_len: usize,
        meta_format: Option<OnDiskMetadataFormat>,
    ) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(
            InMemoryOnDiskCorpus::with_meta_format(dir_path, meta_format)?,
            cache_max_len,
        )
    }

    /// Creates the [`CachedOnDiskCorpus`] specifying the metadata format and the prefix to prepend
    /// to each testcase.
    ///
    /// Will error, if [`std::fs::create_dir_all()`] failed for `dir_path`.
    pub fn with_meta_format_and_prefix<P>(
        dir_path: P,
        cache_max_len: usize,
        meta_format: Option<OnDiskMetadataFormat>,
        prefix: Option<String>,
        locking: bool,
    ) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(
            InMemoryOnDiskCorpus::with_meta_format_and_prefix(
                dir_path,
                meta_format,
                prefix,
                locking,
            )?,
            cache_max_len,
        )
    }

    /// Internal constructor `fn`
    fn new_inner(
        on_disk_corpus: InMemoryOnDiskCorpus<I>,
        cache_max_len: usize,
    ) -> Result<Self, Error> {
        if cache_max_len == 0 {
            return Err(Error::illegal_argument(
                "The max cache len in CachedOnDiskCorpus cannot be 0",
            ));
        }
        Ok(Self {
            inner: on_disk_corpus,
            cached_indexes: RefCell::new(VecDeque::new()),
            cache_max_len,
            cached_metadata: RefCell::new(VecDeque::new()),
            metadata_cache_max_len: None,
        })
    }

    /// Configure the maximum number of [`Testcase`] metadata maps kept resident in memory.
    ///
    /// When set to `Some(max_len)`, older metadata maps are evicted to their `.<name>.metadata`
    /// file using a second-chance (CLOCK) policy (flushing only dirty maps) and reloaded on
    /// [`Corpus::get`] / [`Corpus::get_from_all`]. For active corpora, pair this with
    /// [`OnDiskMetadataFormat::Postcard`] to minimize serialization overhead and avoid JSON
    /// round-trip limitations (such as non-finite floats or non-string map keys). All stored
    /// metadata types must be registered for `SerdeAny` deserialization.
    ///
    /// Callers must borrow the `&RefCell<Testcase<I>>` returned by [`Corpus::get`] /
    /// [`Corpus::get_from_all`] before issuing another `get`, `get_from_all`, or `Serialize` call;
    /// accessing metadata on an offloaded [`Testcase`] (including via [`Self::inner`]) panics.
    ///
    /// Returns an error if `max_len` is `Some` while metadata persistence is disabled (`no_meta`),
    /// while `locking` is `false` (duplicate filenames would share one metadata file), or if the
    /// corpus already contains entries.
    pub fn with_metadata_cache_max_len(
        mut self,
        max_len: Option<NonZeroUsize>,
    ) -> Result<Self, Error> {
        if self.inner.has_entries() {
            return Err(Error::illegal_argument(
                "Cannot change metadata_cache_max_len on a non-empty CachedOnDiskCorpus",
            ));
        }
        if max_len.is_some() && self.inner.meta_format().is_none() {
            return Err(Error::illegal_argument(
                "Cannot enable metadata offloading on a CachedOnDiskCorpus without a metadata format",
            ));
        }
        if max_len.is_some() && !self.inner.locking() {
            return Err(Error::illegal_argument(
                "Cannot enable metadata offloading on a CachedOnDiskCorpus with locking disabled",
            ));
        }
        self.metadata_cache_max_len = max_len;
        Ok(self)
    }

    /// Returns the configured maximum number of resident [`Testcase`] metadata maps, if bounded.
    #[must_use]
    #[inline]
    pub const fn metadata_cache_max_len(&self) -> Option<NonZeroUsize> {
        self.metadata_cache_max_len
    }

    /// Flushes all dirty in-memory [`Testcase`] metadata maps to disk without evicting them.
    ///
    /// Returns an error if a dirty (or mutably borrowed) testcase cannot be borrowed for flushing
    /// or if writing its metadata file fails.
    pub fn flush_metadata(&self) -> Result<(), Error> {
        if self.metadata_cache_max_len.is_some() {
            let mut queue = self.cached_metadata.borrow_mut();
            let mut first_err = None;
            let mut i = 0;
            while i < queue.len() {
                let id = queue[i];
                let cell = match self.inner.get_from_all_raw(id) {
                    Ok(cell) => cell,
                    Err(err) => {
                        log::warn!("Dropping stale testcase {id:?} from metadata cache: {err}");
                        queue.remove(i);
                        continue;
                    }
                };
                if let Err(err) = self.inner.flush_cell_if_dirty(id, cell) {
                    if first_err.is_none() {
                        first_err = Some(err);
                    } else {
                        log::warn!("Additional metadata flush error for {id:?}: {err}");
                    }
                }
                i += 1;
            }
            match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        } else {
            self.inner.flush_metadata()
        }
    }

    /// Flushes and evicts all unborrowed resident [`Testcase`] metadata maps to disk.
    ///
    /// Does nothing when metadata offloading is disabled (`metadata_cache_max_len` is `None`).
    pub fn evict_all_metadata(&self) -> Result<(), Error> {
        if self.metadata_cache_max_len.is_none() {
            return Ok(());
        }
        self.evict_metadata_to_fit(0)
    }

    fn evict_metadata_to_fit(&self, target_len: usize) -> Result<(), Error> {
        let mut queue = self.cached_metadata.borrow_mut();
        // At most two passes: one to clear `Referenced` bits, one to evict; borrowed or unflushable
        // entries are parked until the end of the sweep so they are never retried redundantly.
        let mut remaining_spins = queue.len().saturating_mul(2);
        let mut skipped = Vec::new();
        let mut first_err = None;
        while queue.len() + skipped.len() > target_len && remaining_spins > 0 {
            remaining_spins -= 1;
            let Some(victim_id) = queue.pop_front() else {
                break;
            };
            let cell = match self.inner.get_from_all_raw(victim_id) {
                Ok(cell) => cell,
                Err(err) => {
                    log::warn!("Dropping stale testcase {victim_id:?} from metadata cache: {err}");
                    continue;
                }
            };
            let Ok(mut victim) = cell.try_borrow_mut() else {
                skipped.push(victim_id);
                continue;
            };
            match victim.metadata_cache_flag() {
                MetadataCacheFlag::Untracked => {
                    log::warn!("Unexpected untracked testcase {victim_id:?} in metadata cache");
                    continue;
                }
                MetadataCacheFlag::Referenced => {
                    victim.set_metadata_cache_flag(MetadataCacheFlag::Resident);
                    queue.push_back(victim_id);
                    continue;
                }
                MetadataCacheFlag::Resident => {}
            }
            if let Err(err) = self.inner.evict_metadata_from(&mut victim) {
                // Park failed victim until the sweep ends so one unflushable entry cannot block
                // other evictions or trigger duplicate serialization attempts in the same sweep.
                skipped.push(victim_id);
                if first_err.is_none() {
                    first_err = Some(err);
                } else {
                    log::warn!("Additional metadata eviction error for {victim_id:?}: {err}");
                }
                continue;
            }
            victim.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        }
        queue.extend(skipped);
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Drops unborrowed cached testcase inputs backed by a file on disk without I/O so serialized
    /// snapshots do not carry large inputs that already live on disk.
    fn evict_cached_inputs(&self) {
        let Ok(mut queue) = self.cached_indexes.try_borrow_mut() else {
            return;
        };
        queue.retain(|&id| {
            let cell = match self.inner.get_from_all_raw(id) {
                Ok(cell) => cell,
                Err(err) => {
                    log::warn!("Dropping stale input cache entry {id:?}: {err}");
                    return false;
                }
            };
            let Ok(mut tc) = cell.try_borrow_mut() else {
                return true;
            };
            if tc.file_path().is_none() {
                return true;
            }
            *tc.input_mut() = None;
            false
        });
    }

    /// Drops clean, unborrowed resident metadata maps without performing disk I/O or allocating
    /// (dropping the buffers still deallocates them).
    ///
    /// Dirty and currently borrowed entries stay resident and tracked so snapshots preserve
    /// unflushed mutations without touching the filesystem (e.g. from a crash handler).
    fn evict_clean_metadata(&self) {
        if self.metadata_cache_max_len.is_none() {
            return;
        }
        let Ok(mut queue) = self.cached_metadata.try_borrow_mut() else {
            return;
        };
        queue.retain(|&id| {
            let cell = match self.inner.get_from_all_raw(id) {
                Ok(cell) => cell,
                Err(err) => {
                    log::warn!("Dropping stale metadata cache entry {id:?}: {err}");
                    return false;
                }
            };
            let Ok(mut tc) = cell.try_borrow_mut() else {
                return true;
            };
            if tc.is_metadata_dirty() || tc.metadata_path().is_none() {
                return true;
            }
            tc.offload_metadata();
            tc.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
            false
        });
    }

    /// Fetch the inner corpus.
    ///
    /// Note that accessing entries directly through the inner corpus bypasses metadata reloading;
    /// check [`Testcase::is_metadata_offloaded`] before reading or mutating their metadata.
    pub fn inner(&self) -> &InMemoryOnDiskCorpus<I> {
        &self.inner
    }
}

#[cfg(test)]
pub(super) mod tests {
    use alloc::vec;
    use std::fs;

    use crate::{
        corpus::{Corpus, HasTestcase, Testcase, cached::CachedOnDiskCorpus},
        inputs::BytesInput,
    };

    #[test]
    fn cached_on_disk_replace_drops_cached_index() {
        //temporary directory
        let mut dir = std::env::temp_dir();
        dir.push("libafl_cached_on_disk_replace_test");
        let _ = fs::remove_dir_all(&dir);

        let mut corpus =
            CachedOnDiskCorpus::<BytesInput>::new(&dir, 2).expect("failed to create corpus");

        // Add a testcase and force it into the cache by loading its input
        let id = corpus
            .add(Testcase::new(BytesInput::from(vec![0x41])))
            .expect("failed to add testcase");
        {
            let mut tc = corpus.testcase_mut(id).expect("failed to get testcase mut");
            corpus
                .load_input_into(&mut tc)
                .expect("failed to load input into cache");
        }

        // Sanity check: the id should be marked as cached.
        assert!(
            corpus.cached_indexes.borrow().contains(&id),
            "id should be present in cached_indexes before replace"
        );

        // Replace the testcase at `id`. The inner corpus clears the in-memory input,
        // so CachedOnDiskCorpus::replace is expected to drop `id` from cached_indexes
        let _old = corpus
            .replace(id, Testcase::new(BytesInput::from(vec![0x42])))
            .expect("replace should succeed");

        assert!(
            !corpus.cached_indexes.borrow().contains(&id),
            "id must be removed from cached_indexes after replace"
        );
    }

    #[cfg(not(miri))]
    pub(in crate::corpus) struct TempDirGuard(std::path::PathBuf);

    #[cfg(not(miri))]
    impl core::ops::Deref for TempDirGuard {
        type Target = std::path::Path;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    #[cfg(not(miri))]
    impl AsRef<std::path::Path> for TempDirGuard {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    #[cfg(not(miri))]
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if let Err(err) = fs::remove_dir_all(&self.0)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("failed to remove temp dir {}: {err}", self.0.display());
            }
        }
    }

    #[cfg(not(miri))]
    pub(in crate::corpus) fn fresh_temp_dir(name: &str) -> TempDirGuard {
        let dir = std::env::temp_dir().join(format!("libafl_{name}_{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clean stale temp dir");
        }
        TempDirGuard(dir)
    }

    #[cfg(not(miri))]
    fn make_tc(byte: u8, depth: u64, indexes: vec::Vec<usize>) -> Testcase<BytesInput> {
        use crate::{
            HasMetadata, corpus::SchedulerTestcaseMetadata, feedbacks::MapIndexesMetadata,
        };
        #[cfg(not(feature = "serdeany_autoreg"))]
        {
            static REGISTER: std::sync::Once = std::sync::Once::new();
            REGISTER.call_once(|| {
                // SAFETY: Registered once before constructing/serializing any test `SerdeAnyMap`.
                unsafe {
                    libafl_bolts::serdeany::RegistryBuilder::register::<SchedulerTestcaseMetadata>(
                    );
                    libafl_bolts::serdeany::RegistryBuilder::register::<MapIndexesMetadata>();
                }
            });
        }
        let mut tc = Testcase::new(BytesInput::from(vec![byte]));
        tc.add_metadata(SchedulerTestcaseMetadata::new(depth));
        tc.add_metadata(MapIndexesMetadata::new(indexes));
        tc
    }

    #[test]
    #[cfg(not(miri))]
    fn cached_metadata_roundtrip_all_formats_and_preserves_exec_time() {
        use core::{num::NonZeroUsize, time::Duration};

        use crate::{
            HasMetadata,
            corpus::{SchedulerTestcaseMetadata, ondisk::OnDiskMetadataFormat},
            feedbacks::MapIndexesMetadata,
        };

        let formats = [
            ("postcard", OnDiskMetadataFormat::Postcard),
            ("json", OnDiskMetadataFormat::Json),
            ("json_pretty", OnDiskMetadataFormat::JsonPretty),
            #[cfg(feature = "gzip")]
            ("json_gzip", OnDiskMetadataFormat::JsonGzip),
        ];

        for (label, fmt) in formats {
            let dir = fresh_temp_dir(&format!("meta_rt_{label}"));
            let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(&dir, 1, Some(fmt))
                .unwrap()
                .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
                .unwrap();

            let id1 = corpus.add(make_tc(1, 7, vec![3, 11, 42])).unwrap();
            corpus
                .testcase_mut(id1)
                .unwrap()
                .set_exec_time(Duration::from_millis(123));
            let id2 = corpus.add(make_tc(2, 9, vec![100, 200])).unwrap();

            assert!(
                corpus
                    .inner()
                    .get(id1)
                    .unwrap()
                    .borrow()
                    .is_metadata_offloaded()
            );
            assert!(
                !corpus
                    .inner()
                    .get(id2)
                    .unwrap()
                    .borrow()
                    .is_metadata_offloaded()
            );

            {
                let tc1 = corpus.testcase(id1).unwrap();
                assert!(!tc1.is_metadata_offloaded());
                assert_eq!(tc1.exec_time(), &Some(Duration::from_millis(123)));
                assert_eq!(
                    tc1.metadata::<SchedulerTestcaseMetadata>().unwrap().depth(),
                    7
                );
                assert_eq!(
                    tc1.metadata::<MapIndexesMetadata>().unwrap().list,
                    vec![3, 11, 42]
                );
            }
            assert!(
                corpus
                    .inner()
                    .get(id2)
                    .unwrap()
                    .borrow()
                    .is_metadata_offloaded()
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn cached_metadata_dirty_writeback_clean_skip_and_empty_map() {
        use core::num::NonZeroUsize;

        use crate::{
            HasMetadata,
            corpus::{SchedulerTestcaseMetadata, ondisk::OnDiskMetadataFormat},
            feedbacks::MapIndexesMetadata,
        };

        let dir = fresh_temp_dir("meta_dirty");
        let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
            &dir,
            2,
            Some(OnDiskMetadataFormat::Postcard),
        )
        .unwrap()
        .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
        .unwrap();

        let id1 = corpus.add(make_tc(1, 1, vec![10, 20])).unwrap();
        #[cfg(unix)]
        let (meta_path1, ino_before) = {
            use std::os::unix::fs::MetadataExt;
            let p = corpus
                .inner()
                .get(id1)
                .unwrap()
                .borrow()
                .metadata_path()
                .clone()
                .unwrap();
            let ino = fs::metadata(&p).unwrap().ino();
            (p, ino)
        };

        // Clean eviction must not rewrite the metadata file.
        let id2 = corpus
            .add(Testcase::new(BytesInput::from(vec![2])))
            .unwrap();
        assert!(
            corpus
                .inner()
                .get(id1)
                .unwrap()
                .borrow()
                .is_metadata_offloaded()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(&meta_path1).unwrap().ino(), ino_before);
        }

        // Empty-metadata entry stays Clean (not Offloaded) when evicted, avoiding disk reads.
        {
            let mut tc1 = corpus.testcase_mut(id1).unwrap();
            tc1.metadata_map_mut()
                .get_mut::<MapIndexesMetadata>()
                .unwrap()
                .list
                .push(30);
        }
        assert!(
            !corpus
                .inner()
                .get(id2)
                .unwrap()
                .borrow()
                .is_metadata_offloaded()
        );

        // Adding metadata later to the previously empty `id2` must be tracked and persisted.
        {
            let mut tc2 = corpus.testcase_mut(id2).unwrap();
            tc2.add_metadata(SchedulerTestcaseMetadata::new(55));
        }
        // `id1` was dirty and evicted -> reload verifies mutation persisted.
        assert!(
            corpus
                .inner()
                .get(id1)
                .unwrap()
                .borrow()
                .is_metadata_offloaded()
        );
        {
            let mut tc1 = corpus.testcase_mut(id1).unwrap();
            assert_eq!(
                tc1.metadata::<MapIndexesMetadata>().unwrap().list,
                vec![10, 20, 30]
            );
            // Removing all metadata leaves a dirty empty map: must flush empty and stay Clean.
            assert!(tc1.remove_metadata::<MapIndexesMetadata>().is_some());
            assert!(tc1.remove_metadata::<SchedulerTestcaseMetadata>().is_some());
        }
        // Reload `id2` (evicting `id1`) and verify `id2`'s late-added metadata survived.
        {
            let tc2 = corpus.testcase(id2).unwrap();
            assert_eq!(
                tc2.metadata::<SchedulerTestcaseMetadata>().unwrap().depth(),
                55
            );
        }
        assert!(
            !corpus
                .inner()
                .get(id1)
                .unwrap()
                .borrow()
                .is_metadata_offloaded()
        );
        assert!(corpus.testcase(id1).unwrap().metadata_map().is_empty());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(not(miri))]
    fn cached_metadata_clock_borrow_safety_lifecycle_and_serde() {
        use core::num::NonZeroUsize;

        use crate::{
            HasMetadata,
            corpus::{
                EnableDisableCorpus, OnDiskCorpus, SchedulerTestcaseMetadata,
                ondisk::OnDiskMetadataFormat,
            },
            feedbacks::MapIndexesMetadata,
        };

        let dir = fresh_temp_dir("meta_clock");
        let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
            &dir,
            2,
            Some(OnDiskMetadataFormat::Postcard),
        )
        .unwrap()
        .with_metadata_cache_max_len(Some(NonZeroUsize::new(2).unwrap()))
        .unwrap();

        let is_offloaded = |c: &CachedOnDiskCorpus<BytesInput>, id| {
            c.inner()
                .get_from_all(id)
                .unwrap()
                .borrow()
                .is_metadata_offloaded()
        };
        let depth =
            |tc: &Testcase<BytesInput>| tc.metadata::<SchedulerTestcaseMetadata>().unwrap().depth();

        // CLOCK second-chance: add id_a, id_b; touch id_a -> adding id_c evicts id_b, keeps id_a.
        let id_a = corpus.add(make_tc(1, 1, vec![1; 64])).unwrap();
        let id_b = corpus.add(make_tc(2, 2, vec![2; 64])).unwrap();
        assert_eq!(depth(&corpus.testcase(id_a).unwrap()), 1);
        let id_c = corpus.add(make_tc(3, 3, vec![3; 64])).unwrap();
        assert!(!is_offloaded(&corpus, id_a));
        assert!(is_offloaded(&corpus, id_b));
        assert!(!is_offloaded(&corpus, id_c));

        // Borrow safety: holding `id_a` and `id_c` borrowed must not panic or spin loading `id_b`.
        {
            let held_a = corpus.testcase(id_a).unwrap();
            let held_c = corpus.testcase_mut(id_c).unwrap();
            let loaded_b = corpus.testcase(id_b).unwrap();
            assert_eq!(depth(&held_a), 1);
            assert_eq!(depth(&held_c), 3);
            assert_eq!(depth(&loaded_b), 2);
        }

        // Disabled entries are immediately offloaded and reload cleanly on enable + get.
        let id_d = corpus.add_disabled(make_tc(4, 4, vec![4; 64])).unwrap();
        assert!(is_offloaded(&corpus, id_d));
        corpus.enable(id_d).unwrap();
        assert_eq!(depth(&corpus.testcase(id_d).unwrap()), 4);
        corpus.disable(id_d).unwrap();
        assert!(is_offloaded(&corpus, id_d));

        // Serde round-trip (StateRestorer path) keeps offloaded entries offloaded and reloadable.
        let bytes = postcard::to_allocvec(&corpus).unwrap();
        let mut restored: CachedOnDiskCorpus<BytesInput> = postcard::from_bytes(&bytes).unwrap();
        assert!(is_offloaded(&restored, id_d));
        let removed_d = restored.remove(id_d).unwrap();
        assert!(!removed_d.is_metadata_offloaded());
        assert_eq!(
            removed_d
                .metadata::<MapIndexesMetadata>()
                .unwrap()
                .list
                .len(),
            64
        );

        // `replace` on an offloaded entry returns the old testcase with metadata intact.
        let id_e = restored.add(make_tc(5, 5, vec![5])).unwrap();
        let _id_f = restored.add(make_tc(6, 6, vec![6])).unwrap();
        assert!(is_offloaded(&restored, id_a));
        let old_a = restored.replace(id_a, make_tc(7, 7, vec![7])).unwrap();
        assert_eq!(depth(&old_a), 1);
        assert_eq!(depth(&restored.testcase(id_a).unwrap()), 7);
        assert!(is_offloaded(&restored, id_e));

        // Non-empty corpus rejects changing `metadata_cache_max_len`.
        assert!(restored.with_metadata_cache_max_len(None).is_err());

        // `no_meta` rejects enabling metadata offloading; `OnDiskCorpus::no_meta` works.
        let no_meta_dir = fresh_temp_dir("meta_none");
        let no_meta = CachedOnDiskCorpus::<BytesInput>::no_meta(&no_meta_dir, 2).unwrap();
        assert!(
            no_meta
                .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
                .is_err()
        );
        let od_no_meta = OnDiskCorpus::<BytesInput>::no_meta(&no_meta_dir).unwrap();
        assert_eq!(od_no_meta.count(), 0);

        // `OnDiskCorpus` offloads metadata by default (cache size 1) and allows opting out.
        let od_dir = fresh_temp_dir("meta_ondisk");
        let mut od = OnDiskCorpus::<BytesInput>::new(&od_dir).unwrap();
        let s1 = od.add(make_tc(1, 11, vec![100_000; 2048])).unwrap();
        let s2 = od.add(make_tc(2, 22, vec![200_000; 2048])).unwrap();
        let od_bytes = postcard::to_allocvec(&od).unwrap();
        assert!(
            od_bytes.len() < 1024,
            "OnDiskCorpus snapshot should omit offloaded/clean metadata, got {} bytes",
            od_bytes.len()
        );
        assert_eq!(
            od.testcase(s1)
                .unwrap()
                .metadata::<SchedulerTestcaseMetadata>()
                .unwrap()
                .depth(),
            11
        );
        assert_eq!(
            od.testcase(s2)
                .unwrap()
                .metadata::<SchedulerTestcaseMetadata>()
                .unwrap()
                .depth(),
            22
        );

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&no_meta_dir).unwrap();
        fs::remove_dir_all(&od_dir).unwrap();
    }

    #[test]
    #[cfg(not(miri))]
    fn locked_remove_truncates_counter_and_cleans_metadata_files() {
        use crate::corpus::ondisk::OnDiskMetadataFormat;

        let dir = fresh_temp_dir("meta_lock_ctr");
        let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format_and_prefix(
            &dir,
            2,
            Some(OnDiskMetadataFormat::Postcard),
            None,
            true,
        )
        .unwrap();

        let mut ids = vec::Vec::new();
        for _ in 0..10 {
            let tc = Testcase::with_filename(BytesInput::from(vec![0xAA]), "dup".into());
            ids.push(corpus.add(tc).unwrap());
        }
        // Decrementing 10 -> 9 must truncate the lockfile (not leave "90") and remove each .metadata.
        for id in ids {
            let removed = corpus.remove(id).unwrap();
            assert!(!removed.metadata_path().as_ref().unwrap().exists());
        }
        assert!(!dir.join("dup").exists());
        assert!(!dir.join(".dup").exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    #[cfg(not(miri))]
    fn failed_replace_preserves_cache_tracking_without_heuristic() {
        use core::num::NonZeroUsize;

        use crate::corpus::{ondisk::OnDiskMetadataFormat, testcase::MetadataCacheFlag};

        // Case 1: metadata_cache_max_len == None; failing replace on missing filename/input must
        // keep `id` in `cached_indexes`.
        let dir_none = fresh_temp_dir("meta_rep_none");
        let mut corpus_none = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
            &dir_none,
            2,
            Some(OnDiskMetadataFormat::Postcard),
        )
        .unwrap();
        let id = corpus_none.add(make_tc(1, 1, vec![1])).unwrap();
        let _ = corpus_none.cloned_input_for_id(id).unwrap();
        assert!(corpus_none.cached_indexes.borrow().contains(&id));
        // Replacement testcase has neither filename nor input -> target_filename fails before swap.
        let mut bad_tc = Testcase::new(BytesInput::from(vec![2]));
        *bad_tc.input_mut() = None;
        assert!(corpus_none.replace(id, bad_tc).is_err());
        assert!(corpus_none.cached_indexes.borrow().contains(&id));

        // Case 2: metadata_cache_max_len == Some(1) with evicted entry whose metadata is empty;
        // failing replace must not drop `id` from `cached_indexes` or misclassify the slot.
        let dir_evicted = fresh_temp_dir("meta_rep_evicted");
        let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
            &dir_evicted,
            2,
            Some(OnDiskMetadataFormat::Postcard),
        )
        .unwrap()
        .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
        .unwrap();
        let id1 = corpus
            .add(Testcase::new(BytesInput::from(vec![10])))
            .unwrap();
        let _ = corpus.cloned_input_for_id(id1).unwrap();
        let _id2 = corpus
            .add(Testcase::new(BytesInput::from(vec![20])))
            .unwrap();
        assert!(corpus.cached_indexes.borrow().contains(&id1));
        assert!(
            !corpus
                .inner()
                .get(id1)
                .unwrap()
                .borrow()
                .is_metadata_offloaded()
        );
        assert_eq!(
            corpus
                .inner()
                .get(id1)
                .unwrap()
                .borrow()
                .metadata_cache_flag(),
            MetadataCacheFlag::Untracked
        );
        assert!(!corpus.cached_metadata.borrow().contains(&id1));

        let mut bad_tc = Testcase::new(BytesInput::from(vec![30]));
        *bad_tc.input_mut() = None;
        assert!(corpus.replace(id1, bad_tc).is_err());
        assert!(corpus.cached_indexes.borrow().contains(&id1));
        assert!(!corpus.cached_metadata.borrow().contains(&id1));
        assert_eq!(
            corpus
                .inner()
                .get(id1)
                .unwrap()
                .borrow()
                .metadata_cache_flag(),
            MetadataCacheFlag::Untracked
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn cached_on_disk_clears_input_on_add_and_replace() {
        use core::num::NonZeroUsize;

        use crate::corpus::ondisk::OnDiskMetadataFormat;

        let dir = fresh_temp_dir("cached_clears_input");
        let mut corpus = CachedOnDiskCorpus::<BytesInput>::no_meta(&dir, 2).unwrap();

        let id = corpus
            .add(Testcase::with_filename(
                BytesInput::from(vec![1, 2]),
                "same".into(),
            ))
            .unwrap();
        assert!(corpus.get(id).unwrap().borrow().input().is_none());
        assert!(corpus.cached_indexes.borrow().is_empty());

        // Failed same-filename replace restores the old entry on disk and keeps its input cleared.
        let mut bad_same = Testcase::with_filename(BytesInput::from(vec![0]), "same".into());
        *bad_same.input_mut() = None;
        assert!(corpus.replace(id, bad_same).is_err());
        assert!(corpus.get(id).unwrap().borrow().input().is_none());
        assert!(corpus.cached_indexes.borrow().is_empty());

        // `InMemoryCorpus::replace` does not populate `corpus_id`, which `cloned_input_for_id`
        // requires to track the reloaded entry in `cached_indexes`.
        let make_replacement = |bytes: &[u8], name: &str| {
            let mut tc = Testcase::with_filename(BytesInput::from(bytes.to_vec()), name.into());
            tc.set_corpus_id(Some(id));
            tc
        };

        // Same-filename replace clears the new input and preserves `old`'s unloaded state.
        let old = corpus
            .replace(id, make_replacement(&[3, 4], "same"))
            .unwrap();
        assert!(old.input().is_none());
        assert!(corpus.get(id).unwrap().borrow().input().is_none());
        assert!(corpus.cached_indexes.borrow().is_empty());
        assert_eq!(
            corpus.cloned_input_for_id(id).unwrap(),
            BytesInput::from(vec![3, 4])
        );

        // Different-filename replace clears the new input and drops `id` from `cached_indexes`.
        let old = corpus
            .replace(id, make_replacement(&[5, 6], "other"))
            .unwrap();
        assert_eq!(old.input().as_ref(), Some(&BytesInput::from(vec![3, 4])));
        assert!(corpus.get(id).unwrap().borrow().input().is_none());
        assert!(!corpus.cached_indexes.borrow().contains(&id));

        // If removing the old file fails after saving and swapping the new entry, the saved entry's
        // input must still be cleared so it cannot remain resident and untracked.
        assert_eq!(
            corpus.cloned_input_for_id(id).unwrap(),
            BytesInput::from(vec![5, 6])
        );
        let old_path = corpus
            .get(id)
            .unwrap()
            .borrow()
            .file_path()
            .clone()
            .unwrap();
        fs::remove_file(&old_path).unwrap();
        let res = corpus.replace(id, make_replacement(&[7, 8], "after_err"));
        assert!(res.is_err());
        {
            let tc = corpus.get(id).unwrap().borrow();
            assert_eq!(tc.filename().as_deref(), Some("after_err"));
            assert!(tc.input().is_none());
        }
        assert!(!corpus.cached_indexes.borrow().contains(&id));
        assert_eq!(
            corpus.cloned_input_for_id(id).unwrap(),
            BytesInput::from(vec![7, 8])
        );

        // `add_disabled` clears the input immediately and does not track it in `cached_indexes`.
        let disabled_id = corpus
            .add_disabled(Testcase::new(BytesInput::from(vec![9, 10])))
            .unwrap();
        assert!(
            corpus
                .get_from_all(disabled_id)
                .unwrap()
                .borrow()
                .input()
                .is_none()
        );
        assert!(!corpus.cached_indexes.borrow().contains(&disabled_id));

        // Also verify `add` clears the input when metadata offloading is enabled.
        let meta_dir = fresh_temp_dir("cached_clears_input_meta");
        let mut meta_corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
            &meta_dir,
            2,
            Some(OnDiskMetadataFormat::Postcard),
        )
        .unwrap()
        .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
        .unwrap();
        let meta_id = meta_corpus
            .add(Testcase::new(BytesInput::from(vec![11, 12])))
            .unwrap();
        assert!(
            meta_corpus
                .inner()
                .get(meta_id)
                .unwrap()
                .borrow()
                .input()
                .is_none()
        );
        assert!(meta_corpus.cached_indexes.borrow().is_empty());
    }
}
