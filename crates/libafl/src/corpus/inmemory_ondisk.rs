//! [`InMemoryOnDiskCorpus`] saves testcases to disk and keeps enabled inputs in memory.

use alloc::string::{String, ToString};
use core::{
    cell::{Ref, RefCell, RefMut},
    sync::atomic::{AtomicUsize, Ordering},
};
use std::{
    fs,
    fs::{File, OpenOptions},
    io,
    io::{Read, Seek, SeekFrom, Write},
    path::{self, Path, PathBuf},
};

use fs2::FileExt;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};

use super::{
    EnableDisableCorpus, HasTestcase,
    inmemory::SerializeWithoutFileBackedInputs,
    ondisk::{OnDiskMetadata, OnDiskMetadataFormat},
    testcase::MetadataCacheFlag,
};
use crate::{
    Error, HasMetadata,
    corpus::{Corpus, CorpusId, InMemoryCorpus, Testcase},
    inputs::Input,
};

/// Monotonic per-process counter ensuring concurrent metadata temp files never collide.
static METADATA_TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Creates the given `path` and returns an error if it fails.
/// If the create succeeds, it will return the file.
/// If the create fails for _any_ reason, including, but not limited to, a preexisting existing file of that name,
/// it will instead return the respective [`io::Error`].
fn create_new<P: AsRef<Path>>(path: P) -> Result<File, io::Error> {
    OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(path)
}

/// Tries to create the given `path` and returns `None` _only_ if the file already existed.
/// If the create succeeds, it will return the file.
/// If the create fails for some other reason, it will instead return the respective [`io::Error`].
fn try_create_new<P: AsRef<Path>>(path: P) -> Result<Option<File>, io::Error> {
    match create_new(path) {
        Ok(ret) => Ok(Some(ret)),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(err) => Err(err),
    }
}

/// Removes `path`, ignoring `NotFound` and logging a warning on other I/O errors.
fn remove_file_if_exists(path: &Path, label: &str) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        log::warn!("Failed to remove {label} {}: {err}", path.display());
    }
}

/// Whether to keep a testcase's input loaded in memory after saving it to disk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum InputRetention {
    Keep,
    Clear,
}

/// Whether a newly added testcase starts enabled or disabled.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum EntryState {
    Enabled,
    Disabled,
}

/// Number of serialized fields in [`InMemoryOnDiskCorpus`], matching its derived `Deserialize`.
const IN_MEMORY_ON_DISK_CORPUS_FIELDS: usize = 5;

/// A corpus able to store [`Testcase`]s to disk, while also keeping enabled inputs in memory.
///
/// [`Corpus::add`] and [`Corpus::replace`] retain enabled inputs in memory after saving so reads
/// avoid redundant disk I/O. Serializing the corpus (for example during state snapshotting or
/// restarts) omits unborrowed inputs that are backed by a file on disk without evicting them from
/// memory, keeping snapshots compact while allowing deserialized instances to reload inputs on
/// demand and keeping the live process's in-memory cache warm. Use
/// [`crate::corpus::CachedOnDiskCorpus`] to limit the number of resident inputs or
/// [`crate::corpus::OnDiskCorpus`] to load inputs on demand.
///
/// Entries added via [`Corpus::add_disabled`] clear their in-memory input after saving and reload
/// it on demand. Metadata is written to a `.<filename>.metadata` file in the same folder by
/// default.
#[derive(Default, Deserialize, Clone, Debug)]
pub struct InMemoryOnDiskCorpus<I> {
    inner: InMemoryCorpus<I>,
    dir_path: PathBuf,
    meta_format: Option<OnDiskMetadataFormat>,
    prefix: Option<String>,
    locking: bool,
}

impl<I: Serialize> Serialize for InMemoryOnDiskCorpus<I> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self {
            inner,
            dir_path,
            meta_format,
            prefix,
            locking,
        } = self;
        let mut state =
            serializer.serialize_struct("InMemoryOnDiskCorpus", IN_MEMORY_ON_DISK_CORPUS_FIELDS)?;
        state.serialize_field("inner", &SerializeWithoutFileBackedInputs(inner))?;
        state.serialize_field("dir_path", dir_path)?;
        state.serialize_field("meta_format", meta_format)?;
        state.serialize_field("prefix", prefix)?;
        state.serialize_field("locking", locking)?;
        state.end()
    }
}

impl<I> Corpus<I> for InMemoryOnDiskCorpus<I>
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
        self.add_inner(testcase, EntryState::Enabled, InputRetention::Keep)
    }

    /// Add a disabled testcase to the corpus and return its index, clearing its in-memory input after saving.
    #[inline]
    fn add_disabled(&mut self, testcase: Testcase<I>) -> Result<CorpusId, Error> {
        self.add_inner(testcase, EntryState::Disabled, InputRetention::Clear)
    }

    /// Replaces the testcase at the given idx
    #[inline]
    fn replace(&mut self, id: CorpusId, testcase: Testcase<I>) -> Result<Testcase<I>, Error> {
        self.replace_inner(id, testcase, InputRetention::Keep).0
    }

    /// Removes an entry from the corpus, returning it if it was present; considers both enabled and disabled corpus
    #[inline]
    fn remove(&mut self, id: CorpusId) -> Result<Testcase<I>, Error> {
        {
            let mut existing = self.inner.get_from_all(id)?.borrow_mut();
            self.load_metadata_into(&mut existing)?;
        }
        let entry = self.inner.remove(id)?;
        self.remove_testcase(&entry)?;
        entry.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        Ok(entry)
    }

    /// Get by id; considers only enabled testcases
    #[inline]
    fn get(&self, id: CorpusId) -> Result<&RefCell<Testcase<I>>, Error> {
        self.inner.get(id)
    }

    /// Get by id; considers both enabled and disabled testcases
    #[inline]
    fn get_from_all(&self, id: CorpusId) -> Result<&RefCell<Testcase<I>>, Error> {
        self.inner.get_from_all(id)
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

    fn load_input_into(&self, testcase: &mut Testcase<I>) -> Result<(), Error> {
        if testcase.input_mut().is_none() {
            let Some(file_path) = testcase.file_path().as_ref() else {
                return Err(Error::illegal_argument(
                    "No file path set for testcase. Could not load inputs.",
                ));
            };
            let input = I::from_file(file_path)?;
            testcase.set_input(input);
        }
        Ok(())
    }

    fn store_input_from(&self, testcase: &Testcase<I>) -> Result<(), Error> {
        // Store the input to disk
        let Some(file_path) = testcase.file_path() else {
            return Err(Error::illegal_argument(
                "No file path set for testcase. Could not store input to disk.",
            ));
        };
        let Some(input) = testcase.input() else {
            return Err(Error::illegal_argument(
                "No input available for testcase. Could not store anything.",
            ));
        };
        input.to_file(file_path)
    }
}

impl<I> EnableDisableCorpus for InMemoryOnDiskCorpus<I>
where
    I: Input,
{
    #[inline]
    fn disable(&mut self, id: CorpusId) -> Result<(), Error> {
        {
            let mut testcase = self.inner.get(id)?.borrow_mut();
            self.flush_metadata_if_dirty(&mut testcase)?;
        }
        self.inner.disable(id)
    }

    #[inline]
    fn enable(&mut self, id: CorpusId) -> Result<(), Error> {
        self.inner.enable(id)?;
        let flush_res = {
            let mut testcase = self.get_from_all(id)?.borrow_mut();
            self.flush_metadata_if_dirty(&mut testcase)
        };
        if let Err(err) = flush_res {
            if let Err(disable_err) = self.inner.disable(id) {
                log::warn!("Failed to roll back enabled testcase {id:?}: {disable_err}");
            }
            return Err(err);
        }
        Ok(())
    }
}

impl<I> HasTestcase<I> for InMemoryOnDiskCorpus<I>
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

impl<I> InMemoryOnDiskCorpus<I> {
    /// Creates an [`InMemoryOnDiskCorpus`].
    ///
    /// This corpus stores all testcases to disk and keeps enabled inputs in memory.
    ///
    /// By default, it stores metadata for each [`Testcase`] as prettified json.
    /// Metadata will be written to a file named `.<testcase>.metadata`
    /// The metadata may include objective reason, specific information for a fuzz job, and more.
    ///
    /// If you don't want metadata, use [`InMemoryOnDiskCorpus::no_meta`].
    /// To pick a different metadata format, use [`InMemoryOnDiskCorpus::with_meta_format`].
    ///
    /// Will error, if [`fs::create_dir_all()`] failed for `dir_path`.
    pub fn new<P>(dir_path: P) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(
            dir_path.as_ref(),
            Some(OnDiskMetadataFormat::JsonPretty),
            None,
            true,
        )
    }

    /// Creates the [`InMemoryOnDiskCorpus`] specifying the format in which `Metadata` will be saved to disk.
    ///
    /// Will error, if [`fs::create_dir_all()`] failed for `dir_path`.
    pub fn with_meta_format<P>(
        dir_path: P,
        meta_format: Option<OnDiskMetadataFormat>,
    ) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(dir_path.as_ref(), meta_format, None, true)
    }

    /// Creates the [`InMemoryOnDiskCorpus`] specifying the format in which `Metadata` will be saved to disk
    /// and the prefix for the filenames.
    ///
    /// Will error, if [`fs::create_dir_all()`] failed for `dir_path`.
    pub fn with_meta_format_and_prefix<P>(
        dir_path: P,
        meta_format: Option<OnDiskMetadataFormat>,
        prefix: Option<String>,
        locking: bool,
    ) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(dir_path.as_ref(), meta_format, prefix, locking)
    }

    /// Creates an [`InMemoryOnDiskCorpus`] that will not store .metadata files
    ///
    /// Will error, if [`fs::create_dir_all()`] failed for `dir_path`.
    pub fn no_meta<P>(dir_path: P) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        Self::new_inner(dir_path.as_ref(), None, None, true)
    }

    /// Private fn to crate a new corpus at the given (non-generic) path with the given optional `meta_format`
    fn new_inner(
        dir_path: &Path,
        meta_format: Option<OnDiskMetadataFormat>,
        prefix: Option<String>,
        locking: bool,
    ) -> Result<Self, Error> {
        let dir_path = path::absolute(dir_path)?;
        match fs::create_dir_all(&dir_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        Ok(InMemoryOnDiskCorpus {
            inner: InMemoryCorpus::new(),
            dir_path,
            meta_format,
            prefix,
            locking,
        })
    }

    fn apply_prefix(&self, base: String) -> String {
        match &self.prefix {
            Some(pref) => format!("{pref}{base}"),
            None => base,
        }
    }

    fn target_filename(&self, testcase: &Testcase<I>, id: Option<CorpusId>) -> Result<String, Error>
    where
        I: Input,
    {
        let base = match testcase.filename() {
            Some(name) => name.clone(),
            None => testcase
                .input()
                .as_ref()
                .ok_or_else(|| {
                    Error::illegal_argument(
                        "No input available for testcase. Could not generate filename.",
                    )
                })?
                .generate_name(id),
        };
        Ok(self.apply_prefix(base))
    }

    /// Sets the filename for a [`Testcase`].
    /// If an error gets returned from the corpus (i.e., file exists), we'll have to retry with a different filename.
    /// Renaming testcases will most likely cause duplicate testcases to not be handled correctly
    /// if testcases with the same input are not given the same filename.
    /// Only rename when you know what you are doing.
    #[inline]
    pub fn rename_testcase(
        &self,
        testcase: &mut Testcase<I>,
        filename: String,
        _id: Option<CorpusId>,
    ) -> Result<(), Error>
    where
        I: Input,
    {
        let Some(old_filename) = testcase.filename().clone() else {
            return Err(Error::illegal_argument(
                "Cannot rename testcase without name!",
            ));
        };
        let new_filename = self.apply_prefix(filename);
        if old_filename == new_filename {
            return Ok(());
        }

        let was_offloaded = testcase.is_metadata_offloaded();
        self.load_metadata_into(testcase)?;
        let had_input = testcase.input().is_some();
        if !had_input {
            self.load_input_into(testcase)?;
        }

        let old_file_path = testcase.file_path().clone();
        let old_metadata_path = testcase.metadata_path().clone();
        *testcase.file_path_mut() = None;
        if let Err(err) = self.save_testcase_with_name(testcase, new_filename) {
            *testcase.file_path_mut() = old_file_path;
            if !had_input {
                *testcase.input_mut() = None;
            }
            if was_offloaded && let Err(evict_err) = self.evict_metadata_from(testcase) {
                log::warn!(
                    "Failed to re-evict testcase metadata after rename failure: {evict_err}"
                );
            }
            return Err(err);
        }
        if !had_input {
            *testcase.input_mut() = None;
        }
        if was_offloaded {
            self.evict_metadata_from(testcase)?;
        }
        self.remove_testcase_files(&old_filename, old_metadata_path.as_deref())
    }

    pub(crate) fn replace_inner(
        &mut self,
        id: CorpusId,
        mut testcase: Testcase<I>,
        retention: InputRetention,
    ) -> (Result<Testcase<I>, Error>, bool)
    where
        I: Input,
    {
        if let Err(err) = Self::ensure_metadata_resident(&testcase) {
            return (Err(err), false);
        }
        let new_file_name = match self.target_filename(&testcase, Some(id)) {
            Ok(name) => name,
            Err(err) => return (Err(err), false),
        };
        let (same_filename, existing_had_input, existing_was_offloaded) = {
            let mut existing = match self.inner.get(id) {
                Ok(cell) => cell.borrow_mut(),
                Err(err) => return (Err(err), false),
            };
            let same = existing.filename().as_deref() == Some(new_file_name.as_str());
            let had_input = existing.input().is_some();
            let was_offloaded = existing.is_metadata_offloaded();
            if same {
                if let Err(err) = self.load_metadata_into(&mut existing) {
                    return (Err(err), false);
                }
                if !had_input {
                    // Keep the existing input in memory so we can restore it on disk if saving fails.
                    if let Err(err) = self.load_input_into(&mut existing) {
                        if was_offloaded
                            && existing.metadata_path().is_some()
                            && let Err(evict_err) = self.evict_metadata_from(&mut existing)
                        {
                            log::warn!(
                                "Failed to re-evict testcase {id:?} metadata after load failure: {evict_err}"
                            );
                        }
                        return (Err(err), false);
                    }
                }
            }
            (same, had_input, was_offloaded)
        };

        testcase.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        let entry = if same_filename {
            let mut old = match self.inner.replace(id, testcase) {
                Ok(old) => old,
                Err(err) => return (Err(err), false),
            };
            let mut restore_on_disk = false;
            let save_res = self.remove_testcase(&old).and_then(|()| {
                restore_on_disk = true;
                let mut new_tc = self.get(id)?.borrow_mut();
                self.save_testcase_with_name(&mut new_tc, new_file_name.clone())?;
                if retention == InputRetention::Clear {
                    *new_tc.input_mut() = None;
                }
                Ok(())
            });
            if let Err(err) = save_res {
                let mut disk_restored = !restore_on_disk;
                if restore_on_disk {
                    match self.save_testcase_with_name(&mut old, new_file_name) {
                        Ok(()) => disk_restored = true,
                        Err(restore_err) => {
                            log::warn!(
                                "Failed to restore replaced testcase {id:?} on disk: {restore_err}"
                            );
                        }
                    }
                }
                if disk_restored {
                    if !existing_had_input {
                        *old.input_mut() = None;
                    }
                    if existing_was_offloaded
                        && old.metadata_path().is_some()
                        && let Err(evict_err) = self.evict_metadata_from(&mut old)
                    {
                        log::warn!(
                            "Failed to re-evict restored testcase {id:?} metadata: {evict_err}"
                        );
                    }
                }
                let restored = match self.inner.replace(id, old) {
                    Ok(_) => true,
                    Err(replace_err) => {
                        log::warn!("Failed to restore testcase {id:?} in memory: {replace_err}");
                        false
                    }
                };
                return (Err(err), !restored);
            }
            if !existing_had_input {
                *old.input_mut() = None;
            }
            old
        } else {
            if let Err(err) = self.save_testcase_with_name(&mut testcase, new_file_name.clone()) {
                return (Err(err), false);
            }
            if retention == InputRetention::Clear {
                *testcase.input_mut() = None;
            }
            let load_res = {
                let mut existing = match self.inner.get(id) {
                    Ok(cell) => cell.borrow_mut(),
                    Err(err) => return (Err(err), false),
                };
                self.load_metadata_into(&mut existing)
            };
            if let Err(err) = load_res {
                if let Err(cleanup_err) =
                    self.remove_testcase_files(&new_file_name, testcase.metadata_path().as_deref())
                {
                    log::warn!(
                        "Failed to clean up newly saved testcase {id:?} after metadata load error: {cleanup_err}"
                    );
                }
                return (Err(err), false);
            }
            let old = match self.inner.replace(id, testcase) {
                Ok(old) => old,
                Err(err) => return (Err(err), false),
            };
            if let Err(err) = self.remove_testcase(&old) {
                old.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
                return (Err(err), true);
            }
            old
        };
        entry.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        (Ok(entry), true)
    }

    pub(crate) fn add_inner(
        &mut self,
        testcase: Testcase<I>,
        state: EntryState,
        retention: InputRetention,
    ) -> Result<CorpusId, Error>
    where
        I: Input,
    {
        Self::ensure_metadata_resident(&testcase)?;
        testcase.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        let id = match state {
            EntryState::Enabled => self.inner.add(testcase)?,
            EntryState::Disabled => self.inner.add_disabled(testcase)?,
        };
        let save_res = {
            let mut tc = self.get_from_all(id)?.borrow_mut();
            self.save_testcase(&mut tc, Some(id)).map(|()| {
                if retention == InputRetention::Clear {
                    *tc.input_mut() = None;
                }
            })
        };
        if let Err(err) = save_res {
            if let Err(rm_err) = self.inner.remove(id) {
                log::warn!("Failed to roll back unsaved testcase {id:?}: {rm_err}");
            }
            return Err(err);
        }
        Ok(id)
    }

    #[inline]
    fn ensure_metadata_resident(testcase: &Testcase<I>) -> Result<(), Error> {
        if testcase.is_metadata_offloaded() {
            return Err(Error::illegal_state(
                "Cannot save a testcase whose metadata is currently offloaded",
            ));
        }
        Ok(())
    }

    /// Opens (creating if `create` is true) and exclusively locks `lockfile_path`, retrying on
    /// Unix if a concurrent `remove_testcase` unlinked or replaced the inode before the lock was
    /// acquired.
    fn open_and_lock_exclusive(lockfile_path: &Path, create: bool) -> Result<File, io::Error> {
        loop {
            let lockfile = if create {
                match try_create_new(lockfile_path)? {
                    Some(file) => file,
                    None => match OpenOptions::new()
                        .write(true)
                        .read(true)
                        .open(lockfile_path)
                    {
                        Ok(file) => file,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(err),
                    },
                }
            } else {
                OpenOptions::new()
                    .write(true)
                    .read(true)
                    .open(lockfile_path)?
            };
            lockfile.lock_exclusive()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let fd_meta = lockfile.metadata()?;
                match fs::metadata(lockfile_path) {
                    Ok(path_meta)
                        if fd_meta.nlink() > 0
                            && fd_meta.dev() == path_meta.dev()
                            && fd_meta.ino() == path_meta.ino() => {}
                    Ok(_) => continue,
                    Err(err) if create && err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err),
                }
            }
            return Ok(lockfile);
        }
    }

    fn unlock_and_remove_lockfile(lockfile: File, lockfile_path: &Path) -> Result<(), Error> {
        #[cfg(unix)]
        {
            // Unlink while holding the exclusive lock so concurrent waiters see nlink == 0 / inode
            // mismatch and retry on a fresh lockfile.
            match fs::remove_file(lockfile_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(remove_err) => {
                    if let Err(trunc_err) = lockfile.set_len(0) {
                        log::warn!(
                            "Failed to reset lockfile {} after unlink error: {trunc_err}",
                            lockfile_path.display()
                        );
                    }
                    if let Err(unlock_err) = FileExt::unlock(&lockfile) {
                        log::warn!(
                            "Failed to unlock lockfile {} after unlink error: {unlock_err}",
                            lockfile_path.display()
                        );
                    }
                    drop(lockfile);
                    return Err(Error::from(remove_err));
                }
            }
            FileExt::unlock(&lockfile)?;
            drop(lockfile);
        }
        #[cfg(not(unix))]
        {
            // Truncate while holding the exclusive lock so a concurrent writer that acquires the
            // lock before unlink sees an empty counter (ctr = 1) and recreates the deleted input.
            lockfile.set_len(0)?;
            FileExt::unlock(&lockfile)?;
            drop(lockfile);
            remove_file_if_exists(lockfile_path, "lockfile");
        }
        Ok(())
    }

    fn write_lockfile_counter(lockfile: &mut File, ctr: u32) -> io::Result<()> {
        lockfile.set_len(0)?;
        lockfile.seek(SeekFrom::Start(0))?;
        lockfile.write_all(ctr.to_string().as_bytes())
    }

    fn save_testcase(&self, testcase: &mut Testcase<I>, id: Option<CorpusId>) -> Result<(), Error>
    where
        I: Input,
    {
        Self::ensure_metadata_resident(testcase)?;
        let file_name = self.target_filename(testcase, id)?;
        self.save_testcase_with_name(testcase, file_name)
    }

    fn save_testcase_with_name(
        &self,
        testcase: &mut Testcase<I>,
        file_name: String,
    ) -> Result<(), Error>
    where
        I: Input,
    {
        Self::ensure_metadata_resident(testcase)?;

        let mut ctr = 1u32;
        // Keep the lockfile open until metadata, input, and the updated counter are written.
        let mut lockfile_guard = if self.locking {
            let lockfile_path = self.dir_path.join(format!(".{file_name}"));
            let mut lockfile = Self::open_and_lock_exclusive(&lockfile_path, true)?;

            let mut old_ctr = String::new();
            lockfile.read_to_string(&mut old_ctr)?;
            let trimmed = old_ctr.trim();
            if !trimmed.is_empty() {
                ctr = trimmed
                    .parse::<u32>()?
                    .checked_add(1)
                    .ok_or_else(|| Error::illegal_state("Testcase lockfile counter overflow"))?;
            }
            Some((lockfile, lockfile_path))
        } else {
            None
        };

        let had_file_path = testcase.file_path().is_some();
        let mut written_metafile_path = None;
        let mut wrote_input = false;

        let write_res: Result<(), Error> = (|| {
            if let Some(meta_format) = self.meta_format {
                let metafile_path = if self.locking {
                    let mut slot = ctr;
                    loop {
                        let candidate = self.dir_path.join(format!(".{file_name}_{slot}.metadata"));
                        if !candidate.exists() {
                            break candidate;
                        }
                        slot = slot.checked_add(1).ok_or_else(|| {
                            Error::illegal_state("Testcase metadata slot counter overflow")
                        })?;
                    }
                } else {
                    self.dir_path.join(format!(".{file_name}.metadata"))
                };
                Self::write_metadata_file(meta_format, &metafile_path, testcase)?;
                written_metafile_path = Some(metafile_path);
            }

            if !had_file_path {
                *testcase.file_path_mut() = Some(self.dir_path.join(&file_name));
            }

            // Only write input bytes when `ctr == 1`; duplicates reuse the existing input file.
            if ctr == 1 {
                match self.store_input_from(testcase) {
                    Ok(()) => wrote_input = true,
                    Err(err) if self.locking => return Err(err),
                    Err(err) => log::error!(
                        "An error occurred when trying to write a testcase without locking: {err}"
                    ),
                }
            }

            if let Some((ref mut lockfile, _)) = lockfile_guard {
                Self::write_lockfile_counter(lockfile, ctr)?;
            }
            Ok(())
        })();

        if let Err(err) = write_res {
            if wrote_input && let Some(file_path) = testcase.file_path() {
                remove_file_if_exists(file_path, "input file");
            }
            if !had_file_path {
                *testcase.file_path_mut() = None;
            }
            if let Some(ref metafile_path) = written_metafile_path {
                remove_file_if_exists(metafile_path, "metadata file");
            }
            if ctr == 1
                && let Some((lockfile, lockfile_path)) = lockfile_guard
                && let Err(unlock_err) = Self::unlock_and_remove_lockfile(lockfile, &lockfile_path)
            {
                log::warn!(
                    "Failed to clean up lockfile {}: {unlock_err}",
                    lockfile_path.display()
                );
            }
            return Err(err);
        }

        if let Some(metafile_path) = written_metafile_path {
            testcase.mark_metadata_clean();
            *testcase.metadata_path_mut() = Some(metafile_path);
        }
        *testcase.filename_mut() = Some(file_name);
        Ok(())
    }

    fn write_metadata_file(
        meta_format: OnDiskMetadataFormat,
        metafile_path: &Path,
        testcase: &Testcase<I>,
    ) -> Result<(), Error> {
        let mut tmpfile_name = metafile_path
            .file_name()
            .ok_or_else(|| Error::illegal_argument("Metadata path has no file name"))?
            .to_os_string();
        let seq = METADATA_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        tmpfile_name.push(format!(".{}.{seq}.tmp", std::process::id()));
        let tmpfile_path = metafile_path.with_file_name(tmpfile_name);
        let ondisk_meta = OnDiskMetadata {
            metadata: testcase.metadata_map(),
            exec_time: testcase.exec_time(),
            executions: testcase.executions(),
        };
        let res = meta_format
            .write_to_path(&tmpfile_path, &ondisk_meta)
            .and_then(|()| fs::rename(&tmpfile_path, metafile_path).map_err(Error::from));
        if let Err(err) = res {
            remove_file_if_exists(&tmpfile_path, "temporary metadata file");
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn flush_metadata_if_dirty(&self, testcase: &mut Testcase<I>) -> Result<(), Error> {
        if !testcase.is_metadata_dirty() {
            return Ok(());
        }
        let Some(meta_format) = self.meta_format else {
            return Ok(());
        };
        let metafile_path = testcase
            .metadata_path()
            .as_deref()
            .ok_or_else(|| Error::illegal_argument("No metadata path set for testcase"))?;
        Self::write_metadata_file(meta_format, metafile_path, testcase)?;
        testcase.mark_metadata_clean();
        Ok(())
    }

    pub(crate) fn flush_cell_if_dirty(
        &self,
        id: CorpusId,
        cell: &RefCell<Testcase<I>>,
    ) -> Result<(), Error> {
        {
            let tc = cell.try_borrow().map_err(|err| {
                Error::illegal_state(format!(
                    "Cannot flush metadata for mutably borrowed testcase {id:?}: {err}"
                ))
            })?;
            if !tc.is_metadata_dirty() {
                return Ok(());
            }
        }
        let mut tc = cell.try_borrow_mut().map_err(|err| {
            Error::illegal_state(format!(
                "Cannot flush dirty metadata for borrowed testcase {id:?}: {err}"
            ))
        })?;
        self.flush_metadata_if_dirty(&mut tc)
    }

    /// Flushes all dirty in-memory [`Testcase`] metadata maps to disk.
    pub fn flush_metadata(&self) -> Result<(), Error> {
        if self.meta_format.is_none() {
            return Ok(());
        }
        let mut first_err = None;
        let count = self.inner.count_all();
        for idx in 0..count {
            let id = self.inner.nth_from_all(idx);
            let res = self
                .inner
                .get_from_all(id)
                .and_then(|cell| self.flush_cell_if_dirty(id, cell));
            if let Err(err) = res {
                if first_err.is_none() {
                    first_err = Some(err);
                } else {
                    log::warn!("Additional metadata flush error for {id:?}: {err}");
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(crate) fn load_metadata_into(&self, testcase: &mut Testcase<I>) -> Result<(), Error> {
        if !testcase.is_metadata_offloaded() {
            return Ok(());
        }
        let meta_format = self.meta_format.ok_or_else(|| {
            Error::illegal_state("Cannot reload offloaded metadata without a metadata format")
        })?;
        let metafile_path = testcase
            .metadata_path()
            .as_ref()
            .ok_or_else(|| Error::illegal_argument("No metadata path set for testcase"))?;
        let metadata = meta_format.read_metadata_from_path(metafile_path)?;
        testcase.restore_metadata(metadata);
        Ok(())
    }

    pub(crate) fn evict_metadata_from(&self, testcase: &mut Testcase<I>) -> Result<(), Error> {
        if self.meta_format.is_none() || testcase.is_metadata_offloaded() {
            return Ok(());
        }
        if testcase.metadata_path().is_none() {
            return Err(Error::illegal_argument("No metadata path set for testcase"));
        }
        self.flush_metadata_if_dirty(testcase)?;
        testcase.offload_metadata();
        Ok(())
    }

    fn remove_metadata_file(
        &self,
        metadata_path: Option<&Path>,
        filename: &str,
        ctr: &str,
    ) -> Result<(), Error> {
        if self.meta_format.is_none() {
            return Ok(());
        }
        if let Some(meta_path) = metadata_path {
            fs::remove_file(meta_path)?;
        } else if self.locking {
            fs::remove_file(self.dir_path.join(format!(".{filename}_{ctr}.metadata")))?;
        } else {
            fs::remove_file(self.dir_path.join(format!(".{filename}.metadata")))?;
        }
        Ok(())
    }

    fn remove_testcase(&self, testcase: &Testcase<I>) -> Result<(), Error> {
        if let Some(filename) = testcase.filename() {
            self.remove_testcase_files(filename, testcase.metadata_path().as_deref())?;
        }
        Ok(())
    }

    fn remove_testcase_files(
        &self,
        filename: &str,
        metadata_path: Option<&Path>,
    ) -> Result<(), Error> {
        let mut ctr = String::new();
        if self.locking {
            let lockfile_path = self.dir_path.join(format!(".{filename}"));
            let mut lockfile = Self::open_and_lock_exclusive(&lockfile_path, false)?;

            lockfile.read_to_string(&mut ctr)?;
            ctr = ctr.trim().to_string();

            if ctr == "1" {
                self.remove_metadata_file(metadata_path, filename, &ctr)?;
                fs::remove_file(self.dir_path.join(filename))?;
                return Self::unlock_and_remove_lockfile(lockfile, &lockfile_path);
            }
            let next_ctr = ctr
                .parse::<u32>()?
                .checked_sub(1)
                .ok_or_else(|| Error::illegal_state("Testcase lockfile counter underflow"))?;
            self.remove_metadata_file(metadata_path, filename, &ctr)?;
            Self::write_lockfile_counter(&mut lockfile, next_ctr)?;
            return Ok(());
        }

        self.remove_metadata_file(metadata_path, filename, &ctr)?;
        fs::remove_file(self.dir_path.join(filename))?;
        Ok(())
    }

    /// The configured on-disk metadata format, if metadata persistence is enabled.
    #[must_use]
    #[inline]
    pub const fn meta_format(&self) -> Option<OnDiskMetadataFormat> {
        self.meta_format
    }

    /// Whether per-filename file locking and unique per-entry metadata slots are enabled.
    #[must_use]
    #[inline]
    pub(crate) const fn locking(&self) -> bool {
        self.locking
    }

    #[inline]
    pub(crate) fn has_entries(&self) -> bool {
        self.inner.count_all() != 0
    }

    #[inline]
    pub(crate) fn get_from_all_raw(&self, id: CorpusId) -> Result<&RefCell<Testcase<I>>, Error> {
        self.inner.get_from_all(id)
    }

    /// Path to the corpus directory associated with this corpus
    #[must_use]
    pub fn dir_path(&self) -> &PathBuf {
        &self.dir_path
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(miri))]
    use std::{env, fs, io::Write};

    #[cfg(not(miri))]
    use super::{create_new, try_create_new};

    #[test]
    #[cfg(not(miri))]
    fn test() {
        let tmp = env::temp_dir();
        let path = tmp.join("testfile.tmp");
        _ = fs::remove_file(&path);
        let mut f = create_new(&path).unwrap();
        f.write_all(&[0; 1]).unwrap();

        match try_create_new(&path) {
            Ok(None) => (),
            Ok(_) => panic!(
                "File {} did not exist even though it should have?",
                path.display()
            ),
            Err(e) => panic!("An unexpected error occurred: {e}"),
        }
        drop(f);
        fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(not(miri))]
    fn rename_offloaded_testcase_preserves_metadata_and_moves_files() {
        use super::{InMemoryOnDiskCorpus, OnDiskMetadataFormat, Testcase};
        use crate::{HasMetadata, corpus::SchedulerTestcaseMetadata};

        #[cfg(not(feature = "serdeany_autoreg"))]
        {
            static REGISTER: std::sync::Once = std::sync::Once::new();
            REGISTER.call_once(|| {
                // SAFETY: Registered once before constructing/serializing any test `SerdeAnyMap`.
                unsafe {
                    libafl_bolts::serdeany::RegistryBuilder::register::<SchedulerTestcaseMetadata>(
                    );
                }
            });
        }

        let dir = env::temp_dir().join(format!("libafl_rename_offload_{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        let corpus = InMemoryOnDiskCorpus::<crate::inputs::BytesInput>::with_meta_format(
            &dir,
            Some(OnDiskMetadataFormat::Postcard),
        )
        .unwrap();
        let mut tc = Testcase::with_filename(
            crate::inputs::BytesInput::from(vec![1, 2, 3, 4]),
            "orig".into(),
        );
        tc.add_metadata(SchedulerTestcaseMetadata::new(42));
        corpus.save_testcase(&mut tc, None).unwrap();
        *tc.input_mut() = None;
        corpus.evict_metadata_from(&mut tc).unwrap();
        assert!(tc.is_metadata_offloaded());

        let old_file = tc.file_path().clone().unwrap();
        let old_meta = tc.metadata_path().clone().unwrap();
        corpus
            .rename_testcase(&mut tc, "renamed".into(), None)
            .unwrap();
        assert!(tc.is_metadata_offloaded());
        assert!(tc.input().is_none());
        assert!(!old_file.exists());
        assert!(!old_meta.exists());
        assert!(tc.file_path().as_ref().unwrap().exists());
        assert!(tc.metadata_path().as_ref().unwrap().exists());

        corpus.load_metadata_into(&mut tc).unwrap();
        assert_eq!(
            tc.metadata::<SchedulerTestcaseMetadata>().unwrap().depth(),
            42
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(not(miri))]
    fn inmemory_ondisk_retains_enabled_input_and_offloads_disabled() {
        use super::{Corpus, InMemoryOnDiskCorpus, Testcase};
        use crate::{
            corpus::cached::tests::fresh_temp_dir,
            inputs::{BytesInput, Input},
        };

        let dir = fresh_temp_dir("inmem_keep_input");
        let mut corpus = InMemoryOnDiskCorpus::<BytesInput>::no_meta(&dir).unwrap();

        let first = BytesInput::from(vec![1, 2, 3]);
        let id = corpus
            .add(Testcase::with_filename(first.clone(), "same".into()))
            .unwrap();
        {
            let tc = corpus.get(id).unwrap().borrow();
            assert_eq!(tc.input().as_ref(), Some(&first));
            assert_eq!(
                BytesInput::from_file(tc.file_path().as_ref().unwrap()).unwrap(),
                first
            );
        }

        // Same-filename replace keeps the new input resident and returns the prior resident input.
        let second = BytesInput::from(vec![4, 5, 6]);
        let old = corpus
            .replace(id, Testcase::with_filename(second.clone(), "same".into()))
            .unwrap();
        assert_eq!(old.input().as_ref(), Some(&first));
        {
            let tc = corpus.get(id).unwrap().borrow();
            assert_eq!(tc.input().as_ref(), Some(&second));
            assert_eq!(
                BytesInput::from_file(tc.file_path().as_ref().unwrap()).unwrap(),
                second
            );
        }

        // Different-filename replace also keeps the new input resident without reading disk back.
        let third = BytesInput::from(vec![7, 8, 9]);
        let old = corpus
            .replace(id, Testcase::with_filename(third.clone(), "other".into()))
            .unwrap();
        assert_eq!(old.input().as_ref(), Some(&second));
        let third_path = {
            let tc = corpus.get(id).unwrap().borrow();
            assert_eq!(tc.input().as_ref(), Some(&third));
            let path = tc.file_path().clone().unwrap();
            assert_eq!(BytesInput::from_file(&path).unwrap(), third);
            path
        };
        fs::remove_file(&third_path).unwrap();
        {
            let mut tc = corpus.get(id).unwrap().borrow_mut();
            corpus.load_input_into(&mut tc).unwrap();
            assert_eq!(tc.input().as_ref(), Some(&third));
        }

        // Disabled entries still drop their in-memory input after saving and reload on demand.
        let disabled = BytesInput::from(vec![10, 11]);
        let disabled_id = corpus
            .add_disabled(Testcase::new(disabled.clone()))
            .unwrap();
        {
            let mut tc = corpus.get_from_all(disabled_id).unwrap().borrow_mut();
            assert!(tc.input().is_none());
            corpus.load_input_into(&mut tc).unwrap();
            assert_eq!(tc.input().as_ref(), Some(&disabled));
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn inmemory_ondisk_serialize_omits_disk_backed_inputs_and_preserves_ram_cache() {
        use super::{Corpus, InMemoryOnDiskCorpus, Testcase};
        use crate::{corpus::cached::tests::fresh_temp_dir, inputs::BytesInput};

        let dir = fresh_temp_dir("inmem_serialize_compact");
        let mut corpus = InMemoryOnDiskCorpus::<BytesInput>::no_meta(&dir).unwrap();

        let big_a = BytesInput::from(vec![0xA5_u8; 64 * 1024]);
        let big_b = BytesInput::from(vec![0x5A_u8; 64 * 1024]);
        let id_a = corpus.add(Testcase::new(big_a.clone())).unwrap();
        let id_b = corpus.add(Testcase::new(big_b.clone())).unwrap();
        let disabled_bytes = BytesInput::from(vec![0x3C_u8; 16 * 1024]);
        let id_dis = corpus
            .add_disabled(Testcase::new(disabled_bytes.clone()))
            .unwrap();
        // Reload disabled entry into RAM to verify disabled disk-backed entries are also omitted.
        corpus
            .load_input_into(&mut corpus.get_from_all(id_dis).unwrap().borrow_mut())
            .unwrap();

        // 1. Postcard snapshot omits all unborrowed disk-backed inputs while keeping RAM warm.
        let pc_bytes = postcard::to_allocvec(&corpus).unwrap();
        assert!(
            pc_bytes.len() < 4096,
            "expected compact postcard snapshot without 144 KiB of inputs, got {} bytes",
            pc_bytes.len()
        );
        // Live process still has every input resident in RAM without needing to re-read disk.
        assert_eq!(
            corpus.get(id_a).unwrap().borrow().input().as_ref(),
            Some(&big_a)
        );
        assert_eq!(
            corpus.get(id_b).unwrap().borrow().input().as_ref(),
            Some(&big_b)
        );
        assert_eq!(
            corpus
                .get_from_all(id_dis)
                .unwrap()
                .borrow()
                .input()
                .as_ref(),
            Some(&disabled_bytes)
        );

        // Deserialized (respawned) corpus starts with `None` inputs and reloads lazily from disk.
        let decoded: InMemoryOnDiskCorpus<BytesInput> = postcard::from_bytes(&pc_bytes).unwrap();
        assert!(decoded.get(id_a).unwrap().borrow().input().is_none());
        assert!(decoded.get(id_b).unwrap().borrow().input().is_none());
        assert_eq!(decoded.cloned_input_for_id(id_a).unwrap(), big_a);
        assert_eq!(decoded.cloned_input_for_id(id_b).unwrap(), big_b);
        // Reloaded input stays resident in the respawned corpus.
        assert_eq!(
            decoded.get(id_a).unwrap().borrow().input().as_ref(),
            Some(&big_a)
        );
        {
            let mut dis_tc = decoded.get_from_all(id_dis).unwrap().borrow_mut();
            assert!(dis_tc.input().is_none());
            decoded.load_input_into(&mut dis_tc).unwrap();
            assert_eq!(dis_tc.input().as_ref(), Some(&disabled_bytes));
        }

        // 2. JSON round-trip also omits disk-backed inputs and restores field names accurately.
        let json = serde_json::to_string(&corpus).unwrap();
        assert!(
            json.len() < 4096,
            "expected compact JSON snapshot, got {} bytes",
            json.len()
        );
        let decoded_json: InMemoryOnDiskCorpus<BytesInput> = serde_json::from_str(&json).unwrap();
        assert!(decoded_json.get(id_a).unwrap().borrow().input().is_none());
        assert_eq!(decoded_json.cloned_input_for_id(id_a).unwrap(), big_a);

        // 3. An immutably borrowed testcase cannot be taken, so its input stays in the snapshot.
        {
            let _borrowed_a = corpus.get(id_a).unwrap().borrow();
            let borrowed_pc = postcard::to_allocvec(&corpus).unwrap();
            assert!(borrowed_pc.len() >= 64 * 1024);
            let decoded_b: InMemoryOnDiskCorpus<BytesInput> =
                postcard::from_bytes(&borrowed_pc).unwrap();
            assert_eq!(
                decoded_b.get(id_a).unwrap().borrow().input().as_ref(),
                Some(&big_a)
            );
            assert!(decoded_b.get(id_b).unwrap().borrow().input().is_none());
        }

        // 4. A serialization failure (buffer too small) still restores every input via the guard.
        let mut tiny = [0u8; 8];
        assert!(postcard::to_slice(&corpus, &mut tiny).is_err());
        assert_eq!(
            corpus.get(id_a).unwrap().borrow().input().as_ref(),
            Some(&big_a)
        );
        assert_eq!(
            corpus.get(id_b).unwrap().borrow().input().as_ref(),
            Some(&big_b)
        );
        assert_eq!(
            corpus
                .get_from_all(id_dis)
                .unwrap()
                .borrow()
                .input()
                .as_ref(),
            Some(&disabled_bytes)
        );

        // 5. A memory-only testcase (`file_path == None`) keeps its input intact across
        //    round-trip serialization while disk-backed entries remain omitted.
        let mem_only = BytesInput::from(vec![0x7E_u8; 1024]);
        let id_mem = corpus.inner.add(Testcase::new(mem_only.clone())).unwrap();
        assert!(corpus.get(id_mem).unwrap().borrow().file_path().is_none());

        let pc_with_mem = postcard::to_allocvec(&corpus).unwrap();
        let decoded_pc: InMemoryOnDiskCorpus<BytesInput> =
            postcard::from_bytes(&pc_with_mem).unwrap();
        assert!(
            decoded_pc
                .get(id_mem)
                .unwrap()
                .borrow()
                .file_path()
                .is_none()
        );
        assert_eq!(
            decoded_pc.get(id_mem).unwrap().borrow().input().as_ref(),
            Some(&mem_only)
        );
        assert!(decoded_pc.get(id_a).unwrap().borrow().input().is_none());

        let json_with_mem = serde_json::to_string(&corpus).unwrap();
        let decoded_json: InMemoryOnDiskCorpus<BytesInput> =
            serde_json::from_str(&json_with_mem).unwrap();
        assert_eq!(
            decoded_json.get(id_mem).unwrap().borrow().input().as_ref(),
            Some(&mem_only)
        );
        assert!(decoded_json.get(id_a).unwrap().borrow().input().is_none());
    }
}
