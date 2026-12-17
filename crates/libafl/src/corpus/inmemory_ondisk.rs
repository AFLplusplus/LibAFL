//! The [`InMemoryOnDiskCorpus`] stores [`Testcase`]s to disk.
//!
//! Additionally, _all_ of them are kept in memory.
//! For a lower memory footprint, consider using [`crate::corpus::CachedOnDiskCorpus`]
//! which only stores a certain number of [`Testcase`]s and removes additional ones in a FIFO manner.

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
use serde::{Deserialize, Serialize};

use super::{
    EnableDisableCorpus, HasTestcase,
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

/// A corpus able to store [`Testcase`]s to disk, while also keeping all of them in memory.
///
/// Metadata is written to a `.<filename>.metadata` file in the same folder by default.
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct InMemoryOnDiskCorpus<I> {
    inner: InMemoryCorpus<I>,
    dir_path: PathBuf,
    meta_format: Option<OnDiskMetadataFormat>,
    prefix: Option<String>,
    locking: bool,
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
        Self::ensure_metadata_resident(&testcase)?;
        testcase.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        let id = self.inner.add(testcase)?;
        let save_res = {
            let mut testcase = self.get(id)?.borrow_mut();
            self.save_testcase(&mut testcase, Some(id))
                .map(|()| *testcase.input_mut() = None)
        };
        if let Err(err) = save_res {
            if let Err(rm_err) = self.inner.remove(id) {
                log::warn!("Failed to roll back unsaved testcase {id:?}: {rm_err}");
            }
            return Err(err);
        }
        Ok(id)
    }

    /// Add a disabled testcase to the corpus and return its index
    #[inline]
    fn add_disabled(&mut self, testcase: Testcase<I>) -> Result<CorpusId, Error> {
        Self::ensure_metadata_resident(&testcase)?;
        testcase.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        let id = self.inner.add_disabled(testcase)?;
        let save_res = {
            let mut testcase = self.get_from_all(id)?.borrow_mut();
            self.save_testcase(&mut testcase, Some(id))
                .map(|()| *testcase.input_mut() = None)
        };
        if let Err(err) = save_res {
            if let Err(rm_err) = self.inner.remove(id) {
                log::warn!("Failed to roll back unsaved disabled testcase {id:?}: {rm_err}");
            }
            return Err(err);
        }
        Ok(id)
    }

    /// Replaces the testcase at the given idx
    #[inline]
    fn replace(&mut self, id: CorpusId, testcase: Testcase<I>) -> Result<Testcase<I>, Error> {
        Self::ensure_metadata_resident(&testcase)?;
        {
            let mut existing = self.inner.get(id)?.borrow_mut();
            self.load_metadata_into(&mut existing)?;
        }
        testcase.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        let entry = self.inner.replace(id, testcase)?;
        self.remove_testcase(&entry)?;
        entry.set_metadata_cache_flag(MetadataCacheFlag::Untracked);
        let mut testcase = self.get(id)?.borrow_mut();
        self.save_testcase(&mut testcase, Some(id))?;
        *testcase.input_mut() = None;
        Ok(entry)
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
        self.inner.disable(id)?;
        let mut testcase = self.get_from_all(id)?.borrow_mut();
        self.flush_metadata_if_dirty(&mut testcase)
    }

    #[inline]
    fn enable(&mut self, id: CorpusId) -> Result<(), Error> {
        self.inner.enable(id)?;
        let mut testcase = self.get_from_all(id)?.borrow_mut();
        self.flush_metadata_if_dirty(&mut testcase)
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
    /// This corpus stores all testcases to disk, and keeps all of them in memory, as well.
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
        id: Option<CorpusId>,
    ) -> Result<(), Error>
    where
        I: Input,
    {
        if testcase.filename().is_some() {
            // We are renaming!

            let old_filename = testcase.filename_mut().take().unwrap();
            let new_filename = filename;

            // Do operations below when new filename is specified
            if old_filename == new_filename {
                *testcase.filename_mut() = Some(old_filename);
                return Ok(());
            }

            let new_file_path = self.dir_path.join(&new_filename);
            self.load_metadata_into(testcase)?;
            self.remove_testcase(testcase)?;
            *testcase.filename_mut() = Some(new_filename);
            self.save_testcase(testcase, id)?;
            *testcase.file_path_mut() = Some(new_file_path);

            Ok(())
        } else {
            Err(Error::illegal_argument(
                "Cannot rename testcase without name!",
            ))
        }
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

    /// Opens (creating if absent) and exclusively locks `lockfile_path`, retrying if a concurrent
    /// `remove_testcase` unlinked the file before the lock was acquired.
    fn open_and_lock_exclusive(lockfile_path: &Path) -> Result<File, io::Error> {
        loop {
            let lockfile = match try_create_new(lockfile_path)? {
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
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err),
                }
            }
            return Ok(lockfile);
        }
    }

    fn save_testcase(&self, testcase: &mut Testcase<I>, id: Option<CorpusId>) -> Result<(), Error>
    where
        I: Input,
    {
        Self::ensure_metadata_resident(testcase)?;

        let base = testcase.filename_mut().take().unwrap_or_else(|| {
            // TODO walk entry metadata to ask for pieces of filename (e.g. :havoc in AFL)
            testcase.input().as_ref().unwrap().generate_name(id)
        });

        let file_name = match &self.prefix {
            Some(pref) => format!("{pref}{base}"),
            None => base,
        };

        let mut ctr = 1u32;
        // Keep the lockfile open until both metadata and input files are written.
        let _lockfile = if self.locking {
            let lockfile_name = format!(".{file_name}");
            let lockfile_path = self.dir_path.join(lockfile_name);

            let mut lockfile = Self::open_and_lock_exclusive(&lockfile_path)?;

            let mut old_ctr = String::new();
            lockfile.read_to_string(&mut old_ctr)?;
            let trimmed = old_ctr.trim();
            if !trimmed.is_empty() {
                ctr = trimmed
                    .parse::<u32>()?
                    .checked_add(1)
                    .ok_or_else(|| Error::illegal_state("Testcase lockfile counter overflow"))?;
            }

            lockfile.set_len(0)?;
            lockfile.seek(SeekFrom::Start(0))?;
            lockfile.write_all(ctr.to_string().as_bytes())?;
            Some(lockfile)
        } else {
            None
        };

        if testcase.file_path().is_none() {
            *testcase.file_path_mut() = Some(self.dir_path.join(&file_name));
        }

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
            testcase.mark_metadata_clean();
            *testcase.metadata_path_mut() = Some(metafile_path);
        }
        *testcase.filename_mut() = Some(file_name);

        // Only try to write the data if the counter is 1.
        // Otherwise we already have a file with this name, and
        // we can assume the data has already been written.
        if ctr == 1
            && let Err(err) = self.store_input_from(testcase)
        {
            if self.locking {
                return Err(err);
            }
            log::error!("An error occurred when trying to write a testcase without locking: {err}");
        }
        Ok(())
    }

    fn write_metadata_file(
        meta_format: OnDiskMetadataFormat,
        metafile_path: &Path,
        testcase: &Testcase<I>,
    ) -> Result<(), Error> {
        let metafile_name = metafile_path
            .file_name()
            .ok_or_else(|| Error::illegal_argument("Metadata path has no file name"))?
            .to_string_lossy();
        let seq = METADATA_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmpfile_path = metafile_path
            .with_file_name(format!("{metafile_name}.{}.{seq}.tmp", std::process::id()));
        let ondisk_meta = OnDiskMetadata {
            metadata: testcase.metadata_map(),
            exec_time: testcase.exec_time(),
            executions: testcase.executions(),
        };
        let res = meta_format
            .write_to_path(&tmpfile_path, &ondisk_meta)
            .and_then(|()| fs::rename(&tmpfile_path, metafile_path).map_err(Error::from));
        if let Err(err) = res {
            if let Err(rm_err) = fs::remove_file(&tmpfile_path)
                && rm_err.kind() != io::ErrorKind::NotFound
            {
                log::warn!(
                    "Failed to remove temporary metadata file {}: {rm_err}",
                    tmpfile_path.display()
                );
            }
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

    pub(crate) fn flush_all_dirty_metadata(&self) -> Result<(), Error> {
        if self.meta_format.is_none() {
            return Ok(());
        }
        let count = self.inner.count_all();
        for idx in 0..count {
            let id = self.inner.nth_from_all(idx);
            let cell = self.inner.get_from_all(id)?;
            self.flush_cell_if_dirty(id, cell)?;
        }
        Ok(())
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
        self.flush_metadata_if_dirty(testcase)?;
        testcase.offload_metadata();
        Ok(())
    }

    fn remove_metadata_file(
        &self,
        testcase: &Testcase<I>,
        filename: &str,
        ctr: &str,
    ) -> Result<(), Error> {
        if self.meta_format.is_none() {
            return Ok(());
        }
        if let Some(meta_path) = testcase.metadata_path() {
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
            let mut ctr = String::new();
            if self.locking {
                let lockfile_path = self.dir_path.join(format!(".{filename}"));
                let mut lockfile = OpenOptions::new()
                    .write(true)
                    .read(true)
                    .open(&lockfile_path)?;

                lockfile.lock_exclusive()?;
                lockfile.read_to_string(&mut ctr)?;
                ctr = ctr.trim().to_string();

                if ctr == "1" {
                    fs::remove_file(self.dir_path.join(filename))?;
                    self.remove_metadata_file(testcase, filename, &ctr)?;
                    #[cfg(unix)]
                    {
                        // Unlink while still holding the exclusive lock so waiters detect the
                        // unlinked inode via `fstat`/`stat` and retry on a fresh lockfile.
                        if let Err(err) = fs::remove_file(&lockfile_path)
                            && err.kind() != io::ErrorKind::NotFound
                        {
                            log::warn!(
                                "Failed to remove lockfile {}: {err}",
                                lockfile_path.display()
                            );
                        }
                        FileExt::unlock(&lockfile)?;
                    }
                    #[cfg(not(unix))]
                    {
                        FileExt::unlock(&lockfile)?;
                        drop(lockfile);
                        if let Err(err) = fs::remove_file(&lockfile_path)
                            && err.kind() != io::ErrorKind::NotFound
                        {
                            log::warn!(
                                "Failed to remove lockfile {}: {err}",
                                lockfile_path.display()
                            );
                        }
                    }
                    return Ok(());
                }
                let next_ctr = ctr
                    .parse::<u32>()?
                    .checked_sub(1)
                    .ok_or_else(|| Error::illegal_state("Testcase lockfile counter underflow"))?
                    .to_string();
                lockfile.set_len(0)?;
                lockfile.seek(SeekFrom::Start(0))?;
                lockfile.write_all(next_ctr.as_bytes())?;
                self.remove_metadata_file(testcase, filename, &ctr)?;
                return Ok(());
            }

            fs::remove_file(self.dir_path.join(filename))?;
            self.remove_metadata_file(testcase, filename, &ctr)?;
        }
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
}
