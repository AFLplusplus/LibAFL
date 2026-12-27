//! Stores and restores state when a client needs to relaunch.
//! Uses a [`ShMem`] up to a threshold, then write to disk.
use alloc::string::{String, ToString};
use core::{
    marker::PhantomData,
    mem::size_of,
    ptr,
    sync::atomic::{Ordering, fence},
};
use std::{
    env::temp_dir,
    fs::{self, File},
    io::{Read, Write},
    path::PathBuf,
};

use libafl_core::Error;
use serde::{Serialize, de::DeserializeOwned};

use crate::shmem::{ShMem, ShMemProvider};

/// If the saved page content equals exactly this buf, the restarted child wants to exit cleanly.
const EXITING_MAGIC: &[u8; 16] = b"LIBAFL_EXIT_NOW\0";

/// The header stored at the start of the shared map, followed immediately at
/// `size_of::<StateShMemContent>()` by either serialized state bytes or a tmpfile name.
#[repr(C)]
struct StateShMemContent {
    /// Stored as `u8` (not `bool`) so arbitrary bytes from a crashed peer remain valid;
    /// nonzero means the payload is a tmpfile name.
    is_disk: u8,
    buf_len: usize,
}

const HDR_SIZE: usize = size_of::<StateShMemContent>();
const INVALID_SHMEM_MSG: &str = "ShMem too small or unaligned";

/// A [`StateRestorer`] saves and restores bytes to a shared map.
///
/// If the state gets larger than the preallocated [`ShMem`] shared map,
/// it will instead write to disk, and store the file name into the map.
/// Writing to [`StateRestorer`] multiple times is not allowed.
#[derive(Debug, Clone)]
pub struct StateRestorer<SHM, SP> {
    shmem: SHM,
    phantom: PhantomData<*const SP>,
}

impl<SHM, SP> StateRestorer<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    /// Returns whether the payload is stored on disk. Call after [`Self::read_buf_len`].
    #[inline]
    fn is_disk(&self) -> bool {
        let Some(hdr) = self.shmem.as_ptr_of::<StateShMemContent>() else {
            return false;
        };
        unsafe { ptr::read_volatile(&raw const (*hdr).is_disk) != 0 }
    }

    #[inline]
    fn read_buf_len(&self) -> Option<usize> {
        let hdr = self.shmem.as_ptr_of::<StateShMemContent>()?;
        let buf_len = unsafe { ptr::read_volatile(&raw const (*hdr).buf_len) };
        fence(Ordering::Acquire);
        Some(buf_len)
    }

    #[inline]
    fn publish_header(&mut self, is_disk: bool, len: usize) -> Result<(), Error> {
        let hdr = self
            .shmem
            .as_mut_ptr_of::<StateShMemContent>()
            .ok_or_else(|| Error::illegal_state(INVALID_SHMEM_MSG))?;
        unsafe {
            ptr::write_volatile(&raw mut (*hdr).is_disk, u8::from(is_disk));
            fence(Ordering::Release);
            ptr::write_volatile(&raw mut (*hdr).buf_len, len);
        }
        Ok(())
    }

    /// Get a payload length that is safe to read from this map, or an error if out of bounds.
    fn buf_len_checked(&self) -> Result<usize, Error> {
        let shmem_size = self.mapsize();
        let Some(buf_len) = self.read_buf_len() else {
            return Err(Error::illegal_state(INVALID_SHMEM_MSG));
        };
        let total_len = HDR_SIZE.saturating_add(buf_len);
        if total_len > shmem_size {
            Err(Error::illegal_state(format!(
                "Stored buf_len is larger than the shared map! Shared data corrupted? Expected {shmem_size} bytes max, but got {total_len} (buf_len {buf_len})"
            )))
        } else {
            Ok(buf_len)
        }
    }

    /// Gets the (tmp-)filename, if the contents are stored on disk.
    fn tmpfile(&self) -> Result<Option<PathBuf>, Error> {
        let len = self.buf_len_checked()?;
        if len == 0 || !self.is_disk() {
            return Ok(None);
        }
        let bytes = &self.shmem[HDR_SIZE..HDR_SIZE + len];
        Ok(Some(
            temp_dir().join(postcard::from_bytes::<String>(bytes)?),
        ))
    }
    /// Get the map size backing this [`StateRestorer`].
    pub fn mapsize(&self) -> usize {
        self.shmem.len()
    }

    /// Writes this [`StateRestorer`] to env variable, to be restored later
    ///
    /// # Safety
    /// Alters the env. Should only be called from a single thread.
    pub unsafe fn write_to_env(&self, env_name: &str) -> Result<(), Error> {
        unsafe { self.shmem.write_to_env(env_name) }
    }

    /// Create a [`StateRestorer`] from `env` variable name
    pub fn from_env(shmem_provider: &mut SP, env_name: &str) -> Result<Self, Error> {
        Ok(Self {
            shmem: shmem_provider.existing_from_env(env_name)?,
            phantom: PhantomData,
        })
    }

    /// Create a new [`StateRestorer`].
    pub fn new(shmem: SHM) -> Self {
        let mut ret = Self {
            shmem,
            phantom: PhantomData,
        };
        ret.reset();
        ret
    }

    /// Saves a state to the connected [`ShMem`], or a tmpfile, if its serialized size get too large.
    pub fn save<S>(&mut self, state: &S) -> Result<(), Error>
    where
        S: Serialize,
    {
        if self.has_content() {
            return Err(Error::illegal_state(
                "Trying to save state to a non-empty state map".to_string(),
            ));
        }

        if self.shmem.as_ptr_of::<StateShMemContent>().is_none() {
            return Err(Error::illegal_state(INVALID_SHMEM_MSG));
        }
        let available = self.shmem.len() - HDR_SIZE;

        // Try to serialize directly to shmem
        match postcard::to_slice(state, &mut self.shmem[HDR_SIZE..]) {
            Ok(bytes) => {
                let len = bytes.len();
                self.publish_header(false, len)
            }
            // Postcard reports a full buffer inside `Serializer::collect_str` as `CollectStrError`.
            Err(postcard::Error::SerializeBufferFull | postcard::Error::CollectStrError) => {
                // Buffer full, fall back to allocating vector and file (unsafe in signal handler usually, but best effort)
                let serialized = postcard::to_allocvec(state)?;
                let filename = format!("{:016x}.libafl_state", fast_rands::random_seed());
                let tmpfile = temp_dir().join(&filename);
                let written = File::create_new(&tmpfile)?.write_all(&serialized);
                if let Err(err) = written {
                    if let Err(err) = fs::remove_file(&tmpfile) {
                        log::warn!("Failed to remove {}: {err}", tmpfile.display());
                    }
                    return Err(err.into());
                }

                // write the filename to shmem
                let filename_buf = postcard::to_allocvec(&filename)?;

                let len = filename_buf.len();
                if len > available {
                    return Err(Error::illegal_state(format!(
                        "The state restorer map is too small to fit anything, even the filename! 
                            It needs to be at least {} bytes. 
                            The tmpfile was written to {}.",
                        len,
                        temp_dir().join(&filename).display()
                    )));
                }

                self.shmem[HDR_SIZE..HDR_SIZE + len].copy_from_slice(&filename_buf);
                self.publish_header(true, len)
            }
            Err(e) => Err(Error::serialize(format!("Postcard internal error: {e}"))),
        }
    }

    /// Reset this [`StateRestorer`] to an empty state.
    pub fn reset(&mut self) {
        if let Ok(Some(tmpfile)) = self.tmpfile() {
            // Remove tmpfile and ignore result
            drop(fs::remove_file(tmpfile));
        }
        if let Some(content_ptr) = self.shmem.as_mut_ptr_of::<StateShMemContent>() {
            unsafe {
                ptr::write_volatile(&raw mut (*content_ptr).buf_len, 0);
                fence(Ordering::Release);
                ptr::write_volatile(&raw mut (*content_ptr).is_disk, 0);
            }
        }
    }

    /// When called from a child, informs the restarter/parent process
    /// that it should no longer respawn the child.
    pub fn send_exiting(&mut self) {
        self.reset();

        let len = EXITING_MAGIC.len();
        assert!(HDR_SIZE + len <= self.shmem.len());
        self.shmem[HDR_SIZE..HDR_SIZE + len].copy_from_slice(EXITING_MAGIC);
        self.publish_header(false, len).expect(INVALID_SHMEM_MSG);
    }

    /// Returns true, if [`Self::send_exiting`] was called on this [`StateRestorer`] last.
    /// This should be checked in the parent before deciding to restore the client.
    pub fn wants_to_exit(&self) -> bool {
        let len = EXITING_MAGIC.len();
        if self.shmem.len() < HDR_SIZE + len || self.read_buf_len() != Some(len) || self.is_disk() {
            return false;
        }
        self.shmem[HDR_SIZE..HDR_SIZE + len] == *EXITING_MAGIC
    }

    /// Returns true, if this [`StateRestorer`] has contents.
    pub fn has_content(&self) -> bool {
        self.read_buf_len().is_some_and(|len| len > 0)
    }

    /// Restores the contents saved in this [`StateRestorer`], if any are available.
    /// Can only be read once.
    pub fn restore<S>(&self) -> Result<Option<S>, Error>
    where
        S: DeserializeOwned,
    {
        if self.shmem.len() < HDR_SIZE {
            return Ok(None);
        }
        let buf_len = self.buf_len_checked()?;
        if buf_len == 0 {
            return Ok(None);
        }
        let is_disk = self.is_disk();
        let bytes = &self.shmem[HDR_SIZE..HDR_SIZE + buf_len];

        if !is_disk && bytes == EXITING_MAGIC {
            return Err(Error::illegal_state(
                "Trying to restore a state after send_exiting was called.",
            ));
        }

        let mut state = bytes;
        let mut file_content;
        if is_disk {
            let filename: String = postcard::from_bytes(bytes)?;
            let tmpfile = temp_dir().join(&filename);
            file_content = vec![];
            File::open(&tmpfile)?.read_to_end(&mut file_content)?;
            if file_content.is_empty() {
                return Err(Error::illegal_state(format!(
                    "Could not restore state from file {filename}"
                )));
            }
            if let Err(err) = fs::remove_file(&tmpfile)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                log::warn!(
                    "Failed to remove restored state file {}: {err}",
                    tmpfile.display()
                );
            }
            state = &file_content;
        }
        let deserialized = postcard::from_bytes(state)?;
        Ok(Some(deserialized))
    }
}

#[cfg(test)]
mod tests {

    #[cfg(not(target_os = "haiku"))]
    use serial_test::serial;

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    #[cfg(not(target_os = "haiku"))]
    fn test_state_restore() {
        use alloc::{
            string::{String, ToString},
            vec::Vec,
        };

        use crate::{
            shmem::{ShMemProvider, StdShMem, StdShMemProvider},
            staterestore::StateRestorer,
        };

        const TESTMAP_SIZE: usize = 1024;

        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let shmem = shmem_provider.new_shmem(TESTMAP_SIZE).unwrap();
        let mut state_restorer = StateRestorer::<StdShMem, StdShMemProvider>::new(shmem);

        let state = "hello world".to_string();

        state_restorer.save(&state).unwrap();

        assert!(state_restorer.has_content());
        let restored = state_restorer.restore::<String>().unwrap().unwrap();
        log::info!("Restored {restored}");
        assert_eq!(restored, "hello world");
        assert!(!state_restorer.is_disk());

        state_restorer.reset();

        assert!(!state_restorer.has_content());
        assert!(!state_restorer.is_disk());
        assert!(state_restorer.restore::<String>().unwrap().is_none());

        let too_large = vec![4u8; TESTMAP_SIZE + 1];
        state_restorer.save(&too_large).unwrap();
        assert!(state_restorer.has_content());

        let large_restored = state_restorer.restore::<Vec<u8>>().unwrap().unwrap();
        assert_eq!(large_restored, too_large);
        assert_eq!(large_restored.len(), too_large.len());
        assert_eq!(large_restored[TESTMAP_SIZE], 4u8);

        assert!(state_restorer.is_disk());
        assert_ne!(state_restorer.buf_len_checked().unwrap(), 0);

        // Check if file removal works on restore.
        let tmpfile = state_restorer.tmpfile().unwrap().unwrap();
        assert!(!tmpfile.exists());

        state_restorer.reset();
        assert!(!state_restorer.has_content());
        assert!(!tmpfile.exists());

        // `fmt::Arguments` serializes via `collect_str`, which has to fall back to a file, too.
        let width = TESTMAP_SIZE + 1;
        state_restorer
            .save(&format_args!("{:>width$}", "x"))
            .unwrap();
        assert!(state_restorer.is_disk());
        let restored = state_restorer.restore::<String>().unwrap().unwrap();
        assert_eq!(restored.len(), width);
        state_restorer.reset();

        // Equal states of two restorers do not share a file.
        let shmem = shmem_provider.new_shmem(TESTMAP_SIZE).unwrap();
        let mut other = StateRestorer::<StdShMem, StdShMemProvider>::new(shmem);
        state_restorer.save(&too_large).unwrap();
        other.save(&too_large).unwrap();
        assert_eq!(other.restore::<Vec<u8>>().unwrap().unwrap(), too_large);
        assert_eq!(
            state_restorer.restore::<Vec<u8>>().unwrap().unwrap(),
            too_large
        );
        state_restorer.reset();

        // Check if file removal works on reset without restore.
        state_restorer.save(&too_large).unwrap();
        let tmpfile2 = state_restorer.tmpfile().unwrap().unwrap();
        assert!(tmpfile2.exists());
        state_restorer.reset();
        assert!(!state_restorer.has_content());
        assert!(!tmpfile2.exists());
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore)]
    #[cfg(not(target_os = "haiku"))]
    fn test_state_restore_exiting() {
        use crate::{
            shmem::{ShMemProvider, StdShMem, StdShMemProvider},
            staterestore::StateRestorer,
        };

        const TESTMAP_SIZE: usize = 1024;

        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let shmem = shmem_provider.new_shmem(TESTMAP_SIZE).unwrap();
        let mut state_restorer = StateRestorer::<StdShMem, StdShMemProvider>::new(shmem);

        assert!(!state_restorer.wants_to_exit());

        state_restorer.send_exiting();
        assert!(state_restorer.wants_to_exit());
        assert!(state_restorer.has_content());

        state_restorer.reset();
        assert!(!state_restorer.wants_to_exit());
        assert!(!state_restorer.has_content());
    }

    #[test]
    fn test_state_restorer_zero_and_corrupted_shmem_miri() {
        use alloc::string::String;

        use crate::{
            shmem::{NopShMem, NopShMemProvider, ShMemProvider},
            staterestore::StateRestorer,
        };

        let mut provider = NopShMemProvider::new().unwrap();
        // 0-byte and undersized maps must not dereference dangling pointers in `reset`/`has_content`/`save`.
        let mut empty_restorer =
            StateRestorer::<NopShMem, NopShMemProvider>::new(NopShMem::default());
        assert!(!empty_restorer.has_content() && !empty_restorer.wants_to_exit());
        assert!(!empty_restorer.is_disk());
        empty_restorer.reset();
        assert!(empty_restorer.save(&String::from("too small")).is_err());

        let mut tiny_restorer =
            StateRestorer::<NopShMem, NopShMemProvider>::new(provider.new_shmem(1).unwrap());
        assert!(!tiny_restorer.has_content());
        tiny_restorer.reset();

        let mut valid_restorer =
            StateRestorer::<NopShMem, NopShMemProvider>::new(provider.new_shmem(256).unwrap());
        valid_restorer.save(&String::from("miri state")).unwrap();
        assert_eq!(
            valid_restorer.restore::<String>().unwrap().as_deref(),
            Some("miri state")
        );
        valid_restorer.send_exiting();
        assert!(valid_restorer.wants_to_exit() && valid_restorer.restore::<String>().is_err());
        // Verify arbitrary non-boolean `is_disk` byte values (e.g., 0xFF) never trigger UB.
        let is_disk_off = core::mem::offset_of!(super::StateShMemContent, is_disk);
        valid_restorer.shmem[is_disk_off] = 0xFF;
        assert!(valid_restorer.is_disk() && !valid_restorer.wants_to_exit());
        valid_restorer.reset();
        assert!(!valid_restorer.is_disk());

        // Corrupt `buf_len` to `usize::MAX`: `restore()` must return `Err` without OOB slice creation.
        let buf_len_off = core::mem::offset_of!(super::StateShMemContent, buf_len);
        valid_restorer.shmem[buf_len_off..buf_len_off + size_of::<usize>()]
            .copy_from_slice(&usize::MAX.to_ne_bytes());
        assert!(valid_restorer.restore::<String>().is_err());
    }
}
