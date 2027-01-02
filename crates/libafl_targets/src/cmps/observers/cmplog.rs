//! `CmpLog` logs and reports back values touched during fuzzing.
//! The values will then be used in subsequent mutations.

use alloc::borrow::Cow;
use core::fmt::Debug;

use libafl::{
    Error, HasMetadata,
    executors::ExitKind,
    observers::{CmpMap, CmpObserver, Observer, cmp::CmpValuesMetadata},
};
use libafl_bolts::{
    Named,
    ownedref::{OwnedMutPtr, OwnedPtr},
};

#[cfg(feature = "cmplog")]
use crate::cmps::libafl_cmplog_map_ptr;
use crate::cmps::{CMPLOG_ENABLED, CmpLogMap};
/// A [`CmpObserver`] observer for `CmpLog`
#[derive(Debug)]
pub struct CmpLogObserver {
    map: OwnedMutPtr<CmpLogMap>,
    size: Option<OwnedPtr<usize>>,
    add_meta: bool,
    name: Cow<'static, str>,
}

// Is the only difference here between this and StdCmpObserver that CMPLOG_ENABLED = 1??
impl CmpObserver for CmpLogObserver {
    type Map = CmpLogMap;
    /// Get the number of usable cmps (all by default)
    fn usable_count(&self) -> usize {
        let len = self.map.as_ref().len();
        match &self.size {
            None => len,
            Some(o) => (*o.as_ref()).min(len),
        }
    }

    fn cmp_map(&self) -> &CmpLogMap {
        self.map.as_ref()
    }

    fn cmp_map_mut(&mut self) -> &mut CmpLogMap {
        self.map.as_mut()
    }
}

impl<I, S> Observer<I, S> for CmpLogObserver
where
    S: HasMetadata,
{
    fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
        self.map.as_mut().reset()?;
        unsafe {
            CMPLOG_ENABLED = 1;
        }
        Ok(())
    }

    fn post_exec(&mut self, state: &mut S, _input: &I, _exit_kind: &ExitKind) -> Result<(), Error> {
        unsafe {
            CMPLOG_ENABLED = 0;
        }

        if self.add_meta {
            let meta = state.metadata_or_insert_with(CmpValuesMetadata::new);

            let usable_count = self.usable_count();

            meta.add_from(usable_count, self.cmp_map());
        }

        Ok(())
    }
}

impl Named for CmpLogObserver {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl CmpLogObserver {
    /// Creates a new [`CmpLogObserver`] with the given map and name.
    ///
    /// # Safety
    /// Will keep a ptr to the map. The map may not move in memory!
    #[must_use]
    pub unsafe fn with_map_ptr(name: &'static str, map: *mut CmpLogMap, add_meta: bool) -> Self {
        assert!(
            !map.is_null(),
            "CmpLogObserver map pointer must not be null"
        );
        Self {
            name: Cow::from(name),
            size: None,
            add_meta,
            // # Safety
            // The caller of `with_map_ptr` guarantees `map` is non-null, aligned, and uniquely
            // points to a valid, pinned `CmpLogMap` for the lifetime of this observer.
            map: unsafe { OwnedMutPtr::from_raw_mut(map) },
        }
    }

    #[cfg(feature = "cmplog")]
    /// Creates a new [`CmpLogObserver`] with the given name from the default cmplog map.
    ///
    /// # Safety
    /// [`libafl_cmplog_map_ptr`] must point to a valid, unaliased [`CmpLogMap`].
    #[must_use]
    pub unsafe fn new(name: &'static str, add_meta: bool) -> Self {
        unsafe { Self::with_map_ptr(name, libafl_cmplog_map_ptr, add_meta) }
    }

    /// Creates a new [`CmpLogObserver`] with the given map pointer, name, and dynamic usable
    /// count pointer.
    ///
    /// # Safety
    /// `map` must be non-null, aligned, and uniquely point to a valid, pinned [`CmpLogMap`] for
    /// the lifetime of this observer. `size` must be non-null, aligned, and point to a valid
    /// `usize` with no concurrent writes during observer method calls (such as `usable_count` or
    /// `post_exec`).
    #[must_use]
    pub unsafe fn with_map_ptr_and_size(
        name: &'static str,
        map: *mut CmpLogMap,
        add_meta: bool,
        size: *const usize,
    ) -> Self {
        assert!(
            !size.is_null(),
            "CmpLogObserver size pointer must not be null"
        );
        let mut obs = unsafe { Self::with_map_ptr(name, map, add_meta) };
        // # Safety
        // Caller guarantees `size` is non-null, aligned, and valid with no concurrent writes
        // whenever observer methods dereference it.
        obs.size = Some(unsafe { OwnedPtr::from_raw(size) });
        obs
    }
}
