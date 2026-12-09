//! `CmpLog` logs and reports back values touched during fuzzing.
//! The values will then be used in subsequent mutations.

use alloc::borrow::Cow;
use core::fmt::Debug;

use libafl::{
    Error, HasMetadata,
    executors::ExitKind,
    observers::{CmpMap, CmpObserver, Observer, cmp::CmpValuesMetadata},
};
use libafl_bolts::{Named, ownedref::OwnedMutPtr};

#[cfg(feature = "cmplog")]
use crate::cmps::libafl_cmplog_map_ptr;
use crate::cmps::{CMPLOG_ENABLED, CmpLogMap};
/// A [`CmpObserver`] observer for `CmpLog`
#[derive(Debug)]
pub struct CmpLogObserver {
    map: OwnedMutPtr<CmpLogMap>,
    size: Option<OwnedMutPtr<usize>>,
    add_meta: bool,
    name: Cow<'static, str>,
}

// Is the only difference here between this and StdCmpObserver that CMPLOG_ENABLED = 1??
impl CmpObserver for CmpLogObserver {
    type Map = CmpLogMap;
    /// Get the number of usable cmps (all by default)
    fn usable_count(&self) -> usize {
        match &self.size {
            None => self.map.as_ref().len(),
            Some(o) => *o.as_ref(),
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
        // # Safety
        // `CMPLOG_ENABLED` is a `'static` `u8` whose size and 1-byte alignment match `AtomicU8`,
        // and `AtomicU8::from_ptr` stores atomically without creating an aliasing Rust reference.
        unsafe {
            core::sync::atomic::AtomicU8::from_ptr(&raw mut CMPLOG_ENABLED)
                .store(1, core::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    fn post_exec(&mut self, state: &mut S, _input: &I, _exit_kind: &ExitKind) -> Result<(), Error> {
        // # Safety
        // `CMPLOG_ENABLED` is a `'static` `u8` whose size and 1-byte alignment match `AtomicU8`,
        // and `AtomicU8::from_ptr` stores atomically without creating an aliasing Rust reference.
        unsafe {
            core::sync::atomic::AtomicU8::from_ptr(&raw mut CMPLOG_ENABLED)
                .store(0, core::sync::atomic::Ordering::Relaxed);
        }

        if self.add_meta {
            let meta = state.metadata_or_insert_with(CmpValuesMetadata::new);

            let usable_count = self.usable_count();

            meta.add_from(usable_count, self.cmp_map_mut());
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
        // # Safety
        // `libafl_cmplog_map_ptr` is a `'static` naturally aligned `*mut CmpLogMap` matching
        // `AtomicPtr<CmpLogMap>` layout, loaded atomically without creating a Rust reference.
        let ptr = unsafe {
            core::sync::atomic::AtomicPtr::from_ptr(&raw mut libafl_cmplog_map_ptr)
                .load(core::sync::atomic::Ordering::Acquire)
        };
        // # Safety
        // Upheld by the caller of `CmpLogObserver::new`: `ptr` points to a valid, unaliased
        // `CmpLogMap` that does not move in memory for the observer's lifetime.
        unsafe { Self::with_map_ptr(name, ptr, add_meta) }
    }

    // TODO with_size
}
