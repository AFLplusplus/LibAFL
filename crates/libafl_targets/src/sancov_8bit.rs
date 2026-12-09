//! [`LLVM` `8-bit-counters`](https://clang.llvm.org/docs/SanitizerCoverage.html#tracing-pcs-with-guards) runtime for `LibAFL`.
use alloc::vec::Vec;

use ownedref::OwnedMutSlice;

/// A [`Vec`] of `8-bit-counters` maps for multiple modules.
/// They are initialized by calling [`__sanitizer_cov_8bit_counters_init`](
pub static mut COUNTERS_MAPS: Vec<OwnedMutSlice<'static, u8>> = Vec::new();

/// Gets a pointer to [`COUNTERS_MAPS`]
///
/// # Safety
/// The resulting pointer points to a global. Handle with care!
#[must_use]
pub unsafe fn counters_maps_ptr() -> *const Vec<OwnedMutSlice<'static, u8>> {
    &raw const COUNTERS_MAPS
}

/// Gets a pointer to [`COUNTERS_MAPS`], mut
///
/// # Safety
/// The resulting pointer points to a global. Handle with care!
pub unsafe fn counters_maps_ptr_mut() -> *mut Vec<OwnedMutSlice<'static, u8>> {
    &raw mut COUNTERS_MAPS
}

/// Create more copies of the counters maps
///
/// # Safety
/// You are responsible for ensuring there is no multi-mutability!
#[must_use]
pub unsafe fn extra_counters() -> Vec<OwnedMutSlice<'static, u8>> {
    let counters_maps = unsafe { &*counters_maps_ptr() };
    counters_maps
        .iter()
        .map(|counters| unsafe {
            OwnedMutSlice::from_raw_parts_mut(counters.as_ptr().cast_mut(), counters.len())
        })
        .collect()
}

/// Initialize the sancov `8-bit-counters` - usually called by `llvm`.
///
/// # Safety
/// Start and stop are being dereferenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
    if start.is_null() || stop.is_null() || start >= stop {
        return;
    }
    // # Safety
    // `start` and `stop` were verified non-null with `start < stop`; the caller guarantees
    // `[start, stop)` is a valid `'static` 8-bit counter section and accesses `COUNTERS_MAPS`
    // exclusively during module initialization.
    unsafe {
        let start_addr = start as usize;
        let stop_addr = stop as usize;
        let counters_maps = &mut *counters_maps_ptr_mut();
        for existing in counters_maps.iter() {
            let existing_start = existing.as_ptr() as usize;
            let existing_stop = existing_start.saturating_add(existing.len());
            if start_addr >= existing_start && stop_addr <= existing_stop {
                // Already covered by an existing registered module range.
                return;
            }
        }
        // Remove any strictly enclosed sub-ranges before registering the enclosing allocation,
        // without ever merging merely adjacent DSO allocations across separate objects.
        counters_maps.retain(|existing| {
            let existing_start = existing.as_ptr() as usize;
            let existing_stop = existing_start.saturating_add(existing.len());
            !(start_addr <= existing_start && stop_addr >= existing_stop)
        });
        counters_maps.push(OwnedMutSlice::from_raw_parts_mut(
            start,
            stop_addr - start_addr,
        ));
    }
}

/// De-initialize the sancov `8-bit-counters` - usually called by `llvm` when a module
/// (e.g. a `DSO`) is unloaded. This is the counterpart to
/// [`__sanitizer_cov_8bit_counters_init`] and removes any registered range that falls
/// within `[start, stop)`.
///
/// # Safety
/// Start and stop are being dereferenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_cleanup(start: *mut u8, stop: *mut u8) {
    if start.is_null() || stop.is_null() || start >= stop {
        return;
    }
    let start_addr = start as usize;
    let stop_addr = stop as usize;
    // # Safety
    // `start` and `stop` were verified non-null with `start < stop`, and the caller guarantees
    // exclusive access to `COUNTERS_MAPS` while unregistering ranges in `[start, stop)`.
    unsafe {
        let counters_maps = &mut *counters_maps_ptr_mut();
        counters_maps.retain(|existing| {
            let existing_start = existing.as_ptr() as usize;
            let existing_stop = existing_start.saturating_add(existing.len());
            // keep every range that is not fully contained within the range being cleaned up
            !(existing_start >= start_addr && existing_stop <= stop_addr)
        });
    }
}

#[cfg(feature = "observers")]
pub use self::observers::{CountersMultiMapObserver, counters_maps_observer};

#[cfg(feature = "observers")]
mod observers {
    use alloc::{borrow::Cow, vec::Vec};
    use core::{
        fmt::Debug,
        hash::{Hash, Hasher},
        iter::Flatten,
        marker::PhantomData,
        slice::{Iter, IterMut},
    };

    use libafl::{
        Error,
        observers::{DifferentialObserver, MapObserver, Observer},
    };
    use libafl_bolts::{AsIter, AsIterMut, HasLen, Named, ownedref::OwnedMutSlice};
    use meminterval::IntervalTree;
    use serde::{Deserialize, Serialize};

    use super::{counters_maps_ptr, counters_maps_ptr_mut};

    #[must_use]
    #[unsafe(export_name = "counters_maps_observer")]
    /// Create a new [`CountersMultiMapObserver`] of the [`super::COUNTERS_MAPS`].
    ///
    /// This is a special [`libafl::observers::MultiMapObserver`] for the [`super::COUNTERS_MAPS`] and may be used when
    /// 8-bit counters are used for `SanitizerCoverage`. You can utilize this observer in a
    /// [`libafl::observers::HitcountsIterableMapObserver`] like so:
    ///
    /// ```rust,ignore
    /// use libafl::{
    ///     observers::HitcountsIterableMapObserver,
    ///     feedbacks::MaxMapFeedback,
    /// };
    /// use libafl_targets::sancov_8bit::counters_maps_observer;
    ///
    /// let counters_maps_observer = unsafe { counters_maps_observer("counters-maps") };
    /// let counters_maps_hitcounts_observer = HitcountsIterableMapObserver::new(counters_maps_observer);
    /// let counters_maps_feedback = MaxMapFeedback::new(&counters_maps_hitcounts_observer);
    /// ```
    ///
    /// # Safety
    ///
    /// This function instantiates an observer of a `static mut` map whose contents are mutated by
    /// `SanitizerCoverage` instrumentation. This is unsafe, and data in the map may be mutated from
    /// under us at any time. It should never be assumed constant.
    pub unsafe fn counters_maps_observer(name: &'static str) -> CountersMultiMapObserver<false> {
        // # Safety
        // `counters_maps_observer`'s caller upholds `CountersMultiMapObserver::new`'s contract
        // that `COUNTERS_MAPS` is not concurrently mutated or mutably aliased while observed.
        unsafe { CountersMultiMapObserver::new(name) }
    }

    /// The [`CountersMultiMapObserver`] observes all the counters that may be set by
    /// `SanitizerCoverage` in [`super::COUNTERS_MAPS`]
    #[derive(Serialize, Deserialize, Debug)]
    pub struct CountersMultiMapObserver<const DIFFERENTIAL: bool> {
        intervals: IntervalTree<usize, usize>,
        len: usize,
        initial: u8,
        name: Cow<'static, str>,
        #[serde(skip)]
        active: bool,
        #[serde(skip)]
        phantom: PhantomData<*mut u8>,
    }

    impl<I, S> Observer<I, S> for CountersMultiMapObserver<false>
    where
        Self: MapObserver,
    {
        #[inline]
        fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
            self.reset_map()
        }
    }

    impl<I, S> Observer<I, S> for CountersMultiMapObserver<true>
    where
        Self: MapObserver,
    {
        // in differential mode, we are *not* responsible for resetting the map!
    }

    impl<const DIFFERENTIAL: bool> Named for CountersMultiMapObserver<DIFFERENTIAL> {
        #[inline]
        fn name(&self) -> &Cow<'static, str> {
            &self.name
        }
    }

    impl<const DIFFERENTIAL: bool> HasLen for CountersMultiMapObserver<DIFFERENTIAL> {
        #[inline]
        fn len(&self) -> usize {
            if self.active { self.len } else { 0 }
        }
    }

    impl<const DIFFERENTIAL: bool> Hash for CountersMultiMapObserver<DIFFERENTIAL> {
        fn hash<H: Hasher>(&self, hasher: &mut H) {
            if !self.active {
                return;
            }
            // # Safety
            // `self.active` confirms construction via an unsafe constructor whose caller guarantees
            // `COUNTERS_MAPS` is not concurrently mutably aliased during observer reads.
            for map in unsafe { &*counters_maps_ptr() } {
                hasher.write(map);
            }
        }
    }

    impl<const DIFFERENTIAL: bool> AsRef<Self> for CountersMultiMapObserver<DIFFERENTIAL> {
        fn as_ref(&self) -> &Self {
            self
        }
    }

    impl<const DIFFERENTIAL: bool> AsMut<Self> for CountersMultiMapObserver<DIFFERENTIAL> {
        fn as_mut(&mut self) -> &mut Self {
            self
        }
    }

    impl<const DIFFERENTIAL: bool> MapObserver for CountersMultiMapObserver<DIFFERENTIAL> {
        type Entry = u8;

        #[inline]
        fn get(&self, idx: usize) -> u8 {
            assert!(
                self.active,
                "Deserialized CountersMultiMapObserver is detached from COUNTERS_MAPS"
            );
            let elem = self.intervals.query(idx..=idx).next().unwrap();
            let i = elem.value;
            let j = idx - elem.interval.start;
            // # Safety
            // `self.active` was asserted above, and `CountersMultiMapObserver` construction
            // guarantees `COUNTERS_MAPS` is initialized and not concurrently mutably aliased.
            unsafe { (&(*counters_maps_ptr()))[*i][j] }
        }

        #[inline]
        fn set(&mut self, idx: usize, val: u8) {
            assert!(
                self.active,
                "Deserialized CountersMultiMapObserver is detached from COUNTERS_MAPS"
            );
            let elem = self.intervals.query_mut(idx..=idx).next().unwrap();
            let i = elem.value;
            let j = idx - elem.interval.start;
            unsafe { (&mut (*counters_maps_ptr_mut()))[*i][j] = val };
        }

        #[inline]
        fn initial(&self) -> u8 {
            self.initial
        }

        fn count_bytes(&self) -> u64 {
            if !self.active {
                return 0;
            }
            let initial = self.initial();
            let mut res = 0;
            // # Safety
            // `self.active` is true, and `CountersMultiMapObserver`'s constructor contract
            // guarantees shared read access to `COUNTERS_MAPS` without concurrent mutable aliasing.
            for map in unsafe { &*counters_maps_ptr() } {
                for x in &**map {
                    if *x != initial {
                        res += 1;
                    }
                }
            }
            res
        }

        fn reset_map(&mut self) -> Result<(), Error> {
            if !self.active {
                return Err(Error::illegal_state(
                    "Deserialized CountersMultiMapObserver cannot reset COUNTERS_MAPS",
                ));
            }
            let initial = self.initial();
            // # Safety
            // `self.active` is true and `&mut self` is held; `CountersMultiMapObserver`'s
            // constructor contract guarantees exclusive mutable access to `COUNTERS_MAPS`.
            for map in unsafe { &mut *counters_maps_ptr_mut() } {
                for x in &mut **map {
                    *x = initial;
                }
            }
            Ok(())
        }

        fn usable_count(&self) -> usize {
            self.len()
        }

        fn to_vec(&self) -> Vec<Self::Entry> {
            let cnt = self.usable_count();
            let mut res = Vec::with_capacity(cnt);
            for i in 0..cnt {
                res.push(self.get(i));
            }
            res
        }

        /// Get the number of set entries with the specified indexes
        fn how_many_set(&self, indexes: &[usize]) -> usize {
            let initial = self.initial();
            let cnt = self.usable_count();
            let mut res = 0;
            for i in indexes {
                if *i < cnt && self.get(*i) != initial {
                    res += 1;
                }
            }
            res
        }
    }

    impl<const DIFFERENTIAL: bool> CountersMultiMapObserver<DIFFERENTIAL> {
        /// Creates a new [`CountersMultiMapObserver`], maybe in differential mode
        ///
        /// # Safety
        /// [`super::COUNTERS_MAPS`] must be initialized and not concurrently mutated or mutably
        /// aliased for the lifetime of the returned active observer.
        #[must_use]
        unsafe fn maybe_differential(name: &'static str) -> Self {
            let mut idx = 0;
            let mut intervals = IntervalTree::new();
            // # Safety
            // `maybe_differential`'s caller guarantees shared access to `COUNTERS_MAPS` without
            // concurrent mutation.
            for (v, x) in unsafe { &*counters_maps_ptr() }.iter().enumerate() {
                let l = x.len();
                intervals.insert(idx..(idx + l), v);
                idx += l;
            }
            Self {
                intervals,
                len: idx,
                name: Cow::from(name),
                initial: u8::default(),
                active: true,
                phantom: PhantomData,
            }
        }
    }

    impl CountersMultiMapObserver<true> {
        /// Creates a new [`CountersMultiMapObserver`] in differential mode.
        ///
        /// # Safety
        /// [`super::COUNTERS_MAPS`] must not be concurrently mutated or mutably aliased while used.
        #[must_use]
        pub unsafe fn differential(name: &'static str) -> Self {
            // # Safety
            // `differential`'s caller upholds `maybe_differential`'s `COUNTERS_MAPS` non-aliasing
            // contract.
            unsafe { Self::maybe_differential(name) }
        }
    }

    impl CountersMultiMapObserver<false> {
        /// Creates a new [`CountersMultiMapObserver`].
        ///
        /// # Safety
        /// [`super::COUNTERS_MAPS`] must not be concurrently mutated or mutably aliased while used.
        #[must_use]
        pub unsafe fn new(name: &'static str) -> Self {
            // # Safety
            // `new`'s caller upholds `maybe_differential`'s `COUNTERS_MAPS` non-aliasing contract.
            unsafe { Self::maybe_differential(name) }
        }

        /// Creates a new [`CountersMultiMapObserver`] with an owned map.
        ///
        /// # Safety
        /// [`super::COUNTERS_MAPS`] must not be concurrently mutated or mutably aliased while used.
        #[must_use]
        pub unsafe fn owned(name: &'static str) -> Self {
            // # Safety
            // `owned`'s caller upholds `maybe_differential`'s `COUNTERS_MAPS` non-aliasing
            // contract.
            unsafe { Self::maybe_differential(name) }
        }
    }

    impl<'it, const DIFFERENTIAL: bool> AsIter<'it> for CountersMultiMapObserver<DIFFERENTIAL> {
        type Item = u8;
        type Ref = &'it Self::Item;
        type IntoIter = Flatten<Iter<'it, OwnedMutSlice<'static, u8>>>;

        fn as_iter(&'it self) -> Self::IntoIter {
            if !self.active {
                return [].iter().flatten();
            }
            // # Safety
            // `self.active` is true, and `CountersMultiMapObserver`'s constructor contract
            // guarantees `COUNTERS_MAPS` is not concurrently mutably aliased for `'it`.
            unsafe {
                let counters_maps = &*counters_maps_ptr();
                counters_maps.iter().flatten()
            }
        }
    }

    impl<'it, const DIFFERENTIAL: bool> AsIterMut<'it> for CountersMultiMapObserver<DIFFERENTIAL> {
        type RefMut = &'it mut Self::Item;
        type IntoIterMut = Flatten<IterMut<'it, OwnedMutSlice<'static, u8>>>;

        fn as_iter_mut(&'it mut self) -> Self::IntoIterMut {
            if !self.active {
                return [].iter_mut().flatten();
            }
            // # Safety
            // `self.active` is true and `&'it mut self` is held; `CountersMultiMapObserver`'s
            // constructor contract guarantees exclusive mutable access to `COUNTERS_MAPS` for
            // `'it`.
            unsafe {
                let counters_maps = &mut *counters_maps_ptr_mut();
                counters_maps.iter_mut().flatten()
            }
        }
    }

    impl<'it, const DIFFERENTIAL: bool> IntoIterator for &'it CountersMultiMapObserver<DIFFERENTIAL> {
        type Item = <Iter<'it, u8> as Iterator>::Item;
        type IntoIter = Flatten<Iter<'it, OwnedMutSlice<'static, u8>>>;

        fn into_iter(self) -> Self::IntoIter {
            if !self.active {
                return [].iter().flatten();
            }
            // # Safety
            // `self.active` is true, and `CountersMultiMapObserver`'s constructor contract
            // guarantees `COUNTERS_MAPS` is not concurrently mutably aliased for `'it`.
            unsafe { &*counters_maps_ptr() }.iter().flatten()
        }
    }

    impl<'it, const DIFFERENTIAL: bool> IntoIterator
        for &'it mut CountersMultiMapObserver<DIFFERENTIAL>
    {
        type Item = <IterMut<'it, u8> as Iterator>::Item;
        type IntoIter = Flatten<IterMut<'it, OwnedMutSlice<'static, u8>>>;

        fn into_iter(self) -> Self::IntoIter {
            if !self.active {
                return [].iter_mut().flatten();
            }
            // # Safety
            // `self.active` is true and `&'it mut self` is held; `CountersMultiMapObserver`'s
            // constructor contract guarantees exclusive mutable access to `COUNTERS_MAPS` for
            // `'it`.
            unsafe { &mut *counters_maps_ptr_mut() }
                .iter_mut()
                .flatten()
        }
    }

    /// Iterator over the [`CountersMultiMapObserver`] entries
    pub type CountersMultiMapIter<'a> = Flatten<Iter<'a, OwnedMutSlice<'static, u8>>>;
    /// Mutable iterator over the [`CountersMultiMapObserver`] entries
    pub type CountersMultiMapIterMut<'a> = Flatten<IterMut<'a, OwnedMutSlice<'static, u8>>>;

    impl<const DIFFERENTIAL: bool> CountersMultiMapObserver<DIFFERENTIAL> {
        /// Returns an iterator over the map.
        pub fn iter(&self) -> CountersMultiMapIter<'_> {
            self.into_iter()
        }

        /// Returns a mutable iterator over the map.
        pub fn iter_mut(&mut self) -> CountersMultiMapIterMut<'_> {
            self.into_iter()
        }
    }

    impl<OTA, OTB, I, S> DifferentialObserver<OTA, OTB, I, S> for CountersMultiMapObserver<true> {}
}

#[cfg(test)]
mod tests {
    use core::ptr;

    use super::{
        __sanitizer_cov_8bit_counters_cleanup, __sanitizer_cov_8bit_counters_init,
        counters_maps_ptr,
    };

    #[test]
    fn test_sancov_8bit_init_ignores_null_and_empty_ranges() {
        let mut buf = [0u8; 16];
        // # Safety
        // Single-threaded unit test reads `COUNTERS_MAPS` length with no concurrent mutators.
        let base_count = unsafe { (&*counters_maps_ptr()).len() };

        // # Safety
        // `start`, `mid`, and `stop` are in-bounds pointers within the 16-byte stack array `buf`,
        // null/empty ranges return immediately without dereferencing, and
        // `__sanitizer_cov_8bit_counters_cleanup` removes the registered stack range from
        // `COUNTERS_MAPS` before `buf` drops.
        unsafe {
            __sanitizer_cov_8bit_counters_init(ptr::null_mut(), ptr::null_mut());
            __sanitizer_cov_8bit_counters_init(buf.as_mut_ptr(), buf.as_mut_ptr());
            assert_eq!((&*counters_maps_ptr()).len(), base_count);

            let start = buf.as_mut_ptr();
            let mid = start.add(8);
            let stop = start.add(buf.len());
            __sanitizer_cov_8bit_counters_init(start, mid);
            __sanitizer_cov_8bit_counters_init(mid, stop);
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 2);
            __sanitizer_cov_8bit_counters_init(start, mid);
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 2);
            __sanitizer_cov_8bit_counters_init(start, stop);
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 1);

            __sanitizer_cov_8bit_counters_cleanup(ptr::null_mut(), ptr::null_mut());
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 1);

            __sanitizer_cov_8bit_counters_cleanup(start, stop);
            assert_eq!((&*counters_maps_ptr()).len(), base_count);
        }
    }
}
