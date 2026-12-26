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
/// Replacing fully enclosed ranges can shift indices in [`COUNTERS_MAPS`], so callers must not
/// invoke this while an active observer indexes into [`COUNTERS_MAPS`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
    if start.is_null() || stop.is_null() || start >= stop {
        return;
    }
    unsafe {
        let start_addr = start.addr();
        let stop_addr = stop.addr();
        let counters_maps = &mut *counters_maps_ptr_mut();
        for existing in counters_maps.iter() {
            let existing_start = existing.as_ptr().addr();
            let existing_stop = existing_start.saturating_add(existing.len());
            if start_addr >= existing_start && stop_addr <= existing_stop {
                // Already covered by an existing registered module range.
                return;
            }
        }
        // Drop ranges fully enclosed in `[start, stop)`, then trim `[start, stop)` against any
        // partially overlapping existing ranges so every stored slice stays pairwise disjoint and
        // retains its original mutable pointer provenance (without widening or merging adjacent DSOs).
        counters_maps.retain(|existing| {
            let existing_start = existing.as_ptr().addr();
            let existing_stop = existing_start.saturating_add(existing.len());
            !(start_addr <= existing_start && existing_stop <= stop_addr)
        });
        let mut new_start = start_addr;
        let mut new_stop = stop_addr;
        for existing in counters_maps.iter() {
            let existing_start = existing.as_ptr().addr();
            let existing_stop = existing_start.saturating_add(existing.len());
            if existing_start < start_addr && existing_stop > start_addr {
                new_start = new_start.max(existing_stop);
            }
            if existing_start < stop_addr && existing_stop > stop_addr {
                new_stop = new_stop.min(existing_start);
            }
        }
        if new_start < new_stop {
            counters_maps.push(OwnedMutSlice::from_raw_parts_mut(
                start.add(new_start - start_addr),
                new_stop - new_start,
            ));
        }
    }
}

/// De-initialize the sancov `8-bit-counters` - usually called by `llvm` when a module
/// (e.g. a `DSO`) is unloaded. This is the counterpart to
/// [`__sanitizer_cov_8bit_counters_init`] and removes any registered range that falls
/// within `[start, stop)`.
///
/// # Safety
/// Start and stop are being dereferenced.
/// Removing enclosed ranges can shift indices in [`COUNTERS_MAPS`], so callers must not
/// invoke this while an active observer indexes into [`COUNTERS_MAPS`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_cleanup(start: *mut u8, stop: *mut u8) {
    if start.is_null() || stop.is_null() || start >= stop {
        return;
    }
    let start_addr = start.addr();
    let stop_addr = stop.addr();
    unsafe {
        let counters_maps = &mut *counters_maps_ptr_mut();
        counters_maps.retain(|existing| {
            let existing_start = existing.as_ptr().addr();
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
        unsafe { CountersMultiMapObserver::new(name) }
    }

    /// The [`CountersMultiMapObserver`] observes all the counters that may be set by
    /// `SanitizerCoverage` in [`super::COUNTERS_MAPS`].
    ///
    /// Does not implement `Clone` because two active observers could create aliasing mutable
    /// references to [`super::COUNTERS_MAPS`].
    #[derive(Serialize, Deserialize, Debug)]
    pub struct CountersMultiMapObserver<const DIFFERENTIAL: bool> {
        intervals: IntervalTree<usize, usize>,
        len: usize,
        initial: u8,
        name: Cow<'static, str>,
        #[serde(skip)]
        active: bool,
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
            unsafe { &*counters_maps_ptr() }
                .iter()
                .map(|map| libafl_bolts::simd::count_non_initial(map, initial))
                .sum()
        }

        fn reset_map(&mut self) -> Result<(), Error> {
            if !self.active {
                return Err(Error::illegal_state(
                    "Deserialized CountersMultiMapObserver cannot reset COUNTERS_MAPS",
                ));
            }
            let initial = self.initial();
            for map in unsafe { &mut *counters_maps_ptr_mut() } {
                map.fill(initial);
            }
            Ok(())
        }

        fn usable_count(&self) -> usize {
            self.len()
        }

        fn to_vec(&self) -> Vec<Self::Entry> {
            let mut res = Vec::with_capacity(self.usable_count());
            self.copy_into_vec(&mut res);
            res
        }

        fn copy_into_vec(&self, out: &mut Vec<Self::Entry>) {
            out.clear();
            if !self.active {
                return;
            }
            let cnt = self.usable_count();
            out.reserve(cnt);
            for map in unsafe { &*counters_maps_ptr() } {
                let rem = cnt - out.len();
                if rem == 0 {
                    break;
                }
                let take = map.len().min(rem);
                out.extend_from_slice(&map[..take]);
            }
            debug_assert_eq!(out.len(), cnt);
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
        #[must_use]
        fn maybe_differential(name: &'static str) -> Self {
            let mut idx = 0;
            let mut intervals = IntervalTree::new();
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
            Self::maybe_differential(name)
        }
    }

    impl CountersMultiMapObserver<false> {
        /// Creates a new [`CountersMultiMapObserver`].
        ///
        /// # Safety
        /// [`super::COUNTERS_MAPS`] must not be concurrently mutated or mutably aliased while used.
        #[must_use]
        pub unsafe fn new(name: &'static str) -> Self {
            Self::maybe_differential(name)
        }

        /// Creates a new [`CountersMultiMapObserver`] with an owned map.
        ///
        /// # Safety
        /// [`super::COUNTERS_MAPS`] must not be concurrently mutated or mutably aliased while used.
        #[must_use]
        pub unsafe fn owned(name: &'static str) -> Self {
            Self::maybe_differential(name)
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

    #[cfg(test)]
    mod observer_tests {
        use alloc::{borrow::Cow, vec, vec::Vec};

        use libafl::observers::MapObserver;
        use meminterval::IntervalTree;

        use super::CountersMultiMapObserver;
        use crate::sancov_8bit::{
            counters_maps_ptr,
            tests::{CountersRangeGuard, lock_counters_maps},
        };

        #[test]
        fn observer_to_vec_and_reset_map() {
            let _lock = lock_counters_maps();
            let mut buf1 = [0x11u8, 0x22, 0x33];
            let mut buf2 = [0x44u8, 0x55, 0x66, 0x77];
            let mut buf3 = [0x88u8, 0x99];
            let (len1, len2, len3) = (buf1.len(), buf2.len(), buf3.len());

            // # Safety
            // `_lock` serializes `COUNTERS_MAPS` access, and each buffer outlives its guard without
            // being accessed directly until the guard is dropped.
            let mut expected: Vec<u8> = unsafe { &*counters_maps_ptr() }
                .iter()
                .flat_map(|map| map.iter().copied())
                .collect();
            let (start1, start2, start3) =
                (buf1.as_mut_ptr(), buf2.as_mut_ptr(), buf3.as_mut_ptr());
            let guard1 = unsafe { CountersRangeGuard::register(start1, start1.add(len1)) };
            let guard2 = unsafe { CountersRangeGuard::register(start2, start2.add(len2)) };

            let inactive = CountersMultiMapObserver::<false> {
                intervals: IntervalTree::new(),
                len: len1 + len2,
                initial: 0,
                name: Cow::Borrowed("inactive"),
                active: false,
            };
            assert_eq!(inactive.to_vec(), b"");

            let mut obs = unsafe { CountersMultiMapObserver::new("active") };
            expected.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
            assert_eq!(obs.usable_count(), expected.len());
            assert_eq!(obs.to_vec(), expected);

            // A later-appended map (e.g. DSO load) must not exceed the `usable_count()` snapshot.
            let guard3 = unsafe { CountersRangeGuard::register(start3, start3.add(len3)) };
            assert_eq!(obs.to_vec(), expected);

            let mut buf = Vec::with_capacity(expected.len() + 16);
            let ptr = buf.as_ptr();
            obs.copy_into_vec(&mut buf);
            assert_eq!((buf.as_slice(), buf.as_ptr()), (expected.as_slice(), ptr));
            inactive.copy_into_vec(&mut buf);
            assert_eq!((buf.as_slice(), buf.as_ptr()), (&[][..], ptr));

            obs.reset_map().unwrap();
            assert_eq!(obs.to_vec(), vec![0u8; expected.len()]);

            drop((obs, guard3, guard2, guard1));
            assert_eq!(buf1, [0u8; 3]);
            assert_eq!(buf2, [0u8; 4]);
            assert_eq!(buf3, [0u8; 2]);
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "std"))]
    extern crate std;

    use core::ptr;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::{
        __sanitizer_cov_8bit_counters_cleanup, __sanitizer_cov_8bit_counters_init,
        counters_maps_ptr, counters_maps_ptr_mut,
    };

    static COUNTERS_MAPS_LOCK: Mutex<()> = Mutex::new(());

    pub(super) fn lock_counters_maps() -> MutexGuard<'static, ()> {
        COUNTERS_MAPS_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) struct CountersRangeGuard {
        start: *mut u8,
        stop: *mut u8,
    }

    impl CountersRangeGuard {
        /// # Safety
        /// `[start, stop)` must stay valid and [`lock_counters_maps`] must be held until drop.
        pub(super) unsafe fn new(start: *mut u8, stop: *mut u8) -> Self {
            Self { start, stop }
        }

        /// # Safety
        /// Same as [`Self::new`] and [`__sanitizer_cov_8bit_counters_init`].
        #[cfg(feature = "observers")]
        pub(super) unsafe fn register(start: *mut u8, stop: *mut u8) -> Self {
            unsafe {
                __sanitizer_cov_8bit_counters_init(start, stop);
                Self::new(start, stop)
            }
        }
    }

    impl Drop for CountersRangeGuard {
        fn drop(&mut self) {
            unsafe { __sanitizer_cov_8bit_counters_cleanup(self.start, self.stop) };
        }
    }

    #[test]
    fn test_sancov_8bit_init_ignores_null_and_empty_ranges() {
        const BUF_LEN: usize = 16;
        let _lock = lock_counters_maps();
        let mut buf = [0u8; BUF_LEN];
        let base_count = unsafe { (&*counters_maps_ptr()).len() };

        unsafe {
            __sanitizer_cov_8bit_counters_init(ptr::null_mut(), ptr::null_mut());
            let start = buf.as_mut_ptr();
            __sanitizer_cov_8bit_counters_init(start, start);
            assert_eq!((&*counters_maps_ptr()).len(), base_count);

            let mid = start.add(8);
            let stop = start.add(BUF_LEN);
            let _guard = CountersRangeGuard::new(start, stop);
            __sanitizer_cov_8bit_counters_init(start, mid);
            __sanitizer_cov_8bit_counters_init(mid, stop);
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 2);
            __sanitizer_cov_8bit_counters_init(start, mid);
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 2);
            // `[start + 4, mid + 4)` is already covered by the two adjacent slices.
            __sanitizer_cov_8bit_counters_init(start.add(4), mid.add(4));
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 2);
            // A full enclosing range replaces both enclosed slices with its own provenance.
            __sanitizer_cov_8bit_counters_init(start, stop);
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 1);

            __sanitizer_cov_8bit_counters_cleanup(ptr::null_mut(), ptr::null_mut());
            assert_eq!((&*counters_maps_ptr()).len(), base_count + 1);

            __sanitizer_cov_8bit_counters_cleanup(start, stop);
            assert_eq!((&*counters_maps_ptr()).len(), base_count);

            // Gap-bridging partial overlap keeps only the uncovered `[6, 10)` sub-slice and
            // preserves mutable provenance on every registered slice.
            __sanitizer_cov_8bit_counters_init(start, start.add(6));
            __sanitizer_cov_8bit_counters_init(start.add(10), stop);
            __sanitizer_cov_8bit_counters_init(start.add(4), start.add(12));
            let maps = &mut *counters_maps_ptr_mut();
            assert_eq!(maps.len(), base_count + 3);
            let mut total_len = 0;
            for slice in &mut maps[base_count..] {
                total_len += slice.len();
                slice.fill(1);
            }
            assert_eq!(total_len, BUF_LEN);

            __sanitizer_cov_8bit_counters_cleanup(start, stop);
            assert_eq!((&*counters_maps_ptr()).len(), base_count);
        }
        assert_eq!(buf, [1u8; BUF_LEN]);
    }
}
