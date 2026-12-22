//! Hitcount map observer is for implementing AFL's hit count bucket
use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::Debug,
    hash::Hash,
    ops::{Deref, DerefMut},
};

use libafl_bolts::{
    AsIter, AsIterMut, HasLen, Named, ToSlice, ToSliceMut, Truncate, simd::COUNT_CLASS_LOOKUP,
};
use serde::{Deserialize, Serialize};

use crate::{
    Error,
    executors::ExitKind,
    observers::{
        ConstLenMapObserver, DifferentialObserver, Observer, VarLenMapObserver, map::MapObserver,
    },
};

/// AFL-style classify counts
#[inline]
pub(crate) fn classify_counts(map: &mut [u8]) {
    libafl_bolts::simd::std_classify_counts(map);
}

/// Map observer with AFL-like hitcounts postprocessing
///
/// [`MapObserver`]s that are not slice-backed, such as `MultiMapObserver`, can use
/// [`HitcountsIterableMapObserver`] instead.
#[derive(Serialize, Deserialize, Debug, Clone, Hash)]
pub struct HitcountsMapObserver<M> {
    base: M,
}

impl<M> Deref for HitcountsMapObserver<M> {
    type Target = M;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl<M> DerefMut for HitcountsMapObserver<M> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}

impl<I, S, M> Observer<I, S> for HitcountsMapObserver<M>
where
    M: MapObserver<Entry = u8> + Observer<I, S> + for<'a> ToSliceMut<'a, Entry = u8>,
{
    #[inline]
    fn flush(&mut self) -> Result<(), Error> {
        self.base.flush()
    }

    #[inline]
    fn pre_exec(&mut self, state: &mut S, input: &I) -> Result<(), Error> {
        self.base.pre_exec(state, input)
    }

    #[inline]
    fn post_exec(&mut self, state: &mut S, input: &I, exit_kind: &ExitKind) -> Result<(), Error> {
        classify_counts(&mut self.to_slice_mut());
        self.base.post_exec(state, input, exit_kind)
    }
}

impl<M> Named for HitcountsMapObserver<M>
where
    M: Named,
{
    #[inline]
    fn name(&self) -> &Cow<'static, str> {
        self.base.name()
    }
}

impl<M> HitcountsMapObserver<M> {
    /// Creates a new [`MapObserver`]
    pub fn new(base: M) -> Self {
        Self { base }
    }
}

impl<M> HasLen for HitcountsMapObserver<M>
where
    M: HasLen,
{
    #[inline]
    fn len(&self) -> usize {
        self.base.len()
    }
}

impl<M> AsRef<Self> for HitcountsMapObserver<M> {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl<M> AsMut<Self> for HitcountsMapObserver<M> {
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

impl<M> MapObserver for HitcountsMapObserver<M>
where
    M: MapObserver<Entry = u8>,
{
    type Entry = u8;

    #[inline]
    fn initial(&self) -> u8 {
        self.base.initial()
    }

    #[inline]
    fn usable_count(&self) -> usize {
        self.base.usable_count()
    }

    #[inline]
    fn get(&self, idx: usize) -> u8 {
        self.base.get(idx)
    }

    #[inline]
    fn set(&mut self, idx: usize, val: u8) {
        self.base.set(idx, val);
    }

    /// Count the set bytes in the map
    fn count_bytes(&self) -> u64 {
        self.base.count_bytes()
    }

    /// Reset the map
    #[inline]
    fn reset_map(&mut self) -> Result<(), Error> {
        self.base.reset_map()
    }

    fn to_vec(&self) -> Vec<u8> {
        self.base.to_vec()
    }

    fn how_many_set(&self, indexes: &[usize]) -> usize {
        self.base.how_many_set(indexes)
    }

    #[inline]
    fn as_slice_if_contiguous(&self) -> Option<&[Self::Entry]> {
        self.base.as_slice_if_contiguous()
    }

    #[inline]
    fn copy_into_vec(&self, out: &mut Vec<Self::Entry>) {
        self.base.copy_into_vec(out);
    }
}

impl<M, const N: usize> ConstLenMapObserver<N> for HitcountsMapObserver<M>
where
    M: ConstLenMapObserver<N> + MapObserver<Entry = u8>,
{
    fn map_slice(&self) -> &[Self::Entry; N] {
        self.base.map_slice()
    }

    fn map_slice_mut(&mut self) -> &mut [Self::Entry; N] {
        self.base.map_slice_mut()
    }
}

impl<M> VarLenMapObserver for HitcountsMapObserver<M>
where
    M: VarLenMapObserver + MapObserver<Entry = u8>,
{
    fn map_slice(&self) -> &[Self::Entry] {
        self.base.map_slice()
    }

    fn map_slice_mut(&mut self) -> &mut [Self::Entry] {
        self.base.map_slice_mut()
    }

    fn size(&self) -> &usize {
        self.base.size()
    }

    fn size_mut(&mut self) -> &mut usize {
        self.base.size_mut()
    }
}

impl<M> Truncate for HitcountsMapObserver<M>
where
    M: Named + Serialize + serde::de::DeserializeOwned + Truncate,
{
    fn truncate(&mut self, new_len: usize) {
        self.base.truncate(new_len);
    }
}

impl<'a, M> ToSlice<'a> for HitcountsMapObserver<M>
where
    M: ToSlice<'a>,
{
    type Entry = <M as ToSlice<'a>>::Entry;
    type SliceRef = <M as ToSlice<'a>>::SliceRef;

    #[inline]
    fn to_slice(&'a self) -> Self::SliceRef {
        self.base.to_slice()
    }
}

impl<'a, M> ToSliceMut<'a> for HitcountsMapObserver<M>
where
    M: ToSliceMut<'a>,
{
    type SliceRefMut = <M as ToSliceMut<'a>>::SliceRefMut;
    #[inline]
    fn to_slice_mut(&'a mut self) -> Self::SliceRefMut {
        self.base.to_slice_mut()
    }
}

impl<M, OTA, OTB, I, S> DifferentialObserver<OTA, OTB, I, S> for HitcountsMapObserver<M>
where
    M: DifferentialObserver<OTA, OTB, I, S>
        + MapObserver<Entry = u8>
        + for<'a> ToSliceMut<'a, Entry = u8>,
{
    fn pre_observe_first(&mut self, observers: &mut OTA) -> Result<(), Error> {
        self.base.pre_observe_first(observers)
    }

    fn post_observe_first(&mut self, observers: &mut OTA) -> Result<(), Error> {
        self.base.post_observe_first(observers)
    }

    fn pre_observe_second(&mut self, observers: &mut OTB) -> Result<(), Error> {
        self.base.pre_observe_second(observers)
    }

    fn post_observe_second(&mut self, observers: &mut OTB) -> Result<(), Error> {
        self.base.post_observe_second(observers)
    }
}

/// Map observer with hitcounts postprocessing
/// Less optimized version for non-slice iterators.
/// Slice-backed observers should use a [`HitcountsMapObserver`].
#[derive(Serialize, Deserialize, Debug, Clone, Hash)]
pub struct HitcountsIterableMapObserver<M> {
    base: M,
}

impl<M> Deref for HitcountsIterableMapObserver<M> {
    type Target = M;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl<M> DerefMut for HitcountsIterableMapObserver<M> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}

impl<I, S, M> Observer<I, S> for HitcountsIterableMapObserver<M>
where
    M: MapObserver<Entry = u8> + Observer<I, S> + for<'it> AsIterMut<'it, Item = u8>,
{
    #[inline]
    fn flush(&mut self) -> Result<(), Error> {
        self.base.flush()
    }

    #[inline]
    fn pre_exec(&mut self, state: &mut S, input: &I) -> Result<(), Error> {
        self.base.pre_exec(state, input)
    }

    #[inline]
    fn post_exec(&mut self, state: &mut S, input: &I, exit_kind: &ExitKind) -> Result<(), Error> {
        for mut item in self.as_iter_mut() {
            let v = *item;
            if v > 2 {
                *item = COUNT_CLASS_LOOKUP[v as usize];
            }
        }

        self.base.post_exec(state, input, exit_kind)
    }
}

impl<M> Named for HitcountsIterableMapObserver<M>
where
    M: Named,
{
    #[inline]
    fn name(&self) -> &Cow<'static, str> {
        self.base.name()
    }
}

impl<M> HitcountsIterableMapObserver<M> {
    /// Creates a new [`MapObserver`]
    pub fn new(base: M) -> Self {
        Self { base }
    }
}

impl<M> HasLen for HitcountsIterableMapObserver<M>
where
    M: HasLen,
{
    #[inline]
    fn len(&self) -> usize {
        self.base.len()
    }
}

impl<M> AsRef<Self> for HitcountsIterableMapObserver<M> {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl<M> AsMut<Self> for HitcountsIterableMapObserver<M> {
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

impl<M> MapObserver for HitcountsIterableMapObserver<M>
where
    M: MapObserver<Entry = u8>,
{
    type Entry = u8;

    #[inline]
    fn initial(&self) -> u8 {
        self.base.initial()
    }

    #[inline]
    fn usable_count(&self) -> usize {
        self.base.usable_count()
    }

    #[inline]
    fn get(&self, idx: usize) -> u8 {
        self.base.get(idx)
    }

    #[inline]
    fn set(&mut self, idx: usize, val: u8) {
        self.base.set(idx, val);
    }

    /// Count the set bytes in the map
    fn count_bytes(&self) -> u64 {
        self.base.count_bytes()
    }

    /// Reset the map
    #[inline]
    fn reset_map(&mut self) -> Result<(), Error> {
        self.base.reset_map()
    }

    fn to_vec(&self) -> Vec<u8> {
        self.base.to_vec()
    }

    fn how_many_set(&self, indexes: &[usize]) -> usize {
        self.base.how_many_set(indexes)
    }

    #[inline]
    fn as_slice_if_contiguous(&self) -> Option<&[Self::Entry]> {
        self.base.as_slice_if_contiguous()
    }

    #[inline]
    fn copy_into_vec(&self, out: &mut Vec<Self::Entry>) {
        self.base.copy_into_vec(out);
    }
}

impl<M> Truncate for HitcountsIterableMapObserver<M>
where
    M: Named + Serialize + serde::de::DeserializeOwned + Truncate,
{
    fn truncate(&mut self, new_len: usize) {
        self.base.truncate(new_len);
    }
}

impl<M, OTA, OTB, I, S> DifferentialObserver<OTA, OTB, I, S> for HitcountsIterableMapObserver<M>
where
    M: DifferentialObserver<OTA, OTB, I, S>
        + MapObserver<Entry = u8>
        + for<'it> AsIterMut<'it, Item = u8>,
{
    fn pre_observe_first(&mut self, observers: &mut OTA) -> Result<(), Error> {
        self.base.pre_observe_first(observers)
    }

    fn post_observe_first(&mut self, observers: &mut OTA) -> Result<(), Error> {
        self.base.post_observe_first(observers)
    }

    fn pre_observe_second(&mut self, observers: &mut OTB) -> Result<(), Error> {
        self.base.pre_observe_second(observers)
    }

    fn post_observe_second(&mut self, observers: &mut OTB) -> Result<(), Error> {
        self.base.post_observe_second(observers)
    }
}

impl<'it, M> AsIter<'it> for HitcountsIterableMapObserver<M>
where
    M: AsIter<'it>,
{
    type Item = M::Item;
    type Ref = M::Ref;
    type IntoIter = M::IntoIter;

    fn as_iter(&'it self) -> Self::IntoIter {
        self.base.as_iter()
    }
}

impl<'it, M> AsIterMut<'it> for HitcountsIterableMapObserver<M>
where
    M: AsIterMut<'it>,
{
    type RefMut = M::RefMut;
    type IntoIterMut = M::IntoIterMut;

    fn as_iter_mut(&'it mut self) -> Self::IntoIterMut {
        self.base.as_iter_mut()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::{
        COUNT_CLASS_LOOKUP, HitcountsIterableMapObserver, HitcountsMapObserver, classify_counts,
    };
    use crate::{
        executors::ExitKind,
        observers::{MapObserver, MultiMapObserver, Observer, StdMapObserver},
    };

    #[test]
    fn test_classify_counts_unaligned_and_odd_lengths() {
        #[repr(align(2))]
        struct AlignedBuf([u8; 32]);

        classify_counts(&mut []);

        let raw: [u8; 20] = [
            0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 64, 127, 128, 200, 255, 0, 1, 5, 99,
        ];
        for start in [0usize, 1usize] {
            for len in [0usize, 1, 2, 3, 7, 8, 9, 15, 16, 17, 19] {
                let mut aligned = AlignedBuf([0u8; 32]);
                aligned.0[start..start + len].copy_from_slice(&raw[..len]);
                classify_counts(&mut aligned.0[start..start + len]);
                for i in 0..len {
                    assert_eq!(
                        aligned.0[start + i],
                        COUNT_CLASS_LOOKUP[raw[i] as usize],
                        "mismatch at start={start}, len={len}, i={i}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_classify_counts_matches_lookup_exhaustive_and_long() {
        #[repr(align(32))]
        struct AlignedBuf([u8; 300]);

        let mut all = [0u8; 256];
        for (i, slot) in all.iter_mut().enumerate() {
            *slot = i as u8;
        }
        classify_counts(&mut all);
        assert_eq!(all, COUNT_CLASS_LOOKUP);

        for start in [0usize, 1] {
            for len in [32usize, 33, 63, 64, 65, 127, 128, 129, 256, 257] {
                let mut buf = AlignedBuf([0u8; 300]);
                for i in 0..len {
                    buf.0[start + i] = ((i * 37 + 13) % 256) as u8;
                }
                classify_counts(&mut buf.0[start..start + len]);
                for i in 0..len {
                    let raw = ((i * 37 + 13) % 256) as u8;
                    assert_eq!(
                        buf.0[start + i],
                        COUNT_CLASS_LOOKUP[raw as usize],
                        "mismatch at start={start}, len={len}, i={i}, raw={raw}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_hitcounts_observers_forwarding_and_iterable_post_exec() {
        let std_obs = StdMapObserver::owned("std", vec![0u8, 1, 2, 3, 4, 255]);
        let hc = HitcountsMapObserver::new(std_obs);
        assert_eq!(
            hc.as_slice_if_contiguous(),
            Some(&[0u8, 1, 2, 3, 4, 255][..])
        );
        let mut buf = Vec::with_capacity(32);
        let ptr = buf.as_ptr();
        hc.copy_into_vec(&mut buf);
        assert_eq!(buf, vec![0, 1, 2, 3, 4, 255]);
        assert_eq!(buf.as_ptr(), ptr);

        let std_obs = StdMapObserver::owned("std_iter", vec![0u8, 1, 2, 3]);
        let hc_iter_contig = HitcountsIterableMapObserver::new(std_obs);
        assert_eq!(
            hc_iter_contig.as_slice_if_contiguous(),
            Some(&[0u8, 1, 2, 3][..])
        );

        let multi = MultiMapObserver::owned("multi", vec![vec![0u8, 1, 2], vec![3, 4, 127, 255]]);
        let mut hc_iter = HitcountsIterableMapObserver::new(multi);
        assert_eq!(hc_iter.as_slice_if_contiguous(), None);
        hc_iter.post_exec(&mut (), &(), &ExitKind::Ok).unwrap();
        hc_iter.copy_into_vec(&mut buf);
        assert_eq!(buf, vec![0, 1, 2, 4, 8, 64, 128]);
        assert_eq!(buf.as_ptr(), ptr);
    }
}
