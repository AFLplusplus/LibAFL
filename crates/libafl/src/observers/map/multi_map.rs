//! An observer that takes multiple pointers or slices to observe

use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::Debug,
    hash::{Hash, Hasher},
    iter::Flatten,
    slice::{Iter, IterMut},
};

use libafl_bolts::{AsIter, AsIterMut, HasLen, Named, ownedref::OwnedMutSlice};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Error,
    observers::{DifferentialObserver, Observer, map::MapObserver},
};

/// The Multi Map Observer merge different maps into one observer
#[derive(Serialize, Deserialize, Debug)]
pub struct MultiMapObserver<'a, T, const DIFFERENTIAL: bool> {
    maps: Vec<OwnedMutSlice<'a, T>>,
    ends: Vec<usize>,
    initial: T,
    name: Cow<'static, str>,
}

impl<I, S, T> Observer<I, S> for MultiMapObserver<'_, T, false>
where
    Self: MapObserver,
{
    #[inline]
    fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
        self.reset_map()
    }
}

impl<I, S, T> Observer<I, S> for MultiMapObserver<'_, T, true> {
    // in differential mode, we are *not* responsible for resetting the map!
}

impl<T, const DIFFERENTIAL: bool> Named for MultiMapObserver<'_, T, DIFFERENTIAL> {
    #[inline]
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

impl<T, const DIFFERENTIAL: bool> HasLen for MultiMapObserver<'_, T, DIFFERENTIAL> {
    #[inline]
    fn len(&self) -> usize {
        self.ends.last().copied().unwrap_or(0)
    }
}

impl<T, const DIFFERENTIAL: bool> Hash for MultiMapObserver<'_, T, DIFFERENTIAL>
where
    T: Hash,
{
    fn hash<H: Hasher>(&self, hasher: &mut H) {
        for map in &self.maps {
            let slice = &**map;

            slice.hash(hasher);
        }
    }
}

impl<T, const DIFFERENTIAL: bool> AsRef<Self> for MultiMapObserver<'_, T, DIFFERENTIAL> {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl<T, const DIFFERENTIAL: bool> AsMut<Self> for MultiMapObserver<'_, T, DIFFERENTIAL> {
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

impl<T, const DIFFERENTIAL: bool> MapObserver for MultiMapObserver<'_, T, DIFFERENTIAL>
where
    T: PartialEq + Copy + Hash + Serialize + DeserializeOwned + Debug,
{
    type Entry = T;

    #[inline]
    fn get(&self, idx: usize) -> T {
        let (i, j) = self.locate(idx);
        self.maps[i][j]
    }

    #[inline]
    fn set(&mut self, idx: usize, val: Self::Entry) {
        let (i, j) = self.locate(idx);
        self.maps[i][j] = val;
    }

    #[inline]
    fn initial(&self) -> T {
        self.initial
    }

    fn count_bytes(&self) -> u64 {
        let initial = self.initial();
        self.maps
            .iter()
            .map(|map| libafl_bolts::simd::count_non_initial(map, initial))
            .sum()
    }

    fn reset_map(&mut self) -> Result<(), Error> {
        let initial = self.initial();
        for map in &mut self.maps {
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
        out.reserve(self.usable_count());
        for map in &self.maps {
            out.extend_from_slice(map);
        }
    }

    #[inline]
    fn as_slice_if_contiguous(&self) -> Option<&[Self::Entry]> {
        match self.maps.as_slice() {
            [] => Some(&[]),
            [only] => Some(only),
            _ => None,
        }
    }

    #[inline]
    fn visit_slices_mut(&mut self, f: &mut dyn FnMut(&mut [Self::Entry])) -> bool {
        for map in &mut self.maps {
            f(map);
        }
        true
    }

    /// Get the number of set entries with the specified indexes
    fn how_many_set(&self, indexes: &[usize]) -> usize {
        let initial = self.initial();
        let cnt = self.usable_count();
        indexes
            .iter()
            .filter(|&&i| i < cnt && self.get(i) != initial)
            .count()
    }
}

impl<T, const DIFFERENTIAL: bool> MultiMapObserver<'_, T, DIFFERENTIAL> {
    #[inline]
    fn locate(&self, idx: usize) -> (usize, usize) {
        let i = self.ends.partition_point(|&end| end <= idx);
        let start = i.checked_sub(1).map_or(0, |prev| self.ends[prev]);
        (i, idx - start)
    }
}

impl<'a, T, const DIFFERENTIAL: bool> MultiMapObserver<'a, T, DIFFERENTIAL>
where
    T: Default,
{
    /// Creates a new [`MultiMapObserver`], maybe in differential mode
    #[must_use]
    fn maybe_differential(name: &'static str, maps: Vec<OwnedMutSlice<'a, T>>) -> Self {
        let mut end = 0;
        let ends = maps
            .iter()
            .map(|x| {
                end += x.len();
                end
            })
            .collect();
        Self {
            maps,
            ends,
            name: Cow::from(name),
            initial: T::default(),
        }
    }
}

impl<'a, T> MultiMapObserver<'a, T, true>
where
    T: Default,
{
    /// Creates a new [`MultiMapObserver`] in differential mode
    #[must_use]
    pub fn differential(name: &'static str, maps: Vec<OwnedMutSlice<'a, T>>) -> Self {
        Self::maybe_differential(name, maps)
    }
}

impl<'a, T> MultiMapObserver<'a, T, false>
where
    T: Default,
{
    /// Creates a new [`MultiMapObserver`]
    #[must_use]
    pub fn new(name: &'static str, maps: Vec<OwnedMutSlice<'a, T>>) -> Self {
        Self::maybe_differential(name, maps)
    }

    /// Creates a new [`MultiMapObserver`] with an owned map
    #[must_use]
    pub fn owned(name: &'static str, maps: Vec<Vec<T>>) -> Self {
        Self::maybe_differential(name, maps.into_iter().map(OwnedMutSlice::from).collect())
    }
}

impl<'a, 'it, T, const DIFFERENTIAL: bool> AsIter<'it> for MultiMapObserver<'a, T, DIFFERENTIAL>
where
    T: 'a,
    'a: 'it,
{
    type Item = T;
    type Ref = &'it T;
    type IntoIter = Flatten<Iter<'it, OwnedMutSlice<'a, T>>>;

    fn as_iter(&'it self) -> Self::IntoIter {
        self.maps.iter().flatten()
    }
}

impl<'a, 'it, T, const DIFFERENTIAL: bool> AsIterMut<'it> for MultiMapObserver<'a, T, DIFFERENTIAL>
where
    T: 'a,
    'a: 'it,
{
    type RefMut = &'it mut T;
    type IntoIterMut = Flatten<IterMut<'it, OwnedMutSlice<'a, T>>>;

    fn as_iter_mut(&'it mut self) -> Self::IntoIterMut {
        self.maps.iter_mut().flatten()
    }
}

impl<OTA, OTB, I, S, T> DifferentialObserver<OTA, OTB, I, S> for MultiMapObserver<'_, T, true> {}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::cell::RefCell;

    use libafl_bolts::ownedref::OwnedRef;

    use super::MultiMapObserver;
    use crate::observers::{MapObserver, RefCellValueObserver};

    #[test]
    fn test_multi_map_and_refcell_copy_into_vec() {
        let empty = MultiMapObserver::<u8, false>::owned("e", vec![]);
        let single = MultiMapObserver::owned("s", vec![vec![1u8, 0, 3]]);
        let mut multi = MultiMapObserver::owned("m", vec![vec![10u8, 20], vec![], vec![0, 30]]);
        assert_eq!(empty.as_slice_if_contiguous(), Some(&[][..]));
        assert_eq!(single.as_slice_if_contiguous(), Some(&[1u8, 0, 3][..]));
        assert_eq!(multi.as_slice_if_contiguous(), None);
        assert_eq!((empty.count_bytes(), single.count_bytes()), (0, 2));
        assert_eq!(multi.count_bytes(), 3);
        // Empty middle slices must be skipped transparently by `get`/`set`/`how_many_set`.
        assert_eq!(
            (multi.get(0), multi.get(1), multi.get(2), multi.get(3)),
            (10, 20, 0, 30)
        );
        multi.set(2, 25);
        assert_eq!(multi.get(2), 25);
        assert_eq!(multi.how_many_set(&[0, 2, 3, 99]), 3);
        multi.set(2, 0);

        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(&[0xffu8; 16]);
        let ptr = buf.as_ptr();
        multi.copy_into_vec(&mut buf);
        assert_eq!(buf, [10, 20, 0, 30]);
        let cell = RefCell::new(vec![7u8, 0, 8]);
        let rc = RefCellValueObserver::new("rc", OwnedRef::Ref(&cell));
        assert_eq!((rc.as_slice_if_contiguous(), rc.count_bytes()), (None, 2));
        rc.copy_into_vec(&mut buf);
        assert_eq!((buf.as_slice(), buf.as_ptr()), (&[7u8, 0, 8][..], ptr));
    }
}
