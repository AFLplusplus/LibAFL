//! An observer that takes multiple pointers or slices to observe

use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::Debug,
    hash::{Hash, Hasher},
    iter::Flatten,
    slice::{Iter, IterMut},
};

use libafl_bolts::{AsIter, AsIterMut, HasLen, Named, ownedref::OwnedMutSlice};
use meminterval::IntervalTree;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Error,
    observers::{DifferentialObserver, Observer, map::MapObserver},
};

/// The Multi Map Observer merge different maps into one observer
#[derive(Serialize, Deserialize, Debug)]
pub struct MultiMapObserver<'a, T, const DIFFERENTIAL: bool> {
    maps: Vec<OwnedMutSlice<'a, T>>,
    intervals: IntervalTree<usize, usize>,
    len: usize,
    initial: T,
    name: Cow<'static, str>,
    iter_idx: usize,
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
        self.len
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
        let elem = self.intervals.query(idx..=idx).next().unwrap();
        let i = *elem.value;
        let j = idx - elem.interval.start;
        self.maps[i][j]
    }

    #[inline]
    fn set(&mut self, idx: usize, val: Self::Entry) {
        let elem = self.intervals.query(idx..=idx).next().unwrap();
        let i = *elem.value;
        let j = idx - elem.interval.start;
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

impl<'a, T, const DIFFERENTIAL: bool> MultiMapObserver<'a, T, DIFFERENTIAL>
where
    T: Default,
{
    /// Creates a new [`MultiMapObserver`], maybe in differential mode
    #[must_use]
    fn maybe_differential(name: &'static str, maps: Vec<OwnedMutSlice<'a, T>>) -> Self {
        let mut idx = 0;
        let mut intervals = IntervalTree::new();
        for (v, x) in maps.iter().enumerate() {
            let l = x.len();
            intervals.insert(idx..(idx + l), v);
            idx += l;
        }
        Self {
            maps,
            intervals,
            len: idx,
            name: Cow::from(name),
            initial: T::default(),
            iter_idx: 0,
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
        let mut idx = 0;
        let mut v = 0;
        let mut intervals = IntervalTree::new();
        let maps: Vec<_> = maps
            .into_iter()
            .map(|x| {
                let l = x.len();
                intervals.insert(idx..(idx + l), v);
                idx += l;
                v += 1;
                OwnedMutSlice::from(x)
            })
            .collect();
        Self {
            maps,
            intervals,
            len: idx,
            name: Cow::from(name),
            initial: T::default(),
            iter_idx: 0,
        }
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
    use crate::observers::{ConstMapObserver, MapObserver, OwnedMapObserver, RefCellValueObserver};

    #[test]
    fn test_multi_map_to_vec_copy_into_vec_and_contiguous() {
        let empty = MultiMapObserver::<u8, false>::owned("empty", vec![]);
        assert_eq!(empty.as_slice_if_contiguous(), Some(&[][..]));
        assert_eq!(empty.to_vec(), Vec::<u8>::new());
        assert_eq!(empty.count_bytes(), 0);

        let single = MultiMapObserver::owned("single", vec![vec![1u8, 0, 3, 4]]);
        assert_eq!(single.as_slice_if_contiguous(), Some(&[1u8, 0, 3, 4][..]));
        assert_eq!(single.to_vec(), vec![1, 0, 3, 4]);
        assert_eq!(single.count_bytes(), 3);

        let multi = MultiMapObserver::owned("multi", vec![vec![10u8, 20], vec![], vec![0, 30, 40]]);
        assert_eq!(multi.as_slice_if_contiguous(), None);
        assert_eq!(multi.to_vec(), vec![10, 20, 0, 30, 40]);
        assert_eq!(multi.count_bytes(), 4);

        // Reuse an existing larger buffer without reallocating and clear stale trailing elements.
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&[0xffu8; 16]);
        let ptr = buf.as_ptr();
        let cap = buf.capacity();

        multi.copy_into_vec(&mut buf);
        assert_eq!(buf, vec![10, 20, 0, 30, 40]);
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);

        empty.copy_into_vec(&mut buf);
        assert_eq!(buf, [] as [u8; 0]);
        assert_eq!(buf.as_ptr(), ptr);

        single.copy_into_vec(&mut buf);
        assert_eq!(buf, vec![1, 0, 3, 4]);
        assert_eq!(buf.as_ptr(), ptr);
    }

    #[test]
    fn test_refcell_copy_into_vec_and_const_owned_count_bytes() {
        let cell = RefCell::new(vec![7u8, 0, 8, 9]);
        let obs = RefCellValueObserver::new("rc", OwnedRef::Ref(&cell));
        assert_eq!(obs.as_slice_if_contiguous(), None);
        assert_eq!(obs.count_bytes(), 3);

        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(&[1u8; 10]);
        let ptr = buf.as_ptr();
        let cap = buf.capacity();
        obs.copy_into_vec(&mut buf);
        assert_eq!(buf, vec![7, 0, 8, 9]);
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);

        let mut const_data = [0u8; 130];
        const_data[0] = 1;
        const_data[129] = 2;
        let const_obs = ConstMapObserver::new("const", &mut const_data);
        assert_eq!(const_obs.count_bytes(), 2);

        let mut owned_data = vec![0u16; 130];
        owned_data[5] = 42;
        owned_data[128] = 99;
        let owned_obs = OwnedMapObserver::new("owned", owned_data);
        assert_eq!(owned_obs.count_bytes(), 2);
    }
}
