//! Map observer with a const size

use alloc::borrow::Cow;
use core::{
    fmt::Debug,
    hash::Hash,
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

use libafl_bolts::{HasLen, ownedref::OwnedMutSizedSlice};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Error,
    observers::{ConstLenMapObserver, Observer, map::MapObserver},
};

/// Use a const size to speedup `Feedback::is_interesting` when the user can
/// know the size of the map at compile time.
#[derive(Serialize, Deserialize, Debug)]
#[expect(clippy::unsafe_derive_deserialize)]
pub struct ConstMapObserver<'a, T, const N: usize> {
    map: OwnedMutSizedSlice<'a, T, N>,
    initial: T,
    name: Cow<'static, str>,
}

impl<I, S, T, const N: usize> Observer<I, S> for ConstMapObserver<'_, T, N>
where
    Self: MapObserver,
{
    #[inline]
    fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
        self.reset_map()
    }
}

impl<T, const N: usize> HasLen for ConstMapObserver<'_, T, N> {
    #[inline]
    fn len(&self) -> usize {
        N
    }
}

impl_slice_map_observer!(
    impl [T, const N: usize] for ConstMapObserver<'_, T, N>
    where T: PartialEq + Copy + Hash + Serialize + DeserializeOwned + Debug + 'static
);

impl<T, const N: usize> ConstLenMapObserver<N> for ConstMapObserver<'_, T, N>
where
    T: PartialEq + Copy + Hash + Serialize + DeserializeOwned + Debug + 'static,
{
    fn map_slice(&self) -> &[Self::Entry; N] {
        &self.map
    }

    fn map_slice_mut(&mut self) -> &mut [Self::Entry; N] {
        &mut self.map
    }
}

impl<T, const N: usize> Deref for ConstMapObserver<'_, T, N> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.map.as_slice()
    }
}

impl<T, const N: usize> DerefMut for ConstMapObserver<'_, T, N> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.map.as_mut_slice()
    }
}

impl<'a, T, const N: usize> ConstMapObserver<'a, T, N>
where
    T: Default,
{
    /// Creates a new [`MapObserver`]
    ///
    /// # Note
    /// Will get a pointer to the map and dereference it at any point in time.
    /// The map must not move in memory!
    #[must_use]
    pub fn new(name: &'static str, map: &'a mut [T; N]) -> Self {
        assert!(map.len() >= N);
        Self {
            map: OwnedMutSizedSlice::from(map),
            name: Cow::from(name),
            initial: T::default(),
        }
    }

    /// Creates a new [`MapObserver`] from a raw pointer
    ///
    /// # Safety
    /// Will dereference the `map_ptr` with up to len elements.
    #[must_use]
    pub unsafe fn from_mut_ptr(name: &'static str, map_ptr: NonNull<[T; N]>) -> Self {
        unsafe {
            ConstMapObserver {
                map: OwnedMutSizedSlice::from_raw_mut(map_ptr),
                name: Cow::from(name),
                initial: T::default(),
            }
        }
    }

    /// Gets the initial value for this map, mutably
    pub fn initial_mut(&mut self) -> &mut T {
        &mut self.initial
    }
}
