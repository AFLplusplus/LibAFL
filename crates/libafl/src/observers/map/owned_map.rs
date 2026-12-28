//! An observer that owns its map

use alloc::{borrow::Cow, vec::Vec};
use core::{
    fmt::Debug,
    hash::Hash,
    ops::{Deref, DerefMut},
};

use libafl_bolts::HasLen;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Error,
    observers::{Observer, map::MapObserver},
};

/// Exact copy of `StdMapObserver` that owns its map
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct OwnedMapObserver<T> {
    map: Vec<T>,
    initial: T,
    name: Cow<'static, str>,
}

impl<I, S, T> Observer<I, S> for OwnedMapObserver<T>
where
    Self: MapObserver,
{
    #[inline]
    fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
        self.reset_map()
    }
}

impl<T> HasLen for OwnedMapObserver<T> {
    #[inline]
    fn len(&self) -> usize {
        self.map.len()
    }
}

impl_slice_map_observer!(
    impl [T] for OwnedMapObserver<T>
    where T: PartialEq + Copy + Hash + Serialize + DeserializeOwned + Debug
);

impl<T> Deref for OwnedMapObserver<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.map
    }
}

impl<T> DerefMut for OwnedMapObserver<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.map
    }
}

impl<T> OwnedMapObserver<T>
where
    T: Copy + Default,
{
    /// Creates a new [`MapObserver`] with an owned map
    #[must_use]
    pub fn new(name: &'static str, map: Vec<T>) -> Self {
        let initial = if map.is_empty() { T::default() } else { map[0] };
        Self {
            map,
            name: Cow::from(name),
            initial,
        }
    }
}
