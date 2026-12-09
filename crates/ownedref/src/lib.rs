//! Wrappers that abstracts references (or pointers) and owned data accesses.
//! The serialization is towards owned, allowing to serialize pointers without troubles.
#![doc = include_str!("../README.md")]
/*! */
#![cfg_attr(feature = "document-features", doc = document_features::document_features!())]
#![no_std]
#![cfg_attr(not(test), warn(
    missing_debug_implementations,
    missing_docs,
    //trivial_casts,
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    unused_qualifications,
    //unused_results
))]
#![cfg_attr(test, deny(
    missing_debug_implementations,
    missing_docs,
    //trivial_casts,
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    unused_qualifications,
    unused_must_use,
    //unused_results
))]
#![cfg_attr(
    test,
    deny(
        bad_style,
        dead_code,
        improper_ctypes,
        non_shorthand_field_patterns,
        overflowing_literals,
        path_statements,
        patterns_in_fns_without_body,
        unconditional_recursion,
        unused,
        unused_allocation,
        unused_comparisons,
        unused_parens,
        while_true
    )
)]

#[doc(hidden)]
pub extern crate alloc;

pub mod subrange;

use alloc::{boxed::Box, vec::Vec};
use core::{
    clone::Clone,
    fmt::{self, Debug},
    marker::PhantomData,
    ops::{Deref, DerefMut, RangeBounds},
    ptr::NonNull,
    slice,
    slice::{Iter, IterMut, SliceIndex},
};

use libafl_core::{IntoOwned, ToSizedSlice, ToSizedSliceMut, ToSlice, ToSliceMut, Truncate};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Constant size array visitor for serde deserialization.
/// Mostly taken from <https://github.com/serde-rs/serde/issues/1937#issuecomment-812137971>
mod arrays {
    use alloc::{boxed::Box, fmt, vec::Vec};
    use core::{convert::TryInto, marker::PhantomData};

    use serde::{
        Deserialize, Deserializer,
        de::{SeqAccess, Visitor},
    };

    struct ArrayVisitor<T, const N: usize>(PhantomData<T>);

    impl<'de, T, const N: usize> Visitor<'de> for ArrayVisitor<T, N>
    where
        T: Deserialize<'de>,
    {
        type Value = Box<[T; N]>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            write!(formatter, "an array of length {N}")
        }

        #[inline]
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            // can be optimized using MaybeUninit
            let mut data = Vec::with_capacity(N);
            for _ in 0..N {
                match (seq.next_element())? {
                    Some(val) => data.push(val),
                    None => return Err(serde::de::Error::invalid_length(N, &self)),
                }
            }
            match data.try_into() {
                Ok(arr) => Ok(arr),
                Err(_) => unreachable!(),
            }
        }
    }
    pub fn deserialize<'de, D, T, const N: usize>(deserializer: D) -> Result<Box<[T; N]>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        deserializer.deserialize_tuple(N, ArrayVisitor::<T, N>(PhantomData))
    }
}

/// Opaque shared raw-reference wrapper bound to lifetime `'a`.
///
/// Construct via [`OwnedRef::from_ptr`]; the inner pointer field is private so safe code cannot
/// forge, retarget, or extend its lifetime.
///
/// ```compile_fail
/// # use ownedref::OwnedRef;
/// fn extend<'a>(orig: OwnedRef<'a, u32>) -> OwnedRef<'static, u32> {
///     match orig {
///         OwnedRef::RefRaw(r) => OwnedRef::RefRaw(r),
///         _ => panic!(),
///     }
/// }
/// ```
pub struct RawRef<'a, T: ?Sized> {
    ptr: NonNull<T>,
    _marker: PhantomData<&'a T>,
}

impl<T: ?Sized> Copy for RawRef<'_, T> {}

impl<T: ?Sized> Clone for RawRef<'_, T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: ?Sized> RawRef<'_, T> {
    /// Returns the underlying raw pointer.
    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr().cast_const()
    }
}

impl<T: ?Sized> Debug for RawRef<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RawRef").field(&self.ptr).finish()
    }
}

/// Opaque mutable raw-reference wrapper bound to lifetime `'a`.
///
/// Construct via [`OwnedRefMut::from_mut_ptr`]; neither `Clone` nor `Copy`, and its inner pointer
/// field is private so safe code cannot duplicate, retarget, or extend its lifetime.
///
/// ```compile_fail
/// # use ownedref::OwnedRefMut;
/// fn extend<'a>(orig: OwnedRefMut<'a, u32>) -> OwnedRefMut<'static, u32> {
///     match orig {
///         OwnedRefMut::RefRaw(r) => OwnedRefMut::RefRaw(r),
///         _ => panic!(),
///     }
/// }
/// ```
pub struct RawRefMut<'a, T: ?Sized> {
    ptr: NonNull<T>,
    _marker: PhantomData<&'a mut T>,
}

impl<T: ?Sized> RawRefMut<'_, T> {
    /// Returns the underlying raw const pointer.
    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr().cast_const()
    }

    /// Returns the underlying raw mutable pointer.
    #[inline]
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut T {
        self.ptr.as_ptr()
    }
}

impl<T: ?Sized> Debug for RawRefMut<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RawRefMut").field(&self.ptr).finish()
    }
}

/// Opaque shared raw-pointer wrapper with a private pointer field.
///
/// Construct via [`OwnedPtr::from_raw`].
///
/// ```compile_fail
/// # use ownedref::{OwnedPtr, RawPtr};
/// let x = 1u32;
/// let _p = OwnedPtr::Ptr(RawPtr(&raw const x));
/// ```
pub struct RawPtr<T: ?Sized>(*const T);

impl<T: ?Sized> Copy for RawPtr<T> {}

impl<T: ?Sized> Clone for RawPtr<T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: ?Sized> RawPtr<T> {
    /// Returns the underlying raw pointer.
    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const T {
        self.0
    }
}

impl<T: ?Sized> Debug for RawPtr<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RawPtr").field(&self.0).finish()
    }
}

/// Opaque mutable raw-pointer wrapper with a private pointer field.
///
/// Construct via [`OwnedMutPtr::from_raw_mut`]; neither `Clone` nor `Copy` so safe code cannot
/// forge or alias mutable pointers.
///
/// ```compile_fail
/// # use ownedref::{OwnedMutPtr, RawMutPtr};
/// let mut x = 1u32;
/// let _p = OwnedMutPtr::Ptr(RawMutPtr(&raw mut x));
/// ```
///
/// ```compile_fail
/// # use ownedref::OwnedMutPtr;
/// fn dup(orig: OwnedMutPtr<u32>) -> (OwnedMutPtr<u32>, OwnedMutPtr<u32>) {
///     match orig {
///         OwnedMutPtr::Ptr(r) => (OwnedMutPtr::Ptr(r.clone()), OwnedMutPtr::Ptr(r)),
///         _ => panic!(),
///     }
/// }
/// ```
pub struct RawMutPtr<T: ?Sized>(*mut T);

impl<T: ?Sized> RawMutPtr<T> {
    /// Returns the underlying raw const pointer.
    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const T {
        self.0.cast_const()
    }

    /// Returns the underlying raw mutable pointer.
    #[inline]
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut T {
        self.0
    }
}

impl<T: ?Sized> Debug for RawMutPtr<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RawMutPtr").field(&self.0).finish()
    }
}

/// Wrap a reference and convert to a [`Box`] on serialize
#[derive(Debug)]
pub enum OwnedRef<'a, T>
where
    T: 'a + ?Sized,
{
    /// A pointer to a type
    RefRaw(RawRef<'a, T>),
    /// A ref to a type
    Ref(&'a T),
    /// An owned [`Box`] of a type
    Owned(Box<T>),
}

/// Special case, &\[u8] is a fat pointer containing the size implicitly.
impl Clone for OwnedRef<'_, [u8]> {
    fn clone(&self) -> Self {
        match self {
            Self::RefRaw(_) => panic!("Cannot clone"),
            Self::Ref(slice) => Self::Ref(slice),
            Self::Owned(elt) => Self::Owned(elt.clone()),
        }
    }
}

impl<'a, T> Clone for OwnedRef<'a, T>
where
    T: 'a + Sized + Clone,
{
    fn clone(&self) -> Self {
        match self {
            Self::RefRaw(raw) => Self::RefRaw(RawRef {
                ptr: raw.ptr,
                _marker: PhantomData,
            }),
            Self::Ref(slice) => Self::Ref(slice),
            Self::Owned(elt) => Self::Owned(elt.clone()),
        }
    }
}

impl<'a, T> OwnedRef<'a, T>
where
    T: 'a + ?Sized,
{
    /// Returns a new [`OwnedRef`], wrapping a pointer of type `T`.
    ///
    /// # Safety
    /// The pointer needs to point to a valid object of type `T`.
    /// Any use of this [`OwnedRef`] will dereference the pointer accordingly.
    pub unsafe fn from_ptr(ptr: *const T) -> Self {
        let ptr = NonNull::new(ptr.cast_mut()).expect("Null pointer passed to OwnedRef::from_ptr!");
        Self::RefRaw(RawRef {
            ptr,
            _marker: PhantomData,
        })
    }

    /// Returns true if the inner ref is a raw pointer, false otherwise.
    #[must_use]
    pub fn is_raw(&self) -> bool {
        matches!(self, OwnedRef::RefRaw(_))
    }

    /// Return the inner value, if owned by the given object
    #[must_use]
    pub fn into_owned(self) -> Option<Box<T>> {
        match self {
            Self::Owned(val) => Some(val),
            _ => None,
        }
    }
}

impl<T> OwnedRef<'_, T>
where
    T: Sized + 'static,
{
    /// Returns a new [`OwnedRef`], owning the given value.
    pub fn owned(val: T) -> Self {
        Self::Owned(Box::new(val))
    }
}

impl<'a, T> Serialize for OwnedRef<'a, T>
where
    T: 'a + ?Sized + Serialize,
{
    fn serialize<S>(&self, se: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            // # Safety
            // `RawRef` is only constructed via `OwnedRef::from_ptr`, which asserts non-null and
            // requires `r.ptr` to point to a valid, aligned `T` for `'a`.
            OwnedRef::RefRaw(r) => unsafe { r.ptr.as_ref() }.serialize(se),
            OwnedRef::Ref(r) => r.serialize(se),
            OwnedRef::Owned(b) => b.serialize(se),
        }
    }
}

impl<'de, 'a, T> Deserialize<'de> for OwnedRef<'a, T>
where
    T: 'a + ?Sized,
    Box<T>: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Deserialize::deserialize(deserializer).map(OwnedRef::Owned)
    }
}

impl AsRef<[u8]> for OwnedRef<'_, [u8]> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        match self {
            // # Safety
            // `RawRef` is only constructed via `OwnedRef::from_ptr`, which asserts non-null and
            // requires `r.ptr` to point to a valid `[u8]` slice for `'a`.
            OwnedRef::RefRaw(r) => unsafe { r.ptr.as_ref() },
            OwnedRef::Ref(r) => r,
            OwnedRef::Owned(v) => v.as_ref(),
        }
    }
}

impl<T> AsRef<T> for OwnedRef<'_, T>
where
    T: Sized,
{
    #[inline]
    fn as_ref(&self) -> &T {
        match self {
            // # Safety
            // `RawRef` is only constructed via `OwnedRef::from_ptr`, which asserts non-null and
            // requires `r.ptr` to point to a valid, aligned `T` for `'a`.
            OwnedRef::RefRaw(r) => unsafe { r.ptr.as_ref() },
            OwnedRef::Ref(r) => r,
            OwnedRef::Owned(v) => v.as_ref(),
        }
    }
}

impl<T> IntoOwned for OwnedRef<'_, T>
where
    T: Sized + Clone,
{
    fn is_owned(&self) -> bool {
        match self {
            OwnedRef::RefRaw(_) | OwnedRef::Ref(_) => false,
            OwnedRef::Owned(_) => true,
        }
    }

    fn into_owned(self) -> Self {
        match self {
            OwnedRef::RefRaw(r) => {
                // # Safety
                // `RawRef` is only constructed via `OwnedRef::from_ptr`, which asserts non-null
                // and requires `r.ptr` to point to a valid, aligned `T` for `'a`.
                OwnedRef::Owned(Box::new(unsafe { r.ptr.as_ref().clone() }))
            }
            OwnedRef::Ref(r) => OwnedRef::Owned(Box::new(r.clone())),
            OwnedRef::Owned(v) => OwnedRef::Owned(v),
        }
    }
}

/// Wrap a mutable reference and convert to a Box on serialize
#[derive(Debug)]
pub enum OwnedRefMut<'a, T>
where
    T: 'a + ?Sized,
{
    /// A mutable pointer to a type
    RefRaw(RawRefMut<'a, T>),
    /// A mutable ref to a type
    Ref(&'a mut T),
    /// An owned [`Box`] of a type
    Owned(Box<T>),
}

impl<'a, T> OwnedRefMut<'a, T>
where
    T: 'a + ?Sized,
{
    /// Returns a new [`OwnedRefMut`], wrapping a mutable pointer.
    ///
    /// # Panics
    /// Panics if the given pointer is `null`
    ///
    /// # Safety
    /// The pointer needs to point to a valid object of type `T`.
    /// Any use of this [`OwnedRefMut`] will dereference the pointer accordingly.
    pub unsafe fn from_mut_ptr(ptr: *mut T) -> Self {
        let ptr = NonNull::new(ptr)
            .expect("Null pointer passed to OwnedRefMut::from_mut_ptr constructor!");
        Self::RefRaw(RawRefMut {
            ptr,
            _marker: PhantomData,
        })
    }
}

impl<T> OwnedRefMut<'_, T>
where
    T: Sized + 'static,
{
    /// Returns a new [`OwnedRefMut`], owning the given value.
    pub fn owned(val: T) -> Self {
        Self::Owned(Box::new(val))
    }
}

impl<'a, T: 'a + ?Sized + Serialize> Serialize for OwnedRefMut<'a, T> {
    fn serialize<S>(&self, se: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            OwnedRefMut::Ref(r) => r.serialize(se),
            // # Safety
            // `RawRefMut` is only constructed via `OwnedRefMut::from_mut_ptr`, which asserts
            // non-null and requires `r.ptr` to point to a valid, aligned `T` for `'a`.
            OwnedRefMut::RefRaw(r) => unsafe { r.ptr.as_ref().serialize(se) },
            OwnedRefMut::Owned(b) => b.serialize(se),
        }
    }
}

impl<'de, 'a, T: 'a + ?Sized> Deserialize<'de> for OwnedRefMut<'a, T>
where
    Box<T>: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Deserialize::deserialize(deserializer).map(OwnedRefMut::Owned)
    }
}

impl<T: ?Sized> AsRef<T> for OwnedRefMut<'_, T> {
    #[inline]
    fn as_ref(&self) -> &T {
        match self {
            // # Safety
            // `RawRefMut` is only constructed via `OwnedRefMut::from_mut_ptr`, which asserts
            // non-null and requires `r.ptr` to point to a valid, aligned `T` for `'a`.
            OwnedRefMut::RefRaw(r) => unsafe { r.ptr.as_ref() },
            OwnedRefMut::Ref(r) => r,
            OwnedRefMut::Owned(v) => v.as_ref(),
        }
    }
}

impl<T: ?Sized> AsMut<T> for OwnedRefMut<'_, T> {
    #[inline]
    fn as_mut(&mut self) -> &mut T {
        match self {
            // # Safety
            // `RawRefMut` is non-`Clone` and constructed only via `OwnedRefMut::from_mut_ptr`, so
            // `&mut self` guarantees exclusive access to a valid, non-null, aligned `T` for `'a`.
            OwnedRefMut::RefRaw(r) => unsafe { r.ptr.as_mut() },
            OwnedRefMut::Ref(r) => r,
            OwnedRefMut::Owned(v) => v.as_mut(),
        }
    }
}

impl<T> IntoOwned for OwnedRefMut<'_, T>
where
    T: Sized + Clone,
{
    fn is_owned(&self) -> bool {
        match self {
            OwnedRefMut::RefRaw(_) | OwnedRefMut::Ref(_) => false,
            OwnedRefMut::Owned(_) => true,
        }
    }

    fn into_owned(self) -> Self {
        match self {
            // # Safety
            // `RawRefMut` is only constructed via `OwnedRefMut::from_mut_ptr`, which asserts
            // non-null and requires `r.ptr` to point to a valid, aligned `T` for `'a`.
            OwnedRefMut::RefRaw(r) => unsafe {
                OwnedRefMut::Owned(Box::new(r.ptr.as_ref().clone()))
            },
            OwnedRefMut::Ref(r) => OwnedRefMut::Owned(Box::new(r.clone())),
            OwnedRefMut::Owned(v) => OwnedRefMut::Owned(v),
        }
    }
}

/// Wrap a slice and convert to a Vec on serialize
#[derive(Debug, Clone)]
enum OwnedSliceInner<'a, T: 'a + Sized> {
    /// A ref to a raw slice and length
    RefRaw(*const T, usize),
    /// A ref to a slice
    Ref(&'a [T]),
    /// A ref to an owned [`Vec`]
    Owned(Vec<T>),
}

impl<'a, T: 'a + Sized + Serialize> Serialize for OwnedSliceInner<'a, T> {
    fn serialize<S>(&self, se: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            // # Safety
            // `RefRaw` is only constructed from a non-null pointer and valid length via
            // `from_raw_parts` (or `From<OwnedMutSlice>`), and `truncate` never grows `len`.
            OwnedSliceInner::RefRaw(rr, len) => unsafe {
                slice::from_raw_parts(*rr, *len).serialize(se)
            },
            OwnedSliceInner::Ref(r) => r.serialize(se),
            OwnedSliceInner::Owned(b) => b.serialize(se),
        }
    }
}

impl<'de, 'a, T: 'a + Sized> Deserialize<'de> for OwnedSliceInner<'a, T>
where
    Vec<T>: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Deserialize::deserialize(deserializer).map(OwnedSliceInner::Owned)
    }
}

/// Wrap a slice and convert to a Vec on serialize.
/// We use a hidden inner enum so the public API can be safe,
/// unless the user uses the unsafe [`OwnedSlice::from_raw_parts`]
#[expect(clippy::unsafe_derive_deserialize)]
#[derive(Debug, Serialize, Deserialize)]
pub struct OwnedSlice<'a, T: 'a + Sized> {
    inner: OwnedSliceInner<'a, T>,
}

impl<'a, T: 'a + Clone> Clone for OwnedSlice<'a, T> {
    fn clone(&self) -> Self {
        Self {
            inner: OwnedSliceInner::Owned(self.to_vec()),
        }
    }
}

impl<'a, T> OwnedSlice<'a, T> {
    /// Create a new [`OwnedSlice`] from a raw pointer and length
    ///
    /// # Safety
    ///
    /// The pointer must be valid and point to a map of the size `size_of<T>() * len`
    /// The contents will be dereferenced in subsequent operations.
    #[must_use]
    pub unsafe fn from_raw_parts(ptr: *const T, len: usize) -> Self {
        let inner = if ptr.is_null() || len == 0 {
            OwnedSliceInner::Ref(&[])
        } else {
            OwnedSliceInner::RefRaw(ptr, len)
        };
        Self { inner }
    }

    /// Truncate the inner slice or vec returning the old size on success or `None` on failure
    pub fn truncate(&mut self, new_len: usize) -> Option<usize> {
        match &mut self.inner {
            OwnedSliceInner::RefRaw(_rr, len) => {
                let tmp = *len;
                if new_len <= tmp {
                    *len = new_len;
                    Some(tmp)
                } else {
                    None
                }
            }
            OwnedSliceInner::Ref(r) => {
                let tmp = r.len();
                if new_len <= tmp {
                    r.truncate(new_len);
                    Some(tmp)
                } else {
                    None
                }
            }
            OwnedSliceInner::Owned(v) => {
                let tmp = v.len();
                if new_len <= tmp {
                    v.truncate(new_len);
                    Some(tmp)
                } else {
                    None
                }
            }
        }
    }

    /// Returns an iterator over the slice.
    pub fn iter(&self) -> Iter<'_, T> {
        <&Self as IntoIterator>::into_iter(self)
    }

    /// Returns a subslice of the slice.
    #[must_use]
    pub fn slice<R: RangeBounds<usize> + SliceIndex<[T], Output = [T]>>(
        &'a self,
        range: R,
    ) -> OwnedSlice<'a, T> {
        OwnedSlice {
            inner: OwnedSliceInner::Ref(&self[range]),
        }
    }
}

impl<'it, T> IntoIterator for &'it OwnedSlice<'_, T> {
    type Item = <Iter<'it, T> as Iterator>::Item;
    type IntoIter = Iter<'it, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.to_slice().iter()
    }
}

/// Create a new [`OwnedSlice`] from a vector
impl<T> From<Vec<T>> for OwnedSlice<'_, T> {
    fn from(vec: Vec<T>) -> Self {
        Self {
            inner: OwnedSliceInner::Owned(vec),
        }
    }
}

/// Create a new [`OwnedSlice`] from a vector reference
impl<'a, T> From<&'a Vec<T>> for OwnedSlice<'a, T> {
    fn from(vec: &'a Vec<T>) -> Self {
        Self {
            inner: OwnedSliceInner::Ref(vec),
        }
    }
}

/// Create a new [`OwnedSlice`] from a reference to a slice
impl<'a, T> From<&'a [T]> for OwnedSlice<'a, T> {
    fn from(r: &'a [T]) -> Self {
        Self {
            inner: OwnedSliceInner::Ref(r),
        }
    }
}

/// Create a new [`OwnedSlice`] from a [`OwnedMutSlice`]
impl<'a, T> From<OwnedMutSlice<'a, T>> for OwnedSlice<'a, T> {
    fn from(mut_slice: OwnedMutSlice<'a, T>) -> Self {
        Self {
            inner: match mut_slice.inner {
                OwnedMutSliceInner::RefRaw(ptr, len) => {
                    OwnedSliceInner::RefRaw(ptr.cast_const(), len)
                }
                OwnedMutSliceInner::Ref(r) => OwnedSliceInner::Ref(r as _),
                OwnedMutSliceInner::Owned(v) => OwnedSliceInner::Owned(v),
            },
        }
    }
}

impl<T: Sized> Deref for OwnedSlice<'_, T> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match &self.inner {
            OwnedSliceInner::Ref(r) => r,
            // # Safety
            // `RefRaw` holds a non-null, aligned pointer valid for `*len` initialized elements of
            // `T` for `'a`, upheld by `from_raw_parts` and `From<OwnedMutSlice>`.
            OwnedSliceInner::RefRaw(rr, len) => unsafe { slice::from_raw_parts(*rr, *len) },
            OwnedSliceInner::Owned(v) => v.as_slice(),
        }
    }
}

impl<T> IntoOwned for OwnedSlice<'_, T>
where
    T: Sized + Clone,
{
    fn is_owned(&self) -> bool {
        match self.inner {
            OwnedSliceInner::RefRaw(..) | OwnedSliceInner::Ref(_) => false,
            OwnedSliceInner::Owned(_) => true,
        }
    }

    fn into_owned(self) -> Self {
        match self.inner {
            OwnedSliceInner::RefRaw(rr, len) => Self {
                // # Safety
                // `RefRaw` holds a non-null, aligned pointer valid for `len` initialized elements
                // of `T` for `'a`, upheld by `from_raw_parts` and `From<OwnedMutSlice>`.
                inner: OwnedSliceInner::Owned(unsafe { slice::from_raw_parts(rr, len).to_vec() }),
            },
            OwnedSliceInner::Ref(r) => Self {
                inner: OwnedSliceInner::Owned(r.to_vec()),
            },
            OwnedSliceInner::Owned(v) => Self {
                inner: OwnedSliceInner::Owned(v),
            },
        }
    }
}

/// Create a vector from an [`OwnedMutSlice`], or return the owned vec.
impl<'a, T> From<OwnedSlice<'a, T>> for Vec<T>
where
    T: Clone,
{
    fn from(slice: OwnedSlice<'a, T>) -> Self {
        let slice = slice.into_owned();
        match slice.inner {
            OwnedSliceInner::Owned(vec) => vec,
            _ => panic!("Could not own slice!"),
        }
    }
}

/// Wrap a mutable slice and convert to a Vec on serialize.
/// We use a hidden inner enum so the public API can be safe,
/// unless the user uses the unsafe [`OwnedMutSlice::from_raw_parts_mut`]
#[derive(Debug)]
enum OwnedMutSliceInner<'a, T: 'a + Sized> {
    /// A raw ptr to a memory location and a length
    RefRaw(*mut T, usize),
    /// A ptr to a mutable slice of the type
    Ref(&'a mut [T]),
    /// An owned [`Vec`] of the type
    Owned(Vec<T>),
}

impl<'a, T: 'a + Sized + Serialize> Serialize for OwnedMutSliceInner<'a, T> {
    fn serialize<S>(&self, se: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            OwnedMutSliceInner::RefRaw(rr, len) => {
                // # Safety
                // `RefRaw` is only created by `OwnedMutSlice::from_raw_parts_mut` with a non-null,
                // aligned pointer valid for `*len` elements of `T` (and `truncate` only shrinks).
                unsafe { slice::from_raw_parts(*rr, *len) }.serialize(se)
            }
            OwnedMutSliceInner::Ref(r) => r.serialize(se),
            OwnedMutSliceInner::Owned(b) => b.serialize(se),
        }
    }
}

impl<'de, 'a, T: 'a + Sized> Deserialize<'de> for OwnedMutSliceInner<'a, T>
where
    Vec<T>: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Deserialize::deserialize(deserializer).map(OwnedMutSliceInner::Owned)
    }
}

/// Wrap a mutable slice and convert to a Vec on serialize
#[expect(clippy::unsafe_derive_deserialize)]
#[derive(Debug, Serialize, Deserialize)]
pub struct OwnedMutSlice<'a, T: 'a + Sized> {
    inner: OwnedMutSliceInner<'a, T>,
}

impl<'it, T> IntoIterator for &'it mut OwnedMutSlice<'_, T> {
    type Item = <IterMut<'it, T> as Iterator>::Item;
    type IntoIter = IterMut<'it, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.to_slice_mut().iter_mut()
    }
}

impl<'it, T> IntoIterator for &'it OwnedMutSlice<'_, T> {
    type Item = <Iter<'it, T> as Iterator>::Item;
    type IntoIter = Iter<'it, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.to_slice().iter()
    }
}

impl<'a, T: 'a + Sized> OwnedMutSlice<'a, T> {
    /// Create a new [`OwnedMutSlice`] from a raw pointer and length
    ///
    /// # Safety
    ///
    /// The pointer must be valid and point to a map of the size `size_of<T>() * len`
    /// The contents will be dereferenced in subsequent operations.
    #[must_use]
    pub unsafe fn from_raw_parts_mut(ptr: *mut T, len: usize) -> OwnedMutSlice<'a, T> {
        let inner = if ptr.is_null() || len == 0 {
            OwnedMutSliceInner::Ref(&mut [])
        } else {
            OwnedMutSliceInner::RefRaw(ptr, len)
        };
        Self { inner }
    }

    /// Truncate the inner slice or vec returning the old size on success or `None` on failure
    pub fn truncate(&mut self, new_len: usize) -> Option<usize> {
        match &mut self.inner {
            OwnedMutSliceInner::RefRaw(_rr, len) => {
                let tmp = *len;
                if new_len <= tmp {
                    *len = new_len;
                    Some(tmp)
                } else {
                    None
                }
            }
            OwnedMutSliceInner::Ref(r) => {
                let tmp = r.len();
                if new_len <= tmp {
                    r.truncate(new_len);
                    Some(tmp)
                } else {
                    None
                }
            }
            OwnedMutSliceInner::Owned(v) => {
                let tmp = v.len();
                if new_len <= tmp {
                    v.truncate(new_len);
                    Some(tmp)
                } else {
                    None
                }
            }
        }
    }

    /// Returns an iterator over the slice.
    pub fn iter(&self) -> Iter<'_, T> {
        <&Self as IntoIterator>::into_iter(self)
    }

    /// Returns a mutable iterator over the slice.
    pub fn iter_mut(&mut self) -> IterMut<'_, T> {
        <&mut Self as IntoIterator>::into_iter(self)
    }
}

impl<T: Sized> Deref for OwnedMutSlice<'_, T> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match &self.inner {
            // # Safety
            // `RefRaw` is only created by `from_raw_parts_mut` with a non-null, aligned pointer
            // valid for `*len` initialized elements of `T` for `'a`.
            OwnedMutSliceInner::RefRaw(rr, len) => unsafe { slice::from_raw_parts(*rr, *len) },
            OwnedMutSliceInner::Ref(r) => r,
            OwnedMutSliceInner::Owned(v) => v.as_slice(),
        }
    }
}

impl<T: Sized> DerefMut for OwnedMutSlice<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        match &mut self.inner {
            // # Safety
            // `RefRaw` is non-`Clone` and created only by `from_raw_parts_mut`, so `&mut self`
            // guarantees exclusive access to `*len` valid, aligned elements of `T` at `*rr`.
            OwnedMutSliceInner::RefRaw(rr, len) => unsafe { slice::from_raw_parts_mut(*rr, *len) },
            OwnedMutSliceInner::Ref(r) => r,
            OwnedMutSliceInner::Owned(v) => v.as_mut_slice(),
        }
    }
}

impl<T> IntoOwned for OwnedMutSlice<'_, T>
where
    T: Sized + Clone,
{
    fn is_owned(&self) -> bool {
        match self.inner {
            OwnedMutSliceInner::RefRaw(..) | OwnedMutSliceInner::Ref(_) => false,
            OwnedMutSliceInner::Owned(_) => true,
        }
    }

    fn into_owned(self) -> Self {
        let vec = match self.inner {
            // # Safety
            // `RefRaw` is only created by `from_raw_parts_mut` with a non-null, aligned pointer
            // valid for `len` initialized elements of `T` for `'a`.
            OwnedMutSliceInner::RefRaw(rr, len) => unsafe {
                slice::from_raw_parts(rr, len).to_vec()
            },
            OwnedMutSliceInner::Ref(r) => r.to_vec(),
            OwnedMutSliceInner::Owned(v) => v,
        };
        Self {
            inner: OwnedMutSliceInner::Owned(vec),
        }
    }
}

impl<'a, T: 'a + Clone> Clone for OwnedMutSlice<'a, T> {
    fn clone(&self) -> Self {
        Self {
            inner: OwnedMutSliceInner::Owned(self.to_vec()),
        }
    }
}

/// Create a new [`OwnedMutSlice`] from a vector
impl<T> From<Vec<T>> for OwnedMutSlice<'_, T> {
    fn from(vec: Vec<T>) -> Self {
        Self {
            inner: OwnedMutSliceInner::Owned(vec),
        }
    }
}

/// Create a vector from an [`OwnedMutSlice`], or return the owned vec.
impl<'a, T> From<OwnedMutSlice<'a, T>> for Vec<T>
where
    T: Clone,
{
    fn from(slice: OwnedMutSlice<'a, T>) -> Self {
        let slice = slice.into_owned();
        match slice.inner {
            OwnedMutSliceInner::Owned(vec) => vec,
            _ => panic!("Could not own slice!"),
        }
    }
}

/// Create a new [`OwnedMutSlice`] from a vector reference
impl<'a, T> From<&'a mut Vec<T>> for OwnedMutSlice<'a, T> {
    fn from(vec: &'a mut Vec<T>) -> Self {
        Self {
            inner: OwnedMutSliceInner::Ref(vec),
        }
    }
}

/// Create a new [`OwnedMutSlice`] from a reference to ref to a slice
impl<'a, T> From<&'a mut [T]> for OwnedMutSlice<'a, T> {
    fn from(r: &'a mut [T]) -> Self {
        Self {
            inner: OwnedMutSliceInner::Ref(r),
        }
    }
}

/// Create a new [`OwnedMutSlice`] from a reference to ref to a slice
#[expect(clippy::mut_mut)] // This makes use in some iterators easier
impl<'a, T> From<&'a mut &'a mut [T]> for OwnedMutSlice<'a, T> {
    fn from(r: &'a mut &'a mut [T]) -> Self {
        Self {
            inner: OwnedMutSliceInner::Ref(r),
        }
    }
}

/// Wrap a mutable slice and convert to a Box on serialize.
///
/// We use a hidden inner enum so the public API can be safe,
/// unless the user uses the unsafe [`OwnedMutSizedSlice::from_raw_mut`].
/// The variable length version is [`OwnedMutSlice`].
#[derive(Debug)]
enum OwnedMutSizedSliceInner<'a, T: 'a + Sized, const N: usize> {
    /// A raw ptr to a memory location of length N
    RefRaw(*mut [T; N]),
    /// A ptr to a mutable slice of the type
    Ref(&'a mut [T; N]),
    /// An owned [`Box`] of the type
    Owned(Box<[T; N]>),
}

impl<'a, T: 'a + Sized + Serialize, const N: usize> Serialize
    for OwnedMutSizedSliceInner<'a, T, N>
{
    fn serialize<S>(&self, se: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            // # Safety
            // `RefRaw` is only created by `OwnedMutSizedSlice::from_raw_mut` from a `NonNull`
            // pointer that the caller guarantees is aligned and valid for `[T; N]` over `'a`.
            OwnedMutSizedSliceInner::RefRaw(rr) => unsafe { &**rr }.serialize(se),
            OwnedMutSizedSliceInner::Ref(r) => (*r).serialize(se),
            OwnedMutSizedSliceInner::Owned(b) => (*b).serialize(se),
        }
    }
}

impl<'de, 'a, T: 'a + Sized, const N: usize> Deserialize<'de> for OwnedMutSizedSliceInner<'a, T, N>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        arrays::deserialize(deserializer).map(OwnedMutSizedSliceInner::Owned)
    }
}

/// Wrap a mutable slice of constant size N and convert to a Box on serialize
#[expect(clippy::unsafe_derive_deserialize)]
#[derive(Debug, Serialize, Deserialize)]
pub struct OwnedMutSizedSlice<'a, T: 'a + Sized, const N: usize> {
    inner: OwnedMutSizedSliceInner<'a, T, N>,
}

impl<'it, T, const N: usize> IntoIterator for &'it mut OwnedMutSizedSlice<'_, T, N> {
    type Item = <IterMut<'it, T> as Iterator>::Item;
    type IntoIter = IterMut<'it, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.to_sized_slice_mut().iter_mut()
    }
}

impl<'it, T, const N: usize> IntoIterator for &'it OwnedMutSizedSlice<'_, T, N> {
    type Item = <Iter<'it, T> as Iterator>::Item;
    type IntoIter = Iter<'it, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.to_sized_slice().iter()
    }
}

impl<'a, T: 'a + Sized, const N: usize> OwnedMutSizedSlice<'a, T, N> {
    /// Create a new [`OwnedMutSizedSlice`] from a raw pointer
    ///
    /// # Safety
    ///
    /// The pointer must be valid and point to a map of the size `size_of<T>() * N`
    /// The content will be dereferenced in subsequent operations.
    #[must_use]
    pub unsafe fn from_raw_mut(ptr: NonNull<[T; N]>) -> OwnedMutSizedSlice<'a, T, N> {
        Self {
            inner: OwnedMutSizedSliceInner::RefRaw(ptr.as_ptr()),
        }
    }

    /// Returns an iterator over the slice.
    pub fn iter(&self) -> Iter<'_, T> {
        <&Self as IntoIterator>::into_iter(self)
    }

    /// Returns a mutable iterator over the slice.
    pub fn iter_mut(&mut self) -> IterMut<'_, T> {
        <&mut Self as IntoIterator>::into_iter(self)
    }
}

impl<T: Sized, const N: usize> Deref for OwnedMutSizedSlice<'_, T, N> {
    type Target = [T; N];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match &self.inner {
            // # Safety
            // `RefRaw` is only created by `from_raw_mut` from a `NonNull<[T; N]>` that the caller
            // guarantees is aligned and points to a valid `[T; N]` for `'a`.
            OwnedMutSizedSliceInner::RefRaw(rr) => unsafe { &**rr },
            OwnedMutSizedSliceInner::Ref(r) => r,
            OwnedMutSizedSliceInner::Owned(v) => v,
        }
    }
}

impl<T: Sized, const N: usize> DerefMut for OwnedMutSizedSlice<'_, T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T; N] {
        match &mut self.inner {
            // # Safety
            // `RefRaw` is non-`Clone` and created only by `from_raw_mut` from a `NonNull<[T; N]>`,
            // so `&mut self` guarantees exclusive access to a valid, aligned `[T; N]` for `'a`.
            OwnedMutSizedSliceInner::RefRaw(rr) => unsafe { &mut **rr },
            OwnedMutSizedSliceInner::Ref(r) => r,
            OwnedMutSizedSliceInner::Owned(v) => v,
        }
    }
}

impl<T, const N: usize> IntoOwned for OwnedMutSizedSlice<'_, T, N>
where
    T: Sized + Clone,
{
    fn is_owned(&self) -> bool {
        match self.inner {
            OwnedMutSizedSliceInner::RefRaw(_) | OwnedMutSizedSliceInner::Ref(_) => false,
            OwnedMutSizedSliceInner::Owned(_) => true,
        }
    }

    fn into_owned(self) -> Self {
        let slice: Box<[T; N]> = match self.inner {
            // # Safety
            // `RefRaw` is only created by `from_raw_mut` from a `NonNull<[T; N]>` that the caller
            // guarantees is aligned and points to a valid `[T; N]` for `'a`.
            OwnedMutSizedSliceInner::RefRaw(rr) => unsafe { Box::from((*rr).clone()) },
            OwnedMutSizedSliceInner::Ref(r) => Box::from(r.clone()),
            OwnedMutSizedSliceInner::Owned(v) => v,
        };
        Self {
            inner: OwnedMutSizedSliceInner::Owned(slice),
        }
    }
}

impl<'a, T: 'a + Clone, const N: usize> Clone for OwnedMutSizedSlice<'a, T, N> {
    fn clone(&self) -> Self {
        let slice: Box<[T; N]> = match &self.inner {
            // # Safety
            // `RefRaw` is only created by `from_raw_mut` from a `NonNull<[T; N]>` that the caller
            // guarantees is aligned and points to a valid `[T; N]` for `'a`.
            OwnedMutSizedSliceInner::RefRaw(rr) => unsafe { Box::from((**rr).clone()) },
            OwnedMutSizedSliceInner::Ref(r) => Box::from((*r).clone()),
            OwnedMutSizedSliceInner::Owned(v) => v.clone(),
        };

        Self {
            inner: OwnedMutSizedSliceInner::Owned(slice),
        }
    }
}

/// Create a new [`OwnedMutSizedSlice`] from a sized slice
impl<T, const N: usize> From<Box<[T; N]>> for OwnedMutSizedSlice<'_, T, N> {
    fn from(s: Box<[T; N]>) -> Self {
        Self {
            inner: OwnedMutSizedSliceInner::Owned(s),
        }
    }
}

/// Create a Boxed slice from an [`OwnedMutSizedSlice`], or return the owned boxed sized slice.
impl<'a, T, const N: usize> From<OwnedMutSizedSlice<'a, T, N>> for Box<[T; N]>
where
    T: Clone,
{
    fn from(slice: OwnedMutSizedSlice<'a, T, N>) -> Self {
        let slice = slice.into_owned();
        match slice.inner {
            OwnedMutSizedSliceInner::Owned(b) => b,
            _ => panic!("Could not own slice!"),
        }
    }
}

/// Create a new [`OwnedMutSizedSlice`] from a reference to a boxed sized slice
// This makes use in some iterators easier
impl<'a, T, const N: usize> From<&'a mut Box<[T; N]>> for OwnedMutSizedSlice<'a, T, N> {
    fn from(r: &'a mut Box<[T; N]>) -> Self {
        Self {
            inner: OwnedMutSizedSliceInner::Ref((*r).as_mut()),
        }
    }
}

/// Create a new [`OwnedMutSizedSlice`] from a reference to ref to a slice
impl<'a, T, const N: usize> From<&'a mut [T; N]> for OwnedMutSizedSlice<'a, T, N> {
    fn from(r: &'a mut [T; N]) -> Self {
        Self {
            inner: OwnedMutSizedSliceInner::Ref(r),
        }
    }
}

/// Create a new [`OwnedMutSizedSlice`] from a reference to ref to a slice
#[expect(clippy::mut_mut)] // This makes use in some iterators easier
impl<'a, T, const N: usize> From<&'a mut &'a mut [T; N]> for OwnedMutSizedSlice<'a, T, N> {
    fn from(r: &'a mut &'a mut [T; N]) -> Self {
        Self {
            inner: OwnedMutSizedSliceInner::Ref(r),
        }
    }
}

/// Wrap a C-style pointer and convert to a Box on serialize
#[derive(Debug)]
pub enum OwnedPtr<T: Sized> {
    /// Ptr to the content
    Ptr(RawPtr<T>),
    /// Ptr to an owned [`Box`] of the content.
    Owned(Box<T>),
}

impl<T: Sized + Clone> Clone for OwnedPtr<T> {
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Self::Ptr(raw) => Self::Ptr(RawPtr(raw.0)),
            Self::Owned(boxed) => Self::Owned(boxed.clone()),
        }
    }
}

impl<T: Sized> OwnedPtr<T> {
    /// Creates a new [`OwnedPtr`] from a raw pointer
    ///
    /// # Safety
    /// Whenever this [`OwnedPtr`] is dereferenced (via [`AsRef`], [`Serialize`], or [`IntoOwned`]),
    /// `ptr` must be non-null, aligned, and point to a valid `T`. ([`Clone`] only copies the raw
    /// pointer without dereferencing.)
    pub unsafe fn from_raw(ptr: *const T) -> Self {
        Self::Ptr(RawPtr(ptr))
    }
}

impl<T: Sized + Serialize> Serialize for OwnedPtr<T> {
    fn serialize<S>(&self, se: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.as_ref().serialize(se)
    }
}

impl<'de, T: Sized + serde::de::DeserializeOwned> Deserialize<'de> for OwnedPtr<T>
where
    Vec<T>: Deserialize<'de>,
{
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Deserialize::deserialize(de).map(OwnedPtr::Owned)
    }
}

impl<T: Sized> AsRef<T> for OwnedPtr<T> {
    #[inline]
    fn as_ref(&self) -> &T {
        match self {
            // # Safety
            // `RawPtr` is only constructed via `OwnedPtr::from_raw`, whose caller guarantees `p.0`
            // is non-null, aligned, and points to a valid `T` whenever dereferenced.
            OwnedPtr::Ptr(p) => unsafe { p.0.as_ref().unwrap() },
            OwnedPtr::Owned(v) => v.as_ref(),
        }
    }
}

impl<T> IntoOwned for OwnedPtr<T>
where
    T: Sized + Clone,
{
    fn is_owned(&self) -> bool {
        match self {
            OwnedPtr::Ptr(_) => false,
            OwnedPtr::Owned(_) => true,
        }
    }

    fn into_owned(self) -> Self {
        match self {
            OwnedPtr::Ptr(_) => OwnedPtr::Owned(Box::new(self.as_ref().clone())),
            OwnedPtr::Owned(v) => OwnedPtr::Owned(v),
        }
    }
}

/// Wrap a C-style mutable pointer and convert to a Box on serialize
#[derive(Debug)]
pub enum OwnedMutPtr<T: Sized> {
    /// A mut ptr to the content
    Ptr(RawMutPtr<T>),
    /// An owned [`Box`] to the content
    Owned(Box<T>),
}

impl<T: Sized + Clone> Clone for OwnedMutPtr<T> {
    fn clone(&self) -> Self {
        Self::Owned(Box::new(self.as_ref().clone()))
    }
}

impl<T: Sized> OwnedMutPtr<T> {
    /// Creates a new [`OwnedMutPtr`] from a raw pointer
    ///
    /// # Safety
    /// Whenever this [`OwnedMutPtr`] is dereferenced (via [`AsRef`], [`AsMut`], [`Clone`],
    /// [`Serialize`], or [`IntoOwned`]), `ptr` must be non-null, aligned, and point to a valid,
    /// uniquely accessible `T`.
    pub unsafe fn from_raw_mut(ptr: *mut T) -> Self {
        Self::Ptr(RawMutPtr(ptr))
    }

    /// Get a pointer to the inner object
    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const T {
        match self {
            OwnedMutPtr::Ptr(ptr) => ptr.0,
            OwnedMutPtr::Owned(owned) => &raw const **owned,
        }
    }

    /// Get a mutable pointer to the inner object
    #[inline]
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut T {
        match self {
            OwnedMutPtr::Ptr(ptr) => ptr.0,
            OwnedMutPtr::Owned(owned) => &raw mut **owned,
        }
    }
}

impl<T: Sized + Serialize> Serialize for OwnedMutPtr<T> {
    fn serialize<S>(&self, se: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.as_ref().serialize(se)
    }
}

impl<'de, T: Sized + serde::de::DeserializeOwned> Deserialize<'de> for OwnedMutPtr<T>
where
    Vec<T>: Deserialize<'de>,
{
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Deserialize::deserialize(de).map(OwnedMutPtr::Owned)
    }
}

impl<T: Sized> AsRef<T> for OwnedMutPtr<T> {
    #[inline]
    fn as_ref(&self) -> &T {
        match self {
            // # Safety
            // `RawMutPtr` is only constructed via `OwnedMutPtr::from_raw_mut`, whose caller
            // guarantees `p.0` is non-null, aligned, and points to a valid `T` when dereferenced.
            OwnedMutPtr::Ptr(p) => unsafe { p.0.as_ref().unwrap() },
            OwnedMutPtr::Owned(b) => b.as_ref(),
        }
    }
}

impl<T: Sized> AsMut<T> for OwnedMutPtr<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut T {
        match self {
            // # Safety
            // `RawMutPtr` is non-`Clone` and constructed only via `OwnedMutPtr::from_raw_mut`, so
            // `&mut self` and the caller's contract ensure exclusive access to a valid `T`.
            OwnedMutPtr::Ptr(p) => unsafe { p.0.as_mut().unwrap() },
            OwnedMutPtr::Owned(b) => b.as_mut(),
        }
    }
}

impl<T> IntoOwned for OwnedMutPtr<T>
where
    T: Sized + Clone,
{
    fn is_owned(&self) -> bool {
        match self {
            OwnedMutPtr::Ptr(_) => false,
            OwnedMutPtr::Owned(_) => true,
        }
    }

    fn into_owned(self) -> Self {
        match self {
            OwnedMutPtr::Ptr(_) => OwnedMutPtr::Owned(Box::new(self.as_ref().clone())),
            OwnedMutPtr::Owned(v) => OwnedMutPtr::Owned(v),
        }
    }
}

#[cfg(test)]
mod test {
    use crate::Truncate;

    #[test]
    fn test_truncate() {
        let mut data = [0; 1024];
        let mut slice = &mut data as &mut [_];

        slice.truncate(1);
        assert_eq!(0, slice[0]);
        assert_eq!(1, slice.len());

        slice.truncate(100);
        assert_eq!(0, slice[0]);
        assert_eq!(1, slice.len());

        slice.truncate(0);
        slice.truncate(100);
        assert_eq!(0, slice.len());
    }

    #[test]
    fn test_owned_slice_and_ptr_safety() {
        use core::ptr;

        use libafl_core::IntoOwned;

        use crate::{OwnedMutPtr, OwnedMutSlice, OwnedPtr, OwnedRef, OwnedSlice};

        for s in [
            // # Safety
            // `OwnedSlice::from_raw_parts` checks `ptr.is_null() || len == 0` and substitutes an
            // empty slice `&[]` without storing or dereferencing the null pointer.
            unsafe { OwnedSlice::<u8>::from_raw_parts(ptr::null(), 0) },
            // # Safety
            // `OwnedSlice::from_raw_parts` checks `ptr.is_null()` before constructing `RefRaw` and
            // safely substitutes an empty slice `&[]` without dereferencing `ptr`.
            unsafe { OwnedSlice::<u8>::from_raw_parts(ptr::null(), 4) },
        ] {
            assert!(s.is_empty() && !s.is_owned());
        }
        // # Safety
        // `OwnedMutSlice::from_raw_parts_mut` checks `ptr.is_null()` and substitutes `&mut []`
        // without storing or dereferencing the null pointer.
        let mut sm = unsafe { OwnedMutSlice::<u8>::from_raw_parts_mut(ptr::null_mut(), 4) };
        sm.reverse();
        assert!(sm.is_empty() && !sm.is_owned());

        let val = 42u32;
        // # Safety
        // `&raw const val` points to an initialized stack `u32`, and `len == 0` yields `&[]`.
        assert!(unsafe { OwnedSlice::from_raw_parts(&raw const val, 0) }.is_empty());
        assert!(!OwnedRef::Ref(&val).is_raw());
        assert!(!OwnedRef::owned(42u32).is_raw());
        // # Safety
        // `&raw const val` is non-null, aligned, and points to the live stack local `val`.
        assert!(unsafe { OwnedRef::from_ptr(&raw const val) }.is_raw());
        // # Safety
        // `&raw const val` is non-null, aligned, and `val` outlives `p` within this test scope.
        let p = unsafe { OwnedPtr::from_raw(&raw const val) };
        let p_cloned = p.clone();
        assert!(!p.is_owned() && !p_cloned.is_owned() && *p_cloned.as_ref() == 42);
        let p_owned = p.into_owned();
        assert!(p_owned.is_owned() && *p_owned.as_ref() == 42);

        let mut slot = 10u64;
        // # Safety
        // `&raw mut slot` is non-null, aligned, and `raw_mp` holds the sole active mutable access
        // to `slot` until `slot` is read in the final assertion.
        let mut raw_mp = unsafe { OwnedMutPtr::from_raw_mut(&raw mut slot) };
        let mut cloned_mp = raw_mp.clone();
        assert!(!raw_mp.is_owned() && cloned_mp.is_owned());
        let (r1, r2) = (raw_mp.as_mut(), cloned_mp.as_mut());
        *r1 = 20;
        *r2 = 30;
        assert_eq!((*raw_mp.as_ref(), *cloned_mp.as_ref(), slot), (20, 30, 20));

        let mut backing = [1u8, 2, 3, 4];
        // # Safety
        // `backing.as_mut_ptr()` is non-null, aligned, and uniquely valid for `backing.len()`
        // initialized `u8` elements while `raw_slice` is live.
        let raw_slice =
            unsafe { OwnedMutSlice::from_raw_parts_mut(backing.as_mut_ptr(), backing.len()) };
        let shared_view: &[u8] = &raw_slice;
        assert_eq!(
            serde_json::to_string(&raw_slice).unwrap(),
            "{\"inner\":[1,2,3,4]}"
        );
        assert_eq!(shared_view, &[1, 2, 3, 4]);
        // # Safety
        // `raw_slice.as_ptr()` points to `backing[0]`, which remains initialized and unmutated
        // while `raw_slice.into_owned()` clones the slice and `elem_ref` is read.
        let elem_ref: &u8 = unsafe { &*raw_slice.as_ptr() };
        let owned_slice = raw_slice.into_owned();
        assert_eq!(*elem_ref, 1);
        assert!(owned_slice.is_owned() && *owned_slice == [1, 2, 3, 4]);
    }
}
