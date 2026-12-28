//! Module for SIMD assisted methods.

/// Single source of truth for the `wide` hardware-SIMD `#[cfg]` predicate.
/// `aarch64` NEON requires `target_endian = "little"` because `wide 1.8.0`'s NEON `to_bitmask`
/// assumes little-endian byte order.
macro_rules! with_hw_simd_pred {
    ($cb:ident!($($args:tt)*)) => {
        $cb! {
            any(
                target_feature = "avx2",
                target_feature = "sse2",
                target_feature = "simd128",
                all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "little",
                ),
            );
            $($args)*
        }
    };
}

macro_rules! if_hw_simd_impl {
    ($pred:meta; $hw:block, $scalar:block) => {{
        #[cfg(all(feature = "wide", $pred))]
        $hw
        #[cfg(not(all(feature = "wide", $pred)))]
        $scalar
    }};
}

macro_rules! if_hw_simd {
    ($hw:block else $scalar:block) => {
        with_hw_simd_pred!(if_hw_simd_impl!($hw, $scalar))
    };
}

mod classify;
#[cfg(feature = "alloc")]
mod covmap;
#[cfg(test)]
mod tests;

#[cfg(all(feature = "alloc", feature = "wide"))]
use alloc::vec::Vec;
use core::ops::{BitAnd, BitOr};

pub use classify::{COUNT_CLASS_LOOKUP, std_classify_counts};
#[cfg(feature = "alloc")]
pub use covmap::covmap_is_interesting_naive;
#[cfg(all(feature = "alloc", feature = "wide"))]
#[expect(deprecated)]
pub use covmap::covmap_is_interesting_simd;
#[cfg(all(feature = "alloc", feature = "wide"))]
pub use covmap::{covmap_is_interesting_simd_into, covmap_update_history_simd};

/// Built-in bytewise reducer operations with dedicated runtime-dispatched SIMD kernels.
#[cfg(feature = "wide")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimdReducerOp {
    /// Unsigned lane-wise maximum (`SimdMaxReducer`).
    Max,
    /// Unsigned lane-wise minimum (`SimdMinReducer`).
    Min,
    /// Bitwise OR (`OrReducer`).
    Or,
    /// Bitwise AND (`AndReducer`).
    And,
    /// Replace with new value (`NopReducer`).
    Nop,
}

/// Re-export our vector types
#[cfg(feature = "wide")]
pub mod vector {
    pub use wide::{u8x16, u8x32};
}

/// The SIMD based reducer implementation
#[cfg(feature = "wide")]
pub trait SimdReducer<T>: Reducer<T> {
    /// The associated primitive reducer
    type PrimitiveReducer: Reducer<u8>;

    /// Optional right-identity byte `id` (`reduce(h, id) == h` for all `h: u8`).
    /// When `initial == Some(id)`, SIMD novelty checks take the unmasked fast path.
    const IDENTITY_INITIAL: Option<u8> = None;

    /// Built-in bytewise operation corresponding to this reducer, if any.
    const BUILTIN_OP: Option<SimdReducerOp> = None;
}

/// A `Reducer` function is used to aggregate values for the novelty search
pub trait Reducer<T> {
    /// Reduce two values to one value, with the current [`Reducer`].
    fn reduce(first: T, second: T) -> T;
}

#[cfg(feature = "wide")]
pub(super) trait MinMax: Sized {
    fn max_(self, rhs: Self) -> Self;
    fn min_(self, rhs: Self) -> Self;
}

/// A [`MaxReducer`] reduces int values and returns their maximum.
#[derive(Debug, Clone)]
pub struct MaxReducer {}

impl<T> Reducer<T> for MaxReducer
where
    T: PartialOrd,
{
    #[inline]
    fn reduce(first: T, second: T) -> T {
        if first > second { first } else { second }
    }
}

/// Unfortunately we have to keep this type due to [`wide`] not implementing `PartialOrd`
#[cfg(feature = "wide")]
#[derive(Debug)]
pub struct SimdMaxReducer;

#[cfg(feature = "wide")]
impl<T> Reducer<T> for SimdMaxReducer
where
    T: MinMax,
{
    #[inline]
    fn reduce(first: T, second: T) -> T {
        first.max_(second)
    }
}

#[cfg(feature = "wide")]
impl<T> SimdReducer<T> for SimdMaxReducer
where
    T: MinMax,
{
    type PrimitiveReducer = MaxReducer;
    const IDENTITY_INITIAL: Option<u8> = Some(0);
    const BUILTIN_OP: Option<SimdReducerOp> = Some(SimdReducerOp::Max);
}

/// A [`NopReducer`] does nothing, and just "reduces" to the second/`new` value.
#[derive(Debug, Copy, Clone)]
pub struct NopReducer {}

impl<T> Reducer<T> for NopReducer {
    #[inline]
    fn reduce(_history: T, new: T) -> T {
        new
    }
}

#[cfg(feature = "wide")]
impl<T> SimdReducer<T> for NopReducer {
    type PrimitiveReducer = NopReducer;
    const BUILTIN_OP: Option<SimdReducerOp> = Some(SimdReducerOp::Nop);
}

/// A [`MinReducer`] reduces int values and returns their minimum.
#[derive(Debug, Clone)]
pub struct MinReducer {}

impl<T> Reducer<T> for MinReducer
where
    T: PartialOrd,
{
    #[inline]
    fn reduce(first: T, second: T) -> T {
        if first < second { first } else { second }
    }
}

/// Unfortunately we have to keep this type due to [`wide`] not implementing `PartialOrd`
#[cfg(feature = "wide")]
#[derive(Debug)]
pub struct SimdMinReducer;

#[cfg(feature = "wide")]
impl<T> Reducer<T> for SimdMinReducer
where
    T: MinMax,
{
    #[inline]
    fn reduce(first: T, second: T) -> T {
        first.min_(second)
    }
}

#[cfg(feature = "wide")]
impl<T> SimdReducer<T> for SimdMinReducer
where
    T: MinMax,
{
    type PrimitiveReducer = MinReducer;
    const IDENTITY_INITIAL: Option<u8> = Some(u8::MAX);
    const BUILTIN_OP: Option<SimdReducerOp> = Some(SimdReducerOp::Min);
}

/// A [`OrReducer`] reduces the values returning the bitwise OR with the old value
#[derive(Debug, Clone)]
pub struct OrReducer {}

impl<T> Reducer<T> for OrReducer
where
    T: BitOr<Output = T>,
{
    #[inline]
    fn reduce(history: T, new: T) -> T {
        history | new
    }
}

#[cfg(feature = "wide")]
impl<T> SimdReducer<T> for OrReducer
where
    T: BitOr<Output = T>,
{
    type PrimitiveReducer = OrReducer;
    const IDENTITY_INITIAL: Option<u8> = Some(0);
    const BUILTIN_OP: Option<SimdReducerOp> = Some(SimdReducerOp::Or);
}

/// SIMD based [`OrReducer`], alias for consistency
#[cfg(feature = "wide")]
pub type SimdOrReducer = OrReducer;

/// A [`AndReducer`] reduces the values returning the bitwise AND with the old value
#[derive(Debug, Clone)]
pub struct AndReducer {}

impl<T> Reducer<T> for AndReducer
where
    T: BitAnd<Output = T>,
{
    #[inline]
    fn reduce(history: T, new: T) -> T {
        history & new
    }
}

#[cfg(feature = "wide")]
impl<T> SimdReducer<T> for AndReducer
where
    T: BitAnd<Output = T>,
{
    type PrimitiveReducer = AndReducer;
    const IDENTITY_INITIAL: Option<u8> = Some(u8::MAX);
    const BUILTIN_OP: Option<SimdReducerOp> = Some(SimdReducerOp::And);
}

/// SIMD based [`AndReducer`], alias for consistency
#[cfg(feature = "wide")]
pub type SimdAndReducer = AndReducer;

#[cfg(feature = "wide")]
const MAX_LANES: usize = u64::BITS as usize;

#[cfg(feature = "wide")]
pub(super) const fn assert_valid_vector_lanes<V: VectorType>() {
    assert!(
        V::N > 0 && V::N <= MAX_LANES,
        "VectorType::N must be in 1..=64"
    );
}

#[cfg(feature = "wide")]
#[inline]
pub(super) const fn full_lane_mask<V: VectorType>() -> u64 {
    assert_valid_vector_lanes::<V>();
    if V::N == MAX_LANES {
        u64::MAX
    } else {
        (1u64 << V::N) - 1
    }
}

#[cfg(feature = "wide")]
/// The vector type that can be used with coverage map
pub trait VectorType: Sized {
    /// Number of bytes (must be in `1..=64`).
    const N: usize;
    /// Zero vector
    const ZERO: Self;
    /// One vector
    const ONE: Self;
    /// 0x80 vector
    const EIGHTY: Self;

    /// Construct vector from slice. Can't use N unless const generics is stablized.
    fn from_slice(arr: &[u8]) -> Self;

    /// Collect novelties, passing `base` to avoid recalculating novelty indices.
    ///
    /// Note that the default, [`wide::u8x16`], and [`wide::u8x32`] implementations hardcode `max`
    /// reduction semantics and are no longer called internally; prefer
    /// [`Self::push_novelties_from_reduced`] for reducer-aware novelty collection.
    #[cfg(feature = "alloc")]
    #[deprecated(note = "Use push_novelties_from_reduced instead")]
    fn novelties(hist: &[u8], map: &[u8], base: usize, novelties: &mut Vec<usize>) {
        const { assert_valid_vector_lanes::<Self>() };
        for (i, (&h, &m)) in hist[base..base + Self::N]
            .iter()
            .zip(&map[base..base + Self::N])
            .enumerate()
        {
            if m > h {
                novelties.push(base + i);
            }
        }
    }

    /// Elementwise selection assuming `self` is a mask (all 0s or all 1s per element).
    #[must_use]
    fn select(self, lhs: Self, rhs: Self) -> Self;

    /// Test lane-wise equality.
    #[must_use]
    fn simd_eq(self, rhs: Self) -> Self;

    /// Can't reuse [`crate::ToSlice`] due to [`wide`] might implement `Deref`
    fn to_slice(&self) -> &[u8];

    /// Splat a single byte across all lanes.
    #[must_use]
    #[inline]
    fn splat(val: u8) -> Self {
        const { assert_valid_vector_lanes::<Self>() };
        let buf = [val; MAX_LANES];
        Self::from_slice(&buf[..Self::N])
    }

    /// Lane-wise bitwise AND.
    #[must_use]
    #[inline]
    fn simd_and(self, rhs: Self) -> Self {
        const { assert_valid_vector_lanes::<Self>() };
        let mut buf = [0u8; MAX_LANES];
        let a = &self.to_slice()[..Self::N];
        let b = &rhs.to_slice()[..Self::N];
        for ((out, &x), &y) in buf[..Self::N].iter_mut().zip(a).zip(b) {
            *out = x & y;
        }
        Self::from_slice(&buf[..Self::N])
    }

    /// Extract a bitmask from a lane-wise mask vector (each lane `0x00` or `0xFF`).
    #[must_use]
    #[inline]
    fn to_bitmask(self) -> u64 {
        const { assert_valid_vector_lanes::<Self>() };
        let s = &self.to_slice()[..Self::N];
        let mut mask = 0u64;
        for (i, &b) in s.iter().enumerate() {
            if b & 0x80 != 0 {
                mask |= 1u64 << i;
            }
        }
        mask
    }

    /// Return `true` if every lane of a mask vector (each lane `0x00` or `0xFF`) is set.
    #[must_use]
    #[inline]
    fn all(self) -> bool {
        let full_mask = const { full_lane_mask::<Self>() };
        (self.to_bitmask() & full_mask) == full_mask
    }

    /// Collect novelty indices where `reduced != history` directly from registers.
    #[cfg(feature = "alloc")]
    #[inline]
    fn push_novelties_from_reduced(
        history: Self,
        reduced: Self,
        base: usize,
        novelties: &mut Vec<usize>,
    ) {
        let full_mask = const { full_lane_mask::<Self>() };
        let eq_mask = reduced.simd_eq(history).to_bitmask();
        push_novelties_from_mask(!eq_mask & full_mask, base, novelties);
    }

    /// Deprecated fallback for [`Self::to_slice`]
    #[deprecated(since = "0.14.0", note = "Use to_slice instead")]
    fn as_slice(&self) -> &[u8] {
        self.to_slice()
    }
}

#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
pub(super) fn push_novelties_from_mask(mut mask: u64, base: usize, novelties: &mut Vec<usize>) {
    while mask != 0 {
        novelties.push(base + mask.trailing_zeros() as usize);
        mask &= mask - 1;
    }
}

/// Work around `wide 1.8.0`'s big-endian `aarch64` NEON `u8x16::to_bitmask` swapping each
/// 16-bit chunk's low and high bytes (`0..8` vs `8..16`).
#[cfg(all(
    feature = "wide",
    any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "big",
        ),
        test
    )
))]
#[inline]
pub(super) const fn swap_bitmask_u16_bytes(mask: u64) -> u64 {
    ((mask & 0x00ff_00ff_00ff_00ff) << 8) | ((mask & 0xff00_ff00_ff00_ff00) >> 8)
}

#[cfg(feature = "wide")]
macro_rules! impl_vector_type {
    ($ty:ty) => {
        impl MinMax for $ty {
            #[inline]
            fn max_(self, rhs: Self) -> Self {
                self.max(rhs)
            }

            #[inline]
            fn min_(self, rhs: Self) -> Self {
                self.min(rhs)
            }
        }

        impl VectorType for $ty {
            const N: usize = Self::LANES as usize;
            const ZERO: Self = Self::ZERO;
            const ONE: Self = Self::from_array([0x1u8; Self::N]);
            const EIGHTY: Self = Self::from_array([0x80u8; Self::N]);

            #[inline]
            fn from_slice(arr: &[u8]) -> Self {
                Self::from_array(arr[0..Self::N].try_into().unwrap())
            }

            #[cfg(feature = "alloc")]
            #[inline]
            fn novelties(hist: &[u8], map: &[u8], base: usize, novelties: &mut Vec<usize>) {
                let hist_v = Self::from_slice(&hist[base..]);
                let map_v = Self::from_slice(&map[base..]);
                push_novelties_from_mask(
                    <Self as VectorType>::to_bitmask(!map_v.max(hist_v).simd_eq(hist_v)),
                    base,
                    novelties,
                );
            }

            #[inline]
            fn select(self, lhs: Self, rhs: Self) -> Self {
                Self::select(self, lhs, rhs)
            }

            #[inline]
            fn simd_eq(self, rhs: Self) -> Self {
                self.simd_eq(rhs)
            }

            #[inline]
            fn to_slice(&self) -> &[u8] {
                self.as_array()
            }

            #[inline]
            fn splat(val: u8) -> Self {
                Self::splat(val)
            }

            #[inline]
            fn simd_and(self, rhs: Self) -> Self {
                self & rhs
            }

            #[inline]
            fn to_bitmask(self) -> u64 {
                #[cfg(all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "big",
                ))]
                return swap_bitmask_u16_bytes(u64::from(Self::to_bitmask(self)));
                #[cfg(not(all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "big",
                )))]
                u64::from(Self::to_bitmask(self))
            }

            #[inline]
            fn all(self) -> bool {
                Self::all(self)
            }
        }
    };
}

#[cfg(feature = "wide")]
impl_vector_type!(wide::u8x16);
#[cfg(feature = "wide")]
impl_vector_type!(wide::u8x32);

#[cfg(all(
    feature = "wide",
    feature = "std",
    any(target_arch = "x86", target_arch = "x86_64"),
    not(target_feature = "avx2")
))]
use avx2_vec::Avx2Vec;

#[cfg(all(
    feature = "wide",
    feature = "std",
    any(target_arch = "x86", target_arch = "x86_64"),
    not(target_feature = "avx2")
))]
mod avx2_vec {
    #[cfg(target_arch = "x86")]
    use core::arch::x86 as arch;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64 as arch;

    /// 256-bit AVX2 vector wrapper with `#[target_feature(enable = "avx2")]` inherent methods so
    /// LLVM inlines every op with plain `#[inline]` on default `x86`/`x86_64` builds.
    #[derive(Clone, Copy)]
    pub(super) struct Avx2Vec(arch::__m256i);

    impl Avx2Vec {
        pub(super) const N: usize = 32;

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn zero() -> Self {
            Self(arch::_mm256_setzero_si256())
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn splat(val: u8) -> Self {
            Self(arch::_mm256_set1_epi8(val.cast_signed()))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn from_slice(arr: &[u8]) -> Self {
            let chunk: &[u8; Self::N] = arr[..Self::N].try_into().unwrap();
            // SAFETY: `chunk` is a 32-byte array valid for an unaligned 256-bit load.
            Self(unsafe { arch::_mm256_loadu_si256(chunk.as_ptr().cast()) })
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn write_to(self, dst: &mut [u8]) {
            let chunk: &mut [u8; Self::N] = (&mut dst[..Self::N]).try_into().unwrap();
            // SAFETY: `chunk` is a 32-byte mutable array valid for an unaligned 256-bit store.
            unsafe { arch::_mm256_storeu_si256(chunk.as_mut_ptr().cast(), self.0) };
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn select(self, lhs: Self, rhs: Self) -> Self {
            Self(arch::_mm256_blendv_epi8(rhs.0, lhs.0, self.0))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn simd_eq(self, rhs: Self) -> Self {
            Self(arch::_mm256_cmpeq_epi8(self.0, rhs.0))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn simd_and(self, rhs: Self) -> Self {
            Self(arch::_mm256_and_si256(self.0, rhs.0))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn simd_or(self, rhs: Self) -> Self {
            Self(arch::_mm256_or_si256(self.0, rhs.0))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn max(self, rhs: Self) -> Self {
            Self(arch::_mm256_max_epu8(self.0, rhs.0))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn min(self, rhs: Self) -> Self {
            Self(arch::_mm256_min_epu8(self.0, rhs.0))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn to_bitmask(self) -> u64 {
            u64::from(arch::_mm256_movemask_epi8(self.0).cast_unsigned())
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        pub(super) fn all(self) -> bool {
            arch::_mm256_movemask_epi8(self.0) == -1
        }
    }
}

/// Count elements in `slice` that differ from `initial`.
///
/// Non-zero-sized elements up to 8 bytes wide are tallied in 128-element chunks to aid
/// auto-vectorization.
#[inline]
#[must_use]
pub fn count_non_initial<T: Copy + PartialEq>(slice: &[T], initial: T) -> u64 {
    let mut count = 0u64;
    if size_of::<T>() > 0 && size_of::<T>() <= size_of::<u64>() {
        let (chunks, rem) = slice.as_chunks::<128>();
        for chunk in chunks {
            let mut local = 0u8;
            for &x in chunk {
                local += u8::from(x != initial);
            }
            count += u64::from(local);
        }
        for &x in rem {
            count += u64::from(x != initial);
        }
    } else {
        for x in slice {
            count += u64::from(*x != initial);
        }
    }
    count
}

/// `simplify_map` naive implementation. In most cases, this can be auto-vectorized.
pub fn simplify_map_naive(map: &mut [u8]) {
    for it in map.iter_mut() {
        *it = if *it == 0 { 0x1 } else { 0x80 };
    }
}

/// `simplify_map` implementation over a [`VectorType`] (`0 -> 0x1`, non-zero `-> 0x80`).
#[cfg(feature = "wide")]
pub fn simplify_map_simd<V>(map: &mut [u8])
where
    V: VectorType + Copy + Eq,
{
    const { assert_valid_vector_lanes::<V>() };
    let lhs = V::ONE;
    let rhs = V::EIGHTY;

    let mut chunks = map.chunks_exact_mut(V::N);
    for chunk in &mut chunks {
        let mp = V::from_slice(chunk);
        let mask = mp.simd_eq(V::ZERO);
        let out = mask.select(lhs, rhs);
        chunk.copy_from_slice(&out.to_slice()[..V::N]);
    }

    for byte in chunks.into_remainder() {
        *byte = if *byte == 0 { 0x1 } else { 0x80 };
    }
}

#[cfg(all(
    feature = "wide",
    feature = "std",
    any(target_arch = "x86", target_arch = "x86_64"),
    not(target_feature = "avx2")
))]
#[target_feature(enable = "avx2")]
unsafe fn simplify_map_x86_avx2(map: &mut [u8]) {
    let zero = Avx2Vec::zero();
    let one = Avx2Vec::splat(0x01);
    let eighty = Avx2Vec::splat(0x80);
    let (chunks, rem) = map.as_chunks_mut::<{ Avx2Vec::N }>();
    for chunk in chunks {
        Avx2Vec::from_slice(chunk)
            .simd_eq(zero)
            .select(one, eighty)
            .write_to(chunk);
    }
    simplify_map_naive(rem);
}

/// The std implementation of `simplify_map`. Use the fastest implementation by benchmark by default.
pub fn std_simplify_map(map: &mut [u8]) {
    if_hw_simd!({
        #[cfg(any(
            target_feature = "avx2",
            all(target_arch = "aarch64", target_feature = "neon"),
        ))]
        simplify_map_simd::<wide::u8x32>(map);
        #[cfg(all(
            feature = "std",
            any(target_arch = "x86", target_arch = "x86_64"),
            not(target_feature = "avx2"),
        ))]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: Runtime check above confirmed `avx2` support.
                unsafe { simplify_map_x86_avx2(map) };
                return;
            }
            simplify_map_simd::<wide::u8x16>(map);
        }
        #[cfg(not(any(
            target_feature = "avx2",
            all(target_arch = "aarch64", target_feature = "neon"),
            all(
                feature = "std",
                any(target_arch = "x86", target_arch = "x86_64"),
                not(target_feature = "avx2"),
            ),
        )))]
        simplify_map_simd::<wide::u8x16>(map);
    } else {
        simplify_map_naive(map);
    });
}
