//! Module for SIMD assisted methods.

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
use core::ops::{BitAnd, BitOr};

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

    /// Optional right-identity byte `id` such that `reduce(h, id) == h` for every `h: u8`.
    ///
    /// When `covmap_is_interesting_simd_into` or `covmap_update_history_simd` is called with an
    /// `initial` matching this value, it skips per-lane `initial` masking and takes the unmasked
    /// fast path.
    const IDENTITY_INITIAL: Option<u8> = None;
}

/// A `Reducer` function is used to aggregate values for the novelty search
pub trait Reducer<T> {
    /// Reduce two values to one value, with the current [`Reducer`].
    fn reduce(first: T, second: T) -> T;
}

#[cfg(feature = "wide")]
trait HasMax: Sized {
    fn max_(self, rhs: Self) -> Self;
}

#[cfg(feature = "wide")]
impl HasMax for wide::u8x16 {
    #[inline]
    fn max_(self, rhs: Self) -> Self {
        self.max(rhs)
    }
}

#[cfg(feature = "wide")]
impl HasMax for wide::u8x32 {
    #[inline]
    fn max_(self, rhs: Self) -> Self {
        self.max(rhs)
    }
}

#[cfg(feature = "wide")]
trait HasMin: Sized {
    fn min_(self, rhs: Self) -> Self;
}

#[cfg(feature = "wide")]
impl HasMin for wide::u8x16 {
    #[inline]
    fn min_(self, rhs: Self) -> Self {
        self.min(rhs)
    }
}

#[cfg(feature = "wide")]
impl HasMin for wide::u8x32 {
    #[inline]
    fn min_(self, rhs: Self) -> Self {
        self.min(rhs)
    }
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

/// Unforunately we have to keep this type due to [`wide`] might not `PartialOrd`
#[cfg(feature = "wide")]
#[derive(Debug)]
pub struct SimdMaxReducer;

#[cfg(feature = "wide")]
impl<T> Reducer<T> for SimdMaxReducer
where
    T: HasMax,
{
    #[inline]
    fn reduce(first: T, second: T) -> T {
        first.max_(second)
    }
}

#[cfg(feature = "wide")]
impl<T> SimdReducer<T> for SimdMaxReducer
where
    T: HasMax,
{
    type PrimitiveReducer = MaxReducer;
    const IDENTITY_INITIAL: Option<u8> = Some(0);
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

/// Unfortunately we have to keep this type due to [`wide`] might not `PartialOrd`
#[cfg(feature = "wide")]
#[derive(Debug)]
pub struct SimdMinReducer;

#[cfg(feature = "wide")]
impl<T> Reducer<T> for SimdMinReducer
where
    T: HasMin,
{
    #[inline]
    fn reduce(first: T, second: T) -> T {
        first.min_(second)
    }
}

#[cfg(feature = "wide")]
impl<T> SimdReducer<T> for SimdMinReducer
where
    T: HasMin,
{
    type PrimitiveReducer = MinReducer;
    const IDENTITY_INITIAL: Option<u8> = Some(u8::MAX);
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
}

/// SIMD based [`AndReducer`], alias for consistency
#[cfg(feature = "wide")]
pub type SimdAndReducer = AndReducer;

#[cfg(feature = "wide")]
const MAX_LANES: usize = u64::BITS as usize;

#[cfg(feature = "wide")]
const fn assert_valid_vector_lanes<V: VectorType>() {
    assert!(
        V::N > 0 && V::N <= MAX_LANES,
        "VectorType::N must be in 1..=64"
    );
}

#[cfg(feature = "wide")]
#[inline]
const fn full_lane_mask<V: VectorType>() -> u64 {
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
fn push_novelties_from_mask(mut mask: u64, base: usize, novelties: &mut Vec<usize>) {
    while mask != 0 {
        novelties.push(base + mask.trailing_zeros() as usize);
        mask &= mask - 1;
    }
}

/// Work around `wide 1.8.0`'s `aarch64` NEON `u8x16::to_bitmask` assuming little-endian
/// `vreinterpretq_u16_u8` byte order, which swaps each 16-bit chunk's low and high bytes
/// (lanes `0..8` vs `8..16` within every 16-lane sub-vector of `u8x16`, `u8x32`, and `u8x64`).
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
const fn swap_bitmask_u16_bytes(mask: u64) -> u64 {
    ((mask & 0x00ff_00ff_00ff_00ff) << 8) | ((mask & 0xff00_ff00_ff00_ff00) >> 8)
}

#[cfg(feature = "wide")]
macro_rules! impl_vector_type {
    ($ty:ty) => {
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
                let mask = u64::from(Self::to_bitmask(self));
                #[cfg(all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "big",
                ))]
                {
                    swap_bitmask_u16_bytes(mask)
                }
                #[cfg(not(all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "big",
                )))]
                {
                    mask
                }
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

/// Scalar AFL-style hitcount bucket classification for a single byte.
#[inline]
#[must_use]
const fn classify_count_scalar(val: u8) -> u8 {
    match val {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        128..=255 => 128,
    }
}

/// AFL-style hitcount bucket lookup table mapping each `u8` count to its power-of-two class
/// (`0`, `1`, `2`, `4`, `8`, `16`, `32`, `64`, or `128`).
pub static COUNT_CLASS_LOOKUP: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        table[i] = classify_count_scalar(i as u8);
        i += 1;
    }
    table
};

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

/// Apply the `wide` hardware-SIMD backend `#[cfg]` predicate from a single source of truth.
///
/// Includes `avx2` explicitly so `hw` and `scalar` stay mutually exclusive even if `avx2` were
/// decoupled from `sse2`. Requires `target_endian = "little"` on `aarch64` NEON because
/// `wide 1.8.0`'s NEON `u8x16::to_bitmask` assumes little-endian `vreinterpretq_u16_u8` byte
/// order.
macro_rules! cfg_hw_simd {
    (@emit [$pred:meta] hw: $($item:item)+) => {
        $(#[cfg(all(feature = "wide", $pred))] $item)+
    };
    (@emit [$pred:meta] hw_or_test: $($item:item)+) => {
        $(#[cfg(all(feature = "wide", any($pred, test)))] $item)+
    };
    (@emit [$pred:meta] scalar_or_test: $($item:item)+) => {
        $(#[cfg(all(feature = "wide", any(not($pred), test)))] $item)+
    };
    (@emit [$pred:meta] no_hw_simd_or_test: $($item:item)+) => {
        $(#[cfg(any(not(feature = "wide"), not($pred), test))] $item)+
    };
    (@emit [$pred:meta] if_hw $hw:block else $scalar:block) => {{
        #[cfg(all(feature = "wide", $pred))]
        $hw
        #[cfg(not(all(feature = "wide", $pred)))]
        $scalar
    }};
    ($($rest:tt)+) => {
        cfg_hw_simd! {
            @emit [any(
                target_feature = "avx2",
                target_feature = "sse2",
                target_feature = "simd128",
                all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "little",
                ),
            )]
            $($rest)+
        }
    };
}

cfg_hw_simd! {
    no_hw_simd_or_test:

    /// [`COUNT_CLASS_LOOKUP`] applied to both bytes of a native-endian byte pair.
    static COUNT_CLASS_LOOKUP_16: [u16; 1 << 16] = {
        let mut t = [0u16; 1 << 16];
        let mut i = 0;
        while i < t.len() {
            let [lo, hi] = (i as u16).to_ne_bytes();
            t[i] = u16::from_ne_bytes([
                COUNT_CLASS_LOOKUP[lo as usize],
                COUNT_CLASS_LOOKUP[hi as usize],
            ]);
            i += 1;
        }
        t
    };

    /// Block-skipping scalar hitcount classification for builds without `wide` or targets without
    /// a `wide` hardware SIMD backend.
    ///
    /// All-zero 32-byte blocks (the common case in sparse coverage maps) are skipped; other blocks
    /// are rewritten branchlessly two bytes at a time via [`COUNT_CLASS_LOOKUP_16`].
    #[inline]
    fn classify_counts_scalar(map: &mut [u8]) {
        const BLOCK: usize = 32;
        const WORD: usize = size_of::<usize>();
        let (blocks, remainder) = map.as_chunks_mut::<BLOCK>();
        for block in blocks {
            let (words, _) = block.as_chunks::<WORD>();
            if words.iter().fold(0, |acc, w| acc | usize::from_ne_bytes(*w)) != 0 {
                let (pairs, _) = block.as_chunks_mut::<2>();
                for pair in pairs {
                    *pair = COUNT_CLASS_LOOKUP_16[usize::from(u16::from_ne_bytes(*pair))]
                        .to_ne_bytes();
                }
            }
        }
        for byte in remainder {
            *byte = COUNT_CLASS_LOOKUP[*byte as usize];
        }
    }
}

cfg_hw_simd! {
    scalar_or_test:

    #[cfg(feature = "alloc")]
    #[inline]
    fn covmap_is_interesting_scalar<R>(
        hist: &[u8],
        map: &[u8],
        mask_initial: Option<u8>,
        novelties: Option<&mut Vec<usize>>,
    ) -> bool
    where
        R: Reducer<u8>,
    {
        if let Some(novs) = novelties {
            novs.clear();
            let mut interesting = false;
            match mask_initial {
                Some(initial) => {
                    for (i, (&history, &item)) in hist.iter().zip(map).enumerate() {
                        if item != initial && R::reduce(history, item) != history {
                            interesting = true;
                            novs.push(i);
                        }
                    }
                }
                None => {
                    for (i, (&history, &item)) in hist.iter().zip(map).enumerate() {
                        if R::reduce(history, item) != history {
                            interesting = true;
                            novs.push(i);
                        }
                    }
                }
            }
            interesting
        } else {
            match mask_initial {
                Some(initial) => hist
                    .iter()
                    .zip(map)
                    .any(|(&history, &item)| item != initial && R::reduce(history, item) != history),
                None => hist
                    .iter()
                    .zip(map)
                    .any(|(&history, &item)| R::reduce(history, item) != history),
            }
        }
    }
}

/// Apply the hardware byte-shuffle `#[cfg]` predicate from a single source of truth.
#[cfg(feature = "wide")]
macro_rules! cfg_byte_shuffle {
    (@emit [$pred:meta] shuffle_or_test: $($item:item)+) => {
        $(#[cfg(any($pred, test))] $item)+
    };
    (@emit [$pred:meta] shuffle16_or_test: $($item:item)+) => {
        $(#[cfg(any(all(not(target_feature = "avx2"), $pred), test))] $item)+
    };
    (@emit [$pred:meta] horner_or_test: $($item:item)+) => {
        $(#[cfg(any(not($pred), test))] $item)+
    };
    (@emit [$pred:meta] dispatch($map:expr)) => {{
        #[cfg(target_feature = "avx2")]
        classify_counts_impl_32($map);
        #[cfg(all(not(target_feature = "avx2"), $pred))]
        classify_counts_impl_16_shuffle($map);
        #[cfg(not($pred))]
        classify_counts_impl_16_horner($map);
    }};
    ($($rest:tt)+) => {
        cfg_byte_shuffle! {
            @emit [any(
                target_feature = "avx2",
                target_feature = "ssse3",
                target_feature = "simd128",
                all(target_arch = "aarch64", target_feature = "neon"),
            )]
            $($rest)+
        }
    };
}

cfg_hw_simd! {
    hw_or_test:

    cfg_byte_shuffle! {
        shuffle_or_test:

        /// Low-nibble hitcount lookup table for `0..=15` (derived from [`classify_count_scalar`]).
        const CLASSIFY_LO_LUT: [u8; 16] = {
            let mut t = [0u8; 16];
            let mut i = 0;
            while i < 16 {
                t[i] = classify_count_scalar(i as u8);
                i += 1;
            }
            t
        };

        /// High-nibble hitcount lookup table indexed by `v >> 4`, with entry `0` set to `0` so
        /// `0..=15` comes solely from [`CLASSIFY_LO_LUT`] (every bucket boundary `>= 16` is a multiple
        /// of 16).
        const CLASSIFY_HI_LUT: [u8; 16] = {
            let mut t = [0u8; 16];
            let mut i = 1;
            while i < 16 {
                t[i] = classify_count_scalar((i * 16) as u8);
                i += 1;
            }
            t
        };

        macro_rules! define_classify_shuffle_loop {
            ($impl_fn:ident, $vec_fn:ident, $uvec:ty, $lanes:literal) => {
                #[inline]
                fn $impl_fn(map: &mut [u8]) {
                    const BLOCK: usize = $lanes * 4;
                    let two = <$uvec>::splat(2);

                    let (blocks, rem_block) = map.as_chunks_mut::<BLOCK>();
                    for blk in blocks {
                        let (c4, _) = blk.as_chunks_mut::<$lanes>();
                        let v0 = <$uvec>::from_array(c4[0]);
                        let v1 = <$uvec>::from_array(c4[1]);
                        let v2 = <$uvec>::from_array(c4[2]);
                        let v3 = <$uvec>::from_array(c4[3]);
                        let m = v0.max(v1).max(v2.max(v3));
                        if m.max(two) != two {
                            c4[0] = *$vec_fn(v0).as_array();
                            c4[1] = *$vec_fn(v1).as_array();
                            c4[2] = *$vec_fn(v2).as_array();
                            c4[3] = *$vec_fn(v3).as_array();
                        }
                    }
                    let (chunks, remainder) = rem_block.as_chunks_mut::<$lanes>();
                    for arr in chunks {
                        let v = <$uvec>::from_array(*arr);
                        if v.max(two) != two {
                            *arr = *$vec_fn(v).as_array();
                        }
                    }
                    for byte in remainder {
                        *byte = classify_count_scalar(*byte);
                    }
                }
            };
        }
    }

    #[cfg(any(target_feature = "avx2", test))]
    const fn dup_lut16(lut: [u8; 16]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 16 {
            out[i] = lut[i];
            out[i + 16] = lut[i];
            i += 1;
        }
        out
    }

    cfg_byte_shuffle! {
        shuffle16_or_test:

        /// Two-table nibble-shuffle classification for 128-bit targets with hardware byte shuffle
        /// (`ssse3`, `simd128`, `aarch64` `neon`).
        #[inline]
        fn classify_u8x16_shuffle(v: wide::u8x16) -> wide::u8x16 {
            let lo_tbl = wide::u8x16::from_array(CLASSIFY_LO_LUT);
            let hi_tbl = wide::u8x16::from_array(CLASSIFY_HI_LUT);
            lo_tbl.shuffle_zeroing(v) | hi_tbl.shuffle(v >> 4u32)
        }

        define_classify_shuffle_loop!(
            classify_counts_impl_16_shuffle,
            classify_u8x16_shuffle,
            wide::u8x16,
            16
        );
    }

    /// Two-table in-lane nibble-shuffle classification for 256-bit `avx2`.
    ///
    /// `swizzle_half` zeroes lanes with index `>= 16` (matching `shuffle_zeroing` on `u8x16`),
    /// while `v >> 4` stays in `0..=15` so `swizzle_half_relaxed` stays exact on every backend
    /// (including the 2x `u8x16` test fallback).
    #[cfg(any(target_feature = "avx2", test))]
    #[inline]
    fn classify_u8x32_shuffle(v: wide::u8x32) -> wide::u8x32 {
        let lo_tbl = wide::u8x32::from_array(dup_lut16(CLASSIFY_LO_LUT));
        let hi_tbl = wide::u8x32::from_array(dup_lut16(CLASSIFY_HI_LUT));
        lo_tbl.swizzle_half(v.cast_signed()).cast_unsigned() | hi_tbl.swizzle_half_relaxed(v >> 4u32)
    }

    #[cfg(any(target_feature = "avx2", test))]
    define_classify_shuffle_loop!(
        classify_counts_impl_32,
        classify_u8x32_shuffle,
        wide::u8x32,
        32
    );

    cfg_byte_shuffle! {
        horner_or_test:

        /// Shift an unsigned byte threshold monotonically into signed `i8` space (`0..=255 -> -128..=127`).
        #[inline]
        const fn bias_u8(val: u8) -> i8 {
            (val ^ 0x80).cast_signed()
        }

        /// Threshold-compare classification for `sse2` targets without `ssse3` byte shuffle.
        #[inline]
        fn classify_u8x16_horner(v: wide::u8x16) -> wide::u8x16 {
            // Shift unsigned 0..=255 monotonically into signed -128..=127 once so signed `simd_gt`
            // handles all thresholds without per-threshold sign flips. Horner shift-and-subtract builds
            // 2^k - 1 using 9 vector constants (10 with `two`) instead of 15, avoiding register spills
            // on 16-register SSE2 targets.
            let sign_flip = wide::u8x16::splat(0x80);
            let one = wide::u8x16::splat(1);
            let s = (v ^ sign_flip).cast_signed();
            let mut out =
                wide::u8x16::ZERO - wide::i8x16::ZERO.simd_gt(v.cast_signed()).cast_unsigned();
            out = (out + out) - s.simd_gt(wide::i8x16::splat(bias_u8(31))).cast_unsigned();
            out = (out + out) - s.simd_gt(wide::i8x16::splat(bias_u8(15))).cast_unsigned();
            out = (out + out) - s.simd_gt(wide::i8x16::splat(bias_u8(7))).cast_unsigned();
            out = (out + out) - s.simd_gt(wide::i8x16::splat(bias_u8(3))).cast_unsigned();
            out = (out + out) - s.simd_gt(wide::i8x16::splat(bias_u8(2))).cast_unsigned();
            out = (out + out) - s.simd_gt(wide::i8x16::splat(bias_u8(1))).cast_unsigned();
            out + one + v.simd_eq(wide::u8x16::ZERO)
        }

        #[inline]
        fn classify_counts_impl_16_horner(map: &mut [u8]) {
            let two = wide::u8x16::splat(2);
            let (blocks, rem_block) = map.as_chunks_mut::<64>();
            for blk in blocks {
                let (c4, _) = blk.as_chunks_mut::<16>();
                let m = wide::u8x16::from_array(c4[0])
                    .max(wide::u8x16::from_array(c4[1]))
                    .max(wide::u8x16::from_array(c4[2]).max(wide::u8x16::from_array(c4[3])));
                if m.max(two) != two {
                    for arr in c4 {
                        let v = wide::u8x16::from_array(*arr);
                        if v.max(two) != two {
                            *arr = *classify_u8x16_horner(v).as_array();
                        }
                    }
                }
            }
            let (chunks, remainder) = rem_block.as_chunks_mut::<16>();
            for arr in chunks {
                let v = wide::u8x16::from_array(*arr);
                if v.max(two) != two {
                    *arr = *classify_u8x16_horner(v).as_array();
                }
            }
            for byte in remainder {
                *byte = classify_count_scalar(*byte);
            }
        }
    }
}

#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
fn covmap_update_history_scalar<R>(
    hist: &mut [u8],
    map: &[u8],
    initial: u8,
    base: usize,
    mut indices: Option<&mut Vec<usize>>,
) -> usize
where
    R: Reducer<u8>,
{
    let mut newly_covered = 0usize;
    for (j, (hc, &item)) in hist.iter_mut().zip(map).enumerate() {
        if item != initial {
            let old = *hc;
            let new_val = R::reduce(old, item);
            if new_val != old {
                if old == initial {
                    newly_covered += 1;
                }
                *hc = new_val;
            }
            if let Some(idxs) = indices.as_deref_mut() {
                idxs.push(base + j);
            }
        }
    }
    newly_covered
}

cfg_hw_simd! {
    hw:

    #[cfg(feature = "alloc")]
    mod hw_simd {
        use alloc::vec::Vec;

        use super::{
            Reducer, SimdReducer, VectorType, covmap_update_history_scalar, full_lane_mask,
            push_novelties_from_mask,
        };

        #[inline]
        fn reduce_lane<R, V, const MASK: bool>(h: V, m: V, initial_v: V) -> V
        where
            R: SimdReducer<V>,
            V: VectorType + Copy,
        {
            let r = R::reduce(h, m);
            if MASK {
                m.simd_eq(initial_v).select(h, r)
            } else {
                r
            }
        }

        /// Interleave loads and reductions across 4 consecutive vectors to minimize live vector
        /// registers on 8-register (`i686`) and 16-register (`x86_64` SSE2) targets.
        #[inline]
        fn block_4x_all_eq<R, V, const MASK: bool>(hc: &[u8], mc: &[u8], initial_v: V) -> bool
        where
            R: SimdReducer<V>,
            V: VectorType + Copy,
        {
            let h0 = V::from_slice(&hc[..V::N]);
            let m0 = V::from_slice(&mc[..V::N]);
            let eq0 = reduce_lane::<R, V, MASK>(h0, m0, initial_v).simd_eq(h0);
            let h1 = V::from_slice(&hc[V::N..V::N * 2]);
            let m1 = V::from_slice(&mc[V::N..V::N * 2]);
            let eq1 = reduce_lane::<R, V, MASK>(h1, m1, initial_v).simd_eq(h1);
            let acc0 = eq0.simd_and(eq1);
            let h2 = V::from_slice(&hc[V::N * 2..V::N * 3]);
            let m2 = V::from_slice(&mc[V::N * 2..V::N * 3]);
            let eq2 = reduce_lane::<R, V, MASK>(h2, m2, initial_v).simd_eq(h2);
            let h3 = V::from_slice(&hc[V::N * 3..V::N * 4]);
            let m3 = V::from_slice(&mc[V::N * 3..V::N * 4]);
            let eq3 = reduce_lane::<R, V, MASK>(h3, m3, initial_v).simd_eq(h3);
            acc0.simd_and(eq2.simd_and(eq3)).all()
        }

        #[cold]
        #[inline(never)]
        fn push_novelties_4x<R, V, const MASK: bool>(
            hc: &[u8],
            mc: &[u8],
            initial: u8,
            base: usize,
            novs: &mut Vec<usize>,
        ) where
            R: SimdReducer<V>,
            V: VectorType + Eq + Copy,
        {
            let initial_v = if MASK { V::splat(initial) } else { V::ZERO };
            for k in 0..4 {
                let off = k * V::N;
                let h = V::from_slice(&hc[off..off + V::N]);
                let m = V::from_slice(&mc[off..off + V::N]);
                let r = reduce_lane::<R, V, MASK>(h, m, initial_v);
                if r != h {
                    V::push_novelties_from_reduced(h, r, base + off, novs);
                }
            }
        }

        /// 4x-unrolled SIMD novelty predicate without allocating or collecting indices.
        #[inline]
        fn covmap_is_interesting_simd_fast<R, V, const MASK: bool>(
            hist: &[u8],
            map: &[u8],
            initial: u8,
        ) -> bool
        where
            R: SimdReducer<V>,
            V: VectorType + Eq + Copy,
        {
            let initial_v = if MASK { V::splat(initial) } else { V::ZERO };
            let mut h4 = hist.chunks_exact(V::N * 4);
            let mut m4 = map.chunks_exact(V::N * 4);
            for (hc, mc) in (&mut h4).zip(&mut m4) {
                if !block_4x_all_eq::<R, V, MASK>(hc, mc, initial_v) {
                    return true;
                }
            }
            let mut h_chunks = h4.remainder().chunks_exact(V::N);
            let mut m_chunks = m4.remainder().chunks_exact(V::N);
            for (hc, mc) in (&mut h_chunks).zip(&mut m_chunks) {
                let history = V::from_slice(hc);
                let items = V::from_slice(mc);
                if reduce_lane::<R, V, MASK>(history, items, initial_v) != history {
                    return true;
                }
            }
            for (&history, &item) in h_chunks.remainder().iter().zip(m_chunks.remainder()) {
                if (!MASK || item != initial)
                    && R::PrimitiveReducer::reduce(history, item) != history
                {
                    return true;
                }
            }
            false
        }

        /// 4x-unrolled SIMD novelty scan that outlines novelty extraction into a cold helper
        /// so the non-interesting hot loop stays spill-free on 16-register SSE2 targets.
        #[inline]
        fn covmap_is_interesting_simd_novelties<R, V, const MASK: bool>(
            hist: &[u8],
            map: &[u8],
            initial: u8,
            novs: &mut Vec<usize>,
        ) -> bool
        where
            R: SimdReducer<V>,
            V: VectorType + Eq + Copy,
        {
            novs.clear();
            let initial_v = if MASK { V::splat(initial) } else { V::ZERO };
            let mut interesting = false;
            let mut h4 = hist.chunks_exact(V::N * 4);
            let mut m4 = map.chunks_exact(V::N * 4);
            let mut base = 0usize;
            for (hc, mc) in (&mut h4).zip(&mut m4) {
                if !block_4x_all_eq::<R, V, MASK>(hc, mc, initial_v) {
                    interesting = true;
                    push_novelties_4x::<R, V, MASK>(hc, mc, initial, base, novs);
                }
                base += V::N * 4;
            }
            let mut h_chunks = h4.remainder().chunks_exact(V::N);
            let mut m_chunks = m4.remainder().chunks_exact(V::N);
            for (hc, mc) in (&mut h_chunks).zip(&mut m_chunks) {
                let history = V::from_slice(hc);
                let items = V::from_slice(mc);
                let out = reduce_lane::<R, V, MASK>(history, items, initial_v);
                if out != history {
                    interesting = true;
                    V::push_novelties_from_reduced(history, out, base, novs);
                }
                base += V::N;
            }
            for (j, (&history, &item)) in h_chunks
                .remainder()
                .iter()
                .zip(m_chunks.remainder())
                .enumerate()
            {
                if (!MASK || item != initial)
                    && R::PrimitiveReducer::reduce(history, item) != history
                {
                    interesting = true;
                    novs.push(base + j);
                }
            }
            interesting
        }

        #[inline]
        pub(super) fn covmap_is_interesting_simd_dispatch<R, V, const MASK: bool>(
            hist: &[u8],
            map: &[u8],
            initial: u8,
            novelties: Option<&mut Vec<usize>>,
        ) -> bool
        where
            R: SimdReducer<V>,
            V: VectorType + Eq + Copy,
        {
            if let Some(novs) = novelties {
                covmap_is_interesting_simd_novelties::<R, V, MASK>(hist, map, initial, novs)
            } else {
                covmap_is_interesting_simd_fast::<R, V, MASK>(hist, map, initial)
            }
        }

        /// Outlined masked variant so callers with a runtime `initial` matching
        /// `R::IDENTITY_INITIAL` keep the unmasked hot loop's register allocation and prologue
        /// untouched.
        #[inline(never)]
        pub(super) fn covmap_is_interesting_simd_masked<R, V>(
            hist: &[u8],
            map: &[u8],
            initial: u8,
            novelties: Option<&mut Vec<usize>>,
        ) -> bool
        where
            R: SimdReducer<V>,
            V: VectorType + Eq + Copy,
        {
            covmap_is_interesting_simd_dispatch::<R, V, true>(hist, map, initial, novelties)
        }

        #[inline]
        pub(super) fn covmap_update_history<R, V>(
            hist: &mut [u8],
            map: &[u8],
            initial: u8,
            mut indices: Option<&mut Vec<usize>>,
        ) -> usize
        where
            R: SimdReducer<V>,
            V: VectorType + Eq + Copy,
        {
            let initial_v = V::splat(initial);
            let full_mask = const { full_lane_mask::<V>() };
            let is_identity = R::IDENTITY_INITIAL == Some(initial);
            let mut newly_covered = 0usize;

            let mut h_chunks = hist.chunks_exact_mut(V::N);
            let mut m_chunks = map.chunks_exact(V::N);
            let mut base = 0usize;
            for (hc, mc) in (&mut h_chunks).zip(&mut m_chunks) {
                let m = V::from_slice(mc);
                let m_init = m.simd_eq(initial_v);
                if !m_init.all() {
                    let h = V::from_slice(hc);
                    let reduced = R::reduce(h, m);
                    let new_h = if is_identity {
                        reduced
                    } else {
                        m_init.select(h, reduced)
                    };
                    let unchanged = new_h.simd_eq(h);
                    if !unchanged.all() {
                        hc.copy_from_slice(&new_h.to_slice()[..V::N]);

                        // `old == initial && new_h != initial` is equivalent to
                        // `old == initial && new_h != old`; reuse `unchanged` to avoid a second
                        // comparison and run `to_bitmask` once.
                        let old_init = h.simd_eq(initial_v);
                        let newly_mask = unchanged.select(V::ZERO, old_init);
                        newly_covered +=
                            (newly_mask.to_bitmask() & full_mask).count_ones() as usize;
                    }

                    if let Some(idxs) = indices.as_deref_mut() {
                        let nz_mask = !m_init.to_bitmask() & full_mask;
                        push_novelties_from_mask(nz_mask, base, idxs);
                    }
                }
                base += V::N;
            }

            newly_covered
                + covmap_update_history_scalar::<R::PrimitiveReducer>(
                    h_chunks.into_remainder(),
                    m_chunks.remainder(),
                    initial,
                    base,
                    indices,
                )
        }
    }
}

/// Classify hitcounts in `map` in place into AFL-style power-of-two buckets (matching
/// [`COUNT_CLASS_LOOKUP`]).
///
/// Uses a two-table byte shuffle on [`wide::u8x32`] (`avx2`) and [`wide::u8x16`] (`ssse3`,
/// `simd128`, and little-endian `aarch64` `neon`), threshold comparisons on `sse2`-only targets,
/// and a block-skipping scalar lookup loop otherwise. Blocks containing only `0`, `1`, and `2`
/// (fixed points of the mapping) are skipped on the SIMD paths.
#[cfg(feature = "wide")]
#[inline]
pub fn classify_counts_simd(map: &mut [u8]) {
    cfg_hw_simd!(if_hw {
        cfg_byte_shuffle!(dispatch(map));
    } else {
        classify_counts_scalar(map);
    });
}

/// The default implementation of hitcount classification (matching [`COUNT_CLASS_LOOKUP`]).
///
/// Dispatches to `classify_counts_simd` when the `wide` feature is enabled (using a hardware SIMD
/// backend where available) and falls back to a safe zero-block-skipping scalar lookup loop
/// otherwise.
#[inline]
pub fn std_classify_counts(map: &mut [u8]) {
    #[cfg(feature = "wide")]
    classify_counts_simd(map);
    #[cfg(not(feature = "wide"))]
    classify_counts_scalar(map);
}

/// `simplify_map` naive implementaion. In most cases, this can be auto-vectorized.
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

/// The std implementation of `simplify_map`. Use the fastest implementation by benchamrk by default.
pub fn std_simplify_map(map: &mut [u8]) {
    cfg_hw_simd!(if_hw {
        #[cfg(any(
            target_feature = "avx2",
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little",
            ),
        ))]
        simplify_map_simd::<wide::u8x32>(map);
        #[cfg(not(any(
            target_feature = "avx2",
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little",
            ),
        )))]
        simplify_map_simd::<wide::u8x16>(map);
    } else {
        simplify_map_naive(map);
    });
}

/// SIMD coverage novelty check reusing an optional caller-provided `novelties` buffer (clearing
/// it first when `Some`).
///
/// The inner scan loops are bounds-check-free after a single upfront `hist[..map.len()]` slice
/// check. Lanes where `map[i] == initial` are ignored: when `R::IDENTITY_INITIAL == Some(initial)`
/// this takes the unmasked fast path with no extra per-lane instructions; otherwise `initial`
/// lanes are masked out so results match [`covmap_update_history_simd`]. On targets without a
/// `wide` hardware SIMD backend, this uses a compact scalar loop over `R::PrimitiveReducer`.
///
/// # Panics
///
/// Panics if `hist.len() < map.len()`.
#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
#[must_use]
pub fn covmap_is_interesting_simd_into<R, V>(
    hist: &[u8],
    map: &[u8],
    initial: u8,
    novelties: Option<&mut Vec<usize>>,
) -> bool
where
    R: SimdReducer<V>,
    V: VectorType + Eq + Copy,
{
    const { assert_valid_vector_lanes::<V>() };
    let hist = &hist[..map.len()];
    cfg_hw_simd!(if_hw {
        if R::IDENTITY_INITIAL == Some(initial) {
            hw_simd::covmap_is_interesting_simd_dispatch::<R, V, false>(hist, map, 0, novelties)
        } else {
            hw_simd::covmap_is_interesting_simd_masked::<R, V>(hist, map, initial, novelties)
        }
    } else {
        let mask_initial = (R::IDENTITY_INITIAL != Some(initial)).then_some(initial);
        covmap_is_interesting_scalar::<R::PrimitiveReducer>(hist, map, mask_initial, novelties)
    })
}

/// Update `hist` from `map` using portable SIMD (or a scalar loop on targets without a `wide`
/// hardware SIMD backend), optionally writing all non-`initial` indices into `indices` (clearing
/// it first when `Some`, matching [`covmap_is_interesting_simd_into`]). Returns the count of newly
/// covered entries (`old == initial && reduced != initial`).
///
/// # Panics
///
/// Panics if `hist.len() < map.len()`.
#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
#[must_use]
pub fn covmap_update_history_simd<R, V>(
    hist: &mut [u8],
    map: &[u8],
    initial: u8,
    mut indices: Option<&mut Vec<usize>>,
) -> usize
where
    R: SimdReducer<V>,
    V: VectorType + Eq + Copy,
{
    const { assert_valid_vector_lanes::<V>() };
    let hist = &mut hist[..map.len()];
    if let Some(idxs) = indices.as_deref_mut() {
        idxs.clear();
    }
    cfg_hw_simd!(if_hw {
        hw_simd::covmap_update_history::<R, V>(hist, map, initial, indices)
    } else {
        covmap_update_history_scalar::<R::PrimitiveReducer>(hist, map, initial, 0, indices)
    })
}

/// Legacy SIMD coverage map novelty check returning a freshly allocated novelty vector.
///
/// This function does **not** mask `initial` lanes; prefer [`covmap_is_interesting_simd_into`]
/// to pass an explicit `initial` value (needed whenever `initial` is not a right identity of `R`,
/// such as for [`NopReducer`]) and reuse a `novelties` buffer.
///
/// # Panics
///
/// Panics if `hist.len() < map.len()`.
///
/// # Safety
///
/// Retained as `unsafe` for backwards compatibility with earlier releases. The implementation now
/// performs an upfront bounds check and panics if `hist.len() < map.len()`; callers should still
/// ensure `hist.len() >= map.len()`.
#[cfg(all(feature = "alloc", feature = "wide"))]
#[deprecated(note = "Use covmap_is_interesting_simd_into instead")]
#[inline]
#[must_use]
pub unsafe fn covmap_is_interesting_simd<R, V>(
    hist: &[u8],
    map: &[u8],
    collect_novelties: bool,
) -> (bool, Vec<usize>)
where
    R: SimdReducer<V>,
    V: VectorType + Eq + Copy,
{
    const { assert_valid_vector_lanes::<V>() };
    let hist = &hist[..map.len()];
    let mut novelties = vec![];
    let nov_arg = collect_novelties.then_some(&mut novelties);
    let interesting = cfg_hw_simd!(if_hw {
        hw_simd::covmap_is_interesting_simd_dispatch::<R, V, false>(hist, map, 0, nov_arg)
    } else {
        covmap_is_interesting_scalar::<R::PrimitiveReducer>(hist, map, None, nov_arg)
    });
    (interesting, novelties)
}

/// Coverage map insteresting naive implementation. Do not use it unless you have strong reasons to do.
///
/// # Safety
///
/// The caller must ensure that `hist.len() >= map.len()` so all reads from `hist`
/// performed by this function remain in-bounds.
#[cfg(feature = "alloc")]
#[must_use]
pub unsafe fn covmap_is_interesting_naive<R>(
    hist: &[u8],
    map: &[u8],
    collect_novelties: bool,
) -> (bool, Vec<usize>)
where
    R: Reducer<u8>,
{
    debug_assert!(hist.len() >= map.len());

    let mut novelties = vec![];
    let mut interesting = false;
    let initial = 0;
    if collect_novelties {
        for (i, item) in map.iter().enumerate().filter(|(_, item)| **item != initial) {
            let existing = unsafe { *hist.get_unchecked(i) };
            let reduced = R::reduce(existing, *item);
            if existing != reduced {
                interesting = true;
                novelties.push(i);
            }
        }
    } else {
        for (i, item) in map.iter().enumerate().filter(|(_, item)| **item != initial) {
            let existing = unsafe { *hist.get_unchecked(i) };
            let reduced = R::reduce(existing, *item);
            if existing != reduced {
                interesting = true;
                break;
            }
        }
    }

    (interesting, novelties)
}

#[cfg(all(test, feature = "wide"))]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "alloc")]
    fn test_simplify_map() {
        let mut map_naive = vec![0u8, 1u8, 0u8, 5u8, 0u8, 0u8, 255u8, 0u8];
        map_naive.resize(64, 0);
        map_naive[33] = 42;
        let mut map_simd = map_naive.clone();

        simplify_map_naive(&mut map_naive);
        std_simplify_map(&mut map_simd);

        assert_eq!(map_naive, map_simd);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[expect(deprecated)]
    #[should_panic(expected = "out of range")]
    fn test_novelties_bounds_checked() {
        let mut out = Vec::new();
        <wide::u8x16 as VectorType>::novelties(&[], &[], 0, &mut out);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[expect(deprecated)]
    #[should_panic(expected = "out of range")]
    fn test_novelties_u8x32_overflow_checked() {
        let mut out = Vec::new();
        <wide::u8x32 as VectorType>::novelties(&[0u8; 32], &[0u8; 32], usize::MAX, &mut out);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[expect(deprecated)]
    fn test_novelties_u8x32_both_halves() {
        let hist = [1u8; 32];
        let mut map = [1u8; 32];
        map[3] = 2;
        map[27] = 9;
        let mut out = Vec::new();
        <wide::u8x32 as VectorType>::novelties(&hist, &map, 0, &mut out);
        assert_eq!(out, vec![3, 27]);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn test_classify_counts_scalar_all_byte_pairs() {
        let mut map: Vec<u8> = (0..=u16::MAX).flat_map(u16::to_ne_bytes).collect();
        let expected: Vec<u8> = map.iter().map(|&b| classify_count_scalar(b)).collect();
        classify_counts_scalar(&mut map);
        assert_eq!(map, expected);
    }

    #[test]
    fn test_classify_counts_all_impls() {
        type ClassifyFn = fn(&mut [u8]);
        let impls: [(&str, ClassifyFn); 6] = [
            ("std", std_classify_counts),
            ("simd", classify_counts_simd),
            ("u8x16_shuffle", classify_counts_impl_16_shuffle),
            ("u8x16_horner", classify_counts_impl_16_horner),
            ("u8x32", classify_counts_impl_32),
            ("scalar", classify_counts_scalar),
        ];

        for (range, bucket) in [
            (0..=0usize, 0u8),
            (1..=1, 1),
            (2..=2, 2),
            (3..=3, 4),
            (4..=7, 8),
            (8..=15, 16),
            (16..=31, 32),
            (32..=127, 64),
            (128..=255, 128),
        ] {
            assert!(COUNT_CLASS_LOOKUP[range].iter().all(|&b| b == bucket));
        }

        for (name, classify) in impls {
            let mut actual = [0u8; 256];
            let mut expected = [0u8; 256];
            for i in 0..256 {
                actual[i] = i as u8;
                expected[i] = classify_count_scalar(i as u8);
            }
            classify(&mut actual);
            assert_eq!(actual, expected, "{name}: exhaustive mismatch");

            for len in [
                0usize, 1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257,
            ] {
                let mut input = [0u8; 257];
                let mut exp = [0u8; 257];
                for i in 0..len {
                    let v = ((i * 37 + 13) % 256) as u8;
                    input[i] = v;
                    exp[i] = classify_count_scalar(v);
                }
                classify(&mut input[..len]);
                assert_eq!(&input[..len], &exp[..len], "{name}: mismatch for len={len}");
            }

            // `<= 2` fast-skip path: all fixed points, then a single `3` byte at sub-chunk edges.
            let mut all_small = [0u8; 256];
            for (i, slot) in all_small.iter_mut().enumerate() {
                *slot = (i % 3) as u8;
            }
            let expected_small = all_small;
            classify(&mut all_small);
            assert_eq!(all_small, expected_small, "{name}: fixed-point mismatch");

            for offset in [0usize, 15, 16, 31, 32, 47, 48, 63, 64, 95, 96, 127] {
                let mut input = [2u8; 128];
                input[offset] = 3;
                let mut exp = [2u8; 128];
                exp[offset] = 4;
                classify(&mut input);
                assert_eq!(input, exp, "{name}: fast-skip failed at offset={offset}");
            }
        }
    }

    #[cfg(feature = "alloc")]
    fn assert_is_interesting_matches_scalar<R, V>(hist: &[u8], map: &[u8], initial: u8, name: &str)
    where
        R: SimdReducer<V>,
        V: VectorType + Eq + Copy,
    {
        let mut expected_novs = Vec::new();
        for (i, (&h, &m)) in hist[..map.len()].iter().zip(map).enumerate() {
            if m != initial && R::PrimitiveReducer::reduce(h, m) != h {
                expected_novs.push(i);
            }
        }
        let expected = !expected_novs.is_empty();

        let got_fast = covmap_is_interesting_simd_into::<R, V>(hist, map, initial, None);
        assert_eq!(
            got_fast,
            expected,
            "{name} init={initial} len={} fast mismatch",
            map.len()
        );

        let mut novs = vec![999usize, 1000];
        let got_nov = covmap_is_interesting_simd_into::<R, V>(hist, map, initial, Some(&mut novs));
        assert_eq!(
            got_nov,
            expected,
            "{name} init={initial} len={} nov mismatch",
            map.len()
        );
        assert_eq!(
            novs,
            expected_novs,
            "{name} init={initial} len={} novelties mismatch",
            map.len()
        );

        let mask_initial = (R::IDENTITY_INITIAL != Some(initial)).then_some(initial);
        let mut scalar_novs = vec![777usize];
        assert_eq!(
            covmap_is_interesting_scalar::<R::PrimitiveReducer>(
                &hist[..map.len()],
                map,
                mask_initial,
                Some(&mut scalar_novs),
            ),
            expected
        );
        assert_eq!(scalar_novs, expected_novs);
        assert_eq!(
            covmap_is_interesting_scalar::<R::PrimitiveReducer>(
                &hist[..map.len()],
                map,
                mask_initial,
                None,
            ),
            expected
        );
    }

    #[cfg(feature = "alloc")]
    fn check_all_reducers_for_vec<V>(vname: &str)
    where
        V: VectorType + Eq + Copy + HasMax + HasMin + BitOr<Output = V> + BitAnd<Output = V>,
    {
        for len in [0usize, 1, 15, 16, 31, 32, 33, 64, 127, 128, 129, 260] {
            // Span full 0..=255 range (including >= 128) and pad `hist` so `hist.len() > map.len()`.
            let mut hist: Vec<u8> = (0..len + 7).map(|i| ((i * 53 + 120) % 256) as u8).collect();
            let map: Vec<u8> = (0..len)
                .map(|i| {
                    if i.is_multiple_of(13) {
                        ((i * 97 + 19) % 256) as u8
                    } else {
                        hist[i]
                    }
                })
                .collect();

            for initial in [0u8, 1, 0x80, 0xff] {
                let mut masked_map = map.clone();
                for (i, b) in masked_map.iter_mut().enumerate() {
                    if i.is_multiple_of(5) {
                        *b = initial;
                    }
                }
                assert_is_interesting_matches_scalar::<SimdMaxReducer, V>(
                    &hist,
                    &masked_map,
                    initial,
                    vname,
                );
                assert_is_interesting_matches_scalar::<SimdMinReducer, V>(
                    &hist,
                    &masked_map,
                    initial,
                    vname,
                );
                assert_is_interesting_matches_scalar::<SimdOrReducer, V>(
                    &hist,
                    &masked_map,
                    initial,
                    vname,
                );
                assert_is_interesting_matches_scalar::<SimdAndReducer, V>(
                    &hist,
                    &masked_map,
                    initial,
                    vname,
                );
                assert_is_interesting_matches_scalar::<NopReducer, V>(
                    &hist,
                    &masked_map,
                    initial,
                    vname,
                );
            }

            // Non-interesting `map != hist` with values crossing 0x7f/0x80 (and `novs.clear()`).
            let hi = vec![0x80u8; len];
            let lo = vec![0x7fu8; len];
            let mut novs = vec![42usize];
            assert!(!covmap_is_interesting_simd_into::<SimdMaxReducer, V>(
                &hi,
                &lo,
                0,
                Some(&mut novs)
            ));
            assert_eq!(novs, [] as [usize; 0]);
            novs.push(42);
            assert!(!covmap_is_interesting_simd_into::<SimdMinReducer, V>(
                &lo,
                &hi,
                0xff,
                Some(&mut novs)
            ));
            assert_eq!(novs, [] as [usize; 0]);
            let or_h = vec![0xf0u8; len];
            let or_m = vec![0x80u8; len];
            assert!(!covmap_is_interesting_simd_into::<SimdOrReducer, V>(
                &or_h,
                &or_m,
                0,
                Some(&mut novs)
            ));
            assert!(!covmap_is_interesting_simd_into::<SimdAndReducer, V>(
                &or_m,
                &or_h,
                0xff,
                Some(&mut novs)
            ));

            // `NopReducer` with `initial = 0`: unhit lanes stay non-interesting even when hist != 0.
            let zeros = vec![0u8; len];
            novs.push(42);
            assert!(!covmap_is_interesting_simd_into::<NopReducer, V>(
                &hist,
                &zeros,
                0,
                Some(&mut novs)
            ));
            assert_eq!(novs, [] as [usize; 0]);

            // `Min` with `initial = 0x80` and `u8::MAX` flaky lanes, and `Max` with `initial = 0x80`
            // after `reset()` to 0.
            hist.fill(u8::MAX);
            assert!(!covmap_is_interesting_simd_into::<SimdMinReducer, V>(
                &hist, &hi, 0x80, None
            ));
            hist.fill(0);
            assert!(!covmap_is_interesting_simd_into::<SimdMaxReducer, V>(
                &hist, &hi, 0x80, None
            ));

            // Unsigned boundary novelty: 0x7f -> 0x80 for Max, 0x80 -> 0x7f for Min.
            if len > 0 {
                let idx = len - 1;
                let mut m = lo.clone();
                m[idx] = 0x80;
                assert_is_interesting_matches_scalar::<SimdMaxReducer, V>(&lo, &m, 0, vname);
                let mut m = hi.clone();
                m[idx] = 0x7f;
                assert_is_interesting_matches_scalar::<SimdMinReducer, V>(&hi, &m, 0xff, vname);
            }
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn test_covmap_is_interesting_simd_into_reducers() {
        check_all_reducers_for_vec::<wide::u8x16>("u8x16");
        check_all_reducers_for_vec::<wide::u8x32>("u8x32");

        // Legacy `covmap_is_interesting_simd` preserves unmasked behavior.
        let hist = [5u8; 32];
        let map = [0u8; 32];
        // # Safety
        // `hist.len() == map.len()`.
        #[expect(deprecated)]
        let (interesting, novs) =
            unsafe { covmap_is_interesting_simd::<NopReducer, wide::u8x16>(&hist, &map, true) };
        assert!(interesting);
        assert_eq!(novs.len(), 32);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[should_panic(expected = "out of range")]
    fn test_covmap_is_interesting_simd_into_short_hist_panics() {
        let _ = covmap_is_interesting_simd_into::<SimdMaxReducer, wide::u8x16>(
            &[0u8; 4], &[0u8; 5], 0, None,
        );
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[should_panic(expected = "out of range")]
    fn test_covmap_update_history_simd_short_hist_panics() {
        let mut hist = [0u8; 4];
        let _ = covmap_update_history_simd::<SimdMaxReducer, wide::u8x16>(
            &mut hist, &[0u8; 5], 0, None,
        );
    }

    #[cfg(feature = "alloc")]
    fn assert_update_history_matches_scalar<PR, SR, V>(initial: u8, name: &str)
    where
        PR: Reducer<u8>,
        SR: SimdReducer<V>,
        V: VectorType + Eq + Copy,
    {
        for len in [0usize, 1, 15, 16, 31, 32, 33, 64, 129, 257] {
            // Pad `hist` with 5 sentinel bytes to verify `hist.len() > map.len()` stays untouched.
            let mut h_simd_idx: Vec<u8> = (0..len)
                .map(|i| {
                    if i.is_multiple_of(5) {
                        initial
                    } else {
                        ((i * 41 + 128) % 256) as u8
                    }
                })
                .collect();
            h_simd_idx.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
            let mut h_simd_no_idx = h_simd_idx.clone();
            let mut h_scalar = h_simd_idx.clone();
            let map: Vec<u8> = (0..len)
                .map(|i| {
                    if i.is_multiple_of(3) {
                        ((i * 73 + 1) % 256) as u8
                    } else {
                        initial
                    }
                })
                .collect();

            let mut idx_scalar = Vec::new();
            let mut cov_scalar = 0usize;
            for (i, &v) in map.iter().enumerate() {
                if v != initial {
                    let old = h_scalar[i];
                    let nv = PR::reduce(old, v);
                    if old == initial && nv != initial {
                        cov_scalar += 1;
                    }
                    h_scalar[i] = nv;
                    idx_scalar.push(i);
                }
            }

            // Pre-populate to confirm `covmap_update_history_simd` clears `indices` before filling.
            let mut idx_simd = vec![usize::MAX];
            let cov_simd = covmap_update_history_simd::<SR, V>(
                &mut h_simd_idx,
                &map,
                initial,
                Some(&mut idx_simd),
            );
            assert_eq!(
                cov_simd, cov_scalar,
                "{name} init={initial} len={len} cov mismatch"
            );
            assert_eq!(
                h_simd_idx, h_scalar,
                "{name} init={initial} len={len} hist mismatch"
            );
            assert_eq!(
                idx_simd, idx_scalar,
                "{name} init={initial} len={len} indices mismatch"
            );

            let cov_no_idx =
                covmap_update_history_simd::<SR, V>(&mut h_simd_no_idx, &map, initial, None);
            assert_eq!(
                cov_no_idx, cov_scalar,
                "{name} init={initial} len={len} no-idx cov mismatch"
            );
            assert_eq!(
                h_simd_no_idx, h_scalar,
                "{name} init={initial} len={len} no-idx hist mismatch"
            );

            // Re-applying the same map (all `new_h == h` for idempotent reducers) must still
            // record every non-initial index while reporting 0 newly covered entries.
            let mut idx_again = Vec::new();
            let cov_again = covmap_update_history_simd::<SR, V>(
                &mut h_simd_idx,
                &map,
                initial,
                Some(&mut idx_again),
            );
            assert_eq!(cov_again, 0, "{name} init={initial} len={len} repeat cov");
            assert_eq!(
                idx_again, idx_scalar,
                "{name} init={initial} len={len} repeat indices"
            );
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn test_covmap_update_history_simd_matches_scalar() {
        for initial in [0u8, 1, 0x80, 0xff] {
            assert_update_history_matches_scalar::<MaxReducer, SimdMaxReducer, wide::u8x32>(
                initial,
                "max/u8x32",
            );
            assert_update_history_matches_scalar::<MaxReducer, SimdMaxReducer, wide::u8x16>(
                initial,
                "max/u8x16",
            );
            assert_update_history_matches_scalar::<MinReducer, SimdMinReducer, wide::u8x32>(
                initial,
                "min/u8x32",
            );
            assert_update_history_matches_scalar::<MinReducer, SimdMinReducer, wide::u8x16>(
                initial,
                "min/u8x16",
            );
            assert_update_history_matches_scalar::<OrReducer, SimdOrReducer, wide::u8x32>(
                initial, "or/u8x32",
            );
            assert_update_history_matches_scalar::<OrReducer, SimdOrReducer, wide::u8x16>(
                initial, "or/u8x16",
            );
            assert_update_history_matches_scalar::<AndReducer, SimdAndReducer, wide::u8x32>(
                initial,
                "and/u8x32",
            );
            assert_update_history_matches_scalar::<AndReducer, SimdAndReducer, wide::u8x16>(
                initial,
                "and/u8x16",
            );
            assert_update_history_matches_scalar::<NopReducer, NopReducer, wide::u8x32>(
                initial,
                "nop/u8x32",
            );
            assert_update_history_matches_scalar::<NopReducer, NopReducer, wide::u8x16>(
                initial,
                "nop/u8x16",
            );
        }
    }

    /// Minimal custom [`VectorType`] relying on all default trait methods (`novelties`, `splat`,
    /// `simd_and`, `to_bitmask`, `all`, `push_novelties_from_reduced`), with optional trailing
    /// padding in `to_slice`.
    #[cfg(feature = "alloc")]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct DummyVec<const N: usize, const STORAGE: usize>([u8; STORAGE]);

    #[cfg(feature = "alloc")]
    impl<const N: usize, const STORAGE: usize> DummyVec<N, STORAGE> {
        const fn filled(val: u8) -> Self {
            let mut buf = [0xffu8; STORAGE];
            let mut i = 0;
            while i < N {
                buf[i] = val;
                i += 1;
            }
            Self(buf)
        }
    }

    #[cfg(feature = "alloc")]
    impl<const N: usize, const STORAGE: usize> BitOr for DummyVec<N, STORAGE> {
        type Output = Self;

        fn bitor(self, rhs: Self) -> Self {
            let mut out = [0xffu8; STORAGE];
            for ((o, &a), &b) in out[..N].iter_mut().zip(&self.0[..N]).zip(&rhs.0[..N]) {
                *o = a | b;
            }
            Self(out)
        }
    }

    #[cfg(feature = "alloc")]
    impl<const N: usize, const STORAGE: usize> VectorType for DummyVec<N, STORAGE> {
        const N: usize = N;
        const ZERO: Self = Self::filled(0);
        const ONE: Self = Self::filled(1);
        const EIGHTY: Self = Self::filled(0x80);

        fn from_slice(arr: &[u8]) -> Self {
            let mut buf = [0xffu8; STORAGE];
            buf[..N].copy_from_slice(&arr[..N]);
            Self(buf)
        }

        fn select(self, lhs: Self, rhs: Self) -> Self {
            let mut out = [0xffu8; STORAGE];
            for (i, slot) in out[..N].iter_mut().enumerate() {
                *slot = if self.0[i] == 0xff {
                    lhs.0[i]
                } else {
                    rhs.0[i]
                };
            }
            Self(out)
        }

        fn simd_eq(self, rhs: Self) -> Self {
            let mut out = [0xffu8; STORAGE];
            for (i, slot) in out[..N].iter_mut().enumerate() {
                *slot = if self.0[i] == rhs.0[i] { 0xff } else { 0 };
            }
            Self(out)
        }

        fn to_slice(&self) -> &[u8] {
            &self.0
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn test_custom_vector_type_defaults_and_n64() {
        type V64 = DummyVec<64, 64>;
        type V7Padded = DummyVec<7, 12>;

        // Default `splat`, `simd_and`, `to_bitmask`, `all` on N = 64 (including lane 63 / u64::MAX).
        assert_eq!(V64::splat(0xff).to_bitmask(), u64::MAX);
        assert!(V64::splat(0xff).all());
        assert_eq!(V64::ZERO.to_bitmask(), 0);
        assert!(!V64::ZERO.all());
        let mut raw = [0u8; 64];
        raw[0] = 0xff;
        raw[63] = 0xff;
        let v = V64::from_slice(&raw);
        assert_eq!(v.to_bitmask(), 1u64 | (1u64 << 63));
        assert!(!v.all());
        assert_eq!(v.simd_and(V64::splat(0x0f)).to_slice()[63], 0x0f);

        // Trailing 0xFF bytes past `Self::N` in `to_slice()` must be ignored by `to_bitmask`,
        // `all`, and `simplify_map_simd`.
        assert_eq!(V7Padded::ZERO.to_bitmask(), 0);
        assert!(!V7Padded::ZERO.all());
        assert_eq!(V7Padded::splat(0xff).to_bitmask(), (1u64 << 7) - 1);
        assert!(V7Padded::splat(0xff).all());
        assert!(!V7Padded::from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]).all());

        let mut simp_padded: Vec<u8> = (0u8..20)
            .map(|i| if i.is_multiple_of(3) { 0 } else { i })
            .collect();
        let mut simp_expected = simp_padded.clone();
        simplify_map_simd::<V7Padded>(&mut simp_padded);
        simplify_map_naive(&mut simp_expected);
        assert_eq!(simp_padded, simp_expected);

        // Exercise 4x64 block + 1x64 tail + remainder (len = 325) with both Nop and Or reducers.
        let hist: Vec<u8> = (0usize..325).map(|i| ((i * 29) % 256) as u8).collect();
        let mut map = hist.clone();
        for pos in [0usize, 63, 127, 255, 319, 324] {
            map[pos] ^= 0x01;
        }
        map[10] = 0;
        assert_is_interesting_matches_scalar::<NopReducer, V64>(&hist, &map, 0, "nop/v64");
        assert_is_interesting_matches_scalar::<OrReducer, V64>(&hist, &map, 0, "or/v64");
        assert_is_interesting_matches_scalar::<NopReducer, V7Padded>(&hist, &map, 0, "nop/v7");

        assert_update_history_matches_scalar::<OrReducer, OrReducer, V64>(0, "or/v64");
        assert_update_history_matches_scalar::<NopReducer, NopReducer, V64>(0x80, "nop/v64");
        assert_update_history_matches_scalar::<NopReducer, NopReducer, V7Padded>(0, "nop/v7");

        // Deprecated default `novelties` preserves `max` semantics over `base..base + N`.
        let mut legacy_novs = Vec::new();
        #[expect(deprecated)]
        V7Padded::novelties(
            &[0, 5, 2, 3, 4, 5, 6, 7, 0],
            &[9, 5, 3, 1, 4, 9, 6, 8, 9],
            1,
            &mut legacy_novs,
        );
        assert_eq!(legacy_novs, vec![2, 5, 7]);
    }

    #[test]
    fn test_swap_bitmask_u16_bytes_and_vector_to_bitmask() {
        // Basic edge values and exact byte swap within each 16-bit lane (u8x16, u8x32, u8x64).
        assert_eq!(swap_bitmask_u16_bytes(0), 0);
        assert_eq!(swap_bitmask_u16_bytes(u64::MAX), u64::MAX);
        assert_eq!(
            swap_bitmask_u16_bytes(0x0000_0000_0000_aabb),
            u64::from(0xaabb_u16.swap_bytes())
        );
        assert_eq!(
            swap_bitmask_u16_bytes(0x0000_0000_ccdd_aabb),
            0x0000_0000_ddcc_bbaa
        );
        assert_eq!(
            swap_bitmask_u16_bytes(0x0102_0304_0506_0708),
            0x0201_0403_0605_0807
        );

        // Every bit `0..64` swaps between low and high bytes of its 16-bit chunk (`bit ^ 8`).
        for bit in 0u32..64 {
            let swapped = 1u64 << (bit ^ 8);
            assert_eq!(swap_bitmask_u16_bytes(swapped), 1u64 << bit);
            assert_eq!(swap_bitmask_u16_bytes(1u64 << bit), swapped);
        }

        // Simulate `wide 1.8.0`'s big-endian NEON `u8x16::to_bitmask`:
        // `out[i] = (msb << (i % 8))`, interleaved via `[0, 8, 1, 9, ..., 7, 15]`,
        // then reinterpreted as big-endian `[u16; 8]` and summed.
        let sim_aarch64_be_u8x16 = |lanes: [u8; 16]| -> u16 {
            let selectbit: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
            let table: [usize; 16] = [0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15];
            let mut out = [0u8; 16];
            for i in 0..16 {
                if lanes[i] & 0x80 != 0 {
                    out[i] = selectbit[i];
                }
            }
            let mut r = [0u8; 16];
            for i in 0..16 {
                r[i] = out[table[i]];
            }
            let mut sum = 0u16;
            for &pair in r.as_chunks::<2>().0 {
                sum = sum.wrapping_add(u16::from_be_bytes(pair));
            }
            sum
        };

        for lane in 0..16 {
            let mut arr = [0u8; 16];
            arr[lane] = 0xff;
            let raw_be = u64::from(sim_aarch64_be_u8x16(arr));
            assert_eq!(swap_bitmask_u16_bytes(raw_be), 1u64 << lane);
            assert_eq!(
                <wide::u8x16 as VectorType>::to_bitmask(wide::u8x16::from_array(arr)),
                1u64 << lane
            );
        }

        for lane in 0..32 {
            let mut arr = [0u8; 32];
            arr[lane] = 0xff;
            let lo = u64::from(sim_aarch64_be_u8x16(arr[..16].try_into().unwrap()));
            let hi = u64::from(sim_aarch64_be_u8x16(arr[16..].try_into().unwrap()));
            assert_eq!(swap_bitmask_u16_bytes(lo | (hi << 16)), 1u64 << lane);
            assert_eq!(
                <wide::u8x32 as VectorType>::to_bitmask(wide::u8x32::from_array(arr)),
                1u64 << lane
            );
        }
    }
}

#[cfg(test)]
mod classify_unconditional_tests {
    use super::*;

    #[test]
    fn test_std_classify_counts_exhaustive_and_unaligned() {
        let mut all = [0u8; 256];
        for (i, slot) in all.iter_mut().enumerate() {
            *slot = i as u8;
        }
        std_classify_counts(&mut all);
        assert_eq!(all, COUNT_CLASS_LOOKUP);

        for start in [0usize, 1] {
            for len in [0usize, 1, 2, 15, 31, 32, 33, 64, 65] {
                let mut buf = [0u8; 80];
                for i in 0..len {
                    buf[start + i] = ((i * 37 + 13) % 256) as u8;
                }
                std_classify_counts(&mut buf[start..start + len]);
                for i in 0..len {
                    let raw = ((i * 37 + 13) % 256) as u8;
                    assert_eq!(buf[start + i], COUNT_CLASS_LOOKUP[raw as usize]);
                }
            }
        }
    }
}

#[cfg(all(test, feature = "alloc"))]
mod non_initial_tests {
    use super::*;

    #[test]
    fn test_count_non_initial() {
        for len in [0usize, 1, 15, 31, 32, 33, 64, 127, 128, 129, 255, 256, 300] {
            let mut data = vec![0u8; len];
            assert_eq!(count_non_initial(&data, 0), 0);
            for pos in [0usize, 1, 31, 32, 63, 127, 128, 255, len.saturating_sub(1)] {
                if pos < len {
                    data.fill(0);
                    data[pos] = 7;
                    assert_eq!(count_non_initial(&data, 0), 1, "len={len} pos={pos}");
                }
            }
            if len > 2 {
                data.fill(5);
                data[1] = 9;
                data[len - 1] = 9;
                assert_eq!(count_non_initial(&data, 5), 2, "len={len}");
            }
            // All non-initial across > 255 entries ensures the per-chunk `u8` counter never overflows.
            data.fill(1);
            assert_eq!(count_non_initial(&data, 0), len as u64, "len={len} all");
        }

        // Wider integer types and a > 8-byte element type.
        let mut d16 = vec![0x1234u16; 300];
        d16[0] = 0;
        d16[299] = 0xffff;
        assert_eq!(count_non_initial(&d16, 0x1234), 2);
        assert_eq!(count_non_initial(&d16, 0x9999), 300);

        let mut d32 = vec![0u32; 300];
        d32[127] = 1;
        d32[128] = 2;
        assert_eq!(count_non_initial(&d32, 0), 2);

        let mut d64 = vec![u64::MAX; 300];
        d64[200] = 0;
        assert_eq!(count_non_initial(&d64, u64::MAX), 1);

        let mut big = vec![[0u8; 64]; 10];
        big[3][63] = 1;
        assert_eq!(count_non_initial(&big, [0u8; 64]), 1);
    }
}
