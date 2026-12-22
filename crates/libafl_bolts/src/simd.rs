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

    /// Optional right-identity byte `id` (`reduce(h, id) == h` for all `h: u8`).
    /// When `initial == Some(id)`, SIMD novelty checks take the unmasked fast path.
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
#[inline]
const fn full_lane_mask<V: VectorType>() -> u64 {
    assert!(V::N > 0 && V::N <= 64, "VectorType::N must be in 1..=64");
    u64::MAX >> (64 - V::N)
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
        let _ = const { full_lane_mask::<Self>() };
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
        let _ = const { full_lane_mask::<Self>() };
        Self::from_slice(&[val; 64][..Self::N])
    }

    /// Lane-wise bitwise AND.
    #[must_use]
    #[inline]
    fn simd_and(self, rhs: Self) -> Self {
        let _ = const { full_lane_mask::<Self>() };
        let mut buf = [0u8; 64];
        for ((out, &x), &y) in buf[..Self::N]
            .iter_mut()
            .zip(&self.to_slice()[..Self::N])
            .zip(&rhs.to_slice()[..Self::N])
        {
            *out = x & y;
        }
        Self::from_slice(&buf[..Self::N])
    }

    /// Extract a bitmask from a lane-wise mask vector (each lane `0x00` or `0xFF`).
    #[must_use]
    #[inline]
    fn to_bitmask(self) -> u64 {
        let _ = const { full_lane_mask::<Self>() };
        self.to_slice()[..Self::N]
            .iter()
            .enumerate()
            .fold(0u64, |m, (i, &b)| m | (u64::from(b >> 7) << i))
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

/// Work around `wide 1.8.0`'s big-endian `aarch64` NEON `u8x16::to_bitmask` swapping each
/// 16-bit chunk's low and high bytes (`0..8` vs `8..16`).
#[cfg(feature = "wide")]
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
                Self::push_novelties_from_reduced(hist_v, map_v.max(hist_v), base, novelties);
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
                if cfg!(all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "big",
                )) {
                    swap_bitmask_u16_bytes(mask)
                } else {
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

/// AFL-style hitcount bucket lookup table mapping each `u8` count to its power-of-two class
/// (`0`, `1`, `2`, `4`, `8`, `16`, `32`, `64`, or `128`).
pub static COUNT_CLASS_LOOKUP: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        table[i] = match i as u8 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            4..=7 => 8,
            8..=15 => 16,
            16..=31 => 32,
            32..=127 => 64,
            128..=255 => 128,
        };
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

/// Whether `wide` has a hardware SIMD backend on this target (`aarch64` NEON requires
/// `target_endian = "little"` because `wide 1.8.0`'s NEON `to_bitmask` assumes little-endian).
#[cfg(feature = "wide")]
const HAS_HW_SIMD: bool = cfg!(any(
    target_feature = "avx2",
    target_feature = "sse2",
    target_feature = "simd128",
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little",
    ),
));

#[cfg(feature = "wide")]
const HAS_BYTE_SHUFFLE: bool = cfg!(any(
    target_feature = "avx2",
    target_feature = "ssse3",
    target_feature = "simd128",
    all(target_arch = "aarch64", target_feature = "neon"),
));

#[cfg(feature = "wide")]
const HAS_WIDE_32: bool = cfg!(any(
    target_feature = "avx2",
    all(target_arch = "aarch64", target_feature = "neon"),
));

/// Zero-block-skipping scalar hitcount classifier via [`COUNT_CLASS_LOOKUP`].
#[inline]
fn classify_counts_scalar(map: &mut [u8]) {
    const WORD: usize = size_of::<usize>();
    let (blocks, remainder) = map.as_chunks_mut::<32>();
    for block in blocks {
        let (words, _) = block.as_chunks::<WORD>();
        if words
            .iter()
            .fold(0, |acc, w| acc | usize::from_ne_bytes(*w))
            != 0
        {
            for byte in block.iter_mut() {
                *byte = COUNT_CLASS_LOOKUP[*byte as usize];
            }
        }
    }
    for byte in remainder {
        *byte = COUNT_CLASS_LOOKUP[*byte as usize];
    }
}

#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
fn covmap_is_interesting_scalar<R: Reducer<u8>>(
    hist: &[u8],
    map: &[u8],
    mask_initial: Option<u8>,
    novelties: Option<&mut Vec<usize>>,
) -> bool {
    let is_novel = |h: u8, m: u8| mask_initial != Some(m) && R::reduce(h, m) != h;
    if let Some(novs) = novelties {
        novs.clear();
        for (i, (&h, &m)) in hist.iter().zip(map).enumerate() {
            if is_novel(h, m) {
                novs.push(i);
            }
        }
        !novs.is_empty()
    } else {
        hist.iter().zip(map).any(|(&h, &m)| is_novel(h, m))
    }
}

/// 4x-unrolled block-skipping SIMD hitcount classifier (`<= 2` blocks are skipped unchanged).
#[cfg(feature = "wide")]
#[inline]
fn classify_counts_chunks<V, const CHECK_EACH: bool>(map: &mut [u8], classify_vec: impl Fn(V) -> V)
where
    V: VectorType + HasMax + Copy + Eq,
{
    let two = V::splat(2);
    let mut blocks = map.chunks_exact_mut(V::N * 4);
    for blk in &mut blocks {
        let v0 = V::from_slice(&blk[..V::N]);
        let v1 = V::from_slice(&blk[V::N..V::N * 2]);
        let v2 = V::from_slice(&blk[V::N * 2..V::N * 3]);
        let v3 = V::from_slice(&blk[V::N * 3..V::N * 4]);
        if v0.max_(v1).max_(v2.max_(v3)).max_(two) != two {
            for chunk in blk.chunks_exact_mut(V::N) {
                let v = V::from_slice(chunk);
                if !CHECK_EACH || v.max_(two) != two {
                    chunk.copy_from_slice(&classify_vec(v).to_slice()[..V::N]);
                }
            }
        }
    }
    let mut chunks = blocks.into_remainder().chunks_exact_mut(V::N);
    for chunk in &mut chunks {
        let v = V::from_slice(chunk);
        if v.max_(two) != two {
            chunk.copy_from_slice(&classify_vec(v).to_slice()[..V::N]);
        }
    }
    for byte in chunks.into_remainder() {
        *byte = COUNT_CLASS_LOOKUP[*byte as usize];
    }
}

/// Low-nibble (`0..=15`) and high-nibble (`v >> 4`, with slot 0 zeroed) hitcount LUTs.
#[cfg(feature = "wide")]
const CLASSIFY_LO_LUT: [u8; 16] = [0, 1, 2, 4, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16];
#[cfg(feature = "wide")]
const CLASSIFY_HI_LUT: [u8; 16] = [
    0, 32, 64, 64, 64, 64, 64, 64, 128, 128, 128, 128, 128, 128, 128, 128,
];

#[cfg(feature = "wide")]
const fn dup_lut16(lut: [u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.split_at_mut(16).0.copy_from_slice(&lut);
    out.split_at_mut(16).1.copy_from_slice(&lut);
    out
}

#[cfg(feature = "wide")]
#[inline]
fn classify_u8x16_shuffle(v: wide::u8x16) -> wide::u8x16 {
    let lo_tbl = wide::u8x16::from_array(CLASSIFY_LO_LUT);
    let hi_tbl = wide::u8x16::from_array(CLASSIFY_HI_LUT);
    lo_tbl.shuffle_zeroing(v) | hi_tbl.shuffle(v >> 4u32)
}

/// Two-table in-lane nibble-shuffle classification for 256-bit `avx2` (`swizzle_half` zeroes
/// indices `>= 16`, while `v >> 4` stays in `0..=15` for `swizzle_half_relaxed`).
#[cfg(feature = "wide")]
#[inline]
fn classify_u8x32_shuffle(v: wide::u8x32) -> wide::u8x32 {
    let lo_tbl = wide::u8x32::from_array(dup_lut16(CLASSIFY_LO_LUT));
    let hi_tbl = wide::u8x32::from_array(dup_lut16(CLASSIFY_HI_LUT));
    lo_tbl.swizzle_half(v.cast_signed()).cast_unsigned() | hi_tbl.swizzle_half_relaxed(v >> 4u32)
}

/// Threshold-compare classification for `sse2` targets without `ssse3` byte shuffle.
#[cfg(feature = "wide")]
#[inline]
fn classify_u8x16_horner(v: wide::u8x16) -> wide::u8x16 {
    // Bias unsigned `0..=255` into signed `-128..=127` once; Horner shift-and-subtract
    // builds `2^k - 1` without spilling registers on 16-register SSE2 targets.
    let s = (v ^ wide::u8x16::splat(0x80)).cast_signed();
    let mut out = wide::u8x16::ZERO - wide::i8x16::ZERO.simd_gt(v.cast_signed()).cast_unsigned();
    for thresh in [31u8, 15, 7, 3, 2, 1] {
        let biased = (thresh ^ 0x80).cast_signed();
        out = (out + out) - s.simd_gt(wide::i8x16::splat(biased)).cast_unsigned();
    }
    out + wide::u8x16::splat(1) + v.simd_eq(wide::u8x16::ZERO)
}

#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
fn covmap_update_history_scalar<R: Reducer<u8>>(
    hist: &mut [u8],
    map: &[u8],
    initial: u8,
    base: usize,
    mut indices: Option<&mut Vec<usize>>,
) -> usize {
    let mut newly_covered = 0usize;
    for (j, (hc, &item)) in hist.iter_mut().zip(map).enumerate() {
        if item != initial {
            let old = *hc;
            let new_val = R::reduce(old, item);
            if new_val != old {
                newly_covered += usize::from(old == initial);
                *hc = new_val;
            }
            if let Some(idxs) = indices.as_deref_mut() {
                idxs.push(base + j);
            }
        }
    }
    newly_covered
}

#[cfg(all(feature = "alloc", feature = "wide"))]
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

#[cfg(all(feature = "alloc", feature = "wide"))]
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
        let r = reduce_lane::<R, V, MASK>(h, V::from_slice(&mc[off..off + V::N]), initial_v);
        if r != h {
            V::push_novelties_from_reduced(h, r, base + off, novs);
        }
    }
}

/// 4x-unrolled SIMD novelty scan; outlines novelty extraction into a cold helper when
/// `COLLECT` is true so the hot loop stays spill-free on 16-register SSE2 targets.
#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
fn covmap_is_interesting_simd_inner<R, V, const MASK: bool, const COLLECT: bool>(
    hist: &[u8],
    map: &[u8],
    initial: u8,
    mut novs: Option<&mut Vec<usize>>,
) -> bool
where
    R: SimdReducer<V>,
    V: VectorType + Eq + Copy,
{
    if let Some(n) = novs.as_deref_mut().filter(|_| COLLECT) {
        n.clear();
    }
    let initial_v = if MASK { V::splat(initial) } else { V::ZERO };
    let mut h4 = hist.chunks_exact(V::N * 4);
    let mut m4 = map.chunks_exact(V::N * 4);
    let mut base = 0usize;
    for (hc, mc) in (&mut h4).zip(&mut m4) {
        // Interleave loads and reductions across 4 vectors to avoid register spills on SSE2/i686.
        let lane_eq = |off| {
            let h = V::from_slice(&hc[off..off + V::N]);
            reduce_lane::<R, V, MASK>(h, V::from_slice(&mc[off..off + V::N]), initial_v).simd_eq(h)
        };
        let all_eq = lane_eq(0)
            .simd_and(lane_eq(V::N))
            .simd_and(lane_eq(V::N * 2).simd_and(lane_eq(V::N * 3)))
            .all();
        if !all_eq {
            let Some(n) = novs.as_deref_mut().filter(|_| COLLECT) else {
                return true;
            };
            push_novelties_4x::<R, V, MASK>(hc, mc, initial, base, n);
        }
        if COLLECT {
            base += V::N * 4;
        }
    }
    let mut h_chunks = h4.remainder().chunks_exact(V::N);
    let mut m_chunks = m4.remainder().chunks_exact(V::N);
    for (hc, mc) in (&mut h_chunks).zip(&mut m_chunks) {
        let history = V::from_slice(hc);
        let out = reduce_lane::<R, V, MASK>(history, V::from_slice(mc), initial_v);
        if out != history {
            let Some(n) = novs.as_deref_mut().filter(|_| COLLECT) else {
                return true;
            };
            V::push_novelties_from_reduced(history, out, base, n);
        }
        if COLLECT {
            base += V::N;
        }
    }
    for (j, (&history, &item)) in h_chunks
        .remainder()
        .iter()
        .zip(m_chunks.remainder())
        .enumerate()
    {
        if (!MASK || item != initial) && R::PrimitiveReducer::reduce(history, item) != history {
            let Some(n) = novs.as_deref_mut().filter(|_| COLLECT) else {
                return true;
            };
            n.push(base + j);
        }
    }
    COLLECT && novs.is_some_and(|n| !n.is_empty())
}

#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline]
fn covmap_is_interesting_simd_dispatch<R, V, const MASK: bool>(
    hist: &[u8],
    map: &[u8],
    initial: u8,
    novelties: Option<&mut Vec<usize>>,
) -> bool
where
    R: SimdReducer<V>,
    V: VectorType + Eq + Copy,
{
    if novelties.is_some() {
        covmap_is_interesting_simd_inner::<R, V, MASK, true>(hist, map, initial, novelties)
    } else {
        covmap_is_interesting_simd_inner::<R, V, MASK, false>(hist, map, initial, None)
    }
}

/// Outlined masked variant so callers with a runtime `initial` matching
/// `R::IDENTITY_INITIAL` keep the unmasked hot loop's register allocation and prologue untouched.
#[cfg(all(feature = "alloc", feature = "wide"))]
#[inline(never)]
fn covmap_is_interesting_simd_masked<R, V>(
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

/// Classify hitcounts in `map` in place into AFL-style power-of-two buckets (matching
/// [`COUNT_CLASS_LOOKUP`]), using hardware SIMD (skipping `<= 2` blocks) when `wide` is enabled
/// on a supported target, or a zero-block-skipping scalar fallback otherwise.
#[inline]
pub fn std_classify_counts(map: &mut [u8]) {
    #[cfg(feature = "wide")]
    if HAS_HW_SIMD {
        if cfg!(target_feature = "avx2") {
            classify_counts_chunks::<wide::u8x32, false>(map, classify_u8x32_shuffle);
        } else if HAS_BYTE_SHUFFLE {
            classify_counts_chunks::<wide::u8x16, false>(map, classify_u8x16_shuffle);
        } else {
            classify_counts_chunks::<wide::u8x16, true>(map, classify_u8x16_horner);
        }
        return;
    }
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
    let _ = const { full_lane_mask::<V>() };
    let mut chunks = map.chunks_exact_mut(V::N);
    for chunk in &mut chunks {
        let out = V::from_slice(chunk)
            .simd_eq(V::ZERO)
            .select(V::ONE, V::EIGHTY);
        chunk.copy_from_slice(&out.to_slice()[..V::N]);
    }
    simplify_map_naive(chunks.into_remainder());
}

/// The std implementation of `simplify_map`. Use the fastest implementation by benchamrk by default.
pub fn std_simplify_map(map: &mut [u8]) {
    #[cfg(feature = "wide")]
    if HAS_HW_SIMD {
        if HAS_WIDE_32 {
            simplify_map_simd::<wide::u8x32>(map);
        } else {
            simplify_map_simd::<wide::u8x16>(map);
        }
        return;
    }
    simplify_map_naive(map);
}

/// SIMD coverage novelty check reusing an optional `novelties` buffer (cleared first when `Some`).
///
/// Ignores lanes where `map[i] == initial`, taking the unmasked fast path when
/// `R::IDENTITY_INITIAL == Some(initial)`, and falls back to a scalar loop without hardware SIMD.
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
    let _ = const { full_lane_mask::<V>() };
    let hist = &hist[..map.len()];
    if HAS_HW_SIMD {
        if R::IDENTITY_INITIAL == Some(initial) {
            covmap_is_interesting_simd_dispatch::<R, V, false>(hist, map, 0, novelties)
        } else {
            covmap_is_interesting_simd_masked::<R, V>(hist, map, initial, novelties)
        }
    } else {
        let mask_initial = (R::IDENTITY_INITIAL != Some(initial)).then_some(initial);
        covmap_is_interesting_scalar::<R::PrimitiveReducer>(hist, map, mask_initial, novelties)
    }
}

/// Update `hist` from `map` using portable SIMD (or scalar fallback), optionally writing
/// non-`initial` indices into `indices` (cleared first when `Some`). Returns the count of newly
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
    let full_mask = const { full_lane_mask::<V>() };
    let hist = &mut hist[..map.len()];
    if let Some(idxs) = indices.as_deref_mut() {
        idxs.clear();
    }
    if !HAS_HW_SIMD {
        return covmap_update_history_scalar::<R::PrimitiveReducer>(hist, map, initial, 0, indices);
    }
    let initial_v = V::splat(initial);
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
                let newly_mask = unchanged.select(V::ZERO, h.simd_eq(initial_v));
                newly_covered += (newly_mask.to_bitmask() & full_mask).count_ones() as usize;
            }
            if let Some(idxs) = indices.as_deref_mut() {
                push_novelties_from_mask(!m_init.to_bitmask() & full_mask, base, idxs);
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

/// Legacy unmasked SIMD novelty check; prefer [`covmap_is_interesting_simd_into`].
///
/// # Panics
///
/// Panics if `hist.len() < map.len()`.
///
/// # Safety
///
/// Kept `unsafe` for backwards compatibility; now bounds-checks `hist.len() >= map.len()` upfront.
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
    let _ = const { full_lane_mask::<V>() };
    let hist = &hist[..map.len()];
    let mut novelties = vec![];
    let nov_arg = collect_novelties.then_some(&mut novelties);
    let interesting = if HAS_HW_SIMD {
        covmap_is_interesting_simd_dispatch::<R, V, false>(hist, map, 0, nov_arg)
    } else {
        covmap_is_interesting_scalar::<R::PrimitiveReducer>(hist, map, None, nov_arg)
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_counts() {
        type ClassifyFn = fn(&mut [u8]);
        let impls: &[(&str, ClassifyFn)] = &[
            ("std", std_classify_counts),
            ("scalar", classify_counts_scalar),
            #[cfg(feature = "wide")]
            ("u8x16_shuf", |m| {
                classify_counts_chunks::<wide::u8x16, false>(m, classify_u8x16_shuffle);
            }),
            #[cfg(feature = "wide")]
            ("u8x16_horner", |m| {
                classify_counts_chunks::<wide::u8x16, true>(m, classify_u8x16_horner);
            }),
            #[cfg(feature = "wide")]
            ("u8x32", |m| {
                classify_counts_chunks::<wide::u8x32, false>(m, classify_u8x32_shuffle);
            }),
        ];
        for &(name, classify) in impls {
            let mut all: [u8; 256] = core::array::from_fn(|i| i as u8);
            classify(&mut all);
            assert_eq!(all, COUNT_CLASS_LOOKUP, "{name}");

            for start in [0usize, 1] {
                for len in [0usize, 1, 15, 16, 32, 65, 129] {
                    let mut buf: [u8; 130] = core::array::from_fn(|i| ((i * 37 + 13) % 256) as u8);
                    let exp: [u8; 130] =
                        core::array::from_fn(|i| COUNT_CLASS_LOOKUP[buf[i] as usize]);
                    classify(&mut buf[start..start + len]);
                    assert_eq!(&buf[start..start + len], &exp[start..start + len], "{name}");
                }
            }
            for off in [None, Some(0usize), Some(31), Some(64), Some(127)] {
                let mut buf: [u8; 128] = core::array::from_fn(|i| (i % 3) as u8);
                let mut exp = buf;
                if let Some(o) = off {
                    (buf[o], exp[o]) = (3, 4);
                }
                classify(&mut buf);
                assert_eq!(buf, exp, "{name}: off={off:?}");
            }
        }
    }

    #[test]
    fn test_count_non_initial() {
        let mut buf = [1u8; 300];
        for len in [0usize, 1, 127, 128, 129, 300] {
            let d = &mut buf[..len];
            d.fill(1);
            assert_eq!(
                (count_non_initial(d, 0), count_non_initial(d, 1)),
                (len as u64, 0)
            );
            if len > 0 {
                (d[0], d[len - 1]) = (7, 7);
                assert_eq!(count_non_initial(d, 1), if len == 1 { 1 } else { 2 });
            }
        }
        assert_eq!(count_non_initial(&[0u64, u64::MAX, 1], u64::MAX), 2);
        assert_eq!(count_non_initial(&[[0u8; 16], [1u8; 16]], [0u8; 16]), 1);
        assert_eq!(count_non_initial(&[(); 10], ()), 0);
    }

    #[test]
    #[cfg(all(feature = "wide", feature = "alloc"))]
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
    #[cfg(all(feature = "wide", feature = "alloc"))]
    #[expect(deprecated)]
    #[should_panic(expected = "out of range")]
    fn test_novelties_bounds_checked() {
        let mut out = Vec::new();
        <wide::u8x16 as VectorType>::novelties(&[], &[], 0, &mut out);
    }

    #[test]
    #[cfg(all(feature = "wide", feature = "alloc"))]
    #[expect(deprecated)]
    #[should_panic(expected = "out of range")]
    fn test_novelties_u8x32_overflow_checked() {
        let mut out = Vec::new();
        <wide::u8x32 as VectorType>::novelties(&[0u8; 32], &[0u8; 32], usize::MAX, &mut out);
    }

    #[test]
    #[cfg(all(feature = "wide", feature = "alloc"))]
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

    #[cfg(all(feature = "wide", feature = "alloc"))]
    fn check_covmap<R: SimdReducer<V>, V: VectorType + Eq + Copy>(
        hist: &[u8],
        map: &[u8],
        init: u8,
    ) {
        let len = map.len();
        let mask = (R::IDENTITY_INITIAL != Some(init)).then_some(init);
        let (mut exp_novs, mut novs) = (vec![777usize], vec![999usize]);
        let exp = covmap_is_interesting_scalar::<R::PrimitiveReducer>(
            &hist[..len],
            map,
            mask,
            Some(&mut exp_novs),
        );
        assert_eq!(
            covmap_is_interesting_simd_into::<R, V>(hist, map, init, None),
            exp
        );
        assert_eq!(
            covmap_is_interesting_simd_into::<R, V>(hist, map, init, Some(&mut novs)),
            exp
        );
        assert_eq!(novs, exp_novs);

        let (mut hs, mut h_ref) = (hist.to_vec(), hist.to_vec());
        let (mut idx_s, mut idx_r) = (vec![usize::MAX], Vec::new());
        let cov = covmap_update_history_scalar::<R::PrimitiveReducer>(
            &mut h_ref[..len],
            map,
            init,
            0,
            Some(&mut idx_r),
        );
        assert_eq!(
            covmap_update_history_simd::<R, V>(&mut hs, map, init, Some(&mut idx_s)),
            cov
        );
        assert_eq!((&hs, &idx_s), (&h_ref, &idx_r));
        assert_eq!(
            covmap_update_history_simd::<R, V>(&mut hs, map, init, None),
            0
        );
    }

    #[cfg(all(feature = "wide", feature = "alloc"))]
    fn check_vec<
        V: VectorType + Eq + Copy + HasMax + HasMin + BitOr<Output = V> + BitAnd<Output = V>,
    >() {
        for len in [0usize, 1, 15, 32, 65, 129] {
            for init in [0u8, 0x80, 0xff] {
                let hist: Vec<u8> = (0..len)
                    .map(|i| {
                        if i.is_multiple_of(5) {
                            init
                        } else {
                            (i * 53 + 120) as u8
                        }
                    })
                    .chain([0xaa, 0xbb])
                    .collect();
                let map: Vec<u8> = (0..len)
                    .map(|i| {
                        if i.is_multiple_of(3) {
                            (i * 97 + 19) as u8
                        } else {
                            init
                        }
                    })
                    .collect();
                check_covmap::<SimdMaxReducer, V>(&hist, &map, init);
                check_covmap::<SimdMinReducer, V>(&hist, &map, init);
                check_covmap::<SimdOrReducer, V>(&hist, &map, init);
                check_covmap::<SimdAndReducer, V>(&hist, &map, init);
                check_covmap::<NopReducer, V>(&hist, &map, init);
            }
        }
        let (hi, lo, max) = ([0x80u8; 129], [0x7fu8; 129], [u8::MAX; 129]);
        assert!(!covmap_is_interesting_simd_into::<SimdMaxReducer, V>(
            &hi, &lo, 0, None
        ));
        assert!(!covmap_is_interesting_simd_into::<SimdMinReducer, V>(
            &lo, &hi, 0xff, None
        ));
        assert!(!covmap_is_interesting_simd_into::<SimdMinReducer, V>(
            &max, &hi, 0x80, None
        ));
    }

    #[test]
    #[cfg(all(feature = "wide", feature = "alloc"))]
    fn test_covmap_simd_reducers() {
        check_vec::<wide::u8x16>();
        check_vec::<wide::u8x32>();
        #[expect(deprecated)]
        let (ok, novs) = unsafe {
            covmap_is_interesting_simd::<NopReducer, wide::u8x16>(&[5; 32], &[0; 32], true)
        };
        assert!(ok && novs.len() == 32);
    }

    #[cfg(all(feature = "wide", feature = "alloc"))]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct PadVec<const N: usize>([u8; 64]);

    #[cfg(all(feature = "wide", feature = "alloc"))]
    impl<const N: usize> VectorType for PadVec<N> {
        const N: usize = N;
        const ZERO: Self = Self([0; 64]);
        const ONE: Self = Self([1; 64]);
        const EIGHTY: Self = Self([0x80; 64]);
        fn from_slice(a: &[u8]) -> Self {
            Self(core::array::from_fn(|i| if i < N { a[i] } else { 0xff }))
        }
        fn select(self, l: Self, r: Self) -> Self {
            Self(core::array::from_fn(|i| {
                if self.0[i] == 0xff { l.0[i] } else { r.0[i] }
            }))
        }
        fn simd_eq(self, r: Self) -> Self {
            Self(core::array::from_fn(|i| {
                u8::from(self.0[i] == r.0[i]).wrapping_neg()
            }))
        }
        fn to_slice(&self) -> &[u8] {
            &self.0
        }
    }

    #[test]
    #[cfg(all(feature = "wide", feature = "alloc"))]
    fn test_custom_vector_type_and_bitmask() {
        assert_eq!(PadVec::<64>::splat(0xff).to_bitmask(), u64::MAX);
        assert_eq!(PadVec::<7>::splat(0xff).to_bitmask(), 0x7f);
        assert!(PadVec::<64>::splat(0xff).all() && !PadVec::<7>::ZERO.all());
        assert_eq!(
            PadVec::<64>::splat(0xff)
                .simd_and(PadVec::splat(3))
                .to_slice()[63],
            3
        );
        let (mut simp, mut exp) = (
            vec![0u8, 1, 0, 5, 0, 7, 8, 0, 9],
            vec![0u8, 1, 0, 5, 0, 7, 8, 0, 9],
        );
        simplify_map_simd::<PadVec<7>>(&mut simp);
        simplify_map_naive(&mut exp);
        assert_eq!(simp, exp);
        for bit in 0u32..64 {
            assert_eq!(swap_bitmask_u16_bytes(1u64 << (bit ^ 8)), 1u64 << bit);
        }
        for lane in 0..32 {
            let mut a = [0u8; 32];
            a[lane] = 0xff;
            let mask = <wide::u8x32 as VectorType>::to_bitmask(wide::u8x32::from_array(a));
            assert_eq!(mask, 1u64 << lane);
        }
    }
}
