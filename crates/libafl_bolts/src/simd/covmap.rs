//! Coverage map novelty scanning and history updates (SIMD and scalar backends).

use alloc::{vec, vec::Vec};

use super::Reducer;
#[cfg(feature = "wide")]
use super::{SimdReducer, VectorType, assert_valid_vector_lanes};

macro_rules! cfg_covmap_scalar_or_test {
    ($pred:meta; $($item:item)+) => {
        $(#[cfg(all(feature = "wide", any(not($pred), test)))] $item)+
    };
}

macro_rules! cfg_covmap_hw {
    ($pred:meta; $($item:item)+) => {
        $(#[cfg(all(feature = "wide", $pred))] $item)+
    };
}

with_hw_simd_pred!(cfg_covmap_scalar_or_test!(
    #[inline]
    pub(super) fn covmap_is_interesting_scalar<R: Reducer<u8>>(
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
));

#[cfg(feature = "wide")]
#[inline]
pub(super) fn covmap_update_history_scalar<R>(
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

with_hw_simd_pred!(cfg_covmap_hw!(
    mod hw_simd {
        use alloc::vec::Vec;

        use super::{
            super::{full_lane_mask, push_novelties_from_mask},
            Reducer, SimdReducer, VectorType, covmap_update_history_scalar,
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
            let lane_eq = |off| {
                let h = V::from_slice(&hc[off..off + V::N]);
                let m = V::from_slice(&mc[off..off + V::N]);
                reduce_lane::<R, V, MASK>(h, m, initial_v).simd_eq(h)
            };
            lane_eq(0)
                .simd_and(lane_eq(V::N))
                .simd_and(lane_eq(V::N * 2).simd_and(lane_eq(V::N * 3)))
                .all()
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

        /// 4x-unrolled SIMD novelty scan; outlines novelty extraction into a cold helper when
        /// `COLLECT` is true so the hot loop stays spill-free on 16-register SSE2 targets.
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
            if COLLECT && let Some(n) = novs.as_deref_mut() {
                n.clear();
            }
            let initial_v = if MASK { V::splat(initial) } else { V::ZERO };
            let mut h4 = hist.chunks_exact(V::N * 4);
            let mut m4 = map.chunks_exact(V::N * 4);
            let mut base = 0usize;
            for (hc, mc) in (&mut h4).zip(&mut m4) {
                if !block_4x_all_eq::<R, V, MASK>(hc, mc, initial_v) {
                    if COLLECT {
                        if let Some(n) = novs.as_deref_mut() {
                            push_novelties_4x::<R, V, MASK>(hc, mc, initial, base, n);
                        }
                    } else {
                        return true;
                    }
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
                    if COLLECT {
                        if let Some(n) = novs.as_deref_mut() {
                            V::push_novelties_from_reduced(history, out, base, n);
                        }
                    } else {
                        return true;
                    }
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
                if (!MASK || item != initial)
                    && R::PrimitiveReducer::reduce(history, item) != history
                {
                    if COLLECT {
                        if let Some(n) = novs.as_deref_mut() {
                            n.push(base + j);
                        }
                    } else {
                        return true;
                    }
                }
            }
            COLLECT && novs.is_some_and(|n| !n.is_empty())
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
            if novelties.is_some() {
                covmap_is_interesting_simd_inner::<R, V, MASK, true>(hist, map, initial, novelties)
            } else {
                covmap_is_interesting_simd_inner::<R, V, MASK, false>(hist, map, initial, None)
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
));

/// SIMD coverage novelty check reusing an optional `novelties` buffer (cleared first when `Some`).
///
/// Ignores lanes where `map[i] == initial`, taking the unmasked fast path when
/// `R::IDENTITY_INITIAL == Some(initial)`, and falls back to a scalar loop without hardware SIMD.
///
/// # Panics
///
/// Panics if `hist.len() < map.len()`.
#[cfg(feature = "wide")]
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
    if_hw_simd!({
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

/// Update `hist` from `map` using portable SIMD (or scalar fallback), optionally writing
/// non-`initial` indices into `indices` (cleared first when `Some`). Returns the count of newly
/// covered entries (`old == initial && reduced != initial`).
///
/// # Panics
///
/// Panics if `hist.len() < map.len()`.
#[cfg(feature = "wide")]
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
    if_hw_simd!({
        hw_simd::covmap_update_history::<R, V>(hist, map, initial, indices)
    } else {
        covmap_update_history_scalar::<R::PrimitiveReducer>(hist, map, initial, 0, indices)
    })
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
#[cfg(feature = "wide")]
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
    let interesting = if_hw_simd!({
        hw_simd::covmap_is_interesting_simd_dispatch::<R, V, false>(hist, map, 0, nov_arg)
    } else {
        covmap_is_interesting_scalar::<R::PrimitiveReducer>(hist, map, None, nov_arg)
    });
    (interesting, novelties)
}

/// Coverage map interesting naive implementation. Do not use it unless you have strong reasons to do.
///
/// # Safety
///
/// The caller must ensure that `hist.len() >= map.len()` so all reads from `hist`
/// performed by this function remain in-bounds.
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
