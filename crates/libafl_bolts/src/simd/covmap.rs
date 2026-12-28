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

// Matches `with_hw_simd_pred!` plus `std` x86/x86_64 runtime AVX2 dispatch (`x86_avx2`).
#[cfg(all(
    feature = "wide",
    any(
        target_feature = "avx2",
        target_feature = "sse2",
        target_feature = "simd128",
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little",
        ),
        all(feature = "std", any(target_arch = "x86", target_arch = "x86_64")),
    )
))]
macro_rules! define_covmap_kernels {
    (
        attrs = [$($tf:meta)*],
        decl_gen = [$($dgen:tt)*],
        use_gen = [$($ugen:tt)*],
        where = [$($wh:tt)*],
        v = $v:ty,
        prim = $prim:ty,
        zero = $zero:expr,
        full_mask = $full_mask:expr,
        reduce = |$rh:ident, $rm:ident| $reduce:expr,
        write = |$wdst:ident, $wval:ident| $write:expr $(,)?
    ) => {
        #[inline]
        $(#[$tf])*
        fn reduce_lane<$($dgen)* const MASK: bool>($rh: $v, $rm: $v, initial_v: $v) -> $v
        where
            $($wh)*
        {
            let r = $reduce;
            if MASK {
                $rm.simd_eq(initial_v).select($rh, r)
            } else {
                r
            }
        }

        #[inline]
        $(#[$tf])*
        fn lane_eq<$($dgen)* const MASK: bool>(hc: &[u8], mc: &[u8], off: usize, initial_v: $v) -> $v
        where
            $($wh)*
        {
            let h = <$v>::from_slice(&hc[off..off + <$v>::N]);
            let m = <$v>::from_slice(&mc[off..off + <$v>::N]);
            reduce_lane::<$($ugen)* MASK>(h, m, initial_v).simd_eq(h)
        }

        /// Interleave loads and reductions across 4 consecutive vectors to minimize live vector
        /// registers on 8-register (`i686`) and 16-register (`x86_64` SSE2) targets.
        #[inline]
        $(#[$tf])*
        fn block_4x_all_eq<$($dgen)* const MASK: bool>(hc: &[u8], mc: &[u8], initial_v: $v) -> bool
        where
            $($wh)*
        {
            lane_eq::<$($ugen)* MASK>(hc, mc, 0, initial_v)
                .simd_and(lane_eq::<$($ugen)* MASK>(hc, mc, <$v>::N, initial_v))
                .simd_and(
                    lane_eq::<$($ugen)* MASK>(hc, mc, <$v>::N * 2, initial_v)
                        .simd_and(lane_eq::<$($ugen)* MASK>(hc, mc, <$v>::N * 3, initial_v)),
                )
                .all()
        }

        #[cold]
        #[inline(never)]
        $(#[$tf])*
        fn push_novelties_4x<$($dgen)* const MASK: bool>(
            hc: &[u8],
            mc: &[u8],
            initial: u8,
            base: usize,
            novs: &mut Vec<usize>,
        ) where
            $($wh)*
        {
            let initial_v = if MASK { <$v>::splat(initial) } else { $zero };
            let full_mask: u64 = $full_mask;
            for k in 0..4 {
                let off = k * <$v>::N;
                let h = <$v>::from_slice(&hc[off..off + <$v>::N]);
                let m = <$v>::from_slice(&mc[off..off + <$v>::N]);
                let eq = reduce_lane::<$($ugen)* MASK>(h, m, initial_v).simd_eq(h);
                if !eq.all() {
                    push_novelties_from_mask(!eq.to_bitmask() & full_mask, base + off, novs);
                }
            }
        }

        /// 4x-unrolled SIMD novelty scan; outlines novelty extraction into a cold helper when
        /// `COLLECT` is true so the hot loop stays spill-free on 16-register SSE2 targets.
        #[inline]
        $(#[$tf])*
        fn covmap_is_interesting_simd_inner<$($dgen)* const MASK: bool, const COLLECT: bool>(
            hist: &[u8],
            map: &[u8],
            initial: u8,
            mut novs: Option<&mut Vec<usize>>,
        ) -> bool
        where
            $($wh)*
        {
            if COLLECT && let Some(n) = novs.as_deref_mut() {
                n.clear();
            }
            let initial_v = if MASK { <$v>::splat(initial) } else { $zero };
            let full_mask: u64 = $full_mask;
            let mut h4 = hist.chunks_exact(<$v>::N * 4);
            let mut m4 = map.chunks_exact(<$v>::N * 4);
            let mut base = 0usize;
            for (hc, mc) in (&mut h4).zip(&mut m4) {
                if !block_4x_all_eq::<$($ugen)* MASK>(hc, mc, initial_v) {
                    if COLLECT {
                        if let Some(n) = novs.as_deref_mut() {
                            push_novelties_4x::<$($ugen)* MASK>(hc, mc, initial, base, n);
                        }
                    } else {
                        return true;
                    }
                }
                if COLLECT {
                    base += <$v>::N * 4;
                }
            }
            let mut h_chunks = h4.remainder().chunks_exact(<$v>::N);
            let mut m_chunks = m4.remainder().chunks_exact(<$v>::N);
            for (hc, mc) in (&mut h_chunks).zip(&mut m_chunks) {
                let history = <$v>::from_slice(hc);
                let out = reduce_lane::<$($ugen)* MASK>(history, <$v>::from_slice(mc), initial_v);
                let eq = out.simd_eq(history);
                if !eq.all() {
                    if COLLECT {
                        if let Some(n) = novs.as_deref_mut() {
                            push_novelties_from_mask(!eq.to_bitmask() & full_mask, base, n);
                        }
                    } else {
                        return true;
                    }
                }
                if COLLECT {
                    base += <$v>::N;
                }
            }
            for (j, (&history, &item)) in h_chunks
                .remainder()
                .iter()
                .zip(m_chunks.remainder())
                .enumerate()
            {
                if (!MASK || item != initial) && <$prim>::reduce(history, item) != history {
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
        $(#[$tf])*
        pub(super) fn covmap_is_interesting_simd_dispatch<$($dgen)* const MASK: bool>(
            hist: &[u8],
            map: &[u8],
            initial: u8,
            novelties: Option<&mut Vec<usize>>,
        ) -> bool
        where
            $($wh)*
        {
            if novelties.is_some() {
                covmap_is_interesting_simd_inner::<$($ugen)* MASK, true>(hist, map, initial, novelties)
            } else {
                covmap_is_interesting_simd_inner::<$($ugen)* MASK, false>(hist, map, initial, None)
            }
        }

        #[inline]
        $(#[$tf])*
        pub(super) fn covmap_update_history<$($dgen)*>(
            hist: &mut [u8],
            map: &[u8],
            initial: u8,
            is_identity: bool,
            mut indices: Option<&mut Vec<usize>>,
        ) -> usize
        where
            $($wh)*
        {
            let initial_v = <$v>::splat(initial);
            let full_mask: u64 = $full_mask;
            let mut newly_covered = 0usize;

            let mut h_chunks = hist.chunks_exact_mut(<$v>::N);
            let mut m_chunks = map.chunks_exact(<$v>::N);
            let mut base = 0usize;
            for (hc, mc) in (&mut h_chunks).zip(&mut m_chunks) {
                let $rm = <$v>::from_slice(mc);
                let m_init = $rm.simd_eq(initial_v);
                if !m_init.all() {
                    let $wdst = hc;
                    let $rh = <$v>::from_slice($wdst);
                    let reduced = $reduce;
                    let $wval = if is_identity {
                        reduced
                    } else {
                        m_init.select($rh, reduced)
                    };
                    let unchanged = $wval.simd_eq($rh);
                    if !unchanged.all() {
                        $write;
                        let old_init = $rh.simd_eq(initial_v);
                        let newly_mask = unchanged.select($zero, old_init);
                        newly_covered +=
                            (newly_mask.to_bitmask() & full_mask).count_ones() as usize;
                    }
                    if let Some(idxs) = indices.as_deref_mut() {
                        let nz_mask = !m_init.to_bitmask() & full_mask;
                        push_novelties_from_mask(nz_mask, base, idxs);
                    }
                }
                base += <$v>::N;
            }

            newly_covered
                + covmap_update_history_scalar::<$prim>(
                    h_chunks.into_remainder(),
                    m_chunks.remainder(),
                    initial,
                    base,
                    indices,
                )
        }
    };
}

with_hw_simd_pred!(cfg_covmap_hw!(
    mod hw_simd {
        use alloc::vec::Vec;

        use super::{
            super::{full_lane_mask, push_novelties_from_mask},
            Reducer, SimdReducer, VectorType, covmap_update_history_scalar,
        };

        define_covmap_kernels!(
            attrs = [],
            decl_gen = [R, V,],
            use_gen = [R, V,],
            where = [R: SimdReducer<V>, V: VectorType + Eq + Copy],
            v = V,
            prim = R::PrimitiveReducer,
            zero = V::ZERO,
            full_mask = const { full_lane_mask::<V>() },
            reduce = |h, m| R::reduce(h, m),
            write = |hc, new_h| hc.copy_from_slice(&new_h.to_slice()[..V::N]),
        );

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
    }
));

#[cfg(all(
    feature = "wide",
    feature = "std",
    any(target_arch = "x86", target_arch = "x86_64"),
    not(target_feature = "avx2")
))]
mod x86_avx2 {
    use alloc::vec::Vec;

    use super::{
        super::{
            AndReducer, Avx2Vec, BuiltinReducerOp, MaxReducer, MinReducer, NopReducer, OrReducer,
            SimdReducerOp, push_novelties_from_mask,
        },
        Reducer, covmap_update_history_scalar,
    };

    const OP_MAX: u8 = 0;
    const OP_MIN: u8 = 1;
    const OP_OR: u8 = 2;
    const OP_AND: u8 = 3;
    const OP_NOP: u8 = 4;

    #[inline]
    #[target_feature(enable = "avx2")]
    fn apply_op<const OP: u8>(h: Avx2Vec, m: Avx2Vec) -> Avx2Vec {
        match OP {
            OP_MAX => h.max(m),
            OP_MIN => h.min(m),
            OP_OR => h.simd_or(m),
            OP_AND => h.simd_and(m),
            _ => m,
        }
    }

    define_covmap_kernels!(
        attrs = [target_feature(enable = "avx2")],
        decl_gen = [R, const OP: u8,],
        use_gen = [R, OP,],
        where = [R: Reducer<u8>],
        v = Avx2Vec,
        prim = R,
        zero = Avx2Vec::zero(),
        full_mask = u64::from(u32::MAX),
        reduce = |h, m| apply_op::<OP>(h, m),
        write = |hc, new_h| new_h.write_to(hc),
    );

    #[inline(never)]
    #[target_feature(enable = "avx2")]
    fn is_interesting_op_masked<R: Reducer<u8>, const OP: u8>(
        hist: &[u8],
        map: &[u8],
        initial: u8,
        novelties: Option<&mut Vec<usize>>,
    ) -> bool {
        covmap_is_interesting_simd_dispatch::<R, OP, true>(hist, map, initial, novelties)
    }

    #[target_feature(enable = "avx2")]
    fn is_interesting_op<R: Reducer<u8>, const OP: u8>(
        hist: &[u8],
        map: &[u8],
        initial: u8,
        is_identity: bool,
        novelties: Option<&mut Vec<usize>>,
    ) -> bool {
        if is_identity {
            covmap_is_interesting_simd_dispatch::<R, OP, false>(hist, map, 0, novelties)
        } else {
            is_interesting_op_masked::<R, OP>(hist, map, initial, novelties)
        }
    }

    macro_rules! dispatch_op {
        ($op:expr, $fn:ident($($arg:expr),+)) => {
            match $op.0 {
                BuiltinReducerOp::Max => $fn::<MaxReducer, OP_MAX>($($arg),+),
                BuiltinReducerOp::Min => $fn::<MinReducer, OP_MIN>($($arg),+),
                BuiltinReducerOp::Or => $fn::<OrReducer, OP_OR>($($arg),+),
                BuiltinReducerOp::And => $fn::<AndReducer, OP_AND>($($arg),+),
                BuiltinReducerOp::Nop => $fn::<NopReducer, OP_NOP>($($arg),+),
            }
        };
    }

    #[inline]
    pub(super) unsafe fn is_interesting(
        op: SimdReducerOp,
        hist: &[u8],
        map: &[u8],
        initial: u8,
        is_identity: bool,
        novelties: Option<&mut Vec<usize>>,
    ) -> bool {
        // SAFETY: Caller verified runtime `avx2` support.
        unsafe {
            dispatch_op!(
                op,
                is_interesting_op(hist, map, initial, is_identity, novelties)
            )
        }
    }

    #[inline]
    pub(super) unsafe fn update_history(
        op: SimdReducerOp,
        hist: &mut [u8],
        map: &[u8],
        initial: u8,
        is_identity: bool,
        indices: Option<&mut Vec<usize>>,
    ) -> usize {
        // SAFETY: Caller verified runtime `avx2` support.
        unsafe {
            dispatch_op!(
                op,
                covmap_update_history(hist, map, initial, is_identity, indices)
            )
        }
    }
}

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
    #[cfg(all(
        feature = "std",
        any(target_arch = "x86", target_arch = "x86_64"),
        not(target_feature = "avx2")
    ))]
    if let Some(op) = R::BUILTIN_OP
        && matches!(V::N, 16 | 32)
        && std::arch::is_x86_feature_detected!("avx2")
    {
        // SAFETY: Runtime check above confirmed `avx2` support.
        return unsafe {
            x86_avx2::is_interesting(
                op,
                hist,
                map,
                initial,
                R::IDENTITY_INITIAL == Some(initial),
                novelties,
            )
        };
    }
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
    #[cfg(all(
        feature = "std",
        any(target_arch = "x86", target_arch = "x86_64"),
        not(target_feature = "avx2")
    ))]
    if let Some(op) = R::BUILTIN_OP
        && matches!(V::N, 16 | 32)
        && std::arch::is_x86_feature_detected!("avx2")
    {
        // SAFETY: Runtime check above confirmed `avx2` support.
        return unsafe {
            x86_avx2::update_history(
                op,
                hist,
                map,
                initial,
                R::IDENTITY_INITIAL == Some(initial),
                indices,
            )
        };
    }
    if_hw_simd!({
        hw_simd::covmap_update_history::<R, V>(
            hist,
            map,
            initial,
            R::IDENTITY_INITIAL == Some(initial),
            indices,
        )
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
    for (i, &item) in map.iter().enumerate() {
        if item != 0 {
            let existing = unsafe { *hist.get_unchecked(i) };
            if existing != R::reduce(existing, item) {
                interesting = true;
                if collect_novelties {
                    novelties.push(i);
                } else {
                    break;
                }
            }
        }
    }

    (interesting, novelties)
}
