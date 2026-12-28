#[cfg(all(feature = "wide", feature = "alloc"))]
use alloc::{vec, vec::Vec};
#[cfg(all(feature = "wide", feature = "alloc"))]
use core::ops::{BitAnd, BitOr};

use super::{
    COUNT_CLASS_LOOKUP,
    classify::{classify_counts_scalar, std_classify_counts},
    count_non_initial,
};
#[cfg(all(feature = "wide", feature = "alloc"))]
use super::{
    MinMax, NopReducer, OrReducer, Reducer, SimdAndReducer, SimdMaxReducer, SimdMinReducer,
    SimdOrReducer, SimdReducer,
    covmap::{
        covmap_is_interesting_scalar, covmap_is_interesting_simd_into,
        covmap_update_history_scalar, covmap_update_history_simd,
    },
    simplify_map_naive, simplify_map_simd, std_simplify_map,
};
#[cfg(feature = "wide")]
use super::{
    VectorType,
    classify::{
        classify_counts_chunks, classify_counts_simd, classify_u8x16_horner, classify_u8x16_shuffle,
    },
    swap_bitmask_u16_bytes,
};

#[test]
fn test_classify_counts() {
    struct ClassifyVariant {
        name: &'static str,
        run: fn(&mut [u8]),
    }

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

    // Exhaustively verify all 65,536 byte pairs in `COUNT_CLASS_LOOKUP_16`.
    for block in 0usize..512 {
        let mut buf = [0u8; 256];
        let mut exp = [0u8; 256];
        let (buf_pairs, _) = buf.as_chunks_mut::<2>();
        let (exp_pairs, _) = exp.as_chunks_mut::<2>();
        for (j, (bp, ep)) in buf_pairs.iter_mut().zip(exp_pairs).enumerate() {
            let pair = ((block * 128 + j) as u16).to_ne_bytes();
            *bp = pair;
            *ep = [
                COUNT_CLASS_LOOKUP[pair[0] as usize],
                COUNT_CLASS_LOOKUP[pair[1] as usize],
            ];
        }
        classify_counts_scalar(&mut buf);
        assert_eq!(buf, exp);
    }

    let check_variant = |variant: ClassifyVariant| {
        let ClassifyVariant { name, run } = variant;
        let mut all: [u8; 256] = core::array::from_fn(|i| i as u8);
        run(&mut all);
        assert_eq!(all, COUNT_CLASS_LOOKUP, "{name}: 0..=255");

        for start in [0usize, 1] {
            for len in [
                0usize, 1, 3, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129,
            ] {
                let mut buf = [0u8; 130];
                let mut exp = [0u8; 130];
                for i in 0..len {
                    let v = ((i * 37 + 13) % 256) as u8;
                    buf[start + i] = v;
                    exp[start + i] = COUNT_CLASS_LOOKUP[v as usize];
                }
                run(&mut buf[start..start + len]);
                assert_eq!(
                    &buf[start..start + len],
                    &exp[start..start + len],
                    "{name}: start={start} len={len}"
                );
            }
        }

        // `<= 2` fast-skip path: all fixed points, then a single `3` at chunk edges.
        let mut small: [u8; 128] = core::array::from_fn(|i| (i % 3) as u8);
        let exp_small = small;
        run(&mut small);
        assert_eq!(small, exp_small, "{name}: fixed-point");

        for offset in [0usize, 15, 16, 31, 32, 63, 64, 127] {
            let mut buf = [2u8; 128];
            buf[offset] = 3;
            let mut exp = [2u8; 128];
            exp[offset] = 4;
            run(&mut buf);
            assert_eq!(buf, exp, "{name}: fast-skip offset={offset}");
        }
    };

    for variant in [
        ClassifyVariant {
            name: "std",
            run: std_classify_counts,
        },
        ClassifyVariant {
            name: "scalar",
            run: classify_counts_scalar,
        },
        #[cfg(feature = "wide")]
        ClassifyVariant {
            name: "simd",
            run: classify_counts_simd,
        },
        #[cfg(feature = "wide")]
        ClassifyVariant {
            name: "u8x16_shuffle",
            run: |m| classify_counts_chunks::<wide::u8x16>(m, classify_u8x16_shuffle),
        },
        #[cfg(feature = "wide")]
        ClassifyVariant {
            name: "u8x16_horner",
            run: |m| classify_counts_chunks::<wide::u8x16>(m, classify_u8x16_horner),
        },
    ] {
        check_variant(variant);
    }

    #[cfg(all(
        feature = "wide",
        feature = "std",
        any(target_arch = "x86", target_arch = "x86_64")
    ))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            check_variant(ClassifyVariant {
                name: "x86_avx2",
                run: |m| unsafe { super::classify::classify_counts_x86_avx2(m) },
            });
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            check_variant(ClassifyVariant {
                name: "x86_ssse3",
                run: |m| unsafe { super::classify::classify_counts_x86_ssse3(m) },
            });
        }
    }
}

#[test]
fn test_count_non_initial() {
    let mut buf = [0u8; 300];
    for len in [0usize, 1, 127, 128, 129, 255, 256, 300] {
        let data = &mut buf[..len];
        data.fill(0);
        assert_eq!(count_non_initial(data, 0), 0);
        if len > 0 {
            data[0] = 7;
            data[len - 1] = 7;
            assert_eq!(count_non_initial(data, 0), if len == 1 { 1 } else { 2 });
        }
        // All non-initial across > 255 entries ensures the per-chunk `u8` counter never overflows.
        data.fill(1);
        assert_eq!(count_non_initial(data, 0), len as u64);
        assert_eq!(count_non_initial(data, 1), 0);
    }

    let mut d16 = [0x1234u16; 300];
    d16[0] = 0;
    d16[299] = 0xffff;
    assert_eq!(count_non_initial(&d16, 0x1234), 2);
    assert_eq!(count_non_initial(&d16, 0x9999), 300);

    let mut d64 = [u64::MAX; 300];
    d64[127] = 0;
    d64[128] = 1;
    assert_eq!(count_non_initial(&d64, u64::MAX), 2);

    let mut big = [[0u8; 16]; 10];
    big[3][15] = 1;
    assert_eq!(count_non_initial(&big, [0u8; 16]), 1);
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
fn assert_covmap_ops_match_scalar<R, V>(hist: &[u8], map: &[u8], initial: u8)
where
    R: SimdReducer<V>,
    V: VectorType + Eq + Copy,
{
    let len = map.len();
    let expected_novs: Vec<usize> = hist[..len]
        .iter()
        .zip(map)
        .enumerate()
        .filter_map(|(i, (&h, &m))| {
            (m != initial && R::PrimitiveReducer::reduce(h, m) != h).then_some(i)
        })
        .collect();
    let expected = !expected_novs.is_empty();

    assert_eq!(
        covmap_is_interesting_simd_into::<R, V>(hist, map, initial, None),
        expected
    );
    let mut novs = vec![999usize, 1000];
    assert_eq!(
        covmap_is_interesting_simd_into::<R, V>(hist, map, initial, Some(&mut novs)),
        expected
    );
    assert_eq!(novs, expected_novs);

    let mask_initial = (R::IDENTITY_INITIAL != Some(initial)).then_some(initial);
    let mut scalar_novs = vec![777usize];
    assert_eq!(
        covmap_is_interesting_scalar::<R::PrimitiveReducer>(
            &hist[..len],
            map,
            mask_initial,
            Some(&mut scalar_novs),
        ),
        expected
    );
    assert_eq!(scalar_novs, expected_novs);
    assert_eq!(
        covmap_is_interesting_scalar::<R::PrimitiveReducer>(&hist[..len], map, mask_initial, None),
        expected
    );

    let (mut h_simd, mut h_no_idx, mut h_scalar) = (hist.to_vec(), hist.to_vec(), hist.to_vec());
    let mut idx_scalar = Vec::new();
    let cov_scalar = covmap_update_history_scalar::<R::PrimitiveReducer>(
        &mut h_scalar[..len],
        map,
        initial,
        0,
        Some(&mut idx_scalar),
    );

    let mut idx_simd = vec![usize::MAX];
    assert_eq!(
        covmap_update_history_simd::<R, V>(&mut h_simd, map, initial, Some(&mut idx_simd)),
        cov_scalar
    );
    assert_eq!((&h_simd, &idx_simd), (&h_scalar, &idx_scalar));
    assert_eq!(
        covmap_update_history_simd::<R, V>(&mut h_no_idx, map, initial, None),
        cov_scalar
    );
    assert_eq!(h_no_idx, h_scalar);

    // Re-applying the same map records non-initial indices with 0 newly covered.
    let mut idx_again = Vec::new();
    assert_eq!(
        covmap_update_history_simd::<R, V>(&mut h_simd, map, initial, Some(&mut idx_again)),
        0
    );
    assert_eq!(idx_again, idx_scalar);
}

#[cfg(all(feature = "wide", feature = "alloc"))]
fn check_covmap_ops_for_vec<V>()
where
    V: VectorType + Eq + Copy + MinMax + BitOr<Output = V> + BitAnd<Output = V>,
{
    for len in [0usize, 1, 15, 16, 31, 32, 33, 64, 65, 127, 128, 129, 259] {
        for initial in [0u8, 1, 0x80, 0xff] {
            // Span 0..=255 and pad `hist` with sentinels so `hist.len() > map.len()`.
            let mut hist: Vec<u8> = (0..len)
                .map(|i| {
                    if i.is_multiple_of(5) {
                        initial
                    } else {
                        ((i * 53 + 120) % 256) as u8
                    }
                })
                .collect();
            hist.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
            let map: Vec<u8> = (0..len)
                .map(|i| {
                    if i.is_multiple_of(3) {
                        ((i * 97 + 19) % 256) as u8
                    } else if i.is_multiple_of(5) {
                        initial
                    } else {
                        hist[i]
                    }
                })
                .collect();
            assert_covmap_ops_match_scalar::<SimdMaxReducer, V>(&hist, &map, initial);
            assert_covmap_ops_match_scalar::<SimdMinReducer, V>(&hist, &map, initial);
            assert_covmap_ops_match_scalar::<SimdOrReducer, V>(&hist, &map, initial);
            assert_covmap_ops_match_scalar::<SimdAndReducer, V>(&hist, &map, initial);
            assert_covmap_ops_match_scalar::<NopReducer, V>(&hist, &map, initial);
        }
    }

    // Unsigned 0x7f/0x80 ordering, `NopReducer` initial masking, and flaky `u8::MAX` lane.
    let (hi, lo) = ([0x80u8; 129], [0x7fu8; 129]);
    assert!(!covmap_is_interesting_simd_into::<SimdMaxReducer, V>(
        &hi, &lo, 0, None
    ));
    assert!(!covmap_is_interesting_simd_into::<SimdMinReducer, V>(
        &lo, &hi, 0xff, None
    ));
    assert!(!covmap_is_interesting_simd_into::<NopReducer, V>(
        &hi,
        &[0u8; 129],
        0,
        None
    ));
    assert!(!covmap_is_interesting_simd_into::<SimdMinReducer, V>(
        &[u8::MAX; 129],
        &hi,
        0x80,
        None
    ));
    let mut max_edge = lo;
    max_edge[128] = 0x80;
    assert_covmap_ops_match_scalar::<SimdMaxReducer, V>(&lo, &max_edge, 0);
    let mut min_edge = hi;
    min_edge[128] = 0x7f;
    assert_covmap_ops_match_scalar::<SimdMinReducer, V>(&hi, &min_edge, 0xff);
}

#[test]
#[cfg(all(feature = "wide", feature = "alloc"))]
fn test_covmap_simd_reducers() {
    check_covmap_ops_for_vec::<wide::u8x16>();
    check_covmap_ops_for_vec::<wide::u8x32>();

    // Legacy `covmap_is_interesting_simd` preserves unmasked behavior.
    #[expect(deprecated)]
    let (interesting, novs) = unsafe {
        super::covmap::covmap_is_interesting_simd::<NopReducer, wide::u8x16>(
            &[5u8; 32], &[0u8; 32], true,
        )
    };
    assert!(interesting);
    assert_eq!(novs.len(), 32);
}

/// Minimal custom [`VectorType`] relying on all default trait methods, with optional trailing
/// `0xff` padding in `to_slice`.
#[cfg(all(feature = "wide", feature = "alloc"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DummyVec<const N: usize, const STORAGE: usize>([u8; STORAGE]);

#[cfg(all(feature = "wide", feature = "alloc"))]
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

#[cfg(all(feature = "wide", feature = "alloc"))]
impl<const N: usize, const STORAGE: usize> BitOr for DummyVec<N, STORAGE> {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| {
            if i < N { self.0[i] | rhs.0[i] } else { 0xff }
        }))
    }
}

#[cfg(all(feature = "wide", feature = "alloc"))]
impl<const N: usize, const STORAGE: usize> VectorType for DummyVec<N, STORAGE> {
    const N: usize = N;
    const ZERO: Self = Self::filled(0);
    const ONE: Self = Self::filled(1);
    const EIGHTY: Self = Self::filled(0x80);

    fn from_slice(arr: &[u8]) -> Self {
        Self(core::array::from_fn(|i| if i < N { arr[i] } else { 0xff }))
    }
    fn select(self, lhs: Self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| {
            if i >= N {
                0xff
            } else if self.0[i] == 0xff {
                lhs.0[i]
            } else {
                rhs.0[i]
            }
        }))
    }
    fn simd_eq(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| {
            if i >= N || self.0[i] == rhs.0[i] {
                0xff
            } else {
                0
            }
        }))
    }
    fn to_slice(&self) -> &[u8] {
        &self.0
    }
}

#[test]
#[cfg(all(feature = "wide", feature = "alloc"))]
fn test_custom_vector_type_defaults_and_n64() {
    type V64 = DummyVec<64, 64>;
    type V7Padded = DummyVec<7, 12>;

    // Default methods on N = 64 (lane 63 / u64::MAX) and padded `to_slice()` ignoring trailing 0xff.
    assert_eq!(V64::splat(0xff).to_bitmask(), u64::MAX);
    assert!(V64::splat(0xff).all() && !V64::ZERO.all());
    let mut raw = [0u8; 64];
    raw[0] = 0xff;
    raw[63] = 0xff;
    let v = V64::from_slice(&raw);
    assert_eq!(v.to_bitmask(), 1u64 | (1u64 << 63));
    assert_eq!(v.simd_and(V64::splat(0x0f)).to_slice()[63], 0x0f);

    assert_eq!(V7Padded::ZERO.to_bitmask(), 0);
    assert_eq!(V7Padded::splat(0xff).to_bitmask(), (1u64 << 7) - 1);
    assert!(V7Padded::splat(0xff).all() && !V7Padded::ZERO.all());
    assert!(!V7Padded::from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]).all());

    let mut simp: Vec<u8> = (0u8..20)
        .map(|i| if i.is_multiple_of(3) { 0 } else { i })
        .collect();
    let mut simp_exp = simp.clone();
    simplify_map_simd::<V7Padded>(&mut simp);
    simplify_map_naive(&mut simp_exp);
    assert_eq!(simp, simp_exp);

    // 4x64 block + 1x64 tail + remainder (len = 325) with Nop and Or reducers.
    let hist: Vec<u8> = (0usize..325).map(|i| ((i * 29) % 256) as u8).collect();
    let mut map = hist.clone();
    for pos in [0usize, 63, 127, 255, 319, 324] {
        map[pos] ^= 0x01;
    }
    map[10] = 0;
    assert_covmap_ops_match_scalar::<NopReducer, V64>(&hist, &map, 0);
    assert_covmap_ops_match_scalar::<OrReducer, V64>(&hist, &map, 0);
    assert_covmap_ops_match_scalar::<NopReducer, V7Padded>(&hist, &map, 0x80);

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
#[cfg(feature = "wide")]
fn test_swap_bitmask_u16_bytes_and_vector_to_bitmask() {
    assert_eq!(swap_bitmask_u16_bytes(0), 0);
    assert_eq!(swap_bitmask_u16_bytes(u64::MAX), u64::MAX);
    assert_eq!(
        swap_bitmask_u16_bytes(0x0102_0304_0506_0708),
        0x0201_0403_0605_0807
    );
    for bit in 0u32..64 {
        assert_eq!(swap_bitmask_u16_bytes(1u64 << (bit ^ 8)), 1u64 << bit);
    }

    for lane in 0..16 {
        let mut arr = [0u8; 16];
        arr[lane] = 0xff;
        assert_eq!(
            <wide::u8x16 as VectorType>::to_bitmask(wide::u8x16::from_array(arr)),
            1u64 << lane
        );
    }
    for lane in 0..32 {
        let mut arr = [0u8; 32];
        arr[lane] = 0xff;
        assert_eq!(
            <wide::u8x32 as VectorType>::to_bitmask(wide::u8x32::from_array(arr)),
            1u64 << lane
        );
    }
}
