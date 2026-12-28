//! AFL-style hitcount bucket classification (SIMD and scalar backends).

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

/// Low-nibble (`0..=15`) and high-nibble (`v >> 4`, with slot 0 zeroed) hitcount LUTs.
#[cfg(all(
    feature = "wide",
    any(
        test,
        target_feature = "avx2",
        target_feature = "ssse3",
        target_feature = "neon",
        target_feature = "simd128",
        all(feature = "std", any(target_arch = "x86", target_arch = "x86_64"))
    )
))]
const CLASSIFY_LO_LUT: [u8; 16] = [0, 1, 2, 4, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16];
#[cfg(all(
    feature = "wide",
    any(
        test,
        target_feature = "avx2",
        target_feature = "ssse3",
        target_feature = "neon",
        target_feature = "simd128",
        all(feature = "std", any(target_arch = "x86", target_arch = "x86_64"))
    )
))]
const CLASSIFY_HI_LUT: [u8; 16] = [
    0, 32, 64, 64, 64, 64, 64, 64, 128, 128, 128, 128, 128, 128, 128, 128,
];

/// Adding `0x70` with unsigned saturation leaves `0..=15` in `0x70..=0x7f` (bit 7 clear, low
/// nibble unchanged) and sends every value `>= 16` into `0x80..=0xff` (bit 7 set -> zeroed by
/// `pshufb`).
#[cfg(all(
    feature = "wide",
    any(target_arch = "x86", target_arch = "x86_64"),
    any(feature = "std", target_feature = "avx2", target_feature = "ssse3")
))]
const PSHUFB_LO_BIAS: i8 = 0x70;

macro_rules! cfg_classify_scalar_or_test {
    ($pred:meta; $($item:item)+) => {
        $(#[cfg(any(not(feature = "wide"), not($pred), test))] $item)+
    };
}

macro_rules! cfg_classify_hw_or_test {
    ($pred:meta; $($item:item)+) => {
        $(#[cfg(all(feature = "wide", any($pred, test)))] $item)+
    };
}

with_hw_simd_pred!(cfg_classify_scalar_or_test!(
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

    /// Zero-block-skipping scalar hitcount classifier via [`COUNT_CLASS_LOOKUP_16`].
    #[inline]
    pub(super) fn classify_counts_scalar(map: &mut [u8]) {
        const BLOCK: usize = 32;
        const WORD: usize = size_of::<usize>();
        let (blocks, remainder) = map.as_chunks_mut::<BLOCK>();
        for block in blocks {
            let (words, _) = block.as_chunks::<WORD>();
            if words
                .iter()
                .fold(0, |acc, w| acc | usize::from_ne_bytes(*w))
                != 0
            {
                let (pairs, _) = block.as_chunks_mut::<2>();
                for pair in pairs {
                    *pair =
                        COUNT_CLASS_LOOKUP_16[usize::from(u16::from_ne_bytes(*pair))].to_ne_bytes();
                }
            }
        }
        for byte in remainder {
            *byte = COUNT_CLASS_LOOKUP[*byte as usize];
        }
    }
));

with_hw_simd_pred!(cfg_classify_hw_or_test!(
    /// 4x-unrolled block-skipping SIMD hitcount classifier (`<= 2` blocks are skipped unchanged).
    #[cfg(any(
        not(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            any(target_feature = "avx2", target_feature = "ssse3"),
        )),
        test
    ))]
    #[inline]
    pub(super) fn classify_counts_chunks<V>(map: &mut [u8], classify_vec: impl Fn(V) -> V)
    where
        V: super::VectorType + super::MinMax + Copy + Eq,
    {
        let two = V::splat(2);
        let mut blocks = map.chunks_exact_mut(V::N * 4);
        for blk in &mut blocks {
            let v0 = V::from_slice(&blk[..V::N]);
            let v1 = V::from_slice(&blk[V::N..V::N * 2]);
            let v2 = V::from_slice(&blk[V::N * 2..V::N * 3]);
            let v3 = V::from_slice(&blk[V::N * 3..V::N * 4]);
            if v0.max_(v1).max_(v2.max_(v3)).max_(two) != two {
                for (chunk, v) in blk.chunks_exact_mut(V::N).zip([v0, v1, v2, v3]) {
                    chunk.copy_from_slice(&classify_vec(v).to_slice()[..V::N]);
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

    #[cfg(any(
        target_feature = "simd128",
        all(target_arch = "aarch64", target_feature = "neon"),
        test
    ))]
    #[inline]
    pub(super) fn classify_u8x16_shuffle(v: wide::u8x16) -> wide::u8x16 {
        let lo_tbl = wide::u8x16::from_array(CLASSIFY_LO_LUT);
        let hi_tbl = wide::u8x16::from_array(CLASSIFY_HI_LUT);
        lo_tbl.shuffle_zeroing(v) | hi_tbl.shuffle(v >> 4u32)
    }

    /// Threshold-compare classification for `sse2` targets without `ssse3` byte shuffle.
    #[cfg(any(
        not(any(
            target_feature = "avx2",
            target_feature = "ssse3",
            target_feature = "simd128",
            all(target_arch = "aarch64", target_feature = "neon"),
        )),
        test
    ))]
    #[inline]
    pub(super) fn classify_u8x16_horner(v: wide::u8x16) -> wide::u8x16 {
        // Bias unsigned `0..=255` into signed `-128..=127` once; Horner shift-and-subtract
        // builds `2^k - 1` without spilling registers on 16-register SSE2 targets.
        let s = (v ^ wide::u8x16::splat(0x80)).cast_signed();
        let mut out =
            wide::u8x16::ZERO - wide::i8x16::ZERO.simd_gt(v.cast_signed()).cast_unsigned();
        for thresh in [31u8, 15, 7, 3, 2, 1] {
            let biased = (thresh ^ 0x80).cast_signed();
            out = (out + out) - s.simd_gt(wide::i8x16::splat(biased)).cast_unsigned();
        }
        out + wide::u8x16::splat(1) + v.simd_eq(wide::u8x16::ZERO)
    }
));

#[cfg(all(
    feature = "wide",
    any(target_arch = "x86", target_arch = "x86_64"),
    any(feature = "std", target_feature = "avx2", target_feature = "ssse3")
))]
macro_rules! define_x86_classify_counts {
    (
        $(#[$meta:meta])*
        $fn_name:ident,
        feature = $feat:literal,
        vec = $vec:ident,
        lanes = $lanes:literal,
        all_eq = $all_eq:expr,
        load_lut = |$lut_arch:ident, $lut_ptr:ident| $load_lut:expr,
        load = $load:ident,
        store = $store:ident,
        set1 = $set1:ident,
        max = $max:ident,
        cmpeq = $cmpeq:ident,
        movemask = $movemask:ident,
        srli16 = $srli16:ident,
        and = $and:ident,
        adds = $adds:ident,
        shuffle = $shuffle:ident,
        or = $or:ident $(,)?
    ) => {
        $(#[$meta])*
        #[target_feature(enable = $feat)]
        pub(super) unsafe fn $fn_name(map: &mut [u8]) {
            #[cfg(target_arch = "x86")]
            use core::arch::x86 as arch;
            #[cfg(target_arch = "x86_64")]
            use core::arch::x86_64 as arch;

            const LANES: usize = $lanes;
            const BLOCK: usize = LANES * 4;
            const ALL_EQ_MASK: i32 = $all_eq;

            #[inline]
            #[target_feature(enable = $feat)]
            unsafe fn classify_vec(
                v: arch::$vec,
                lo_tbl: arch::$vec,
                hi_tbl: arch::$vec,
                lo_bias: arch::$vec,
                mask_0f: arch::$vec,
            ) -> arch::$vec {
                let hi_nib = arch::$and(arch::$srli16(v, 4), mask_0f);
                let lo = arch::$shuffle(lo_tbl, arch::$adds(v, lo_bias));
                let hi = arch::$shuffle(hi_tbl, hi_nib);
                arch::$or(lo, hi)
            }

            let two = arch::$set1(2);
            let lo_bias = arch::$set1(PSHUFB_LO_BIAS);
            let mask_0f = arch::$set1(0x0f);
            // SAFETY: `CLASSIFY_LO_LUT` and `CLASSIFY_HI_LUT` are 16-byte arrays valid for unaligned loads.
            let (lo_tbl, hi_tbl) = unsafe {
                let $lut_ptr = CLASSIFY_LO_LUT.as_ptr();
                let lo = {
                    use arch as $lut_arch;
                    $load_lut
                };
                let $lut_ptr = CLASSIFY_HI_LUT.as_ptr();
                let hi = {
                    use arch as $lut_arch;
                    $load_lut
                };
                (lo, hi)
            };

            let (blocks, after_blocks) = map.as_chunks_mut::<BLOCK>();
            for blk in blocks {
                let p = blk.as_mut_ptr();
                // SAFETY: `blk` is `[u8; LANES * 4]`, so offsets `0, LANES, LANES*2, LANES*3` are valid.
                unsafe {
                    let v0 = arch::$load(p.cast());
                    let v1 = arch::$load(p.add(LANES).cast());
                    let v2 = arch::$load(p.add(LANES * 2).cast());
                    let v3 = arch::$load(p.add(LANES * 3).cast());
                    let mx = arch::$max(arch::$max(v0, v1), arch::$max(v2, v3));
                    if arch::$movemask(arch::$cmpeq(arch::$max(mx, two), two)) != ALL_EQ_MASK {
                        for (k, v) in [v0, v1, v2, v3].into_iter().enumerate() {
                            arch::$store(
                                p.add(k * LANES).cast(),
                                classify_vec(v, lo_tbl, hi_tbl, lo_bias, mask_0f),
                            );
                        }
                    }
                }
            }
            let (chunks, remainder) = after_blocks.as_chunks_mut::<LANES>();
            for chunk in chunks {
                let p = chunk.as_mut_ptr();
                // SAFETY: `chunk` is `[u8; LANES]`, valid for unaligned load/store.
                unsafe {
                    let v = arch::$load(p.cast());
                    if arch::$movemask(arch::$cmpeq(arch::$max(v, two), two)) != ALL_EQ_MASK {
                        arch::$store(p.cast(), classify_vec(v, lo_tbl, hi_tbl, lo_bias, mask_0f));
                    }
                }
            }
            for byte in remainder {
                *byte = COUNT_CLASS_LOOKUP[*byte as usize];
            }
        }
    };
}

#[cfg(all(
    feature = "wide",
    any(target_arch = "x86", target_arch = "x86_64"),
    any(feature = "std", target_feature = "avx2")
))]
define_x86_classify_counts!(
    /// Runtime-dispatched 256-bit AVX2 `vpshufb` classifier so default `x86_64` builds get full
    /// AVX2 speed without requiring `-C target-cpu=native`.
    ///
    /// # Safety
    /// Caller must guarantee the CPU supports `avx2`.
    classify_counts_x86_avx2,
    feature = "avx2",
    vec = __m256i,
    lanes = 32,
    all_eq = -1,
    load_lut = |arch, p| arch::_mm256_broadcastsi128_si256(arch::_mm_loadu_si128(p.cast())),
    load = _mm256_loadu_si256,
    store = _mm256_storeu_si256,
    set1 = _mm256_set1_epi8,
    max = _mm256_max_epu8,
    cmpeq = _mm256_cmpeq_epi8,
    movemask = _mm256_movemask_epi8,
    srli16 = _mm256_srli_epi16,
    and = _mm256_and_si256,
    adds = _mm256_adds_epu8,
    shuffle = _mm256_shuffle_epi8,
    or = _mm256_or_si256,
);

#[cfg(all(
    feature = "wide",
    any(target_arch = "x86", target_arch = "x86_64"),
    any(
        all(
            not(target_feature = "avx2"),
            any(feature = "std", target_feature = "ssse3")
        ),
        all(feature = "std", test),
    )
))]
define_x86_classify_counts!(
    /// Runtime-dispatched 128-bit SSSE3 `pshufb` classifier for x86 CPUs without AVX2.
    ///
    /// # Safety
    /// Caller must guarantee the CPU supports `ssse3`.
    classify_counts_x86_ssse3,
    feature = "ssse3",
    vec = __m128i,
    lanes = 16,
    all_eq = 0xffff,
    load_lut = |arch, p| arch::_mm_loadu_si128(p.cast()),
    load = _mm_loadu_si128,
    store = _mm_storeu_si128,
    set1 = _mm_set1_epi8,
    max = _mm_max_epu8,
    cmpeq = _mm_cmpeq_epi8,
    movemask = _mm_movemask_epi8,
    srli16 = _mm_srli_epi16,
    and = _mm_and_si128,
    adds = _mm_adds_epu8,
    shuffle = _mm_shuffle_epi8,
    or = _mm_or_si128,
);

/// Classify hitcounts in `map` in place into AFL-style power-of-two buckets (matching
/// [`COUNT_CLASS_LOOKUP`]), skipping `<= 2` blocks on hardware SIMD targets.
#[cfg(feature = "wide")]
#[inline]
pub(super) fn classify_counts_simd(map: &mut [u8]) {
    if_hw_simd!({
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            target_feature = "avx2"
        ))]
        {
            // SAFETY: `avx2` is enabled at compile time.
            unsafe { classify_counts_x86_avx2(map) };
        }
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(target_feature = "avx2"),
            feature = "std"
        ))]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: Runtime check above confirmed `avx2` support.
                unsafe { classify_counts_x86_avx2(map) };
                return;
            }
            #[cfg(target_feature = "ssse3")]
            {
                // SAFETY: `ssse3` is enabled at compile time.
                unsafe { classify_counts_x86_ssse3(map) };
            }
            #[cfg(not(target_feature = "ssse3"))]
            {
                if std::arch::is_x86_feature_detected!("ssse3") {
                    // SAFETY: Runtime check above confirmed `ssse3` support.
                    unsafe { classify_counts_x86_ssse3(map) };
                    return;
                }
                classify_counts_chunks::<wide::u8x16>(map, classify_u8x16_horner);
            }
        }
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(target_feature = "avx2"),
            not(feature = "std"),
            target_feature = "ssse3"
        ))]
        {
            // SAFETY: `ssse3` is enabled at compile time.
            unsafe { classify_counts_x86_ssse3(map) };
        }
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(target_feature = "avx2"),
            not(feature = "std"),
            not(target_feature = "ssse3")
        ))]
        {
            classify_counts_chunks::<wide::u8x16>(map, classify_u8x16_horner);
        }
        #[cfg(all(
            not(any(target_arch = "x86", target_arch = "x86_64")),
            any(
                target_feature = "simd128",
                all(target_arch = "aarch64", target_feature = "neon"),
            )
        ))]
        {
            classify_counts_chunks::<wide::u8x16>(map, classify_u8x16_shuffle);
        }
        #[cfg(all(
            not(any(target_arch = "x86", target_arch = "x86_64")),
            not(any(
                target_feature = "simd128",
                all(target_arch = "aarch64", target_feature = "neon"),
            ))
        ))]
        {
            classify_counts_chunks::<wide::u8x16>(map, classify_u8x16_horner);
        }
    } else {
        classify_counts_scalar(map);
    });
}

/// Default hitcount classification (matching [`COUNT_CLASS_LOOKUP`]), dispatching to
/// `classify_counts_simd` when `wide` is enabled or the scalar fallback otherwise.
#[inline]
pub fn std_classify_counts(map: &mut [u8]) {
    #[cfg(feature = "wide")]
    classify_counts_simd(map);
    #[cfg(not(feature = "wide"))]
    classify_counts_scalar(map);
}
