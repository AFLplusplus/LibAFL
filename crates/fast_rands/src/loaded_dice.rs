/*!
Loaded Dice
============

A simple module that implements a random sampler implementing the [alias method](https://en.wikipedia.org/wiki/Alias_method). It can be used to sample from discrete probability distributions efficiently (`O(1)` per sample). One uses it by passing a vector of probabilities to the constructor. The constructor builds a data structure in `O(n)` using Vose's alias method. This data structure can then be used to sample numbers between `0` and `n` with the corresponding probabilities.

Assume we want to sample from the following distribution: `p(0)=0.5, p(1)=0.3, p(2)=0.1, p(3)=0.1`:

```rust
# extern crate fast_rands;
use fast_rands::{StdRand, loaded_dice::LoadedDiceSampler};
fn main() {
    let mut rand = StdRand::new();
    let sampler = LoadedDiceSampler::new(&[0.5, 0.3, 0.1, 0.1]).unwrap();
    let iter: usize = 100;
    for i in (0..iter) {
        println!("{}", sampler.sample(&mut rand));
    }
}
```

Original code by @eqv, see <https://github.com/eqv/loaded_dice>
*/

use alloc::{vec, vec::Vec};
use core::fmt::{self, Debug, Display, Formatter};

use super::Rand;

/// Maximum allowed absolute deviation of the input probability sum from `1.0` (exclusive).
const SUM_TOLERANCE: f64 = 1e-3;

/// An illegal argument got passed to a function.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IllegalArgumentError;

impl Display for IllegalArgumentError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Tried to construct LoadedDiceSampler with invalid probs array: must be non-empty, finite, non-negative, and sum to within {SUM_TOLERANCE:e} of 1.0"
        )
    }
}

impl Debug for IllegalArgumentError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "LoadedDiceError({self})")
    }
}

impl core::error::Error for IllegalArgumentError {}

/// Helper struct for [`LoadedDiceSampler`], stored at the index of its primary outcome.
#[derive(Debug, Clone, Copy, PartialEq)]
struct AliasEntry {
    alias: usize,
    prob_of_val: f64,
}

impl AliasEntry {
    /// Create a new [`AliasEntry`]
    fn new(alias: usize, prob_of_val: f64) -> Self {
        AliasEntry { alias, prob_of_val }
    }
}

/// A simple [`LoadedDiceSampler`]
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedDiceSampler {
    entries: Vec<AliasEntry>,
}

impl LoadedDiceSampler {
    /// Create a new [`LoadedDiceSampler`] with the given probabilities.
    ///
    /// `probs` must be non-empty, every entry must be finite and non-negative, and the sum of all
    /// entries must satisfy `(sum - 1.0).abs() < 1e-3`. Accepted probabilities are normalized by
    /// their sum when constructing the alias table. Returns `Err(IllegalArgumentError)` otherwise.
    pub fn new(probs: &[f64]) -> Result<Self, IllegalArgumentError> {
        if probs.is_empty() {
            return Err(IllegalArgumentError);
        }
        let mut sum = 0.0;
        for &p in probs {
            if !p.is_finite() || p < 0.0 {
                return Err(IllegalArgumentError);
            }
            sum += p;
        }
        // Every `p` is finite and `>= 0.0`, so `sum` is in `[0.0, +inf]` (never `NaN`).
        // Both `0.0` and `+inf` fail the tolerance check below.
        if (sum - 1.0).abs() >= SUM_TOLERANCE {
            return Err(IllegalArgumentError);
        }
        let entries = LoadedDiceSampler::construct_table(probs, sum);
        Ok(Self { entries })
    }

    /// Get one sample according to the predefined probabilities.
    #[inline]
    #[must_use]
    pub fn sample<R: Rand>(&self, rand: &mut R) -> usize {
        let len = self.entries.len();
        debug_assert_ne!(len, 0, "Length should never be 0 here.");
        let index = rand.below_or_zero(len);
        let coin = rand.next_float();
        let entry = self.entries[index];
        core::hint::select_unpredictable(coin >= entry.prob_of_val, entry.alias, index)
    }

    /// Create the table for this [`LoadedDiceSampler`] in `O(n)` via Vose's alias method.
    #[expect(clippy::cast_precision_loss)]
    fn construct_table(probs: &[f64], sum: f64) -> Vec<AliasEntry> {
        let len = probs.len();
        let scale = (len as f64) / sum;
        let mut res = Vec::with_capacity(len);
        // Single scratch buffer storing `small` in `0..small_end` and `large` in `large_start..len`.
        let mut work = vec![0usize; len];
        let mut small_end = 0;
        let mut large_start = len;

        for (i, &p) in probs.iter().enumerate() {
            let sp = p * scale;
            res.push(AliasEntry::new(i, sp));
            if sp < 1.0 {
                work[small_end] = i;
                small_end += 1;
            } else {
                large_start -= 1;
                work[large_start] = i;
            }
        }

        while small_end > 0 && large_start < len {
            small_end -= 1;
            let s = work[small_end];
            let l = work[large_start];
            large_start += 1;

            let sp = res[s].prob_of_val;
            res[s].alias = l;
            // `(lp - 1.0)` is exact by Sterbenz's lemma for `0.5 <= lp <= 2.0`.
            let rem = (res[l].prob_of_val - 1.0) + sp;
            res[l].prob_of_val = rem;
            if rem < 1.0 {
                work[small_end] = l;
                small_end += 1;
            } else {
                large_start -= 1;
                work[large_start] = l;
            }
        }

        // Remaining entries have probability ~1.0 (modulo floating-point rounding),
        // and their `alias` is already initialized to their own index.
        for &l in &work[large_start..len] {
            res[l].prob_of_val = 1.0;
        }
        for &s in &work[..small_end] {
            res[s].prob_of_val = 1.0;
        }

        res
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::{format, vec, vec::Vec};

    use super::{AliasEntry, LoadedDiceSampler};
    use crate::{Rand, StdRand};

    struct FixedRand {
        index: usize,
        coin: f64,
    }

    impl Rand for FixedRand {
        fn set_seed(&mut self, _seed: u64) {}

        fn next(&mut self) -> u64 {
            0
        }

        fn next_float(&mut self) -> f64 {
            self.coin
        }

        fn below_or_zero(&mut self, _n: usize) -> usize {
            self.index
        }
    }

    #[expect(clippy::cast_precision_loss)]
    fn assert_exact_distribution(probs: &[f64]) -> LoadedDiceSampler {
        let sampler = LoadedDiceSampler::new(probs).unwrap();
        let len = probs.len();
        assert_eq!(sampler.entries.len(), len);
        let mut mass = vec![0.0f64; len];
        for (i, entry) in sampler.entries.iter().enumerate() {
            assert!(
                (0.0..=1.0).contains(&entry.prob_of_val),
                "idx {i}: prob_of_val {} out of [0, 1]",
                entry.prob_of_val
            );
            assert!(
                entry.alias < len,
                "idx {i}: alias {} out of bounds",
                entry.alias
            );
            mass[i] += entry.prob_of_val;
            mass[entry.alias] += 1.0 - entry.prob_of_val;
        }
        let sum: f64 = probs.iter().sum();
        let n = len as f64;
        for (i, (&p, &m)) in probs.iter().zip(&mass).enumerate() {
            let actual = m / n;
            let expected = p / sum;
            if p == 0.0 {
                assert!(actual == 0.0, "idx {i}: zero-prob entry got {actual}");
            } else {
                assert!(
                    (actual - expected).abs() < 1e-12,
                    "idx {i}: got {actual}, expected {expected}"
                );
            }
        }
        sampler
    }

    #[test]
    #[expect(clippy::cast_precision_loss)]
    fn test_loaded_dice() {
        let mut rng = StdRand::with_seed(1337);
        let len = rng.between(3, 9);
        let base = (0..len).map(|_| rng.next_float()).collect::<Vec<_>>();
        let sum: f64 = base.iter().sum();
        let base = base.iter().map(|v| v / sum).collect::<Vec<_>>();
        let sampler = LoadedDiceSampler::new(&base).unwrap();
        let mut res: Vec<usize> = vec![0; len];
        let iter: usize = 1000000;
        for _ in 0..iter {
            let i = sampler.sample(&mut rng);
            res[i] += 1;
        }
        let _res_p = res
            .iter()
            .map(|&f| f as f64 / iter as f64)
            .collect::<Vec<_>>();
        //println!("{:?}", res_p);
        for (i, c) in res.iter().enumerate() {
            let p_i = *c as f64 / iter as f64;
            assert!(base[i] * 0.99 < p_i && base[i] * 1.01 > p_i);
        }
    }

    #[test]
    #[expect(clippy::cast_precision_loss)]
    fn test_loaded_dice_exact_distribution_and_boundaries() {
        const {
            assert!(size_of::<AliasEntry>() <= size_of::<(usize, f64)>());
        }

        let single = assert_exact_distribution(&[1.0]);
        assert_eq!(
            single.sample(&mut FixedRand {
                index: 0,
                coin: 0.0
            }),
            0
        );
        assert_eq!(
            single.sample(&mut FixedRand {
                index: 0,
                coin: 1.0
            }),
            0
        );

        for zero in [0.0, -0.0] {
            let two = assert_exact_distribution(&[zero, 1.0]);
            // `coin == 0.0` must never return a zero-probability entry.
            assert_eq!(
                two.sample(&mut FixedRand {
                    index: 0,
                    coin: 0.0
                }),
                1
            );
            // `coin == 1.0` on a leftover entry must return the entry itself.
            assert_eq!(
                two.sample(&mut FixedRand {
                    index: 1,
                    coin: 1.0
                }),
                1
            );
        }

        // Harmonic distribution (128 entries) checked analytically to 1e-12.
        let len = 128usize;
        let weights: Vec<f64> = (0..len).map(|i| 1.0 / (i + 1) as f64).collect();
        let sum: f64 = weights.iter().sum();
        let base: Vec<f64> = weights.iter().map(|&w| w / sum).collect();
        let _ = assert_exact_distribution(&base);

        // Unnormalized sums within `1e-3` at large `n` must normalize without promoting zeros.
        for tail in [0.9991, 1.0009] {
            let mut probs = vec![0.0; 10_000];
            probs[9_999] = tail;
            let _ = assert_exact_distribution(&probs);
        }

        let mut tiny_plus_tail = vec![1e-6; 10_000];
        tiny_plus_tail[9_999] = 0.989_101;
        let _ = assert_exact_distribution(&tiny_plus_tail);

        let empty_err = LoadedDiceSampler::new(&[]).unwrap_err();
        assert!(format!("{empty_err:?}").contains("within 1e-3 of 1.0"));
        assert!(format!("{empty_err}").contains("within 1e-3 of 1.0"));
        let _: &dyn core::error::Error = &empty_err;
        assert!(LoadedDiceSampler::new(&[f64::NAN, 1.0]).is_err());
        assert!(LoadedDiceSampler::new(&[f64::INFINITY, 0.0]).is_err());
        assert!(LoadedDiceSampler::new(&[f64::NEG_INFINITY, 1.0]).is_err());
        assert!(LoadedDiceSampler::new(&[f64::MAX, f64::MAX]).is_err());
        assert!(LoadedDiceSampler::new(&[-0.5, 1.5]).is_err());
        assert!(LoadedDiceSampler::new(&[0.0, 0.0]).is_err());
        assert!(LoadedDiceSampler::new(&[-0.0]).is_err());
        assert!(LoadedDiceSampler::new(&[0.2, 0.2]).is_err());
        assert!(LoadedDiceSampler::new(&[2.0, 2.0]).is_err());
        assert!(LoadedDiceSampler::new(&[0.9989]).is_err());
        assert!(LoadedDiceSampler::new(&[1.0011]).is_err());
    }
}
