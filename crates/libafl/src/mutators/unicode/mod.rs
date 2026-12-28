//! Mutators for preserving unicode string categories,
//! which may be useful for certain targets which are primarily string-oriented.
use alloc::{borrow::Cow, vec::Vec};
use core::{
    cmp::{Ordering, Reverse},
    num::NonZero,
    ops::Range,
};

use libafl_bolts::{Error, HasLen, Named, rands::Rand};

use crate::{
    HasMetadata,
    corpus::{CorpusId, HasTestcase, Testcase},
    inputs::{BytesInput, HasMutatorBytes, ResizableMutator},
    mutators::{MutationResult, Mutator, Tokens, rand_range},
    nonzero,
    stages::{
        UnicodeIdentificationMetadata,
        mutational::{MutatedTransform, MutatedTransformPost},
    },
    state::{HasCorpus, HasMaxSize, HasRand},
};

/// Unicode category data, as used by string analysis and mutators.
#[expect(missing_docs, clippy::redundant_static_lifetimes)]
pub mod unicode_categories;

/// Input which contains the context necessary to perform unicode mutations
pub type UnicodeInput = (BytesInput, UnicodeIdentificationMetadata);

impl<S> MutatedTransform<BytesInput, S> for UnicodeInput
where
    S: HasCorpus<BytesInput> + HasTestcase<BytesInput>,
{
    type Post = UnicodeIdentificationMetadata;

    fn try_transform_from(base: &mut Testcase<BytesInput>, state: &S) -> Result<Self, Error> {
        let input = base.load_input(state.corpus())?.clone();
        let metadata = base.metadata::<UnicodeIdentificationMetadata>().cloned()?;
        Ok((input, metadata))
    }

    fn try_transform_into(self, _state: &S) -> Result<(BytesInput, Self::Post), Error> {
        Ok(self)
    }
}

impl<S> MutatedTransformPost<S> for UnicodeIdentificationMetadata
where
    S: HasTestcase<BytesInput>,
{
    fn post_exec(self, state: &mut S, corpus_id: Option<CorpusId>) -> Result<(), Error> {
        if let Some(corpus_id) = corpus_id {
            let mut tc = state.testcase_mut(corpus_id)?;
            tc.add_metadata(self);
        }
        Ok(())
    }
}

const MAX_CHARS: usize = 16;
const NUM_CATEGORIES: usize = unicode_categories::BY_NAME.len();

const CATEGORY_SIZES: [usize; NUM_CATEGORIES] = {
    let mut sizes = [0usize; NUM_CATEGORIES];
    let mut i = 0;
    while i < NUM_CATEGORIES {
        let ranges = unicode_categories::BY_NAME[i].1;
        let mut sum = 0usize;
        let mut j = 0;
        while j < ranges.len() {
            sum += (ranges[j].1 - ranges[j].0 + 1) as usize;
            j += 1;
        }
        sizes[i] = sum;
        i += 1;
    }
    sizes
};

fn choose_start<R: Rand>(
    rand: &mut R,
    bytes: &[u8],
    meta: &UnicodeIdentificationMetadata,
) -> Option<(usize, usize)> {
    let bytes_len = NonZero::new(bytes.len())?;
    let idx = rand.below(bytes_len);

    if let [(start, range)] = meta.ranges().as_slice() {
        return idx
            .checked_sub(*start)
            .and_then(|rel| (rel < range.len() && range[rel]).then_some((*start, range.len())));
    }

    let mut options = Vec::new();
    for (start, range) in meta.ranges() {
        if idx
            .checked_sub(*start)
            .is_some_and(|rel| rel < range.len() && range[rel])
        {
            options.push((*start, range));
        }
    }
    match options.len() {
        0 => None,
        1 => Some((options[0].0, options[0].1.len())),
        options_len => {
            // # Safety
            // options.len() is checked above.
            let options_len_squared = unsafe { NonZero::new_unchecked(options_len * options_len) };
            // bias towards longer strings
            options.sort_by_cached_key(|(_, entries)| entries.count_ones());
            let selected =
                libafl_bolts::math::integer_sqrt(rand.below(options_len_squared) as u64) as usize;
            Some((options[selected].0, options[selected].1.len()))
        }
    }
}

fn get_subcategory<T: Ord + Copy>(needle: T, haystack: &[(T, T)]) -> Option<(T, T)> {
    haystack
        .binary_search_by(|&(min, max)| match min.cmp(&needle) {
            Ordering::Less | Ordering::Equal => match needle.cmp(&max) {
                Ordering::Less | Ordering::Equal => Ordering::Equal,
                Ordering::Greater => Ordering::Less,
            },
            Ordering::Greater => Ordering::Greater,
        })
        .ok()
        .map(|idx| haystack[idx])
}

fn pick_random_char<R: Rand>(rand: &mut R, string: &str) -> (usize, char) {
    // Bounded rejection sampling gives uniform 1/N_chars selection without allocating (acceptance
    // probability >= 1/4 since UTF-8 chars are <= 4 bytes, and 1.0 on ASCII), with a backward-snap
    // fallback for constant/pathological test RNGs.
    const MAX_REJECTION_TRIES: usize = 16;
    let len = NonZero::new(string.len()).expect("Got empty string in unicode mutator");
    let mut byte_idx = 0;
    for _ in 0..MAX_REJECTION_TRIES {
        byte_idx = rand.below(len);
        if string.is_char_boundary(byte_idx) {
            return (byte_idx, string[byte_idx..].chars().next().unwrap());
        }
    }
    while !string.is_char_boundary(byte_idx) {
        byte_idx -= 1;
    }
    (byte_idx, string[byte_idx..].chars().next().unwrap())
}

fn find_range<F: Fn(char) -> bool>(
    string: &str,
    char_start: usize,
    char_len: usize,
    predicate: F,
) -> Range<usize> {
    let start = string[..char_start]
        .char_indices()
        .rev()
        .take_while(|&(_, c)| predicate(c))
        .last()
        .map_or(char_start, |(i, _)| i);
    let after = char_start + char_len;
    let end = string[after..]
        .char_indices()
        .take_while(|&(_, c)| predicate(c))
        .last()
        .map_or(after, |(i, c)| after + i + c.len_utf8());
    start..end
}

fn shift_range(base: usize, range: Range<usize>) -> Range<usize> {
    (base + range.start)..(base + range.end)
}

struct CategoryRange {
    range: Range<usize>,
    category: &'static [(u32, u32)],
    size: usize,
}

fn choose_category_range<R: Rand>(rand: &mut R, string: &str) -> CategoryRange {
    let (char_start, c) = pick_random_char(rand, string);
    let expanded = c as u32;

    let mut matches = [(0usize, 0usize); NUM_CATEGORIES];
    let mut count = 0usize;
    for (idx, &(_name, category)) in unicode_categories::BY_NAME.iter().enumerate() {
        if get_subcategory(expanded, category).is_some() {
            matches[count] = (idx, CATEGORY_SIZES[idx]);
            count += 1;
        }
    }

    // Bias towards smaller regions to keep mutations close to the original.
    let active = &mut matches[..count];
    active.sort_unstable_by_key(|&(_, size)| Reverse(size));
    let options = NonZero::new(count * count).expect("Empty categories in choose_category_range");
    let selected_idx = libafl_bolts::math::integer_sqrt(rand.below(options) as u64) as usize;
    let (cat_idx, cat_size) = active[selected_idx];
    let selected = unicode_categories::BY_NAME[cat_idx].1;

    CategoryRange {
        range: find_range(string, char_start, c.len_utf8(), |c| {
            get_subcategory(c as u32, selected).is_some()
        }),
        category: selected,
        size: cat_size,
    }
}

fn choose_subcategory_range<R: Rand>(rand: &mut R, string: &str) -> (Range<usize>, (u32, u32)) {
    let (char_start, c) = pick_random_char(rand, string);
    let expanded = c as u32;

    let mut matches = [(0u32, 0u32); NUM_CATEGORIES];
    let mut count = 0usize;
    for &(_name, category) in unicode_categories::BY_NAME {
        if let Some(subcategory) = get_subcategory(expanded, category) {
            matches[count] = subcategory;
            count += 1;
        }
    }

    let active = &mut matches[..count];
    active.sort_unstable_by_key(|&(min, max)| Reverse(max - min + 1));
    let options =
        NonZero::new(count * count).expect("Empty subcategories in choose_subcategory_range");
    let selected_idx = libafl_bolts::math::integer_sqrt(rand.below(options) as u64) as usize;
    let selected = active[selected_idx];

    (
        find_range(string, char_start, c.len_utf8(), |c| {
            let expanded = c as u32;
            selected.0 <= expanded && expanded <= selected.1
        }),
        selected,
    )
}

fn rand_replace_range<S: HasRand + HasMaxSize, F: Fn(&mut S) -> char>(
    state: &mut S,
    input: &mut UnicodeInput,
    range: Range<usize>,
    char_gen: F,
) -> MutationResult {
    let temp_range = rand_range(state, range.end - range.start, nonzero!(MAX_CHARS));
    let range = (range.start + temp_range.start)..(range.start + temp_range.end);
    let range = match core::str::from_utf8(&input.0.mutator_bytes()[range.clone()]) {
        Ok(_) => range,
        Err(e) => range.start..(range.start + e.valid_up_to()),
    };

    if range.start == range.end {
        return MutationResult::Skipped;
    }

    let replace_len = state.rand_mut().below(nonzero!(MAX_CHARS));
    let orig_len = range.end - range.start;
    if input.0.len() - orig_len + replace_len > state.max_size() {
        return MutationResult::Skipped;
    }

    let mut replacement = [0u8; MAX_CHARS];
    let mut rep_len = 0usize;

    while rep_len < replace_len {
        let new_c = char_gen(state);
        let char_len = new_c.len_utf8();
        if rep_len + char_len > replace_len {
            break;
        }
        new_c.encode_utf8(&mut replacement[rep_len..]);
        rep_len += char_len;
    }

    input
        .0
        .splice(range, replacement[..rep_len].iter().copied());
    input.1 = UnicodeIdentificationMetadata::new(input.0.mutator_bytes());

    MutationResult::Mutated
}

fn token_replace_range<S, F>(
    state: &mut S,
    input: &mut UnicodeInput,
    pick_range: F,
) -> Result<MutationResult, Error>
where
    S: HasRand + HasMaxSize + HasMetadata,
    F: FnOnce(&mut S::Rand, &str) -> Range<usize>,
{
    if input.0.mutator_bytes().is_empty() {
        return Ok(MutationResult::Skipped);
    }
    let Some(tokens_len) = state
        .metadata_map()
        .get::<Tokens>()
        .and_then(|meta| NonZero::new(meta.tokens().len()))
    else {
        return Ok(MutationResult::Skipped);
    };
    let token_idx = state.rand_mut().below(tokens_len);

    let bytes = input.0.mutator_bytes();
    let Some((base, len)) = choose_start(state.rand_mut(), bytes, &input.1) else {
        return Ok(MutationResult::Skipped);
    };
    let substring = core::str::from_utf8(&bytes[base..][..len])?;
    let range = shift_range(base, pick_range(state.rand_mut(), substring));

    let meta = state.metadata_map().get::<Tokens>().unwrap();
    let token = &meta.tokens()[token_idx];
    if input.0.len() - (range.end - range.start) + token.len() > state.max_size() {
        return Ok(MutationResult::Skipped);
    }

    input.0.splice(range, token.iter().copied());
    input.1 = UnicodeIdentificationMetadata::new(input.0.mutator_bytes());
    Ok(MutationResult::Mutated)
}

/// Mutator which randomly replaces a randomly selected range of bytes with bytes that preserve the
/// range's category
#[derive(Debug, Default)]
pub struct UnicodeCategoryRandMutator;

impl Named for UnicodeCategoryRandMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("string-category-rand");
        &NAME
    }
}

impl<S> Mutator<UnicodeInput, S> for UnicodeCategoryRandMutator
where
    S: HasRand + HasMaxSize,
{
    fn mutate(&mut self, state: &mut S, input: &mut UnicodeInput) -> Result<MutationResult, Error> {
        if input.0.mutator_bytes().is_empty() {
            return Ok(MutationResult::Skipped);
        }

        let bytes = input.0.mutator_bytes();
        let Some((base, len)) = choose_start(state.rand_mut(), bytes, &input.1) else {
            return Ok(MutationResult::Skipped);
        };
        let substring = core::str::from_utf8(&bytes[base..][..len])?;
        let CategoryRange {
            range: rel_range,
            category,
            size: options,
        } = choose_category_range(state.rand_mut(), substring);
        let range = shift_range(base, rel_range);
        let options = NonZero::new(options).expect("Empty category in UnicodeCategoryRandMutator");

        let char_gen = |state: &mut S| loop {
            let mut selected = state.rand_mut().below(options);
            for &(min, max) in category {
                if let Some(next_selected) = selected.checked_sub(max as usize - min as usize + 1) {
                    selected = next_selected;
                } else if let Some(new_c) = char::from_u32(selected as u32 + min) {
                    return new_c;
                } else {
                    break;
                }
            }
        };

        Ok(rand_replace_range(state, input, range, char_gen))
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

/// Mutator which randomly replaces a randomly selected range of bytes with bytes that preserve the
/// range's subcategory
#[derive(Debug, Default)]
pub struct UnicodeSubcategoryRandMutator;

impl Named for UnicodeSubcategoryRandMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("string-subcategory-rand");
        &NAME
    }
}

impl<S> Mutator<UnicodeInput, S> for UnicodeSubcategoryRandMutator
where
    S: HasRand + HasMaxSize,
{
    fn mutate(&mut self, state: &mut S, input: &mut UnicodeInput) -> Result<MutationResult, Error> {
        if input.0.mutator_bytes().is_empty() {
            return Ok(MutationResult::Skipped);
        }

        let bytes = input.0.mutator_bytes();
        let Some((base, len)) = choose_start(state.rand_mut(), bytes, &input.1) else {
            return Ok(MutationResult::Skipped);
        };
        let substring = core::str::from_utf8(&bytes[base..][..len])?;
        let (rel_range, subcategory) = choose_subcategory_range(state.rand_mut(), substring);
        let range = shift_range(base, rel_range);

        let Some(options) = NonZero::new(subcategory.1 as usize - subcategory.0 as usize + 1)
        else {
            return Ok(MutationResult::Skipped);
        };
        let char_gen = |state: &mut S| loop {
            let selected = state.rand_mut().below(options);
            if let Some(new_c) = char::from_u32(selected as u32 + subcategory.0) {
                return new_c;
            }
        };

        Ok(rand_replace_range(state, input, range, char_gen))
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

/// Mutator which randomly replaces a full category-contiguous region of chars with a random token
#[derive(Debug, Default)]
pub struct UnicodeCategoryTokenReplaceMutator;

impl Named for UnicodeCategoryTokenReplaceMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("string-category-token-replace");
        &NAME
    }
}

impl<S> Mutator<UnicodeInput, S> for UnicodeCategoryTokenReplaceMutator
where
    S: HasRand + HasMaxSize + HasMetadata,
{
    fn mutate(&mut self, state: &mut S, input: &mut UnicodeInput) -> Result<MutationResult, Error> {
        token_replace_range(state, input, |rand, substring| {
            choose_category_range(rand, substring).range
        })
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

/// Mutator which randomly replaces a full subcategory-contiguous region of chars with a random token
#[derive(Debug, Default)]
pub struct UnicodeSubcategoryTokenReplaceMutator;

impl Named for UnicodeSubcategoryTokenReplaceMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("string-subcategory-replace");
        &NAME
    }
}

impl<S> Mutator<UnicodeInput, S> for UnicodeSubcategoryTokenReplaceMutator
where
    S: HasRand + HasMaxSize + HasMetadata,
{
    fn mutate(&mut self, state: &mut S, input: &mut UnicodeInput) -> Result<MutationResult, Error> {
        token_replace_range(state, input, |rand, substring| {
            choose_subcategory_range(rand, substring).0
        })
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use libafl_bolts::{Error, rands::StdRand};

    use crate::{
        HasMetadata,
        corpus::NopCorpus,
        inputs::{BytesInput, HasMutatorBytes},
        mutators::{
            MutationResult, Mutator, Tokens, UnicodeCategoryRandMutator,
            UnicodeCategoryTokenReplaceMutator, UnicodeSubcategoryRandMutator,
            UnicodeSubcategoryTokenReplaceMutator,
        },
        stages::UnicodeIdentificationMetadata,
        state::StdState,
    };

    // a not-so-useful test for this
    #[test]
    fn mutate_hex() {
        let result: Result<(), Error> = (|| {
            let hex = "0123456789abcdef0123456789abcdef";
            let mut bytes = BytesInput::from(hex.as_bytes());

            let mut mutator = UnicodeCategoryRandMutator;

            let mut state = StdState::new(
                StdRand::with_seed(0),
                NopCorpus::<BytesInput>::new(),
                NopCorpus::new(),
                &mut (),
                &mut (),
            )?;

            for _ in 0..(1 << 12) {
                let metadata = UnicodeIdentificationMetadata::new(bytes.mutator_bytes());
                let mut input = (bytes, metadata);
                let _ = mutator.mutate(&mut state, &mut input);
                assert!(core::str::from_utf8(input.0.mutator_bytes()).is_ok());
                bytes = input.0;
            }

            Ok(())
        })();

        if let Err(e) = result {
            panic!("failed with error: {e}");
        }
    }

    #[test]
    fn mutate_hex_subcat() {
        let result: Result<(), Error> = (|| {
            let hex = "0123456789abcdef0123456789abcdef";
            let mut bytes = BytesInput::from(hex.as_bytes());

            let mut mutator = UnicodeSubcategoryRandMutator;

            let mut state = StdState::new(
                StdRand::with_seed(0),
                NopCorpus::<BytesInput>::new(),
                NopCorpus::new(),
                &mut (),
                &mut (),
            )?;

            for _ in 0..(1 << 12) {
                let metadata = UnicodeIdentificationMetadata::new(bytes.mutator_bytes());
                let mut input = (bytes, metadata);
                let _ = mutator.mutate(&mut state, &mut input);
                assert!(core::str::from_utf8(input.0.mutator_bytes()).is_ok());
                bytes = input.0;
            }

            Ok(())
        })();

        if let Err(e) = result {
            panic!("failed with error: {e}");
        }
    }

    #[test]
    fn mutate_preserves_non_utf8_prefix_at_nonzero_base() {
        let mut state = StdState::new(
            StdRand::with_seed(42),
            NopCorpus::<BytesInput>::new(),
            NopCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        state.add_metadata(Tokens::from([b"TOK".as_slice()]));

        let raw = b"\xff\xfehello";

        // Category and subcategory rand mutators must mutate the UTF-8 suffix, preserving the prefix.
        for mutator_idx in 0..2 {
            let mut mutated = false;
            for _ in 0..64 {
                let mut input = (
                    BytesInput::from(raw.as_slice()),
                    UnicodeIdentificationMetadata::new(raw),
                );
                let res = if mutator_idx == 0 {
                    UnicodeCategoryRandMutator
                        .mutate(&mut state, &mut input)
                        .unwrap()
                } else {
                    UnicodeSubcategoryRandMutator
                        .mutate(&mut state, &mut input)
                        .unwrap()
                };
                if res == MutationResult::Mutated {
                    mutated = true;
                    assert_eq!(&input.0.mutator_bytes()[..2], b"\xff\xfe");
                    assert!(core::str::from_utf8(&input.0.mutator_bytes()[2..]).is_ok());
                }
            }
            assert!(mutated, "mutator {mutator_idx} never mutated non-zero base");
        }

        // Token replace mutators must replace "hello" at offset 2, never corrupting offset 0.
        for mutator_idx in 0..2 {
            let mut mutated = false;
            for _ in 0..64 {
                let mut input = (
                    BytesInput::from(raw.as_slice()),
                    UnicodeIdentificationMetadata::new(raw),
                );
                let res = if mutator_idx == 0 {
                    UnicodeCategoryTokenReplaceMutator
                        .mutate(&mut state, &mut input)
                        .unwrap()
                } else {
                    UnicodeSubcategoryTokenReplaceMutator
                        .mutate(&mut state, &mut input)
                        .unwrap()
                };
                if res == MutationResult::Mutated {
                    mutated = true;
                    assert_eq!(input.0.mutator_bytes(), b"\xff\xfeTOK");
                }
            }
            assert!(mutated, "token mutator {mutator_idx} never mutated");
        }
    }
}
