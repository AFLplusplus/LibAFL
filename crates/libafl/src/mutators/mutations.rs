//! A wide variety of mutations used during fuzzing.

use alloc::{
    borrow::{Cow, ToOwned},
    vec::Vec,
};
use core::{
    cmp::min,
    marker::PhantomData,
    mem::size_of,
    num::{NonZero, NonZeroUsize},
    ops::Range,
};

use libafl_bolts::{
    Named,
    rands::{Rand, fast_bound},
};

use crate::{
    Error,
    corpus::Corpus,
    inputs::{HasMutatorBytes, ResizableMutator},
    mutators::{MutationResult, Mutator},
    nonzero, random_corpus_id_with_disabled,
    state::{HasCorpus, HasMaxSize, HasRand},
};

/// Mem move in the own vec
#[inline]
pub(crate) unsafe fn buffer_self_copy<T>(data: &mut [T], from: usize, to: usize, len: usize) {
    debug_assert!(!data.is_empty());
    debug_assert!(from + len <= data.len());
    debug_assert!(to + len <= data.len());
    if len != 0 && from != to {
        let ptr = data.as_mut_ptr();
        unsafe {
            core::ptr::copy(ptr.add(from), ptr.add(to), len);
        }
    }
}

/// Mem move between vecs
#[inline]
pub(crate) unsafe fn buffer_copy<T>(dst: &mut [T], src: &[T], from: usize, to: usize, len: usize) {
    debug_assert!(!dst.is_empty());
    debug_assert!(!src.is_empty());
    debug_assert!(from + len <= src.len());
    debug_assert!(to + len <= dst.len());
    let dst_ptr = dst.as_mut_ptr();
    let src_ptr = src.as_ptr();
    if len != 0 {
        unsafe {
            core::ptr::copy(src_ptr.add(from), dst_ptr.add(to), len);
        }
    }
}

/// A simple way to set buffer contents.
/// The compiler does the heavy lifting.
/// see <https://stackoverflow.com/a/51732799/1345238/>
#[inline]
pub fn buffer_set<T: Clone>(data: &mut [T], from: usize, len: usize, val: T) {
    debug_assert!(from + len <= data.len());
    data[from..(from + len)].fill(val);
}

/// Generate a range of values where (upon repeated calls) each index is likely to appear in the
/// provided range as likely as any other value
///
/// The solution for this is to specify a window length, then pretend we can start at indices that
/// would lead to invalid ranges. Then, clamp the values.
///
/// This problem corresponds to: <https://oeis.org/A059036>
#[inline]
pub fn rand_range<S: HasRand>(state: &mut S, upper: usize, max_len: NonZeroUsize) -> Range<usize> {
    let rand = state.rand_mut();
    range_from_raw([rand.next(), rand.next()], upper, max_len)
}

#[inline]
fn range_from_raw(raw: [u64; 2], upper: usize, max_len: NonZeroUsize) -> Range<usize> {
    let len = 1 + fast_bound(raw[0], max_len);
    // sample from [1..upper + len]
    let end = 1 + NonZero::new(upper + len - 1).map_or(0, |n| fast_bound(raw[1], n));
    end.saturating_sub(len)..min(end, upper)
}

/// The max value that will be added or subtracted during add mutations
pub const ARITH_MAX: usize = 35;

/// Interesting 8-bit values from AFL
pub const INTERESTING_8: [i8; 9] = [-128, -1, 0, 1, 16, 32, 64, 100, 127];
/// Interesting 16-bit values from AFL
pub const INTERESTING_16: [i16; 19] = [
    -128, -1, 0, 1, 16, 32, 64, 100, 127, -32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767,
];
/// Interesting 32-bit values from AFL
pub const INTERESTING_32: [i32; 27] = [
    -128,
    -1,
    0,
    1,
    16,
    32,
    64,
    100,
    127,
    -32768,
    -129,
    128,
    255,
    256,
    512,
    1000,
    1024,
    4096,
    32767,
    -2147483648,
    -100663046,
    -32769,
    32768,
    65535,
    65536,
    100663045,
    2147483647,
];

/// Bitflip mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BitFlipMutator;

impl<I, S> Mutator<I, S> for BitFlipMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        if input.mutator_bytes().is_empty() {
            Ok(MutationResult::Skipped)
        } else {
            let bit = 1 << state.rand_mut().choose(0..8).unwrap();
            let byte = state.rand_mut().choose(input.mutator_bytes_mut()).unwrap();
            *byte ^= bit;
            Ok(MutationResult::Mutated)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BitFlipMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BitFlipMutator");
        &NAME
    }
}

impl BitFlipMutator {
    /// Creates a new [`BitFlipMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Byteflip mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct ByteFlipMutator;

impl<I, S> Mutator<I, S> for ByteFlipMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        if input.mutator_bytes().is_empty() {
            Ok(MutationResult::Skipped)
        } else {
            *state.rand_mut().choose(input.mutator_bytes_mut()).unwrap() ^= 0xff;
            Ok(MutationResult::Mutated)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for ByteFlipMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ByteFlipMutator");
        &NAME
    }
}

impl ByteFlipMutator {
    /// Creates a new [`ByteFlipMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Byte increment mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct ByteIncMutator;

impl<I, S> Mutator<I, S> for ByteIncMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        if input.mutator_bytes().is_empty() {
            Ok(MutationResult::Skipped)
        } else {
            let byte = state.rand_mut().choose(input.mutator_bytes_mut()).unwrap();
            *byte = byte.wrapping_add(1);
            Ok(MutationResult::Mutated)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for ByteIncMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ByteIncMutator");
        &NAME
    }
}

impl ByteIncMutator {
    /// Creates a new [`ByteIncMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Byte decrement mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct ByteDecMutator;

impl<I, S> Mutator<I, S> for ByteDecMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        if input.mutator_bytes().is_empty() {
            Ok(MutationResult::Skipped)
        } else {
            let byte = state.rand_mut().choose(input.mutator_bytes_mut()).unwrap();
            *byte = byte.wrapping_sub(1);
            Ok(MutationResult::Mutated)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for ByteDecMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ByteDecMutator");
        &NAME
    }
}

impl ByteDecMutator {
    /// Creates a a new [`ByteDecMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Byte negate mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct ByteNegMutator;

impl<I, S> Mutator<I, S> for ByteNegMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        if input.mutator_bytes().is_empty() {
            Ok(MutationResult::Skipped)
        } else {
            let byte = state.rand_mut().choose(input.mutator_bytes_mut()).unwrap();
            *byte = byte.wrapping_neg();
            Ok(MutationResult::Mutated)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for ByteNegMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ByteNegMutator");
        &NAME
    }
}

impl ByteNegMutator {
    /// Creates a new [`ByteNegMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Byte random mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct ByteRandMutator;

impl<I, S> Mutator<I, S> for ByteRandMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        if input.mutator_bytes().is_empty() {
            Ok(MutationResult::Skipped)
        } else {
            let byte = state.rand_mut().choose(input.mutator_bytes_mut()).unwrap();
            *byte ^= 1 + state.rand_mut().below(nonzero!(254)) as u8;
            Ok(MutationResult::Mutated)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for ByteRandMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ByteRandMutator");
        &NAME
    }
}

impl ByteRandMutator {
    /// Creates a new [`ByteRandMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

// Helper macro that defines the arithmetic addition/subtraction mutations where random slices
// within the input are treated as u8, u16, u32, or u64, then mutated in place.
macro_rules! add_mutator_impl {
    ($name: ident, $size: ty) => {
        #[doc = concat!("Adds or subtracts a random value up to `ARITH_MAX` to a [`", stringify!($size), "`] at a random place in the [`Vec`], in random byte order.")]
        #[derive(Default, Debug)]
        pub struct $name;

        #[allow(trivial_numeric_casts)] // only for some calls of the macro
        impl<I, S> Mutator<I, S> for $name
        where
            S: HasRand,
            I: HasMutatorBytes,
        {
            fn mutate(
                &mut self,
                state: &mut S,
                input: &mut I,

            ) -> Result<MutationResult, Error> {
                let bytes = input.mutator_bytes_mut();
                let Some(rem) = bytes.len().checked_sub(size_of::<$size>()) else {
                    return Ok(MutationResult::Skipped);
                };
                let rand = state.rand_mut();
                let index = rand.below(NonZero::new(rem + 1).unwrap());
                let window = &mut bytes[index..index + size_of::<$size>()];
                let val = <$size>::from_ne_bytes((*window).try_into().unwrap());

                let num = 1 + rand.below(nonzero!(ARITH_MAX)) as $size;
                let new_val = match rand.below(nonzero!(4)) {
                    0 => val.wrapping_add(num),
                    1 => val.wrapping_sub(num),
                    2 => val.swap_bytes().wrapping_add(num).swap_bytes(),
                    _ => val.swap_bytes().wrapping_sub(num).swap_bytes(),
                };

                window.copy_from_slice(&new_val.to_ne_bytes());
                Ok(MutationResult::Mutated)
            }
            #[inline]
            fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<crate::corpus::CorpusId>) -> Result<(), Error> {
                Ok(())
            }
        }

        impl Named for $name {
            fn name(&self) -> &Cow<'static, str> {
                static NAME: Cow<'static, str> = Cow::Borrowed(stringify!($name));
                &NAME
            }
        }

        impl $name {
            #[doc = concat!("Creates a new [`", stringify!($name), "`].")]
            #[must_use]
            pub fn new() -> Self {
                Self
            }
        }
    };
}

add_mutator_impl!(ByteAddMutator, u8);
add_mutator_impl!(WordAddMutator, u16);
add_mutator_impl!(DwordAddMutator, u32);
add_mutator_impl!(QwordAddMutator, u64);

///////////////////////////

macro_rules! interesting_mutator_impl {
    ($name:ident, $size:ty, $interesting:ident) => {
        /// Inserts an interesting value at a random place in the input vector
        #[derive(Default, Debug)]
        pub struct $name;

        impl<I, S> Mutator<I, S> for $name
        where
            S: HasRand,
            I: HasMutatorBytes,
        {
            #[expect(clippy::cast_sign_loss)]
            fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
                if input.mutator_bytes().len() < size_of::<$size>() {
                    Ok(MutationResult::Skipped)
                } else {
                    let bytes = input.mutator_bytes_mut();
                    let upper_bound = (bytes.len() + 1 - size_of::<$size>());
                    // # Safety
                    // the length is at least as large as the size here (checked above), and we add a 1 -> never zero.
                    let idx = state
                        .rand_mut()
                        .below(unsafe { NonZero::new_unchecked(upper_bound) });
                    let val = *state.rand_mut().choose(&$interesting).unwrap() as $size;
                    let new_bytes = match state.rand_mut().choose(&[0, 1]).unwrap() {
                        0 => val.to_be_bytes(),
                        _ => val.to_le_bytes(),
                    };
                    bytes[idx..idx + size_of::<$size>()].copy_from_slice(&new_bytes);
                    Ok(MutationResult::Mutated)
                }
            }
            #[inline]
            fn post_exec(
                &mut self,
                _state: &mut S,
                _new_corpus_id: Option<crate::corpus::CorpusId>,
            ) -> Result<(), Error> {
                Ok(())
            }
        }

        impl Named for $name {
            fn name(&self) -> &Cow<'static, str> {
                static NAME: Cow<'static, str> = Cow::Borrowed(stringify!($name));
                &NAME
            }
        }

        impl $name {
            #[doc = concat!("Creates a new [`", stringify!($name), "`].")]
            #[must_use]
            pub fn new() -> Self {
                Self
            }
        }
    };
}

interesting_mutator_impl!(ByteInterestingMutator, u8, INTERESTING_8);
interesting_mutator_impl!(WordInterestingMutator, u16, INTERESTING_16);
interesting_mutator_impl!(DwordInterestingMutator, u32, INTERESTING_32);

/// Bytes delete mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BytesDeleteMutator;

impl<I, S> Mutator<I, S> for BytesDeleteMutator
where
    S: HasRand,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = input.mutator_bytes().len();
        if size <= 2 {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // size - 1 is guaranteed to be larger than 0 because we abort on size <= 2 above.
        let range = rand_range(state, size, unsafe { NonZero::new_unchecked(size - 1) });

        input.drain(range);

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesDeleteMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesDeleteMutator");
        &NAME
    }
}

impl BytesDeleteMutator {
    /// Creates a new [`BytesDeleteMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Bytes expand mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BytesExpandMutator;

impl<I, S> Mutator<I, S> for BytesExpandMutator
where
    S: HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let max_size = state.max_size();
        let size = input.mutator_bytes().len();
        if size == 0 || size >= max_size {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // max_size - size is larger than 0 because we check that size < max_size above
        let range = rand_range(state, size, unsafe {
            NonZero::new_unchecked(min(16, max_size - size))
        });

        input.resize(size + range.len(), 0);
        unsafe {
            buffer_self_copy(
                input.mutator_bytes_mut(),
                range.start,
                range.start + range.len(),
                size - range.start,
            );
        }

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesExpandMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesExpandMutator");
        &NAME
    }
}

impl BytesExpandMutator {
    /// Creates a new [`BytesExpandMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Bytes insert mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BytesInsertMutator;

impl<I, S> Mutator<I, S> for BytesInsertMutator
where
    S: HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let max_size = state.max_size();
        let size = input.mutator_bytes().len();
        if size == 0 || size >= max_size {
            return Ok(MutationResult::Skipped);
        }

        let mut amount = 1 + state.rand_mut().below(nonzero!(16));
        // # Safety
        // It's a safe assumption that size + 1 is never 0.
        // If we wrap around we have _a lot_ of elements - and the code will break later anyway.
        let offset = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size + 1) });

        if size + amount > max_size {
            if max_size > size {
                amount = max_size - size;
            } else {
                return Ok(MutationResult::Skipped);
            }
        }

        // # Safety
        // size is larger than 0, checked above.
        let val = input.mutator_bytes()[state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size) })];

        input.resize(size + amount, 0);
        unsafe {
            buffer_self_copy(
                input.mutator_bytes_mut(),
                offset,
                offset + amount,
                size - offset,
            );
        }
        buffer_set(input.mutator_bytes_mut(), offset, amount, val);

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesInsertMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesInsertMutator");
        &NAME
    }
}

impl BytesInsertMutator {
    /// Creates a new [`BytesInsertMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Bytes random insert mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BytesRandInsertMutator;

impl<I, S> Mutator<I, S> for BytesRandInsertMutator
where
    S: HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let max_size = state.max_size();
        let size = input.mutator_bytes().len();
        if size >= max_size {
            return Ok(MutationResult::Skipped);
        }

        let mut amount = 1 + state.rand_mut().below(nonzero!(16));
        // # Safety
        // size + 1 can never be 0
        let offset = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size.wrapping_add(1)) });

        if size + amount > max_size {
            if max_size > size {
                amount = max_size - size;
            } else {
                return Ok(MutationResult::Skipped);
            }
        }

        let val = state.rand_mut().next() as u8;

        input.resize(size + amount, 0);
        unsafe {
            buffer_self_copy(
                input.mutator_bytes_mut(),
                offset,
                offset + amount,
                size - offset,
            );
        }
        buffer_set(input.mutator_bytes_mut(), offset, amount, val);

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesRandInsertMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesRandInsertMutator");
        &NAME
    }
}

impl BytesRandInsertMutator {
    /// Create a new [`BytesRandInsertMutator`]
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Bytes set mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BytesSetMutator;

impl<I, S> Mutator<I, S> for BytesSetMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = input.mutator_bytes().len();
        if size == 0 {
            return Ok(MutationResult::Skipped);
        }
        // # Safety
        // Size is larger than 0, checked above (and 16 is also lager than 0 FWIW)
        let range = rand_range(state, size, unsafe {
            NonZero::new_unchecked(min(size, 16))
        });

        let val = *state.rand_mut().choose(input.mutator_bytes()).unwrap();
        let quantity = range.len();
        buffer_set(input.mutator_bytes_mut(), range.start, quantity, val);

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesSetMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesSetMutator");
        &NAME
    }
}

impl BytesSetMutator {
    /// Creates a new [`BytesSetMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Bytes random set mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BytesRandSetMutator;

impl<I, S> Mutator<I, S> for BytesRandSetMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = input.mutator_bytes().len();
        if size == 0 {
            return Ok(MutationResult::Skipped);
        }
        // # Safety
        // Size is larger than 0, checked above. 16 is larger than 0, according to my math teacher.
        let range = rand_range(state, size, unsafe {
            NonZero::new_unchecked(min(size, 16))
        });

        let val = state.rand_mut().next() as u8;
        let quantity = range.len();
        buffer_set(input.mutator_bytes_mut(), range.start, quantity, val);

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesRandSetMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesRandSetMutator");
        &NAME
    }
}

impl BytesRandSetMutator {
    /// Creates a new [`BytesRandSetMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Bytes copy mutation for inputs with a bytes vector
#[derive(Default, Debug)]
pub struct BytesCopyMutator;

impl<I, S> Mutator<I, S> for BytesCopyMutator
where
    S: HasRand,
    I: HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = input.mutator_bytes().len();
        if size <= 1 {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // size is always larger than 0 here (checked above)
        let target = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size) });
        // # Safety
        // target is smaller than size (`below` is exclusive) -> The subtraction is always larger than 0
        let range = rand_range(state, size, unsafe {
            NonZero::new_unchecked(size - target)
        });

        unsafe {
            buffer_self_copy(input.mutator_bytes_mut(), range.start, target, range.len());
        }

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesCopyMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesCopyMutator");
        &NAME
    }
}

impl BytesCopyMutator {
    /// Creates a new [`BytesCopyMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// Bytes insert and self copy mutation for inputs with a bytes vector
#[derive(Debug, Default)]
pub struct BytesInsertCopyMutator {
    tmp_buf: Vec<u8>,
}

impl<I, S> Mutator<I, S> for BytesInsertCopyMutator
where
    S: HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = input.mutator_bytes().len();
        if size <= 1 || size >= state.max_size() {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // We checked that size is larger than 0 above.
        let target = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size) });
        // make sure that the sampled range is both in bounds and of an acceptable size
        let max_insert_len = min(size - target, state.max_size() - size);
        let max_insert_len = min(16, max_insert_len);

        // # Safety
        // size > target and state.max_size() > size
        let max_insert_len = unsafe { NonZero::new_unchecked(max_insert_len) };

        let range = rand_range(state, size, max_insert_len);

        input.resize(size + range.len(), 0);
        self.tmp_buf.resize(range.len(), 0);
        unsafe {
            buffer_copy(
                &mut self.tmp_buf,
                input.mutator_bytes(),
                range.start,
                0,
                range.len(),
            );

            buffer_self_copy(
                input.mutator_bytes_mut(),
                target,
                target + range.len(),
                size - target,
            );
            buffer_copy(
                input.mutator_bytes_mut(),
                &self.tmp_buf,
                0,
                target,
                range.len(),
            );
        }
        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesInsertCopyMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesInsertCopyMutator");
        &NAME
    }
}

impl BytesInsertCopyMutator {
    /// Creates a new [`BytesInsertCopyMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Bytes swap mutation for inputs with a bytes vector
#[derive(Debug, Default)]
pub struct BytesSwapMutator {
    tmp_buf: Vec<u8>,
}

#[expect(clippy::too_many_lines)]
impl<I, S> Mutator<I, S> for BytesSwapMutator
where
    S: HasRand,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = input.mutator_bytes().len();
        if size <= 1 {
            return Ok(MutationResult::Skipped);
        }

        // # Safety
        // size is larger than 0, checked above.
        let first = rand_range(state, size, unsafe { NonZero::new_unchecked(size) });
        if state.rand_mut().next() & 1 == 0 && first.start != 0 {
            // The second range comes before first.

            // # Safety
            // first.start is larger than 0, checked above.
            let second = rand_range(state, first.start, unsafe {
                NonZero::new_unchecked(first.start)
            });
            self.tmp_buf.resize(first.len(), 0);
            unsafe {
                // If range first is larger
                if first.len() >= second.len() {
                    let diff_in_size = first.len() - second.len();

                    // copy first range to tmp
                    buffer_copy(
                        &mut self.tmp_buf,
                        input.mutator_bytes(),
                        first.start,
                        0,
                        first.len(),
                    );

                    // adjust second.end..first.start, move them by diff_in_size to the right
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        second.end,
                        second.end + diff_in_size,
                        first.start - second.end,
                    );

                    // copy second to where first was
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        second.start,
                        first.start + diff_in_size,
                        second.len(),
                    );

                    // copy first back
                    buffer_copy(
                        input.mutator_bytes_mut(),
                        &self.tmp_buf,
                        0,
                        second.start,
                        first.len(),
                    );
                } else {
                    let diff_in_size = second.len() - first.len();

                    // copy first range to tmp
                    buffer_copy(
                        &mut self.tmp_buf,
                        input.mutator_bytes(),
                        first.start,
                        0,
                        first.len(),
                    );

                    // adjust second.end..first.start, move them by diff_in_size to the left
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        second.end,
                        second.end - diff_in_size,
                        first.start - second.end,
                    );

                    // copy second to where first was
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        second.start,
                        first.start - diff_in_size,
                        second.len(),
                    );

                    // copy first back
                    buffer_copy(
                        input.mutator_bytes_mut(),
                        &self.tmp_buf,
                        0,
                        second.start,
                        first.len(),
                    );
                }
            }
            Ok(MutationResult::Mutated)
        } else if first.end != size {
            // # Safety
            // first.end is not equal to size, so subtracting them can never be 0.
            let mut second = rand_range(state, size - first.end, unsafe {
                NonZero::new_unchecked(size - first.end)
            });
            second.start += first.end;
            second.end += first.end;

            self.tmp_buf.resize(second.len(), 0);
            unsafe {
                if second.len() >= first.len() {
                    let diff_in_size = second.len() - first.len();
                    // copy second range to tmp
                    buffer_copy(
                        &mut self.tmp_buf,
                        input.mutator_bytes(),
                        second.start,
                        0,
                        second.len(),
                    );

                    // adjust first.end..second.start, move them by diff_in_size to the right
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        first.end,
                        first.end + diff_in_size,
                        second.start - first.end,
                    );

                    // copy first to where second was
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        first.start,
                        second.start + diff_in_size,
                        first.len(),
                    );

                    // copy second back
                    buffer_copy(
                        input.mutator_bytes_mut(),
                        &self.tmp_buf,
                        0,
                        first.start,
                        second.len(),
                    );
                } else {
                    let diff_in_size = first.len() - second.len();
                    // copy second range to tmp
                    buffer_copy(
                        &mut self.tmp_buf,
                        input.mutator_bytes(),
                        second.start,
                        0,
                        second.len(),
                    );

                    // adjust first.end..second.start, move them by diff_in_size to the left
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        first.end,
                        first.end - diff_in_size,
                        second.start - first.end,
                    );

                    // copy first to where second was
                    buffer_self_copy(
                        input.mutator_bytes_mut(),
                        first.start,
                        second.start - diff_in_size,
                        first.len(),
                    );

                    // copy second back
                    buffer_copy(
                        input.mutator_bytes_mut(),
                        &self.tmp_buf,
                        0,
                        first.start,
                        second.len(),
                    );
                }
            }

            Ok(MutationResult::Mutated)
        } else {
            Ok(MutationResult::Skipped)
        }
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for BytesSwapMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytesSwapMutator");
        &NAME
    }
}

impl BytesSwapMutator {
    /// Creates a new [`BytesSwapMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Picks a random corpus entry to combine with the current one, or `None` if it is the current one
fn random_other_id<I, S>(state: &mut S) -> Option<crate::corpus::CorpusId>
where
    S: HasCorpus<I> + HasRand,
{
    let id = random_corpus_id_with_disabled!(state.corpus(), state.rand_mut());
    (*state.corpus().current() != Some(id)).then_some(id)
}

/// Calls `crossover` with the `bytes` of a random other corpus entry and a random range in them,
/// of at most `max_len` bytes.
fn crossover_with_other<I, S>(
    state: &mut S,
    max_len: NonZeroUsize,
    bytes: impl Fn(&I) -> Option<&[u8]>,
    crossover: impl FnOnce(&[u8], Range<usize>) -> MutationResult,
) -> Result<MutationResult, Error>
where
    S: HasCorpus<I> + HasRand,
{
    let Some(id) = random_other_id(state) else {
        return Ok(MutationResult::Skipped);
    };
    // Drawn before borrowing the other testcase, so that it is borrowed only once.
    let raw = [state.rand_mut().next(), state.rand_mut().next()];
    let mut testcase = state.corpus().get_from_all(id)?.borrow_mut();
    let other = bytes(testcase.load_input(state.corpus())?).unwrap_or_default();
    let Some(other_len) = NonZero::new(other.len()).filter(|len| len.get() >= 2) else {
        return Ok(MutationResult::Skipped);
    };
    let range = range_from_raw(raw, other.len(), min(other_len, max_len));
    Ok(crossover(other, range))
}

/// Crossover insert mutation for inputs with a bytes vector
#[derive(Debug, Default)]
pub struct CrossoverInsertMutator;

impl CrossoverInsertMutator {
    pub(crate) fn crossover_insert<I>(
        input: &mut I,
        size: usize,
        target: usize,
        range: Range<usize>,
        other: &[u8],
    ) -> MutationResult
    where
        I: ResizableMutator<u8> + HasMutatorBytes,
    {
        input.resize(size + range.len(), 0);
        unsafe {
            buffer_self_copy(
                input.mutator_bytes_mut(),
                target,
                target + range.len(),
                size - target,
            );
        }

        unsafe {
            buffer_copy(
                input.mutator_bytes_mut(),
                other,
                range.start,
                target,
                range.len(),
            );
        }
        MutationResult::Mutated
    }

    fn mutate_with<I, O, S>(
        state: &mut S,
        input: &mut I,
        other_bytes: impl Fn(&O) -> Option<&[u8]>,
    ) -> Result<MutationResult, Error>
    where
        I: ResizableMutator<u8> + HasMutatorBytes,
        S: HasCorpus<O> + HasRand + HasMaxSize,
    {
        let size = input.mutator_bytes().len();
        let max_len = state.max_size().saturating_sub(size);
        let (Some(nonzero_size), Some(max_len)) = (NonZero::new(size), NonZero::new(max_len))
        else {
            return Ok(MutationResult::Skipped);
        };
        let target = state.rand_mut().below(nonzero_size);
        crossover_with_other(state, max_len, other_bytes, |other, range| {
            Self::crossover_insert(input, size, target, range, other)
        })
    }
}

impl<I, S> Mutator<I, S> for CrossoverInsertMutator
where
    I: ResizableMutator<u8> + HasMutatorBytes,
    S: HasCorpus<I> + HasRand + HasMaxSize,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        Self::mutate_with(state, input, |other: &I| Some(other.mutator_bytes()))
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for CrossoverInsertMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("CrossoverInsertMutator");
        &NAME
    }
}

impl CrossoverInsertMutator {
    /// Creates a new [`CrossoverInsertMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self {}
    }
}

/// Crossover replace mutation for inputs with a bytes vector
#[derive(Debug, Default)]
pub struct CrossoverReplaceMutator;

impl CrossoverReplaceMutator {
    pub(crate) fn crossover_replace<I>(
        input: &mut I,
        target: usize,
        range: Range<usize>,
        other: &[u8],
    ) -> MutationResult
    where
        I: HasMutatorBytes,
    {
        unsafe {
            buffer_copy(
                input.mutator_bytes_mut(),
                other,
                range.start,
                target,
                range.len(),
            );
        }
        MutationResult::Mutated
    }

    fn mutate_with<I, O, S>(
        state: &mut S,
        input: &mut I,
        other_bytes: impl Fn(&O) -> Option<&[u8]>,
    ) -> Result<MutationResult, Error>
    where
        I: HasMutatorBytes,
        S: HasCorpus<O> + HasRand,
    {
        let size = input.mutator_bytes().len();
        let Some(nonzero_size) = NonZero::new(size) else {
            return Ok(MutationResult::Skipped);
        };
        let target = state.rand_mut().below(nonzero_size);
        // `target` is below `size`
        let max_len = NonZero::new(size - target).unwrap();
        crossover_with_other(state, max_len, other_bytes, |other, range| {
            Self::crossover_replace(input, target, range, other)
        })
    }
}

impl<I, S> Mutator<I, S> for CrossoverReplaceMutator
where
    I: HasMutatorBytes,
    S: HasCorpus<I> + HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        Self::mutate_with(state, input, |other: &I| Some(other.mutator_bytes()))
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for CrossoverReplaceMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("CrossoverReplaceMutator");
        &NAME
    }
}

impl CrossoverReplaceMutator {
    /// Creates a new [`CrossoverReplaceMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self {}
    }
}

trait IntoOptionBytes: 'static {
    fn map_to_option_bytes(&self) -> Option<&[u8]>;
}

impl IntoOptionBytes for Vec<u8> {
    fn map_to_option_bytes(&self) -> Option<&[u8]> {
        Some(self)
    }
}

impl IntoOptionBytes for Option<Vec<u8>> {
    fn map_to_option_bytes(&self) -> Option<&[u8]> {
        self.as_deref()
    }
}

/// Crossover insert mutation for inputs mapped to a bytes vector
#[derive(Debug)]
pub struct MappedCrossoverInsertMutator<F, I, O> {
    input_mapper: F,
    phantom: PhantomData<(I, O)>,
}

impl<F, I, O> MappedCrossoverInsertMutator<F, I, O> {
    /// Creates a new [`MappedCrossoverInsertMutator`]
    pub fn new(input_mapper: F) -> Self {
        Self {
            input_mapper,
            phantom: PhantomData,
        }
    }
}

impl<S, F, I1, I2, O> Mutator<I2, S> for MappedCrossoverInsertMutator<F, I1, O>
where
    F: Fn(&I1) -> &O,
    I2: ResizableMutator<u8> + HasMutatorBytes,
    O: IntoOptionBytes,
    S: HasCorpus<I1> + HasMaxSize + HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut I2) -> Result<MutationResult, Error> {
        CrossoverInsertMutator::mutate_with(state, input, |other| {
            (self.input_mapper)(other).map_to_option_bytes()
        })
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl<F, I, O> Named for MappedCrossoverInsertMutator<F, I, O> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("MappedCrossoverInsertMutator");
        &NAME
    }
}

/// Crossover replace mutation for inputs mapped to a bytes vector
#[derive(Debug)]
pub struct MappedCrossoverReplaceMutator<F, I, O> {
    input_mapper: F,
    phantom: PhantomData<(I, O)>,
}

impl<F, I, O> MappedCrossoverReplaceMutator<F, I, O> {
    /// Creates a new [`MappedCrossoverReplaceMutator`]
    pub fn new(input_mapper: F) -> Self {
        Self {
            input_mapper,
            phantom: PhantomData,
        }
    }
}

impl<S, F, I1, I2, O> Mutator<I2, S> for MappedCrossoverReplaceMutator<F, I1, O>
where
    F: Fn(&I1) -> &O,
    I2: HasMutatorBytes,
    O: IntoOptionBytes,
    S: HasCorpus<I1> + HasMaxSize + HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut I2) -> Result<MutationResult, Error> {
        CrossoverReplaceMutator::mutate_with(state, input, |other| {
            (self.input_mapper)(other).map_to_option_bytes()
        })
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl<F, I, O> Named for MappedCrossoverReplaceMutator<F, I, O> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("MappedCrossoverReplaceMutator");
        &NAME
    }
}

/// Returns the first and last diff position between the given slices, stopping at the min len
fn locate_diffs(this: &[u8], other: &[u8]) -> Option<(usize, usize)> {
    // Equal chunks are skipped first, as comparing whole chunks is vectorized.
    const CHUNK: usize = 32;
    let len = min(this.len(), other.len());
    let (this, other) = (&this[..len], &other[..len]);

    let chunks = this.as_chunks::<CHUNK>().0.iter().zip(other.as_chunks().0);
    let start = CHUNK * chunks.take_while(|(a, b)| a == b).count();
    let mut head = this[start..].iter().zip(&other[start..]);
    let first = start + head.position(|(a, b)| a != b)?;

    let chunks = this
        .as_rchunks::<CHUNK>()
        .1
        .iter()
        .zip(other.as_rchunks().1);
    let end = len - CHUNK * chunks.rev().take_while(|(a, b)| a == b).count();
    let mut tail = this[..end].iter().zip(&other[..end]);
    Some((first, tail.rposition(|(a, b)| a != b)?))
}

/// Splice mutation for inputs with a bytes vector
#[derive(Debug, Default)]
pub struct SpliceMutator;

impl<I, S> Mutator<I, S> for SpliceMutator
where
    S: HasCorpus<I> + HasRand,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let Some(id) = random_other_id(state) else {
            return Ok(MutationResult::Skipped);
        };

        let r_split = state.rand_mut().next();

        let mut other_testcase = state.corpus().get_from_all(id)?.borrow_mut();
        let other_bytes = other_testcase.load_input(state.corpus())?.mutator_bytes();

        let Some((first_diff, last_diff)) =
            locate_diffs(input.mutator_bytes(), other_bytes).filter(|&(f, l)| f != l && l >= 2)
        else {
            return Ok(MutationResult::Skipped);
        };

        let split_at =
            first_diff + fast_bound(r_split, NonZero::new(last_diff - first_diff + 1).unwrap());

        // `split_at <= last_diff < min_len <= input.len()`, so `resize` only shrinks.
        input.resize(split_at, 0);
        input.extend(&other_bytes[split_at..]);

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(
        &mut self,
        _state: &mut S,
        _new_corpus_id: Option<crate::corpus::CorpusId>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for SpliceMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("SpliceMutator");
        &NAME
    }
}

impl SpliceMutator {
    /// Creates a new [`SpliceMutator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

// Converts a hex u8 to its u8 value: 'A' -> 10 etc.
fn from_hex(hex: u8) -> Result<u8, Error> {
    match hex {
        48..=57 => Ok(hex - 48),
        65..=70 => Ok(hex - 55),
        97..=102 => Ok(hex - 87),
        _ => Err(Error::illegal_argument("Invalid hex character".to_owned())),
    }
}

/// Decodes a dictionary token: 'foo\x41\\and\"bar' -> 'fooA\and"bar'
pub fn str_decode(item: &str) -> Result<Vec<u8>, Error> {
    let mut token: Vec<u8> = Vec::new();
    let item: Vec<u8> = item.as_bytes().to_vec();
    let backslash: u8 = 92; // '\\'
    let mut take_next: bool = false;
    let mut take_next_two: u32 = 0;
    let mut decoded: u8 = 0;

    for c in item {
        if take_next_two == 1 {
            decoded = from_hex(c)? << 4;
            take_next_two = 2;
        } else if take_next_two == 2 {
            decoded += from_hex(c)?;
            token.push(decoded);
            take_next_two = 0;
        } else if c != backslash || take_next {
            if take_next && (c == 120 || c == 88) {
                take_next_two = 1;
            } else {
                token.push(c);
            }
            take_next = false;
        } else {
            take_next = true;
        }
    }

    Ok(token)
}

#[cfg(test)]
mod tests {
    use libafl_bolts::{
        rands::StdRand,
        tuples::{HasConstLen, tuple_list, tuple_list_type},
    };

    use super::*;
    use crate::{
        HasMetadata, corpus::InMemoryCorpus, feedbacks::ConstFeedback, inputs::BytesInput,
        mutators::MutatorsTuple, state::StdState,
    };

    type TestMutatorsTupleType = tuple_list_type!(
        BitFlipMutator,
        ByteFlipMutator,
        ByteIncMutator,
        ByteDecMutator,
        ByteNegMutator,
        ByteRandMutator,
        ByteAddMutator,
        WordAddMutator,
        DwordAddMutator,
        QwordAddMutator,
        ByteInterestingMutator,
        WordInterestingMutator,
        DwordInterestingMutator,
        BytesDeleteMutator,
        BytesDeleteMutator,
        BytesDeleteMutator,
        BytesDeleteMutator,
        BytesExpandMutator,
        BytesInsertMutator,
        BytesRandInsertMutator,
        BytesSetMutator,
        BytesRandSetMutator,
        BytesCopyMutator,
        BytesSwapMutator,
    );

    fn test_mutations() -> TestMutatorsTupleType {
        tuple_list!(
            BitFlipMutator::new(),
            ByteFlipMutator::new(),
            ByteIncMutator::new(),
            ByteDecMutator::new(),
            ByteNegMutator::new(),
            ByteRandMutator::new(),
            ByteAddMutator::new(),
            WordAddMutator::new(),
            DwordAddMutator::new(),
            QwordAddMutator::new(),
            ByteInterestingMutator::new(),
            WordInterestingMutator::new(),
            DwordInterestingMutator::new(),
            BytesDeleteMutator::new(),
            BytesDeleteMutator::new(),
            BytesDeleteMutator::new(),
            BytesDeleteMutator::new(),
            BytesExpandMutator::new(),
            BytesInsertMutator::new(),
            BytesRandInsertMutator::new(),
            BytesSetMutator::new(),
            BytesRandSetMutator::new(),
            BytesCopyMutator::new(),
            BytesSwapMutator::new(),
        )
    }

    fn test_state() -> impl HasCorpus<BytesInput> + HasMetadata + HasRand + HasMaxSize {
        let rand = StdRand::with_seed(1337);
        let mut corpus = InMemoryCorpus::new();

        let mut feedback = ConstFeedback::new(false);
        let mut objective = ConstFeedback::new(false);

        corpus
            .add(BytesInput::new(vec![0x42; 0x1337]).into())
            .unwrap();

        StdState::new(
            rand,
            corpus,
            InMemoryCorpus::new(),
            &mut feedback,
            &mut objective,
        )
        .unwrap()
    }

    #[test]
    #[cfg_attr(miri, ignore)] // testing all mutators would be good but is way too slow. :/
    fn test_mutators() {
        let mut inputs = vec![
            BytesInput::new(vec![0x13, 0x37]),
            BytesInput::new(vec![0xFF; 2048]),
            BytesInput::new(vec![]),
            BytesInput::new(vec![0xFF; 50000]),
            BytesInput::new(vec![0x0]),
            BytesInput::new(vec![]),
            BytesInput::new(vec![1; 4]),
        ];

        let mut state = test_state();

        let mut mutations = test_mutations();

        for _ in 0..2 {
            let mut new_testcases = vec![];
            for idx in 0..TestMutatorsTupleType::LEN {
                for input in &inputs {
                    let mut mutant = input.clone();
                    match mutations
                        .get_and_mutate(idx.into(), &mut state, &mut mutant)
                        .unwrap()
                    {
                        MutationResult::Mutated => new_testcases.push(mutant),
                        MutationResult::Skipped => (),
                    }
                }
            }
            inputs.append(&mut new_testcases);
        }
    }

    /// This test guarantees that the deletion of each byte is equally likely
    #[test]
    fn test_delete() -> Result<(), Error> {
        let base = BytesInput::new((0..10).collect());
        let mut counts = [0usize; 10];

        let mut state = test_state();
        let mut mutator = BytesDeleteMutator::new();

        // If we're running in miri, we have to make this test a _lot_ shorter.
        let iters = if cfg!(miri) { 100 } else { 100_000 };

        for _ in 0..iters {
            let mut mutated = base.clone();
            if mutator.mutate(&mut state, &mut mutated)? == MutationResult::Skipped {
                continue;
            }
            let mut gaps = 0;
            let mut range = 0..10;
            let mut iter = mutated.as_ref().iter().copied();
            while let Some(expected) = range.next() {
                if let Some(last) = iter.next() {
                    if expected != last {
                        gaps += 1;
                        counts[expected as usize] += 1;
                        for i in (&mut range).take_while(|expected| *expected < last) {
                            counts[i as usize] += 1;
                        }
                    }
                } else {
                    gaps += 1;
                    for i in expected..10 {
                        counts[i as usize] += 1;
                    }
                    break;
                }
            }
            assert_eq!(
                gaps,
                1,
                "{:?} should have exactly one gap, found {}",
                mutated.as_ref(),
                gaps
            );
        }

        let average = counts.iter().copied().sum::<usize>() / counts.len();
        assert!(counts.into_iter().all(|count| {
            count
                .checked_sub(average)
                .unwrap_or_else(|| average.saturating_sub(count))
                < 500
        }));
        Ok(())
    }

    /// This test guarantees that the likelihood of a byte being involved in an expansion is equally
    /// likely for all indices
    #[test]
    fn test_expand() -> Result<(), Error> {
        let base = BytesInput::new((0..10).collect());
        let mut counts = [0usize; 10];

        let mut state = test_state();
        let mut mutator = BytesExpandMutator::new();

        // If we're running in miri, we have to make this test a _lot_ shorter.
        let iters = if cfg!(miri) { 100 } else { 100_000 };

        for _ in 0..iters {
            let mut mutated = base.clone();
            if mutator.mutate(&mut state, &mut mutated)? == MutationResult::Skipped {
                continue;
            }
            let mut expansion = 0;
            let mut expansion_len = base.as_ref().len();
            for (i, value) in mutated.as_ref().iter().copied().enumerate() {
                if i as u8 != value {
                    expansion = value as usize;
                    expansion_len = i - expansion;
                    break;
                }
            }
            assert_eq!(mutated.as_ref().len(), base.as_ref().len() + expansion_len);
            for (expected, value) in (0..(expansion + expansion_len))
                .chain(expansion..base.as_ref().len())
                .zip(mutated.as_ref())
            {
                assert_eq!(expected as u8, *value);
            }
            for i in (expansion..).take(expansion_len) {
                counts[i] += 1;
            }
        }

        let average = counts.iter().copied().sum::<usize>() / counts.len();
        assert!(counts.into_iter().all(|count| {
            count
                .checked_sub(average)
                .unwrap_or_else(|| average.saturating_sub(count))
                < 500
        }));
        Ok(())
    }

    /// This test guarantees that the likelihood of a byte being re-inserted is equally likely
    #[test]
    #[cfg_attr(all(miri, target_arch = "aarch64", target_vendor = "apple"), ignore)] // Regex miri fails on M1
    fn test_insert() -> Result<(), Error> {
        let base = BytesInput::new((0..10).collect());
        let mut counts = [0usize; 10];
        let mut insertions = [0usize; 16];

        let mut state = test_state();
        let mut mutator = BytesInsertMutator::new();

        // If we're running in miri, we have to make this test a _lot_ shorter.
        let iters = if cfg!(miri) { 100 } else { 100_000 };

        for _ in 0..iters {
            let mut mutated = base.clone();
            if mutator.mutate(&mut state, &mut mutated)? == MutationResult::Skipped {
                continue;
            }
            let mut inserted = 0;
            for (i, value) in mutated.as_ref().iter().copied().enumerate() {
                if i as u8 != value {
                    inserted = value;
                    break;
                }
            }
            assert!(mutated.as_ref().len() <= base.as_ref().len() + 16);
            assert_eq!(
                bytecount::count(mutated.as_ref(), inserted),
                mutated.as_ref().len() - base.as_ref().len() + 1
            );
            counts[inserted as usize] += 1;
            insertions[mutated.as_ref().len() - base.as_ref().len() - 1] += 1;
        }

        let average = counts.iter().copied().sum::<usize>() / counts.len();
        assert!(counts.into_iter().all(|count| {
            count
                .checked_sub(average)
                .unwrap_or_else(|| average.saturating_sub(count))
                < 500
        }));
        let average = insertions.iter().copied().sum::<usize>() / insertions.len();
        assert!(insertions.into_iter().all(|count| {
            count
                .checked_sub(average)
                .unwrap_or_else(|| average.saturating_sub(count))
                < 500
        }));
        Ok(())
    }

    /// This test guarantees that the likelihood of a random byte being inserted is equally likely
    #[test]
    #[cfg_attr(all(miri, target_arch = "aarch64", target_vendor = "apple"), ignore)] // Regex miri fails on M1
    fn test_rand_insert() -> Result<(), Error> {
        let base = BytesInput::new((0..10).collect());
        let mut counts = [0usize; 256];
        let mut insertions = [0usize; 16];

        let mut state = test_state();
        let mut mutator = BytesRandInsertMutator::new();

        // If we're running in miri, we have to make this test a _lot_ shorter.
        let iters = if cfg!(miri) { 100 } else { 100_000 };

        for _ in 0..iters {
            let mut mutated = base.clone();
            if mutator.mutate(&mut state, &mut mutated)? == MutationResult::Skipped {
                continue;
            }
            let mut inserted = 10;
            for (i, value) in mutated.as_ref().iter().copied().enumerate() {
                if i as u8 != value {
                    inserted = value;
                    break;
                }
            }
            assert!(mutated.as_ref().len() <= base.as_ref().len() + 16);
            let offset = usize::from((inserted as usize) < base.as_ref().len());
            assert_eq!(
                bytecount::count(mutated.as_ref(), inserted),
                mutated.as_ref().len() - base.as_ref().len() + offset,
                "{:?}",
                mutated.as_ref()
            );
            counts[inserted as usize] += 1;
            insertions[mutated.as_ref().len() - base.as_ref().len() - 1] += 1;
        }

        let average = counts.iter().copied().sum::<usize>() / counts.len();
        assert!(counts.iter().all(|&count| {
            count
                .checked_sub(average)
                .unwrap_or_else(|| average.saturating_sub(count))
                < 500
        }),);
        let average = insertions.iter().copied().sum::<usize>() / insertions.len();
        assert!(insertions.into_iter().all(|count| {
            count
                .checked_sub(average)
                .unwrap_or_else(|| average.saturating_sub(count))
                < 500
        }));
        Ok(())
    }

    #[test]
    fn test_locate_diffs() {
        assert_eq!(locate_diffs(b"", b""), None);
        assert_eq!(locate_diffs(b"abc", b"abcdef"), None);
        for len in [3, 32, 65] {
            let base = vec![0; len];
            assert_eq!(locate_diffs(&base, &base), None);
            for (first, last) in [(0, 0), (0, len - 1), (1, len - 2), (len - 1, len - 1)] {
                let mut other = base.clone();
                (other[first], other[last]) = (1, 1);
                assert_eq!(locate_diffs(&base, &other), Some((first, last)));
            }
        }
    }

    #[test]
    fn test_crossover_mutators() {
        const OTHER: u8 = 1;
        let mapper: fn(&BytesInput) -> &Vec<u8> = BytesInput::as_ref;
        let mut state = test_state();
        let ids: Vec<_> = state.corpus().ids().collect();
        for id in ids {
            let testcase = BytesInput::new(vec![OTHER; 8]).into();
            state.corpus_mut().replace(id, testcase).unwrap();
        }

        let mut mutators = tuple_list!(
            CrossoverInsertMutator::new(),
            MappedCrossoverInsertMutator::new(mapper),
            CrossoverReplaceMutator::new(),
            MappedCrossoverReplaceMutator::new(mapper)
        );
        for index in (0..4_usize).cycle().take(400) {
            let mut input = BytesInput::new(vec![0; 4]);
            let res = mutators.get_and_mutate(index.into(), &mut state, &mut input);
            assert_eq!(res.unwrap(), MutationResult::Mutated);

            let bytes: &Vec<u8> = input.as_ref();
            let copied: usize = bytes.iter().map(|&b| usize::from(b)).sum();
            assert_ne!(copied, 0);
            let inserts = index < 2;
            assert_eq!(bytes.len(), if inserts { 4 + copied } else { 4 });
        }
    }

    #[test]
    fn test_splice_mutator() {
        let other = b"a1234567";
        let mut state = test_state();
        let id = state.corpus().first().unwrap();
        let testcase = BytesInput::new(other.to_vec()).into();
        state.corpus_mut().replace(id, testcase).unwrap();

        for orig in [b"aXYZ4".as_slice(), b"aXYZ4567890"] {
            let mut input = BytesInput::new(orig.to_vec());
            while SpliceMutator.mutate(&mut state, &mut input).unwrap() == MutationResult::Skipped {
            }
            let spliced = |split: usize| [&orig[..split], &other[split..]].concat();
            assert!((1..=3).any(|split| *input.as_ref() == spliced(split)));
        }
    }
}
