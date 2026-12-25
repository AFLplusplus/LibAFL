//! Tokens are what AFL calls extras or dictionaries.
//! They may be inserted as part of mutations during fuzzing.
use alloc::{borrow::Cow, vec::Vec};
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use core::slice::from_raw_parts;
use core::{
    fmt::{self, Debug},
    hash::BuildHasher,
    mem::size_of,
    num::NonZero,
    ops::{Add, AddAssign, Deref, Range},
    slice::Iter,
};
#[cfg(feature = "std")]
use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use hashbrown::{DefaultHashBuilder, HashTable};
use libafl_bolts::{HasLen, rands::Rand};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeSeed, SeqAccess, Visitor},
};

#[cfg(feature = "std")]
use crate::mutators::str_decode;
use crate::{
    Error, HasMetadata,
    corpus::{CorpusId, HasCurrentCorpusId},
    inputs::{HasMutatorBytes, ResizableMutator},
    mutators::{
        MultiMutator, MutationResult, Mutator, Named, buffer_self_copy, mutations::buffer_copy,
    },
    observers::cmp::{
        AflppCmpValuesMetadata, CmpRowRef, CmpValuesMetadata, CmpValuesRef, CmplogBytes,
    },
    stages::TaintMetadata,
    state::{HasCorpus, HasMaxSize, HasRand},
};

/// A state metadata holding a deduplicated, insertion-ordered list of non-empty tokens.
///
/// Tokens are arbitrary bytes (not necessarily UTF-8 or NUL-free).
#[derive(Debug, Default, Clone)]
pub struct Tokens {
    // Invariant: `tokens_vec` holds no empty and no duplicate tokens, and `index` holds exactly
    // the indices `0..tokens_vec.len()`, hashed by token bytes with `hasher`.
    tokens_vec: Vec<Vec<u8>>,
    index: HashTable<usize>,
    hasher: DefaultHashBuilder,
}

/// Human-readable snapshots omit the redundant dedup set.
#[derive(Serialize)]
#[serde(rename = "Tokens")]
struct TokensHumanSer<'a> {
    tokens_vec: &'a [Vec<u8>],
}

/// Non-human-readable formats keep the legacy two-field struct layout so restart snapshots stay
/// compatible with older versions across positional and named binary encoders without cloning.
#[derive(Serialize)]
#[serde(rename = "Tokens")]
struct TokensBinarySer<'a> {
    tokens_vec: &'a [Vec<u8>],
    tokens_set: &'a [Vec<u8>],
}

/// Deserializes and discards the legacy `tokens_set` (`HashSet<Vec<u8>>`) without allocating.
#[derive(Default)]
struct SkipTokenSet;

impl<'de> Deserialize<'de> for SkipTokenSet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SkipBytes;

        impl<'de> Visitor<'de> for SkipBytes {
            type Value = ();

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte sequence")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<u8>()?.is_some() {}
                Ok(())
            }
        }

        struct SkipBytesSeed;

        impl<'de> DeserializeSeed<'de> for SkipBytesSeed {
            type Value = ();

            fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
            where
                D: Deserializer<'de>,
            {
                deserializer.deserialize_seq(SkipBytes)
            }
        }

        struct SetVisitor;

        impl<'de> Visitor<'de> for SetVisitor {
            type Value = SkipTokenSet;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of byte tokens")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element_seed(SkipBytesSeed)?.is_some() {}
                Ok(SkipTokenSet)
            }
        }

        deserializer.deserialize_seq(SetVisitor)
    }
}

#[derive(Deserialize)]
#[serde(rename = "Tokens")]
struct TokensDe {
    tokens_vec: Vec<Vec<u8>>,
    // Omitted in newer human-readable snapshots; still parsed in full (without allocating) by
    // positional binary formats like postcard so following fields remain aligned.
    #[serde(default)]
    tokens_set: SkipTokenSet,
}

impl Serialize for Tokens {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            TokensHumanSer {
                tokens_vec: &self.tokens_vec,
            }
            .serialize(serializer)
        } else {
            TokensBinarySer {
                tokens_vec: &self.tokens_vec,
                tokens_set: &self.tokens_vec,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Tokens {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let TokensDe {
            tokens_vec,
            tokens_set: SkipTokenSet,
        } = TokensDe::deserialize(deserializer)?;
        let mut ret = Self {
            tokens_vec: Vec::with_capacity(tokens_vec.len()),
            index: HashTable::with_capacity(tokens_vec.len()),
            hasher: DefaultHashBuilder::default(),
        };
        for token in tokens_vec {
            ret.insert(token);
        }
        Ok(ret)
    }
}

libafl_bolts::impl_serdeany!(Tokens);

/// The metadata used for token mutators
impl Tokens {
    /// Creates a new tokens metadata (old-skool afl name: `dictornary`)
    #[must_use]
    pub fn new() -> Self {
        Tokens::default()
    }

    /// Add tokens from an iterator of byte strings, skipping empty and duplicate tokens.
    pub fn add_tokens<IT, V>(&mut self, tokens: IT) -> &mut Self
    where
        IT: IntoIterator<Item = V>,
        V: AsRef<[u8]>,
    {
        for token in tokens {
            self.add_token(token.as_ref());
        }
        self
    }

    /// Build tokens from files
    #[cfg(feature = "std")]
    pub fn add_from_files<IT, P>(mut self, files: IT) -> Result<Self, Error>
    where
        IT: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        for file in files {
            self.add_from_file(file)?;
        }
        Ok(self)
    }

    /// Parse autodict section
    pub fn parse_autodict(&mut self, slice: &[u8], size: usize) {
        let mut head = 0;
        loop {
            if head >= size {
                // Make double sure this is not completely off
                assert_eq!(head, size);
                break;
            }
            let size = slice[head] as usize;
            head += 1;
            if size > 0 {
                let token = &slice[head..head + size];
                self.add_token(token);
                log::info!("Token size: {size} content: {token:x?}");
                head += size;
            }
        }
    }

    /// Create a token section from a start and an end pointer
    /// Reads from an autotokens section, returning the count of new entries read
    ///
    /// # Safety
    /// The caller must ensure that the region between `token_start` and `token_stop`
    /// is a valid region, containing autotokens in the expected format.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    pub unsafe fn from_mut_ptrs(
        token_start: *const u8,
        token_stop: *const u8,
    ) -> Result<Self, Error> {
        unsafe {
            let mut ret = Self::default();
            if token_start.is_null() || token_stop.is_null() {
                return Ok(Self::new());
            }
            if token_stop < token_start {
                return Err(Error::illegal_argument(format!(
                    "Tried to create tokens from illegal section: stop < start ({token_stop:?} < {token_start:?})"
                )));
            }
            let section_size: usize = token_stop.offset_from(token_start).try_into().unwrap();
            // log::info!("size: {}", section_size);
            let slice = from_raw_parts(token_start, section_size);

            // Now we know the beginning and the end of the token section.. let's parse them into tokens
            ret.parse_autodict(slice, section_size);

            Ok(ret)
        }
    }

    /// Creates a new instance from a file
    #[cfg(feature = "std")]
    pub fn from_file<P>(file: P) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        let mut ret = Self::new();
        ret.add_from_file(file)?;
        Ok(ret)
    }

    /// Adds a token to the dictionary unless it is empty or already present.
    ///
    /// Returns `true` if the token was added, `false` if it was empty or a duplicate.
    #[inline]
    pub fn add_token(&mut self, token: &[u8]) -> bool {
        self.insert(token)
    }

    /// Shared implementation of [`Self::add_token`]; takes owned tokens without copying them.
    fn insert<T>(&mut self, token: T) -> bool
    where
        T: AsRef<[u8]> + Into<Vec<u8>>,
    {
        let bytes = token.as_ref();
        if bytes.is_empty() {
            return false;
        }
        let hash = self.hasher.hash_one(bytes);
        if self
            .index
            .find(hash, |&i| self.tokens_vec[i] == bytes)
            .is_some()
        {
            return false;
        }
        // Push before indexing so `index` never refers past the end of `tokens_vec`.
        let idx = self.tokens_vec.len();
        self.tokens_vec.push(token.into());
        let (tokens, hasher) = (&self.tokens_vec, &self.hasher);
        self.index
            .insert_unique(hash, idx, |&i| hasher.hash_one(tokens[i].as_slice()));
        true
    }

    /// Reads a tokens file, returning the count of new entries read
    #[cfg(feature = "std")]
    pub fn add_from_file<P>(&mut self, file: P) -> Result<&mut Self, Error>
    where
        P: AsRef<Path>,
    {
        // log::info!("Loading tokens file {:?} ...", file);

        let file = File::open(file)?; // panic if not found
        let reader = BufReader::new(file);

        for line in reader.lines() {
            let line = line.unwrap();
            let line = line.trim_start().trim_end();

            // we are only interested in '"..."', not prefixed 'foo = '
            let start = line.chars().next();
            if line.is_empty() || start == Some('#') {
                continue;
            }
            let Some(pos_quote) = line.find('\"') else {
                return Err(Error::illegal_argument(format!("Illegal line: {line}")));
            };
            if !line.ends_with('\"') || pos_quote == line.len() - 1 {
                return Err(Error::illegal_argument(format!("Illegal line: {line}")));
            }

            // extract item
            let item = &line[pos_quote + 1..line.len() - 1];
            if item.is_empty() {
                continue;
            }

            // decode
            let token: Vec<u8> = match str_decode(item) {
                Ok(val) => val,
                Err(_) => {
                    return Err(Error::illegal_argument(format!(
                        "Illegal line (hex decoding): {line}"
                    )));
                }
            };

            // add
            self.insert(token);
        }

        Ok(self)
    }

    /// Returns the amount of tokens in this Tokens instance
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens_vec.len()
    }

    /// Returns if this tokens-instance is empty
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens_vec.is_empty()
    }

    /// Gets the tokens stored in this db
    #[must_use]
    pub fn tokens(&self) -> &[Vec<u8>] {
        &self.tokens_vec
    }

    /// Returns an iterator over the tokens.
    pub fn iter(&self) -> Iter<'_, Vec<u8>> {
        self.tokens_vec.iter()
    }
}

impl AddAssign for Tokens {
    fn add_assign(&mut self, other: Self) {
        if self.is_empty() {
            *self = other;
            return;
        }
        for token in other.tokens_vec {
            self.insert(token);
        }
    }
}

impl<T> AddAssign<&[T]> for Tokens
where
    T: AsRef<[u8]>,
{
    fn add_assign(&mut self, other: &[T]) {
        self.add_tokens(other);
    }
}

impl<T> Add<&[T]> for Tokens
where
    T: AsRef<[u8]>,
{
    type Output = Self;
    fn add(self, other: &[T]) -> Self {
        let mut ret = self;
        ret.add_tokens(other);
        ret
    }
}

impl Add for Tokens {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        let mut ret = self;
        ret += other;
        ret
    }
}

impl<IT, V> From<IT> for Tokens
where
    IT: IntoIterator<Item = V>,
    V: AsRef<[u8]>,
{
    fn from(tokens: IT) -> Self {
        let mut ret = Self::default();
        ret.add_tokens(tokens);
        ret
    }
}

impl Deref for Tokens {
    type Target = [Vec<u8>];
    fn deref(&self) -> &[Vec<u8>] {
        self.tokens()
    }
}

impl Add for &Tokens {
    type Output = Tokens;

    fn add(self, other: Self) -> Tokens {
        let mut ret: Tokens = self.clone();
        ret.add_tokens(other);
        ret
    }
}

impl<'it> IntoIterator for &'it Tokens {
    type Item = <Iter<'it, Vec<u8>> as Iterator>::Item;
    type IntoIter = Iter<'it, Vec<u8>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Inserts a random token at a random position in the `Input`.
#[derive(Debug, Default)]
pub struct TokenInsert;

impl<I, S> Mutator<I, S> for TokenInsert
where
    S: HasMetadata + HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let max_size = state.max_size();
        let tokens_len = {
            let Some(meta) = state.metadata_map().get::<Tokens>() else {
                return Ok(MutationResult::Skipped);
            };
            if let Some(tokens_len) = NonZero::new(meta.tokens().len()) {
                tokens_len
            } else {
                return Ok(MutationResult::Skipped);
            }
        };
        let token_idx = state.rand_mut().below(tokens_len);

        let size = input.mutator_bytes().len();
        // # Safety
        // after saturating add it's always above 0

        let off = state
            .rand_mut()
            .below(unsafe { NonZero::new_unchecked(size.saturating_add(1)) });

        let meta = state.metadata_map().get::<Tokens>().unwrap();
        let token = &meta.tokens()[token_idx];
        let mut len = token.len();

        if size + len > max_size {
            if max_size > size {
                len = max_size - size;
            } else {
                return Ok(MutationResult::Skipped);
            }
        }

        input.resize(size + len, 0);
        unsafe {
            buffer_self_copy(input.mutator_bytes_mut(), off, off + len, size - off);
            buffer_copy(input.mutator_bytes_mut(), token, 0, off, len);
        }

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for TokenInsert {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("TokenInsert");
        &NAME
    }
}

impl TokenInsert {
    /// Create a `TokenInsert` `Mutation`.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// A `TokenReplace` [`Mutator`] replaces a random part of the input with one of a range of tokens.
/// From AFL terms, this is called as `Dictionary` mutation (which doesn't really make sense ;) ).
#[derive(Debug, Default)]
pub struct TokenReplace;

impl<I, S> Mutator<I, S> for TokenReplace
where
    S: HasMetadata + HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = input.mutator_bytes().len();
        let off = if let Some(nz) = NonZero::new(size) {
            state.rand_mut().below(nz)
        } else {
            return Ok(MutationResult::Skipped);
        };

        let tokens_len = {
            let Some(meta) = state.metadata_map().get::<Tokens>() else {
                return Ok(MutationResult::Skipped);
            };
            if let Some(tokens_len) = NonZero::new(meta.tokens().len()) {
                tokens_len
            } else {
                return Ok(MutationResult::Skipped);
            }
        };
        let token_idx = state.rand_mut().below(tokens_len);

        let meta = state.metadata_map().get::<Tokens>().unwrap();
        let token = &meta.tokens()[token_idx];
        let mut len = token.len();
        if off + len > size {
            len = size - off;
        }

        unsafe {
            buffer_copy(input.mutator_bytes_mut(), token, 0, off, len);
        }

        Ok(MutationResult::Mutated)
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for TokenReplace {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("TokenReplace");
        &NAME
    }
}

impl TokenReplace {
    /// Creates a new `TokenReplace` struct.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[inline]
fn i2s_replace_fixed<const N: usize>(
    bytes: &mut [u8],
    off: usize,
    v1: [u8; N],
    v2: [u8; N],
    v1_is_const: bool,
) -> MutationResult {
    if v1 == v2 {
        return MutationResult::Skipped;
    }
    let slice = &mut bytes[off..];
    if slice.len() < N {
        return MutationResult::Skipped;
    }
    let (mut v1_sw, mut v2_sw) = (v1, v2);
    v1_sw.reverse();
    v2_sw.reverse();
    let found = if v1_is_const {
        slice.windows(N).enumerate().find_map(|(i, w)| {
            if w == v2 {
                Some((i, v1))
            } else if w == v2_sw {
                Some((i, v1_sw))
            } else {
                None
            }
        })
    } else {
        slice.windows(N).enumerate().find_map(|(i, w)| {
            if w == v1 {
                Some((i, v2))
            } else if w == v1_sw {
                Some((i, v2_sw))
            } else if w == v2 {
                Some((i, v1))
            } else if w == v2_sw {
                Some((i, v1_sw))
            } else {
                None
            }
        })
    };
    if let Some((i, replacement)) = found {
        slice[i..i + N].copy_from_slice(&replacement);
        MutationResult::Mutated
    } else {
        MutationResult::Skipped
    }
}

#[inline]
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// If `matched_len` matched every non-NUL byte of a NUL-terminated operand (for example, a
/// `strcmp` operand matched against non-NUL text), strip the trailing NUL from `matched` (and
/// from `repl` when also NUL-terminated) so unequal-length replacements neither miss nor inject
/// a stray NUL byte.
#[inline]
fn strip_unmatched_cstr_nul<'a>(
    matched: &'a [u8],
    repl: &'a [u8],
    matched_len: usize,
) -> (&'a [u8], &'a [u8]) {
    if matched_len > 0 && matched.last() == Some(&0) && matched_len == matched.len() - 1 {
        (
            &matched[..matched_len],
            repl.strip_suffix(&[0]).unwrap_or(repl),
        )
    } else {
        (matched, repl)
    }
}

#[inline]
fn try_apply_i2s_bytes<I>(
    input: &mut I,
    max_size: usize,
    pos: usize,
    matched: &[u8],
    repl: &[u8],
    matched_len: usize,
) -> bool
where
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    let (eff_matched, eff_repl) = strip_unmatched_cstr_nul(matched, repl, matched_len);
    if eff_repl.is_empty() {
        return false;
    }
    if matched_len == eff_matched.len() && eff_repl.len() != eff_matched.len() {
        let new_len = input.mutator_bytes().len() - eff_matched.len() + eff_repl.len();
        if new_len <= max_size {
            input.splice(pos..pos + eff_matched.len(), eff_repl.iter().copied());
            return true;
        }
    }
    let copy_len = matched_len.min(eff_repl.len());
    let bytes = input.mutator_bytes_mut();
    if copy_len == 0 || bytes[pos..pos + copy_len] == eff_repl[..copy_len] {
        return false;
    }
    bytes[pos..pos + copy_len].copy_from_slice(&eff_repl[..copy_len]);
    true
}

#[inline]
fn i2s_replace_bytes<I>(
    input: &mut I,
    max_size: usize,
    off: usize,
    v0: &[u8],
    v1: &[u8],
) -> MutationResult
where
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    if v0.is_empty() || v1.is_empty() || v0 == v1 {
        return MutationResult::Skipped;
    }
    let (f0, f1) = (v0[0], v1[0]);
    let mut pos = off;
    loop {
        let (next_pos, len0, len1) = {
            let bytes = input.mutator_bytes();
            let Some(tail) = bytes.get(pos..) else {
                return MutationResult::Skipped;
            };
            let rel = if f0 == f1 {
                tail.iter().position(|&b| b == f0)
            } else {
                tail.iter().position(|&b| b == f0 || b == f1)
            };
            let Some(rel) = rel else {
                return MutationResult::Skipped;
            };
            let i = pos + rel;
            let rest = &bytes[i..];
            let l0 = if rest[0] == f0 {
                common_prefix_len(v0, rest)
            } else {
                0
            };
            let l1 = if rest[0] == f1 {
                common_prefix_len(v1, rest)
            } else {
                0
            };
            (i, l0, l1)
        };
        let (first, second) = if len1 > len0 {
            ((v1, v0, len1), (v0, v1, len0))
        } else {
            ((v0, v1, len0), (v1, v0, len1))
        };
        let mutated = try_apply_i2s_bytes(input, max_size, next_pos, first.0, first.1, first.2)
            || (second.2 > 0
                && try_apply_i2s_bytes(input, max_size, next_pos, second.0, second.1, second.2));
        if mutated {
            return MutationResult::Mutated;
        }
        pos = next_pos + 1;
    }
}

/// A `I2SRandReplace` [`Mutator`] replaces a random matching input-2-state comparison operand with the other.
/// It needs a valid [`CmpValuesMetadata`] in the state.
#[derive(Debug, Default)]
pub struct I2SRandReplace;

impl<I, S> Mutator<I, S> for I2SRandReplace
where
    S: HasMetadata + HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let Some(size) = NonZero::new(input.mutator_bytes().len()) else {
            return Ok(MutationResult::Skipped);
        };
        let Some(cmps_len) = state
            .metadata_map()
            .get::<CmpValuesMetadata>()
            .and_then(|meta| NonZero::new(meta.len()))
        else {
            return Ok(MutationResult::Skipped);
        };
        let idx = state.rand_mut().below(cmps_len);
        let off = state.rand_mut().below(size);
        let max_size = state.max_size();

        let meta = state.metadata_map().get::<CmpValuesMetadata>().unwrap();
        log::trace!("meta: {meta:x?}");
        let cmp_values = meta.get(idx).unwrap();

        let result = match cmp_values {
            CmpValuesRef::U8((v1, v2, c)) => {
                i2s_replace_fixed(input.mutator_bytes_mut(), off, [v1], [v2], c)
            }
            CmpValuesRef::U16((v1, v2, c)) => i2s_replace_fixed(
                input.mutator_bytes_mut(),
                off,
                v1.to_ne_bytes(),
                v2.to_ne_bytes(),
                c,
            ),
            CmpValuesRef::U32((v1, v2, c)) => i2s_replace_fixed(
                input.mutator_bytes_mut(),
                off,
                v1.to_ne_bytes(),
                v2.to_ne_bytes(),
                c,
            ),
            CmpValuesRef::U64((v1, v2, c)) => i2s_replace_fixed(
                input.mutator_bytes_mut(),
                off,
                v1.to_ne_bytes(),
                v2.to_ne_bytes(),
                c,
            ),
            CmpValuesRef::U128((v1, v2, c)) => i2s_replace_fixed(
                input.mutator_bytes_mut(),
                off,
                v1.to_ne_bytes(),
                v2.to_ne_bytes(),
                c,
            ),
            CmpValuesRef::Bytes((v0, v1)) => i2s_replace_bytes(input, max_size, off, v0, v1),
        };

        Ok(result)
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for I2SRandReplace {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("I2SRandReplace");
        &NAME
    }
}

impl I2SRandReplace {
    /// Creates a new `I2SRandReplace` struct.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

// A `I2SRandReplaceBinonly` [`Mutator`] replaces a random matching input-2-state comparison operand with the other.
/// It needs a valid [`CmpValuesMetadata`] in the state.
/// This version has been designed for binary-only fuzzing, for which cmp sized can be larger than necessary.
#[derive(Debug, Default)]
pub struct I2SRandReplaceBinonly;

fn random_slice_size<const SZ: usize, S>(state: &mut S) -> usize
where
    S: HasRand,
{
    let sz_log = SZ.ilog2() as usize;
    // # Safety
    // We add 1 so this can never be 0.
    // On 32 bit systems this could overflow in theory but this is highly unlikely.
    let sz_log_inclusive = unsafe { NonZero::new_unchecked(sz_log + 1) };
    let res = state.rand_mut().below(sz_log_inclusive);
    2_usize.pow(res as u32)
}

fn i2s_binonly_replace<const N: usize, const CMP: usize>(
    bytes: &mut [u8],
    off: usize,
    v0: [u8; N],
    v1: [u8; N],
) -> MutationResult {
    const { assert!(CMP > 0 && CMP <= N) };
    if v0 == v1 {
        return MutationResult::Skipped;
    }
    let slice = &mut bytes[off..];
    if slice.len() < CMP {
        return MutationResult::Skipped;
    }
    let (mut v0_sw, mut v1_sw) = (v0, v1);
    v0_sw.reverse();
    v1_sw.reverse();
    if CMP < N
        && ![v0, v1, v0_sw, v1_sw]
            .iter()
            .any(|cand| cand[CMP..].iter().all(|&b| b == 0))
    {
        return MutationResult::Skipped;
    }
    let found = slice.windows(CMP).enumerate().find_map(|(i, w)| {
        let mut buf = [0u8; N];
        buf[..CMP].copy_from_slice(w);
        [(v0, v1), (v1, v0), (v0_sw, v1_sw), (v1_sw, v0_sw)]
            .into_iter()
            .find_map(|(pat, repl)| (buf == pat && w != &repl[..CMP]).then_some((i, repl)))
    });
    if let Some((i, replacement)) = found {
        slice[i..i + CMP].copy_from_slice(&replacement[..CMP]);
        MutationResult::Mutated
    } else {
        MutationResult::Skipped
    }
}

impl<I, S> Mutator<I, S> for I2SRandReplaceBinonly
where
    S: HasMetadata + HasRand + HasMaxSize,
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let Some(size) = NonZero::new(input.mutator_bytes().len()) else {
            return Ok(MutationResult::Skipped);
        };
        let Some(meta) = state.metadata_map().get::<CmpValuesMetadata>() else {
            return Ok(MutationResult::Skipped);
        };
        log::trace!("meta: {meta:x?}");

        let Some(cmps_len) = NonZero::new(meta.len()) else {
            return Ok(MutationResult::Skipped);
        };
        let idx = state.rand_mut().below(cmps_len);

        let off = state.rand_mut().below(size);
        let max_size = state.max_size();

        let meta = state.metadata_map().get::<CmpValuesMetadata>().unwrap();
        let cmp_values = meta.get(idx).unwrap();

        // TODO: do not use from_ne_bytes, it's for host not for target!! we should use a from_target_ne_bytes....

        macro_rules! binonly {
            ($ty:ty, $v0:expr, $v1:expr => $($cmp:literal),+) => {{
                if $v0 == $v1 {
                    MutationResult::Skipped
                } else {
                    let (v0_ne, v1_ne) = ($v0.to_ne_bytes(), $v1.to_ne_bytes());
                    let cmp_size = random_slice_size::<{ size_of::<$ty>() }, _>(state);
                    let bytes = input.mutator_bytes_mut();
                    match cmp_size {
                        $($cmp => i2s_binonly_replace::<{ size_of::<$ty>() }, $cmp>(bytes, off, v0_ne, v1_ne),)+
                        _ => unreachable!(),
                    }
                }
            }};
        }

        let result = match cmp_values {
            CmpValuesRef::U8((v0, v1, _)) => {
                i2s_replace_fixed(input.mutator_bytes_mut(), off, [v0], [v1], false)
            }
            CmpValuesRef::U16((v0, v1, _)) => binonly!(u16, v0, v1 => 1, 2),
            CmpValuesRef::U32((v0, v1, _)) => binonly!(u32, v0, v1 => 1, 2, 4),
            CmpValuesRef::U64((v0, v1, _)) => binonly!(u64, v0, v1 => 1, 2, 4, 8),
            CmpValuesRef::U128((v0, v1, _)) => binonly!(u128, v0, v1 => 1, 2, 4, 8, 16),
            CmpValuesRef::Bytes((v0, v1)) => i2s_replace_bytes(input, max_size, off, v0, v1),
        };

        Ok(result)
    }
    #[inline]
    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

impl Named for I2SRandReplaceBinonly {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("I2SRandReplace");
        &NAME
    }
}

impl I2SRandReplaceBinonly {
    /// Creates a new `I2SRandReplace` struct.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}
const CMP_ATTRIBUTE_IS_EQUAL: u8 = 1;
const CMP_ATTRIBUTE_IS_GREATER: u8 = 2;
const CMP_ATTRIBUTE_IS_LESSER: u8 = 4;
const CMP_ATTRIBUTE_IS_FP: u8 = 8;
const CMP_ATTRIBUTE_IS_FP_MOD: u8 = 16;
const CMP_ATTRIBUTE_IS_INT_MOD: u8 = 32;
const CMP_ATTRIBUTE_IS_TRANSFORM: u8 = 64;

/// AFL++ redqueen mutation
#[derive(Debug, Default)]
pub struct AflppRedQueen {
    enable_transform: bool,
    enable_arith: bool,
    text_type: TextType,
    /// We use this variable to check if we scheduled a new `corpus_id`
    /// - and, hence, need to recalculate `text_type`
    last_corpus_id: Option<CorpusId>,
}

impl AflppRedQueen {
    #[inline]
    fn swapa(x: u8) -> u8 {
        const {
            assert!(CMP_ATTRIBUTE_IS_GREATER << 1 == CMP_ATTRIBUTE_IS_LESSER);
            assert!(CMP_ATTRIBUTE_IS_LESSER >> 1 == CMP_ATTRIBUTE_IS_GREATER);
        }
        (x & !(CMP_ATTRIBUTE_IS_GREATER | CMP_ATTRIBUTE_IS_LESSER))
            | ((x & CMP_ATTRIBUTE_IS_GREATER) << 1)
            | ((x & CMP_ATTRIBUTE_IS_LESSER) >> 1)
    }

    /// Cmplog Pattern Matching
    #[expect(
        clippy::cast_sign_loss,
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_wrap,
        clippy::cast_precision_loss
    )]
    pub fn cmp_extend_encoding(
        &self,
        pattern: u64,
        repl: u64,
        another_pattern: u64,
        changed_val: u64,
        attr: u8,
        another_buf: &[u8],
        buf: &[u8],
        buf_idx: usize,
        taint_len: usize,
        input_len: usize,
        hshape: usize,
        vec: &mut Vec<Vec<u8>>,
    ) -> Result<bool, Error> {
        // TODO: ascii2num (we need check q->is_ascii (in calibration stage(?)))

        // try Transform
        if self.enable_transform
            && pattern != another_pattern
            && repl == changed_val
            && attr <= CMP_ATTRIBUTE_IS_EQUAL
        {
            // Try to identify transform magic
            let mut bytes: usize = match hshape {
                0 => 0, // NEVER happen
                1 => 1,
                2 => 2,
                3 | 4 => 4,
                _ => 8,
            };
            // prevent overflow
            bytes = core::cmp::min(bytes, input_len.wrapping_sub(buf_idx));

            let (b_val, o_b_val, mask): (u64, u64, u64) = match bytes {
                0 => {
                    (0, 0, 0) // cannot happen
                }
                1 => (
                    u64::from(buf[buf_idx]),
                    u64::from(another_buf[buf_idx]),
                    0xff,
                ),
                2 | 3 => (
                    u64::from(u16::from_be_bytes(
                        another_buf[buf_idx..buf_idx + 2].try_into().unwrap(),
                    )),
                    u64::from(u16::from_be_bytes(
                        another_buf[buf_idx..buf_idx + 2].try_into().unwrap(),
                    )),
                    0xffff,
                ),
                4..=7 => (
                    u64::from(u32::from_be_bytes(
                        buf[buf_idx..buf_idx + 4].try_into().unwrap(),
                    )),
                    u64::from(u32::from_be_bytes(
                        another_buf[buf_idx..buf_idx + 4].try_into().unwrap(),
                    )),
                    0xffff_ffff,
                ),
                _ => (
                    u64::from_be_bytes(buf[buf_idx..buf_idx + 8].try_into().unwrap()),
                    u64::from_be_bytes(another_buf[buf_idx..buf_idx + 8].try_into().unwrap()),
                    0xffff_ffff_ffff_ffff,
                ),
            };

            // Try arith
            let diff = (pattern as i64).wrapping_sub(b_val as i64);
            let new_diff = (another_pattern as i64).wrapping_sub(o_b_val as i64);

            if diff == new_diff && diff != 0 {
                let new_repl: u64 = (repl as i64).wrapping_sub(diff) as u64;

                let ret = self.cmp_extend_encoding(
                    pattern,
                    new_repl,
                    another_pattern,
                    repl,
                    CMP_ATTRIBUTE_IS_TRANSFORM,
                    another_buf,
                    buf,
                    buf_idx,
                    taint_len,
                    input_len,
                    hshape,
                    vec,
                )?;
                if ret {
                    return Ok(true);
                }
            }

            // Try XOR

            // Shadowing
            let diff: i64 = (pattern ^ b_val) as i64;
            let new_diff: i64 = (another_pattern ^ o_b_val) as i64;

            if diff == new_diff && diff != 0 {
                let new_repl: u64 = (repl as i64 ^ diff) as u64;
                let ret = self.cmp_extend_encoding(
                    pattern,
                    new_repl,
                    another_pattern,
                    repl,
                    CMP_ATTRIBUTE_IS_TRANSFORM,
                    another_buf,
                    buf,
                    buf_idx,
                    taint_len,
                    input_len,
                    hshape,
                    vec,
                )?;

                if ret {
                    return Ok(true);
                }
            }

            // Try Lowercase
            // Shadowing
            let diff = (b_val | 0x2020_2020_2020_2020 & mask) == (pattern & mask);

            let new_diff = (b_val | 0x2020_2020_2020_2020 & mask) == (another_pattern & mask);

            if new_diff && diff {
                let new_repl: u64 = repl & (0x5f5f_5f5f_5f5f_5f5f & mask);
                let ret = self.cmp_extend_encoding(
                    pattern,
                    new_repl,
                    another_pattern,
                    repl,
                    CMP_ATTRIBUTE_IS_TRANSFORM,
                    another_buf,
                    buf,
                    buf_idx,
                    taint_len,
                    input_len,
                    hshape,
                    vec,
                )?;

                if ret {
                    return Ok(true);
                }
            }

            // Try Uppercase
            // Shadowing
            let diff = (b_val | 0x5f5f_5f5f_5f5f_5f5f & mask) == (pattern & mask);

            let o_diff = (b_val | 0x5f5f_5f5f_5f5f_5f5f & mask) == (another_pattern & mask);

            if o_diff && diff {
                let new_repl: u64 = repl & (0x2020_2020_2020_2020 & mask);
                let ret = self.cmp_extend_encoding(
                    pattern,
                    new_repl,
                    another_pattern,
                    repl,
                    CMP_ATTRIBUTE_IS_TRANSFORM,
                    another_buf,
                    buf,
                    buf_idx,
                    taint_len,
                    input_len,
                    hshape,
                    vec,
                )?;

                if ret {
                    return Ok(true);
                }
            }
        }

        let its_len = core::cmp::min(input_len.wrapping_sub(buf_idx), taint_len);

        // Try pattern matching
        // println!("Pattern match");
        match hshape {
            0 => (), // NEVER HAPPEN, Do nothing
            1 => {
                // 1 byte pattern match
                let buf_8 = buf[buf_idx];
                let another_buf_8 = another_buf[buf_idx];
                if buf_8 == pattern as u8 && another_buf_8 == another_pattern as u8 {
                    let mut cloned = buf.to_vec();
                    cloned[buf_idx] = repl as u8;
                    vec.push(cloned);
                    return Ok(true);
                }
            }
            2 | 3 => {
                if its_len >= 2 {
                    let buf_16 = u16::from_be_bytes(buf[buf_idx..buf_idx + 2].try_into()?);
                    let another_buf_16 =
                        u16::from_be_bytes(another_buf[buf_idx..buf_idx + 2].try_into()?);

                    if buf_16 == pattern as u16 && another_buf_16 == another_pattern as u16 {
                        let mut cloned = buf.to_vec();
                        cloned[buf_idx..(buf_idx + 2)]
                            .copy_from_slice(&(repl as u16).to_be_bytes());
                        vec.push(cloned);
                        return Ok(true);
                    }
                }
            }
            4..=7 => {
                if its_len >= 4 {
                    let buf_32 = u32::from_be_bytes(buf[buf_idx..buf_idx + 4].try_into()?);
                    let another_buf_32 =
                        u32::from_be_bytes(another_buf[buf_idx..buf_idx + 4].try_into()?);
                    // println!("buf: {buf_32} {another_buf_32} {pattern} {another_pattern}");
                    if buf_32 == pattern as u32 && another_buf_32 == another_pattern as u32 {
                        let mut cloned = buf.to_vec();
                        cloned[buf_idx..(buf_idx + 4)]
                            .copy_from_slice(&(repl as u32).to_be_bytes());
                        vec.push(cloned);
                        return Ok(true);
                    }
                }
            }
            _ => {
                if its_len >= 8 {
                    let buf_64 = u64::from_be_bytes(buf[buf_idx..buf_idx + 8].try_into()?);
                    let another_buf_64 =
                        u64::from_be_bytes(another_buf[buf_idx..buf_idx + 8].try_into()?);

                    if buf_64 == pattern && another_buf_64 == another_pattern {
                        let mut cloned = buf.to_vec();
                        cloned[buf_idx..(buf_idx + 8)].copy_from_slice(&repl.to_be_bytes());
                        vec.push(cloned);
                        return Ok(true);
                    }
                }
            }
        }

        // Try arith
        if self.enable_arith || attr != CMP_ATTRIBUTE_IS_TRANSFORM {
            if (attr & (CMP_ATTRIBUTE_IS_GREATER | CMP_ATTRIBUTE_IS_LESSER)) == 0 || hshape < 4 {
                return Ok(false);
            }

            // Transform >= to < and <= to >
            let attr = if (attr & CMP_ATTRIBUTE_IS_EQUAL) != 0
                && (attr & (CMP_ATTRIBUTE_IS_GREATER | CMP_ATTRIBUTE_IS_LESSER)) != 0
            {
                if attr & CMP_ATTRIBUTE_IS_GREATER != 0 {
                    attr + 2
                } else {
                    attr - 2
                }
            } else {
                attr
            };

            // FP
            if (CMP_ATTRIBUTE_IS_FP..CMP_ATTRIBUTE_IS_FP_MOD).contains(&attr) {
                let repl_new: u64;

                if attr & CMP_ATTRIBUTE_IS_GREATER != 0 {
                    if hshape == 4 && its_len >= 4 {
                        let mut g = repl as f32;
                        g += 1.0;
                        repl_new = u64::from(g as u32);
                    } else if hshape == 8 && its_len >= 8 {
                        let mut g = repl as f64;
                        g += 1.0;
                        repl_new = g as u64;
                    } else {
                        return Ok(false);
                    }

                    let ret = self.cmp_extend_encoding(
                        pattern,
                        repl,
                        another_pattern,
                        repl_new,
                        CMP_ATTRIBUTE_IS_FP_MOD,
                        another_buf,
                        buf,
                        buf_idx,
                        taint_len,
                        input_len,
                        hshape,
                        vec,
                    )?;
                    if ret {
                        return Ok(true);
                    }
                } else {
                    if hshape == 4 && its_len >= 4 {
                        let mut g = repl as f32;
                        g -= 1.0;
                        repl_new = u64::from(g as u32);
                    } else if hshape == 8 && its_len >= 8 {
                        let mut g = repl as f64;
                        g -= 1.0;
                        repl_new = g as u64;
                    } else {
                        return Ok(false);
                    }

                    let ret = self.cmp_extend_encoding(
                        pattern,
                        repl,
                        another_pattern,
                        repl_new,
                        CMP_ATTRIBUTE_IS_FP_MOD,
                        another_buf,
                        buf,
                        buf_idx,
                        taint_len,
                        input_len,
                        hshape,
                        vec,
                    )?;
                    if ret {
                        return Ok(true);
                    }
                }
            } else if attr < CMP_ATTRIBUTE_IS_FP {
                if attr & CMP_ATTRIBUTE_IS_GREATER != 0 {
                    let repl_new = repl.wrapping_add(1);

                    let ret = self.cmp_extend_encoding(
                        pattern,
                        repl,
                        another_pattern,
                        repl_new,
                        CMP_ATTRIBUTE_IS_INT_MOD,
                        another_buf,
                        buf,
                        buf_idx,
                        taint_len,
                        input_len,
                        hshape,
                        vec,
                    )?;

                    if ret {
                        return Ok(true);
                    }
                } else {
                    let repl_new = repl.wrapping_sub(1);

                    let ret = self.cmp_extend_encoding(
                        pattern,
                        repl,
                        another_pattern,
                        repl_new,
                        CMP_ATTRIBUTE_IS_INT_MOD,
                        another_buf,
                        buf,
                        buf_idx,
                        taint_len,
                        input_len,
                        hshape,
                        vec,
                    )?;

                    if ret {
                        return Ok(true);
                    }
                }
            } else {
                return Ok(false);
            }
        }

        Ok(false)
    }

    /// rtn part from AFL++
    #[expect(clippy::too_many_arguments)]
    pub fn rtn_extend_encoding(
        &self,
        pattern: &[u8],
        repl: &[u8],
        o_pattern: &[u8],
        _changed_val: &[u8],
        o_buf: &[u8],
        buf: &[u8],
        buf_idx: usize,
        taint_len: usize,
        input_len: usize,
        hshape: usize,
        vec: &mut Vec<Vec<u8>>,
    ) -> bool {
        Self::rtn_extend_encoding_len(
            pattern, repl, o_pattern, o_buf, buf, buf_idx, taint_len, input_len, hshape, None,
            None, vec,
        )
        .matched_len
            > 0
    }

    /// Emits up to `max_emit` non-noop prefix replacements (and, when `max_size` allows, a resized
    /// candidate for full unequal-length operand matches) and reports the matched and longest
    /// emitted replacement lengths plus whether `max_emit` truncated emission.
    #[expect(clippy::too_many_arguments)]
    fn rtn_extend_encoding_len(
        pattern: &[u8],
        repl: &[u8],
        o_pattern: &[u8],
        o_buf: &[u8],
        buf: &[u8],
        buf_idx: usize,
        taint_len: usize,
        input_len: usize,
        hshape: usize,
        max_emit: Option<usize>,
        max_size: Option<usize>,
        vec: &mut Vec<Vec<u8>>,
    ) -> RtnExtendOutcome {
        if buf_idx >= buf.len() {
            return RtnExtendOutcome::default();
        }
        let buf_rem = buf.len().saturating_sub(buf_idx);
        let l0 = pattern.len();
        let ol0 = o_pattern.len();
        let lmax = core::cmp::max(l0, ol0);
        let its_len = core::cmp::min(
            core::cmp::min(input_len.saturating_sub(buf_idx).min(buf_rem), taint_len),
            core::cmp::min(lmax, hshape),
        );
        if its_len == 0 {
            return RtnExtendOutcome::default();
        }
        // Reject first-byte mismatches before entering the loop.
        if (!pattern.is_empty() && pattern[0] != buf[buf_idx])
            || (!o_pattern.is_empty() && o_buf.get(buf_idx) != Some(&o_pattern[0]))
        {
            return RtnExtendOutcome::default();
        }

        // TODO: Match before (This: https://github.com/AFLplusplus/AFLplusplus/blob/ea14f3fd40e32234989043a525e3853fcb33c1b6/src/afl-fuzz-redqueen.c#L2047)
        let mut copy_len = 1;
        for i in 1..its_len {
            let b1 = i < pattern.len() && pattern[i] != buf[buf_idx + i];
            let b2 = i < o_pattern.len() && o_buf.get(buf_idx + i) != Some(&o_pattern[i]);

            if b1 || b2 {
                break;
            }
            copy_len += 1;
        }

        let mut remaining = max_emit;
        let mut emitted_len = 0usize;
        let mut truncated = false;

        let full_emit_len = copy_len.min(repl.len()).min(buf_rem);
        for l in 1..=full_emit_len {
            if buf[buf_idx..buf_idx + l] == repl[..l] {
                continue;
            }
            if let Some(rem) = remaining.as_mut() {
                if *rem == 0 {
                    truncated = true;
                    break;
                }
                *rem -= 1;
            }
            let mut cloned = buf.to_vec();
            cloned[buf_idx..buf_idx + l].copy_from_slice(&repl[..l]);
            vec.push(cloned);
            emitted_len = l;
        }

        if !truncated && let Some(max_sz) = max_size {
            // `copy_len` may exceed `pattern.len()` when the colorized operand is longer.
            let pat_matched = copy_len.min(pattern.len());
            let (eff_pat, eff_repl) = strip_unmatched_cstr_nul(pattern, repl, pat_matched);
            if !eff_pat.is_empty()
                && !eff_repl.is_empty()
                && pat_matched == eff_pat.len()
                && eff_repl.len() != eff_pat.len()
            {
                let new_len = (buf.len() - pat_matched).saturating_add(eff_repl.len());
                if new_len <= max_sz {
                    let can_emit = match remaining.as_mut() {
                        Some(rem) if *rem == 0 => {
                            truncated = true;
                            false
                        }
                        Some(rem) => {
                            *rem -= 1;
                            true
                        }
                        None => true,
                    };
                    if can_emit {
                        let mut resized = Vec::with_capacity(new_len);
                        resized.extend_from_slice(&buf[..buf_idx]);
                        resized.extend_from_slice(eff_repl);
                        resized.extend_from_slice(&buf[buf_idx + pat_matched..]);
                        vec.push(resized);
                        emitted_len = emitted_len.max(eff_repl.len());
                    }
                }
            }
        }

        RtnExtendOutcome {
            matched_len: copy_len,
            emitted_len,
            truncated,
        }

        // TODO: Transform (This: https://github.com/AFLplusplus/AFLplusplus/blob/stable/src/afl-fuzz-redqueen.c#L2089)
        // It's hard to implement this naively
        // because AFL++ redqueen does not check any pattern, but it calls its_fuzz() instead.
        // we can't execute the harness inside a mutator

        // Direct matching
    }

    #[inline]
    fn taint_len_at(
        taint: &[Range<usize>],
        taint_idx: &mut usize,
        cmp_buf_idx: usize,
        input_len: usize,
    ) -> usize {
        while *taint_idx < taint.len() && cmp_buf_idx >= taint[*taint_idx].end {
            *taint_idx += 1;
        }
        match taint.get(*taint_idx) {
            Some(t) if cmp_buf_idx >= t.start => t.end - cmp_buf_idx,
            _ => input_len - cmp_buf_idx,
        }
    }

    fn scan_int_cmp(
        &self,
        ctx: &RedQueenScanCtx<'_>,
        cmp: &IntCmpPair,
        ret: &mut Vec<Vec<u8>>,
    ) -> Result<bool, Error> {
        let check_v0 = cmp.new_v0 != cmp.orig_v0;
        let check_v1 = cmp.new_v1 != cmp.orig_v1;
        if cmp.orig_v0 == cmp.orig_v1 || (!check_v0 && !check_v1) {
            return Ok(false);
        }
        let swapped_attr = Self::swapa(cmp.attribute);
        let mut taint_idx = 0usize;
        let mut cmp_found = false;
        for cmp_buf_idx in 0..ctx.orig_bytes.len() {
            if ctx.max_count.is_some_and(|m| ret.len() >= m) {
                break;
            }
            let taint_len =
                Self::taint_len_at(ctx.taint, &mut taint_idx, cmp_buf_idx, ctx.orig_bytes.len());
            let mut offset_found = false;
            if check_v0 {
                offset_found |= self.cmp_extend_encoding(
                    cmp.orig_v0,
                    cmp.orig_v1,
                    cmp.new_v0,
                    cmp.new_v1,
                    cmp.attribute,
                    ctx.new_bytes,
                    ctx.orig_bytes,
                    cmp_buf_idx,
                    taint_len,
                    ctx.orig_bytes.len(),
                    cmp.hshape,
                    ret,
                )?;
                offset_found |= self.cmp_extend_encoding(
                    cmp.orig_v0_sw,
                    cmp.orig_v1_sw,
                    cmp.new_v0_sw,
                    cmp.new_v1_sw,
                    cmp.attribute,
                    ctx.new_bytes,
                    ctx.orig_bytes,
                    cmp_buf_idx,
                    taint_len,
                    ctx.orig_bytes.len(),
                    cmp.hshape,
                    ret,
                )?;
            }
            if check_v1 {
                offset_found |= self.cmp_extend_encoding(
                    cmp.orig_v1,
                    cmp.orig_v0,
                    cmp.new_v1,
                    cmp.new_v0,
                    swapped_attr,
                    ctx.new_bytes,
                    ctx.orig_bytes,
                    cmp_buf_idx,
                    taint_len,
                    ctx.orig_bytes.len(),
                    cmp.hshape,
                    ret,
                )?;
                offset_found |= self.cmp_extend_encoding(
                    cmp.orig_v1_sw,
                    cmp.orig_v0_sw,
                    cmp.new_v1_sw,
                    cmp.new_v0_sw,
                    swapped_attr,
                    ctx.new_bytes,
                    ctx.orig_bytes,
                    cmp_buf_idx,
                    taint_len,
                    ctx.orig_bytes.len(),
                    cmp.hshape,
                    ret,
                )?;
            }
            // Do not suppress autotokens if `max_count` will truncate a candidate from this offset.
            if offset_found && ctx.max_count.is_none_or(|m| ret.len() <= m) {
                cmp_found = true;
            }
        }
        Ok(cmp_found)
    }
}

#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
struct RtnExtendOutcome {
    matched_len: usize,
    emitted_len: usize,
    truncated: bool,
}

struct RedQueenScanCtx<'a> {
    orig_bytes: &'a [u8],
    new_bytes: &'a [u8],
    taint: &'a [Range<usize>],
    max_count: Option<usize>,
}

struct IntCmpPair {
    orig_v0: u64,
    orig_v1: u64,
    new_v0: u64,
    new_v1: u64,
    orig_v0_sw: u64,
    orig_v1_sw: u64,
    new_v0_sw: u64,
    new_v1_sw: u64,
    attribute: u8,
    hshape: usize,
}

impl<I, S> MultiMutator<I, S> for AflppRedQueen
where
    S: HasMetadata + HasRand + HasMaxSize + HasCorpus<I> + HasCurrentCorpusId,
    I: ResizableMutator<u8> + From<Vec<u8>> + HasMutatorBytes,
{
    #[expect(clippy::too_many_lines)]
    fn multi_mutate(
        &mut self,
        state: &mut S,
        input: &I,
        max_count: Option<usize>,
    ) -> Result<Vec<I>, Error> {
        // TODO
        // handle 128-bits logs
        let size = input.mutator_bytes().len();
        if size == 0 {
            return Ok(vec![]);
        }

        let (Some(cmp_meta), Some(taint_meta)) = (
            state.metadata_map().get::<AflppCmpValuesMetadata>(),
            state.metadata_map().get::<TaintMetadata>(),
        ) else {
            return Ok(vec![]);
        };
        if cmp_meta.headers().is_empty() {
            return Ok(vec![]);
        }

        let input_len = input.mutator_bytes().len();
        let new_bytes = taint_meta.input_vec();
        let orig_bytes = input.mutator_bytes();
        let scan_ctx = RedQueenScanCtx {
            orig_bytes,
            new_bytes,
            taint: taint_meta.ranges(),
            max_count,
        };

        let mut ret = max_count.map_or_else(Vec::new, Vec::with_capacity);
        let mut gathered_tokens = Tokens::new();

        // Compute when mutating it for the 1st time.
        let current_corpus_id = state.current_corpus_id()?.ok_or_else(|| Error::key_not_found("No corpus-id is currently being fuzzed, but called AflppRedQueen::multi_mutated()."))?;
        if self.last_corpus_id.is_none() || self.last_corpus_id.unwrap() != current_corpus_id {
            self.text_type = check_if_text(orig_bytes, orig_bytes.len());
            self.last_corpus_id = Some(current_corpus_id);
        }

        'headers: for (_w_idx, header, orig_row, new_row) in cmp_meta.iter_paired_rows() {
            if max_count.is_some_and(|m| ret.len() >= m) {
                break;
            }

            let hshape = (header.shape().value() + 1) as usize;
            let attribute = header.attribute().value();

            match (orig_row, new_row) {
                (CmpRowRef::U16(orig_s), CmpRowRef::U16(new_s)) => {
                    let logged = core::cmp::min(orig_s.len(), new_s.len());
                    for cmp_h_idx in 0..logged {
                        if max_count.is_some_and(|m| ret.len() >= m) {
                            break 'headers;
                        }
                        if new_s[..cmp_h_idx].contains(&new_s[cmp_h_idx]) {
                            continue;
                        }
                        let (orig, new) = (orig_s[cmp_h_idx], new_s[cmp_h_idx]);
                        let pair = IntCmpPair {
                            orig_v0: orig.0.into(),
                            orig_v1: orig.1.into(),
                            new_v0: new.0.into(),
                            new_v1: new.1.into(),
                            orig_v0_sw: orig.0.swap_bytes().into(),
                            orig_v1_sw: orig.1.swap_bytes().into(),
                            new_v0_sw: new.0.swap_bytes().into(),
                            new_v1_sw: new.1.swap_bytes().into(),
                            attribute,
                            hshape,
                        };
                        let _ = self.scan_int_cmp(&scan_ctx, &pair, &mut ret)?;
                    }
                }
                (CmpRowRef::U32(orig_s), CmpRowRef::U32(new_s)) => {
                    let logged = core::cmp::min(orig_s.len(), new_s.len());
                    for cmp_h_idx in 0..logged {
                        if max_count.is_some_and(|m| ret.len() >= m) {
                            break 'headers;
                        }
                        if new_s[..cmp_h_idx].contains(&new_s[cmp_h_idx]) {
                            continue;
                        }
                        let (orig, new) = (orig_s[cmp_h_idx], new_s[cmp_h_idx]);
                        let pair = IntCmpPair {
                            orig_v0: orig.0.into(),
                            orig_v1: orig.1.into(),
                            new_v0: new.0.into(),
                            new_v1: new.1.into(),
                            orig_v0_sw: orig.0.swap_bytes().into(),
                            orig_v1_sw: orig.1.swap_bytes().into(),
                            new_v0_sw: new.0.swap_bytes().into(),
                            new_v1_sw: new.1.swap_bytes().into(),
                            attribute,
                            hshape,
                        };
                        if !self.scan_int_cmp(&scan_ctx, &pair, &mut ret)? {
                            Self::try_add_int_autotokens(
                                &mut gathered_tokens,
                                &orig.0.to_ne_bytes(),
                                &orig.1.to_ne_bytes(),
                                &new.0.to_ne_bytes(),
                                &new.1.to_ne_bytes(),
                                hshape,
                            );
                        }
                    }
                }
                (CmpRowRef::U64(orig_s), CmpRowRef::U64(new_s)) => {
                    let logged = core::cmp::min(orig_s.len(), new_s.len());
                    for cmp_h_idx in 0..logged {
                        if max_count.is_some_and(|m| ret.len() >= m) {
                            break 'headers;
                        }
                        if new_s[..cmp_h_idx].contains(&new_s[cmp_h_idx]) {
                            continue;
                        }
                        let (orig, new) = (orig_s[cmp_h_idx], new_s[cmp_h_idx]);
                        let pair = IntCmpPair {
                            orig_v0: orig.0,
                            orig_v1: orig.1,
                            new_v0: new.0,
                            new_v1: new.1,
                            orig_v0_sw: orig.0.swap_bytes(),
                            orig_v1_sw: orig.1.swap_bytes(),
                            new_v0_sw: new.0.swap_bytes(),
                            new_v1_sw: new.1.swap_bytes(),
                            attribute,
                            hshape,
                        };
                        if !self.scan_int_cmp(&scan_ctx, &pair, &mut ret)? {
                            Self::try_add_int_autotokens(
                                &mut gathered_tokens,
                                &orig.0.to_ne_bytes(),
                                &orig.1.to_ne_bytes(),
                                &new.0.to_ne_bytes(),
                                &new.1.to_ne_bytes(),
                                hshape,
                            );
                        }
                    }
                }
                (CmpRowRef::Bytes(orig_b), CmpRowRef::Bytes(new_b)) => {
                    let logged = core::cmp::min(orig_b.len(), new_b.len());
                    for cmp_h_idx in 0..logged {
                        if max_count.is_some_and(|m| ret.len() >= m) {
                            break 'headers;
                        }
                        let (n0, n1) = new_b.get(cmp_h_idx).unwrap();
                        if (0..cmp_h_idx).any(|prev| new_b.get(prev) == Some((n0, n1))) {
                            continue;
                        }
                        let (o0, o1) = orig_b.get(cmp_h_idx).unwrap();
                        let mut rtn_found = false;
                        if o0 != o1 {
                            let max_size = Some(state.max_size());
                            let mut taint_idx = 0usize;
                            for cmp_buf_idx in 0..input_len {
                                if max_count.is_some_and(|m| ret.len() >= m) {
                                    break;
                                }
                                let taint_len = Self::taint_len_at(
                                    scan_ctx.taint,
                                    &mut taint_idx,
                                    cmp_buf_idx,
                                    input_len,
                                );
                                let out0 = Self::rtn_extend_encoding_len(
                                    o0,
                                    o1,
                                    n0,
                                    new_bytes,
                                    orig_bytes,
                                    cmp_buf_idx,
                                    taint_len,
                                    input_len,
                                    hshape,
                                    max_count.map(|m| m.saturating_sub(ret.len())),
                                    max_size,
                                    &mut ret,
                                );
                                if out0.emitted_len >= 2 && !out0.truncated {
                                    rtn_found = true;
                                }
                                if max_count.is_some_and(|m| ret.len() >= m) {
                                    break;
                                }
                                let out1 = Self::rtn_extend_encoding_len(
                                    o1,
                                    o0,
                                    n1,
                                    new_bytes,
                                    orig_bytes,
                                    cmp_buf_idx,
                                    taint_len,
                                    input_len,
                                    hshape,
                                    max_count.map(|m| m.saturating_sub(ret.len())),
                                    max_size,
                                    &mut ret,
                                );
                                if out1.emitted_len >= 2 && !out1.truncated {
                                    rtn_found = true;
                                }
                            }
                        }

                        let is_ascii_or_utf8 = self.text_type.is_ascii_or_utf8();
                        let mut v0_len = o0.len();
                        let mut v1_len = o1.len();
                        if v0_len > 0
                            && (is_ascii_or_utf8 || check_if_text(o0, v0_len).size() == v0_len)
                        {
                            let v = cstr_prefix_len(o0);
                            if v > 0 {
                                v0_len = v;
                            }
                        }

                        if v1_len > 0
                            && (is_ascii_or_utf8 || check_if_text(o1, v1_len).size() == v1_len)
                        {
                            let v = cstr_prefix_len(o1);
                            if v > 0 {
                                v1_len = v;
                            }
                        }

                        if v0_len > 0
                            && o0 == n0
                            && (!rtn_found || check_if_text(o0, v0_len).size() == v0_len)
                        {
                            Self::try_add_autotokens(&mut gathered_tokens, o0, v0_len);
                        }

                        if v1_len > 0
                            && o1 == n1
                            && (!rtn_found || check_if_text(o1, v1_len).size() == v1_len)
                        {
                            Self::try_add_autotokens(&mut gathered_tokens, o1, v1_len);
                        }
                    }
                }
                (CmpRowRef::U8(_), CmpRowRef::U8(_)) | (CmpRowRef::U128(_), CmpRowRef::U128(_)) => {
                }
                (orig_r, new_r) => {
                    log::debug!("Skipping mismatched CmpRowRef variants: {orig_r:?} vs {new_r:?}");
                }
            }
        }

        match state.metadata_mut::<Tokens>() {
            Ok(existing) => {
                *existing += gathered_tokens;
            }
            Err(_) => {
                state.add_metadata(gathered_tokens);
            }
        }

        if let Some(max_count) = max_count {
            Ok(ret.into_iter().take(max_count).map(I::from).collect())
        } else {
            Ok(ret.into_iter().map(I::from).collect())
        }
    }
}

impl Named for AflppRedQueen {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("AflppRedQueen");
        &NAME
    }
}

impl AflppRedQueen {
    /// Create a new `AflppRedQueen` Mutator
    #[must_use]
    pub fn new() -> Self {
        Self {
            enable_transform: false,
            enable_arith: false,
            text_type: TextType::None,
            last_corpus_id: None,
        }
    }

    /// Constructor with cmplog options
    #[must_use]
    pub fn with_cmplog_options(transform: bool, arith: bool) -> Self {
        Self {
            enable_transform: transform,
            enable_arith: arith,
            text_type: TextType::None,
            last_corpus_id: None,
        }
    }

    fn try_add_int_autotokens(
        tokens: &mut Tokens,
        orig_v0: &[u8],
        orig_v1: &[u8],
        new_v0: &[u8],
        new_v1: &[u8],
        hshape: usize,
    ) {
        let len = hshape.min(orig_v0.len()).min(orig_v1.len());
        if len == 0 {
            return;
        }
        if orig_v0 == new_v0 && check_if_text(orig_v0, len).size() == len {
            Self::try_add_autotokens(tokens, orig_v0, len);
        }
        if orig_v1 == new_v1 && check_if_text(orig_v1, len).size() == len {
            Self::try_add_autotokens(tokens, orig_v1, len);
        }
    }

    fn try_add_autotokens(tokens: &mut Tokens, b: &[u8], shape: usize) {
        let len = shape.min(b.len());
        if len == 0 {
            return;
        }
        let tok = &b[..len];
        let mut cons_ff = 0;
        let mut cons_0 = 0;

        for &byte in tok {
            if byte == 0 {
                cons_0 += 1;
            } else if byte == 0xff {
                cons_ff += 1;
            } else {
                cons_0 = 0;
                cons_ff = 0;
            }

            if cons_0 > 1 || cons_ff > 1 {
                return;
            }
        }
        tokens.add_token(tok);
        if tok.len() <= CmplogBytes::MAX_LEN {
            let mut rev = [0u8; CmplogBytes::MAX_LEN];
            let rev = &mut rev[..tok.len()];
            rev.copy_from_slice(tok);
            rev.reverse();
            tokens.add_token(rev);
        } else {
            let mut rev = tok.to_vec();
            rev.reverse();
            tokens.insert(rev);
        }
    }
}
#[derive(Default, Debug, Copy, Clone)]
enum TextType {
    #[default]
    None,
    Ascii(usize),
    UTF8(usize),
}

impl TextType {
    fn is_ascii_or_utf8(self) -> bool {
        match self {
            Self::None => false,
            Self::Ascii(_) | Self::UTF8(_) => true,
        }
    }

    fn size(self) -> usize {
        match self {
            Self::None => 0,
            Self::Ascii(sz) | Self::UTF8(sz) => sz,
        }
    }
}

#[inline]
fn cstr_prefix_len(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

fn check_if_text(buf: &[u8], max_len: usize) -> TextType {
    // assert!(buf.len() >= max_len);
    let len = max_len;
    let mut offset: usize = 0;
    let mut ascii = 0;
    let mut utf8 = 0;
    let mut comp = len;

    while offset < max_len {
        if buf[offset] == 0x09
            || buf[offset] == 0x0A
            || buf[offset] == 0x0D
            || (0x20 <= buf[offset] && buf[offset] <= 0x7E)
        {
            offset += 1;
            utf8 += 1;
            ascii += 1;
            continue;
        }

        if buf[offset].is_ascii() {
            ascii += 1;
        }

        // non-overlong 2-byte
        if len - offset > 1
            && ((0xC2 <= buf[offset] && buf[offset] <= 0xDF)
                && (0x80 <= buf[offset + 1] && buf[offset + 1] <= 0xBF))
        {
            offset += 2;
            utf8 += 1;
            comp -= 1;
            continue;
        }

        // excluding overlongs

        if (len - offset > 2)
            && ((buf[offset] == 0xE0 && (0xA0 <= buf[offset + 1] && buf[offset + 1] <= 0xBF) && (0x80 <= buf[offset + 2] && buf[offset + 2] <= 0xBF)) ||  // straight 3-byte
            (((0xE1 <= buf[offset] && buf[offset] <= 0xEC) || buf[offset] == 0xEE || buf[offset] == 0xEF) && (0x80 <= buf[offset + 1] && buf[offset + 1] <= 0xBF) && (0x80 <= buf[offset + 2] && buf[offset + 2] <= 0xBF)) ||  // excluding surrogates
            (buf[offset] == 0xED && (0x80 <= buf[offset + 1] && buf[offset + 1] <= 0x9F) && (0x80 <= buf[offset + 2] && buf[offset + 2] <= 0xBF)))
        {
            offset += 3;
            utf8 += 1;
            comp -= 2;
            continue;
        }

        // planes 1-3
        if (len - offset > 3)
            && ((buf[offset] == 0xF0 && (0x90 <= buf[offset + 1] && buf[offset + 1] <= 0xBF) && (0x80 <= buf[offset + 2] && buf[offset + 2] <= 0xBF) && (0x80 <= buf[offset + 3] && buf[offset + 3] <= 0xBF)) ||  // planes 4-15
            ((0xF1 <= buf[offset] && buf[offset] <= 0xF3) && (0x80 <= buf[offset + 1] && buf[offset + 1] <= 0xBF) && (0x80 <= buf[offset + 2] && buf[offset + 2] <= 0xBF) && (0x80 <= buf[offset + 3] && buf[offset + 3] <= 0xBF)) ||  // plane 16
            (buf[offset] == 0xF4 && (0x80 <= buf[offset + 1] && buf[offset + 1] <= 0x8F) && (0x80 <= buf[offset + 2] && buf[offset + 2] <= 0xBF) && (0x80 <= buf[offset + 3] && buf[offset + 3] <= 0xBF)))
        {
            offset += 4;
            utf8 += 1;
            comp -= 3;
            continue;
        }

        offset += 1;
    }
    let percent_utf8 = (utf8 * 100) / comp;
    let percent_ascii = (ascii * 100) / len;

    if percent_utf8 >= percent_ascii && percent_utf8 >= 99 {
        // utf
        return TextType::UTF8(utf8);
    }
    if percent_ascii >= 99 {
        return TextType::Ascii(ascii);
    }
    TextType::None
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    use std::{fs, path::Path};

    use super::{AflppRedQueen, Tokens};

    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    fn register_test_metadata() {
        // `lib.rs` is `#![no_std]` and only links `std` under `feature = "std"`; `#[test]` builds
        // already link `std` via the test harness, so bring it in for `std::sync::Once`.
        #[cfg(not(feature = "std"))]
        extern crate std;

        use crate::{
            observers::cmp::{AflppCmpValuesMetadata, CmpValuesMetadata},
            stages::TaintMetadata,
        };

        static REGISTER: std::sync::Once = std::sync::Once::new();
        REGISTER.call_once(|| {
            // # Safety
            // `Once` only synchronizes callers within this module; `RegistryBuilder::register`
            // mutates a process-global registry, so cross-module runs without `serdeany_autoreg`
            // (or under Miri) require `--test-threads 1`.
            unsafe {
                AflppCmpValuesMetadata::register();
                CmpValuesMetadata::register();
                TaintMetadata::register();
                Tokens::register();
            }
        });
    }

    #[test]
    fn test_tokens_dedup_and_serde() {
        use alloc::vec::Vec;

        #[derive(serde::Deserialize)]
        struct LegacyTokens {
            tokens_vec: Vec<Vec<u8>>,
            tokens_set: hashbrown::HashSet<Vec<u8>>,
        }

        let mut tokens = Tokens::new();
        assert!(!tokens.add_token(&[]));
        assert!(tokens.add_token(b"IHDR"));
        assert!(!tokens.add_token(b"IHDR"));
        assert!(tokens.add_token(&[0, 0xff, b'\n']));
        tokens.add_tokens([&b""[..], b"IEND", b"IHDR"]);
        let expected: [&[u8]; 3] = [b"IHDR", &[0, 0xff, b'\n'], b"IEND"];
        assert_eq!(tokens.tokens(), expected);

        let mut sum = Tokens::from([b"A".to_vec()]) + Tokens::from([b"B", b"A"]);
        sum += &[b"C".to_vec(), b"".to_vec()][..];
        assert_eq!(sum.tokens(), [b"A", b"B", b"C"]);

        // Postcard round-trip + legacy `(tokens_vec, tokens_set)` wire compatibility.
        let pc = postcard::to_allocvec(&tokens).unwrap();
        assert_eq!(
            pc,
            postcard::to_allocvec(&(tokens.tokens(), tokens.tokens())).unwrap()
        );
        let mut back: Tokens = postcard::from_bytes(&pc).unwrap();
        assert_eq!(back.tokens(), expected);
        assert!(!back.add_token(b"IEND"));
        assert!(back.add_token(b"PLTE"));

        // main: (Tokens { tokens_vec: [A, B], tokens_set: {B, A} }, 42_u8).
        let legacy = [2, 1, b'A', 1, b'B', 2, 1, b'B', 1, b'A', 42];
        let ((mut tok, marker), rest) = postcard::take_from_bytes::<(Tokens, u8)>(&legacy).unwrap();
        assert_eq!((rest, marker), (b"".as_slice(), 42));
        assert_eq!(tok.tokens(), [b"A", b"B"]);
        assert!(!tok.add_token(b"B"));
        assert!(postcard::from_bytes::<Tokens>(&legacy[..5]).is_err());
        assert!(postcard::from_bytes::<Tokens>(&legacy[..9]).is_err());

        // Desynced legacy `tokens_set` is ignored and rebuilt; output decodes as `LegacyTokens`.
        let desynced = [2, 1, b'A', 1, b'B', 0, 99];
        let ((mut rebuilt, marker), rest) =
            postcard::take_from_bytes::<(Tokens, u8)>(&desynced).unwrap();
        assert_eq!((rest, marker), (b"".as_slice(), 99));
        assert!(!rebuilt.add_token(b"A") && !rebuilt.add_token(b"B"));

        let bytes = postcard::to_allocvec(&(tok, 42_u8)).unwrap();
        let ((old, marker), rest) =
            postcard::take_from_bytes::<(LegacyTokens, u8)>(&bytes).unwrap();
        assert_eq!((rest, marker), (b"".as_slice(), 42));
        assert_eq!(old.tokens_vec, [b"A", b"B"]);
        assert_eq!(old.tokens_set, old.tokens_vec.into_iter().collect());

        // Human-readable JSON omits `tokens_set`, ignores legacy `tokens_set`, drops dups/empties.
        let json = serde_json::to_string(&rebuilt).unwrap();
        assert!(!json.contains("tokens_set"));
        assert_eq!(
            serde_json::from_str::<Tokens>(&json).unwrap().tokens(),
            [b"A", b"B"]
        );
        let old_json = r#"{"tokens_vec":[[65],[],[65],[66]],"tokens_set":[[65],[66]]}"#;
        assert_eq!(
            serde_json::from_str::<Tokens>(old_json).unwrap().tokens(),
            [b"A", b"B"]
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_read_tokens() {
        if Path::new("test.tkns").exists() {
            fs::remove_file("test.tkns").unwrap();
        }
        let data = r#"
# comment
token1@123="AAA"
token1="A\x41A"
"A\AA"
token2="B"
token3="café"
token4="🚀"
token5="€"
        "#;
        fs::write("test.tkns", data).expect("Unable to write test.tkns");
        let tokens = Tokens::from_file("test.tkns").unwrap();
        log::info!("Token file entries: {:?}", tokens.tokens());
        assert_eq!(tokens.tokens().len(), 5);
        assert!(tokens.tokens().contains(&"café".as_bytes().to_vec()));
        assert!(tokens.tokens().contains(&"🚀".as_bytes().to_vec()));
        assert!(tokens.tokens().contains(&"€".as_bytes().to_vec()));
        fs::remove_file("test.tkns").unwrap();
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_token_mutations() {
        let rq = AflppRedQueen::with_cmplog_options(true, true);
        let pattern = 0;
        let repl = 0;
        let another_pattern = 0;
        let changed_val = 0;
        let attr = 0;
        let another_buf = &[0, 0, 0, 0];
        let buf = &[0, 0, 0, 0];
        let buf_idx = 0;
        let taint_len = 0;
        let input_len = 0;
        let hshape = 0;
        let mut vec = alloc::vec::Vec::new();

        let res = rq.cmp_extend_encoding(
            pattern,
            repl,
            another_pattern,
            changed_val,
            attr,
            another_buf,
            buf,
            buf_idx,
            taint_len,
            input_len,
            hshape,
            &mut vec,
        );
        assert!(res.is_ok());
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_utf8_token_mutations() {
        use libafl_bolts::rands::StdRand;

        use crate::{
            HasMetadata,
            corpus::InMemoryCorpus,
            feedbacks::ConstFeedback,
            inputs::BytesInput,
            mutators::{Mutator, TokenInsert},
            state::StdState,
        };

        let mut state = StdState::new(
            StdRand::with_seed(1234),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::new(),
            &mut ConstFeedback::new(false),
            &mut ConstFeedback::new(false),
        )
        .unwrap();

        let mut tokens = Tokens::new();
        assert!(tokens.add_token("café".as_bytes()));
        assert!(!tokens.add_token("café".as_bytes()));
        assert!(tokens.add_token("🚀".as_bytes()));
        assert_eq!(tokens.tokens().len(), 2);
        state.add_metadata(tokens);

        let mut mutator = TokenInsert::new();
        let mut input = BytesInput::new(b"hello world".to_vec());
        let res = mutator.mutate(&mut state, &mut input).unwrap();
        assert_eq!(res, crate::mutators::MutationResult::Mutated);

        let bytes = input.as_ref();
        let contains_cafe = bytes.windows(5).any(|w| w == "café".as_bytes());
        let contains_rocket = bytes.windows(4).any(|w| w == "🚀".as_bytes());
        assert!(contains_cafe || contains_rocket);
    }

    fn test_state(
        seed: u64,
    ) -> crate::state::StdState<
        crate::corpus::InMemoryCorpus<crate::inputs::BytesInput>,
        crate::inputs::BytesInput,
        libafl_bolts::rands::StdRand,
        crate::corpus::InMemoryCorpus<crate::inputs::BytesInput>,
    > {
        crate::state::StdState::new(
            libafl_bolts::rands::StdRand::with_seed(seed),
            crate::corpus::InMemoryCorpus::new(),
            crate::corpus::InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap()
    }

    #[test]
    fn test_redqueen_multi_mutate() {
        use crate::{
            HasMetadata,
            corpus::{Corpus, HasCurrentCorpusId, Testcase},
            inputs::BytesInput,
            mutators::MultiMutator,
            observers::cmp::{AflppCmpLogHeader, AflppCmpValuesMetadata, CmpValues, CmplogBytes},
            stages::TaintMetadata,
            state::HasCorpus,
        };

        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        register_test_metadata();

        let mk_bytes = CmplogBytes::from_slice;
        let hdr = |shape: u16| AflppCmpLogHeader::new_with_raw_value(1 | ((shape - 1) << 6));
        let add = |m: &mut AflppCmpValuesMetadata, shape: u16, orig: CmpValues, new: CmpValues| {
            let id = m.orig_len();
            m.insert_orig_values(id, hdr(shape), &[orig]);
            m.insert_new_values(id, &[new]);
        };

        let mut state = test_state(0x1234);
        let orig = b"ABCDBCEFcdefDDDD\x81\x82\x83\x84\x96\x97\x98\x99".to_vec();
        let mut tainted = orig.clone();
        tainted[0..4].copy_from_slice(b"WXYZ"); // U32
        tainted[4..6].copy_from_slice(b"YZ"); // U16 swapped
        tainted[8..12].copy_from_slice(b"zuvw"); // Bytes
        tainted[12] = b'Z'; // U8 (skipped)
        let input = BytesInput::new(orig.clone());
        let cid = state
            .corpus_mut()
            .add(Testcase::new(input.clone()))
            .unwrap();
        state.set_corpus_id(cid).unwrap();

        let u16_target = 0xCAFEu16;
        let (tok_one, tok_empty, tok_two, tok_1repl) = (
            b"\x85\x86\x87\x88",
            b"\x81\x82\x83\x84",
            b"\x89\x8a\x8b\x8c",
            b"\x96\x97\x98\x99",
        );
        let mut cmp_meta = AflppCmpValuesMetadata::new();
        // U32 BE, U16 LE swapped, Bytes, U8 (skipped), unchanged U32 ASCII token, taint-boundary U32.
        add(
            &mut cmp_meta,
            4,
            CmpValues::U32((
                u32::from_be_bytes(*b"ABCD"),
                u32::from_be_bytes(*b"MAGC"),
                false,
            )),
            CmpValues::U32((
                u32::from_be_bytes(*b"WXYZ"),
                u32::from_be_bytes(*b"MAGC"),
                false,
            )),
        );
        add(
            &mut cmp_meta,
            2,
            CmpValues::U16((u16::from_le_bytes(*b"BC"), u16_target, false)),
            CmpValues::U16((u16::from_le_bytes(*b"YZ"), u16_target, false)),
        );
        add(
            &mut cmp_meta,
            4,
            CmpValues::Bytes((mk_bytes(b"cdef"), mk_bytes(b"KLMN"))),
            CmpValues::Bytes((mk_bytes(b"zuvw"), mk_bytes(b"KLMN"))),
        );
        add(
            &mut cmp_meta,
            1,
            CmpValues::U8((b'D', b'Q', false)),
            CmpValues::U8((b'Z', b'Q', false)),
        );
        let const_tok = u32::from_ne_bytes(*b"TEST");
        add(
            &mut cmp_meta,
            4,
            CmpValues::U32((const_tok, 0x1122_3344, false)),
            CmpValues::U32((const_tok, 0x1122_3344, false)),
        );
        add(
            &mut cmp_meta,
            4,
            CmpValues::U32((
                u32::from_be_bytes(*b"BCEF"),
                u32::from_be_bytes(*b"NOPE"),
                false,
            )),
            CmpValues::U32((
                u32::from_be_bytes(*b"YZEF"),
                u32::from_be_bytes(*b"NOPE"),
                false,
            )),
        );
        // Bytes autotoken suppression: 1-byte prefix / empty repl / 1-byte repl do NOT suppress;
        // >= 2-byte emitted match DOES suppress.
        for (o0, n0, v1) in [
            (
                b"c\x90\x91\x92".as_slice(),
                b"z\x93\x94\x95".as_slice(),
                tok_one.as_slice(),
            ),
            (tok_empty, tok_empty, b""),
            (b"cd\x90\x91", b"zu\x93\x94", tok_two),
            (tok_1repl, tok_1repl, b"\x9a"),
        ] {
            add(
                &mut cmp_meta,
                4,
                CmpValues::Bytes((mk_bytes(o0), mk_bytes(v1))),
                CmpValues::Bytes((mk_bytes(n0), mk_bytes(v1))),
            );
        }

        // U128 row skipped cleanly; >32B routine operand adds forward & reversed autotokens.
        let id = cmp_meta.orig_len();
        cmp_meta.push_orig_u128(id, hdr(16), [(1u128, 2u128)].into_iter());
        cmp_meta.push_new_u128(id, [(3u128, 2u128)].into_iter());
        let long_tok = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
        cmp_meta.push_orig_bytes(
            id + 1,
            hdr(32),
            [(b"diff_orig".as_slice(), long_tok.as_slice())].into_iter(),
        );
        cmp_meta.push_new_bytes(
            id + 1,
            [(b"diff_new!".as_slice(), long_tok.as_slice())].into_iter(),
        );

        state.add_metadata(cmp_meta);
        state.add_metadata(TaintMetadata::new(tainted, vec![0..6, 8..orig.len()]));

        let mut rq = AflppRedQueen::with_cmplog_options(true, true);
        let outputs = rq.multi_mutate(&mut state, &input, None).unwrap();

        assert!(outputs.iter().any(|o| &o.as_ref()[0..4] == b"MAGC"));
        assert!(!outputs.iter().any(|o| &o.as_ref()[0..4] == b"CGAM"));
        assert!(
            outputs
                .iter()
                .any(|o| o.as_ref()[4..6] == u16_target.to_le_bytes())
        );
        assert!(
            !outputs
                .iter()
                .any(|o| o.as_ref()[4..6] == u16_target.to_be_bytes())
        );
        assert!(outputs.iter().any(|o| &o.as_ref()[8..12] == b"KLMN"));
        assert!(!outputs.iter().any(|o| o.as_ref().contains(&b'Q')));
        assert!(!outputs.iter().any(|o| &o.as_ref()[4..8] == b"NOPE"));
        assert!(outputs.iter().any(|o| &o.as_ref()[8..10] == b"\x85d"));
        assert!(outputs.iter().any(|o| &o.as_ref()[8..10] == b"\x89\x8a"));
        assert!(
            outputs
                .iter()
                .any(|o| &o.as_ref()[20..24] == b"\x9a\x97\x98\x99")
        );

        let tokens = state.metadata_map().get::<Tokens>().unwrap().tokens();
        let mut long_rev = long_tok.to_vec();
        long_rev.reverse();
        for present in [
            b"TEST".as_slice(),
            b"NOPE",
            tok_one,
            tok_empty,
            tok_1repl,
            long_tok.as_slice(),
            long_rev.as_slice(),
        ] {
            assert!(tokens.contains(&present.to_vec()), "missing {present:?}");
        }
        for absent in [b"MAGC".as_slice(), b"CGAM", tok_two, b"\x8c\x8b\x8a\x89"] {
            assert!(!tokens.contains(&absent.to_vec()), "unexpected {absent:?}");
        }

        // `taint_len_at` treats `Range::end` as exclusive.
        let mut idx = 0;
        assert_eq!(
            AflppRedQueen::taint_len_at(&[0..6, 8..20], &mut idx, 6, 20),
            14
        );
        let mut idx = 0;
        assert_eq!(
            AflppRedQueen::taint_len_at(&[0..6, 6..10], &mut idx, 6, 20),
            4
        );

        // `max_count` = 0 skips autotokens; truncated matches (U32 palindromic & Bytes) keep
        // autotokens while an exact-fit Bytes match suppresses them.
        let mut state = test_state(0);
        let a8 = BytesInput::new(b"AAAAAAAA".to_vec());
        let cid = state.corpus_mut().add(Testcase::new(a8.clone())).unwrap();
        state.set_corpus_id(cid).unwrap();
        #[expect(clippy::single_range_in_vec_init)]
        let full = vec![0..8];
        state.add_metadata(TaintMetadata::new(b"ZZZZZZZZ".to_vec(), full));
        let mut rq = AflppRedQueen::new();

        let mut run_budget =
            |orig_v: CmpValues, new_v: CmpValues, max_count: Option<usize>, tok: &[u8]| {
                let mut m = AflppCmpValuesMetadata::new();
                add(&mut m, 4, orig_v, new_v);
                state.add_metadata(m);
                let n = rq.multi_mutate(&mut state, &a8, max_count).unwrap().len();
                let toks = state.metadata_map().get::<Tokens>().unwrap();
                (n, toks.tokens().contains(&tok.to_vec()), toks.is_empty())
            };

        let nope = u32::from_ne_bytes(*b"NOPE");
        assert_eq!(
            run_budget(
                CmpValues::U32((0x1111_1111, nope, false)),
                CmpValues::U32((0x2222_2222, nope, false)),
                Some(0),
                b"NOPE",
            ),
            (0, false, true)
        );
        assert_eq!(
            run_budget(
                CmpValues::U32((0x1111_1111, nope, false)),
                CmpValues::U32((0x2222_2222, nope, false)),
                None,
                b"NOPE",
            ),
            (0, true, false)
        );
        assert_eq!(
            run_budget(
                CmpValues::U32((
                    u32::from_be_bytes(*b"AAAA"),
                    u32::from_be_bytes(*b"KEEP"),
                    false
                )),
                CmpValues::U32((
                    u32::from_be_bytes(*b"ZZZZ"),
                    u32::from_be_bytes(*b"KEEP"),
                    false
                )),
                Some(1),
                b"KEEP",
            ),
            (1, true, false)
        );

        let (trunc_tok, fit_tok) = (b"\x8d\x8e\x8f\x90", b"\x91\x92\x93\x94");
        assert_eq!(
            run_budget(
                CmpValues::Bytes((mk_bytes(b"AAAA"), mk_bytes(trunc_tok))),
                CmpValues::Bytes((mk_bytes(b"ZZZZ"), mk_bytes(trunc_tok))),
                Some(2),
                trunc_tok,
            ),
            (2, true, false)
        );
        assert_eq!(
            run_budget(
                CmpValues::Bytes((mk_bytes(b"AAAA"), mk_bytes(fit_tok))),
                CmpValues::Bytes((mk_bytes(b"ZZZZ"), mk_bytes(fit_tok))),
                Some(4),
                fit_tok,
            ),
            (4, false, false)
        );

        // `swapa` swaps only GREATER (2) and LESSER (4), leaving other bits untouched.
        let expected_swapa: [u8; 16] = [0, 1, 4, 5, 2, 3, 6, 7, 8, 9, 12, 13, 10, 11, 14, 15];
        for (attr, &expected) in expected_swapa.iter().enumerate() {
            assert_eq!(AflppRedQueen::swapa(attr as u8), expected);
        }
        let dir_mask = super::CMP_ATTRIBUTE_IS_GREATER | super::CMP_ATTRIBUTE_IS_LESSER;
        for x in 0..=u8::MAX {
            assert_eq!(AflppRedQueen::swapa(AflppRedQueen::swapa(x)), x);
            assert_eq!(AflppRedQueen::swapa(x) & !dir_mask, x & !dir_mask);
        }

        // `try_add_int_autotokens` clamps zero and oversized `hshape` safely.
        let mut clamped = Tokens::new();
        AflppRedQueen::try_add_int_autotokens(&mut clamped, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 0);
        assert!(clamped.is_empty());
        AflppRedQueen::try_add_int_autotokens(&mut clamped, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 8);
        assert!(clamped.tokens().contains(&b"ABCD".to_vec()));
        assert!(clamped.tokens().contains(&b"WXYZ".to_vec()));
    }

    #[test]
    fn test_i2s_replace_bytes_empty_unequal_and_shared_prefix() {
        use super::i2s_replace_bytes;
        use crate::{inputs::BytesInput, mutators::MutationResult};

        let cases = [
            // Empty or equal operands -> skipped.
            (
                b"abcdef".as_slice(),
                64,
                0,
                b"abc".as_slice(),
                b"".as_slice(),
                MutationResult::Skipped,
                b"abcdef".as_slice(),
            ),
            (
                b"abcdef",
                64,
                0,
                b"",
                b"abc",
                MutationResult::Skipped,
                b"abcdef",
            ),
            (
                b"abcdef",
                64,
                0,
                b"",
                b"",
                MutationResult::Skipped,
                b"abcdef",
            ),
            (
                b"abcdef",
                64,
                0,
                b"abc",
                b"abc",
                MutationResult::Skipped,
                b"abcdef",
            ),
            // Full shrink (v0 match) & partial overwrite at non-zero offset (v1 match).
            (
                b"abcdef",
                64,
                0,
                b"abcd",
                b"XY",
                MutationResult::Mutated,
                b"XYef",
            ),
            (
                b"XYcdef",
                64,
                2,
                b"PQ",
                b"defg",
                MutationResult::Mutated,
                b"XYcPQf",
            ),
            // Shared prefix in v1: skips earlier 'H' no-op and picks full v1 match.
            (
                b"Hi HTTP/1.0!",
                64,
                0,
                b"HTTP/1.1",
                b"HTTP/1.0",
                MutationResult::Mutated,
                b"Hi HTTP/1.1!",
            ),
            // C-string grow without stray NUL, and `max_size` cap skipping identical in-place prefix.
            (
                b"GET foo HTTP",
                64,
                0,
                b"foo\0",
                b"foobarbaz\0",
                MutationResult::Mutated,
                b"GET foobarbaz HTTP",
            ),
            (
                b"GET foo HTTP",
                12,
                0,
                b"foo\0",
                b"foobarbaz\0",
                MutationResult::Skipped,
                b"GET foo HTTP",
            ),
            // No-op longer partial prefix falls back to full-operand splice in both operand orders.
            (
                b"GET /index",
                64,
                0,
                b"GET ",
                b"GET /admin",
                MutationResult::Mutated,
                b"GET /admin/index",
            ),
            (
                b"GET /index",
                64,
                0,
                b"GET /admin",
                b"GET ",
                MutationResult::Mutated,
                b"GET /admin/index",
            ),
        ];
        for (init, cap, off, v0, v1, res, expected) in cases {
            let mut buf = BytesInput::new(init.to_vec());
            assert_eq!(i2s_replace_bytes(&mut buf, cap, off, v0, v1), res);
            assert_eq!(buf.as_ref(), expected);
        }
    }

    #[test]
    fn test_i2s_integer_and_binonly() {
        use super::{
            I2SRandReplace, I2SRandReplaceBinonly, i2s_binonly_replace, i2s_replace_fixed,
        };
        use crate::{
            HasMetadata,
            inputs::BytesInput,
            mutators::{MutationResult, Mutator},
            observers::cmp::{CmpValues, CmpValuesMetadata},
        };

        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        register_test_metadata();

        // Direct `i2s_replace_fixed` and both mutators skip equal integer operands.
        let mut raw = [0x11, 0x22, 0x33, 0x44];
        assert_eq!(
            i2s_replace_fixed(&mut raw, 0, [0x11, 0x22], [0x11, 0x22], false),
            MutationResult::Skipped
        );

        let mut state = test_state(7);
        let (mut i2s, mut binonly) = (I2SRandReplace::new(), I2SRandReplaceBinonly::new());
        for cmp in [
            CmpValues::U8((0x41, 0x41, false)),
            CmpValues::U8((0x41, 0x41, true)),
            CmpValues::U16((0x4141, 0x4141, false)),
            CmpValues::U32((0x4141_4141, 0x4141_4141, false)),
            CmpValues::U64((0x4141_4141_4141_4141, 0x4141_4141_4141_4141, false)),
            CmpValues::U128((
                0x4141_4141_4141_4141_4141_4141_4141_4141,
                0x4141_4141_4141_4141_4141_4141_4141_4141,
                false,
            )),
        ] {
            let mut meta = CmpValuesMetadata::new();
            meta.push(cmp);
            state.add_metadata(meta);
            let mut input = BytesInput::new(vec![0x41u8; 16]);
            assert_eq!(
                i2s.mutate(&mut state, &mut input).unwrap(),
                MutationResult::Skipped
            );
            assert_eq!(
                binonly.mutate(&mut state, &mut input).unwrap(),
                MutationResult::Skipped
            );
            assert_eq!(input.as_ref(), &[0x41u8; 16]);
        }

        // Both mutators mutate matching `CmpValuesRef::U128`.
        let u128_v0: u128 = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
        let u128_v1: u128 = 0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20;
        let mut meta = CmpValuesMetadata::new();
        meta.push_u128(u128_v0, u128_v1, false);
        state.add_metadata(meta);
        assert!((0..64).any(|_| {
            let mut input = BytesInput::new(u128_v0.to_ne_bytes().repeat(3));
            i2s.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated
                && input
                    .as_ref()
                    .windows(16)
                    .any(|w| w == u128_v1.to_ne_bytes())
        }));

        let mut meta = CmpValuesMetadata::new();
        meta.push_u128(0xab, 0xcd, false);
        state.add_metadata(meta);
        assert!((0..64).any(|_| {
            let mut input = BytesInput::new(0xabu128.to_ne_bytes().repeat(3));
            binonly.mutate(&mut state, &mut input).unwrap() == MutationResult::Mutated
                && input.as_ref().contains(&0xcd)
        }));

        // `i2s_binonly_replace`: skip when `w == repl[..CMP]` or no zero tail; mutate swapped v0.
        let (v0, v1) = ([0x02, 0x00, 0x00, 0x00], [0x02, 0x00, 0x01, 0x00]);
        let mut buf = [0x02, 0x00, 0x99, 0x88];
        assert_eq!(
            i2s_binonly_replace::<4, 2>(&mut buf, 0, v0, v1),
            MutationResult::Skipped
        );
        assert_eq!(buf, [0x02, 0x00, 0x99, 0x88]);

        let v0 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let v1 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02];
        let mut buf = [0x11, 0x22, 0xaa, 0xbb];
        assert_eq!(
            i2s_binonly_replace::<8, 2>(&mut buf, 0, v0, v1),
            MutationResult::Skipped
        );
        assert_eq!(buf, [0x11, 0x22, 0xaa, 0xbb]);

        let v0 = [0, 0, 0, 0, 0, 0, 0x22, 0x11];
        let v1 = [0, 0, 0, 0, 0, 0, 0x44, 0x33];
        let mut buf = [0x00, 0x11, 0x22, 0x00];
        assert_eq!(
            i2s_binonly_replace::<8, 2>(&mut buf, 0, v0, v1),
            MutationResult::Mutated
        );
        assert_eq!(buf, [0x00, 0x33, 0x44, 0x00]);
    }

    #[test]
    fn test_rtn_extend_encoding_bounds_and_budget() {
        use alloc::vec::Vec;

        use super::RtnExtendOutcome;

        let rq = AflppRedQueen::new();
        let mut out = Vec::new();

        // Empty/OOB `buf`, `buf_idx >= buf.len()`, `buf_idx > input_len`, and short `o_buf`.
        for (pat, repl, o_pat, o_buf, buf, idx, in_len) in [
            (
                b"".as_slice(),
                b"XXXX".as_slice(),
                b"abcd".as_slice(),
                b"abcd".as_slice(),
                b"".as_slice(),
                0,
                4,
            ),
            (b"", b"XXXX", b"abcd", b"abcd", b"ab", 2, 4),
            (b"b", b"XXXX", b"b", b"ab", b"ab", 1, 0),
            (b"abcd", b"WXYZ", b"efgh", b"", b"abcd", 0, 4),
            (b"abcd", b"WXYZ", b"efgh", b"e", b"abcd", 2, 4),
        ] {
            assert!(!rq.rtn_extend_encoding(
                pat, repl, o_pat, b"", o_buf, buf, idx, 4, in_len, 4, &mut out
            ));
        }
        assert_eq!(out, [] as [Vec<u8>; 0]);

        // `buf` shorter than `input_len` and `o_buf` truncated mid-match bound emission safely.
        assert!(rq.rtn_extend_encoding(
            b"", b"XXXX", b"abcd", b"", b"xabcd", b"ab", 1, 4, 5, 4, &mut out
        ));
        assert_eq!(out, vec![b"aX".to_vec()]);
        out.clear();
        assert!(rq.rtn_extend_encoding(
            b"abcd", b"WXYZ", b"efgh", b"", b"ef", b"abcd", 0, 4, 4, 4, &mut out
        ));
        assert_eq!(out, vec![b"Wbcd".to_vec(), b"WXcd".to_vec()]);

        // `max_emit` caps emitted clones while accurately reporting truncation.
        for (max_emit, emitted_len, truncated) in [
            (Some(0), 0, true),
            (Some(1), 1, true),
            (Some(2), 2, true),
            (Some(4), 4, false),
            (None, 4, false),
        ] {
            out.clear();
            let res = AflppRedQueen::rtn_extend_encoding_len(
                b"abcd", b"WXYZ", b"efgh", b"efgh", b"abcd", 0, 4, 4, 4, max_emit, None, &mut out,
            );
            assert_eq!(
                res,
                RtnExtendOutcome {
                    matched_len: 4,
                    emitted_len,
                    truncated
                }
            );
            assert_eq!(out.len(), emitted_len);
        }

        // Shared prefix skips no-ops; unequal C-string resizes without NUL; longer colorized operand.
        out.clear();
        let res = AflppRedQueen::rtn_extend_encoding_len(
            b"HTTP/1.0",
            b"HTTP/1.1",
            b"HTTP/1.x",
            b"HTTP/1.x",
            b"HTTP/1.0",
            0,
            8,
            8,
            8,
            None,
            Some(64),
            &mut out,
        );
        assert_eq!(out, vec![b"HTTP/1.1".to_vec()]);
        assert_eq!(
            res,
            RtnExtendOutcome {
                matched_len: 8,
                emitted_len: 8,
                truncated: false
            }
        );

        out.clear();
        let res = AflppRedQueen::rtn_extend_encoding_len(
            b"foo\0",
            b"foobarbaz\0",
            b"xyz\0",
            b"GET xyz HTTP",
            b"GET foo HTTP",
            4,
            8,
            12,
            10,
            None,
            Some(64),
            &mut out,
        );
        assert_eq!(out, vec![b"GET foobarbaz HTTP".to_vec()]);
        assert_eq!(
            res,
            RtnExtendOutcome {
                matched_len: 3,
                emitted_len: 9,
                truncated: false
            }
        );

        out.clear();
        AflppRedQueen::rtn_extend_encoding_len(
            b"foo",
            b"/admin",
            b"BAR9tail",
            b"path=BAR9tail",
            b"path=foo tail",
            5,
            8,
            13,
            8,
            None,
            Some(64),
            &mut out,
        );
        assert!(out.contains(&b"path=/admin tail".to_vec()));

        // `try_add_autotokens` respects `shape` so NUL-trimmed C-strings do not retain trailing NUL.
        let mut tokens = Tokens::new();
        AflppRedQueen::try_add_autotokens(&mut tokens, b"magic\0", 5);
        assert!(tokens.tokens().contains(&b"magic".to_vec()));
        assert!(tokens.tokens().contains(&b"cigam".to_vec()));
        assert!(!tokens.tokens().contains(&b"magic\0".to_vec()));
    }
}
