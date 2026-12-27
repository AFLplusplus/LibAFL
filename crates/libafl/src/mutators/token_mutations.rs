//! Tokens are what AFL calls extras or dictionaries.
//! They may be inserted as part of mutations during fuzzing.
use alloc::{borrow::Cow, vec::Vec};
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use core::slice::from_raw_parts;
use core::{
    fmt::{self, Debug},
    hash::BuildHasher,
    marker::PhantomData,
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
use libafl_bolts::rands::Rand;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{SeqAccess, Visitor},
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

/// Deserializes and discards a sequence of `T` without allocating (used to skip legacy `tokens_set`).
struct SkipSeq<T>(PhantomData<T>);

impl<T> Default for SkipSeq<T> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for SkipSeq<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = SkipSeq<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<T>()?.is_some() {}
                Ok(SkipSeq::default())
            }
        }
        deserializer.deserialize_seq(V(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(rename = "Tokens")]
struct TokensDe {
    tokens_vec: Vec<Vec<u8>>,
    // Omitted in newer human-readable snapshots; still parsed in full (without allocating) by
    // positional binary formats like postcard so following fields remain aligned.
    #[serde(default)]
    tokens_set: SkipSeq<SkipSeq<u8>>,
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
            tokens_set: SkipSeq(_),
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
    prefer_splice: bool,
) -> bool
where
    I: ResizableMutator<u8> + HasMutatorBytes,
{
    let (eff_matched, eff_repl) = strip_unmatched_cstr_nul(matched, repl, matched_len);
    if eff_repl.is_empty() {
        return false;
    }
    if matched_len == eff_matched.len() && eff_repl.len() != eff_matched.len() {
        let (k_len, v_len) = (eff_matched.len(), eff_repl.len());
        let buf_len = input.mutator_bytes().len();
        let can_splice = (buf_len - k_len).saturating_add(v_len) <= max_size;
        if prefer_splice && can_splice {
            input.splice(pos..pos + k_len, eff_repl.iter().copied());
            return true;
        }
        // In-place overwrite preserves offsets in fixed-width binary/struct fields.
        let bytes = input.mutator_bytes_mut();
        if v_len < k_len {
            if bytes[pos..pos + v_len] != *eff_repl
                || bytes[pos + v_len..pos + k_len].iter().any(|&b| b != 0)
            {
                bytes[pos..pos + v_len].copy_from_slice(eff_repl);
                bytes[pos + v_len..pos + k_len].fill(0);
                return true;
            }
        } else if pos + v_len <= buf_len && bytes[pos..pos + v_len] != *eff_repl {
            bytes[pos..pos + v_len].copy_from_slice(eff_repl);
            return true;
        }
        if !prefer_splice && can_splice {
            input.splice(pos..pos + k_len, eff_repl.iter().copied());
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
    prefer_splice: bool,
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
        let mutated = try_apply_i2s_bytes(
            input,
            max_size,
            next_pos,
            first.0,
            first.1,
            first.2,
            prefer_splice,
        ) || (second.2 > 0
            && try_apply_i2s_bytes(
                input,
                max_size,
                next_pos,
                second.0,
                second.1,
                second.2,
                prefer_splice,
            ));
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
        let prefer_splice = (state.rand_mut().next() & 1) == 0;
        let max_size = state.max_size();

        let meta = state.metadata_map().get::<CmpValuesMetadata>().unwrap();
        log::trace!("meta: {meta:x?}");
        let cmp_values = meta.get(idx).unwrap();

        macro_rules! fixed {
            ($v1:expr, $v2:expr, $c:expr) => {
                i2s_replace_fixed(
                    input.mutator_bytes_mut(),
                    off,
                    $v1.to_ne_bytes(),
                    $v2.to_ne_bytes(),
                    $c,
                )
            };
        }
        let result = match cmp_values {
            CmpValuesRef::U8((v1, v2, c)) => fixed!(v1, v2, c),
            CmpValuesRef::U16((v1, v2, c)) => fixed!(v1, v2, c),
            CmpValuesRef::U32((v1, v2, c)) => fixed!(v1, v2, c),
            CmpValuesRef::U64((v1, v2, c)) => fixed!(v1, v2, c),
            CmpValuesRef::U128((v1, v2, c)) => fixed!(v1, v2, c),
            CmpValuesRef::Bytes((v0, v1)) => {
                i2s_replace_bytes(input, max_size, off, v0, v1, prefer_splice)
            }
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
        let prefer_splice = (state.rand_mut().next() & 1) == 0;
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
            CmpValuesRef::Bytes((v0, v1)) => {
                i2s_replace_bytes(input, max_size, off, v0, v1, prefer_splice)
            }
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
                        buf[buf_idx..buf_idx + 2].try_into().unwrap(),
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

        let mut take_budget = |truncated: &mut bool| match remaining.as_mut() {
            Some(0) => {
                *truncated = true;
                false
            }
            Some(rem) => {
                *rem -= 1;
                true
            }
            None => true,
        };

        let full_emit_len = copy_len.min(repl.len()).min(buf_rem);
        for l in 1..=full_emit_len {
            if buf[buf_idx..buf_idx + l] == repl[..l] {
                continue;
            }
            if !take_budget(&mut truncated) {
                break;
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
                if new_len <= max_sz && take_budget(&mut truncated) {
                    let mut resized = Vec::with_capacity(new_len);
                    resized.extend_from_slice(&buf[..buf_idx]);
                    resized.extend_from_slice(eff_repl);
                    resized.extend_from_slice(&buf[buf_idx + pat_matched..]);
                    vec.push(resized);
                    emitted_len = emitted_len.max(eff_repl.len());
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
            let mut try_dir = |pat, repl, n_pat, n_repl, attr| {
                self.cmp_extend_encoding(
                    pat,
                    repl,
                    n_pat,
                    n_repl,
                    attr,
                    ctx.new_bytes,
                    ctx.orig_bytes,
                    cmp_buf_idx,
                    taint_len,
                    ctx.orig_bytes.len(),
                    cmp.hshape,
                    ret,
                )
            };
            let mut offset_found = false;
            if check_v0 {
                offset_found |= try_dir(
                    cmp.orig_v0,
                    cmp.orig_v1,
                    cmp.new_v0,
                    cmp.new_v1,
                    cmp.attribute,
                )?;
                offset_found |= try_dir(
                    cmp.orig_v0_sw,
                    cmp.orig_v1_sw,
                    cmp.new_v0_sw,
                    cmp.new_v1_sw,
                    cmp.attribute,
                )?;
            }
            if check_v1 {
                offset_found |= try_dir(
                    cmp.orig_v1,
                    cmp.orig_v0,
                    cmp.new_v1,
                    cmp.new_v0,
                    swapped_attr,
                )?;
                offset_found |= try_dir(
                    cmp.orig_v1_sw,
                    cmp.orig_v0_sw,
                    cmp.new_v1_sw,
                    cmp.new_v0_sw,
                    swapped_attr,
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

            macro_rules! scan_int_row {
                ($orig_s:expr, $new_s:expr, $autotokens:expr) => {{
                    let logged = core::cmp::min($orig_s.len(), $new_s.len());
                    for i in 0..logged {
                        if max_count.is_some_and(|m| ret.len() >= m) {
                            break 'headers;
                        }
                        if $new_s[..i].contains(&$new_s[i]) {
                            continue;
                        }
                        let (orig, new) = ($orig_s[i], $new_s[i]);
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
                        let found = self.scan_int_cmp(&scan_ctx, &pair, &mut ret)?;
                        if $autotokens && !found {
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
                }};
            }

            match (orig_row, new_row) {
                (CmpRowRef::U16(o), CmpRowRef::U16(n)) => scan_int_row!(o, n, false),
                (CmpRowRef::U32(o), CmpRowRef::U32(n)) => scan_int_row!(o, n, true),
                (CmpRowRef::U64(o), CmpRowRef::U64(n)) => scan_int_row!(o, n, true),
                (CmpRowRef::Bytes(orig_b), CmpRowRef::Bytes(new_b)) => {
                    let logged = core::cmp::min(orig_b.len(), new_b.len());
                    let is_ascii_or_utf8 = self.text_type.is_ascii_or_utf8();
                    let max_size = Some(state.max_size());
                    for i in 0..logged {
                        if max_count.is_some_and(|m| ret.len() >= m) {
                            break 'headers;
                        }
                        let (n0, n1) = new_b.get(i).unwrap();
                        if (0..i).any(|p| new_b.get(p) == Some((n0, n1))) {
                            continue;
                        }
                        let (o0, o1) = orig_b.get(i).unwrap();
                        let mut rtn_found = false;
                        if o0 != o1 {
                            let mut taint_idx = 0usize;
                            'offsets: for cmp_buf_idx in 0..input_len {
                                let taint_len = Self::taint_len_at(
                                    scan_ctx.taint,
                                    &mut taint_idx,
                                    cmp_buf_idx,
                                    input_len,
                                );
                                for (pat, repl, o_pat) in [(o0, o1, n0), (o1, o0, n1)] {
                                    if max_count.is_some_and(|m| ret.len() >= m) {
                                        break 'offsets;
                                    }
                                    let out = Self::rtn_extend_encoding_len(
                                        pat,
                                        repl,
                                        o_pat,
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
                                    if out.emitted_len >= 2 && !out.truncated {
                                        rtn_found = true;
                                    }
                                }
                            }
                        }

                        for (o, n) in [(o0, n0), (o1, n1)] {
                            if o.is_empty() || o != n {
                                continue;
                            }
                            let mut v_len = o.len();
                            if is_ascii_or_utf8 || check_if_text(o, v_len).size() == v_len {
                                let v = cstr_prefix_len(o);
                                if v > 0 {
                                    v_len = v;
                                }
                            }
                            if !rtn_found || check_if_text(o, v_len).size() == v_len {
                                Self::try_add_autotokens(&mut gathered_tokens, o, v_len);
                            }
                        }
                    }
                }
                (CmpRowRef::U128(_), CmpRowRef::U128(_)) => {}
                (orig_r, new_r) => {
                    log::debug!("Skipping mismatched CmpRowRef variants: {orig_r:?} vs {new_r:?}");
                }
            }
        }

        *state.metadata_or_insert_with(Tokens::new) += gathered_tokens;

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
        if tok.windows(2).any(|w| w == [0, 0] || w == [0xff, 0xff]) {
            return;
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
            tokens.add_token(&rev);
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
    use alloc::vec::Vec;
    use core::ops::Range;
    #[cfg(feature = "std")]
    use std::{fs, path::Path};

    use libafl_bolts::rands::StdRand;

    use super::{
        AflppRedQueen, I2SRandReplace, I2SRandReplaceBinonly, RtnExtendOutcome, Tokens,
        i2s_binonly_replace, i2s_replace_bytes,
    };
    use crate::{
        HasMetadata,
        corpus::{Corpus, HasCurrentCorpusId, InMemoryCorpus, Testcase},
        inputs::BytesInput,
        mutators::{
            MultiMutator,
            MutationResult::{Mutated, Skipped},
            Mutator,
        },
        observers::cmp::{
            AflppCmpLogHeader, AflppCmpValuesMetadata, CmpValues, CmpValuesMetadata, CmplogBytes,
        },
        stages::TaintMetadata,
        state::{HasCorpus, StdState},
    };

    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    fn register_test_metadata() {
        #[cfg(not(feature = "std"))]
        extern crate std;
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| unsafe {
            AflppCmpValuesMetadata::register();
            CmpValuesMetadata::register();
            TaintMetadata::register();
            Tokens::register();
        });
    }

    #[test]
    fn test_tokens_dedup_and_serde() {
        #[derive(serde::Deserialize)]
        struct LegacyTokens {
            tokens_vec: Vec<Vec<u8>>,
            tokens_set: hashbrown::HashSet<Vec<u8>>,
        }

        let mut tokens = Tokens::new();
        assert!(!tokens.add_token(&[]) && tokens.add_token(b"IHDR") && !tokens.add_token(b"IHDR"));
        assert!(tokens.add_token(&[0, 0xff, b'\n']));
        tokens.add_tokens([&b""[..], b"IEND", b"IHDR"]);
        let exp: [&[u8]; 3] = [b"IHDR", &[0, 0xff, b'\n'], b"IEND"];
        assert_eq!(tokens.tokens(), exp);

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
        assert_eq!(back.tokens(), exp);
        assert!(!back.add_token(b"IEND") && back.add_token(b"PLTE"));

        let legacy = [2, 1, b'A', 1, b'B', 2, 1, b'B', 1, b'A', 42];
        let ((mut tok, m), r) = postcard::take_from_bytes::<(Tokens, u8)>(&legacy).unwrap();
        assert_eq!((r, m), (&[][..], 42));
        assert_eq!(tok.tokens(), [b"A", b"B"]);
        assert!(!tok.add_token(b"B"));
        assert!(postcard::from_bytes::<Tokens>(&legacy[..5]).is_err());
        assert!(postcard::from_bytes::<Tokens>(&legacy[..9]).is_err());

        let desync = [2, 1, b'A', 1, b'B', 0, 99];
        let ((mut rebuilt, m), r) = postcard::take_from_bytes::<(Tokens, u8)>(&desync).unwrap();
        assert_eq!((r, m), (&[][..], 99));
        assert!(!rebuilt.add_token(b"A") && !rebuilt.add_token(b"B"));
        let bytes = postcard::to_allocvec(&(tok, 42_u8)).unwrap();
        let ((old, m), r) = postcard::take_from_bytes::<(LegacyTokens, u8)>(&bytes).unwrap();
        assert_eq!((r, m), (&[][..], 42));
        assert_eq!(old.tokens_vec, [b"A", b"B"]);
        assert_eq!(old.tokens_set, old.tokens_vec.into_iter().collect());

        let json = serde_json::to_string(&rebuilt).unwrap();
        assert!(!json.contains("tokens_set"));
        let from_js = |s| serde_json::from_str::<Tokens>(s).unwrap();
        assert_eq!(from_js(&json).tokens(), [b"A", b"B"]);
        let old_js = r#"{"tokens_vec":[[65],[],[65],[66]],"tokens_set":[[65],[66]]}"#;
        assert_eq!(from_js(old_js).tokens(), [b"A", b"B"]);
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
        let mut vec = Vec::new();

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
        assert_eq!(res, Mutated);

        let bytes = input.as_ref();
        let contains_cafe = bytes.windows(5).any(|w| w == "café".as_bytes());
        let contains_rocket = bytes.windows(4).any(|w| w == "🚀".as_bytes());
        assert!(contains_cafe || contains_rocket);
    }

    type TestState =
        StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

    fn test_state(seed: u64) -> TestState {
        let (c1, c2) = (InMemoryCorpus::new(), InMemoryCorpus::new());
        TestState::new(StdRand::with_seed(seed), c1, c2, &mut (), &mut ()).unwrap()
    }

    #[test]
    fn test_redqueen_multi_mutate() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        register_test_metadata();

        let mk_b = CmplogBytes::from_slice;
        let be = |s: &[u8; 4]| u32::from_be_bytes(*s);
        let add = |m: &mut AflppCmpValuesMetadata, sh: u16, o: CmpValues, n: CmpValues| {
            let id = m.headers().len();
            let hdr = AflppCmpLogHeader::new_with_raw_value(1 | ((sh - 1) << 6));
            m.push_pair(id, hdr, &o, &n);
        };
        let add_u32 = |m: &mut AflppCmpValuesMetadata, o, n, t| {
            add(
                m,
                4,
                CmpValues::U32((o, t, false)),
                CmpValues::U32((n, t, false)),
            );
        };
        let add_b = |m: &mut AflppCmpValuesMetadata, o0: &[u8], n0: &[u8], v1: &[u8]| {
            let b = |x| CmpValues::Bytes((mk_b(x), mk_b(v1)));
            add(m, 4, b(o0), b(n0));
        };

        let mut state = test_state(0x1234);
        let orig = b"ABCDBCEFcdefDDDD\x81\x82\x83\x84\x96\x97\x98\x99".to_vec();
        let mut tainted = orig.clone();
        tainted[0..4].copy_from_slice(b"WXYZ");
        tainted[4..6].copy_from_slice(b"YZ");
        tainted[8..12].copy_from_slice(b"zuvw");
        tainted[12] = b'Z';
        let input = BytesInput::new(orig.clone());
        let cid = state
            .corpus_mut()
            .add(Testcase::new(input.clone()))
            .unwrap();
        state.set_corpus_id(cid).unwrap();

        let (u16_t, const_tok) = (0xCAFEu16, u32::from_ne_bytes(*b"TEST"));
        let (t1, te) = (&b"\x85\x86\x87\x88"[..], &b"\x81\x82\x83\x84"[..]);
        let (t2, t1r) = (&b"\x89\x8a\x8b\x8c"[..], &b"\x96\x97\x98\x99"[..]);
        let mut cmp = AflppCmpValuesMetadata::new();
        add_u32(&mut cmp, be(b"ABCD"), be(b"WXYZ"), be(b"MAGC"));
        let (u16o, u16n) = (u16::from_le_bytes(*b"BC"), u16::from_le_bytes(*b"YZ"));
        add(
            &mut cmp,
            2,
            CmpValues::U16((u16o, u16_t, false)),
            CmpValues::U16((u16n, u16_t, false)),
        );
        add_b(&mut cmp, b"cdef", b"zuvw", b"KLMN");
        add(
            &mut cmp,
            1,
            CmpValues::U8((b'D', b'Q', false)),
            CmpValues::U8((b'Z', b'Q', false)),
        );
        add_u32(&mut cmp, const_tok, const_tok, 0x1122_3344);
        add_u32(&mut cmp, be(b"BCEF"), be(b"YZEF"), be(b"NOPE"));
        add_b(&mut cmp, b"c\x90\x91\x92", b"z\x93\x94\x95", t1);
        add_b(&mut cmp, te, te, b"");
        add_b(&mut cmp, b"cd\x90\x91", b"zu\x93\x94", t2);
        add_b(&mut cmp, t1r, t1r, b"\x9a");
        state.add_metadata(cmp);
        state.add_metadata(TaintMetadata::new(tainted, vec![0..6, 8..orig.len()]));

        let mut rq = AflppRedQueen::with_cmplog_options(true, true);
        let out = rq.multi_mutate(&mut state, &input, None).unwrap();
        let has = |r: Range<usize>, v: &[u8]| out.iter().any(|o| &o.as_ref()[r.clone()] == v);
        assert!(has(0..4, b"MAGC") && !has(0..4, b"CGAM"));
        assert!(has(4..6, &u16_t.to_le_bytes()) && !has(4..6, &u16_t.to_be_bytes()));
        assert!(has(8..12, b"KLMN") && !out.iter().any(|o| o.as_ref().contains(&b'Q')));
        assert!(!has(4..8, b"NOPE") && has(8..10, b"\x85d") && has(8..10, b"\x89\x8a"));
        assert!(has(20..24, b"\x9a\x97\x98\x99"));

        let toks = state.metadata_map().get::<Tokens>().unwrap().tokens();
        let has_tok = |t: &[u8]| toks.iter().any(|x| x == t);
        for p in [&b"TEST"[..], b"NOPE", t1, te, t1r] {
            assert!(has_tok(p), "missing {p:?}");
        }
        for a in [&b"MAGC"[..], b"CGAM", t2, b"\x8c\x8b\x8a\x89"] {
            assert!(!has_tok(a), "unexpected {a:?}");
        }

        // Exclusive `Range::end` in `taint_len_at`.
        assert_eq!(
            AflppRedQueen::taint_len_at(&[0..6, 8..20], &mut 0, 6, 20),
            14
        );
        assert_eq!(
            AflppRedQueen::taint_len_at(&[0..6, 6..10], &mut 0, 6, 20),
            4
        );

        // `max_count` budget + autotoken truncation handling across U32 and Bytes.
        let a8 = BytesInput::new(b"AAAAAAAA".to_vec());
        let cid = state.corpus_mut().add(Testcase::new(a8.clone())).unwrap();
        state.set_corpus_id(cid).unwrap();
        #[expect(clippy::single_range_in_vec_init)]
        state.add_metadata(TaintMetadata::new(b"ZZZZZZZZ".to_vec(), vec![0..8]));
        let mut rq = AflppRedQueen::new();
        let mut budget = |ov, nv, cap, tok: &[u8]| {
            state.add_metadata(Tokens::new());
            let mut m = AflppCmpValuesMetadata::new();
            add(&mut m, 4, ov, nv);
            state.add_metadata(m);
            let n = rq.multi_mutate(&mut state, &a8, cap).unwrap().len();
            let t = state.metadata_map().get::<Tokens>().unwrap();
            (n, t.tokens().iter().any(|x| x == tok), t.is_empty())
        };
        let nope = u32::from_ne_bytes(*b"NOPE");
        let (n_o, n_n) = (
            CmpValues::U32((0x1111_1111, nope, false)),
            CmpValues::U32((0x2222_2222, nope, false)),
        );
        assert_eq!(budget(n_o, n_n, Some(0), b"NOPE"), (0, false, true));
        let (k_o, k_n) = (
            CmpValues::U32((be(b"AAAA"), be(b"KEEP"), false)),
            CmpValues::U32((be(b"ZZZZ"), be(b"KEEP"), false)),
        );
        assert_eq!(budget(k_o, k_n, Some(1), b"KEEP"), (1, true, false));
        for (tok, cap, exp) in [
            (b"\x8d\x8e\x8f\x90", Some(2), (2, true, false)),
            (b"\x91\x92\x93\x94", Some(4), (4, false, true)),
        ] {
            let (bo, bn) = (
                CmpValues::Bytes((mk_b(b"AAAA"), mk_b(tok))),
                CmpValues::Bytes((mk_b(b"ZZZZ"), mk_b(tok))),
            );
            assert_eq!(budget(bo, bn, cap, tok), exp);
        }

        // `swapa` swaps only GREATER (2) and LESSER (4), leaving other bits untouched.
        let exp_sw: [u8; 16] = [0, 1, 4, 5, 2, 3, 6, 7, 8, 9, 12, 13, 10, 11, 14, 15];
        let dir = super::CMP_ATTRIBUTE_IS_GREATER | super::CMP_ATTRIBUTE_IS_LESSER;
        for x in 0..=u8::MAX {
            let sw = AflppRedQueen::swapa(x);
            if x < 16 {
                assert_eq!(sw, exp_sw[x as usize]);
            }
            assert_eq!((AflppRedQueen::swapa(sw), sw & !dir), (x, x & !dir));
        }

        let mut cl = Tokens::new();
        AflppRedQueen::try_add_int_autotokens(&mut cl, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 0);
        assert!(cl.is_empty());
        AflppRedQueen::try_add_int_autotokens(&mut cl, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 8);
        assert!(cl.tokens().iter().any(|x| x == b"ABCD"));
        assert!(cl.tokens().iter().any(|x| x == b"WXYZ"));
    }

    #[test]
    fn test_i2s_replace_bytes_empty_unequal_and_shared_prefix() {
        let chk_all = |i: &str, cap, off, v0: &str, v1: &str, sp, res, e: &str| {
            let mut buf = BytesInput::new(i.as_bytes().to_vec());
            assert_eq!(
                i2s_replace_bytes(&mut buf, cap, off, v0.as_bytes(), v1.as_bytes(), sp),
                res
            );
            assert_eq!(buf.as_ref(), e.as_bytes());
        };
        let chk = |i, v0, v1, res, e| chk_all(i, 64, 0, v0, v1, true, res, e);
        chk("abcdef", "abc", "", Skipped, "abcdef");
        chk("abcdef", "", "abc", Skipped, "abcdef");
        chk("abcdef", "abc", "abc", Skipped, "abcdef");
        chk("abcdef", "abcd", "XY", Mutated, "XYef");
        chk_all("abcdef", 64, 0, "abcd", "XY", false, Mutated, "XY\0\0ef");
        chk_all("XYcdef", 64, 2, "PQ", "defg", true, Mutated, "XYcPQf");
        chk(
            "Hi HTTP/1.0!",
            "HTTP/1.1",
            "HTTP/1.0",
            Mutated,
            "Hi HTTP/1.1!",
        );
        chk(
            "GET foo HTTP",
            "foo\0",
            "foobarbaz\0",
            Mutated,
            "GET foobarbaz HTTP",
        );
        chk_all(
            "GET foo HTTP...",
            64,
            0,
            "foo\0",
            "foobarbaz\0",
            false,
            Mutated,
            "GET foobarbaz..",
        );
        chk_all(
            "GET foo!",
            64,
            0,
            "foo\0",
            "foobarbaz\0",
            false,
            Mutated,
            "GET foobarbaz!",
        );
        chk_all(
            "GET foo HTTP",
            12,
            0,
            "foo\0",
            "foobarbaz\0",
            true,
            Skipped,
            "GET foo HTTP",
        );
        chk(
            "GET /index",
            "GET ",
            "GET /admin",
            Mutated,
            "GET /admin/index",
        );
        chk(
            "GET /index",
            "GET /admin",
            "GET ",
            Mutated,
            "GET /admin/index",
        );
    }

    #[test]
    fn test_i2s_integer_and_binonly() {
        #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
        register_test_metadata();

        let mut state = test_state(7);
        let (mut i2s, mut bin) = (I2SRandReplace::new(), I2SRandReplaceBinonly::new());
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
            assert_eq!(i2s.mutate(&mut state, &mut input).unwrap(), Skipped);
            assert_eq!(bin.mutate(&mut state, &mut input).unwrap(), Skipped);
            assert_eq!(input.as_ref(), &[0x41u8; 16]);
        }

        let (a128, b128): (u128, u128) = (
            0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10,
            0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20,
        );
        for (a, b, is_bin) in [(a128, b128, false), (0xab, 0xcd, true)] {
            let mut meta = CmpValuesMetadata::new();
            meta.push_u128(a, b, false);
            state.add_metadata(meta);
            assert!((0..64).any(|_| {
                let mut inp = BytesInput::new(a.to_ne_bytes().repeat(3));
                let r = if is_bin {
                    bin.mutate(&mut state, &mut inp)
                } else {
                    i2s.mutate(&mut state, &mut inp)
                }
                .unwrap();
                r == Mutated
                    && if is_bin {
                        inp.as_ref().contains(&(b as u8))
                    } else {
                        inp.as_ref().windows(16).any(|w| w == b.to_ne_bytes())
                    }
            }));
        }

        let mut b = [2, 0, 0x99, 0x88];
        assert_eq!(
            i2s_binonly_replace::<4, 2>(&mut b, 0, [2, 0, 0, 0], [2, 0, 1, 0]),
            Skipped
        );
        let (v0, v1) = ([1, 2, 3, 4, 5, 6, 7, 8], [9, 10, 11, 12, 13, 14, 15, 16]);
        assert_eq!(
            i2s_binonly_replace::<8, 2>(&mut [1, 2, 9, 10], 0, v0, v1),
            Skipped
        );
        let mut b = [0, 0x11, 0x22, 0];
        let (s0, s1) = (
            [0, 0, 0, 0, 0, 0, 0x22, 0x11],
            [0, 0, 0, 0, 0, 0, 0x44, 0x33],
        );
        assert_eq!(i2s_binonly_replace::<8, 2>(&mut b, 0, s0, s1), Mutated);
        assert_eq!(b, [0, 0x33, 0x44, 0]);
    }

    #[test]
    fn test_rtn_extend_encoding_bounds_and_budget() {
        let rq = AflppRedQueen::new();
        let mut out = Vec::new();
        let mut oob = |p: &str, op: &str, ob: &str, b: &str, idx, in_l| {
            let ok = rq.rtn_extend_encoding(
                p.as_bytes(),
                b"XXXX",
                op.as_bytes(),
                b"",
                ob.as_bytes(),
                b.as_bytes(),
                idx,
                4,
                in_l,
                4,
                &mut out,
            );
            assert!(!ok);
        };
        oob("", "abcd", "abcd", "", 0, 4);
        oob("", "abcd", "abcd", "ab", 2, 4);
        oob("b", "b", "ab", "ab", 1, 0);
        oob("abcd", "efgh", "", "abcd", 0, 4);
        oob("abcd", "efgh", "e", "abcd", 2, 4);
        assert_eq!(out, [] as [Vec<u8>; 0]);

        assert!(rq.rtn_extend_encoding(
            b"", b"XXXX", b"abcd", b"", b"xabcd", b"ab", 1, 4, 5, 4, &mut out
        ));
        assert_eq!(out, [b"aX".to_vec()]);
        out.clear();
        assert!(rq.rtn_extend_encoding(
            b"abcd", b"WXYZ", b"efgh", b"", b"ef", b"abcd", 0, 4, 4, 4, &mut out
        ));
        assert_eq!(out, [b"Wbcd".to_vec(), b"WXcd".to_vec()]);

        let run = |p: &str, r: &str, op: &str, ob: &str, b: &str, idx, max_e: Option<usize>| {
            let mut v = Vec::new();
            let h = p.len().max(r.len()).max(op.len());
            let max_s = max_e.is_none().then_some(64);
            let res = AflppRedQueen::rtn_extend_encoding_len(
                p.as_bytes(),
                r.as_bytes(),
                op.as_bytes(),
                ob.as_bytes(),
                b.as_bytes(),
                idx,
                8,
                b.len(),
                h,
                max_e,
                max_s,
                &mut v,
            );
            (res, v)
        };
        let mk = |m, e, t| RtnExtendOutcome {
            matched_len: m,
            emitted_len: e,
            truncated: t,
        };
        for (cap, e, t) in [(Some(0), 0, true), (Some(2), 2, true), (Some(4), 4, false)] {
            let (res, v) = run("abcd", "WXYZ", "efgh", "efgh", "abcd", 0, cap);
            assert_eq!((res, v.len()), (mk(4, e, t), e));
        }

        let (res, v) = run(
            "HTTP/1.0", "HTTP/1.1", "HTTP/1.x", "HTTP/1.x", "HTTP/1.0", 0, None,
        );
        assert_eq!((res, v), (mk(8, 8, false), vec![b"HTTP/1.1".to_vec()]));
        let (res, v) = run(
            "foo\0",
            "foobarbaz\0",
            "xyz\0",
            "GET xyz HTTP",
            "GET foo HTTP",
            4,
            None,
        );
        assert_eq!(
            (res, v),
            (mk(3, 9, false), vec![b"GET foobarbaz HTTP".to_vec()])
        );
        let (_, v) = run(
            "foo",
            "/admin",
            "BAR9tail",
            "path=BAR9tail",
            "path=foo tail",
            5,
            None,
        );
        assert!(v.iter().any(|x| x == b"path=/admin tail"));

        let mut toks = Tokens::new();
        AflppRedQueen::try_add_autotokens(&mut toks, b"magic\0", 5);
        assert!(toks.tokens().iter().any(|x| x == b"magic"));
        assert!(toks.tokens().iter().any(|x| x == b"cigam"));
        assert!(!toks.tokens().iter().any(|x| x == b"magic\0"));
        let long_tok = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
        AflppRedQueen::try_add_autotokens(&mut toks, long_tok, long_tok.len());
        let mut rev = long_tok.to_vec();
        rev.reverse();
        assert!(
            toks.tokens().iter().any(|x| x == long_tok) && toks.tokens().iter().any(|x| x == &rev)
        );
    }
}
