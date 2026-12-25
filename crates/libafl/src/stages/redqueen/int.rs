//! Typed comparison attributes and fixed-width integer comparison scanning (`u16`/`u32`/`u64`/`u128`).

use core::fmt::{self, Write as _};

use super::{
    OffsetOutcome, PassContext, RedQueenSink, ScanState,
    index::{AsciiIntSpan, U16_DELTA_INDEX_MIN_WINDOWS},
    rtn::try_add_autotokens,
    taint_len_at,
};
use crate::{Error, mutators::token_mutations::check_if_text};

/// Direction of the `+1`/`-1` boundary-crossing step for an ordered comparison.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum ArithDir {
    /// Step upward (`+1` / `+1.0`).
    Greater,
    /// Step downward (`-1` / `-1.0`).
    Lesser,
}

/// Arithmetic adjustment derived from a [`CmpAttr`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum ArithStep {
    /// Wrapping integer `+1`/`-1`.
    Int(ArithDir),
    /// IEEE-754 floating-point `+1.0`/`-1.0`.
    Float(ArithDir),
}

/// Typed wrapper around the 4-bit AFL++ cmplog comparison attribute bitmask.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct CmpAttr(u8);

impl CmpAttr {
    const EQUAL: u8 = 1;
    const GREATER: u8 = 2;
    const LESSER: u8 = 4;
    const FP: u8 = 8;

    #[cfg(test)]
    pub(super) const NONE: Self = Self(0);
    #[cfg(test)]
    pub(super) const EQ: Self = Self(Self::EQUAL);
    #[cfg(test)]
    pub(super) const GT: Self = Self(Self::GREATER);
    #[cfg(test)]
    pub(super) const GE: Self = Self(Self::EQUAL | Self::GREATER);
    #[cfg(test)]
    pub(super) const LT: Self = Self(Self::LESSER);
    #[cfg(test)]
    pub(super) const LE: Self = Self(Self::EQUAL | Self::LESSER);

    #[inline]
    pub(super) const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    #[cfg(test)]
    #[inline]
    pub(super) const fn raw(self) -> u8 {
        self.0
    }

    #[cfg(test)]
    #[inline]
    pub(super) const fn with_fp(self) -> Self {
        Self(self.0 | Self::FP)
    }

    #[inline]
    pub(super) const fn is_fp(self) -> bool {
        (self.0 & Self::FP) != 0
    }

    /// Only unordered or equality integer comparisons (`0` or `EQUAL`) are eligible for
    /// add/XOR/case transform scans.
    #[inline]
    pub(super) const fn allows_transforms(self) -> bool {
        self.0 <= Self::EQUAL
    }

    /// Swaps operand perspective (`>` <-> `<`), leaving `EQUAL`, `FP`, and any higher bits
    /// untouched.
    #[inline]
    pub(super) const fn swapped(self) -> Self {
        const { assert!(Self::GREATER << 1 == Self::LESSER) };
        Self(
            (self.0 & !(Self::GREATER | Self::LESSER))
                | ((self.0 & Self::GREATER) << 1)
                | ((self.0 & Self::LESSER) >> 1),
        )
    }

    /// Normalizes ordering flags into the `+1`/`-1` step needed to cross the comparison boundary
    /// (flipping `>=`/`<=` so the step moves past equality).
    #[inline]
    pub(super) const fn arith_step(self) -> Option<ArithStep> {
        let has_greater = (self.0 & Self::GREATER) != 0;
        let has_lesser = (self.0 & Self::LESSER) != 0;
        if !has_greater && !has_lesser {
            return None;
        }
        let is_equal = (self.0 & Self::EQUAL) != 0;
        let dir = if has_greater == is_equal {
            ArithDir::Lesser
        } else {
            ArithDir::Greater
        };
        Some(if self.is_fp() {
            ArithStep::Float(dir)
        } else {
            ArithStep::Int(dir)
        })
    }
}

/// Fixed-width unsigned integer comparison type handled uniformly across direct, transform,
/// arithmetic, and `ascii2num` passes without runtime width branches.
pub(super) trait RedQueenInt: Copy + Eq {
    const WIDTH: usize;
    const FILTER_SLOT: usize;
    const ADD_AUTOTOKENS: bool;
    const ZERO: Self;
    type Bytes: AsRef<[u8]>;

    fn read_be(buf: &[u8], off: usize) -> Self;
    fn to_be_bytes(self) -> Self::Bytes;
    fn swap_bytes(self) -> Self;
    fn wrapping_sub(self, rhs: Self) -> Self;
    fn bitxor(self, rhs: Self) -> Self;
    fn to_ascii_lowercase(self) -> Self;
    fn to_ascii_uppercase(self) -> Self;
    fn clear_case_bits(self) -> Self;
    fn filter_key(self) -> u64;
    fn compute_arith_repl(self, step: ArithStep) -> Option<Self>;
    fn as_ascii_vals(self) -> Option<(u64, i64)>;
    fn from_u64_masked(v: u64) -> Self;

    #[inline]
    fn read_le(buf: &[u8], off: usize) -> Self {
        Self::read_be(buf, off).swap_bytes()
    }
    #[inline]
    fn to_le_bytes(self) -> Self::Bytes {
        self.swap_bytes().to_be_bytes()
    }
    #[inline]
    fn to_ne_bytes(self) -> Self::Bytes {
        if cfg!(target_endian = "big") {
            self.to_be_bytes()
        } else {
            self.to_le_bytes()
        }
    }
    #[inline]
    fn all_ascii_alpha(self) -> bool {
        self.to_be_bytes()
            .as_ref()
            .iter()
            .all(u8::is_ascii_alphabetic)
    }
}

macro_rules! impl_redqueen_int {
    (
        $ty:ty,width:
        $w:expr,slot:
        $slot:expr,tokens:
        $tokens:expr,filter_key:
        $fk:expr,arith:
        $arith:expr,ascii_u64:
        $ascii:expr,from_u64:
        $from_u64:expr
    ) => {
        impl RedQueenInt for $ty {
            const WIDTH: usize = $w;
            const FILTER_SLOT: usize = $slot;
            const ADD_AUTOTOKENS: bool = $tokens;
            const ZERO: Self = 0;
            type Bytes = [u8; $w];

            #[inline]
            fn read_be(buf: &[u8], off: usize) -> Self {
                Self::from_be_bytes(buf[off..off + $w].try_into().unwrap())
            }
            #[inline]
            fn to_be_bytes(self) -> Self::Bytes {
                Self::to_be_bytes(self)
            }
            #[inline]
            fn swap_bytes(self) -> Self {
                Self::swap_bytes(self)
            }
            #[inline]
            fn wrapping_sub(self, rhs: Self) -> Self {
                Self::wrapping_sub(self, rhs)
            }
            #[inline]
            fn bitxor(self, rhs: Self) -> Self {
                self ^ rhs
            }
            #[inline]
            fn to_ascii_lowercase(self) -> Self {
                Self::from_ne_bytes(Self::to_ne_bytes(self).map(|b| b.to_ascii_lowercase()))
            }
            #[inline]
            fn to_ascii_uppercase(self) -> Self {
                Self::from_ne_bytes(Self::to_ne_bytes(self).map(|b| b.to_ascii_uppercase()))
            }
            #[inline]
            fn clear_case_bits(self) -> Self {
                const MASK: $ty = <$ty>::from_ne_bytes([0x20; $w]);
                self & !MASK
            }
            #[inline]
            fn filter_key(self) -> u64 {
                ($fk as fn($ty) -> u64)(self)
            }
            #[inline]
            fn compute_arith_repl(self, step: ArithStep) -> Option<Self> {
                ($arith as fn($ty, ArithStep) -> Option<$ty>)(self, step)
            }
            #[inline]
            fn as_ascii_vals(self) -> Option<(u64, i64)> {
                ($ascii as fn($ty) -> Option<(u64, i64)>)(self)
            }
            #[inline]
            fn from_u64_masked(v: u64) -> Self {
                ($from_u64 as fn(u64) -> $ty)(v)
            }
        }
    };
}

macro_rules! arith_int_or_float {
    ($repl:expr, $step:expr, $flt:ty) => {
        Some(match $step {
            ArithStep::Int(ArithDir::Greater) => $repl.wrapping_add(1),
            ArithStep::Int(ArithDir::Lesser) => $repl.wrapping_sub(1),
            ArithStep::Float(ArithDir::Greater) => (<$flt>::from_bits($repl) + 1.0).to_bits(),
            ArithStep::Float(ArithDir::Lesser) => (<$flt>::from_bits($repl) - 1.0).to_bits(),
        })
    };
}

impl_redqueen_int!(u16, width: 2, slot: 0, tokens: false, filter_key: u64::from,
    arith: |_, _| None, ascii_u64: |v| Some((u64::from(v), i64::from(v.cast_signed()))), from_u64: |v| v as u16);
impl_redqueen_int!(u32, width: 4, slot: 1, tokens: true, filter_key: u64::from,
    arith: |r, s| arith_int_or_float!(r, s, f32), ascii_u64: |v| Some((u64::from(v), i64::from(v.cast_signed()))), from_u64: |v| v as u32);
impl_redqueen_int!(u64, width: 8, slot: 2, tokens: true, filter_key: |v| v,
    arith: |r, s| arith_int_or_float!(r, s, f64), ascii_u64: |v| Some((v, v.cast_signed())), from_u64: |v| v);
impl_redqueen_int!(u128, width: 16, slot: 3, tokens: true,
    filter_key: |v| (v as u64) ^ ((v >> 64) as u64).rotate_left(17),
    arith: |r, s| match s {
        ArithStep::Int(ArithDir::Greater) => Some(r.wrapping_add(1)),
        ArithStep::Int(ArithDir::Lesser) => Some(r.wrapping_sub(1)),
        ArithStep::Float(_) => None,
    },
    ascii_u64: |_| None, from_u64: u128::from);

/// Stack-allocated formatter for `ascii2num` replacements (zero heap allocations).
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum ByteOrder {
    Big,
    Little,
}

impl ByteOrder {
    #[inline]
    pub(super) fn read<T: RedQueenInt>(self, buf: &[u8], off: usize) -> T {
        match self {
            Self::Big => T::read_be(buf, off),
            Self::Little => T::read_le(buf, off),
        }
    }

    #[inline]
    fn encode<T: RedQueenInt>(self, val: T) -> T::Bytes {
        match self {
            Self::Big => val.to_be_bytes(),
            Self::Little => val.to_le_bytes(),
        }
    }
}

/// One direction of an integer comparison: find `pat` (which colorization turned into `o_pat`) in
/// the input and replace it with `rep`.
#[derive(Copy, Clone)]
pub(super) struct IntSide<T> {
    pub(super) pat: T,
    pub(super) o_pat: T,
    pub(super) rep: T,
    /// Whether the other operand kept its value under colorization.
    pub(super) rep_is_stable: bool,
    /// Comparison attribute as seen from `pat`.
    pub(super) attr: CmpAttr,
    /// Cached `pat.all_ascii_alpha() && o_pat.all_ascii_alpha()` for transform scans.
    pub(super) check_case: bool,
}

impl<T: RedQueenInt> IntSide<T> {
    #[inline]
    fn pair((ov0, ov1): (T, T), (nv0, nv1): (T, T), attr: CmpAttr) -> [Self; 2] {
        let mk = |pat, o_pat, rep, o_rep, attr| Self {
            pat,
            o_pat,
            rep,
            rep_is_stable: rep == o_rep,
            attr,
            check_case: false,
        };
        [
            mk(ov0, nv0, ov1, nv1, attr),
            mk(ov1, nv1, ov0, nv0, attr.swapped()),
        ]
    }

    #[inline]
    pub(super) fn with_case_flag(mut self) -> Self {
        self.check_case = self.pat.all_ascii_alpha() && self.o_pat.all_ascii_alpha();
        self
    }

    #[inline]
    fn is_tainted(&self) -> bool {
        self.pat != self.o_pat
    }

    #[inline]
    fn arith_repl(&self, enable_arith: bool) -> Option<T> {
        enable_arith
            .then_some(self.attr)
            .and_then(CmpAttr::arith_step)
            .and_then(|step| self.rep.compute_arith_repl(step))
            .filter(|&r| r != self.rep)
    }
}

#[inline]
fn detect_int_transform<T: RedQueenInt>(side: IntSide<T>, b_val: T, o_b_val: T) -> Option<T> {
    let add_diff = side.pat.wrapping_sub(b_val);
    if add_diff != T::ZERO && side.o_pat.wrapping_sub(o_b_val) == add_diff {
        return Some(side.rep.wrapping_sub(add_diff));
    }
    let xor_diff = side.pat.bitxor(b_val);
    if xor_diff != T::ZERO && side.o_pat.bitxor(o_b_val) == xor_diff {
        return Some(side.rep.bitxor(xor_diff));
    }
    if side.check_case && b_val.all_ascii_alpha() && o_b_val.all_ascii_alpha() {
        if b_val.to_ascii_lowercase() == side.pat && o_b_val.to_ascii_lowercase() == side.o_pat {
            let cand = side.rep.to_ascii_uppercase();
            if cand != b_val {
                return Some(cand);
            }
        }
        if b_val.to_ascii_uppercase() == side.pat && o_b_val.to_ascii_uppercase() == side.o_pat {
            let cand = side.rep.to_ascii_lowercase();
            if cand != b_val {
                return Some(cand);
            }
        }
    }
    None
}

/// Direct BE/LE scan for one operand direction using the rarest byte in `pat`.
fn scan_int_direct<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: IntSide<T>,
    arith_repl: Option<T>,
    order: ByteOrder,
    has_distinct_le: bool,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<bool, Error> {
    let mut matched_any = false;
    let pat_bytes = order.encode(side.pat);
    let (best_k, positions) = ctx.index.rarest_byte(pat_bytes.as_ref());
    let mut taint_idx = 0usize;

    for &pos_u32 in positions {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        let pos = pos_u32 as usize;
        if pos < best_k {
            continue;
        }
        let off = pos - best_k;
        if off + T::WIDTH > ctx.input_len {
            break;
        }
        if taint_len_at(ctx.taint, &mut taint_idx, off, ctx.input_len) < T::WIDTH {
            continue;
        }
        let b_val: T = order.read(ctx.orig, off);
        let o_b_val: T = order.read(ctx.new, off);
        if b_val != side.pat || o_b_val != side.o_pat {
            continue;
        }

        let mut outcome = OffsetOutcome::default();
        if side.rep != b_val {
            let patch = order.encode(side.rep);
            outcome.emit_overwrite(sink, off, patch.as_ref(), state)?;
        }
        if !outcome.should_stop(ctx.cfg, *state)
            && let Some(repl_new) = arith_repl
        {
            let patch = order.encode(repl_new);
            outcome.emit_overwrite(sink, off, patch.as_ref(), state)?;
        }
        // Palindromic match for the opposite endianness with a distinct replacement: if budget
        // ran out here, the opposite candidate will be truncated, so do not suppress autotokens.
        if has_distinct_le && !outcome.should_stop(ctx.cfg, *state) && sink.is_stopped() {
            outcome.truncated = true;
        }
        if outcome.completed(1) {
            matched_any = true;
        }
        if outcome.should_stop(ctx.cfg, *state) {
            break;
        }
    }
    Ok(matched_any)
}

/// Checks every side against the window at `off` in both byte orders. Returns whether to go on.
#[inline]
pub(super) fn check_transform_window<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    sides: &[Option<IntSide<T>>; 2],
    off: usize,
    taint_idx: &mut usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<bool, Error> {
    if ctx.cfg.should_stop(sink, state.solved) {
        return Ok(false);
    }
    if off + T::WIDTH > ctx.input_len
        || taint_len_at(ctx.taint, taint_idx, off, ctx.input_len) < T::WIDTH
    {
        return Ok(true);
    }
    let orig = T::read_be(ctx.orig, off);
    let new = T::read_be(ctx.new, off);
    if orig == new {
        return Ok(true);
    }
    let (orig_le, new_le) = (orig.swap_bytes(), new.swap_bytes());
    let window_palindrome = orig_le == orig && new_le == new;
    let mut outcome = OffsetOutcome::default();

    'sides: for &side in sides.iter().flatten() {
        let be_repl = detect_int_transform(side, orig, new).filter(|&r| r != orig);
        let le_repl = if window_palindrome {
            be_repl.filter(|&r| r.swap_bytes() != r)
        } else {
            detect_int_transform(side, orig_le, new_le)
                .filter(|&r| r != orig_le && be_repl.is_none_or(|b| b.swap_bytes() != r))
        };
        for (order, repl) in [(ByteOrder::Big, be_repl), (ByteOrder::Little, le_repl)] {
            let Some(repl) = repl else {
                continue;
            };
            outcome.emit_overwrite(sink, off, order.encode(repl).as_ref(), state)?;
            if outcome.should_stop(ctx.cfg, *state) {
                break 'sides;
            }
        }
    }
    if outcome.completed(1) {
        state.found = true;
    }
    Ok(!outcome.truncated && !ctx.cfg.should_stop(sink, state.solved))
}

fn scan_u16_transforms_indexed<T: RedQueenInt, S: RedQueenSink>(
    ctx: &mut PassContext<'_>,
    sides: &[Option<IntSide<T>>; 2],
    windows: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    ctx.index.ensure_u16_delta_index(ctx.orig, ctx.new, windows);
    let mut hits = core::mem::take(&mut ctx.index.u16_delta_index.hits);
    hits.clear();
    for &side in sides.iter().flatten() {
        ctx.index.u16_delta_index.collect_side(
            side.pat.filter_key() as u16,
            side.o_pat.filter_key() as u16,
            side.check_case,
            &mut hits,
        );
    }
    hits.sort_unstable();
    hits.dedup();
    let mut taint_idx = 0usize;
    let res = (|| {
        for &off in &hits {
            if !check_transform_window(ctx, sides, off as usize, &mut taint_idx, state, sink)? {
                break;
            }
        }
        Ok(())
    })();
    ctx.index.u16_delta_index.hits = hits;
    res
}

/// Transform scan (add/sub, XOR, ASCII case) accelerated by the lazy register-blocked delta filter
/// (and an exact 65,536-bucket index for large `u16` inputs).
pub(super) fn scan_int_transforms<T: RedQueenInt, S: RedQueenSink>(
    ctx: &mut PassContext<'_>,
    sides: [Option<IntSide<T>>; 2],
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    if sides.iter().all(Option::is_none) || ctx.index.changed_runs.is_empty() {
        return Ok(());
    }
    let mut sides = sides.map(|s| s.map(IntSide::with_case_flag));

    if T::WIDTH == 2 {
        let windows = ctx.index.count_changed_windows(2, ctx.input_len);
        if windows > U16_DELTA_INDEX_MIN_WINDOWS {
            return scan_u16_transforms_indexed(ctx, &sides, windows, state, sink);
        }
    }

    let filter = ctx.index.transform_filter::<T>(ctx.orig, ctx.new);
    sides = sides.map(|s| s.filter(|s| filter.may_match(s.pat, s.o_pat, s.check_case)));
    if sides.iter().all(Option::is_none) {
        return Ok(());
    }

    let mut taint_idx = 0usize;
    for range in ctx.index.changed_window_ranges(T::WIDTH, ctx.input_len) {
        for off in range {
            if !check_transform_window(ctx, &sides, off, &mut taint_idx, state, sink)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Formats and emits `ascii2num` splice(s) for a matched decimal/signed/hex span.
fn emit_ascii_value<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    span: AsciiIntSpan,
    val: T,
    outcome: &mut OffsetOutcome,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let Some((val_u64, val_i64)) = val.as_ascii_vals() else {
        return Ok(());
    };
    let (start, slen) = (span.start as usize, usize::from(span.len));
    let end = start + slen;
    let emit = |bytes: &[u8],
                outcome: &mut OffsetOutcome,
                state: &mut ScanState,
                sink: &mut S|
     -> Result<(), Error> {
        if bytes != &ctx.orig[start..end]
            && (ctx.orig.len() - slen).saturating_add(bytes.len()) <= ctx.max_size
        {
            outcome.emit_splice(sink, start..end, bytes, state)?;
        }
        Ok(())
    };
    let mut fmt_buf = StackBuf::<24>::new();
    let ok = if span.is_hex {
        if span.upper_hex {
            write!(fmt_buf, "{val_u64:X}")
        } else {
            write!(fmt_buf, "{val_u64:x}")
        }
    } else if span.is_neg {
        write!(fmt_buf, "{val_i64}")
    } else {
        write!(fmt_buf, "{val_u64}")
    };
    if ok.is_ok() {
        emit(fmt_buf.as_bytes(), outcome, state, sink)?;
    }
    if !outcome.should_stop(ctx.cfg, *state) && !span.is_hex && !span.is_neg && val_i64 < 0 {
        fmt_buf.len = 0;
        if write!(fmt_buf, "{val_i64}").is_ok() {
            emit(fmt_buf.as_bytes(), outcome, state, sink)?;
        }
    }
    Ok(())
}

/// Matches pre-scanned decimal/signed/hex tokens against one integer side in `O(num_ascii_ints)`.
fn scan_int_ascii_side<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: IntSide<T>,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    if side.attr.is_fp() {
        return Ok(());
    }
    let arith_repl = side.arith_repl(ctx.cfg.enable_arith);
    let mut taint_idx = 0usize;
    for &span in &ctx.index.ascii_ints {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        if T::from_u64_masked(span.orig_val) != side.pat
            || T::from_u64_masked(span.new_val) != side.o_pat
        {
            continue;
        }
        let (start, slen) = (span.start as usize, usize::from(span.len));
        if start + slen > ctx.input_len
            || taint_len_at(ctx.taint, &mut taint_idx, start, ctx.input_len) < slen
        {
            continue;
        }
        let mut outcome = OffsetOutcome::default();
        emit_ascii_value(ctx, span, side.rep, &mut outcome, state, sink)?;
        if !outcome.should_stop(ctx.cfg, *state)
            && let Some(repl_new) = arith_repl
        {
            emit_ascii_value(ctx, span, repl_new, &mut outcome, state, sink)?;
        }
        if outcome.completed(1) {
            state.found = true;
        }
        if outcome.should_stop(ctx.cfg, *state) {
            break;
        }
    }
    Ok(())
}

/// Unified integer comparison scanner for `u16`, `u32`, `u64`, and `u128`.
fn scan_int_indexed<T: RedQueenInt, S: RedQueenSink>(
    ctx: &mut PassContext<'_>,
    orig: (T, T),
    new: (T, T),
    attribute: CmpAttr,
    sink: &mut S,
) -> Result<bool, Error> {
    let sides = IntSide::pair(orig, new, attribute);
    if orig.0 == orig.1 || !sides.iter().any(IntSide::is_tainted) || ctx.input_len == 0 {
        return Ok(false);
    }

    // Pass 1: direct matches (both BE and LE) in O(hits).
    let mut state = ScanState::default();
    let mut direct = [false; 2];
    if ctx.input_len >= T::WIDTH {
        for (side, direct) in sides.iter().zip(&mut direct) {
            if !side.is_tainted() {
                continue;
            }
            let pat_palindrome =
                side.pat.swap_bytes() == side.pat && side.o_pat.swap_bytes() == side.o_pat;
            let arith_repl = side
                .arith_repl(ctx.cfg.enable_arith)
                .filter(|&r| r != side.pat);
            let rep_all_palindrome =
                side.rep.swap_bytes() == side.rep && arith_repl.is_none_or(|r| r.swap_bytes() == r);
            let orders: &[ByteOrder] = if pat_palindrome && rep_all_palindrome {
                &[ByteOrder::Big]
            } else {
                &[ByteOrder::Big, ByteOrder::Little]
            };
            for &order in orders {
                if ctx.cfg.should_stop(sink, state.solved) {
                    break;
                }
                let has_distinct_le =
                    order == ByteOrder::Big && pat_palindrome && !rep_all_palindrome;
                *direct |= scan_int_direct(
                    ctx,
                    *side,
                    arith_repl,
                    order,
                    has_distinct_le,
                    &mut state,
                    sink,
                )?;
            }
            state.found |= *direct;
        }
    }

    // Pass 2: transforms (add/sub, XOR, ASCII case) + `ascii2num` when enabled.
    if ctx.cfg.enable_transform && !ctx.cfg.should_stop(sink, state.solved) {
        if ctx.input_len >= T::WIDTH {
            let transform_sides = core::array::from_fn(|i| {
                let s = sides[i];
                (!direct[i] && s.is_tainted() && s.rep_is_stable && s.attr.allows_transforms())
                    .then_some(s)
            });
            scan_int_transforms(ctx, transform_sides, &mut state, sink)?;
        }

        if !ctx.index.ascii_ints.is_empty() && T::ZERO.as_ascii_vals().is_some() {
            for side in sides {
                if side.is_tainted()
                    && side.rep_is_stable
                    && !side.attr.is_fp()
                    && !ctx.cfg.should_stop(sink, state.solved)
                {
                    scan_int_ascii_side(ctx, side, &mut state, sink)?;
                }
            }
        }
    }

    Ok(state.found)
}

pub(super) fn try_add_int_autotokens(
    sink: &mut impl RedQueenSink,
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
    for (orig, new) in [(orig_v0, new_v0), (orig_v1, new_v1)] {
        if orig == new && check_if_text(orig, len).size() == len {
            try_add_autotokens(&mut |t| sink.add_autotoken(t), orig, len);
        }
    }
}

pub(super) fn process_int_row<T: RedQueenInt, S: RedQueenSink>(
    ctx: &mut PassContext<'_>,
    orig_s: &[(T, T)],
    new_s: &[(T, T)],
    hshape: usize,
    attribute: CmpAttr,
    sink: &mut S,
) -> Result<(), Error> {
    let logged = orig_s.len().min(new_s.len());
    for i in 0..logged {
        if sink.is_stopped() {
            break;
        }
        if new_s[..i].contains(&new_s[i]) {
            continue;
        }
        let (orig, new) = (orig_s[i], new_s[i]);
        let found = scan_int_indexed(ctx, orig, new, attribute, sink)?;
        if T::ADD_AUTOTOKENS && !found {
            try_add_int_autotokens(
                sink,
                orig.0.to_ne_bytes().as_ref(),
                orig.1.to_ne_bytes().as_ref(),
                new.0.to_ne_bytes().as_ref(),
                new.1.to_ne_bytes().as_ref(),
                hshape.min(T::WIDTH),
            );
        }
    }
    Ok(())
}
