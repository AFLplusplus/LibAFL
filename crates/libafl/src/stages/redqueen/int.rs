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
    type Bytes: AsRef<[u8]>;

    fn zero() -> Self;
    fn read_be(buf: &[u8], off: usize) -> Self;
    fn read_le(buf: &[u8], off: usize) -> Self;
    fn to_be_bytes(self) -> Self::Bytes;
    fn to_le_bytes(self) -> Self::Bytes;
    fn to_ne_bytes(self) -> Self::Bytes;
    fn swap_bytes(self) -> Self;
    fn wrapping_sub(self, rhs: Self) -> Self;
    fn bitxor(self, rhs: Self) -> Self;
    fn all_ascii_alpha(self) -> bool;
    fn to_ascii_lowercase(self) -> Self;
    fn to_ascii_uppercase(self) -> Self;
    fn clear_case_bits(self) -> Self;
    fn filter_key(self) -> u64;
    fn compute_arith_repl(self, step: ArithStep) -> Option<Self>;
    fn as_u64_for_ascii(self) -> Option<u64>;
    fn from_u64_masked(v: u64) -> Self;
    fn is_negative_signed(self) -> bool;
    fn format_signed(self, out: &mut StackBuf<40>) -> bool;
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
            type Bytes = [u8; $w];

            #[inline]
            fn zero() -> Self {
                0
            }

            #[inline]
            fn read_be(buf: &[u8], off: usize) -> Self {
                Self::from_be_bytes(buf[off..off + $w].try_into().unwrap())
            }

            #[inline]
            fn read_le(buf: &[u8], off: usize) -> Self {
                Self::from_le_bytes(buf[off..off + $w].try_into().unwrap())
            }

            #[inline]
            fn to_be_bytes(self) -> Self::Bytes {
                Self::to_be_bytes(self)
            }

            #[inline]
            fn to_le_bytes(self) -> Self::Bytes {
                Self::to_le_bytes(self)
            }

            #[inline]
            fn to_ne_bytes(self) -> Self::Bytes {
                Self::to_ne_bytes(self)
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
            fn all_ascii_alpha(self) -> bool {
                Self::to_be_bytes(self).iter().all(u8::is_ascii_alphabetic)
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
                let f: fn($ty) -> u64 = $fk;
                f(self)
            }

            #[inline]
            fn compute_arith_repl(self, step: ArithStep) -> Option<Self> {
                let f: fn($ty, ArithStep) -> Option<$ty> = $arith;
                f(self, step)
            }

            #[inline]
            fn as_u64_for_ascii(self) -> Option<u64> {
                let f: fn($ty) -> Option<u64> = $ascii;
                f(self)
            }

            #[inline]
            fn from_u64_masked(v: u64) -> Self {
                let f: fn(u64) -> $ty = $from_u64;
                f(v)
            }

            #[inline]
            fn is_negative_signed(self) -> bool {
                self.cast_signed() < 0
            }

            #[inline]
            fn format_signed(self, out: &mut StackBuf<40>) -> bool {
                write!(out, "{}", self.cast_signed()).is_ok()
            }
        }
    };
}

impl_redqueen_int!(
    u16,
    width: 2,
    slot: 0,
    tokens: false,
    filter_key: u64::from,
    arith: |_, _| None,
    ascii_u64: |v| Some(u64::from(v)),
    from_u64: |v| v as u16
);
impl_redqueen_int!(
    u32,
    width: 4,
    slot: 1,
    tokens: true,
    filter_key: u64::from,
    arith: |repl, step| Some(match step {
        ArithStep::Int(ArithDir::Greater) => repl.wrapping_add(1),
        ArithStep::Int(ArithDir::Lesser) => repl.wrapping_sub(1),
        ArithStep::Float(ArithDir::Greater) => (f32::from_bits(repl) + 1.0).to_bits(),
        ArithStep::Float(ArithDir::Lesser) => (f32::from_bits(repl) - 1.0).to_bits(),
    }),
    ascii_u64: |v| Some(u64::from(v)),
    from_u64: |v| v as u32
);
impl_redqueen_int!(
    u64,
    width: 8,
    slot: 2,
    tokens: true,
    filter_key: |v| v,
    arith: |repl, step| Some(match step {
        ArithStep::Int(ArithDir::Greater) => repl.wrapping_add(1),
        ArithStep::Int(ArithDir::Lesser) => repl.wrapping_sub(1),
        ArithStep::Float(ArithDir::Greater) => (f64::from_bits(repl) + 1.0).to_bits(),
        ArithStep::Float(ArithDir::Lesser) => (f64::from_bits(repl) - 1.0).to_bits(),
    }),
    ascii_u64: Some,
    from_u64: |v| v
);
impl_redqueen_int!(
    u128,
    width: 16,
    slot: 3,
    tokens: true,
    filter_key: |v| (v as u64) ^ ((v >> 64) as u64).rotate_left(17),
    arith: |repl, step| match step {
        ArithStep::Int(ArithDir::Greater) => Some(repl.wrapping_add(1)),
        ArithStep::Int(ArithDir::Lesser) => Some(repl.wrapping_sub(1)),
        ArithStep::Float(_) => None,
    },
    ascii_u64: |_| None,
    from_u64: u128::from
);

/// Stack-allocated formatter for `ascii2num` replacements (zero heap allocations).
pub(super) struct StackBuf<const N: usize> {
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

#[derive(Copy, Clone)]
struct IntCmp<T> {
    orig_v0: T,
    orig_v1: T,
    new_v0: T,
    new_v1: T,
    attribute: CmpAttr,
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
}

impl<T: RedQueenInt> IntSide<T> {
    #[inline]
    fn is_tainted(&self) -> bool {
        self.pat != self.o_pat
    }
}

impl<T: RedQueenInt> IntCmp<T> {
    #[inline]
    fn sides(&self) -> [IntSide<T>; 2] {
        let side = |pat, o_pat, rep, o_rep, attr| IntSide {
            pat,
            o_pat,
            rep,
            rep_is_stable: rep == o_rep,
            attr,
        };
        [
            side(
                self.orig_v0,
                self.new_v0,
                self.orig_v1,
                self.new_v1,
                self.attribute,
            ),
            side(
                self.orig_v1,
                self.new_v1,
                self.orig_v0,
                self.new_v0,
                self.attribute.swapped(),
            ),
        ]
    }
}

/// An [`IntSide`] that is eligible for the add/XOR/case transform scan.
#[derive(Copy, Clone)]
pub(super) struct TransformSide<T> {
    pub(super) side: IntSide<T>,
    /// Both logged operands are ASCII letters, so case folding may apply.
    pub(super) check_case: bool,
}

pub(super) type TransformSides<T> = [Option<TransformSide<T>>; 2];

#[inline]
fn detect_int_transform<T: RedQueenInt>(
    pat: T,
    o_pat: T,
    rep: T,
    b_val: T,
    o_b_val: T,
    check_case: bool,
) -> Option<T> {
    // Add/sub offset: `pat == b_val + diff` and `o_pat == o_b_val + diff`.
    let add_diff = pat.wrapping_sub(b_val);
    if add_diff != T::zero() && o_pat.wrapping_sub(o_b_val) == add_diff {
        return Some(rep.wrapping_sub(add_diff));
    }

    // XOR mask: `pat == b_val ^ diff` and `o_pat == o_b_val ^ diff`.
    let xor_diff = pat.bitxor(b_val);
    if xor_diff != T::zero() && o_pat.bitxor(o_b_val) == xor_diff {
        return Some(rep.bitxor(xor_diff));
    }

    // ASCII case folding (only when both pattern and input bytes are ASCII letters).
    if check_case && b_val.all_ascii_alpha() && o_b_val.all_ascii_alpha() {
        if b_val.to_ascii_lowercase() == pat && o_b_val.to_ascii_lowercase() == o_pat {
            let cand = rep.to_ascii_uppercase();
            if cand != b_val {
                return Some(cand);
            }
        }
        if b_val.to_ascii_uppercase() == pat && o_b_val.to_ascii_uppercase() == o_pat {
            let cand = rep.to_ascii_lowercase();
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
    sides: &TransformSides<T>,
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
    let orig_le = orig.swap_bytes();
    let new_le = new.swap_bytes();
    let window_palindrome = orig_le == orig && new_le == new;
    let mut outcome = OffsetOutcome::default();

    'sides: for TransformSide { side, check_case } in sides.iter().flatten() {
        let be_repl = detect_int_transform(side.pat, side.o_pat, side.rep, orig, new, *check_case)
            .filter(|&r| r != orig);
        let le_repl = if window_palindrome {
            // Same BE/LE input window yields the same `repl`; skip LE when its bytes are identical.
            be_repl.filter(|&r| r.swap_bytes() != r)
        } else {
            detect_int_transform(side.pat, side.o_pat, side.rep, orig_le, new_le, *check_case)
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
    sides: &TransformSides<T>,
    windows: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    ctx.index.ensure_u16_delta_index(ctx.orig, ctx.new, windows);
    let mut hits = core::mem::take(&mut ctx.index.u16_delta_index.hits);
    hits.clear();
    for TransformSide { side, check_case } in sides.iter().flatten() {
        ctx.index.u16_delta_index.collect_side(
            side.pat.filter_key() as u16,
            side.o_pat.filter_key() as u16,
            *check_case,
            &mut hits,
        );
    }
    hits.sort_unstable();
    hits.dedup();
    let mut taint_idx = 0usize;
    let res = hits
        .iter()
        .try_for_each(|&off| {
            match check_transform_window(ctx, sides, off as usize, &mut taint_idx, state, sink) {
                Ok(true) => Ok(()),
                Ok(false) => Err(None),
                Err(err) => Err(Some(err)),
            }
        })
        .or_else(|stop| stop.map_or(Ok(()), Err));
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
    let mut sides: TransformSides<T> = sides.map(|side| {
        side.map(|side| TransformSide {
            side,
            check_case: side.pat.all_ascii_alpha() && side.o_pat.all_ascii_alpha(),
        })
    });

    if T::WIDTH == 2 {
        let windows = ctx.index.count_changed_windows(2, ctx.input_len);
        if windows > U16_DELTA_INDEX_MIN_WINDOWS {
            return scan_u16_transforms_indexed(ctx, &sides, windows, state, sink);
        }
    }

    let filter = ctx.index.transform_filter::<T>(ctx.orig, ctx.new);
    sides = sides.map(|s| s.filter(|t| filter.may_match(t.side.pat, t.side.o_pat, t.check_case)));
    if sides.iter().all(Option::is_none) {
        return Ok(());
    }

    let mut taint_idx = 0usize;
    ctx.index
        .for_each_changed_window(T::WIDTH, ctx.input_len, |off| {
            check_transform_window(ctx, &sides, off, &mut taint_idx, state, sink)
        })
}

/// Emits a non-no-op, size-bounded splice for a formatted `ascii2num` value.
fn emit_ascii_bytes<S: RedQueenSink>(
    ctx: &PassContext<'_>,
    span: AsciiIntSpan,
    repl_bytes: &[u8],
    outcome: &mut OffsetOutcome,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let start = span.start as usize;
    let slen = usize::from(span.len);
    let end = start + slen;
    if repl_bytes == &ctx.orig[start..end] {
        return Ok(());
    }
    let new_len = (ctx.orig.len() - slen).saturating_add(repl_bytes.len());
    if new_len <= ctx.max_size {
        outcome.emit_splice(sink, start..end, repl_bytes, state)?;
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
    let Some(val_u64) = val.as_u64_for_ascii() else {
        return Ok(());
    };
    let mut fmt_buf = StackBuf::<40>::new();
    let ok = if span.is_hex {
        if span.upper_hex {
            write!(fmt_buf, "{val_u64:X}").is_ok()
        } else {
            write!(fmt_buf, "{val_u64:x}").is_ok()
        }
    } else if span.is_neg {
        val.format_signed(&mut fmt_buf)
    } else {
        write!(fmt_buf, "{val_u64}").is_ok()
    };
    if ok {
        emit_ascii_bytes(ctx, span, fmt_buf.as_bytes(), outcome, state, sink)?;
    }
    if !outcome.should_stop(ctx.cfg, *state)
        && !span.is_hex
        && !span.is_neg
        && val.is_negative_signed()
    {
        let mut signed_buf = StackBuf::<40>::new();
        if val.format_signed(&mut signed_buf) {
            emit_ascii_bytes(ctx, span, signed_buf.as_bytes(), outcome, state, sink)?;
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
    let arith_repl = ctx
        .cfg
        .enable_arith
        .then_some(side.attr)
        .and_then(CmpAttr::arith_step)
        .and_then(|step| side.rep.compute_arith_repl(step))
        .filter(|&r| r != side.rep);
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
        let start = span.start as usize;
        let slen = usize::from(span.len);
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
    cmp: IntCmp<T>,
    sink: &mut S,
) -> Result<bool, Error> {
    let sides = cmp.sides();
    if cmp.orig_v0 == cmp.orig_v1 || !sides.iter().any(IntSide::is_tainted) || ctx.input_len == 0 {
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
            let arith_repl = ctx
                .cfg
                .enable_arith
                .then_some(side.attr)
                .and_then(CmpAttr::arith_step)
                .and_then(|step| side.rep.compute_arith_repl(step))
                .filter(|&r| r != side.rep && r != side.pat);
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
            let mut transform_sides = [None; 2];
            for ((slot, side), direct) in transform_sides.iter_mut().zip(sides).zip(direct) {
                if side.is_tainted()
                    && !direct
                    && side.rep_is_stable
                    && side.attr.allows_transforms()
                {
                    *slot = Some(side);
                }
            }
            scan_int_transforms(ctx, transform_sides, &mut state, sink)?;
        }

        if !ctx.index.ascii_ints.is_empty() && T::zero().as_u64_for_ascii().is_some() {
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
    if orig_v0 == new_v0 && check_if_text(orig_v0, len).size() == len {
        try_add_autotokens(&mut |t| sink.add_autotoken(t), orig_v0, len);
    }
    if orig_v1 == new_v1 && check_if_text(orig_v1, len).size() == len {
        try_add_autotokens(&mut |t| sink.add_autotoken(t), orig_v1, len);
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
        let (ov0, ov1) = orig_s[i];
        let (nv0, nv1) = new_s[i];
        let found = scan_int_indexed(
            ctx,
            IntCmp {
                orig_v0: ov0,
                orig_v1: ov1,
                new_v0: nv0,
                new_v1: nv1,
                attribute,
            },
            sink,
        )?;
        if T::ADD_AUTOTOKENS && !found {
            try_add_int_autotokens(
                sink,
                ov0.to_ne_bytes().as_ref(),
                ov1.to_ne_bytes().as_ref(),
                nv0.to_ne_bytes().as_ref(),
                nv1.to_ne_bytes().as_ref(),
                hshape.min(T::WIDTH),
            );
        }
    }
    Ok(())
}
