//! Typed comparison attributes and integer comparison scanning (`u16`/`u32`/`u64`/`u128`,
//! including non-power-of-two byte widths from `header.shape()`).

use core::{
    fmt::{self, Write as _},
    ops::{BitAnd, BitXor, Not, Shl, Shr, Sub},
};

use super::{
    OffsetOutcome, PassContext, RedQueenSink, ScanState,
    dedup::SeenCmps,
    index::{AsciiIntSpan, U16_DELTA_INDEX_MIN_WINDOWS},
    rtn::try_add_autotokens,
    scan_anchored_positions, taint_len_at,
};
use crate::{Error, mutators::token_mutations::check_if_text};

/// Direction of the `+1`/`-1` boundary-crossing step for an ordered comparison.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum ArithDir {
    Greater,
    Lesser,
}

/// Arithmetic adjustment derived from a [`CmpAttr`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum ArithStep {
    Int(ArithDir),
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
    /// Only unordered or equality integer comparisons (`0` or `EQUAL`) allow transform scans.
    #[inline]
    pub(super) const fn allows_transforms(self) -> bool {
        self.0 <= Self::EQUAL
    }
    /// Swaps operand perspective (`>` <-> `<`), preserving `EQUAL`, `FP`, and higher bits.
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
        let (gt, lt) = ((self.0 & Self::GREATER) != 0, (self.0 & Self::LESSER) != 0);
        if !gt && !lt {
            return None;
        }
        let dir = if gt == ((self.0 & Self::EQUAL) != 0) {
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
/// and arithmetic passes.
pub(super) trait RedQueenInt:
    Copy
    + Eq
    + BitAnd<Output = Self>
    + BitXor<Output = Self>
    + Not<Output = Self>
    + Shl<usize, Output = Self>
    + Shr<usize, Output = Self>
    + Sub<Output = Self>
{
    const WIDTH: usize = size_of::<Self>();
    const FILTER_SLOT: usize = Self::WIDTH.trailing_zeros() as usize - 1;
    const ADD_AUTOTOKENS: bool = Self::WIDTH >= 4;
    const ALLOW_ARITH: bool = Self::WIDTH >= 4;
    const ZERO: Self;
    const ONE: Self;
    type Bytes: AsRef<[u8]>;

    fn read_be_width(buf: &[u8], off: usize, w: usize) -> Self;
    fn to_be_bytes(self) -> Self::Bytes;
    fn swap_bytes(self) -> Self;
    fn wrapping_add(self, rhs: Self) -> Self;
    fn wrapping_sub(self, rhs: Self) -> Self;
    fn map_bytes(self, f: fn(u8) -> u8) -> Self;
    fn clear_case_bits(self) -> Self;
    fn filter_key(self) -> u64;
    fn float_arith(self, dir: ArithDir) -> Option<Self>;
    fn as_u64(self) -> Option<u64>;
    fn from_u64_masked(v: u64) -> Self;
    fn insert_seen(
        dedup: &mut SeenCmps,
        width: u8,
        attr: CmpAttr,
        orig: [Self; 2],
        new: [Self; 2],
    ) -> bool;

    #[inline]
    fn read_be(buf: &[u8], off: usize) -> Self {
        Self::read_be_width(buf, off, Self::WIDTH)
    }

    #[inline]
    fn width_mask(w: usize) -> Self {
        if w >= Self::WIDTH {
            !Self::ZERO
        } else {
            (Self::ONE << (w * 8)) - Self::ONE
        }
    }
    /// Reverses the active low `w` bytes (assumes upper `WIDTH - w` bytes are zero).
    #[inline]
    fn swap_width_bytes(self, w: usize) -> Self {
        self.swap_bytes() >> ((Self::WIDTH - w) * 8)
    }
    #[inline]
    fn read_le_width(buf: &[u8], off: usize, w: usize) -> Self {
        Self::read_be_width(buf, off, w).swap_width_bytes(w)
    }
    #[inline]
    fn to_le_bytes(self) -> Self::Bytes {
        self.swap_bytes().to_be_bytes()
    }
    #[inline]
    fn to_ascii_lowercase(self) -> Self {
        self.map_bytes(|b| b.to_ascii_lowercase())
    }
    #[inline]
    fn to_ascii_uppercase(self) -> Self {
        self.map_bytes(|b| b.to_ascii_uppercase())
    }
    #[inline]
    fn all_ascii_alpha(self) -> bool {
        self.all_ascii_alpha_width(Self::WIDTH)
    }
    #[inline]
    fn all_ascii_alpha_width(self, w: usize) -> bool {
        self.to_be_bytes().as_ref()[Self::WIDTH - w..]
            .iter()
            .all(u8::is_ascii_alphabetic)
    }
    #[inline]
    fn compute_arith_repl(self, step: ArithStep, w: usize) -> Option<Self> {
        if !Self::ALLOW_ARITH {
            return None;
        }
        match step {
            ArithStep::Int(ArithDir::Greater) => {
                Some(self.wrapping_add(Self::ONE) & Self::width_mask(w))
            }
            ArithStep::Int(ArithDir::Lesser) => {
                Some(self.wrapping_sub(Self::ONE) & Self::width_mask(w))
            }
            ArithStep::Float(dir) if w == Self::WIDTH => self.float_arith(dir),
            ArithStep::Float(_) => None,
        }
    }
    #[inline]
    fn as_ascii_vals(self, w: usize) -> Option<(u64, i64)> {
        let u = self.as_u64()?;
        let shift = 64 - w.min(8) * 8;
        Some((u, (u << shift).cast_signed() >> shift))
    }
}

macro_rules! impl_rq_int {
    ($ty:ty, $fk:expr, $flt:expr, $u64:expr, $from:expr, $seen:expr) => {
        impl RedQueenInt for $ty {
            const ZERO: Self = 0;
            const ONE: Self = 1;
            type Bytes = [u8; size_of::<$ty>()];

            #[inline]
            fn read_be_width(buf: &[u8], off: usize, w: usize) -> Self {
                const W: usize = size_of::<$ty>();
                if w == W {
                    Self::from_be_bytes(buf[off..off + W].try_into().unwrap())
                } else {
                    let mut b = [0u8; W];
                    b[W - w..].copy_from_slice(&buf[off..off + w]);
                    Self::from_be_bytes(b)
                }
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
            fn wrapping_add(self, rhs: Self) -> Self {
                Self::wrapping_add(self, rhs)
            }
            #[inline]
            fn wrapping_sub(self, rhs: Self) -> Self {
                Self::wrapping_sub(self, rhs)
            }
            #[inline]
            fn map_bytes(self, f: fn(u8) -> u8) -> Self {
                Self::from_ne_bytes(Self::to_ne_bytes(self).map(f))
            }
            #[inline]
            fn clear_case_bits(self) -> Self {
                self & !<$ty>::from_ne_bytes([0x20; size_of::<$ty>()])
            }
            #[inline]
            fn filter_key(self) -> u64 {
                ($fk as fn($ty) -> u64)(self)
            }
            #[inline]
            fn float_arith(self, d: ArithDir) -> Option<Self> {
                ($flt as fn($ty, ArithDir) -> Option<$ty>)(self, d)
            }
            #[inline]
            fn as_u64(self) -> Option<u64> {
                ($u64 as fn($ty) -> Option<u64>)(self)
            }
            #[inline]
            fn from_u64_masked(v: u64) -> Self {
                ($from as fn(u64) -> $ty)(v)
            }
            #[inline]
            fn insert_seen(
                dedup: &mut SeenCmps,
                width: u8,
                attr: CmpAttr,
                orig: [Self; 2],
                new: [Self; 2],
            ) -> bool {
                ($seen as fn(&mut SeenCmps, u8, CmpAttr, [$ty; 2], [$ty; 2]) -> bool)(
                    dedup, width, attr, orig, new,
                )
            }
        }
    };
}

fn seen_u64<T: Into<u64>>(
    dedup: &mut SeenCmps,
    width: u8,
    attr: CmpAttr,
    orig: [T; 2],
    new: [T; 2],
) -> bool {
    dedup.insert_int64(width, attr, orig.map(Into::into), new.map(Into::into))
}

fn step_f32(b: u32, d: ArithDir) -> u32 {
    (f32::from_bits(b) + if d == ArithDir::Greater { 1.0 } else { -1.0 }).to_bits()
}
fn step_f64(b: u64, d: ArithDir) -> u64 {
    (f64::from_bits(b) + if d == ArithDir::Greater { 1.0 } else { -1.0 }).to_bits()
}
fn mix_u128(v: u128) -> u64 {
    (v as u64) ^ ((v >> 64) as u64).rotate_left(17)
}

impl_rq_int!(
    u16,
    u64::from,
    |_, _| None,
    |v| Some(u64::from(v)),
    |v| v as u16,
    seen_u64
);
impl_rq_int!(
    u32,
    u64::from,
    |b, d| Some(step_f32(b, d)),
    |v| Some(u64::from(v)),
    |v| v as u32,
    seen_u64
);
impl_rq_int!(
    u64,
    |v| v,
    |b, d| Some(step_f64(b, d)),
    Some,
    |v| v,
    seen_u64
);
impl_rq_int!(
    u128,
    mix_u128,
    |_, _| None,
    |_| None,
    u128::from,
    SeenCmps::insert_int128
);

/// Stack-allocated formatter for `ascii2num` replacements (zero heap allocations).
#[derive(Default)]
struct StackBuf {
    buf: [u8; 24],
    len: usize,
}

impl fmt::Write for StackBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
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
    pub(super) fn read_width<T: RedQueenInt>(self, buf: &[u8], off: usize, w: usize) -> T {
        match self {
            Self::Big => T::read_be_width(buf, off, w),
            Self::Little => T::read_le_width(buf, off, w),
        }
    }

    #[inline]
    pub(super) fn encode<T: RedQueenInt>(self, val: T) -> T::Bytes {
        match self {
            Self::Big => val.to_be_bytes(),
            Self::Little => val.to_le_bytes(),
        }
    }

    /// Slices the active `w` bytes out of an encoded `T::Bytes` buffer.
    #[inline]
    pub(super) fn slice(self, raw: &[u8], w: usize) -> &[u8] {
        match self {
            Self::Big => &raw[raw.len() - w..],
            Self::Little => &raw[..w],
        }
    }
}

/// One direction of an integer comparison: find `pat` (colorized into `o_pat`) and emit `rep`.
#[derive(Copy, Clone)]
pub(super) struct IntSide<T> {
    pub(super) pat: T,
    pub(super) o_pat: T,
    pub(super) rep: T,
    pub(super) rep_is_stable: bool,
    pub(super) attr: CmpAttr,
    pub(super) check_case: bool,
    /// Whether the operand was found in the input as is.
    pub(super) has_direct_match: bool,
}

impl<T: RedQueenInt> IntSide<T> {
    #[inline]
    fn pair(orig: [T; 2], new: [T; 2], attr: CmpAttr) -> [Self; 2] {
        let mk = |pat, o_pat, rep, o_rep, attr| Self {
            pat,
            o_pat,
            rep,
            rep_is_stable: rep == o_rep,
            attr,
            check_case: false,
            has_direct_match: false,
        };
        [
            mk(orig[0], new[0], orig[1], new[1], attr),
            mk(orig[1], new[1], orig[0], new[0], attr.swapped()),
        ]
    }

    #[inline]
    pub(super) const fn untainted(pat: T, rep: T) -> Self {
        Self {
            pat,
            o_pat: pat,
            rep,
            rep_is_stable: true,
            attr: CmpAttr::from_raw(0),
            check_case: false,
            has_direct_match: false,
        }
    }

    #[inline]
    fn with_case_flag(mut self, w: usize) -> Self {
        self.check_case = self.pat.all_ascii_alpha_width(w) && self.o_pat.all_ascii_alpha_width(w);
        self
    }

    #[inline]
    fn is_tainted(&self) -> bool {
        self.pat != self.o_pat
    }

    #[inline]
    fn arith_repl(&self, enable_arith: bool, w: usize) -> Option<T> {
        enable_arith
            .then_some(self.attr)
            .and_then(CmpAttr::arith_step)
            .and_then(|step| self.rep.compute_arith_repl(step, w))
            .filter(|&r| r != self.rep)
    }
}

/// Replacements for `b_val` that undo each transform mapping it to `side.pat` in both runs: ASCII
/// lower- and uppercasing, and adding or XOR-ing a constant.
///
/// Several can explain the same values (for example `x + 1` and `x ^ 1`), so all are returned.
/// After a direct match only case changes are tried: they need equal text, while many binary
/// windows share an add or XOR delta.
#[inline]
fn invert_int_transforms<T: RedQueenInt>(
    side: IntSide<T>,
    b_val: T,
    o_b_val: T,
    w: usize,
    mask: T,
) -> [Option<T>; 4] {
    let is_alpha =
        side.check_case && b_val.all_ascii_alpha_width(w) && o_b_val.all_ascii_alpha_width(w);
    let is_case = |f: fn(T) -> T| is_alpha && f(b_val) == side.pat && f(o_b_val) == side.o_pat;
    let is_shifted = !side.has_direct_match;
    let added = side.pat.wrapping_sub(b_val) & mask;
    let xored = side.pat ^ b_val;
    [
        is_case(T::to_ascii_lowercase).then(|| side.rep.to_ascii_uppercase()),
        is_case(T::to_ascii_uppercase).then(|| side.rep.to_ascii_lowercase()),
        (is_shifted && side.o_pat.wrapping_sub(o_b_val) & mask == added)
            .then(|| side.rep.wrapping_sub(added) & mask),
        (is_shifted && side.o_pat ^ o_b_val == xored).then(|| side.rep ^ xored),
    ]
}

/// Parameters controlling direct BE/LE scanning for one integer side.
#[derive(Copy, Clone)]
struct DirectScanOpts<T> {
    arith_repls: [Option<T>; 2],
    w: usize,
    order: ByteOrder,
    /// Skip palindromic replacements on the LE pass when the pattern itself is palindromic,
    /// since the preceding BE pass already emitted the identical bytes.
    skip_pal_repls: bool,
    /// True on the BE pass when the pattern is palindromic and a distinct LE candidate follows.
    has_distinct_le: bool,
}

/// Direct BE/LE scan for one operand direction using the rarest byte in the active `w` bytes.
fn scan_int_direct<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: IntSide<T>,
    opts: DirectScanOpts<T>,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<bool, Error> {
    let mut matched_any = false;
    let pat_buf = opts.order.encode(side.pat);
    let (best_k, positions) = ctx
        .index
        .rarest_byte(opts.order.slice(pat_buf.as_ref(), opts.w));

    scan_anchored_positions(
        ctx,
        positions,
        best_k,
        opts.w,
        state,
        sink,
        |off, _taint_len, state, sink| {
            let (b_val, o_b_val): (T, T) = (
                opts.order.read_width(ctx.orig, off, opts.w),
                opts.order.read_width(ctx.new, off, opts.w),
            );
            if b_val != side.pat || o_b_val != side.o_pat {
                return Ok(true);
            }

            let mut outcome = OffsetOutcome::default();
            for repl in [Some(side.rep), opts.arith_repls[0], opts.arith_repls[1]]
                .into_iter()
                .flatten()
                .filter(|&r| {
                    r != b_val && (!opts.skip_pal_repls || r.swap_width_bytes(opts.w) != r)
                })
            {
                if outcome.should_stop(ctx.cfg, *state) {
                    break;
                }
                let patch = opts.order.encode(repl);
                outcome.emit_overwrite(
                    sink,
                    off,
                    opts.order.slice(patch.as_ref(), opts.w),
                    state,
                )?;
            }
            if opts.has_distinct_le && !outcome.should_stop(ctx.cfg, *state) && sink.is_stopped() {
                outcome.truncated = true;
            }
            if outcome.completed(1) {
                matched_any = true;
            }
            Ok(!outcome.should_stop(ctx.cfg, *state))
        },
    )?;
    Ok(matched_any)
}

/// Checks every side against the `w`-byte window at `off` in both byte orders.
#[inline]
pub(super) fn check_transform_window<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    sides: &[Option<IntSide<T>>; 2],
    w: usize,
    off: usize,
    taint_idx: &mut usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<bool, Error> {
    if ctx.cfg.should_stop(sink, state.solved) {
        return Ok(false);
    }
    if off + w > ctx.input_len || taint_len_at(ctx.taint, taint_idx, off, ctx.input_len) < w {
        return Ok(true);
    }
    let (orig, new) = (
        T::read_be_width(ctx.orig, off, w),
        T::read_be_width(ctx.new, off, w),
    );
    if orig == new {
        return Ok(true);
    }
    let (orig_le, new_le) = (orig.swap_width_bytes(w), new.swap_width_bytes(w));
    let mask = T::width_mask(w);
    let mut outcome = OffsetOutcome::default();

    'sides: for &side in sides.iter().flatten() {
        if [(orig, new), (orig_le, new_le)].contains(&(side.pat, side.o_pat)) {
            continue;
        }
        let repls = [
            invert_int_transforms(side, orig, new, w, mask),
            invert_int_transforms(side, orig_le, new_le, w, mask)
                .map(|repl| repl.map(|r| r.swap_width_bytes(w))),
        ];
        let repls = repls.as_flattened();
        for (i, repl) in repls.iter().enumerate() {
            let Some(repl) = repl.filter(|&r| r != orig && !repls[..i].contains(&Some(r))) else {
                continue;
            };
            let patch = ByteOrder::Big.encode(repl);
            outcome.emit_overwrite(sink, off, ByteOrder::Big.slice(patch.as_ref(), w), state)?;
            if outcome.should_stop(ctx.cfg, *state) {
                break 'sides;
            }
        }
    }
    Ok(!outcome.finish(1, ctx.cfg, state) && !sink.is_stopped())
}

fn scan_u16_transforms_indexed<T: RedQueenInt, S: RedQueenSink>(
    ctx: &mut PassContext<'_>,
    sides: &[Option<IntSide<T>>; 2],
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    ctx.index.ensure_u16_delta_index(ctx.orig, ctx.new);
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
    let mut ti = 0;
    let res = (|| {
        for &off in &hits {
            if !check_transform_window(ctx, sides, T::WIDTH, off as usize, &mut ti, state, sink)? {
                break;
            }
        }
        Ok(())
    })();
    ctx.index.u16_delta_index.hits = hits;
    res
}

/// Transform scan (add/sub, XOR, ASCII case) accelerated by the lazy register-blocked delta filter
/// (and exact 65,536-bucket index for large `u16` inputs) on full-width compares, falling back to
/// direct changed-window scanning for non-power-of-two `w`.
pub(super) fn scan_int_transforms<T: RedQueenInt, S: RedQueenSink>(
    ctx: &mut PassContext<'_>,
    sides: [Option<IntSide<T>>; 2],
    w: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    if sides.iter().all(Option::is_none) || ctx.index.changed_runs.is_empty() {
        return Ok(());
    }
    let mut sides = sides.map(|s| s.map(|s| s.with_case_flag(w)));

    if w == T::WIDTH {
        if T::WIDTH == 2 && ctx.index.changed_u16_windows > U16_DELTA_INDEX_MIN_WINDOWS {
            return scan_u16_transforms_indexed(ctx, &sides, state, sink);
        }
        let filter = ctx.index.transform_filter::<T>(ctx.orig, ctx.new);
        sides = sides.map(|s| s.filter(|s| filter.may_match(s.pat, s.o_pat, s.check_case)));
        if sides.iter().all(Option::is_none) {
            return Ok(());
        }
    }

    let mut ti = 0;
    for range in ctx.index.changed_window_ranges(w, ctx.input_len) {
        for off in range {
            if !check_transform_window(ctx, &sides, w, off, &mut ti, state, sink)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Formats and emits `ascii2num` candidate(s) for a matched decimal/signed/hex span, using
/// zero-allocation in-place overwrite when the formatted replacement preserves span length.
fn emit_ascii_value<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    span: AsciiIntSpan,
    val: T,
    w: usize,
    outcome: &mut OffsetOutcome,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let Some((val_u64, val_i64)) = val.as_ascii_vals(w) else {
        return Ok(());
    };
    let (start, slen) = (span.start as usize, usize::from(span.len));
    let mut emit = |args: fmt::Arguments<'_>| -> Result<(), Error> {
        if outcome.should_stop(ctx.cfg, *state) {
            return Ok(());
        }
        let mut buf = StackBuf::default();
        buf.write_fmt(args)
            .expect("u64/i64 fits in 24-byte StackBuf");
        let b = &buf.buf[..buf.len];
        if b.len() == slen {
            outcome.emit_overwrite_if_changed(ctx, sink, start, b, state)
        } else {
            outcome.emit_splice_if_fits(ctx, sink, start..start + slen, b, state)
        }
    };

    if span.is_hex {
        if span.upper_hex {
            emit(format_args!("{val_u64:X}"))?;
        } else {
            emit(format_args!("{val_u64:x}"))?;
        }
    } else if span.is_neg {
        emit(format_args!("{val_i64}"))?;
    } else {
        emit(format_args!("{val_u64}"))?;
        if val_i64 < 0 {
            emit(format_args!("{val_i64}"))?;
        }
    }
    Ok(())
}

/// Matches pre-scanned decimal/signed/hex tokens against one integer side in `O(num_ascii_ints)`.
pub(super) fn scan_int_ascii_side<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: IntSide<T>,
    arith_repls: [Option<T>; 2],
    w: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<(), Error> {
    let mask = T::width_mask(w);
    let mut taint_idx = 0usize;
    for &span in &ctx.index.ascii_ints {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        if (T::from_u64_masked(span.orig_val) & mask) != side.pat
            || (T::from_u64_masked(span.new_val) & mask) != side.o_pat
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
        for repl in [Some(side.rep), arith_repls[0], arith_repls[1]]
            .into_iter()
            .flatten()
        {
            emit_ascii_value(ctx, span, repl, w, &mut outcome, state, sink)?;
        }
        if outcome.finish(1, ctx.cfg, state) {
            break;
        }
    }
    Ok(())
}

/// Direct BE/LE scan for one side, skipping redundant byte order and duplicate palindromic
/// replacements when the pattern is palindromic.
pub(super) fn scan_int_side_direct<T: RedQueenInt, S: RedQueenSink>(
    ctx: &PassContext<'_>,
    side: IntSide<T>,
    arith_repls: [Option<T>; 2],
    w: usize,
    state: &mut ScanState,
    sink: &mut S,
) -> Result<bool, Error> {
    let pat_pal =
        side.pat.swap_width_bytes(w) == side.pat && side.o_pat.swap_width_bytes(w) == side.o_pat;
    let rep_pal = side.rep.swap_width_bytes(w) == side.rep
        && arith_repls
            .iter()
            .flatten()
            .all(|&r| r.swap_width_bytes(w) == r);
    let orders: &[ByteOrder] = if pat_pal && rep_pal {
        &[ByteOrder::Big]
    } else {
        &[ByteOrder::Big, ByteOrder::Little]
    };
    let mut matched = false;
    for &order in orders {
        if ctx.cfg.should_stop(sink, state.solved) {
            break;
        }
        let opts = DirectScanOpts {
            arith_repls,
            w,
            order,
            skip_pal_repls: order == ByteOrder::Little && pat_pal,
            has_distinct_le: order == ByteOrder::Big && pat_pal && !rep_pal,
        };
        matched |= scan_int_direct(ctx, side, opts, state, sink)?;
    }
    state.found |= matched;
    Ok(matched)
}

/// Unified integer comparison scanner for `u16`, `u32`, `u64`, and `u128`.
fn scan_int_indexed<T: RedQueenInt, S: RedQueenSink>(
    ctx: &mut PassContext<'_>,
    orig: [T; 2],
    new: [T; 2],
    w: usize,
    attribute: CmpAttr,
    sink: &mut S,
) -> Result<bool, Error> {
    let mask = T::width_mask(w);
    let (orig, new) = (orig.map(|v| v & mask), new.map(|v| v & mask));
    let sides = IntSide::pair(orig, new, attribute);
    if orig[0] == orig[1] || !sides.iter().any(IntSide::is_tainted) || ctx.input_len == 0 {
        return Ok(false);
    }

    // Pass 1: direct matches (both BE and LE) in O(hits).
    let mut state = ScanState::default();
    let mut direct = [false; 2];
    if ctx.input_len >= w {
        for (side, direct) in sides.iter().zip(&mut direct) {
            if !side.is_tainted() {
                continue;
            }
            let arith_repl = side
                .arith_repl(ctx.cfg.enable_arith, w)
                .filter(|&r| r != side.pat);
            *direct = scan_int_side_direct(ctx, *side, [arith_repl, None], w, &mut state, sink)?;
        }
    }

    // Pass 2: transforms (add/sub, XOR, ASCII case) + `ascii2num` when enabled.
    if ctx.cfg.enable_transform && !ctx.cfg.should_stop(sink, state.solved) {
        if ctx.input_len >= w {
            let mut side_idx = 0;
            let x_sides = sides.map(|mut s| {
                s.has_direct_match = direct[side_idx];
                side_idx += 1;
                (s.is_tainted() && s.rep_is_stable && s.attr.allows_transforms()).then_some(s)
            });
            scan_int_transforms(ctx, x_sides, w, &mut state, sink)?;
        }

        if !ctx.index.ascii_ints.is_empty() && T::ZERO.as_u64().is_some() {
            for side in sides {
                if side.is_tainted()
                    && side.rep_is_stable
                    && !side.attr.is_fp()
                    && !ctx.cfg.should_stop(sink, state.solved)
                {
                    let arith = side.arith_repl(ctx.cfg.enable_arith, w);
                    scan_int_ascii_side(ctx, side, [arith, None], w, &mut state, sink)?;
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
    dedup: &mut SeenCmps,
    sink: &mut S,
) -> Result<(), Error> {
    let w = hshape.clamp(1, T::WIDTH);
    let mask = T::width_mask(w);
    for i in 0..orig_s.len().min(new_s.len()) {
        if sink.is_stopped() {
            break;
        }
        if new_s[..i].contains(&new_s[i]) {
            continue;
        }
        let (orig, new) = (orig_s[i], new_s[i]);
        let (o0, o1) = (orig.0 & mask, orig.1 & mask);
        let (n0, n1) = (new.0 & mask, new.1 & mask);
        if o0 == o1 {
            if T::ADD_AUTOTOKENS {
                let (ob0, ob1) = (orig.0.to_le_bytes(), orig.1.to_le_bytes());
                let (nb0, nb1) = (new.0.to_le_bytes(), new.1.to_le_bytes());
                try_add_int_autotokens(
                    sink,
                    &ob0.as_ref()[..w],
                    &ob1.as_ref()[..w],
                    &nb0.as_ref()[..w],
                    &nb1.as_ref()[..w],
                    w,
                );
            }
            continue;
        }
        if !T::ADD_AUTOTOKENS && o0 == n0 && o1 == n1 {
            continue;
        }
        if !T::insert_seen(dedup, w as u8, attribute, [o0, o1], [n0, n1]) {
            continue;
        }
        let found = scan_int_indexed(ctx, [o0, o1], [n0, n1], w, attribute, sink)?;
        if T::ADD_AUTOTOKENS && !found {
            let (ob0, ob1) = (orig.0.to_le_bytes(), orig.1.to_le_bytes());
            let (nb0, nb1) = (new.0.to_le_bytes(), new.1.to_le_bytes());
            try_add_int_autotokens(
                sink,
                &ob0.as_ref()[..w],
                &ob1.as_ref()[..w],
                &nb0.as_ref()[..w],
                &nb1.as_ref()[..w],
                w,
            );
        }
    }
    Ok(())
}
