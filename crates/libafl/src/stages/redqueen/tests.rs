use alloc::{vec, vec::Vec};
use core::ops::Range;

use libafl_bolts::{
    HasLen,
    rands::{Rand, StdRand},
};

use super::{
    AflppRedQueenStage, CandidateAction, FirstByteIndex, MAX_RETAINED_SCRATCH_BYTES, PassContext,
    RedQueenConfig, RedQueenSink, ScanState,
    index::{
        MAX_RETAINED_ASCII_INTS, MAX_RETAINED_BLOOM_WORDS, MAX_RETAINED_CHANGED_RUNS,
        MAX_RETAINED_INDEX_OFFSETS, MAX_RETAINED_U16_DELTA_ENTRIES, MAX_RETAINED_U16_DELTA_HITS,
        U16_DELTA_INDEX_MIN_WINDOWS, U16DeltaIndex,
    },
    int::{
        ArithDir, ArithStep, ByteOrder, CmpAttr, IntSide, RedQueenInt, check_transform_window,
        scan_int_transforms, try_add_int_autotokens,
    },
    rtn::try_add_autotokens,
    taint_len_at,
};
use crate::{
    Error, HasMetadata,
    corpus::{Corpus, CorpusId, HasCurrentCorpusId, InMemoryCorpus, Testcase},
    fuzzer::{Evaluator, ExecuteInputResult},
    inputs::{BytesInput, HasMutatorBytes, Input, ResizableMutator},
    mutators::{AflppRedQueen, MultiMutator, token_mutations::Tokens},
    observers::cmp::{AflppCmpLogHeader, AflppCmpValuesMetadata, CmpValues, CmplogBytes},
    stages::{Restartable, Stage, TaintMetadata},
    state::{HasCorpus, HasMaxSize, StdState},
};

type TestState<I> = StdState<InMemoryCorpus<I>, I, StdRand, InMemoryCorpus<I>>;

struct Eval<F>(F);

impl<E, EM, F, I, S> Evaluator<E, EM, I, S> for Eval<F>
where
    F: FnMut(&mut S, &I) -> Result<ExecuteInputResult, Error>,
{
    fn evaluate_filtered(
        &mut self,
        state: &mut S,
        _: &mut E,
        _: &mut EM,
        input: &I,
    ) -> Result<(ExecuteInputResult, Option<CorpusId>), Error> {
        Ok((self.0(state, input)?, None))
    }

    fn evaluate_input(
        &mut self,
        _: &mut S,
        _: &mut E,
        _: &mut EM,
        _: &I,
    ) -> Result<(ExecuteInputResult, Option<CorpusId>), Error> {
        unreachable!()
    }

    fn add_input(&mut self, _: &mut S, _: &mut E, _: &mut EM, _: I) -> Result<CorpusId, Error> {
        unreachable!()
    }

    fn add_disabled_input(&mut self, _: &mut S, _: I) -> Result<CorpusId, Error> {
        unreachable!()
    }
}

struct Cmp(CmpAttr, CmpValues, CmpValues);

impl Cmp {
    fn u32(a: CmpAttr, o: u32, n: u32, t: u32) -> Self {
        Self(
            a,
            CmpValues::U32((o, t, false)),
            CmpValues::U32((n, t, false)),
        )
    }

    fn rhs32(a: CmpAttr, t: u32, o: u32, n: u32) -> Self {
        Self(
            a,
            CmpValues::U32((t, o, false)),
            CmpValues::U32((t, n, false)),
        )
    }

    fn be4(o: [u8; 4], n: [u8; 4], t: [u8; 4], key: u32) -> Self {
        Self::u32(CmpAttr::EQ, be(o) ^ key, be(n) ^ key, be(t) ^ key)
    }

    fn rtn(o: &[u8], n: &[u8], t: &[u8]) -> Self {
        let b = |v| CmpValues::Bytes((CmplogBytes::from_slice(v), CmplogBytes::from_slice(t)));
        Self(CmpAttr::NONE, b(o), b(n))
    }
}

fn be(b: [u8; 4]) -> u32 {
    u32::from_be_bytes(b)
}

fn mk_state<I: Input>(
    inputs: Vec<I>,
    new: &[u8],
    taint: Range<usize>,
    cmps: &[Cmp],
) -> TestState<I> {
    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    unsafe {
        crate::stages::RetryCountRestartHelper::register();
        AflppCmpValuesMetadata::register();
        TaintMetadata::register();
        Tokens::register();
    }
    let mut corpus = InMemoryCorpus::new();
    for input in inputs {
        corpus.add(Testcase::new(input)).unwrap();
    }
    let first = corpus.first().unwrap();
    let mut state = StdState::new(
        StdRand::with_seed(0),
        corpus,
        InMemoryCorpus::new(),
        &mut (),
        &mut (),
    )
    .unwrap();
    state.set_corpus_id(first).unwrap();

    let mut meta = AflppCmpValuesMetadata::new();
    for (idx, Cmp(attr, orig, new)) in cmps.iter().enumerate() {
        let (len, kind) = match orig {
            CmpValues::U8(_) => (1, 0),
            CmpValues::U16(_) => (2, 0),
            CmpValues::U32(_) => (4, 0),
            CmpValues::U64(_) => (8, 0),
            CmpValues::U128(_) => (16, 0),
            CmpValues::Bytes((a, b)) => (a.len().max(b.len()) as u16, 1),
        };
        let header = AflppCmpLogHeader::new_with_raw_value(
            1 | ((len - 1) << 6) | (kind << 11) | (u16::from(attr.raw()) << 12),
        );
        meta.insert_orig_values(idx, header, core::slice::from_ref(orig));
        meta.insert_new_values(idx, core::slice::from_ref(new));
    }
    state.add_metadata(meta);
    state.add_metadata(if new.is_empty() && taint.is_empty() {
        TaintMetadata::default()
    } else {
        TaintMetadata::new(new.to_vec(), vec![taint])
    });
    state
}

/// Runs the stage (with transform + arith) and returns `(candidates, autotokens)`.
/// When `max_count` is `None`, also asserts parity with the legacy `AflppRedQueen` mutator.
fn run_with_tokens(
    orig: &[u8],
    new: &[u8],
    taint: Range<usize>,
    cmps: &[Cmp],
    max_count: Option<usize>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let input = BytesInput::new(orig.to_vec());
    let mut state = mk_state(vec![input.clone()], new, taint, cmps);
    let mut seen = vec![];
    let mut eval = Eval(|_: &mut TestState<BytesInput>, i: &BytesInput| {
        seen.push(i.as_ref().clone());
        Ok(ExecuteInputResult::None)
    });
    AflppRedQueenStage::with_cmplog_options(true, true)
        .with_early_exit_on_find(false)
        .with_max_count(max_count)
        .perform(&mut eval, &mut (), &mut state, &mut ())
        .unwrap();
    let tokens = state
        .metadata_map()
        .get::<Tokens>()
        .map_or_else(Vec::new, |t| t.tokens().to_vec());
    if max_count.is_none() {
        let from_mut: Vec<BytesInput> = AflppRedQueen::with_cmplog_options(true, true)
            .multi_mutate(&mut state, &input, None)
            .unwrap();
        assert!(from_mut.iter().map(AsRef::as_ref).eq(&seen));
    }
    (seen, tokens)
}

fn candidates(orig: &[u8], new: &[u8], taint: Range<usize>, cmps: &[Cmp]) -> Vec<Vec<u8>> {
    run_with_tokens(orig, new, taint, cmps, None).0
}

#[track_caller]
fn check(orig: &[u8], new: &[u8], cmp: Cmp, expected: &[&[u8]]) {
    assert_eq!(candidates(orig, new, 0..orig.len(), &[cmp]), expected);
}

#[track_caller]
fn check_be<const N: usize, T: Copy>(
    orig: [u8; N],
    new: [u8; N],
    cmp: Cmp,
    expected: &[T],
    to_be: fn(T) -> [u8; N],
) {
    let exp: Vec<_> = expected.iter().map(|&v| to_be(v)).collect();
    assert_eq!(candidates(&orig, &new, 0..N, &[cmp]), exp);
}

#[derive(Default)]
struct MockSink {
    writes: Vec<(usize, Vec<u8>)>,
    tokens: Tokens,
}

impl RedQueenSink for MockSink {
    fn emit_overwrite(&mut self, off: usize, patch: &[u8]) -> Result<CandidateAction, Error> {
        self.writes.push((off, patch.to_vec()));
        Ok(CandidateAction::Continue)
    }

    fn emit_splice(&mut self, _: Range<usize>, _: &[u8]) -> Result<CandidateAction, Error> {
        unreachable!()
    }

    fn is_stopped(&self) -> bool {
        false
    }

    fn add_autotoken(&mut self, token: &[u8]) {
        self.tokens.add_token(token);
    }
}

#[test]
fn test_cmp_attr_swapped_and_arith_step() {
    use ArithDir::{Greater, Lesser};
    use ArithStep::{Float, Int};

    let sw_lo: [u8; 8] = [0, 1, 4, 5, 2, 3, 6, 7];
    let dirs = [
        None,
        None,
        Some(Greater),
        Some(Lesser),
        Some(Lesser),
        Some(Greater),
        Some(Greater),
        Some(Lesser),
    ];
    for raw in 0..=u8::MAX {
        let attr = CmpAttr::from_raw(raw);
        let sw = attr.swapped();
        let lo = (raw & 7) as usize;
        assert_eq!(sw.raw(), (raw & 0xf8) | sw_lo[lo]);
        assert_eq!((sw.swapped(), sw.is_fp()), (attr, attr.is_fp()));
        assert_eq!(
            attr.arith_step(),
            dirs[lo].map(if (raw & 8) != 0 { Float } else { Int })
        );
        assert_eq!(attr.is_fp(), (raw & 0x08) != 0);
        assert_eq!(attr.allows_transforms(), raw <= 1);
    }
    assert_eq!(
        [
            CmpAttr::NONE,
            CmpAttr::EQ,
            CmpAttr::GT,
            CmpAttr::GE,
            CmpAttr::LT,
            CmpAttr::LE,
            CmpAttr::EQ.with_fp(),
        ]
        .map(CmpAttr::raw),
        [0, 1, 2, 3, 4, 5, 9]
    );
}

#[test]
fn test_integer_fp_transforms_and_ascii2num() {
    let (key, pal) = (0x5a5a_a5a5u32, 0x0101_0101u32);

    // Direct BE/LE, mismatch rejection, palindromes, and transforms (add/XOR/case/non-alpha).
    let b4 = |s: &str| <[u8; 4]>::try_from(s.as_bytes()).unwrap();
    for (o, n, p, op, r, k, exp) in [
        ("ABCD", "WXYZ", "ABCD", "WXYZ", "MAGC", 0, &["MAGC"][..]),
        ("DCBA", "ZYXW", "ABCD", "WXYZ", "MAGC", 0, &["CGAM"]),
        ("ABCD", "WXYZ", "ABCD", "QQQQ", "MAGC", 0, &[]),
        ("AAAA", "ZZZZ", "AAAA", "ZZZZ", "BBBB", 0, &["BBBB"]),
        ("AAAA", "ZZZZ", "AAAA", "ZZZZ", "MAGC", 0, &["MAGC", "CGAM"]),
        ("ABCD", "WXYZ", "ABCD", "WXYZ", "MAGC", key, &["MAGC"]),
        ("AbCd", "wXYz", "abcd", "wxyz", "test", 0, &["TEST"]),
        ("AbCd", "wXYz", "abcd", "wxyz", "foo1", 0, &["FOO1"]),
        ("AbCd", "wXYz", "ABCD", "WXYZ", "FOO_", 0, &["foo_"]),
        ("AAAA", "BBBB", "AAAA", "BBBB", "CCCC", pal, &["CCCC"]),
        (
            "AAAA",
            "BBBB",
            "AAAA",
            "BBBB",
            "MAGC",
            pal,
            &["MAGC", "CGAM"],
        ),
    ] {
        let exp: Vec<_> = exp.iter().map(|s| s.as_bytes()).collect();
        check(
            o.as_bytes(),
            n.as_bytes(),
            Cmp::be4(b4(p), b4(op), b4(r), k),
            &exp,
        );
    }

    let w16 = |b: [u8; 2]| u16::from_be_bytes(b).wrapping_add(0x1337);
    let cmp16 = Cmp(
        CmpAttr::EQ,
        CmpValues::U16((w16(*b"AB"), w16(*b"OK"), false)),
        CmpValues::U16((w16(*b"YQ"), w16(*b"OK"), false)),
    );
    check(b"AB", b"YQ", cmp16, &[b"OK"]);

    for attr in [CmpAttr::NONE, CmpAttr::EQ] {
        let add = |b| be(b).wrapping_add(0x1337);
        let xor = |b| be(b) ^ key;
        let c_add = Cmp::rhs32(attr, add(*b"MAGC"), add(*b"ABCD"), add(*b"W9Y!"));
        let c_xor = Cmp::rhs32(attr, xor(*b"MAGC"), xor(*b"ABCD"), xor(*b"WXYZ"));
        let c_case = Cmp::rhs32(attr, be(*b"test"), be(*b"abcd"), be(*b"wxyz"));
        check(b"ABCD", b"W9Y!", c_add, &[b"MAGC"]);
        check(b"ABCD", b"WXYZ", c_xor, &[b"MAGC"]);
        check(b"AbCd", b"wXYz", c_case, &[b"TEST"]);
    }

    // LHS & RHS u32, f32, f64, and u128 arithmetic across all ordering attributes.
    let (o32, n32) = (100u32.to_be_bytes(), 200u32.to_be_bytes());
    for (attr, lhs, rhs) in [
        (CmpAttr::NONE, &[500u32][..], &[500u32][..]),
        (CmpAttr::EQ, &[500], &[500]),
        (CmpAttr::GT, &[500, 501], &[500, 499]),
        (CmpAttr::GE, &[500, 499], &[500, 501]),
        (CmpAttr::LT, &[500, 499], &[500, 501]),
        (CmpAttr::LE, &[500, 501], &[500, 499]),
    ] {
        let (c_lhs, c_rhs) = (
            Cmp::u32(attr, 100, 200, 500),
            Cmp::rhs32(attr, 500, 100, 200),
        );
        check_be(o32, n32, c_lhs, lhs, u32::to_be_bytes);
        check_be(o32, n32, c_rhs, rhs, u32::to_be_bytes);
    }

    let (f1, f2) = (1.5f32.to_be_bytes(), 2.5f32.to_be_bytes());
    let (g1, g2) = (1.5f64.to_be_bytes(), 2.5f64.to_be_bytes());
    let (b1, b2, bt) = (1.5f32.to_bits(), 2.5f32.to_bits(), 10.25f32.to_bits());
    let (d1, d2, dt) = (1.5f64.to_bits(), 2.5f64.to_bits(), 10.25f64.to_bits());
    for (attr, lhs, rhs) in [
        (CmpAttr::EQ.with_fp(), &[10.25f32][..], &[10.25f32][..]),
        (CmpAttr::GT.with_fp(), &[10.25, 11.25], &[10.25, 9.25]),
        (CmpAttr::GE.with_fp(), &[10.25, 9.25], &[10.25, 11.25]),
        (CmpAttr::LT.with_fp(), &[10.25, 9.25], &[10.25, 11.25]),
        (CmpAttr::LE.with_fp(), &[10.25, 11.25], &[10.25, 9.25]),
    ] {
        let (c_lhs, c_rhs) = (Cmp::u32(attr, b1, b2, bt), Cmp::rhs32(attr, bt, b1, b2));
        let c64 = Cmp(
            attr,
            CmpValues::U64((d1, dt, false)),
            CmpValues::U64((d2, dt, false)),
        );
        check_be(f1, f2, c_lhs, lhs, f32::to_be_bytes);
        check_be(f1, f2, c_rhs, rhs, f32::to_be_bytes);
        check_be(g1, g2, c64, lhs, |v| f64::from(v).to_be_bytes());
    }

    let (o16, n16, t16) = (
        *b"0123456789abcdef",
        *b"ghijklmnopqrstuv",
        *b"0xdeadbeefcafe!!",
    );
    let wide = |a| CmpValues::U128((u128::from_le_bytes(a), u128::from_le_bytes(t16), false));
    check(&o16, &n16, Cmp(CmpAttr::EQ, wide(o16), wide(n16)), &[&t16]);
    let (o128, n128, t128): (u128, u128, u128) = (
        0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10,
        0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20,
        0x2122_2324_2526_2728_292a_2b2c_2d2e_2f30,
    );
    let (o128b, n128b) = (o128.to_be_bytes(), n128.to_be_bytes());
    for (attr, exp) in [
        (CmpAttr::GT, &[t128, t128 + 1][..]),
        (CmpAttr::GE, &[t128, t128 - 1]),
        (CmpAttr::LT, &[t128, t128 - 1]),
        (CmpAttr::LE, &[t128, t128 + 1]),
        (CmpAttr::GT.with_fp(), &[t128]),
    ] {
        let c = Cmp(
            attr,
            CmpValues::U128((o128, t128, false)),
            CmpValues::U128((n128, t128, false)),
        );
        check_be(o128b, n128b, c, exp, u128::to_be_bytes);
    }

    // `ascii2num`: growing decimal, signed negative, hex, short inputs, FP exclusion, dual-sign.
    let (m42, m99, m1000) = (
        (-42i32).cast_unsigned(),
        (-99i32).cast_unsigned(),
        (-1000i32).cast_unsigned(),
    );
    for (attr, rep, exp) in [
        (CmpAttr::EQ, 987_654, &[&b"n=987654;"[..]][..]),
        (CmpAttr::EQ.with_fp(), 987_654, &[]),
        (CmpAttr::GT.with_fp(), 987_654, &[]),
        (CmpAttr::EQ, m1000, &[b"n=4294966296;", b"n=-1000;"]),
        (CmpAttr::LT, 0, &[b"n=0;", b"n=4294967295;", b"n=-1;"]),
    ] {
        check(b"n=1234;", b"n=5678;", Cmp::u32(attr, 1234, 5678, rep), exp);
    }
    let c_neg = Cmp::u32(CmpAttr::EQ, m42, m99, m1000);
    let c_hex = Cmp::u32(CmpAttr::GT, 0x1a2b, 0x3c4d, 0xface);
    let c_short = Cmp::u32(CmpAttr::EQ, 42, 99, 1337);
    let c_u64 = Cmp(
        CmpAttr::EQ,
        CmpValues::U64((1234, 987_654, false)),
        CmpValues::U64((5678, 987_654, false)),
    );
    check(b"n=-42;", b"n=-99;", c_neg, &[b"n=-1000;"]);
    check(
        b"n=0x1a2b;",
        b"n=0x3c4d;",
        c_hex,
        &[b"n=0xface;", b"n=0xfacf;"],
    );
    check(b"42", b"99", c_short, &[b"1337"]);
    check(b"n=1234;", b"n=5678;", c_u64, &[b"n=987654;"]);
}

#[test]
fn test_routine_candidates() {
    for (o, n, p, op, r, exp) in [
        (
            "-abc-",
            "-xyz-",
            "abc",
            "xyz",
            "KLM",
            &["-Kbc-", "-KLc-", "-KLM-"][..],
        ),
        (
            "HTTP/1.0",
            "QRST/9.9",
            "HTTP/1.0",
            "QRST/9.9",
            "HTTP/1.1",
            &["HTTP/1.1"],
        ),
        ("abc", "xyz", "abc", "qqq", "KLM", &[]),
        (
            "GET foo HTTP",
            "GET xyz HTTP",
            "foo\0",
            "xyz\0",
            "foobar\0",
            &["GET foobar HTTP"],
        ),
        (
            "MaGiC",
            "ZyXwV",
            "magic",
            "zyxwv",
            "token",
            &["token", "TOKEN"],
        ),
        ("Xello", "Xzyxw", "hello", "hzyxw", "WORLD", &["WORLD"]),
        ("hello", "Xzyxw", "hello", "hzyxw", "WORLD", &["WORLD"]),
        (
            "41424344",
            "61626364",
            "ABCD",
            "abcd",
            "WXYZ",
            &["5758595a"],
        ),
    ] {
        let exp: Vec<_> = exp.iter().map(|s| s.as_bytes()).collect();
        let cmp = Cmp::rtn(p.as_bytes(), op.as_bytes(), r.as_bytes());
        check(o.as_bytes(), n.as_bytes(), cmp, &exp);
    }
    // Colorization overwrote the delimiter (direct and case-insensitive).
    for cmp in [
        Cmp::rtn(b"foo", b"BAR9tail", b"/admin"),
        Cmp::rtn(b"FOO", b"bar9TAIL", b"/admin"),
    ] {
        let all = candidates(b"p=foo;tail", b"p=BAR9tail", 0..10, &[cmp]);
        assert_eq!(all.last().unwrap(), b"p=/admin;tail");
    }
}

#[test]
fn test_input_bounds_and_taint() {
    let cmp = [Cmp::be4(*b"ABCD", *b"WXYZ", *b"MAGC", 0)];
    assert_eq!(
        candidates(b"-ABCD-ABCD", b"-WXYZ-WX", 0..999, &cmp),
        [b"-MAGC-ABCD"]
    );
    assert_eq!(candidates(b"ABCD", b"WXYZ", 0..3, &cmp), [] as [Vec<u8>; 0]);
    let cmps = [
        Cmp::be4(*b"ABCD", *b"WXYZ", *b"MAGC", 0),
        Cmp::be4(*b"EFGH", *b"STUV", *b"TEXT", 0),
    ];
    assert_eq!(
        candidates(b"ABCDEFGH", b"WXYZSTUV", 0..8, &cmps),
        [b"MAGCEFGH", b"ABCDTEXT"]
    );
    assert_eq!(taint_len_at(&[0..6, 6..10], &mut 0, 6, 20), 4);
    assert_eq!(taint_len_at(&[0..6, 8..20], &mut 0, 6, 20), 14);
}

#[test]
fn test_early_exit_budget_error_and_live_tokens() {
    let cmps = [
        Cmp::rtn(b"abc", b"xyz", b"KLM"),
        Cmp::rtn(b"foo\0", b"bar\0", b"foobar\0"),
    ];
    let mut state = mk_state(
        vec![BytesInput::new(b"abc foo".to_vec())],
        b"xyz bar",
        0..7,
        &cmps,
    );
    let run = |state: &mut TestState<BytesInput>, early_exit, max_count, fail| {
        let mut seen = vec![];
        let mut eval = Eval(|_: &mut TestState<BytesInput>, i: &BytesInput| {
            if fail {
                return Err(Error::unknown("failed"));
            }
            seen.push(i.as_ref().clone());
            Ok(if i.as_ref().starts_with(b"Kbc") {
                ExecuteInputResult::Corpus
            } else {
                ExecuteInputResult::None
            })
        });
        AflppRedQueenStage::new()
            .with_early_exit_on_find(early_exit)
            .with_max_count(max_count)
            .perform(&mut eval, &mut (), state, &mut ())
            .map(|()| seen)
    };
    let all: [&[u8]; 4] = [b"Kbc foo", b"KLc foo", b"KLM foo", b"abc foobar"];
    assert!(run(&mut state, true, None, true).is_err());
    assert_eq!(run(&mut state, false, None, false).unwrap(), all);
    assert_eq!(
        run(&mut state, true, None, false).unwrap(),
        [all[0], all[3]]
    );
    assert_eq!(run(&mut state, false, Some(2), false).unwrap(), all[..2]);
    assert_eq!(
        run(&mut state, false, Some(0), false).unwrap(),
        [] as [Vec<u8>; 0]
    );
    state.set_max_size(9);
    assert_eq!(run(&mut state, false, None, false).unwrap(), all[..3]);

    // Autotokens must stay live in `state` during evaluation (restarting managers serialize there).
    let live = [
        Cmp::rtn(b"magic\0", b"magic\0", b"\x01"),
        Cmp::rtn(b"abc", b"xyz", b"KLM"),
    ];
    let mut state = mk_state(vec![BytesInput::new(b"abc".to_vec())], b"xyz", 0..3, &live);
    state.add_metadata(Tokens::from([b"user"]));
    let mut runs = 0;
    let mut eval = Eval(|state: &mut TestState<BytesInput>, _: &BytesInput| {
        runs += 1;
        let tokens = state.metadata::<Tokens>()?.tokens();
        for tok in [&b"user"[..], b"magic", b"cigam"] {
            assert!(tokens.iter().any(|t| t == tok), "{tokens:?}");
        }
        assert!(!tokens.contains(&b"magic\0".to_vec()));
        Ok(ExecuteInputResult::None)
    });
    AflppRedQueenStage::new()
        .perform(&mut eval, &mut (), &mut state, &mut ())
        .unwrap();
    assert_eq!(runs, 3);
}

#[test]
fn test_autotoken_suppression_and_max_count_truncation() {
    // 1-byte case-insensitive `repl` must NOT suppress non-text autotoken.
    let one_byte = [Cmp::rtn(b"magic", b"zyxwv", b"\x81")];
    let (out, tokens) = run_with_tokens(b"MaGiC", b"ZyXwV", 0..5, &one_byte, None);
    assert!(!out.is_empty() && tokens.contains(&b"\x81".to_vec()));

    // Across transform, `ascii2num`, case-insensitive, and hex passes: `Some(1)` truncates and
    // preserves the autotoken, while `Some(2)` completes and suppresses it.
    let pal = 0x0101_0101u32;
    let xform = Cmp::u32(
        CmpAttr::EQ,
        be(*b"AAAA") ^ pal,
        be(*b"BBBB") ^ pal,
        u32::from_ne_bytes(*b"KEEP"),
    );
    let ascii = Cmp::u32(CmpAttr::GT, 1234, 5678, u32::from_ne_bytes(*b"TOKN"));
    let case_cmp = Cmp::rtn(b"magic", b"zyxwv", b"tok\x81\x82");
    let hex_cmp = Cmp::rtn(b"AB", b"ab", b"\x81\x82\x83");
    for (orig, new, tok, cmp) in [
        ("AAAA", "BBBB", b"KEEP".as_slice(), xform),
        ("n=1234;", "n=5678;", b"TOKN", ascii),
        ("MaGiC", "ZyXwV", b"tok\x81\x82", case_cmp),
        ("4142", "6162", b"\x81\x82\x83", hex_cmp),
    ] {
        let (o, n, cmps) = (orig.as_bytes(), new.as_bytes(), core::slice::from_ref(&cmp));
        let (o1, t1) = run_with_tokens(o, n, 0..o.len(), cmps, Some(1));
        assert!(o1.len() == 1 && t1.contains(&tok.to_vec()));
        let (o2, t2) = run_with_tokens(o, n, 0..o.len(), cmps, Some(2));
        assert!(o2.len() == 2 && !t2.contains(&tok.to_vec()));
    }
}

#[test]
fn test_custom_input_keeps_other_fields() {
    #[derive(Clone, Debug, Hash, serde::Serialize, serde::Deserialize)]
    struct TaggedInput {
        tag: u8,
        bytes: Vec<u8>,
    }
    impl Input for TaggedInput {}
    impl HasLen for TaggedInput {
        fn len(&self) -> usize {
            self.bytes.len()
        }
    }
    impl HasMutatorBytes for TaggedInput {
        fn mutator_bytes(&self) -> &[u8] {
            &self.bytes
        }
        fn mutator_bytes_mut(&mut self) -> &mut [u8] {
            &mut self.bytes
        }
    }
    impl ResizableMutator<u8> for TaggedInput {
        fn resize(&mut self, new_len: usize, value: u8) {
            self.bytes.resize(new_len, value);
        }
        fn extend<'a, I: IntoIterator<Item = &'a u8>>(&mut self, iter: I) {
            ResizableMutator::extend(&mut self.bytes, iter);
        }
        fn splice<R: core::ops::RangeBounds<usize>, I: IntoIterator<Item = u8>>(
            &mut self,
            range: R,
            replace_with: I,
        ) -> vec::Splice<'_, I::IntoIter> {
            self.bytes.splice(range, replace_with)
        }
        fn drain<R: core::ops::RangeBounds<usize>>(&mut self, range: R) -> vec::Drain<'_, u8> {
            self.bytes.drain(range)
        }
    }

    let mk = |tag| TaggedInput {
        tag,
        bytes: b"a foo".to_vec(),
    };
    let cmps = [
        Cmp::rtn(b"a", b"b", b"c"),
        Cmp::rtn(b"foo", b"bar", b"foobar"),
    ];
    let mut state = mk_state(vec![mk(1), mk(2)], b"b bar", 0..5, &cmps);
    let mut seen = vec![];
    let mut eval = Eval(|_: &mut TestState<TaggedInput>, i: &TaggedInput| {
        seen.push((i.tag, i.bytes.clone()));
        Ok(ExecuteInputResult::None)
    });
    let mut stage = AflppRedQueenStage::new();
    for id in state.corpus().ids().collect::<Vec<_>>() {
        state.set_corpus_id(id).unwrap();
        stage
            .perform(&mut eval, &mut (), &mut state, &mut ())
            .unwrap();
    }
    let expected = [1, 2].map(|tag| [(tag, b"c foo".to_vec()), (tag, b"a foobar".to_vec())]);
    assert_eq!(seen, expected.concat());
}

fn check_transform_scan_cfg<T: RedQueenInt>(len: usize, round: usize, rand: &mut StdRand) {
    let (kind, binary, dual_side, use_taint) = (
        round % 8,
        round % 2 == 1,
        round.is_multiple_of(3),
        round.is_multiple_of(4),
    );
    let rand_alpha = |r: u64| b'a' + (r % 26) as u8 - 32 * ((r >> 8) & 1) as u8;
    let mut gen_buf = || -> Vec<u8> {
        (0..len)
            .map(|_| {
                let r = rand.next();
                if binary { r as u8 } else { rand_alpha(r) }
            })
            .collect()
    };
    let (mut orig, mut new) = (gen_buf(), gen_buf());
    let off = rand.next() as usize % (len - T::WIDTH + 1);
    if binary && kind / 2 >= 2 {
        for i in off..off + T::WIDTH {
            orig[i] = rand_alpha(rand.next());
            new[i] = rand_alpha(rand.next());
        }
    }
    if orig[off..off + T::WIDTH] == new[off..off + T::WIDTH] {
        new[off] = if orig[off] == b'a' { b'b' } else { b'a' };
    }
    let off1 = (off + T::WIDTH) % (len - T::WIDTH + 1);
    if dual_side && orig[off1..off1 + T::WIDTH] == new[off1..off1 + T::WIDTH] {
        new[off1] = new[off1].wrapping_add(1);
    }
    let mk_side = |target_off: usize, k: usize, rand: &mut StdRand| -> IntSide<T> {
        let key = T::from_u64_masked(rand.next());
        let order = [ByteOrder::Big, ByteOrder::Little][k % 2];
        let xform = |buf: &[u8]| {
            let val: T = order.read(buf, target_off);
            match k / 2 {
                0 => val.wrapping_sub(key),
                1 => val.bitxor(key),
                2 => val.to_ascii_lowercase(),
                _ => val.to_ascii_uppercase(),
            }
        };
        IntSide {
            pat: xform(&orig),
            o_pat: xform(&new),
            rep: T::from_u64_masked(rand.next()),
            rep_is_stable: true,
            attr: CmpAttr::EQ,
            check_case: false,
        }
    };
    let raw_sides = [
        Some(mk_side(off, kind, rand)),
        dual_side.then(|| mk_side(off1, (kind + 1) % 4, rand)),
    ];
    let mut taint = Vec::new();
    if use_taint {
        if off > T::WIDTH {
            taint.push(0..T::WIDTH);
        }
        taint.push(off..off + T::WIDTH);
    }

    let mut index = FirstByteIndex::default();
    index.build(&orig, &new, true);
    let mut ctx = PassContext {
        cfg: RedQueenConfig::default(),
        orig: &orig,
        new: &new,
        taint: &taint,
        input_len: index.indexed_len,
        max_size: len,
        index: &mut index,
    };
    let mut fast = MockSink::default();
    scan_int_transforms(&mut ctx, raw_sides, &mut ScanState::default(), &mut fast).unwrap();

    let mut full = MockSink::default();
    let sides = raw_sides.map(|s| s.map(IntSide::with_case_flag));
    let mut taint_idx = 0usize;
    for pos in 0..=len - T::WIDTH {
        check_transform_window(
            &ctx,
            &sides,
            pos,
            &mut taint_idx,
            &mut ScanState::default(),
            &mut full,
        )
        .unwrap();
    }
    assert_eq!(fast.writes, full.writes);
    assert!(full.writes.iter().any(|(o, _)| *o == off));
}

#[test]
fn test_transform_filters_drop_nothing() {
    let mut rand = StdRand::with_seed(1);
    for round in 0..400 {
        let len = 32 + round % 100;
        check_transform_scan_cfg::<u16>(len, round, &mut rand);
        check_transform_scan_cfg::<u32>(len, round, &mut rand);
        check_transform_scan_cfg::<u64>(len, round, &mut rand);
        check_transform_scan_cfg::<u128>(len, round, &mut rand);
    }
    for round in 0..32 {
        check_transform_scan_cfg::<u16>(U16_DELTA_INDEX_MIN_WINDOWS + 100, round, &mut rand);
    }
}

#[test]
fn test_restartable_empty_taint_and_autotokens_helpers() {
    let mut state = mk_state(
        vec![
            BytesInput::new(b"abcd".to_vec()),
            BytesInput::new(b"efgh".to_vec()),
        ],
        b"wxyz",
        0..4,
        &[],
    );
    let ids: Vec<_> = state.corpus().ids().collect();
    let mut stage: AflppRedQueenStage<(), (), BytesInput, TestState<BytesInput>, ()> =
        AflppRedQueenStage::new();
    assert!(stage.should_restart(&mut state).unwrap());
    stage.clear_progress(&mut state).unwrap();
    for _ in 0..3 {
        assert!(stage.should_restart(&mut state).unwrap());
    }
    assert!(!stage.should_restart(&mut state).unwrap());
    stage.clear_progress(&mut state).unwrap();
    assert!(!stage.should_restart(&mut state).unwrap());
    stage.clear_progress(&mut state).unwrap();
    state.set_corpus_id(ids[1]).unwrap();
    assert!(stage.should_restart(&mut state).unwrap());

    // Empty `TaintMetadata` does not panic, emits nothing, and still collects unchanged autotokens.
    let cmps = [
        Cmp::u32(
            CmpAttr::EQ,
            0x1111_1111,
            0x2222_2222,
            u32::from_ne_bytes(*b"NOPE"),
        ),
        Cmp::rtn(b"diff_o", b"diff_n", b"RTNK"),
    ];
    let (out, tokens) = run_with_tokens(b"ABCD", b"", 0..0, &cmps, None);
    assert_eq!(out, [] as [Vec<u8>; 0]);
    assert!(tokens.contains(&b"NOPE".to_vec()) && tokens.contains(&b"RTNK".to_vec()));

    // `>32B` `try_add_autotokens` and `try_add_int_autotokens` zero/oversized `hshape` clamping.
    let long_tok = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
    assert!(long_tok.len() > CmplogBytes::MAX_LEN);
    let mut collected = Tokens::new();
    try_add_autotokens(
        &mut |t| {
            collected.add_token(t);
        },
        long_tok,
        long_tok.len(),
    );
    let mut expected_rev = long_tok.to_vec();
    expected_rev.reverse();
    assert!(collected.tokens().contains(&long_tok.to_vec()));
    assert!(collected.tokens().contains(&expected_rev));

    let mut tsink = MockSink::default();
    try_add_int_autotokens(&mut tsink, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 0);
    assert!(tsink.tokens.is_empty());
    try_add_int_autotokens(&mut tsink, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 8);
    assert!(tsink.tokens.tokens().contains(&b"ABCD".to_vec()));
    assert!(tsink.tokens.tokens().contains(&b"WXYZ".to_vec()));
}

#[test]
fn test_retained_capacity_shrinks_after_large_input() {
    let mut delta_idx = U16DeltaIndex::default();
    delta_idx.reset(100);
    assert!(delta_idx.entries.capacity() >= 400);
    delta_idx.reset(500);
    assert!(delta_idx.entries.capacity() >= 2000);

    let large_len = MAX_RETAINED_SCRATCH_BYTES + 16 * 1024;
    let (mut orig_large, mut new_large) = (vec![b' '; large_len], vec![b' '; large_len]);
    for i in (0..large_len).step_by(2) {
        orig_large[i] = b'1';
        new_large[i] = b'2';
    }
    orig_large[..3].copy_from_slice(b"foo");
    new_large[..3].copy_from_slice(b"bar");

    let cmps = [
        Cmp::rtn(b"foo", b"bar", b"foobar"),
        Cmp(
            CmpAttr::EQ,
            CmpValues::U16((0x1111, 0x2222, false)),
            CmpValues::U16((0x3333, 0x2222, false)),
        ),
        Cmp::u32(CmpAttr::EQ, 0x1111_1111, 0x2222_2222, 0x3333_3333),
    ];
    let mut state = mk_state(
        vec![
            BytesInput::new(orig_large),
            BytesInput::new(b"foo 12".to_vec()),
        ],
        &new_large,
        0..large_len,
        &cmps,
    );
    state.set_max_size(large_len + 64);

    let mut stage =
        AflppRedQueenStage::with_cmplog_options(true, true).with_early_exit_on_find(false);
    let mut eval =
        Eval(|_: &mut TestState<BytesInput>, _: &BytesInput| Ok(ExecuteInputResult::None));
    let ids: Vec<_> = state.corpus().ids().collect();
    state.set_corpus_id(ids[0]).unwrap();
    stage
        .perform(&mut eval, &mut (), &mut state, &mut ())
        .unwrap();

    let caps = |st: &AflppRedQueenStage<(), (), BytesInput, TestState<BytesInput>, _>| {
        [
            (st.orig_buf.capacity(), MAX_RETAINED_SCRATCH_BYTES),
            (
                st.scratch.as_ref().unwrap().as_ref().capacity(),
                MAX_RETAINED_SCRATCH_BYTES,
            ),
            (st.index.offsets.capacity(), MAX_RETAINED_INDEX_OFFSETS),
            (st.index.changed_runs.capacity(), MAX_RETAINED_CHANGED_RUNS),
            (st.index.ascii_ints.capacity(), MAX_RETAINED_ASCII_INTS),
            (
                st.index.u16_delta_index.entries.capacity(),
                MAX_RETAINED_U16_DELTA_ENTRIES,
            ),
        ]
    };
    assert!(caps(&stage).iter().all(|(c, cap)| c > cap));
    assert!(
        stage.splice_scratch.as_ref().unwrap().as_ref().capacity() > MAX_RETAINED_SCRATCH_BYTES
    );
    assert!(stage.index.xform_filters[1].bits.capacity() > MAX_RETAINED_BLOOM_WORDS);
    assert_eq!(stage.index.u16_delta_index.head.len(), 65_536);

    state.add_metadata(TaintMetadata::new(
        b"bar 34".to_vec(),
        core::iter::once(0..6).collect(),
    ));
    state.set_corpus_id(ids[1]).unwrap();
    stage
        .perform(&mut eval, &mut (), &mut state, &mut ())
        .unwrap();

    assert!(caps(&stage).iter().all(|(c, cap)| c <= cap));
    assert!(
        stage
            .splice_scratch
            .as_ref()
            .is_none_or(|s| s.as_ref().capacity() <= MAX_RETAINED_SCRATCH_BYTES)
    );
    assert!(
        stage
            .index
            .xform_filters
            .iter()
            .all(|f| f.bits.capacity() <= MAX_RETAINED_BLOOM_WORDS)
    );
    assert_eq!(stage.index.u16_delta_index.head.capacity(), 0);
    assert!(stage.index.u16_delta_index.hits.capacity() <= MAX_RETAINED_U16_DELTA_HITS);
}
