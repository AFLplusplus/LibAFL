use alloc::{vec, vec::Vec};
use core::ops::Range;

use libafl_bolts::{
    HasLen,
    rands::{Rand, StdRand},
};

use super::{
    AflppRedQueenStage, CandidateAction, CmpValuesRedQueenStage, FirstByteIndex,
    MAX_RETAINED_SCRATCH_BYTES, PassContext, RedQueenConfig, RedQueenPass, RedQueenSink, ScanState,
    SeenCmps,
    index::U16_DELTA_INDEX_MIN_WINDOWS,
    int::{
        ArithDir, ArithStep, ByteOrder, CmpAttr, IntSide, RedQueenInt, check_transform_window,
        scan_int_transforms, try_add_int_autotokens,
    },
    rtn::try_add_autotokens,
    run_redqueen_pass, taint_len_at,
};
use crate::{
    Error, HasMetadata,
    corpus::{Corpus, CorpusId, HasCurrentCorpusId, InMemoryCorpus, Testcase},
    fuzzer::{Evaluator, ExecuteInputResult},
    inputs::{BytesInput, HasMutatorBytes, Input, ResizableMutator},
    mutators::{AflppRedQueen, MultiMutator, token_mutations::Tokens},
    observers::cmp::{
        AflppCmpLogHeader, AflppCmpValuesMetadata, CmpValues, CmpValuesMetadata, CmplogBytes,
    },
    stages::{Restartable, Stage, TaintMetadata},
    state::{HasCorpus, HasMaxSize, StdState},
};

type TS<I> = StdState<InMemoryCorpus<I>, I, StdRand, InMemoryCorpus<I>>;
type BIn = BytesInput;
type Res<T> = Result<T, Error>;
type EvRes = Res<(ExecuteInputResult, Option<CorpusId>)>;

struct Eval<F>(F);
impl<E, EM, F: FnMut(&mut S, &I) -> Res<ExecuteInputResult>, I, S> Evaluator<E, EM, I, S>
    for Eval<F>
{
    fn evaluate_filtered(&mut self, s: &mut S, _: &mut E, _: &mut EM, i: &I) -> EvRes {
        Ok((self.0(s, i)?, None))
    }
    fn evaluate_input(&mut self, _: &mut S, _: &mut E, _: &mut EM, _: &I) -> EvRes {
        unreachable!()
    }
    fn add_input(&mut self, _: &mut S, _: &mut E, _: &mut EM, _: I) -> Res<CorpusId> {
        unreachable!()
    }
    fn add_disabled_input(&mut self, _: &mut S, _: I) -> Res<CorpusId> {
        unreachable!()
    }
}

#[derive(Clone, Debug, Hash, serde::Serialize, serde::Deserialize)]
struct Tagged(u8, Vec<u8>);
impl Input for Tagged {}
impl HasLen for Tagged {
    fn len(&self) -> usize {
        self.1.len()
    }
}
impl HasMutatorBytes for Tagged {
    fn mutator_bytes(&self) -> &[u8] {
        &self.1
    }
    fn mutator_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.1
    }
}
impl ResizableMutator<u8> for Tagged {
    fn resize(&mut self, n: usize, v: u8) {
        self.1.resize(n, v);
    }
    fn extend<'a, I: IntoIterator<Item = &'a u8>>(&mut self, it: I) {
        ResizableMutator::extend(&mut self.1, it);
    }
    fn splice<R: core::ops::RangeBounds<usize>, I: IntoIterator<Item = u8>>(
        &mut self,
        r: R,
        w: I,
    ) -> vec::Splice<'_, I::IntoIter> {
        self.1.splice(r, w)
    }
    fn drain<R: core::ops::RangeBounds<usize>>(&mut self, r: R) -> vec::Drain<'_, u8> {
        self.1.drain(r)
    }
}

struct Cmp(CmpAttr, u16, CmpValues, CmpValues);
fn c32(attr: CmpAttr, width: u16, orig: u32, new_v: u32, target: u32) -> Cmp {
    let (ov, nv) = (
        CmpValues::U32((orig, target, false)),
        CmpValues::U32((new_v, target, false)),
    );
    Cmp(attr, width, ov, nv)
}
fn crhs(a: CmpAttr, t: u32, o: u32, n: u32) -> Cmp {
    let (ov, nv) = (CmpValues::U32((t, o, false)), CmpValues::U32((t, n, false)));
    Cmp(a, 4, ov, nv)
}
fn crtn(o: &[u8], n: &[u8], t: &[u8]) -> Cmp {
    let mk = |v| CmpValues::Bytes((CmplogBytes::from_slice(v), CmplogBytes::from_slice(t)));
    Cmp(CmpAttr::NONE, o.len().max(t.len()) as u16, mk(o), mk(n))
}
fn be(s: &str) -> u32 {
    u32::from_be_bytes(s.as_bytes().try_into().unwrap())
}

fn mk_state<I: Input>(inps: Vec<I>, new: &[u8], taint: Range<usize>, cmps: &[Cmp]) -> TS<I> {
    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    unsafe {
        crate::stages::RetryCountRestartHelper::register();
        AflppCmpValuesMetadata::register();
        TaintMetadata::register();
        Tokens::register();
    }
    let mut corpus = InMemoryCorpus::new();
    for inp in inps {
        corpus.add(Testcase::new(inp)).unwrap();
    }
    let first = corpus.first().unwrap();
    let (rng, sol) = (StdRand::with_seed(0), InMemoryCorpus::new());
    let mut st = StdState::new(rng, corpus, sol, &mut (), &mut ()).unwrap();
    st.set_corpus_id(first).unwrap();
    let mut meta = AflppCmpValuesMetadata::new();
    for (idx, Cmp(attr, len, orig, nv)) in cmps.iter().enumerate() {
        let kind = u16::from(matches!(orig, CmpValues::Bytes(_)));
        let raw = 1 | ((*len - 1) << 6) | (kind << 11) | (u16::from(attr.raw()) << 12);
        meta.push_pair(idx, AflppCmpLogHeader::new_with_raw_value(raw), orig, nv);
    }
    st.add_metadata(meta);
    let tm = if new.is_empty() && taint.is_empty() {
        TaintMetadata::default()
    } else {
        TaintMetadata::new(new.to_vec(), core::iter::once(taint).collect())
    };
    st.add_metadata(tm);
    st
}

fn run_tok(
    o: &[u8],
    n: &[u8],
    t: Range<usize>,
    cs: &[Cmp],
    cap: Option<usize>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let inp = BIn::new(o.to_vec());
    let mut st = mk_state(vec![inp.clone()], n, t, cs);
    let mut seen = vec![];
    let mut ev = Eval(|_: &mut TS<BIn>, i: &BIn| {
        // Spare capacity behind the input would hide target over-reads from `ASan`.
        assert_eq!(i.as_ref().capacity(), i.as_ref().len());
        seen.push(i.as_ref().clone());
        Ok(ExecuteInputResult::None)
    });
    let mut stg = AflppRedQueenStage::with_cmplog_options(true, true)
        .with_early_exit_on_find(false)
        .with_max_count(cap);
    stg.perform(&mut ev, &mut (), &mut st, &mut ()).unwrap();
    let toks = st
        .metadata_map()
        .get::<Tokens>()
        .map_or_else(Vec::new, |t| t.tokens().to_vec());
    if cap.is_none() {
        let mut rq = AflppRedQueen::with_cmplog_options(true, true);
        let m: Vec<BIn> = rq.multi_mutate(&mut st, &inp, None).unwrap();
        assert!(m.iter().map(AsRef::as_ref).eq(&seen));
    }
    (seen, toks)
}

#[track_caller]
fn chk(o: &[u8], n: &[u8], c: Cmp, exp: &[&[u8]]) {
    assert_eq!(run_tok(o, n, 0..o.len(), &[c], None).0, exp);
}
#[track_caller]
fn chk_s(o: &str, n: &str, c: Cmp, exp: &[&str]) {
    let e: Vec<_> = exp.iter().map(|s| s.as_bytes()).collect();
    chk(o.as_bytes(), n.as_bytes(), c, &e);
}

#[derive(Default)]
struct MockSink {
    writes: Vec<(usize, Vec<u8>)>,
    splices: usize,
    tokens: Tokens,
}
impl RedQueenSink for MockSink {
    fn emit_overwrite(&mut self, off: usize, p: &[u8]) -> Res<CandidateAction> {
        self.writes.push((off, p.to_vec()));
        Ok(CandidateAction::Continue)
    }
    fn emit_splice(&mut self, _: Range<usize>, _: &[u8]) -> Res<CandidateAction> {
        self.splices += 1;
        Ok(CandidateAction::Continue)
    }
    fn is_stopped(&self) -> bool {
        false
    }
    fn add_autotoken(&mut self, t: &[u8]) {
        self.tokens.add_token(t);
    }
}

#[test]
fn test_cmp_attr_and_int_passes() {
    use ArithDir::{Greater as G, Lesser as L};
    use ArithStep::{Float, Int};
    let sw_lo = [0, 1, 4, 5, 2, 3, 6, 7];
    for raw in 0..=u8::MAX {
        let (a, lo, fp) = (CmpAttr::from_raw(raw), (raw & 7) as usize, (raw & 8) != 0);
        let sw = a.swapped();
        let dir = match lo {
            0 | 1 => None,
            2 | 5 | 6 => Some(G),
            _ => Some(L),
        };
        assert_eq!(sw.raw(), (raw & 0xf8) | sw_lo[lo]);
        assert_eq!((sw.swapped(), sw.is_fp()), (a, fp));
        assert_eq!(a.allows_transforms(), raw <= 1);
        assert_eq!(a.arith_step(), dir.map(if fp { Float } else { Int }));
    }

    // Direct BE/LE, mismatch, palindrome dedup (including with arith), XOR, ASCII case, u16 & RHS.
    let (key, eq, gt) = (0x5a5a_a5a5u32, CmpAttr::EQ, CmpAttr::GT);
    let b4 =
        |o, n, p, q, r, k, e: &[&str]| chk_s(o, n, c32(eq, 4, be(p) ^ k, be(q) ^ k, be(r) ^ k), e);
    b4("ABCD", "WXYZ", "ABCD", "WXYZ", "MAGC", 0, &["MAGC"]);
    b4("DCBA", "ZYXW", "ABCD", "WXYZ", "MAGC", 0, &["CGAM"]);
    b4("ABCD", "WXYZ", "ABCD", "QQQQ", "MAGC", 0, &[]);
    b4("AAAA", "ZZZZ", "AAAA", "ZZZZ", "BBBB", 0, &["BBBB"]);
    b4("AAAA", "ZZZZ", "AAAA", "ZZZZ", "MAGC", 0, &["MAGC", "CGAM"]);
    // Palindromic pattern + palindromic rep or arith must not emit duplicates on the LE pass.
    chk_s(
        "AAAA",
        "ZZZZ",
        c32(gt, 4, be("AAAA"), be("ZZZZ"), be("BBBB")),
        &["BBBB", "BBBC", "CBBB"],
    );
    chk_s(
        "AAAA",
        "ZZZZ",
        c32(CmpAttr::LT, 4, be("AAAA"), be("ZZZZ"), be("BBBC")),
        &["BBBC", "BBBB", "CBBB"],
    );
    b4("ABCD", "WXYZ", "ABCD", "WXYZ", "MAGC", key, &["MAGC"]);
    b4("AbCd", "wXYz", "abcd", "wxyz", "foo1", 0, &["FOO1"]);
    b4("AbCd", "wXYz", "ABCD", "WXYZ", "FOO_", 0, &["foo_"]);
    // All-uppercase input explains `tolower` as add too; `x ^ 1` also explains `x + 1`.
    b4(
        "ABCD",
        "WXYZ",
        "abcd",
        "wxyz",
        "foo1",
        0,
        &["FOO1", "FOO\x11", "\x0eNPI"],
    );
    b4("1110", "5552", "1111", "5553", "ABCD", 0, &["ABCC", "ABCE"]);
    // A direct match at one offset must not hide a case-transformed match at another.
    b4(
        "ABCD-AbCd",
        "WXZK-wXzK",
        "ABCD",
        "WXZK",
        "FOO1",
        0,
        &["FOO1-AbCd", "ABCD-foo1"],
    );

    let w16 = |b: [u8; 2]| u16::from_be_bytes(b).wrapping_add(0x1337);
    let u16v = |a, b| CmpValues::U16((w16(a), w16(b), false));
    chk(
        b"AB",
        b"YQ",
        Cmp(eq, 2, u16v(*b"AB", *b"OK"), u16v(*b"YQ", *b"OK")),
        &[b"OK"],
    );
    let (add, xor) = (|s| be(s).wrapping_add(0x1337), |s| be(s) ^ key);
    chk_s(
        "ABCD",
        "W9Y!",
        crhs(eq, add("MAGC"), add("ABCD"), add("W9Y!")),
        &["MAGC"],
    );
    chk_s(
        "ABCD",
        "WXYZ",
        crhs(eq, xor("MAGC"), xor("ABCD"), xor("WXYZ")),
        &["MAGC"],
    );
    chk_s(
        "AbCd",
        "wXYz",
        crhs(eq, be("test"), be("abcd"), be("wxyz")),
        &["TEST"],
    );

    // 24-bit (`shape = 2`) LE/BE with 0xFF neighbors: direct, wrap arith, wrap add, 3-byte case.
    let u24 = |a, (o, n): (u32, u32), (p, q, r), exp: &[u32]| {
        let w = |v: u32| {
            let b = v.to_be_bytes();
            [0xff, b[1], b[2], b[3], 0xff]
        };
        let e: Vec<_> = exp.iter().map(|&v| w(v).to_vec()).collect();
        assert_eq!(
            run_tok(&w(o), &w(n), 0..5, &[c32(a, 3, p, q, r)], None).0,
            e
        );
    };
    let (p24, q24, r24) = (0x12_3456, 0x78_9abc, 0xab_cdef);
    u24(eq, (p24, q24), (p24, q24, r24), &[r24]);
    u24(eq, (0x56_3412, 0xbc_9a78), (p24, q24, r24), &[0xef_cdab]);
    u24(gt, (p24, q24), (p24, q24, 0xff_ffff), &[0xff_ffff, 0]);
    u24(eq, (0xff_fffe, 0x10), (3, 0x15, 0x25), &[0x20]);
    u24(
        eq,
        (0x41_6243, 0x78_597a),
        (0x61_6263, 0x78_797a, 0x66_6f6f),
        &[0x46_4f4f],
    );

    // Integer & IEEE-754 arithmetic (u32 LHS/RHS, f32, f64, u128 + FP skip on u128).
    let (o32, n32, b32) = (100u32.to_be_bytes(), 200u32.to_be_bytes(), u32::to_be_bytes);
    let (e500, e501, e499) = (b32(500), b32(501), b32(499));
    chk(&o32, &n32, c32(gt, 4, 100, 200, 500), &[&e500, &e501]);
    chk(
        &o32,
        &n32,
        crhs(CmpAttr::LE, 500, 100, 200),
        &[&e500, &e499],
    );
    chk(
        &o32,
        &n32,
        c32(CmpAttr::GE, 4, 100, 200, 500),
        &[&e500, &e499],
    );
    let (b1, b2, bt) = (1.5f32.to_bits(), 2.5f32.to_bits(), 10.25f32.to_bits());
    let (f1, f2, ft) = (b32(b1), b32(b2), b32(bt));
    let (fp, fm) = (11.25f32.to_be_bytes(), 9.25f32.to_be_bytes());
    chk(&f1, &f2, c32(gt.with_fp(), 4, b1, b2, bt), &[&ft, &fp]);
    chk(&f1, &f2, crhs(gt.with_fp(), bt, b1, b2), &[&ft, &fm]);
    let (d1, d2, dt) = (1.5f64.to_bits(), 2.5f64.to_bits(), 10.25f64.to_bits());
    let u64v = |x| CmpValues::U64((x, dt, false));
    chk(
        &d1.to_be_bytes(),
        &d2.to_be_bytes(),
        Cmp(gt.with_fp(), 8, u64v(d1), u64v(d2)),
        &[&dt.to_be_bytes(), &11.25f64.to_be_bytes()],
    );
    let (o128, n128, t128) = ((1u128 << 120) | 7, (2u128 << 120) | 9, (3u128 << 120) | 0xb);
    let (ob, nb, tb, tp) = (
        o128.to_be_bytes(),
        n128.to_be_bytes(),
        t128.to_be_bytes(),
        (t128 + 1).to_be_bytes(),
    );
    let u128v = |x| CmpValues::U128((x, t128, false));
    chk(&ob, &nb, Cmp(gt, 16, u128v(o128), u128v(n128)), &[&tb, &tp]);
    chk(
        &ob,
        &nb,
        Cmp(gt.with_fp(), 16, u128v(o128), u128v(n128)),
        &[&tb],
    );

    // `ascii2num`: dec, equal-len overwrite, FP skip, dual-sign, negative, hex+arith, recolored
    // `0x` prefix, short input, and u64.
    let neg = i32::cast_unsigned;
    let asc = |o, n, a, (p, q, r), e: &[&str]| chk_s(o, n, c32(a, 4, p, q, r), e);
    asc("n=12;", "n=56;", eq, (12, 56, 9876), &["n=9876;"]);
    asc("n=12;", "n=56;", eq, (12, 56, 78), &["n=78;"]);
    asc("n=12;", "n=56;", eq.with_fp(), (12, 56, 9876), &[]);
    asc(
        "n=12;",
        "n=56;",
        CmpAttr::LT,
        (12, 56, 0),
        &["n=0;", "n=4294967295;", "n=-1;"],
    );
    asc(
        "n=-42;",
        "n=-99;",
        eq,
        (neg(-42), neg(-99), neg(-1000)),
        &["n=-1000;"],
    );
    asc(
        "n=0x1a;",
        "n=0x3c;",
        gt,
        (0x1a, 0x3c, 0xface),
        &["n=0xface;", "n=0xfacf;"],
    );
    // Equal-length hex overwrite and recolored `0x` prefix (colorization turned `0x` into `1k`).
    asc("n=0x1A;", "n=0x3C;", eq, (0x1a, 0x3c, 0xfe), &["n=0xFE;"]);
    asc("n=0x1a;", "n=1k3c;", eq, (0x1a, 1, 0xface), &["n=0xface;"]);
    asc("42", "99", eq, (42, 99, 1337), &["1337"]);
    let u64a = |x| CmpValues::U64((x, 9876, false));
    chk_s(
        "n=12;",
        "n=56;",
        Cmp(eq, 8, u64a(12), u64a(56)),
        &["n=9876;"],
    );
    // Equal-length `ascii2num` uses in-place overwrite instead of splicing.
    let st = mk_state(
        vec![BIn::new(b"n=12;".to_vec())],
        b"n=56;",
        0..5,
        &[c32(eq, 4, 12, 56, 78)],
    );
    let mut sink = MockSink::default();
    run_redqueen_pass(
        &RedQueenPass {
            cfg: RedQueenConfig {
                enable_transform: true,
                enable_arith: false,
                early_exit_on_find: false,
            },
            cmp_meta: st.metadata::<AflppCmpValuesMetadata>().unwrap(),
            taint_meta: st.metadata::<TaintMetadata>().unwrap(),
            orig_bytes: b"n=12;",
            max_size: 64,
        },
        &mut FirstByteIndex::default(),
        &mut SeenCmps::default(),
        &mut sink,
    )
    .unwrap();
    assert_eq!((sink.writes, sink.splices), (vec![(2, b"78".to_vec())], 0));
}

#[test]
fn test_routine_stage_lifecycle_tokens_and_custom_input() {
    let rtn = |o, n, p: &str, op: &str, r: &str, e: &[&str]| {
        chk_s(o, n, crtn(p.as_bytes(), op.as_bytes(), r.as_bytes()), e);
    };
    rtn(
        "-abc-",
        "-xyz-",
        "abc",
        "xyz",
        "KLM",
        &["-KLM-", "-KLc-", "-Kbc-"],
    );
    rtn("H/1.0", "Q/9.9", "H/1.0", "Q/9.9", "H/1.1", &["H/1.1"]);
    rtn("abc", "xyz", "abc", "qqq", "KLM", &[]);
    rtn("G foo", "G xyz", "foo\0", "xyz\0", "foob\0", &["G foob"]);
    // NUL-padded fields also get an overwrite that keeps later fields in place.
    let (field, new_field) = (b"abc\0\0\0\0\0TAIL", b"xyz\0\0\0\0\0TAIL");
    let grown = crtn(b"abc\0", b"xyz\0", b"LONGER\0");
    let out = run_tok(field, new_field, 0..field.len(), &[grown], None).0;
    assert_eq!(out[0], b"LONGER\0\0\0\0\0TAIL");
    assert_eq!(out[1], b"LONGER\0\0TAIL");
    // Match-before, case-insensitive, and hex-encoded routine heuristics.
    rtn(
        "MaGiC",
        "ZyXwV",
        "magic",
        "zyxwv",
        "token",
        &["token", "TOKEN"],
    );
    rtn("Xello", "Xzyxw", "hello", "hzyxw", "WORLD", &["WORLD"]);
    rtn("hello", "Xzyxw", "hello", "hzyxw", "WORLD", &["WORLD"]);
    rtn("414243", "616263", "ABC", "abc", "WXY", &["575859"]);
    // Shared-prefix forward match (anchored on rarest byte) + unequal-length resize.
    rtn(
        "\0\0\0A",
        "\0\0\0Z",
        "\0\0\0A",
        "\0\0\0Z",
        "\0\0\0B",
        &["\0\0\0B"],
    );
    for c in [
        crtn(b"foo", b"BAR9tail", b"/admin"),
        crtn(b"FOO", b"bar9TAIL", b"/admin"),
    ] {
        assert_eq!(
            run_tok(b"p=foo;tail", b"p=BAR9tail", 0..10, &[c], None).0[0],
            b"p=/admin;tail"
        );
    }

    // Bounds, taint clipping, `early_exit_on_find` (full `KLM` first), budget, error, max_size.
    let c_ab = [c32(CmpAttr::EQ, 4, be("ABCD"), be("WXYZ"), be("MAGC"))];
    assert_eq!(
        run_tok(b"-ABCD-ABCD", b"-WXYZ-WX", 0..999, &c_ab, None).0,
        [b"-MAGC-ABCD"]
    );
    let empty_v: [Vec<u8>; 0] = [];
    assert_eq!(run_tok(b"ABCD", b"WXYZ", 0..3, &c_ab, None).0, empty_v);
    assert_eq!(taint_len_at(&[0..6, 6..10], &mut 0, 6, 20), 4);
    assert_eq!(taint_len_at(&[0..6, 8..20], &mut 0, 6, 20), 14);

    let cmps = [
        crtn(b"abc", b"xyz", b"KLM"),
        crtn(b"foo\0", b"bar\0", b"foobar\0"),
    ];
    let mut st = mk_state(vec![BIn::new(b"abc foo".to_vec())], b"xyz bar", 0..7, &cmps);
    let run = |st: &mut TS<BIn>, early, cap, fail| {
        let mut seen = vec![];
        let mut ev = Eval(|_: &mut TS<BIn>, i: &BIn| {
            if fail {
                return Err(Error::unknown("fail"));
            }
            seen.push(i.as_ref().clone());
            Ok(if i.as_ref().starts_with(b"K") {
                ExecuteInputResult::Corpus
            } else {
                ExecuteInputResult::None
            })
        });
        let mut stg = AflppRedQueenStage::new()
            .with_early_exit_on_find(early)
            .with_max_count(cap);
        stg.perform(&mut ev, &mut (), st, &mut ()).map(|()| seen)
    };
    let all: [&[u8]; 4] = [b"KLM foo", b"KLc foo", b"Kbc foo", b"abc foobar"];
    assert!(run(&mut st, true, None, true).is_err());
    assert_eq!(run(&mut st, false, None, false).unwrap(), all);
    assert_eq!(run(&mut st, true, None, false).unwrap(), [all[0], all[3]]);
    assert_eq!(run(&mut st, false, Some(2), false).unwrap(), all[..2]);
    assert_eq!(run(&mut st, false, Some(0), false).unwrap(), empty_v);
    st.set_max_size(9);
    assert_eq!(run(&mut st, false, None, false).unwrap(), all[..3]);

    // Live autotokens + Restartable retry cap + corpus switch.
    let live = [
        crtn(b"magic\0", b"magic\0", b"\x01"),
        crtn(b"abc", b"xyz", b"KLM"),
    ];
    let inps = vec![BIn::new(b"abc".to_vec()), BIn::new(b"def".to_vec())];
    let mut st = mk_state(inps, b"xyz", 0..3, &live);
    st.add_metadata(Tokens::from([b"user"]));
    let mut runs = 0;
    {
        let mut ev = Eval(|s: &mut TS<BIn>, _: &BIn| {
            runs += 1;
            let t = s.metadata::<Tokens>()?.tokens();
            assert!(
                [&b"user"[..], b"magic", b"cigam"]
                    .iter()
                    .all(|k| t.iter().any(|x| x == k))
            );
            assert!(!t.contains(&b"magic\0".to_vec()));
            Ok(ExecuteInputResult::None)
        });
        AflppRedQueenStage::new()
            .perform(&mut ev, &mut (), &mut st, &mut ())
            .unwrap();
    }
    assert_eq!(runs, 3);
    let mut rst: AflppRedQueenStage<(), (), BIn, TS<BIn>, ()> = AflppRedQueenStage::new();
    let ids: Vec<_> = st.corpus().ids().collect();
    assert!(rst.should_restart(&mut st).unwrap());
    rst.clear_progress(&mut st).unwrap();
    assert!((0..3).all(|_| rst.should_restart(&mut st).unwrap()));
    assert!(!rst.should_restart(&mut st).unwrap());
    rst.clear_progress(&mut st).unwrap();
    st.set_corpus_id(ids[1]).unwrap();
    assert!(rst.should_restart(&mut st).unwrap());

    // Autotoken suppression/truncation, empty-taint early exit, >32B tokens, and `hshape` clamp.
    let (o1, t1) = run_tok(
        b"MaGiC",
        b"ZyXwV",
        0..5,
        &[crtn(b"magic", b"zyxwv", b"\x81")],
        None,
    );
    assert!(!o1.is_empty() && t1.contains(&b"\x81".to_vec()));
    let (pal, ne) = (0x0101_0101u32, |b: &[u8; 4]| u32::from_ne_bytes(*b));
    let tr = |o: &str, n: &str, tok: &[u8], cmp: Cmp| {
        let (ob, nb, cs) = (o.as_bytes(), n.as_bytes(), core::slice::from_ref(&cmp));
        let (a, ta) = run_tok(ob, nb, 0..ob.len(), cs, Some(1));
        let (b, tb) = run_tok(ob, nb, 0..ob.len(), cs, Some(2));
        assert!(a.len() == 1 && ta.contains(&tok.to_vec()));
        assert!(b.len() == 2 && !tb.contains(&tok.to_vec()));
    };
    tr(
        "AAAA",
        "BBBB",
        b"KEEP",
        c32(
            CmpAttr::EQ,
            4,
            be("AAAA") ^ pal,
            be("BBBB") ^ pal,
            ne(b"KEEP"),
        ),
    );
    tr(
        "n=12;",
        "n=56;",
        b"TOKN",
        c32(CmpAttr::GT, 4, 12, 56, ne(b"TOKN")),
    );
    tr(
        "MaGiC",
        "ZyXwV",
        b"tok\x81\x82",
        crtn(b"magic", b"zyxwv", b"tok\x81\x82"),
    );
    tr(
        "4142",
        "6162",
        b"\x81\x82\x83",
        crtn(b"AB", b"ab", b"\x81\x82\x83"),
    );
    let empty_cmps = [
        c32(CmpAttr::EQ, 4, 1, 2, ne(b"NOPE")),
        crtn(b"a", b"b", b"RTNK"),
    ];
    let (eo, et) = run_tok(b"ABCD", b"", 0..0, &empty_cmps, None);
    assert!(eo.is_empty() && et.is_empty());

    let long_tok = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
    let mut tsink = MockSink::default();
    try_add_autotokens(&mut |t| tsink.add_autotoken(t), long_tok, long_tok.len());
    let mut rev = long_tok.to_vec();
    rev.reverse();
    let ts = tsink.tokens.tokens();
    assert!(ts.contains(&long_tok.to_vec()) && ts.contains(&rev));
    tsink.tokens = Tokens::new();
    try_add_int_autotokens(&mut tsink, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 0);
    assert!(tsink.tokens.is_empty());
    try_add_int_autotokens(&mut tsink, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 8);
    let ts = tsink.tokens.tokens();
    assert!(ts.contains(&b"ABCD".to_vec()) && ts.contains(&b"WXYZ".to_vec()));

    // Custom input preserves non-byte fields across overwrite, splice, and corpus switches.
    let cs = [crtn(b"a", b"b", b"c"), crtn(b"foo", b"bar", b"foobar")];
    let inps = vec![Tagged(1, b"a foo".to_vec()), Tagged(2, b"a foo".to_vec())];
    let mut st = mk_state(inps, b"b bar", 0..5, &cs);
    let mut seen = vec![];
    let mut ev = Eval(|_: &mut TS<Tagged>, i: &Tagged| {
        seen.push((i.0, i.1.clone()));
        Ok(ExecuteInputResult::None)
    });
    let mut stage = AflppRedQueenStage::new();
    for id in st.corpus().ids().collect::<Vec<_>>() {
        st.set_corpus_id(id).unwrap();
        stage.perform(&mut ev, &mut (), &mut st, &mut ()).unwrap();
    }
    assert_eq!(
        seen,
        [
            (1, b"c foo".to_vec()),
            (1, b"a foobar".to_vec()),
            (2, b"c foo".to_vec()),
            (2, b"a foobar".to_vec()),
        ]
    );
}

fn check_xform<T: RedQueenInt>(len: usize, w: usize, r: usize, rand: &mut StdRand) {
    let (kind, bin) = (r % 8, r % 2 == 1);
    let alpha = |x: u64| b'a' + (x % 26) as u8 - 32 * ((x >> 8) & 1) as u8;
    let mut mk = || {
        (0..len)
            .map(|_| {
                let x = rand.next();
                if bin { x as u8 } else { alpha(x) }
            })
            .collect::<Vec<_>>()
    };
    let (mut orig, mut new) = (mk(), mk());
    let off = rand.next() as usize % (len - w + 1);
    if bin && kind / 2 >= 2 {
        for i in off..off + w {
            (orig[i], new[i]) = (alpha(rand.next()), alpha(rand.next()));
        }
    }
    match kind / 2 {
        2 => orig[off].make_ascii_uppercase(),
        3 => orig[off].make_ascii_lowercase(),
        _ => {}
    }
    if orig[off..off + w] == new[off..off + w] {
        new[off] = if orig[off] == b'a' { b'b' } else { b'a' };
    }
    let mask = T::width_mask(w);
    let mut key = T::from_u64_masked(rand.next()) & mask;
    if key == T::ZERO {
        key = T::ONE;
    }
    let ord: ByteOrder = [ByteOrder::Big, ByteOrder::Little][kind % 2];
    let xf = |buf: &[u8]| {
        let v: T = ord.read_width(buf, off, w);
        match kind / 2 {
            0 => v.wrapping_sub(key) & mask,
            1 => v ^ key,
            2 => v.to_ascii_lowercase(),
            _ => v.to_ascii_uppercase(),
        }
    };
    let (pat, o_pat) = (xf(&orig), xf(&new));
    let mut rep = T::from_u64_masked(rand.next()) & mask;
    let invert = |r_val: T| match kind / 2 {
        0 => r_val.wrapping_add(key) & mask,
        1 => r_val ^ key,
        2 => r_val.to_ascii_uppercase(),
        _ => r_val.to_ascii_lowercase(),
    };
    let orig_val: T = ord.read_width(&orig, off, w);
    if invert(rep) == orig_val {
        rep = rep.wrapping_add(T::ONE) & mask;
    }
    let solution = ord.encode(invert(rep));
    let solution = (off, ord.slice(solution.as_ref(), w).to_vec());
    let side = IntSide {
        pat,
        o_pat,
        rep,
        rep_is_stable: true,
        attr: CmpAttr::EQ,
        check_case: false,
        has_direct_match: false,
    };
    let taint = if r.is_multiple_of(3) {
        core::iter::once(off..off + w).collect()
    } else {
        vec![]
    };
    let mut idx = FirstByteIndex::default();
    idx.build(&orig, &new, true);
    let mut ctx = PassContext {
        cfg: RedQueenConfig::default(),
        orig: &orig,
        new: &new,
        taint: &taint,
        input_len: idx.indexed_len,
        max_size: len,
        index: &mut idx,
    };
    let (mut sink, mut st) = (MockSink::default(), ScanState::default());
    scan_int_transforms(&mut ctx, [Some(side), None], w, &mut st, &mut sink).unwrap();
    assert!(
        sink.writes.contains(&solution),
        "missing {solution:?} in {:?}",
        sink.writes
    );

    // Exact parity against unfiltered changed-window scanning (zero false negatives/positives).
    let (mut direct_sink, mut direct_st, mut ti) = (MockSink::default(), ScanState::default(), 0);
    let mut side_case = side;
    side_case.check_case = side.pat.all_ascii_alpha_width(w) && side.o_pat.all_ascii_alpha_width(w);
    let sides = [Some(side_case), None];
    for range in ctx.index.changed_window_ranges(w, ctx.input_len) {
        for o in range {
            check_transform_window(
                &ctx,
                &sides,
                w,
                o,
                &mut ti,
                &mut direct_st,
                &mut direct_sink,
            )
            .unwrap();
        }
    }
    assert_eq!(sink.writes, direct_sink.writes);
}

#[test]
fn test_transform_filters_and_retained_index() {
    let mut rand = StdRand::with_seed(1);
    for r in 0..32 {
        let len = 32 + r % 48;
        check_xform::<u16>(len, 2, r, &mut rand);
        check_xform::<u32>(len, 3, r, &mut rand);
        check_xform::<u32>(len, 4, r, &mut rand);
        check_xform::<u64>(len, 8, r, &mut rand);
        check_xform::<u128>(len, 16, r, &mut rand);
    }
    for r in 0..8 {
        check_xform::<u16>(U16_DELTA_INDEX_MIN_WINDOWS + 64, 2, r, &mut rand);
    }

    // One large input does not pin its index.
    let mut index = FirstByteIndex::default();
    let big = vec![b' '; MAX_RETAINED_SCRATCH_BYTES + 1];
    index.build(&big, &big, true);
    assert!(index.offsets.capacity() >= big.len());
    index.build(b"foo 12", b"bar 34", true);
    assert!(index.offsets.capacity() < big.len());
}

#[test]
fn streaming_stage_dedups_symmetric_sites_and_latches_budget() {
    let orig = b"AAAA_hello___".to_vec();
    let new = b"BBBB_world___".to_vec();
    let int_gt = || c32(CmpAttr::GT, 4, be("AAAA"), be("BBBB"), be("MAGC"));
    let int_lt_swapped = || crhs(CmpAttr::LT, be("MAGC"), be("AAAA"), be("BBBB"));
    let rtn_fwd = || crtn(b"hello", b"world", b"MAGIC");
    let rtn_swapped = || {
        let mk = |a, b| CmpValues::Bytes((CmplogBytes::from_slice(a), CmplogBytes::from_slice(b)));
        Cmp(
            CmpAttr::NONE,
            5,
            mk(b"MAGIC", b"hello"),
            mk(b"MAGIC", b"world"),
        )
    };

    let count_evals = |cmps: &[_]| {
        let mut st = mk_state(vec![BIn::new(orig.clone())], &new, 0..orig.len(), cmps);
        let mut count = 0usize;
        let mut ev = Eval(|_: &mut TS<BIn>, _: &BIn| {
            count += 1;
            Ok(ExecuteInputResult::None)
        });
        AflppRedQueenStage::with_cmplog_options(false, true)
            .perform(&mut ev, &mut (), &mut st, &mut ())
            .unwrap();
        count
    };
    let once = count_evals(&[int_gt(), rtn_fwd()]);
    assert!(once > 0);
    // Identical and operand-swapped comparisons across sites must cost the same evaluations.
    assert_eq!(
        count_evals(&[
            int_gt(),
            int_gt(),
            int_lt_swapped(),
            rtn_fwd(),
            rtn_fwd(),
            rtn_swapped()
        ]),
        once
    );

    #[cfg(feature = "std")]
    {
        let mut st = mk_state(vec![BIn::new(orig)], &new, 0..13, &[int_gt(), rtn_fwd()]);
        let mut count = 0usize;
        let mut ev = Eval(|_: &mut TS<BIn>, _: &BIn| {
            count += 1;
            Ok(ExecuteInputResult::None)
        });
        AflppRedQueenStage::new()
            .with_max_duration(Some(core::time::Duration::ZERO))
            .perform(&mut ev, &mut (), &mut st, &mut ())
            .unwrap();
        assert_eq!(count, 0);

        // Once expired, Budget latches timed_out for both inner polls and take().
        let mut budget =
            super::Budget::new(Some(10)).with_max_duration(Some(core::time::Duration::ZERO));
        assert!(budget.is_exhausted());
        assert!(budget.is_exhausted());
        assert!(!budget.take());
    }
}

#[test]
fn cmp_values_redqueen_solves_dedups_preserves_const_autotoken_and_exact_capacity() {
    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    unsafe {
        CmpValuesMetadata::register();
        Tokens::register();
    }

    let mut seed = 0x1122_3344u32.to_le_bytes().to_vec();
    seed.extend_from_slice(b" 1234 hello abcd");
    let mut state = mk_state(vec![BIn::new(seed)], &[], 0..0, &[]);

    let const_tok = u32::from_le_bytes(*b"MAGC");
    let mut meta = CmpValuesMetadata::new();
    meta.push_u32(0xdead_beef, 0x1122_3344, true);
    meta.push_u32(0xdead_beef, 0x1122_3344, false);
    meta.push_u32(0x1122_3344, 0xdead_beef, false);
    // Regression: `(v0, v1, false)` preceding `(v0, v1, true)` must not drop `v0`'s const autotoken.
    meta.push_u32(const_tok, 0x9988_7766, false);
    meta.push_u32(const_tok, 0x9988_7766, true);
    meta.push_u32(9876, 1234, true);
    meta.push_bytes(b"HELLO", b"WORLD");
    meta.push_bytes(b"WORLD", b"HELLO");
    meta.push_bytes(b"abcd", b"LONGKEYWORD");
    meta.push_bytes(b"zzz", b"AUTOTOKEN");
    state.add_metadata(meta);

    let mut seen = Vec::new();
    let mut saw_overwrite = false;
    let mut saw_splice = false;
    let orig_len = 4 + b" 1234 hello abcd".len();
    let mut ev = Eval(|_: &mut TS<BIn>, inp: &BIn| {
        let inner: &Vec<u8> = inp.as_ref();
        assert_eq!(inner.capacity(), inner.len());
        if inner.len() == orig_len {
            saw_overwrite = true;
        } else {
            saw_splice = true;
        }
        seen.push(inner.clone());
        Ok(ExecuteInputResult::None)
    });
    CmpValuesRedQueenStage::with_options(true, true)
        .with_early_exit_on_find(false)
        .perform(&mut ev, &mut (), &mut state, &mut ())
        .unwrap();

    assert!(saw_overwrite && saw_splice);
    assert_eq!(
        seen.iter()
            .filter(|b| b.starts_with(&0xdead_beefu32.to_le_bytes()))
            .count(),
        1
    );
    assert!(
        seen.iter()
            .any(|b| b.starts_with(&0xdead_bef0u32.to_le_bytes()))
    );
    assert!(seen.iter().any(|b| b.windows(4).any(|w| w == b"9876")));
    assert_eq!(
        seen.iter()
            .filter(|b| b.windows(5).any(|w| w == b"world"))
            .count(),
        1
    );
    assert!(
        seen.iter()
            .any(|b| b.windows(11).any(|w| w == b"LONGKEYWORD"))
    );
    let toks = state.metadata::<Tokens>().unwrap().tokens();
    assert!(toks.contains(&b"AUTOTOKEN".to_vec()));
    assert!(toks.contains(&b"MAGC".to_vec()));

    // `u8`-only metadata skips setup and runs zero evaluations.
    let mut u8_only = CmpValuesMetadata::new();
    u8_only.push_u8(b'a', b'b', true);
    *state.metadata_mut::<CmpValuesMetadata>().unwrap() = u8_only;
    let mut u8_evals = 0usize;
    let mut u8_ev = Eval(|_: &mut TS<BIn>, _: &BIn| {
        u8_evals += 1;
        Ok(ExecuteInputResult::None)
    });
    CmpValuesRedQueenStage::with_options(true, true)
        .perform(&mut u8_ev, &mut (), &mut state, &mut ())
        .unwrap();
    assert_eq!(u8_evals, 0);
}
