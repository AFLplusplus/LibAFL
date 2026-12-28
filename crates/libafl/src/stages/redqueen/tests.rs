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
        scan_int_transforms,
    },
    rtn::{scan_rtn_cmp_indexed, try_add_autotokens},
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

type TS<I = BytesInput> = StdState<InMemoryCorpus<I>, I, StdRand, InMemoryCorpus<I>>;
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
fn c32(a: CmpAttr, w: u16, orig: u32, nv: u32, t: u32) -> Cmp {
    Cmp(
        a,
        w,
        CmpValues::U32((orig, t, false)),
        CmpValues::U32((nv, t, false)),
    )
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

fn mk_state<I: Input>(inps: Vec<I>, n: &[u8], t: Range<usize>, cs: &[Cmp]) -> TS<I> {
    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    {
        use core::sync::atomic::{AtomicU8, Ordering};
        static REGISTERED: AtomicU8 = AtomicU8::new(0);
        if REGISTERED
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: Registered once before any `SerdeAnyMap` access across test threads.
            unsafe {
                crate::stages::RetryCountRestartHelper::register();
                AflppCmpValuesMetadata::register();
                CmpValuesMetadata::register();
                TaintMetadata::register();
                Tokens::register();
            }
            REGISTERED.store(2, Ordering::Release);
        } else {
            while REGISTERED.load(Ordering::Acquire) != 2 {
                core::hint::spin_loop();
            }
        }
    }
    let mut corpus = InMemoryCorpus::new();
    for inp in inps {
        corpus.add(Testcase::new(inp)).unwrap();
    }
    let first = corpus.first().unwrap();
    let (rng, sol) = (StdRand::with_seed(0), InMemoryCorpus::new());
    let mut st: TS<I> = StdState::new(rng, corpus, sol, &mut (), &mut ()).unwrap();
    st.set_corpus_id(first).unwrap();
    let mut meta = AflppCmpValuesMetadata::new();
    for (idx, Cmp(attr, len, orig, nv)) in cs.iter().enumerate() {
        let kind = u16::from(matches!(orig, CmpValues::Bytes(_)));
        let raw = 1 | ((*len - 1) << 6) | (kind << 11) | (u16::from(attr.raw()) << 12);
        meta.push_pair(idx, AflppCmpLogHeader::new_with_raw_value(raw), orig, nv);
    }
    st.add_metadata(meta);
    st.add_metadata(TaintMetadata::new(
        n.to_vec(),
        (!t.is_empty()).then_some(t).into_iter().collect(),
    ));
    st
}

fn run_tok(
    o: &[u8],
    n: &[u8],
    t: Range<usize>,
    cs: &[Cmp],
    cap: Option<usize>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let inp = BytesInput::new(o.to_vec());
    let mut st = mk_state(vec![inp.clone()], n, t, cs);
    let mut seen = vec![];
    let mut ev = Eval(|_: &mut TS, i: &BytesInput| {
        // Spare capacity behind the input would hide target over-reads from `ASan`.
        assert_eq!(i.as_ref().capacity(), i.as_ref().len());
        seen.push(i.as_ref().clone());
        Ok(ExecuteInputResult::None)
    });
    AflppRedQueenStage::with_cmplog_options(true, true)
        .with_early_exit_on_find(false)
        .with_max_execs(cap)
        .perform(&mut ev, &mut (), &mut st, &mut ())
        .unwrap();
    let toks = st
        .metadata_map()
        .get::<Tokens>()
        .map_or_else(Vec::new, |t| t.tokens().to_vec());
    if cap.is_none() {
        let mut rq = AflppRedQueen::with_cmplog_options(true, true);
        let m: Vec<BytesInput> = rq.multi_mutate(&mut st, &inp, None).unwrap();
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
    fn is_stopped(&mut self) -> bool {
        false
    }
    fn add_autotoken(&mut self, _: &[u8]) {}
}

#[test]
fn test_indexed_solver_core() {
    use ArithDir::{Greater as G, Lesser as L};
    use ArithStep::{Float, Int};
    let sw_lo = [0, 1, 4, 5, 2, 3, 6, 7];
    for raw in 0..=u8::MAX {
        let (a, lo, fp) = (CmpAttr::from_raw(raw), (raw & 7) as usize, (raw & 8) != 0);
        let dir = match lo {
            0 | 1 => None,
            2 | 5 | 6 => Some(G),
            _ => Some(L),
        };
        let sw = a.swapped();
        assert_eq!(sw.raw(), (raw & 0xf8) | sw_lo[lo]);
        assert_eq!((sw.swapped(), sw.is_fp()), (a, fp));
        assert_eq!(a.allows_transforms(), raw <= 1);
        assert_eq!(a.arith_step(), dir.map(if fp { Float } else { Int }));
    }

    // Direct BE/LE, palindrome dedup, XOR, ASCII case, u16, RHS, 24-bit, float/u128 arith.
    let (key, eq, gt) = (0x5a5a_a5a5u32, CmpAttr::EQ, CmpAttr::GT);
    let b4 = |ov, nv, pv, qv, rv, kv, exp: &[&str]| {
        let c = c32(eq, 4, be(pv) ^ kv, be(qv) ^ kv, be(rv) ^ kv);
        chk_s(ov, nv, c, exp);
    };
    b4("ABCD", "WXYZ", "ABCD", "WXYZ", "MAGC", 0, &["MAGC"]);
    b4("DCBA", "ZYXW", "ABCD", "WXYZ", "MAGC", 0, &["CGAM"]);
    b4("ABCD", "WXYZ", "ABCD", "QQQQ", "MAGC", 0, &[]);
    b4("AAAA", "ZZZZ", "AAAA", "ZZZZ", "BBBB", 0, &["BBBB"]);
    b4(
        "AAAA",
        "ZZZZ",
        "AAAA",
        "ZZZZ",
        "MAGC",
        0,
        if cfg!(target_endian = "little") {
            &["CGAM", "MAGC"]
        } else {
            &["MAGC", "CGAM"]
        },
    );
    b4("ABCD", "WXYZ", "ABCD", "WXYZ", "MAGC", key, &["MAGC"]);
    b4("AbCd", "wXYz", "abcd", "wxyz", "foo1", 0, &["FOO1"]);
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
    let pal_gt = c32(gt, 4, be("AAAA"), be("ZZZZ"), be("BBBB"));
    chk_s(
        "AAAA",
        "ZZZZ",
        pal_gt,
        if cfg!(target_endian = "little") {
            &["BBBB", "CBBB", "BBBC"]
        } else {
            &["BBBB", "BBBC", "CBBB"]
        },
    );
    let w16 = |b: [u8; 2]| u16::from_be_bytes(b).wrapping_add(0x1337);
    let u16v = |a, b| CmpValues::U16((w16(a), w16(b), false));
    let c16 = Cmp(eq, 2, u16v(*b"AB", *b"OK"), u16v(*b"YQ", *b"OK"));
    chk(b"AB", b"YQ", c16, &[b"OK"]);
    let add = |s| be(s).wrapping_add(0x1337);
    let cr = crhs(eq, add("MAGC"), add("ABCD"), add("W9Y!"));
    chk_s("ABCD", "W9Y!", cr, &["MAGC"]);

    let w24 = |v: u32| {
        let b = v.to_be_bytes();
        [0xff, b[1], b[2], b[3], 0xff]
    };
    let (p24, q24, r24) = (0x12_3456u32, 0x78_9abc, 0xab_cdef);
    let c24 = c32(eq, 3, p24, q24, r24);
    chk(&w24(p24), &w24(q24), c24, &[&w24(r24)]);
    let (o32, n32, b32) = (100u32.to_be_bytes(), 200u32.to_be_bytes(), u32::to_be_bytes);
    let (e_gt, e_lt): (&[&[u8]], &[&[u8]]) = (&[&b32(500), &b32(501)], &[&b32(500), &b32(499)]);
    chk(&o32, &n32, c32(gt, 4, 100, 200, 500), e_gt);
    chk(&o32, &n32, c32(CmpAttr::GE, 4, 100, 200, 500), e_lt);
    chk(&o32, &n32, c32(CmpAttr::LT, 4, 100, 200, 500), e_lt);
    chk(&o32, &n32, crhs(CmpAttr::LE, 500, 100, 200), e_lt);
    let (b1, b2, bt) = (1.5f32.to_bits(), 2.5f32.to_bits(), 10.25f32.to_bits());
    let ef: &[&[u8]] = &[&b32(bt), &11.25f32.to_be_bytes()];
    chk(&b32(b1), &b32(b2), c32(gt.with_fp(), 4, b1, b2, bt), ef);
    let (o128, n128, t128) = ((1u128 << 120) | 7, (2u128 << 120) | 9, (3u128 << 120) | 0xb);
    let u128v = |x| CmpValues::U128((x, t128, false));
    let (ob, nb, tb, tp) = (
        o128.to_be_bytes(),
        n128.to_be_bytes(),
        t128.to_be_bytes(),
        (t128 + 1).to_be_bytes(),
    );
    chk(&ob, &nb, Cmp(gt, 16, u128v(o128), u128v(n128)), &[&tb, &tp]);

    // Routines, taint, budget truncation autotokens, empty taint, and >32B tokens.
    let rtn = |ov, nv, pv: &str, qv: &str, rv: &str, exp: &[&str]| {
        let c = crtn(pv.as_bytes(), qv.as_bytes(), rv.as_bytes());
        chk_s(ov, nv, c, exp);
    };
    let e_rtn: &[&str] = &["-KLM-", "-KLc-", "-Kbc-"];
    rtn("-abc-", "-xyz-", "abc", "xyz", "KLM", e_rtn);
    rtn("G foo", "G xyz", "foo\0", "xyz\0", "foob\0", &["G foob"]);
    rtn("\0\0A", "\0\0Z", "\0\0A", "\0\0Z", "\0\0B", &["\0\0B"]);
    let rsz = crtn(b"foo", b"BAR9tail", b"/admin");
    assert_eq!(
        run_tok(b"p=foo;tail", b"p=BAR9tail", 0..10, &[rsz], None).0[0],
        b"p=/admin;tail"
    );
    assert_eq!(taint_len_at(&[0..6, 6..10], &mut 0, 6, 20), 4);
    assert_eq!(taint_len_at(&[0..6, 8..20], &mut 0, 6, 20), 14);
    let (pal, ne) = (0x0101_0101u32, |b: &[u8; 4]| u32::from_ne_bytes(*b));
    let cx = || c32(eq, 4, be("AAAA") ^ pal, be("BBBB") ^ pal, ne(b"KEEP"));
    let (a, ta) = run_tok(b"AAAA", b"BBBB", 0..4, &[cx()], Some(1));
    let (b, tb) = run_tok(b"AAAA", b"BBBB", 0..4, &[cx()], Some(2));
    assert!(a.len() == 1 && ta.contains(&b"KEEP".to_vec()));
    assert!(b.len() == 2 && !tb.contains(&b"KEEP".to_vec()));
    let empty_cmps = [c32(eq, 4, 1, 2, ne(b"NOPE")), crtn(b"a", b"b", b"RTNK")];
    let (eo, et) = run_tok(b"ABCD", b"", 0..0, &empty_cmps, None);
    assert!(eo.is_empty() && et.is_empty());
    let long_tok = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
    let mut toks = Tokens::new();
    let mut push = |t: &[u8]| {
        toks.add_token(t);
    };
    try_add_autotokens(&mut push, long_tok, long_tok.len());
    let mut rev = long_tok.to_vec();
    rev.reverse();
    assert!(toks.tokens().contains(&long_tok.to_vec()) && toks.tokens().contains(&rev));
}

#[test]
fn test_ascii2num_and_rtn_heuristics() {
    let (eq, gt, neg) = (CmpAttr::EQ, CmpAttr::GT, i32::cast_unsigned);
    let asc = |o, n, a, p, q, r, e: &[&str]| chk_s(o, n, c32(a, 4, p, q, r), e);
    asc("n=12;", "n=56;", eq, 12, 56, 9876, &["n=9876;"]);
    asc("n=12;", "n=56;", eq, 12, 56, 78, &["n=78;"]);
    asc("n=12;", "n=56;", eq.with_fp(), 12, 56, 9876, &[]);
    let dual: &[&str] = &["n=0;", "n=4294967295;", "n=-1;"];
    asc("n=12;", "n=56;", CmpAttr::LT, 12, 56, 0, dual);
    asc(
        "n=-42;",
        "n=-99;",
        eq,
        neg(-42),
        neg(-99),
        neg(-1000),
        &["n=-1000;"],
    );
    let hx: &[&str] = &["n=0xface;", "n=0xfacf;"];
    asc("n=0x1a;", "n=0x3c;", gt, 0x1a, 0x3c, 0xface, hx);
    asc("n=0x1A;", "n=0x3C;", eq, 0x1a, 0x3c, 0xfe, &["n=0xFE;"]);
    asc("n=0x1a;", "n=1k3c;", eq, 0x1a, 1, 0xface, &["n=0xface;"]);
    asc("42", "99", eq, 42, 99, 1337, &["1337"]);
    let u64a = |x| CmpValues::U64((x, 9876, false));
    chk_s(
        "n=12;",
        "n=56;",
        Cmp(eq, 8, u64a(12), u64a(56)),
        &["n=9876;"],
    );

    // Equal-length `ascii2num` uses in-place overwrite instead of splicing.
    let st = mk_state(
        vec![BytesInput::new(b"n=12;".to_vec())],
        b"n=56;",
        0..5,
        &[c32(eq, 4, 12, 56, 78)],
    );
    let mut sink = MockSink::default();
    let cfg = RedQueenConfig {
        enable_transform: true,
        enable_arith: false,
        early_exit_on_find: false,
    };
    let pass = RedQueenPass {
        cfg,
        cmp_meta: st.metadata::<AflppCmpValuesMetadata>().unwrap(),
        taint_meta: st.metadata::<TaintMetadata>().unwrap(),
        orig_bytes: b"n=12;",
        max_size: 64,
    };
    run_redqueen_pass(
        &pass,
        &mut FirstByteIndex::default(),
        &mut SeenCmps::default(),
        &mut sink,
    )
    .unwrap();
    assert_eq!((sink.writes, sink.splices), (vec![(2, b"78".to_vec())], 0));

    // Match-before, case-insensitive (+ resize), and NUL-padded field overwrite.
    let rtn = |o, n, p: &str, q: &str, r: &str, e: &[&str]| {
        chk_s(o, n, crtn(p.as_bytes(), q.as_bytes(), r.as_bytes()), e);
    };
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
    let ci_rsz = crtn(b"FOO", b"bar9TAIL", b"/admin");
    assert_eq!(
        run_tok(b"p=foo;tail", b"p=BAR9tail", 0..10, &[ci_rsz], None).0[0],
        b"p=/admin;tail"
    );
    let (fld, nfld) = (b"abc\0\0\0\0\0TAIL", b"xyz\0\0\0\0\0TAIL");
    let grown = crtn(b"abc\0", b"xyz\0", b"LONGER\0");
    let out = run_tok(fld, nfld, 0..fld.len(), &[grown], None).0;
    assert_eq!(
        (&out[0][..], &out[1][..]),
        (&b"LONGER\0\0\0\0\0TAIL"[..], &b"LONGER\0\0TAIL"[..])
    );
    // Budget truncation preserves autotokens on ascii2num and case-insensitive routines.
    let ne = |b: &[u8; 4]| u32::from_ne_bytes(*b);
    let tr = |o: &[u8], n: &[u8], tok: &[u8], cmp: Cmp| {
        let (a, ta) = run_tok(o, n, 0..o.len(), core::slice::from_ref(&cmp), Some(1));
        let (b, tb) = run_tok(o, n, 0..o.len(), core::slice::from_ref(&cmp), Some(2));
        assert!(a.len() == 1 && ta.contains(&tok.to_vec()));
        assert!(b.len() == 2 && !tb.contains(&tok.to_vec()));
    };
    tr(b"n=12;", b"n=56;", b"TOKN", c32(gt, 4, 12, 56, ne(b"TOKN")));
    tr(
        b"MaGiC",
        b"ZyXwV",
        b"tok\x81\x82",
        crtn(b"magic", b"zyxwv", b"tok\x81\x82"),
    );
}

#[test]
fn test_stage_lifecycle_and_custom_input() {
    let cmps = [
        crtn(b"abc", b"xyz", b"KLM"),
        crtn(b"foo\0", b"bar\0", b"foobar\0"),
    ];
    let mut st = mk_state(
        vec![BytesInput::new(b"abc foo".to_vec())],
        b"xyz bar",
        0..7,
        &cmps,
    );
    let run = |st: &mut TS, early, cap, fail| {
        let mut seen = vec![];
        let mut ev = Eval(|_: &mut TS, i: &BytesInput| {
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
        AflppRedQueenStage::new()
            .with_early_exit_on_find(early)
            .with_max_execs(cap)
            .perform(&mut ev, &mut (), st, &mut ())
            .map(|()| seen)
    };
    let all: [&[u8]; 4] = [b"KLM foo", b"KLc foo", b"Kbc foo", b"abc foobar"];
    assert!(run(&mut st, true, None, true).is_err());
    assert_eq!(run(&mut st, false, None, false).unwrap(), all);
    assert_eq!(run(&mut st, true, None, false).unwrap(), [all[0], all[3]]);
    assert_eq!(run(&mut st, false, Some(2), false).unwrap(), all[..2]);
    assert_eq!(run(&mut st, false, Some(0), false).unwrap(), &all[..0]);
    st.set_max_size(9);
    assert_eq!(run(&mut st, false, None, false).unwrap(), all[..3]);

    // Live autotokens + Restartable retry cap + corpus switch.
    let live = [
        crtn(b"magic\0", b"magic\0", b"\x01"),
        crtn(b"abc", b"xyz", b"KLM"),
    ];
    let inps = vec![
        BytesInput::new(b"abc".to_vec()),
        BytesInput::new(b"def".to_vec()),
    ];
    let mut st = mk_state(inps, b"xyz", 0..3, &live);
    st.add_metadata(Tokens::from([b"user"]));
    let mut runs = 0;
    {
        let mut ev = Eval(|s: &mut TS, _: &BytesInput| {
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
    let mut rst: AflppRedQueenStage<(), (), BytesInput, TS, ()> = AflppRedQueenStage::new();
    let ids: Vec<_> = st.corpus().ids().collect();
    assert!(rst.should_restart(&mut st).unwrap());
    rst.clear_progress(&mut st).unwrap();
    assert!((0..3).all(|_| rst.should_restart(&mut st).unwrap()));
    assert!(!rst.should_restart(&mut st).unwrap());
    rst.clear_progress(&mut st).unwrap();
    st.set_corpus_id(ids[1]).unwrap();
    assert!(rst.should_restart(&mut st).unwrap());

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
    let exp = [
        (1, b"c foo".to_vec()),
        (1, b"a foobar".to_vec()),
        (2, b"c foo".to_vec()),
        (2, b"a foobar".to_vec()),
    ];
    assert_eq!(seen, exp);
}

fn check_xform<T: RedQueenInt>(len: usize, w: usize, r: usize, rand: &mut StdRand) {
    let (kind, bin) = (r % 8, r % 2 == 1);
    let alpha = |x: u64| b'a' + (x % 26) as u8 - 32 * ((x >> 8) & 1) as u8;
    let mut mk = || {
        (0..len)
            .map(|_| {
                if bin {
                    rand.next() as u8
                } else {
                    alpha(rand.next())
                }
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
    let key = match T::from_u64_masked(rand.next()) & mask {
        k if k == T::ZERO => T::ONE,
        k => k,
    };
    let ord = [ByteOrder::Big, ByteOrder::Little][kind % 2];
    let xf = |buf: &[u8]| {
        let v: T = ord.read_width(buf, off, w);
        match kind / 2 {
            0 => v.wrapping_sub(key) & mask,
            1 => v ^ key,
            2 => v.to_ascii_lowercase(),
            _ => v.to_ascii_uppercase(),
        }
    };
    let inv = |v: T| match kind / 2 {
        0 => v.wrapping_add(key) & mask,
        1 => v ^ key,
        2 => v.to_ascii_uppercase(),
        _ => v.to_ascii_lowercase(),
    };
    let mut rep = T::from_u64_masked(rand.next()) & mask;
    if inv(rep) == ord.read_width(&orig, off, w) {
        rep = rep.wrapping_add(T::ONE) & mask;
    }
    let sol = (off, ord.slice(ord.encode(inv(rep)).as_ref(), w).to_vec());
    let side = IntSide {
        pat: xf(&orig),
        o_pat: xf(&new),
        rep,
        rep_is_stable: true,
        attr: CmpAttr::EQ,
        check_case: false,
        has_direct_match: false,
    };
    let taint: Vec<_> = r
        .is_multiple_of(3)
        .then_some(off..off + w)
        .into_iter()
        .collect();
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
    assert!(sink.writes.contains(&sol), "missing {sol:?}");

    // Exact parity against unfiltered changed-window scanning (zero false negatives/positives).
    let (mut direct, mut dst, mut ti) = (MockSink::default(), ScanState::default(), 0);
    let mut sc = side;
    sc.check_case = side.pat.all_ascii_alpha_width(w) && side.o_pat.all_ascii_alpha_width(w);
    for range in ctx.index.changed_window_ranges(w, ctx.input_len) {
        for o in range {
            check_transform_window(
                &ctx,
                &[Some(sc), None],
                w,
                o,
                &mut ti,
                &mut dst,
                &mut direct,
            )
            .unwrap();
        }
    }
    assert_eq!(sink.writes, direct.writes);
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
    let mut index = FirstByteIndex::default();
    let big = vec![b' '; MAX_RETAINED_SCRATCH_BYTES + 1];
    index.build(&big, &big, true);
    assert!(index.offsets.capacity() >= big.len());
    index.build(b"foo 12", b"bar 34", true);
    assert!(index.offsets.capacity() < big.len());
}

#[test]
fn dedup_budget_and_cmp_values_stage() {
    // Cross-site + symmetric operand dedup costs identical evals to unique sites.
    let (orig, new) = (b"AAAA_hello___".to_vec(), b"BBBB_world___".to_vec());
    let int_gt = || c32(CmpAttr::GT, 4, be("AAAA"), be("BBBB"), be("MAGC"));
    let int_sw = || crhs(CmpAttr::LT, be("MAGC"), be("AAAA"), be("BBBB"));
    let rtn_fw = || crtn(b"hello", b"world", b"MAGIC");
    let rtn_sw = || {
        let mk = |a, b| CmpValues::Bytes((CmplogBytes::from_slice(a), CmplogBytes::from_slice(b)));
        Cmp(
            CmpAttr::NONE,
            5,
            mk(b"MAGIC", b"hello"),
            mk(b"MAGIC", b"world"),
        )
    };
    let count_evals = |cmps: &[_]| {
        let mut st = mk_state(
            vec![BytesInput::new(orig.clone())],
            &new,
            0..orig.len(),
            cmps,
        );
        let mut n = 0usize;
        let mut ev = Eval(|_: &mut TS, _: &BytesInput| {
            n += 1;
            Ok(ExecuteInputResult::None)
        });
        AflppRedQueenStage::with_cmplog_options(false, true)
            .perform(&mut ev, &mut (), &mut st, &mut ())
            .unwrap();
        n
    };
    let once = count_evals(&[int_gt(), rtn_fw()]);
    assert!(once > 0);
    let duped = [int_gt(), int_gt(), int_sw(), rtn_fw(), rtn_fw(), rtn_sw()];
    assert_eq!(count_evals(&duped), once);

    #[cfg(feature = "std")]
    {
        let mut st = mk_state(
            vec![BytesInput::new(orig)],
            &new,
            0..13,
            &[int_gt(), rtn_fw()],
        );
        let mut n = 0usize;
        let mut ev = Eval(|_: &mut TS, _: &BytesInput| {
            n += 1;
            Ok(ExecuteInputResult::None)
        });
        AflppRedQueenStage::new()
            .with_max_duration(Some(core::time::Duration::ZERO))
            .perform(&mut ev, &mut (), &mut st, &mut ())
            .unwrap();
        assert_eq!(n, 0);
        let mut b =
            super::Budget::new(Some(10)).with_max_duration(Some(core::time::Duration::ZERO));
        assert!(b.is_exhausted() && b.is_exhausted() && !b.take());
    }

    // CmpValuesRedQueenStage: BE/LE, ±1 arith, ascii2num, case, splice, exact capacity, const token.
    let mut seed = 0x1122_3344u32.to_le_bytes().to_vec();
    seed.extend_from_slice(b" 1234 hello abcd");
    let orig_len = seed.len();
    let mut state = mk_state(vec![BytesInput::new(seed)], &[], 0..0, &[]);
    let const_tok = u32::from_le_bytes(*b"MAGC");
    let mut meta = CmpValuesMetadata::new();
    meta.push_u32(0xdead_beef, 0x1122_3344, true);
    meta.push_u32(0xdead_beef, 0x1122_3344, false);
    meta.push_u32(0x1122_3344, 0xdead_beef, false);
    meta.push_u32(const_tok, 0x9988_7766, false);
    meta.push_u32(const_tok, 0x9988_7766, true);
    meta.push_u32(9876, 1234, true);
    meta.push_bytes(b"HELLO", b"WORLD");
    meta.push_bytes(b"WORLD", b"HELLO");
    meta.push_bytes(b"abcd", b"LONGKEYWORD");
    meta.push_bytes(b"zzz", b"AUTOTOKEN");
    // C4: satisfied `v0 == v1` compares still emit deduped text autotokens.
    let eq_const = u32::from_le_bytes(*b"EQTK");
    meta.push_u32(eq_const, eq_const, true);
    meta.push_u32(eq_const, eq_const, true);
    meta.push_bytes(b"EQSTR", b"EQSTR");
    meta.push_bytes(b"EQSTR", b"EQSTR");
    meta.push_bytes(b"\x01\x02\x03\x04", b"\x01\x02\x03\x04");
    state.add_metadata(meta);

    let (mut seen, mut saw_ow, mut saw_sp) = (Vec::new(), false, false);
    let mut ev = Eval(|_: &mut TS, inp: &BytesInput| {
        let b: &Vec<u8> = inp.as_ref();
        assert_eq!(b.capacity(), b.len());
        if b.len() == orig_len {
            saw_ow = true;
        } else {
            saw_sp = true;
        }
        seen.push(b.clone());
        Ok(ExecuteInputResult::None)
    });
    CmpValuesRedQueenStage::with_cmplog_options(true, true)
        .with_early_exit_on_find(false)
        .perform(&mut ev, &mut (), &mut state, &mut ())
        .unwrap();

    assert!(saw_ow && saw_sp);
    let has_pre = |v: u32| {
        seen.iter()
            .filter(|b| b.starts_with(&v.to_le_bytes()))
            .count()
    };
    let has_win = |w: &[u8]| {
        seen.iter()
            .filter(|b| b.windows(w.len()).any(|s| s == w))
            .count()
    };
    assert_eq!((has_pre(0xdead_beef), has_win(b"world")), (1, 1));
    assert!(has_pre(0xdead_bef0) > 0 && has_win(b"9876") > 0 && has_win(b"LONGKEYWORD") > 0);
    let toks = state.metadata::<Tokens>().unwrap().tokens();
    assert!(toks.contains(&b"AUTOTOKEN".to_vec()) && toks.contains(&b"MAGC".to_vec()));
    assert!(toks.contains(&b"EQTK".to_vec()) && toks.contains(&b"EQSTR".to_vec()));
    assert!(!toks.contains(&b"\x01\x02\x03\x04".to_vec()));

    // `u8`-only metadata skips setup and runs zero evaluations.
    let mut u8_only = CmpValuesMetadata::new();
    u8_only.push_u8(b'a', b'b', true);
    *state.metadata_mut::<CmpValuesMetadata>().unwrap() = u8_only;
    let mut u8_evals = 0usize;
    let mut u8_ev = Eval(|_: &mut TS, _: &BytesInput| {
        u8_evals += 1;
        Ok(ExecuteInputResult::None)
    });
    CmpValuesRedQueenStage::with_cmplog_options(true, true)
        .perform(&mut u8_ev, &mut (), &mut state, &mut ())
        .unwrap();
    assert_eq!(u8_evals, 0);

    // C2: `Budget::take()` resets the poll counter so an expiration during a target run is
    // observed immediately on the very next `is_exhausted()` call (not 63 polls later).
    #[cfg(feature = "std")]
    {
        let mut b = super::Budget::new(Some(10))
            .with_max_duration(Some(core::time::Duration::from_millis(5)));
        assert!(!b.is_exhausted());
        assert!(b.take());
        std::thread::sleep(core::time::Duration::from_millis(10));
        assert!(b.is_exhausted());
    }
}

#[test]
fn test_early_exit_heuristics_and_ascii_index() {
    let run_early = |o: &[u8], n: &[u8], cmps: &[Cmp], interesting: &dyn Fn(&[u8]) -> bool| {
        let mut st = mk_state(vec![BytesInput::new(o.to_vec())], n, 0..o.len(), cmps);
        let mut seen = vec![];
        let mut ev = Eval(|_: &mut TS, i: &BytesInput| {
            let bytes = i.as_ref();
            seen.push(bytes.clone());
            Ok(if interesting(bytes) {
                ExecuteInputResult::Corpus
            } else {
                ExecuteInputResult::None
            })
        });
        AflppRedQueenStage::with_cmplog_options(true, true)
            .with_early_exit_on_find(true)
            .perform(&mut ev, &mut (), &mut st, &mut ())
            .unwrap();
        seen
    };

    // C1: primary sibling byte order, arithmetic boundary, NUL-padded overwrite, sibling offsets,
    // and unsigned/signed ASCII pair survive an earlier `FoundInteresting`, while shorter routine
    // prefixes still stop early.
    let target = 0x0000_1234u32;
    let pal = run_early(
        &[0; 4],
        &[1; 4],
        &[c32(CmpAttr::EQ, 4, 0, 0x0101_0101, target)],
        &|b| b == target.to_ne_bytes(),
    );
    assert!(pal.contains(&target.to_le_bytes().to_vec()));
    assert!(pal.contains(&target.to_be_bytes().to_vec()));

    let (o32, n32) = (10u32.to_le_bytes(), 20u32.to_le_bytes());
    let arith = run_early(&o32, &n32, &[c32(CmpAttr::GT, 4, 10, 20, 100)], &|b| {
        b == 100u32.to_le_bytes()
    });
    assert_eq!(arith, vec![100u32.to_le_bytes(), 101u32.to_le_bytes()]);

    let (fld, nfld) = (b"abc\0\0\0\0\0TAIL", b"xyz\0\0\0\0\0TAIL");
    let padded = run_early(fld, nfld, &[crtn(b"abc\0", b"xyz\0", b"LONGER\0")], &|b| {
        b == b"LONGER\0\0\0\0\0TAIL"
    });
    assert!(padded.contains(&b"LONGER\0\0TAIL".to_vec()));
    assert!(!padded.iter().any(|b| b.starts_with(b"LOc")));

    let multi = run_early(
        b"abcd abcd",
        b"wxyz wxyz",
        &[c32(CmpAttr::EQ, 4, be("abcd"), be("wxyz"), be("MAGC"))],
        &|b| b == b"MAGC abcd",
    );
    assert_eq!(multi, vec![b"MAGC abcd", b"abcd MAGC"]);

    let asc_dual = run_early(
        b"n=12;",
        b"n=56;",
        &[c32(CmpAttr::LT, 4, 12, 56, 0)],
        &|b| b == b"n=4294967295;",
    );
    assert!(asc_dual.contains(&b"n=-1;".to_vec()));

    // C3 & C5: hyphen-delimited positive integers, bare hex integers, and hex-encoded routines.
    chk_s(
        "2026-04-12",
        "9876-59-31",
        c32(CmpAttr::EQ, 4, 4, 59, 9),
        &["2026-9-12"],
    );
    let neg4 = i32::cast_unsigned(-4);
    let neg59 = i32::cast_unsigned(-59);
    let neg7 = i32::cast_unsigned(-7);
    chk_s(
        "2026-04-12",
        "9876-59-31",
        c32(CmpAttr::EQ, 4, neg4, neg59, neg7),
        &["2026-7-12"],
    );
    chk_s(
        "len=1a\r\n",
        "len=3c\r\n",
        c32(CmpAttr::EQ, 4, 0x1a, 0x3c, 0xfe),
        &["len=fe\r\n"],
    );
    chk_s(
        "#ff00aa",
        "#112233",
        c32(CmpAttr::EQ, 4, 0x00ff_00aa, 0x0011_2233, 0x0000_beef),
        &["#beef"],
    );
    // Hex letters must not swallow following decimal integers or `0x` literals.
    chk_s(
        "id123",
        "id456",
        c32(CmpAttr::EQ, 4, 123, 456, 789),
        &["id789"],
    );
    chk_s("f42px", "f99px", c32(CmpAttr::EQ, 4, 42, 99, 7), &["f7px"]);
    chk_s(
        "size0x10",
        "size0x20",
        c32(CmpAttr::EQ, 4, 0x10, 0x20, 0x3f),
        &["size0x3f"],
    );
    chk_s(
        "a0x10",
        "a0x20",
        c32(CmpAttr::EQ, 4, 0x10, 0x20, 0x3f),
        &["a0x3f"],
    );
    chk_s(
        "12a34",
        "12a56",
        c32(CmpAttr::EQ, 4, 34, 56, 78),
        &["12a78"],
    );
    chk_s(
        "a123",
        "a456",
        c32(CmpAttr::EQ, 4, 123, 456, 789),
        &["a789"],
    );
    chk_s(
        "a123",
        "a456",
        c32(CmpAttr::EQ, 4, 0xa123, 0xa456, 0xbeef),
        &["beef"],
    );
    let mut mixed_idx = FirstByteIndex::default();
    let mixed = b"id123 size64 line42 code200 base64 sha256 utf8 f42px size0x10 a0x10 12a34 1e5 a123 2026-04-12";
    mixed_idx.build_untainted(mixed, true);
    assert!(
        mixed_idx
            .ascii_ints
            .windows(2)
            .all(|w| w[0].start <= w[1].start)
    );
    for expected in [
        123, 64, 42, 200, 256, 8, 0x10, 12, 34, 0x12a34, 5, 0xa123, 4,
    ] {
        assert!(mixed_idx.ascii_ints.iter().any(|s| s.orig_val == expected));
    }
    let hex_out = run_tok(
        b"k=6162;",
        b"k=6364;",
        0..7,
        &[crtn(b"ab\0", b"cd\0", b"xyz\0")],
        None,
    )
    .0;
    assert_eq!(hex_out[0], b"k=78797a;");

    // C6: match-before unequal-length resize.
    let mb_out = run_tok(
        b"Xab",
        b"Xcd",
        0..3,
        &[crtn(b"Yab\0", b"Ycd\0", b"ZLONG\0")],
        None,
    )
    .0;
    assert_eq!(mb_out[0], b"ZLONG");

    // C4: control bytes are rejected from text autotokens, while printable UTF-8 is kept.
    let (_, ctrl_toks) = run_tok(
        b"ABCD",
        b"WXYZ",
        0..4,
        &[
            c32(CmpAttr::EQ, 4, 1, 2, 0x0102_0304),
            crtn(b"ABCD", b"WXYZ", b"\x01\x02\x03\x04"),
        ],
        None,
    );
    assert_eq!(ctrl_toks, [] as [Vec<u8>; 0]);
    let (_, utf8_toks) = run_tok(
        b"\x80\x81\x82\x83",
        b"\x90\x91\x92\x93",
        0..4,
        &[crtn(
            b"\x80\x81\x82\x83",
            b"\x90\x91\x92\x93",
            "café\0".as_bytes(),
        )],
        None,
    );
    assert!(utf8_toks.contains(&"café".as_bytes().to_vec()));

    // P1: direct-matched non-alpha ints skip building transform filters and the u16 delta index.
    let mut p1_idx = FirstByteIndex::default();
    p1_idx.build(&[0x01, 0x02, 0x03, 0x04], &[0x11, 0x12, 0x13, 0x14], true);
    let p1_side = IntSide {
        pat: 0x0102_0304u32,
        o_pat: 0x1112_1314u32,
        rep: 0xdead_beefu32,
        rep_is_stable: true,
        attr: CmpAttr::EQ,
        check_case: false,
        has_direct_match: true,
    };
    let mut p1_ctx = PassContext {
        cfg: RedQueenConfig::default(),
        orig: &[0x01, 0x02, 0x03, 0x04],
        new: &[0x11, 0x12, 0x13, 0x14],
        taint: &[],
        input_len: 4,
        max_size: 4,
        index: &mut p1_idx,
    };
    scan_int_transforms(
        &mut p1_ctx,
        [Some(p1_side), None],
        4,
        &mut ScanState::default(),
        &mut MockSink::default(),
    )
    .unwrap();
    assert!(!p1_idx.has_transform_filter::<u32>());
    assert!(!p1_idx.u16_delta_index.built);

    // P2: ASCII-int low-byte CSR index matches identically once there are >32 numbers.
    let mut big_o = Vec::new();
    let mut big_n = Vec::new();
    for k in 0..200u32 {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        write!(&mut s, "{} ", k + 1000).unwrap();
        big_o.extend_from_slice(s.as_bytes());
        s.clear();
        write!(&mut s, "{} ", k + 5000).unwrap();
        big_n.extend_from_slice(s.as_bytes());
    }
    let (hits, _) = run_tok(
        &big_o,
        &big_n,
        0..big_o.len(),
        &[c32(CmpAttr::EQ, 4, 1137, 5137, 9999)],
        None,
    );
    assert_eq!(hits.len(), 1);
    assert!(hits[0].windows(6).any(|w| w == b" 9999 "));

    // `clone_spliced` allocates exact capacity across grow/shrink/empty/full splices.
    {
        struct SpliceCase<'a> {
            range: Range<usize>,
            repl: &'a [u8],
            exp: &'a [u8],
        }
        let base = BytesInput::new(b"abcdef".to_vec());
        for case in [
            SpliceCase {
                range: 1..3,
                repl: b"WXYZ",
                exp: b"aWXYZdef",
            },
            SpliceCase {
                range: 1..5,
                repl: b"Q",
                exp: b"aQf",
            },
            SpliceCase {
                range: 2..2,
                repl: b"++",
                exp: b"ab++cdef",
            },
            SpliceCase {
                range: 0..6,
                repl: b"",
                exp: b"",
            },
            SpliceCase {
                range: 0..6,
                repl: b"0123456789",
                exp: b"0123456789",
            },
        ] {
            let out = base.clone_spliced(case.range, case.repl);
            assert_eq!(out.as_ref().as_slice(), case.exp);
            assert_eq!(out.as_ref().capacity(), case.exp.len());
        }
    }
    // `FirstByteIndex` reuse across indexed (>32) -> small (<=32) -> indexed (>32) -> empty.
    mixed_idx.build_untainted(&big_o, true);
    mixed_idx.build_untainted(b"12 34", true);
    assert_eq!(mixed_idx.positions(b'1'), &[0]);
    assert_eq!(mixed_idx.positions(b'z'), &[] as &[u32]);
    // Both decimal and all-digit bare-hex spans are indexed for `12` and `34`.
    assert_eq!(mixed_idx.ascii_ints.len(), 4);
    let mut found_12 = false;
    mixed_idx
        .for_each_ascii_int(12, |s| {
            found_12 |= s.orig_val == 12;
            Ok(true)
        })
        .unwrap();
    assert!(found_12);
    mixed_idx.build_untainted(&big_o, true);
    let mut found_1137 = false;
    mixed_idx
        .for_each_ascii_int(1137u32 as u8, |s| {
            found_1137 |= s.orig_val == 1137;
            Ok(true)
        })
        .unwrap();
    assert!(found_1137);
    mixed_idx.build_untainted(b"", true);
    assert!(mixed_idx.ascii_ints.is_empty());
    assert_eq!(mixed_idx.positions(b'1'), &[] as &[u32]);

    // `emit_rtn_at` keeps the full in-place overwrite when `repl.len() < matched_len` and the
    // shrink splice already triggered `early_exit_on_find`, while skipping shorter prefixes.
    let shrunk = run_early(
        b"abcdef\0TAIL",
        b"uvwxyz\0TAIL",
        &[crtn(b"abcdef\0", b"uvwxyz\0", b"XY\0")],
        &|b| b == b"XY\0TAIL",
    );
    assert_eq!(
        shrunk,
        vec![b"XY\0TAIL".to_vec(), b"XY\0def\0TAIL".to_vec()]
    );

    // `scan_ascii_ints`: all-digit bare-hex (`len >= 2`, non-alnum bounded) and `-0x` / `id-0x`.
    chk_s(
        "len=12\r\n",
        "len=34\r\n",
        c32(CmpAttr::EQ, 4, 0x12, 0x34, 0xfe),
        &["len=fe\r\n"],
    );
    chk_s("n=5;", "n=9;", c32(CmpAttr::EQ, 4, 5, 9, 0xfe), &["n=254;"]);
    chk_s("id12", "id34", c32(CmpAttr::EQ, 4, 0x12, 0x34, 0xfe), &[]);
    chk_s("12px", "34px", c32(CmpAttr::EQ, 4, 0x12, 0x34, 0xfe), &[]);
    chk_s(
        "-0x1a",
        "-0x3c",
        c32(CmpAttr::EQ, 4, 0x1a, 0x3c, 0xfe),
        &["-0xfe"],
    );
    chk_s(
        "id-0x1a",
        "id-0x3c",
        c32(CmpAttr::EQ, 4, 0x1a, 0x3c, 0xfe),
        &["id-0xfe"],
    );
    chk_s(
        "id-0X1A",
        "id-0X3C",
        c32(CmpAttr::EQ, 4, 0x1a, 0x3c, 0xfe),
        &["id-0XFE"],
    );
    chk_s(
        "id-12",
        "id-34",
        c32(CmpAttr::EQ, 4, 0x12, 0x34, 0xfe),
        &["id-fe"],
    );
    mixed_idx.build_untainted(b"-0x1a", true);
    assert_eq!(mixed_idx.ascii_ints.len(), 1);
    assert_eq!(mixed_idx.ascii_ints[0].orig_val, 0x1a);
    assert!(mixed_idx.ascii_ints[0].is_hex);

    // Binary (all-NUL) inputs do not truncate unmatched `memcmp` autotokens at interior NULs.
    let (_, bin_toks) = run_tok(
        &[0x00; 256],
        &[0x01; 256],
        0..256,
        &[crtn(b"ZZZZZ", b"YYYYY", b"AB\0CD")],
        None,
    );
    assert!(bin_toks.contains(&b"AB\0CD".to_vec()));
    assert!(!bin_toks.contains(&b"AB".to_vec()));

    // `CmpValuesRedQueenStage` enforces `min_match_len = 2` on 1-byte `memcmp` and `b"a\0"`.
    let run_std_rtn = |seed: &[u8], v0: &[u8], v1: &[u8]| {
        let mut st = mk_state(vec![BytesInput::new(seed.to_vec())], &[], 0..0, &[]);
        let mut meta = CmpValuesMetadata::new();
        meta.push_bytes(v0, v1);
        st.add_metadata(meta);
        let mut seen = Vec::new();
        let mut ev = Eval(|_: &mut TS, i: &BytesInput| {
            seen.push(i.as_ref().clone());
            Ok(ExecuteInputResult::None)
        });
        CmpValuesRedQueenStage::with_cmplog_options(true, true)
            .with_early_exit_on_find(false)
            .perform(&mut ev, &mut (), &mut st, &mut ())
            .unwrap();
        seen
    };
    assert_eq!(run_std_rtn(b"aaaaaaaa", b"a", b"Z"), [] as [Vec<u8>; 0]);
    assert_eq!(run_std_rtn(b"aaaaaaaa", b"a\0", b"Z\0"), [] as [Vec<u8>; 0]);
    let nul_hits = run_std_rtn(b"aaa\0aa", b"a\0", b"LONG\0");
    assert!(nul_hits.contains(&b"aaLONG\0aa".to_vec()));
    assert!(
        nul_hits
            .iter()
            .all(|b| b.starts_with(b"aa") && b.ends_with(b"aa"))
    );
    let mut empty_pat_idx = FirstByteIndex::default();
    empty_pat_idx.build(b"aaaa", b"bbbb", false);
    let empty_pat_ctx = PassContext {
        cfg: RedQueenConfig::default(),
        orig: b"aaaa",
        new: b"bbbb",
        taint: &[],
        input_len: 4,
        max_size: 8,
        index: &mut empty_pat_idx,
    };
    let mut empty_pat_sink = MockSink::default();
    let matched = scan_rtn_cmp_indexed(
        &empty_pat_ctx,
        [b"", b"ZZ"],
        [b"b", b"ZZ"],
        2,
        2,
        &mut empty_pat_sink,
    )
    .unwrap();
    assert!(!matched && empty_pat_sink.writes.is_empty() && empty_pat_sink.splices == 0);
}
