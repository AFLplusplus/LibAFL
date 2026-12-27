use alloc::vec::Vec;
use core::ops::Range;

use libafl_bolts::rands::StdRand;

use super::{
    int::{ArithDir, ArithStep, CmpAttr},
    rtn::try_add_autotokens,
    taint_len_at,
};
use crate::{
    HasMetadata,
    corpus::{Corpus, HasCurrentCorpusId, InMemoryCorpus, Testcase},
    inputs::BytesInput,
    mutators::{AflppRedQueen, MultiMutator, token_mutations::Tokens},
    observers::cmp::{AflppCmpLogHeader, AflppCmpValuesMetadata, CmpValues, CmplogBytes},
    stages::TaintMetadata,
    state::StdState,
};

type TS = StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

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

fn run_tok(
    o: &[u8],
    n: &[u8],
    t: Range<usize>,
    cs: &[Cmp],
    cap: Option<usize>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    #[cfg(any(not(feature = "serdeany_autoreg"), miri))]
    unsafe {
        AflppCmpValuesMetadata::register();
        TaintMetadata::register();
        Tokens::register();
    }
    let inp = BytesInput::new(o.to_vec());
    let mut corpus = InMemoryCorpus::new();
    corpus.add(Testcase::new(inp.clone())).unwrap();
    let first = corpus.first().unwrap();
    let (rng, sol) = (StdRand::with_seed(0), InMemoryCorpus::new());
    let mut st: TS = StdState::new(rng, corpus, sol, &mut (), &mut ()).unwrap();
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
    let mut rq = AflppRedQueen::with_cmplog_options(true, true);
    let out = rq.multi_mutate(&mut st, &inp, cap).unwrap();
    let seen = out.into_iter().map(Vec::from).collect();
    let toks = st
        .metadata_map()
        .get::<Tokens>()
        .map_or_else(Vec::new, |t| t.tokens().to_vec());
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
    b4("AAAA", "ZZZZ", "AAAA", "ZZZZ", "MAGC", 0, &["MAGC", "CGAM"]);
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
    chk_s("AAAA", "ZZZZ", pal_gt, &["BBBB", "BBBC", "CBBB"]);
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
