use alloc::{vec, vec::Vec};
use core::ops::Range;

#[cfg(feature = "std")]
use super::super::Budget;
use super::{
    super::{
        AflppRedQueenStage, CmpValuesRedQueenStage, FirstByteIndex, PassContext, RedQueenConfig,
        ScanState,
        int::{CmpAttr, IntSide, scan_int_transforms},
        rtn::scan_rtn_cmp_indexed,
    },
    Cmp, Eval, MockSink, TS, be, c32, chk_s, crhs, crtn, mk_state, run_tok,
};
use crate::{
    HasMetadata,
    fuzzer::ExecuteInputResult,
    inputs::{BytesInput, ResizableMutator},
    mutators::token_mutations::Tokens,
    observers::cmp::{CmpValues, CmpValuesMetadata, CmplogBytes},
    stages::Stage,
};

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
        let mut b = Budget::new(Some(10)).with_max_duration(Some(core::time::Duration::ZERO));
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
        let mut b =
            Budget::new(Some(10)).with_max_duration(Some(core::time::Duration::from_millis(5)));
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
