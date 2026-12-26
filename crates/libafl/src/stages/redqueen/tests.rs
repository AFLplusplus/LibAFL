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
        ArithDir, ArithStep, ByteOrder, CmpAttr, IntSide, RedQueenInt, TransformSide,
        check_transform_window, scan_int_transforms, try_add_int_autotokens,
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

/// Calls the closure instead of executing a target.
struct Eval<F>(F);

impl<E, EM, F, I, S> Evaluator<E, EM, I, S> for Eval<F>
where
    F: FnMut(&mut S, &I) -> Result<ExecuteInputResult, Error>,
{
    fn evaluate_filtered(
        &mut self,
        state: &mut S,
        _executor: &mut E,
        _manager: &mut EM,
        input: &I,
    ) -> Result<(ExecuteInputResult, Option<CorpusId>), Error> {
        Ok((self.0(state, input)?, None))
    }

    fn evaluate_input(
        &mut self,
        _state: &mut S,
        _executor: &mut E,
        _manager: &mut EM,
        _input: &I,
    ) -> Result<(ExecuteInputResult, Option<CorpusId>), Error> {
        unreachable!()
    }

    fn add_input(
        &mut self,
        _state: &mut S,
        _executor: &mut E,
        _manager: &mut EM,
        _input: I,
    ) -> Result<CorpusId, Error> {
        unreachable!()
    }

    fn add_disabled_input(&mut self, _state: &mut S, _input: I) -> Result<CorpusId, Error> {
        unreachable!()
    }
}

/// One logged comparison: values for the original and for the colorized input.
struct Cmp {
    attr: CmpAttr,
    orig: CmpValues,
    new: CmpValues,
}

fn int32(attr: CmpAttr, orig: u32, new: u32, target: u32) -> Cmp {
    Cmp {
        attr,
        orig: CmpValues::U32((orig, target, false)),
        new: CmpValues::U32((new, target, false)),
    }
}

fn rtn(orig: &[u8], new: &[u8], target: &[u8]) -> Cmp {
    let bytes = |v| CmpValues::Bytes((CmplogBytes::from_slice(v), CmplogBytes::from_slice(target)));
    Cmp {
        attr: CmpAttr::NONE,
        orig: bytes(orig),
        new: bytes(new),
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
    for (idx, cmp) in cmps.iter().enumerate() {
        let (len, kind) = match &cmp.orig {
            CmpValues::U8(_) => (1, 0),
            CmpValues::U16(_) => (2, 0),
            CmpValues::U32(_) => (4, 0),
            CmpValues::U64(_) => (8, 0),
            CmpValues::U128(_) => (16, 0),
            CmpValues::Bytes((a, b)) => (a.len().max(b.len()) as u16, 1),
        };
        let header = AflppCmpLogHeader::new_with_raw_value(
            1 | ((len - 1) << 6) | (kind << 11) | (u16::from(cmp.attr.raw()) << 12),
        );
        meta.insert_orig_values(idx, header, core::slice::from_ref(&cmp.orig));
        meta.insert_new_values(idx, core::slice::from_ref(&cmp.new));
    }
    state.add_metadata(meta);
    state.add_metadata(TaintMetadata::new(new.to_vec(), vec![taint]));
    state
}

/// Returns all candidates, in order, that the stage executes. The mutator must agree.
fn candidates(orig: &[u8], new: &[u8], taint: Range<usize>, cmps: &[Cmp]) -> Vec<Vec<u8>> {
    let input = BytesInput::new(orig.to_vec());
    let mut state = mk_state(vec![input.clone()], new, taint, cmps);
    let mut seen = vec![];
    let mut eval = Eval(|_: &mut TestState<BytesInput>, i: &BytesInput| {
        seen.push(i.as_ref().clone());
        Ok(ExecuteInputResult::None)
    });
    AflppRedQueenStage::with_cmplog_options(true, true)
        .perform(&mut eval, &mut (), &mut state, &mut ())
        .unwrap();

    let from_mutator: Vec<BytesInput> = AflppRedQueen::with_cmplog_options(true, true)
        .multi_mutate(&mut state, &input, None)
        .unwrap();
    assert!(from_mutator.iter().map(AsRef::as_ref).eq(&seen));
    seen
}

#[track_caller]
fn check(orig: &[u8], new: &[u8], cmp: Cmp, expected: &[&[u8]]) {
    assert_eq!(candidates(orig, new, 0..orig.len(), &[cmp]), expected);
}

#[test]
fn test_integer_candidates() {
    // Direct, big and little endian.
    check(
        b"ABCD",
        b"WXYZ",
        int32(CmpAttr::EQ, be(*b"ABCD"), be(*b"WXYZ"), be(*b"MAGC")),
        &[b"MAGC"],
    );
    check(
        b"DCBA",
        b"ZYXW",
        int32(CmpAttr::EQ, be(*b"ABCD"), be(*b"WXYZ"), be(*b"MAGC")),
        &[b"CGAM"],
    );
    // The operand must follow the colorized input.
    check(
        b"ABCD",
        b"WXYZ",
        int32(CmpAttr::EQ, be(*b"ABCD"), be(*b"QQQQ"), be(*b"MAGC")),
        &[],
    );
    // `>` also needs the value one above, for integers and floats.
    check(
        &100u32.to_be_bytes(),
        &200u32.to_be_bytes(),
        int32(CmpAttr::GT, 100, 200, 500),
        &[&500u32.to_be_bytes(), &501u32.to_be_bytes()],
    );
    check(
        &1.5f32.to_be_bytes(),
        &2.5f32.to_be_bytes(),
        int32(
            CmpAttr::GT.with_fp(),
            1.5f32.to_bits(),
            2.5f32.to_bits(),
            10.25f32.to_bits(),
        ),
        &[&10.25f32.to_be_bytes(), &11.25f32.to_be_bytes()],
    );
    // The target adds, XORs, or changes the case before comparing.
    let word = |b: &[u8; 2]| u16::from_be_bytes(*b).wrapping_add(0x1337);
    check(
        b"AB",
        b"YQ",
        Cmp {
            attr: CmpAttr::EQ,
            orig: CmpValues::U16((word(b"AB"), word(b"OK"), false)),
            new: CmpValues::U16((word(b"YQ"), word(b"OK"), false)),
        },
        &[b"OK"],
    );
    let key = 0x5a5a_a5a5;
    check(
        b"ABCD",
        b"WXYZ",
        int32(
            CmpAttr::EQ,
            be(*b"ABCD") ^ key,
            be(*b"WXYZ") ^ key,
            be(*b"MAGC") ^ key,
        ),
        &[b"MAGC"],
    );
    check(
        b"AbCd",
        b"wXYz",
        int32(CmpAttr::EQ, be(*b"abcd"), be(*b"wxyz"), be(*b"test")),
        &[b"TEST"],
    );
    // 128 bits, little endian.
    let (orig, new, target) = (
        *b"0123456789abcdef",
        *b"ghijklmnopqrstuv",
        *b"0xdeadbeefcafe!!",
    );
    let wide = |a| CmpValues::U128((u128::from_le_bytes(a), u128::from_le_bytes(target), false));
    check(
        &orig,
        &new,
        Cmp {
            attr: CmpAttr::EQ,
            orig: wide(orig),
            new: wide(new),
        },
        &[&target],
    );
    // Numbers written as text, where the new number may need more digits.
    check(
        b"n=1234;",
        b"n=5678;",
        int32(CmpAttr::EQ, 1234, 5678, 987_654),
        &[b"n=987654;"],
    );
    check(
        b"n=-42;",
        b"n=-99;",
        int32(
            CmpAttr::EQ,
            (-42i32).cast_unsigned(),
            (-99i32).cast_unsigned(),
            (-1000i32).cast_unsigned(),
        ),
        &[b"n=-1000;"],
    );
    check(
        b"n=0x1a2b;",
        b"n=0x3c4d;",
        int32(CmpAttr::GT, 0x1a2b, 0x3c4d, 0xface),
        &[b"n=0xface;", b"n=0xfacf;"],
    );
}

#[test]
fn test_routine_candidates() {
    // Every changing prefix, but not the unchanged `HTTP/1.`.
    check(
        b"-abc-",
        b"-xyz-",
        rtn(b"abc", b"xyz", b"KLM"),
        &[b"-Kbc-", b"-KLc-", b"-KLM-"],
    );
    check(
        b"HTTP/1.0",
        b"QRST/9.9",
        rtn(b"HTTP/1.0", b"QRST/9.9", b"HTTP/1.1"),
        &[b"HTTP/1.1"],
    );
    // The operand must follow the colorized input.
    check(b"abc", b"xyz", rtn(b"abc", b"qqq", b"KLM"), &[]);
    // Unequal lengths resize the input without inserting the C-string's NUL.
    check(
        b"GET foo HTTP",
        b"GET xyz HTTP",
        rtn(b"foo\0", b"xyz\0", b"foobar\0"),
        &[b"GET foobar HTTP"],
    );
    // Colorization overwrote the delimiter, so the colorized operand is longer.
    for cmp in [
        rtn(b"foo", b"BAR9tail", b"/admin"),
        rtn(b"FOO", b"bar9TAIL", b"/admin"),
    ] {
        let all = candidates(b"p=foo;tail", b"p=BAR9tail", 0..10, &[cmp]);
        assert_eq!(all.last().unwrap(), b"p=/admin;tail");
    }
    // The target changes the case, ignores the first byte, or decodes hex.
    check(
        b"MaGiC",
        b"ZyXwV",
        rtn(b"magic", b"zyxwv", b"token"),
        &[b"token", b"TOKEN"],
    );
    check(
        b"Xello",
        b"Xzyxw",
        rtn(b"hello", b"hzyxw", b"WORLD"),
        &[b"WORLD"],
    );
    check(
        b"41424344",
        b"61626364",
        rtn(b"ABCD", b"abcd", b"WXYZ"),
        &[b"5758595a"],
    );
}

#[test]
fn test_input_bounds_and_taint() {
    // The colorized input is shorter and the taint range ends past the input.
    let cmp = [int32(CmpAttr::EQ, be(*b"ABCD"), be(*b"WXYZ"), be(*b"MAGC"))];
    assert_eq!(
        candidates(b"-ABCD-ABCD", b"-WXYZ-WX", 0..999, &cmp),
        [b"-MAGC-ABCD"]
    );
    // Matches must not reach past the end of a taint range.
    assert_eq!(candidates(b"ABCD", b"WXYZ", 0..3, &cmp), [] as [Vec<u8>; 0]);
    // Each candidate changes only its own comparison.
    let cmps = [
        int32(CmpAttr::EQ, be(*b"ABCD"), be(*b"WXYZ"), be(*b"MAGC")),
        int32(CmpAttr::EQ, be(*b"EFGH"), be(*b"STUV"), be(*b"TEXT")),
    ];
    assert_eq!(
        candidates(b"ABCDEFGH", b"WXYZSTUV", 0..8, &cmps),
        [b"MAGCEFGH", b"ABCDTEXT"]
    );
    // Range ends are exclusive.
    assert_eq!(taint_len_at(&[0..6, 6..10], &mut 0, 6, 20), 4);
    assert_eq!(taint_len_at(&[0..6, 8..20], &mut 0, 6, 20), 14);
}

#[test]
fn test_early_exit_budget_and_error() {
    let cmps = [
        rtn(b"abc", b"xyz", b"KLM"),
        rtn(b"foo\0", b"bar\0", b"foobar\0"),
    ];
    let input = BytesInput::new(b"abc foo".to_vec());
    let mut state = mk_state(vec![input], b"xyz bar", 0..7, &cmps);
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
        let res = AflppRedQueenStage::new()
            .with_early_exit_on_find(early_exit)
            .with_max_count(max_count)
            .perform(&mut eval, &mut (), state, &mut ());
        res.map(|()| seen)
    };
    let all: [&[u8]; 4] = [b"Kbc foo", b"KLc foo", b"KLM foo", b"abc foobar"];
    // An error must not lose the metadata that later runs need.
    assert!(run(&mut state, true, None, true).is_err());
    assert_eq!(run(&mut state, false, None, false).unwrap(), all);
    // A find skips the rest of its comparison, but not the next comparison.
    assert_eq!(
        run(&mut state, true, None, false).unwrap(),
        [all[0], all[3]]
    );
    assert_eq!(run(&mut state, false, Some(2), false).unwrap(), all[..2]);
    assert_eq!(
        run(&mut state, false, Some(0), false).unwrap(),
        [] as [Vec<u8>; 0]
    );
    // Candidates must not outgrow the maximum input size.
    state.set_max_size(9);
    assert_eq!(run(&mut state, false, None, false).unwrap(), all[..3]);
}

/// Restarting managers serialize the state from inside a crashing evaluation.
#[test]
fn test_tokens_stay_in_state_during_evaluation() {
    // Comparing `abc` finds a candidate after `magic` was collected.
    let cmps = [
        rtn(b"magic\0", b"magic\0", b"\x01"),
        rtn(b"abc", b"xyz", b"KLM"),
    ];
    let mut state = mk_state(vec![BytesInput::new(b"abc".to_vec())], b"xyz", 0..3, &cmps);
    state.add_metadata(Tokens::from([b"user"]));
    let mut runs = 0;
    let mut eval = Eval(|state: &mut TestState<BytesInput>, _: &BytesInput| {
        runs += 1;
        let tokens = state.metadata::<Tokens>()?.tokens();
        for token in [&b"user"[..], b"magic", b"cigam"] {
            assert!(tokens.iter().any(|t| t == token), "{tokens:?}");
        }
        assert!(!tokens.contains(&b"magic\0".to_vec()));
        Ok(ExecuteInputResult::None)
    });
    AflppRedQueenStage::new()
        .perform(&mut eval, &mut (), &mut state, &mut ())
        .unwrap();
    assert_eq!(runs, 3);
}

/// The reused buffers must take over every field of each new testcase.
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

        fn splice<R, I>(&mut self, range: R, replace_with: I) -> vec::Splice<'_, I::IntoIter>
        where
            R: core::ops::RangeBounds<usize>,
            I: IntoIterator<Item = u8>,
        {
            self.bytes.splice(range, replace_with)
        }

        fn drain<R: core::ops::RangeBounds<usize>>(&mut self, range: R) -> vec::Drain<'_, u8> {
            self.bytes.drain(range)
        }
    }

    let input = |tag| TaggedInput {
        tag,
        bytes: b"a foo".to_vec(),
    };
    let cmps = [rtn(b"a", b"b", b"c"), rtn(b"foo", b"bar", b"foobar")];
    let mut state = mk_state(vec![input(1), input(2)], b"b bar", 0..5, &cmps);
    let mut seen = vec![];
    let mut eval = Eval(|_: &mut TestState<TaggedInput>, i: &TaggedInput| {
        seen.push((i.tag, i.bytes.clone()));
        Ok(ExecuteInputResult::None)
    });
    let mut stage = AflppRedQueenStage::new();
    let ids: Vec<_> = state.corpus().ids().collect();
    for id in ids {
        state.set_corpus_id(id).unwrap();
        stage
            .perform(&mut eval, &mut (), &mut state, &mut ())
            .unwrap();
    }
    let expected = [1, 2].map(|tag| [(tag, b"c foo".to_vec()), (tag, b"a foobar".to_vec())]);
    assert_eq!(seen, expected.concat());
}

#[derive(Default)]
struct RecordSink(Vec<(usize, Vec<u8>)>);

impl RedQueenSink for RecordSink {
    fn emit_overwrite(&mut self, off: usize, patch: &[u8]) -> Result<CandidateAction, Error> {
        self.0.push((off, patch.to_vec()));
        Ok(CandidateAction::Continue)
    }

    fn emit_splice(&mut self, _: Range<usize>, _: &[u8]) -> Result<CandidateAction, Error> {
        unreachable!()
    }

    fn is_stopped(&self) -> bool {
        false
    }

    fn add_autotoken(&mut self, _token: &[u8]) {}
}

/// Compares the filtered (or, for many 16-bit windows, indexed) scan against checking every
/// window across single/dual sides, non-empty taint ranges, and arbitrary binary bytes.
fn check_transform_scan_cfg<T: RedQueenInt>(
    len: usize,
    kind: usize,
    binary: bool,
    dual_side: bool,
    use_taint: bool,
    rand: &mut StdRand,
) -> usize {
    let mut gen_buf = |is_binary: bool| -> Vec<u8> {
        (0..len)
            .map(|_| {
                let r = rand.next();
                if is_binary {
                    r as u8
                } else {
                    b'a' + (r % 26) as u8 - 32 * ((r >> 8) & 1) as u8
                }
            })
            .collect()
    };
    let (mut orig, mut new) = (gen_buf(binary), gen_buf(binary));
    let off = rand.next() as usize % (len - T::WIDTH + 1);
    // Case transforms require ASCII letters in the target window even in binary inputs.
    if binary && kind / 2 >= 2 {
        for i in off..off + T::WIDTH {
            let r1 = rand.next();
            let r2 = rand.next();
            orig[i] = b'a' + (r1 % 26) as u8 - 32 * ((r1 >> 8) & 1) as u8;
            new[i] = b'a' + (r2 % 26) as u8 - 32 * ((r2 >> 8) & 1) as u8;
        }
    }
    // Ensure the planted window actually changed so it can match a transform.
    if orig[off..off + T::WIDTH] == new[off..off + T::WIDTH] {
        new[off] = if orig[off] == b'a' { b'b' } else { b'a' };
    }
    let mk_side =
        |orig: &[u8], new: &[u8], target_off: usize, k: usize, rand: &mut StdRand| -> IntSide<T> {
            let key = T::from_u64_masked(rand.next());
            let order = [ByteOrder::Big, ByteOrder::Little][k % 2];
            let transform = |buf: &[u8]| {
                let val: T = order.read(buf, target_off);
                match k / 2 {
                    0 => val.wrapping_sub(key),
                    1 => val.bitxor(key),
                    2 => val.to_ascii_lowercase(),
                    _ => val.to_ascii_uppercase(),
                }
            };
            IntSide {
                pat: transform(orig),
                o_pat: transform(new),
                rep: T::from_u64_masked(rand.next()),
                rep_is_stable: true,
                attr: CmpAttr::EQ,
            }
        };
    let off1 = (off + T::WIDTH) % (len - T::WIDTH + 1);
    if dual_side && orig[off1..off1 + T::WIDTH] == new[off1..off1 + T::WIDTH] {
        new[off1] = new[off1].wrapping_add(1);
    }
    let side0 = mk_side(&orig, &new, off, kind, rand);
    let side1 = dual_side.then(|| mk_side(&orig, &new, off1, (kind + 1) % 4, rand));
    let raw_sides = [Some(side0), side1];
    let taint = if use_taint {
        let mut ranges = Vec::with_capacity(2);
        if off > T::WIDTH {
            ranges.push(0..T::WIDTH);
        }
        ranges.push(off..off + T::WIDTH);
        ranges
    } else {
        vec![]
    };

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
    let mut fast = RecordSink::default();
    scan_int_transforms(&mut ctx, raw_sides, &mut ScanState::default(), &mut fast).unwrap();

    let mut full = RecordSink::default();
    let sides = raw_sides.map(|s| {
        s.map(|side| TransformSide {
            side,
            check_case: side.pat.all_ascii_alpha() && side.o_pat.all_ascii_alpha(),
        })
    });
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
    assert_eq!(fast.0, full.0);
    assert!(full.0.iter().any(|(o, _)| *o == off));
    full.0.len()
}

#[test]
fn test_transform_filters_drop_nothing() {
    let mut rand = StdRand::with_seed(1);
    for round in 0..400 {
        let len = 32 + round % 100;
        let binary = round % 2 == 1;
        let dual = round % 3 == 0;
        let taint = round % 4 == 0;
        check_transform_scan_cfg::<u16>(len, round % 8, binary, dual, taint, &mut rand);
        check_transform_scan_cfg::<u32>(len, round % 8, binary, dual, taint, &mut rand);
        check_transform_scan_cfg::<u64>(len, round % 8, binary, dual, taint, &mut rand);
        check_transform_scan_cfg::<u128>(len, round % 8, binary, dual, taint, &mut rand);
    }
    for round in 0..32 {
        check_transform_scan_cfg::<u16>(
            U16_DELTA_INDEX_MIN_WINDOWS + 100,
            round % 8,
            round % 2 == 1,
            round % 3 == 0,
            round % 4 == 0,
            &mut rand,
        );
    }
}

#[test]
fn test_cmp_attr_swapped_and_arith_step() {
    // `swapped` swaps only GREATER (2) and LESSER (4), leaving EQUAL (1), FP (8), and high bits
    // untouched across all `0..=255` and forming an involution.
    let expected_swapped: [u8; 16] = [0, 1, 4, 5, 2, 3, 6, 7, 8, 9, 12, 13, 10, 11, 14, 15];
    let expected_step: [Option<ArithStep>; 16] = [
        None,
        None,
        Some(ArithStep::Int(ArithDir::Greater)),
        Some(ArithStep::Int(ArithDir::Lesser)),
        Some(ArithStep::Int(ArithDir::Lesser)),
        Some(ArithStep::Int(ArithDir::Greater)),
        Some(ArithStep::Int(ArithDir::Greater)),
        Some(ArithStep::Int(ArithDir::Lesser)),
        None,
        None,
        Some(ArithStep::Float(ArithDir::Greater)),
        Some(ArithStep::Float(ArithDir::Lesser)),
        Some(ArithStep::Float(ArithDir::Lesser)),
        Some(ArithStep::Float(ArithDir::Greater)),
        Some(ArithStep::Float(ArithDir::Greater)),
        Some(ArithStep::Float(ArithDir::Lesser)),
    ];
    for raw in 0..=u8::MAX {
        let attr = CmpAttr::from_raw(raw);
        let swapped = attr.swapped();
        assert_eq!(
            swapped.raw(),
            (raw & 0xf0) | expected_swapped[usize::from(raw & 0x0f)],
            "raw={raw:#04x}"
        );
        assert_eq!(swapped.swapped(), attr, "raw={raw:#04x}");
        assert_eq!(swapped.is_fp(), attr.is_fp(), "raw={raw:#04x}");
        assert_eq!(
            attr.arith_step(),
            expected_step[usize::from(raw & 0x0f)],
            "raw={raw:#04x}"
        );
        assert_eq!(attr.is_fp(), (raw & 0x08) != 0, "raw={raw:#04x}");
        assert_eq!(attr.allows_transforms(), raw <= 1, "raw={raw:#04x}");
    }

    assert_eq!(CmpAttr::NONE.swapped(), CmpAttr::NONE);
    assert_eq!(CmpAttr::EQ.swapped(), CmpAttr::EQ);
    assert_eq!(CmpAttr::GT.swapped(), CmpAttr::LT);
    assert_eq!(CmpAttr::GE.swapped(), CmpAttr::LE);
    assert_eq!(CmpAttr::LT.swapped(), CmpAttr::GT);
    assert_eq!(CmpAttr::LE.swapped(), CmpAttr::GE);
    assert_eq!(CmpAttr::GT.with_fp().swapped(), CmpAttr::LT.with_fp());
    assert_eq!(CmpAttr::GE.with_fp().swapped(), CmpAttr::LE.with_fp());

    assert_eq!(CmpAttr::NONE.arith_step(), None);
    assert_eq!(CmpAttr::EQ.arith_step(), None);
    assert_eq!(
        CmpAttr::GT.arith_step(),
        Some(ArithStep::Int(ArithDir::Greater))
    );
    assert_eq!(
        CmpAttr::GE.arith_step(),
        Some(ArithStep::Int(ArithDir::Lesser))
    );
    assert_eq!(
        CmpAttr::LT.arith_step(),
        Some(ArithStep::Int(ArithDir::Lesser))
    );
    assert_eq!(
        CmpAttr::LE.arith_step(),
        Some(ArithStep::Int(ArithDir::Greater))
    );
    assert_eq!(CmpAttr::EQ.with_fp().arith_step(), None);
    assert_eq!(
        CmpAttr::GT.with_fp().arith_step(),
        Some(ArithStep::Float(ArithDir::Greater))
    );
    assert_eq!(
        CmpAttr::GE.with_fp().arith_step(),
        Some(ArithStep::Float(ArithDir::Lesser))
    );
    assert_eq!(
        CmpAttr::LT.with_fp().arith_step(),
        Some(ArithStep::Float(ArithDir::Lesser))
    );
    assert_eq!(
        CmpAttr::LE.with_fp().arith_step(),
        Some(ArithStep::Float(ArithDir::Greater))
    );
}

#[test]
fn test_rhs_integer_and_fp_attributes() {
    let rhs32 = |attr, target, orig, new| Cmp {
        attr,
        orig: CmpValues::U32((target, orig, false)),
        new: CmpValues::U32((target, new, false)),
    };

    // RHS (`v1`-tainted) direct + arithmetic across unordered, `==`, `>`, `>=`, `<`, `<=`.
    for (attr, expected) in [
        (CmpAttr::NONE, vec![500u32]),
        (CmpAttr::EQ, vec![500]),
        (CmpAttr::GT, vec![500, 499]),
        (CmpAttr::GE, vec![500, 501]),
        (CmpAttr::LT, vec![500, 501]),
        (CmpAttr::LE, vec![500, 499]),
    ] {
        let exp_bytes: Vec<[u8; 4]> = expected.iter().map(|v| v.to_be_bytes()).collect();
        let exp_slices: Vec<&[u8]> = exp_bytes.iter().map(AsRef::as_ref).collect();
        check(
            &100u32.to_be_bytes(),
            &200u32.to_be_bytes(),
            rhs32(attr, 500, 100, 200),
            &exp_slices,
        );
    }

    // RHS (`v1`-tainted) add, XOR, and ASCII case transforms for unordered and `==`.
    let key = 0x5a5a_a5a5u32;
    for attr in [CmpAttr::NONE, CmpAttr::EQ] {
        check(
            b"ABCD",
            b"W9Y!",
            rhs32(
                attr,
                be(*b"MAGC").wrapping_add(0x1337),
                be(*b"ABCD").wrapping_add(0x1337),
                be(*b"W9Y!").wrapping_add(0x1337),
            ),
            &[b"MAGC"],
        );
        check(
            b"ABCD",
            b"WXYZ",
            rhs32(
                attr,
                be(*b"MAGC") ^ key,
                be(*b"ABCD") ^ key,
                be(*b"WXYZ") ^ key,
            ),
            &[b"MAGC"],
        );
        check(
            b"AbCd",
            b"wXYz",
            rhs32(attr, be(*b"test"), be(*b"abcd"), be(*b"wxyz")),
            &[b"TEST"],
        );
    }

    // RHS (`v1`-tainted) FP across `==`, `>`, `>=`, `<`, `<=`.
    for (attr, expected) in [
        (CmpAttr::EQ.with_fp(), vec![10.25f32]),
        (CmpAttr::GT.with_fp(), vec![10.25, 9.25]),
        (CmpAttr::GE.with_fp(), vec![10.25, 11.25]),
        (CmpAttr::LT.with_fp(), vec![10.25, 11.25]),
        (CmpAttr::LE.with_fp(), vec![10.25, 9.25]),
    ] {
        let exp_bytes: Vec<[u8; 4]> = expected.iter().map(|v| v.to_be_bytes()).collect();
        let exp_slices: Vec<&[u8]> = exp_bytes.iter().map(AsRef::as_ref).collect();
        check(
            &1.5f32.to_be_bytes(),
            &2.5f32.to_be_bytes(),
            rhs32(attr, 10.25f32.to_bits(), 1.5f32.to_bits(), 2.5f32.to_bits()),
            &exp_slices,
        );
    }
}

#[test]
fn test_arith_ge_lt_le_f64_and_u128() {
    // LHS `>=`, `<`, `<=` on u32.
    for (attr, expected) in [
        (CmpAttr::GE, [500u32, 499]),
        (CmpAttr::LT, [500, 499]),
        (CmpAttr::LE, [500, 501]),
    ] {
        check(
            &100u32.to_be_bytes(),
            &200u32.to_be_bytes(),
            int32(attr, 100, 200, 500),
            &[&expected[0].to_be_bytes(), &expected[1].to_be_bytes()],
        );
    }

    // f64 arithmetic across EQ, GT, GE, LT, LE.
    for (attr, expected) in [
        (CmpAttr::EQ.with_fp(), vec![10.25f64]),
        (CmpAttr::GT.with_fp(), vec![10.25, 11.25]),
        (CmpAttr::GE.with_fp(), vec![10.25, 9.25]),
        (CmpAttr::LT.with_fp(), vec![10.25, 9.25]),
        (CmpAttr::LE.with_fp(), vec![10.25, 11.25]),
    ] {
        let exp_bytes: Vec<[u8; 8]> = expected.iter().map(|v| v.to_be_bytes()).collect();
        let exp_slices: Vec<&[u8]> = exp_bytes.iter().map(AsRef::as_ref).collect();
        check(
            &1.5f64.to_be_bytes(),
            &2.5f64.to_be_bytes(),
            Cmp {
                attr,
                orig: CmpValues::U64((1.5f64.to_bits(), 10.25f64.to_bits(), false)),
                new: CmpValues::U64((2.5f64.to_bits(), 10.25f64.to_bits(), false)),
            },
            &exp_slices,
        );
    }

    // u128 arithmetic across GT, GE, LT, LE (and FP flag produces no +1/-1).
    let o128: u128 = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
    let n128: u128 = 0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20;
    let t128: u128 = 0x2122_2324_2526_2728_292a_2b2c_2d2e_2f30;
    for (attr, expected) in [
        (CmpAttr::GT, vec![t128, t128 + 1]),
        (CmpAttr::GE, vec![t128, t128 - 1]),
        (CmpAttr::LT, vec![t128, t128 - 1]),
        (CmpAttr::LE, vec![t128, t128 + 1]),
        (CmpAttr::GT.with_fp(), vec![t128]),
    ] {
        let exp_bytes: Vec<[u8; 16]> = expected.iter().map(|v| v.to_be_bytes()).collect();
        let exp_slices: Vec<&[u8]> = exp_bytes.iter().map(AsRef::as_ref).collect();
        check(
            &o128.to_be_bytes(),
            &n128.to_be_bytes(),
            Cmp {
                attr,
                orig: CmpValues::U128((o128, t128, false)),
                new: CmpValues::U128((n128, t128, false)),
            },
            &exp_slices,
        );
    }
}

#[test]
fn test_ascii2num_short_inputs_fp_exclusion_and_signed_negative() {
    // Input shorter than U32 width (`b"42"` has len 2 < 4).
    check(b"42", b"99", int32(CmpAttr::EQ, 42, 99, 1337), &[b"1337"]);
    // Input shorter than U64 width (`b"n=1234;"` has len 7 < 8).
    check(
        b"n=1234;",
        b"n=5678;",
        Cmp {
            attr: CmpAttr::EQ,
            orig: CmpValues::U64((1234, 987_654, false)),
            new: CmpValues::U64((5678, 987_654, false)),
        },
        &[b"n=987654;"],
    );
    // FP comparisons must never emit `ascii2num` splices.
    check(
        b"n=1234;",
        b"n=5678;",
        int32(CmpAttr::EQ.with_fp(), 1234, 5678, 987_654),
        &[],
    );
    check(
        b"n=1234;",
        b"n=5678;",
        int32(CmpAttr::GT.with_fp(), 1234, 5678, 987_654),
        &[],
    );
    // Positive decimal span with sign bit set in `rep` emits both unsigned and signed decimal.
    check(
        b"n=1234;",
        b"n=5678;",
        int32(CmpAttr::EQ, 1234, 5678, (-1000i32).cast_unsigned()),
        &[b"n=4294966296;", b"n=-1000;"],
    );
    // Same for `< 0` arithmetic crossing into `-1`.
    check(
        b"n=1234;",
        b"n=5678;",
        int32(CmpAttr::LT, 1234, 5678, 0),
        &[b"n=0;", b"n=4294967295;", b"n=-1;"],
    );
}

#[test]
fn test_case_transform_non_alpha_rep_palindromes_and_match_before() {
    // Non-alphabetic bytes in `rep` must not be corrupted by ASCII case folding.
    check(
        b"AbCd",
        b"wXYz",
        int32(CmpAttr::EQ, be(*b"abcd"), be(*b"wxyz"), be(*b"foo1")),
        &[b"FOO1"],
    );
    check(
        b"AbCd",
        b"wXYz",
        int32(CmpAttr::EQ, be(*b"ABCD"), be(*b"WXYZ"), be(*b"FOO_")),
        &[b"foo_"],
    );

    // Palindromic direct comparison emits once when all emitted patterns are palindromes,
    // and emits both byte orders when replacement is non-palindromic.
    check(
        b"AAAA",
        b"ZZZZ",
        int32(CmpAttr::EQ, be(*b"AAAA"), be(*b"ZZZZ"), be(*b"BBBB")),
        &[b"BBBB"],
    );
    check(
        b"AAAA",
        b"ZZZZ",
        int32(CmpAttr::EQ, be(*b"AAAA"), be(*b"ZZZZ"), be(*b"MAGC")),
        &[b"MAGC", b"CGAM"],
    );

    // Palindromic transform window deduplicates identical BE/LE output, keeps distinct ones.
    let pal_key = 0x0101_0101u32;
    check(
        b"AAAA",
        b"BBBB",
        int32(
            CmpAttr::EQ,
            be(*b"AAAA") ^ pal_key,
            be(*b"BBBB") ^ pal_key,
            be(*b"CCCC") ^ pal_key,
        ),
        &[b"CCCC"],
    );
    check(
        b"AAAA",
        b"BBBB",
        int32(
            CmpAttr::EQ,
            be(*b"AAAA") ^ pal_key,
            be(*b"BBBB") ^ pal_key,
            be(*b"MAGC") ^ pal_key,
        ),
        &[b"MAGC", b"CGAM"],
    );

    // `scan_rtn_match_before` fires when `orig[start] == pat[0]` but `new[start] != o_pat[0]`.
    check(
        b"hello",
        b"Xzyxw",
        rtn(b"hello", b"hzyxw", b"WORLD"),
        &[b"WORLD"],
    );
}

#[test]
fn test_autotoken_suppression_and_max_count_truncation_all_passes() {
    let run_tokens = |orig: &[u8], new: &[u8], cmp: Cmp, max_count: Option<usize>| {
        let input = BytesInput::new(orig.to_vec());
        let mut state = mk_state(vec![input], new, 0..orig.len(), &[cmp]);
        let mut emitted = 0usize;
        let mut eval = Eval(|_: &mut TestState<BytesInput>, _: &BytesInput| {
            emitted += 1;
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
        (emitted, tokens)
    };

    // 1. `scan_rtn_case_insensitive` with 1-byte `repl` must NOT suppress non-text autotoken.
    let one_byte_tok = b"\x81";
    let (emitted, tokens) = run_tokens(
        b"MaGiC",
        b"ZyXwV",
        rtn(b"magic", b"zyxwv", one_byte_tok),
        None,
    );
    assert!(emitted >= 1);
    assert!(tokens.contains(&one_byte_tok.to_vec()));

    // 2. Transform pass truncation (`check_transform_window`): 2 candidates (BE + LE).
    let pal_key = 0x0101_0101u32;
    let xform_tok = u32::from_ne_bytes(*b"KEEP");
    let mk_xform = || {
        int32(
            CmpAttr::EQ,
            be(*b"AAAA") ^ pal_key,
            be(*b"BBBB") ^ pal_key,
            xform_tok,
        )
    };
    let (n1, t1) = run_tokens(b"AAAA", b"BBBB", mk_xform(), Some(1));
    assert_eq!(n1, 1);
    assert!(t1.contains(&b"KEEP".to_vec()));
    let (n2, t2) = run_tokens(b"AAAA", b"BBBB", mk_xform(), Some(2));
    assert_eq!(n2, 2);
    assert!(!t2.contains(&b"KEEP".to_vec()));

    // 3. `ascii2num` pass truncation (`scan_int_ascii_side`): 2 candidates (`rep` and `rep + 1`).
    let ascii_tok = u32::from_ne_bytes(*b"TOKN");
    let mk_ascii = || int32(CmpAttr::GT, 1234, 5678, ascii_tok);
    let (n1, t1) = run_tokens(b"n=1234;", b"n=5678;", mk_ascii(), Some(1));
    assert_eq!(n1, 1);
    assert!(t1.contains(&b"TOKN".to_vec()));
    let (n2, t2) = run_tokens(b"n=1234;", b"n=5678;", mk_ascii(), Some(2));
    assert_eq!(n2, 2);
    assert!(!t2.contains(&b"TOKN".to_vec()));

    // 4. Case-insensitive routine pass truncation: 2 candidates (`repl` and `cased`).
    let case_tok = b"tok\x81\x82";
    let mk_case = || rtn(b"magic", b"zyxwv", case_tok);
    let (n1, t1) = run_tokens(b"MaGiC", b"ZyXwV", mk_case(), Some(1));
    assert_eq!(n1, 1);
    assert!(t1.contains(&case_tok.to_vec()));
    let (n2, t2) = run_tokens(b"MaGiC", b"ZyXwV", mk_case(), Some(2));
    assert_eq!(n2, 2);
    assert!(!t2.contains(&case_tok.to_vec()));

    // 5. Hex routine pass truncation: 2 candidates (overwrite + unequal-length splice).
    let hex_tok = b"\x81\x82\x83";
    let mk_hex = || rtn(b"AB", b"ab", hex_tok);
    let (n1, t1) = run_tokens(b"4142", b"6162", mk_hex(), Some(1));
    assert_eq!(n1, 1);
    assert!(t1.contains(&hex_tok.to_vec()));
    let (n2, t2) = run_tokens(b"4142", b"6162", mk_hex(), Some(2));
    assert_eq!(n2, 2);
    assert!(!t2.contains(&hex_tok.to_vec()));
}

#[test]
fn test_restartable_empty_taint_and_autotokens_helpers() {
    struct TokenOnlySink(Tokens);
    impl RedQueenSink for TokenOnlySink {
        fn emit_overwrite(&mut self, _: usize, _: &[u8]) -> Result<CandidateAction, Error> {
            unreachable!()
        }
        fn emit_splice(&mut self, _: Range<usize>, _: &[u8]) -> Result<CandidateAction, Error> {
            unreachable!()
        }
        fn is_stopped(&self) -> bool {
            false
        }
        fn add_autotoken(&mut self, token: &[u8]) {
            self.0.add_token(token);
        }
    }

    // `Restartable`: normal completion clears progress so the same testcase can run again;
    // exhausting 3 retries permanently skips that `corpus_id` while allowing later ones.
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
    assert!(stage.should_restart(&mut state).unwrap());
    assert!(stage.should_restart(&mut state).unwrap());
    assert!(stage.should_restart(&mut state).unwrap());
    assert!(!stage.should_restart(&mut state).unwrap());
    stage.clear_progress(&mut state).unwrap();
    assert!(!stage.should_restart(&mut state).unwrap());
    stage.clear_progress(&mut state).unwrap();
    state.set_corpus_id(ids[1]).unwrap();
    assert!(stage.should_restart(&mut state).unwrap());

    // Empty `TaintMetadata.input_vec` must not panic and still collects unchanged autotokens.
    let tok_u32 = u32::from_ne_bytes(*b"NOPE");
    let cmps = [
        int32(CmpAttr::EQ, 0x1111_1111, 0x2222_2222, tok_u32),
        rtn(b"diff_o", b"diff_n", b"RTNK"),
    ];
    let input = BytesInput::new(b"ABCD".to_vec());
    let mut empty_state = mk_state(vec![input.clone()], b"", 0..0, &cmps);
    empty_state.add_metadata(TaintMetadata::default());
    let mut eval_count = 0usize;
    let mut eval = Eval(|_: &mut TestState<BytesInput>, _: &BytesInput| {
        eval_count += 1;
        Ok(ExecuteInputResult::None)
    });
    AflppRedQueenStage::with_cmplog_options(true, true)
        .perform(&mut eval, &mut (), &mut empty_state, &mut ())
        .unwrap();
    assert_eq!(eval_count, 0);
    let tokens = empty_state.metadata_map().get::<Tokens>().unwrap();
    assert!(tokens.tokens().contains(&b"NOPE".to_vec()));
    assert!(tokens.tokens().contains(&b"RTNK".to_vec()));
    let from_mut = AflppRedQueen::with_cmplog_options(true, true)
        .multi_mutate(&mut empty_state, &input, None)
        .unwrap();
    assert_eq!(from_mut, []);

    // `try_add_autotokens` handles >32-byte slices without panicking, and `try_add_int_autotokens`
    // clamps zero/oversized `hshape` safely.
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

    let mut tsink = TokenOnlySink(Tokens::new());
    try_add_int_autotokens(&mut tsink, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 0);
    assert!(tsink.0.is_empty());
    try_add_int_autotokens(&mut tsink, b"ABCD", b"WXYZ", b"ABCD", b"WXYZ", 8);
    assert!(tsink.0.tokens().contains(&b"ABCD".to_vec()));
    assert!(tsink.0.tokens().contains(&b"WXYZ".to_vec()));
}

#[test]
fn test_retained_capacity_shrinks_after_large_input() {
    // Verify `U16DeltaIndex::reset` reserves the full `4 * expected_windows` even when
    // starting from a non-zero prior capacity.
    let mut delta_idx = U16DeltaIndex::default();
    delta_idx.reset(100);
    assert!(delta_idx.entries.capacity() >= 400);
    delta_idx.reset(500);
    assert!(delta_idx.entries.capacity() >= 2000);

    // Build an oversized input (> all retained buffer caps) with alternating diffs and many
    // ASCII integers so every reusable buffer exceeds its retained cap.
    let large_len = MAX_RETAINED_SCRATCH_BYTES + 16 * 1024;
    let mut orig_large = vec![b' '; large_len];
    let mut new_large = vec![b' '; large_len];
    for i in (0..large_len).step_by(2) {
        orig_large[i] = b'1';
        new_large[i] = b'2';
    }
    // Plant an unequal-length routine match at the start so `splice_scratch` also grows large.
    orig_large[..3].copy_from_slice(b"foo");
    new_large[..3].copy_from_slice(b"bar");
    let small_orig = b"foo 12".to_vec();
    let small_new = b"bar 34".to_vec();

    let mut state = mk_state(
        vec![
            BytesInput::new(orig_large.clone()),
            BytesInput::new(small_orig),
        ],
        &new_large,
        0..large_len,
        &[
            rtn(b"foo", b"bar", b"foobar"),
            Cmp {
                attr: CmpAttr::EQ,
                orig: CmpValues::U16((0x1111, 0x2222, false)),
                new: CmpValues::U16((0x3333, 0x2222, false)),
            },
            int32(CmpAttr::EQ, 0x1111_1111, 0x2222_2222, 0x3333_3333),
        ],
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

    assert!(stage.orig_buf.capacity() > MAX_RETAINED_SCRATCH_BYTES);
    assert!(stage.scratch.as_ref().unwrap().as_ref().capacity() > MAX_RETAINED_SCRATCH_BYTES);
    assert!(
        stage.splice_scratch.as_ref().unwrap().as_ref().capacity() > MAX_RETAINED_SCRATCH_BYTES
    );
    assert!(stage.index.offsets.capacity() > MAX_RETAINED_INDEX_OFFSETS);
    assert!(stage.index.changed_runs.capacity() > MAX_RETAINED_CHANGED_RUNS);
    assert!(stage.index.ascii_ints.capacity() > MAX_RETAINED_ASCII_INTS);
    assert!(stage.index.xform_filters[1].bits.capacity() > MAX_RETAINED_BLOOM_WORDS);
    assert_eq!(stage.index.u16_delta_index.head.len(), 65_536);
    assert!(stage.index.u16_delta_index.entries.capacity() > MAX_RETAINED_U16_DELTA_ENTRIES);

    // Now run a small testcase and assert all retained capacities shrink back within caps.
    state.add_metadata(TaintMetadata::new(
        small_new,
        core::iter::once(0..6).collect(),
    ));
    state.set_corpus_id(ids[1]).unwrap();
    stage
        .perform(&mut eval, &mut (), &mut state, &mut ())
        .unwrap();

    assert!(stage.orig_buf.capacity() <= MAX_RETAINED_SCRATCH_BYTES);
    assert!(stage.scratch.as_ref().unwrap().as_ref().capacity() <= MAX_RETAINED_SCRATCH_BYTES);
    assert!(
        stage
            .splice_scratch
            .as_ref()
            .is_none_or(|s| s.as_ref().capacity() <= MAX_RETAINED_SCRATCH_BYTES)
    );
    assert!(stage.index.offsets.capacity() <= MAX_RETAINED_INDEX_OFFSETS);
    assert!(stage.index.changed_runs.capacity() <= MAX_RETAINED_CHANGED_RUNS);
    assert!(stage.index.ascii_ints.capacity() <= MAX_RETAINED_ASCII_INTS);
    for f in &stage.index.xform_filters {
        assert!(f.bits.capacity() <= MAX_RETAINED_BLOOM_WORDS);
    }
    assert_eq!(stage.index.u16_delta_index.head.capacity(), 0);
    assert!(stage.index.u16_delta_index.entries.capacity() <= MAX_RETAINED_U16_DELTA_ENTRIES);
    assert!(stage.index.u16_delta_index.hits.capacity() <= MAX_RETAINED_U16_DELTA_HITS);
}
