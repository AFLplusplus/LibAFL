//! Integration tests for `CachedOnDiskCorpus` and `OnDiskCorpus` metadata offloading,
//! `StateRestorer` snapshotting, locking slot safety, and error/edge-case handling.

#![cfg(all(feature = "std", not(miri)))]

use core::num::NonZeroUsize;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    time::Instant,
};

// `StdShMem` / `StdShMemProvider` are not defined on Haiku.
#[cfg(not(target_os = "haiku"))]
use libafl::state::{HasCorpus, StdState};
use libafl::{
    HasMetadata,
    corpus::{
        CachedOnDiskCorpus, Corpus, CorpusId, EnableDisableCorpus, HasTestcase, InMemoryCorpus,
        InMemoryOnDiskCorpus, OnDiskCorpus, SchedulerTestcaseMetadata, Testcase,
        ondisk::OnDiskMetadataFormat,
    },
    feedbacks::MapIndexesMetadata,
    inputs::{BytesInput, Input},
};
#[cfg(not(target_os = "haiku"))]
use libafl_bolts::{
    rands::StdRand,
    shmem::{ShMemProvider, StdShMem, StdShMemProvider},
    staterestore::StateRestorer,
};

const LARGE_INDEX_COUNT: usize = 16_384;
const LARGE_INDEX_BASE: usize = 100_000;
#[cfg(not(target_os = "haiku"))]
const LARGE_ENTRY_MIN_BYTES: usize = 40_000;
#[cfg(not(target_os = "haiku"))]
const DIRTY_SNAPSHOT_SHMEM_BYTES: usize = 128 * 1024;
#[cfg(not(target_os = "haiku"))]
const CLEAN_SNAPSHOT_SHMEM_BYTES: usize = 16 * 1024;
#[cfg(not(target_os = "haiku"))]
const SHMEM_HEADER_SLACK_BYTES: usize = 64;
#[cfg(not(target_os = "haiku"))]
const TEST_SEED: u64 = 0x5eed_cafe;

#[cfg(not(target_os = "haiku"))]
type TestState =
    StdState<CachedOnDiskCorpus<BytesInput>, BytesInput, StdRand, OnDiskCorpus<BytesInput>>;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let path = env::temp_dir().join(format!("libafl_{name}_{}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale temp dir");
        }
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path)
            && err.kind() != io::ErrorKind::NotFound
        {
            eprintln!("failed to clean temp dir {}: {err}", self.path.display());
        }
    }
}

fn ensure_test_metadata_registered() {
    #[cfg(not(feature = "serdeany_autoreg"))]
    {
        static REGISTER: std::sync::Once = std::sync::Once::new();
        REGISTER.call_once(|| {
            // SAFETY: Registered once before constructing/serializing any test `SerdeAnyMap`.
            unsafe {
                libafl_bolts::serdeany::RegistryBuilder::register::<SchedulerTestcaseMetadata>();
                libafl_bolts::serdeany::RegistryBuilder::register::<MapIndexesMetadata>();
            }
        });
    }
}

fn make_indexes(tag: usize, count: usize) -> Vec<usize> {
    (0..count)
        .map(|i| LARGE_INDEX_BASE + tag * count + i)
        .collect()
}

fn make_testcase(byte: u8, depth: u64, indexes: Vec<usize>) -> Testcase<BytesInput> {
    ensure_test_metadata_registered();
    let mut tc = Testcase::new(BytesInput::from(vec![byte]));
    tc.add_metadata(SchedulerTestcaseMetadata::new(depth));
    tc.add_metadata(MapIndexesMetadata::new(indexes));
    tc
}

fn new_postcard_corpus(dir: &Path, meta_cap: usize) -> CachedOnDiskCorpus<BytesInput> {
    CachedOnDiskCorpus::<BytesInput>::with_meta_format(dir, 2, Some(OnDiskMetadataFormat::Postcard))
        .unwrap()
        .with_metadata_cache_max_len(Some(NonZeroUsize::new(meta_cap).unwrap()))
        .unwrap()
}

fn is_offloaded(corpus: &CachedOnDiskCorpus<BytesInput>, id: CorpusId) -> bool {
    corpus
        .inner()
        .get_from_all(id)
        .expect("entry must exist")
        .borrow()
        .is_metadata_offloaded()
}

fn meta_path_of(corpus: &CachedOnDiskCorpus<BytesInput>, id: CorpusId) -> PathBuf {
    corpus
        .inner()
        .get_from_all(id)
        .expect("entry must exist")
        .borrow()
        .metadata_path()
        .clone()
        .expect("metadata path must be set")
}

#[cfg(unix)]
fn file_inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).expect("stat metadata file").ino()
}

#[test]
#[cfg(not(target_os = "haiku"))]
fn snapshot_evicts_clean_preserves_dirty_and_fits_small_staterestorer() {
    let root = TempDirGuard::new("meta_snapshot");
    let corpus = new_postcard_corpus(&root.path().join("corpus"), 4);
    let solutions = OnDiskCorpus::<BytesInput>::with_meta_format(
        root.path().join("solutions"),
        OnDiskMetadataFormat::Postcard,
    )
    .unwrap();

    let mut feedback = ();
    let mut objective = ();
    let mut state: TestState = StdState::new(
        StdRand::with_seed(TEST_SEED),
        corpus,
        solutions,
        &mut feedback,
        &mut objective,
    )
    .unwrap();

    // 6 entries (~49 KiB each in postcard varints): 0..2 offloaded, 2..6 resident.
    let ids: Vec<_> = (0..6u8)
        .map(|i| {
            let tc = make_testcase(
                i,
                u64::from(i) + 1,
                make_indexes(usize::from(i), LARGE_INDEX_COUNT),
            );
            state.corpus_mut().add(tc).unwrap()
        })
        .collect();
    assert!(is_offloaded(state.corpus(), ids[0]) && is_offloaded(state.corpus(), ids[1]));
    assert!(
        ids[2..6]
            .iter()
            .all(|&id| !is_offloaded(state.corpus(), id))
    );

    // Serializing a standalone borrowed Testcase must still include its full clean metadata.
    let standalone_len = postcard::to_allocvec(&*state.corpus().testcase(ids[2]).unwrap())
        .unwrap()
        .len();
    assert!(
        standalone_len > LARGE_ENTRY_MIN_BYTES,
        "got {standalone_len}B"
    );

    // Mutate ids[5] so it is dirty while ids[2..5] remain clean resident.
    let dirty_id = ids[5];
    let dirty_sentinel = 999_999usize;
    state
        .corpus()
        .testcase_mut(dirty_id)
        .unwrap()
        .metadata_map_mut()
        .get_mut::<MapIndexesMetadata>()
        .unwrap()
        .list
        .push(dirty_sentinel);
    #[cfg(unix)]
    let dirty_meta_path = meta_path_of(state.corpus(), dirty_id);
    #[cfg(unix)]
    let dirty_ino_before = file_inode(&dirty_meta_path);

    // Save into a StateRestorer too small for 4 resident entries, large enough for 1 dirty entry.
    let mut shmem_provider = StdShMemProvider::new().unwrap();
    let shmem = shmem_provider
        .new_shmem(DIRTY_SNAPSHOT_SHMEM_BYTES)
        .unwrap();
    let mut restorer = StateRestorer::<StdShMem, StdShMemProvider>::new(shmem);
    restorer.save(&state).unwrap();

    // The snapshot leaves out clean metadata, but the live corpus keeps it in memory.
    assert!(
        ids[2..6]
            .iter()
            .all(|&id| !is_offloaded(state.corpus(), id))
    );
    assert!(!is_offloaded(state.corpus(), dirty_id));
    #[cfg(unix)]
    assert_eq!(file_inode(&dirty_meta_path), dirty_ino_before);

    let dirty_snapshot_len = postcard::to_allocvec(&state).unwrap().len();
    assert!(dirty_snapshot_len + SHMEM_HEADER_SLACK_BYTES < DIRTY_SNAPSHOT_SHMEM_BYTES);
    assert!(dirty_snapshot_len < standalone_len * 2);

    let restored: TestState = restorer.restore().unwrap().unwrap();
    restorer.reset();
    assert!(!is_offloaded(restored.corpus(), dirty_id));
    assert!(
        ids[0..5]
            .iter()
            .all(|&id| is_offloaded(restored.corpus(), id))
    );

    // `flush_metadata` fails loudly if a dirty entry is borrowed, succeeds if only a clean entry
    // is immutably borrowed, and persists dirty metadata without evicting it.
    {
        let _held_dirty = restored.corpus().testcase(dirty_id).unwrap();
        assert!(restored.corpus().flush_metadata().is_err());
    }
    {
        let _held_clean = restored.corpus().testcase(ids[0]).unwrap();
        restored.corpus().flush_metadata().unwrap();
    }
    assert!(!is_offloaded(restored.corpus(), dirty_id));
    #[cfg(unix)]
    assert_ne!(file_inode(&dirty_meta_path), dirty_ino_before);

    for (idx, &id) in ids.iter().enumerate() {
        let tc = restored.corpus().testcase(id).unwrap();
        assert_eq!(
            tc.metadata::<SchedulerTestcaseMetadata>().unwrap().depth(),
            (idx as u64) + 1
        );
        let mut expected = make_indexes(idx, LARGE_INDEX_COUNT);
        if id == dirty_id {
            expected.push(dirty_sentinel);
        }
        assert_eq!(tc.metadata::<MapIndexesMetadata>().unwrap().list, expected);
    }

    // `evict_all_metadata` drops all resident entries; snapshot now fits in 16 KiB shmem.
    restored.corpus().evict_all_metadata().unwrap();
    assert!(ids.iter().all(|&id| is_offloaded(restored.corpus(), id)));
    let clean_snapshot_len = postcard::to_allocvec(&restored).unwrap().len();
    assert!(clean_snapshot_len + SHMEM_HEADER_SLACK_BYTES < CLEAN_SNAPSHOT_SHMEM_BYTES);

    let small_shmem = shmem_provider
        .new_shmem(CLEAN_SNAPSHOT_SHMEM_BYTES)
        .unwrap();
    let mut small_restorer = StateRestorer::<StdShMem, StdShMemProvider>::new(small_shmem);
    small_restorer.save(&restored).unwrap();
    let restored_again: TestState = small_restorer.restore().unwrap().unwrap();
    small_restorer.reset();
    assert_eq!(
        restored_again
            .corpus()
            .testcase(dirty_id)
            .unwrap()
            .metadata::<MapIndexesMetadata>()
            .unwrap()
            .list
            .last(),
        Some(&dirty_sentinel)
    );
}

#[test]
fn serde_json_roundtrip_and_serialize_while_borrowed() {
    let root = TempDirGuard::new("meta_json_borrow");
    let mut corpus = new_postcard_corpus(root.path(), 4);
    let id1 = corpus.add(make_testcase(1, 10, vec![1, 2, 3])).unwrap();
    let id2 = corpus.add(make_testcase(2, 20, vec![4, 5, 6])).unwrap();
    let id3 = corpus.add(make_testcase(3, 30, vec![7, 8, 9])).unwrap();

    corpus
        .testcase_mut(id1)
        .unwrap()
        .metadata_map_mut()
        .get_mut::<SchedulerTestcaseMetadata>()
        .unwrap()
        .set_depth(777);

    // Serializing works while `id2` is borrowed and does not change `corpus`, but
    // `evict_all_metadata` has to skip `id2`.
    let json = {
        let _held = corpus.testcase(id2).unwrap();
        let encoded = serde_json::to_string(&corpus).unwrap();
        assert!(!is_offloaded(&corpus, id1));
        assert!(!is_offloaded(&corpus, id2));
        assert!(!is_offloaded(&corpus, id3));
        corpus.evict_all_metadata().unwrap();
        assert!(is_offloaded(&corpus, id1));
        assert!(!is_offloaded(&corpus, id2));
        assert!(is_offloaded(&corpus, id3));
        encoded
    };

    let from_json: CachedOnDiskCorpus<BytesInput> = serde_json::from_str(&json).unwrap();
    assert!(!is_offloaded(&from_json, id1));
    assert!(is_offloaded(&from_json, id2));
    assert!(is_offloaded(&from_json, id3));
    assert_eq!(
        from_json
            .testcase(id1)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        777
    );
    assert_eq!(
        from_json
            .testcase(id2)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        20
    );
    assert_eq!(
        from_json
            .testcase(id3)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        30
    );
    // The dirty `id1` is still tracked by the cache of the restored corpus.
    from_json.evict_all_metadata().unwrap();
    assert!(is_offloaded(&from_json, id1));
    assert!(is_offloaded(&from_json, id2));
    assert!(is_offloaded(&from_json, id3));
}

#[test]
fn locked_duplicate_add_remove_add_never_overwrites_metadata_slot() {
    ensure_test_metadata_registered();
    let root = TempDirGuard::new("meta_lock_slot");
    let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format_and_prefix(
        root.path(),
        2,
        Some(OnDiskMetadataFormat::Postcard),
        None,
        true,
    )
    .unwrap()
    .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
    .unwrap();

    let make_dup = |depth: u64| {
        let mut tc = Testcase::with_filename(BytesInput::from(vec![0xAB]), "dup".into());
        tc.add_metadata(SchedulerTestcaseMetadata::new(depth));
        tc
    };

    let id1 = corpus.add(make_dup(10)).unwrap();
    let id2 = corpus.add(make_dup(20)).unwrap();
    corpus.evict_all_metadata().unwrap();

    let removed1 = corpus.remove(id1).unwrap();
    assert_eq!(
        removed1
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        10
    );

    // Adding id3 bumps the refcount back to 2; it must pick a fresh slot instead of overwriting id2.
    let id3 = corpus.add(make_dup(30)).unwrap();
    corpus.evict_all_metadata().unwrap();
    assert_ne!(meta_path_of(&corpus, id2), meta_path_of(&corpus, id3));

    assert_eq!(
        corpus
            .testcase(id2)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        20
    );
    assert_eq!(
        corpus
            .testcase(id3)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        30
    );

    drop(corpus.remove(id2).unwrap());
    drop(corpus.remove(id3).unwrap());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn error_paths_preserve_invariants_and_clean_temp_files() {
    let root = TempDirGuard::new("meta_errors");

    // `locking = false` rejects metadata offloading; `OnDiskCorpus` stays usable without it.
    let unlocked = CachedOnDiskCorpus::<BytesInput>::with_meta_format_and_prefix(
        root.path().join("unlocked"),
        2,
        Some(OnDiskMetadataFormat::Postcard),
        None,
        false,
    )
    .unwrap();
    assert!(
        unlocked
            .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
            .is_err()
    );
    let od_unlocked = OnDiskCorpus::<BytesInput>::with_meta_format_and_prefix(
        root.path().join("od_unlocked"),
        Some(OnDiskMetadataFormat::Postcard),
        None,
        false,
    )
    .unwrap();
    assert_eq!(od_unlocked.count(), 0);

    // `OnDiskCorpus` keeps all metadata in memory by default.
    let mut od_default = OnDiskCorpus::<BytesInput>::with_meta_format(
        root.path().join("od_default"),
        OnDiskMetadataFormat::Postcard,
    )
    .unwrap();
    assert_eq!(od_default.metadata_cache_max_len(), None);
    let od1 = od_default
        .add(make_testcase(1, 1, make_indexes(0, 2048)))
        .unwrap();
    let od2 = od_default.add(make_testcase(2, 2, vec![1])).unwrap();
    // Holding on to one testcase while accessing another one must not evict its metadata.
    let first = od_default.get(od1).unwrap();
    drop(od_default.get(od2).unwrap().borrow());
    assert!(
        first
            .borrow()
            .metadata::<SchedulerTestcaseMetadata>()
            .is_ok()
    );
    assert!(postcard::to_allocvec(&od_default).unwrap().len() > 4096);

    // `flush_metadata` with `metadata_cache_max_len = None` flushes dirty entries.
    let mut unbounded = CachedOnDiskCorpus::<BytesInput>::with_meta_format(
        root.path().join("unbounded"),
        2,
        Some(OnDiskMetadataFormat::Postcard),
    )
    .unwrap();
    assert_eq!(unbounded.metadata_cache_max_len(), None);
    let uid = unbounded.add(make_testcase(1, 5, vec![1])).unwrap();
    #[cfg(unix)]
    let u_ino = file_inode(&meta_path_of(&unbounded, uid));
    unbounded
        .testcase_mut(uid)
        .unwrap()
        .metadata_map_mut()
        .get_mut::<SchedulerTestcaseMetadata>()
        .unwrap()
        .set_depth(6);
    unbounded.flush_metadata().unwrap();
    unbounded.evict_all_metadata().unwrap();
    assert!(!is_offloaded(&unbounded, uid));
    #[cfg(unix)]
    assert_ne!(file_inode(&meta_path_of(&unbounded, uid)), u_ino);

    // Offloaded testcase rejected by add / add_disabled / replace without mutating corpus.
    let cdir = root.path().join("main");
    let mut corpus = new_postcard_corpus(&cdir, 1);
    let id1 = corpus.add(make_testcase(1, 1, vec![10])).unwrap();
    let id2 = corpus.add(make_testcase(2, 2, vec![20])).unwrap();
    assert!(is_offloaded(&corpus, id1));
    let offloaded_clone = corpus.inner().get(id1).unwrap().borrow().clone();
    assert!(offloaded_clone.is_metadata_offloaded());
    // Fallible accessors report offloaded metadata instead of panicking.
    let mut offloaded_mut = offloaded_clone.clone();
    for res in [
        offloaded_clone
            .metadata::<SchedulerTestcaseMetadata>()
            .map(|_| ()),
        offloaded_mut
            .metadata_mut::<SchedulerTestcaseMetadata>()
            .map(|_| ()),
        offloaded_mut.try_add_metadata(SchedulerTestcaseMetadata::new(1)),
    ] {
        assert!(
            matches!(res, Err(libafl::Error::IllegalState(..))),
            "{res:?}"
        );
    }
    assert!(corpus.add(offloaded_clone.clone()).is_err());
    assert!(corpus.add_disabled(offloaded_clone.clone()).is_err());
    assert!(corpus.replace(id2, offloaded_clone).is_err());
    assert_eq!(corpus.count_all(), 2);
    assert!(meta_path_of(&corpus, id2).exists());

    // `get` on an offloaded entry while immutably borrowed via `inner()` returns Err (no panic).
    {
        let _raw_ref = corpus.inner().get(id1).unwrap().borrow();
        assert!(corpus.get(id1).is_err());
    }

    // `replace` on a disabled entry fails cleanly without removing it.
    let id_dis = corpus.add_disabled(make_testcase(3, 3, vec![30])).unwrap();
    assert!(
        corpus
            .replace(id_dis, make_testcase(4, 4, vec![40]))
            .is_err()
    );
    assert_eq!(corpus.count_disabled(), 1);

    // Corrupt metadata file: `get` and `remove` fail while keeping the entry intact in memory.
    let id1_meta = meta_path_of(&corpus, id1);
    let id1_backup = fs::read(&id1_meta).unwrap();
    fs::write(&id1_meta, b"not-valid-postcard").unwrap();
    assert!(corpus.get(id1).is_err());
    assert!(corpus.remove(id1).is_err());
    assert_eq!(corpus.count(), 2);
    assert!(corpus.flush_metadata().is_ok());
    fs::write(&id1_meta, &id1_backup).unwrap();

    // Failed `write_metadata_file` (destination is a directory) cleans up `.tmp` and does not
    // poison subsequent `add` calls on unrelated entries.
    let id2_meta = meta_path_of(&corpus, id2);
    corpus
        .testcase_mut(id2)
        .unwrap()
        .metadata_map_mut()
        .get_mut::<SchedulerTestcaseMetadata>()
        .unwrap()
        .set_depth(222);
    fs::remove_file(&id2_meta).unwrap();
    fs::create_dir(&id2_meta).unwrap();
    assert!(corpus.flush_metadata().is_err());
    assert!(corpus.evict_all_metadata().is_err());
    let leftover_tmps = fs::read_dir(&cdir)
        .unwrap()
        .map(|e| e.expect("read_dir entry"))
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(leftover_tmps, 0, "failed flush leaked a .tmp file");
    let id5 = corpus.add(make_testcase(5, 5, vec![50])).unwrap();
    assert_eq!(
        corpus
            .testcase(id5)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        5
    );
    // Restore path so `id2`'s dirty metadata can finally flush cleanly.
    fs::remove_dir(&id2_meta).unwrap();
    corpus.evict_all_metadata().unwrap();
    assert_eq!(
        corpus
            .testcase(id2)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        222
    );
}

#[test]
#[should_panic(expected = "Testcase metadata mutated while offloaded")]
fn mutating_offloaded_testcase_panics_instead_of_clobbering() {
    let root = TempDirGuard::new("meta_panic_mut");
    let mut corpus = new_postcard_corpus(root.path(), 1);
    let id1 = corpus.add(make_testcase(1, 1, vec![1])).unwrap();
    let _id2 = corpus.add(make_testcase(2, 2, vec![2])).unwrap();
    let mut raw = corpus.inner().get(id1).unwrap().borrow_mut();
    raw.add_metadata(SchedulerTestcaseMetadata::new(99));
}

#[test]
fn metadata_offload_format_and_cache_hit_sanity() {
    const ENTRIES: usize = 8;
    const INDEXES_PER_ENTRY: usize = 4_096;
    const HIT_ITERS: usize = 10_000;

    let root = TempDirGuard::new("meta_perf");
    for (label, fmt) in [
        ("postcard", OnDiskMetadataFormat::Postcard),
        ("json_pretty", OnDiskMetadataFormat::JsonPretty),
    ] {
        let dir = root.path().join(label);
        let mut corpus = CachedOnDiskCorpus::<BytesInput>::with_meta_format(&dir, 2, Some(fmt))
            .unwrap()
            .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
            .unwrap();

        let t_add = Instant::now();
        let mut ids = Vec::with_capacity(ENTRIES);
        for i in 0..ENTRIES {
            let byte = u8::try_from(i).unwrap();
            let tc = make_testcase(byte, i as u64, make_indexes(i, INDEXES_PER_ENTRY));
            ids.push(corpus.add(tc).unwrap());
        }
        let add_elapsed = t_add.elapsed();
        assert!(
            ids[..ENTRIES - 1]
                .iter()
                .all(|&id| is_offloaded(&corpus, id))
        );
        assert!(!is_offloaded(&corpus, ids[ENTRIES - 1]));

        let t_miss = Instant::now();
        for &id in &ids {
            let tc = corpus.testcase(id).unwrap();
            assert_eq!(
                tc.metadata::<MapIndexesMetadata>().unwrap().list.len(),
                INDEXES_PER_ENTRY
            );
        }
        let miss_elapsed = t_miss.elapsed();

        let hot_id = *ids.last().unwrap();
        let expected_depth = (ENTRIES - 1) as u64;
        let t_hit = Instant::now();
        for _ in 0..HIT_ITERS {
            let tc = corpus.testcase(hot_id).unwrap();
            let depth = tc.metadata::<SchedulerTestcaseMetadata>().unwrap().depth();
            assert_eq!(core::hint::black_box(depth), expected_depth);
        }
        let hit_elapsed = t_hit.elapsed();

        let _ = (add_elapsed, miss_elapsed, hit_elapsed);
    }
}

#[test]
fn noop_metadata_ops_do_not_dirty_clean_testcase() {
    let root = TempDirGuard::new("meta_noop_clean");
    let mut corpus = new_postcard_corpus(root.path(), 1);
    let id1 = corpus.add(make_testcase(1, 7, vec![1, 2])).unwrap();

    #[cfg(unix)]
    let (meta_path1, ino_before) = {
        use std::os::unix::fs::MetadataExt;
        let path = corpus
            .inner()
            .get(id1)
            .unwrap()
            .borrow()
            .metadata_path()
            .clone()
            .unwrap();
        let ino = fs::metadata(&path).unwrap().ino();
        (path, ino)
    };

    {
        use libafl::schedulers::minimizer::IsFavoredMetadata;
        let mut tc1 = corpus.testcase_mut(id1).unwrap();
        assert!(tc1.remove_metadata::<IsFavoredMetadata>().is_none());
        assert!(
            tc1.try_add_metadata(SchedulerTestcaseMetadata::new(99))
                .is_err()
        );
        assert!(tc1.metadata_mut::<IsFavoredMetadata>().is_err());
    }

    // Evict `id1` by adding `id2`: none of the no-op calls above should have marked `id1` dirty.
    let _id2 = corpus.add(make_testcase(2, 8, vec![3])).unwrap();
    assert!(is_offloaded(&corpus, id1));

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&meta_path1).unwrap().ino(), ino_before);
    }
}

#[test]
fn failed_save_does_not_corrupt_lockfile_or_replace() {
    let root = TempDirGuard::new("meta_save_rollback");
    let mut corpus = new_postcard_corpus(root.path(), 2);

    // Adding a testcase with a filename but no input must fail without leaving a stale lockfile
    // counter `"1"` that would cause a subsequent valid add with the same filename to skip writing
    // its input file.
    let mut broken = Testcase::<BytesInput>::default();
    *broken.filename_mut() = Some("same_name".to_string());
    assert!(corpus.add(broken).is_err());
    assert_eq!(corpus.count(), 0);

    let mut valid = make_testcase(42, 3, vec![9]);
    *valid.filename_mut() = Some("same_name".to_string());
    let id = corpus.add(valid).unwrap();
    assert_eq!(
        corpus.cloned_input_for_id(id).unwrap(),
        BytesInput::from(vec![42])
    );

    // Replacing with an invalid testcase (different filename) must preserve the existing entry.
    let mut broken_diff = Testcase::<BytesInput>::default();
    *broken_diff.filename_mut() = Some("other_name".to_string());
    assert!(corpus.replace(id, broken_diff).is_err());
    assert_eq!(
        corpus.cloned_input_for_id(id).unwrap(),
        BytesInput::from(vec![42])
    );
    assert_eq!(
        corpus
            .testcase(id)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        3
    );

    // Replacing with an invalid testcase using the SAME filename must also roll back cleanly.
    let mut broken_same = Testcase::<BytesInput>::default();
    *broken_same.filename_mut() = Some("same_name".to_string());
    assert!(corpus.replace(id, broken_same).is_err());
    assert_eq!(
        corpus.cloned_input_for_id(id).unwrap(),
        BytesInput::from(vec![42])
    );
    assert_eq!(
        corpus
            .testcase(id)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        3
    );
}

#[test]
fn ondisk_corpus_exposes_metadata_cache_parity_methods() {
    let root = TempDirGuard::new("meta_ondisk_parity");
    let mut corpus =
        OnDiskCorpus::<BytesInput>::with_meta_format(root.path(), OnDiskMetadataFormat::Postcard)
            .unwrap()
            .with_metadata_cache_max_len(Some(NonZeroUsize::MIN))
            .unwrap();
    assert_eq!(corpus.metadata_cache_max_len(), Some(NonZeroUsize::MIN));
    let id = corpus.add(make_testcase(5, 11, vec![7])).unwrap();
    corpus.evict_all_metadata().unwrap();
    assert_eq!(
        corpus
            .testcase(id)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        11
    );
}

#[test]
fn cloned_input_for_id_does_not_load_or_evict_metadata() {
    ensure_test_metadata_registered();
    let root = TempDirGuard::new("meta_clone_input_no_evict");
    let mut corpus = new_postcard_corpus(root.path(), 1);
    let id1 = corpus.add(make_testcase(1, 10, vec![1, 2])).unwrap();
    let id2 = corpus.add(make_testcase(2, 20, vec![3, 4])).unwrap();
    assert!(is_offloaded(&corpus, id1));
    assert!(!is_offloaded(&corpus, id2));

    let cloned = corpus.cloned_input_for_id(id1).unwrap();
    assert_eq!(cloned, BytesInput::from(vec![1]));
    // Reading input bytes must neither reload id1's metadata nor evict id2's resident metadata.
    assert!(is_offloaded(&corpus, id1));
    assert!(!is_offloaded(&corpus, id2));
}

#[cfg(not(target_os = "haiku"))]
#[test]
fn on_next_metadata_default_does_not_dirty_zero_handicap_testcase() {
    ensure_test_metadata_registered();
    let root = TempDirGuard::new("meta_on_next_clean");
    let mut corpus = new_postcard_corpus(root.path(), 2);
    let mut tc = make_testcase(1, 1, vec![1]);
    tc.metadata_mut::<SchedulerTestcaseMetadata>()
        .unwrap()
        .set_handicap(0);
    let id = corpus.add(tc).unwrap();
    *corpus.current_mut() = Some(id);

    let mut feedback = ();
    let mut objective = ();
    let mut state = StdState::new(
        StdRand::with_seed(42),
        corpus,
        OnDiskCorpus::<BytesInput>::with_meta_format(
            root.path().join("solutions"),
            OnDiskMetadataFormat::Postcard,
        )
        .unwrap(),
        &mut feedback,
        &mut objective,
    )
    .unwrap();

    #[cfg(unix)]
    let before_ino = file_inode(&meta_path_of(state.corpus(), id));
    libafl::schedulers::on_next_metadata_default(&mut state).unwrap();
    state.corpus().evict_all_metadata().unwrap();
    assert!(is_offloaded(state.corpus(), id));
    #[cfg(unix)]
    assert_eq!(file_inode(&meta_path_of(state.corpus(), id)), before_ino);
}

#[test]
fn failed_remove_prunes_metadata_cache_and_keeps_flush_and_evict_working() {
    ensure_test_metadata_registered();
    let root = TempDirGuard::new("meta_failed_remove_prune");
    let mut corpus = new_postcard_corpus(root.path(), 2);
    let id1 = corpus.add(make_testcase(1, 10, vec![1])).unwrap();
    let id2 = corpus.add(make_testcase(2, 20, vec![2])).unwrap();

    // Corrupt id1's lockfile so `remove(id1)` fails before evicting id1 from RAM, then delete its
    // backing input and lockfile so removal succeeds and prunes cache tracking cleanly.
    let id1_filename = corpus
        .inner()
        .get(id1)
        .unwrap()
        .borrow()
        .filename()
        .clone()
        .unwrap();
    let id1_input_path = root.path().join(&id1_filename);
    let id1_lock_path = root.path().join(format!(".{id1_filename}"));
    fs::write(&id1_lock_path, "invalid").unwrap();

    assert!(corpus.remove(id1).is_err());
    assert!(corpus.inner().get(id1).is_ok());
    corpus.flush_metadata().unwrap();

    fs::remove_file(&id1_input_path).unwrap();
    fs::remove_file(&id1_lock_path).unwrap();
    assert!(corpus.remove(id1).is_ok());
    // Cache tracking must have dropped id1 so flush_metadata and evict_all_metadata stay healthy.
    corpus.flush_metadata().unwrap();
    corpus
        .testcase_mut(id2)
        .unwrap()
        .metadata_mut::<SchedulerTestcaseMetadata>()
        .unwrap()
        .set_depth(99);
    // Hold id2 mutably borrowed while running eviction to confirm skipped entries are retained.
    {
        let _borrowed = corpus.testcase_mut(id2).unwrap();
        corpus.evict_all_metadata().unwrap();
    }
    corpus.evict_all_metadata().unwrap();
    assert!(is_offloaded(&corpus, id2));
    assert_eq!(
        corpus
            .testcase(id2)
            .unwrap()
            .metadata::<SchedulerTestcaseMetadata>()
            .unwrap()
            .depth(),
        99
    );
}

#[test]
fn remove_tolerates_missing_files_and_cleans_siblings() {
    let dir = TempDirGuard::new("remove_missing");
    let mut corpus = InMemoryOnDiskCorpus::<BytesInput>::with_meta_format(
        dir.path(),
        Some(OnDiskMetadataFormat::Json),
    )
    .unwrap();

    for (name, unlink_lock) in [("a", false), ("b", true)] {
        let tc = Testcase::with_filename(BytesInput::from(vec![1, 2]), name.into());
        let id = corpus.add(tc).unwrap();
        let meta = corpus
            .get(id)
            .unwrap()
            .borrow()
            .metadata_path()
            .clone()
            .unwrap();
        let lock = dir.path().join(format!(".{name}"));
        fs::remove_file(if unlink_lock { &lock } else { &meta }).unwrap();
        corpus.remove(id).unwrap();
        assert_eq!(corpus.count(), 0);
        assert!(!meta.exists());
        if unlink_lock {
            assert!(dir.path().join(name).exists());
        } else {
            assert!(!dir.path().join(name).exists() && !lock.exists());
        }
    }
}

#[test]
fn serialize_drops_cached_inputs_and_ondisk_and_inmemory_helpers() {
    ensure_test_metadata_registered();
    let root = TempDirGuard::new("meta_cached_input_evict");

    // 1. CachedOnDiskCorpus::serialize drops unborrowed cached inputs without losing disk reload.
    let cached_dir = root.path().join("cached");
    let mut cached = new_postcard_corpus(&cached_dir, 2);
    let large_bytes = vec![0xA5_u8; 64 * 1024];
    let mut tc = Testcase::new(BytesInput::new(large_bytes.clone()));
    tc.add_metadata(SchedulerTestcaseMetadata::new(7));
    let id = cached.add(tc).unwrap();
    let loaded = cached.cloned_input_for_id(id).unwrap();
    assert_eq!(loaded.as_ref(), large_bytes.as_slice());
    assert!(cached.testcase(id).unwrap().input().is_some());

    let encoded = postcard::to_allocvec(&cached).unwrap();
    assert!(
        encoded.len() < 4096,
        "serialized corpus should omit cached 64 KiB input, got {} bytes",
        encoded.len()
    );
    // The live corpus keeps the input.
    assert!(cached.testcase(id).unwrap().input().is_some());
    let decoded: CachedOnDiskCorpus<BytesInput> = postcard::from_bytes(&encoded).unwrap();
    assert!(decoded.testcase(id).unwrap().input().is_none());
    assert_eq!(
        decoded.cloned_input_for_id(id).unwrap().as_ref(),
        large_bytes.as_slice()
    );

    // Inputs that were edited, or moved to another corpus, only exist in memory.
    let mut in_memory = InMemoryCorpus::new();
    let moved_id = in_memory.add(cached.testcase(id).unwrap().clone()).unwrap();
    let restored: InMemoryCorpus<BytesInput> =
        postcard::from_bytes(&postcard::to_allocvec(&in_memory).unwrap()).unwrap();
    let restored = restored.testcase(moved_id).unwrap();
    assert_eq!(restored.input(), &Some(BytesInput::new(large_bytes)));
    assert!(!restored.is_metadata_offloaded());

    let edited = BytesInput::new(vec![1, 2, 3]);
    cached.testcase_mut(id).unwrap().set_input(edited.clone());
    let decoded: CachedOnDiskCorpus<BytesInput> =
        postcard::from_bytes(&postcard::to_allocvec(&cached).unwrap()).unwrap();
    assert_eq!(decoded.cloned_input_for_id(id).unwrap(), edited);

    // Once it is stored, the edited input is not part of snapshots anymore.
    cached
        .store_input_from(&cached.testcase(id).unwrap())
        .unwrap();
    let decoded: CachedOnDiskCorpus<BytesInput> =
        postcard::from_bytes(&postcard::to_allocvec(&cached).unwrap()).unwrap();
    assert!(decoded.testcase(id).unwrap().input().is_none());
    assert_eq!(decoded.cloned_input_for_id(id).unwrap(), edited);

    // Disabling a testcase drops its cached input.
    cached.disable(id).unwrap();
    assert!(cached.get_from_all(id).unwrap().borrow().input().is_none());

    // 2. InMemoryOnDiskCorpus::flush_metadata persists dirty metadata to disk.
    let mut inmem = InMemoryOnDiskCorpus::<BytesInput>::with_meta_format(
        root.path().join("inmem"),
        Some(OnDiskMetadataFormat::Json),
    )
    .unwrap();
    let inmem_id = inmem.add(make_testcase(1, 5, vec![1, 2, 3])).unwrap();
    let inmem_meta_path = inmem
        .testcase(inmem_id)
        .unwrap()
        .metadata_path()
        .clone()
        .unwrap();
    inmem
        .testcase_mut(inmem_id)
        .unwrap()
        .metadata_mut::<SchedulerTestcaseMetadata>()
        .unwrap()
        .set_depth(42);
    let before_flush = fs::read_to_string(&inmem_meta_path).unwrap();
    assert!(before_flush.contains("\"depth\":5"));
    inmem.flush_metadata().unwrap();
    let after_flush = fs::read_to_string(&inmem_meta_path).unwrap();
    assert!(after_flush.contains("\"depth\":42"));

    // 3. OnDiskCorpus::dir_path delegates to inner and survives round-trip serialization.
    let ondisk = OnDiskCorpus::<BytesInput>::with_meta_format_and_prefix(
        root.path().join("ondisk"),
        Some(OnDiskMetadataFormat::Postcard),
        Some("od_".into()),
        true,
    )
    .unwrap();
    let expected_dir = ondisk.dir_path().clone();
    let od_bytes = postcard::to_allocvec(&ondisk).unwrap();
    let od_decoded: OnDiskCorpus<BytesInput> = postcard::from_bytes(&od_bytes).unwrap();
    assert_eq!(od_decoded.dir_path(), &expected_dir);
}

fn has_input(corpus: &impl Corpus<BytesInput>, id: CorpusId) -> bool {
    let testcase = corpus.get_from_all(id).unwrap().borrow();
    testcase.input().is_some()
}

#[test]
fn only_inmemory_ondisk_corpus_keeps_enabled_inputs() {
    fn check<C: Corpus<BytesInput> + EnableDisableCorpus>(mut corpus: C, keeps_inputs: bool) {
        let testcase = |byte| Testcase::new(BytesInput::new(vec![byte]));
        let id = corpus.add(testcase(1)).unwrap();
        assert_eq!(has_input(&corpus, id), keeps_inputs);
        let disabled_id = corpus.add_disabled(testcase(2)).unwrap();
        assert!(!has_input(&corpus, disabled_id));

        // Replace with another filename, and with the same one.
        for _ in 0..2 {
            corpus.replace(id, testcase(3)).unwrap();
            assert_eq!(has_input(&corpus, id), keeps_inputs);
        }

        corpus.disable(id).unwrap();
        assert!(!has_input(&corpus, id));
        corpus.enable(id).unwrap();
        let mut enabled = corpus.get(id).unwrap().borrow_mut();
        assert_eq!(
            enabled.load_input(&corpus).unwrap(),
            &BytesInput::new(vec![3])
        );
    }

    let root = TempDirGuard::new("input_retention");
    let dir = |name| root.path().join(name);
    check(InMemoryOnDiskCorpus::no_meta(dir("all")).unwrap(), true);
    check(
        CachedOnDiskCorpus::no_meta(dir("cached"), 4).unwrap(),
        false,
    );
    check(OnDiskCorpus::no_meta(dir("none")).unwrap(), false);
}

#[test]
fn snapshots_only_contain_inputs_that_are_not_on_disk() {
    const INPUT_LEN: usize = 4096;
    let root = TempDirGuard::new("input_snapshots");
    let named = |byte, name: &str| {
        Testcase::with_filename(BytesInput::new(vec![byte; INPUT_LEN]), name.to_string())
    };
    // Returns the snapshot's size, and whether it contains the input of `id`.
    let restart = |corpus: &InMemoryOnDiskCorpus<BytesInput>, id, byte| {
        let snapshot = postcard::to_allocvec(corpus).unwrap();
        let restored: InMemoryOnDiskCorpus<BytesInput> = postcard::from_bytes(&snapshot).unwrap();
        let in_snapshot = has_input(&restored, id);
        let mut testcase = restored.get_from_all(id).unwrap().borrow_mut();
        let input = testcase.load_input(&restored).unwrap();
        assert_eq!(input, &BytesInput::new(vec![byte; INPUT_LEN]));
        (snapshot.len(), in_snapshot)
    };

    let mut corpus = InMemoryOnDiskCorpus::no_meta(root.path().join("locking")).unwrap();
    let id = corpus.add(named(1, "same")).unwrap();
    let borrowed = corpus.get(id).unwrap().borrow();
    let (snapshot_len, in_snapshot) = restart(&corpus, id, 1);
    assert!(snapshot_len < INPUT_LEN && !in_snapshot);
    drop(borrowed);
    assert!(has_input(&corpus, id));

    // The file is shared by testcases with the same name, but only if they have the same input.
    let same_id = corpus.add(named(1, "same")).unwrap();
    assert!(!restart(&corpus, same_id, 1).1);
    let other_id = corpus.add_disabled(named(2, "same")).unwrap();
    assert!(restart(&corpus, other_id, 2).1);
    corpus.replace(same_id, named(3, "new")).unwrap();
    assert!(!restart(&corpus, same_id, 3).1);

    // Without locking, a failed write is only logged.
    let dir = root.path().join("no_locking");
    fs::create_dir_all(dir.join("blocked")).unwrap();
    let mut corpus =
        InMemoryOnDiskCorpus::with_meta_format_and_prefix(dir, None, None, false).unwrap();
    let id = corpus.add_disabled(named(4, "blocked")).unwrap();
    assert!(restart(&corpus, id, 4).1);
}

#[test]
fn hash_collision_keeps_distinct_input_in_memory() {
    use core::hash::{Hash, Hasher};

    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct CollidingInput(Vec<u8>);

    impl Hash for CollidingInput {
        fn hash<H: Hasher>(&self, state: &mut H) {
            0u64.hash(state);
        }
    }

    impl Input for CollidingInput {}

    let dir = TempDirGuard::new("hash_collision");
    let first = CollidingInput(vec![1, 2, 3]);
    let second = CollidingInput(vec![4, 5, 6]);
    assert_eq!(first.generate_name(None), second.generate_name(None));

    let mut corpus = InMemoryOnDiskCorpus::no_meta(dir.path()).unwrap();
    let first_id = corpus.add(Testcase::new(first.clone())).unwrap();
    let second_id = corpus.add(Testcase::new(second.clone())).unwrap();
    assert_eq!(
        corpus.get(first_id).unwrap().borrow().input().as_ref(),
        Some(&first)
    );
    assert_eq!(
        corpus.get(second_id).unwrap().borrow().input().as_ref(),
        Some(&second)
    );

    // Disabling evicts on-disk inputs, so keeping `second` in memory proves it stayed resident
    // instead of reusing `first`'s colliding filename on disk.
    corpus.disable(second_id).unwrap();
    assert_eq!(
        corpus
            .get_from_all(second_id)
            .unwrap()
            .borrow()
            .input()
            .as_ref(),
        Some(&second)
    );

    let snapshot = postcard::to_allocvec(&corpus).unwrap();
    let restored: InMemoryOnDiskCorpus<CollidingInput> = postcard::from_bytes(&snapshot).unwrap();
    assert!(restored.get(first_id).unwrap().borrow().input().is_none());
    assert_eq!(
        restored
            .get_from_all(second_id)
            .unwrap()
            .borrow()
            .input()
            .as_ref(),
        Some(&second)
    );
    assert_eq!(
        restored
            .get_from_all(second_id)
            .unwrap()
            .borrow_mut()
            .load_input(&restored)
            .unwrap(),
        &second
    );

    let dup_id = corpus.add(Testcase::new(first.clone())).unwrap();
    corpus.disable(dup_id).unwrap();
    {
        let mut tc = corpus.get_from_all(dup_id).unwrap().borrow_mut();
        assert!(tc.input().is_none());
        assert_eq!(tc.load_input(&corpus).unwrap(), &first);
    }
}
