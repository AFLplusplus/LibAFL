# Migration Notes For LibAFL Versions

## Unreleased

### libafl (events & launcher)

- `Launcher` is now a transport-agnostic process supervisor (`cores`, `overcommit`, `launch_delay`, `stdout_file`, `stderr_file`, and `spawn_mode: SpawnMode`) with no `ll_mp`, monitor, or shared-memory parameters. Call `Launcher::builder()...build().launch(mgr, run_client)` with any `LaunchableEventManager` (`LlmpEventManager::builder()`, `CentralizedEventManager::builder()`, `tcp::TcpEventManager::builder()`, `SimpleEventManager`, `NopEventManager`, or a custom implementation), optionally wrapped in `RestartingMgr` via `.restarting()` (or `.restarting_with(shmem_provider)` for a custom shared-memory provider).
- `CentralizedLauncher` is replaced by `CentralizedEventManager::builder().inner(llmp)`, passed to the same `Launcher::launch`. `DEFAULT_BROKER_PORT`, `DEFAULT_BROKER_UNLINK_TTL`, `DEFAULT_BROKER_MIN_RETAINED_PAGES`, and `DEFAULT_BROKER_PAGE_RETENTION` now live in `events::llmp` (still re-exported from `events`), and `DEFAULT_CENTRALIZED_BROKER_PORT` and `StdCentralizedInnerMgr` live in `events::centralized`.
- `setup_restarting_mgr_std`, `setup_restarting_mgr_std_adaptive`, `setup_restarting_mgr_llmp`, `setup_restarting_mgr_tcp`, `setup_restarting_mgr_tcp_internal`, `setup_generic_restarting_mgr`, and `SimpleRestartingEventManager::launch` are replaced by `RestartingMgr<B, SP>` (built via `RestartingMgr::builder()`, `.restarting()` — which defaults to `StdShMemProvider` and returns `Result<RestartingMgr<Self, StdShMemProvider>, Error>` on `SimpleEventManager`, `TcpEventManagerBuilder`, and `NopEventManager`, and returns `RestartingMgr<Self, SP>` directly reusing `shmem_provider` on `LlmpEventManagerBuilder` — or `.restarting_with(shmem_provider)` for custom providers) and its `launch()` method; the previous `RestartingMgr<SP>::new`, `fork`, and `launch(&mut self, do_in_child)` methods are removed. Brokers now run directly outside the restart loop instead of allocating a `StateRestorer` or forking an extra wrapper process.
- `Restorable` no longer takes `<S, SP>` and only produces the transport's reconnection handle (`restart_state`, `initial_oom_restart_state`, `oom_restart_state`, and `oom_restart_state_on_receive`). `RestartingEventManager` now takes `ShouldSaveState` in `new`, has tightened trait bounds (`EventRestarter` requires `S: HasCurrentStageId + Serialize`), and calls `state.on_restart()?` itself before saving state, removing `save_state` from `LlmpEventManager` and `TcpEventManager` (and their builders). `LlmpEventManager::new` removes its 4th `save_state` parameter. `CentralizedEventManagerBuilder` adds `.shmem_provider(...)`, and `LlmpEventManagerBuilder::build_*`, `TcpEventManagerBuilder::build_*`, and `CentralizedEventManagerBuilder::build_*` now read builder-configured fields (`shmem_provider`, `broker_port` / `centralized_broker_port`, and `configuration`) directly instead of taking duplicate parameters. `TcpEventManagerBuilder::build_existing_from_env` is renamed to `build_existing_client_from_env`, `CentralizedEventManagerBuilder::existing_client_from_description` is renamed to `build_existing_client_from_description`, and the redundant `LlmpEventManager::with_client`, `TcpEventManager::on_restore`, and `LlmpRestartingEventManager::detach_from_broker` methods are removed (use `LlmpEventManager::new` / `LlmpEventManager::builder().build_from_client`, `RestartableEventManager::build_restarting_client`, and `LlmpClient::send_exiting`). `LlmpEventManagerBuilder` adds defaulted `MT = NopMonitor` and `SP = ()` type parameters (`LlmpEventManagerBuilder<EMH = (), MT = NopMonitor, SP = ()>`), and `CentralizedEventManagerBuilder` adds `<B = (), SP = ()>`. `TcpEventManagerBuilder` drops its unused `I, S` type parameters, adds `MT = NopMonitor`, and `TcpEventManager::builder()` moves to the monitor-independent impl. `events::tcp::{ENV_FUZZER_BROKER_CLIENT_INITIAL, _ENV_FUZZER_BROKER_CLIENT_INITIAL, ENV_FUZZER_SENDER, _ENV_FUZZER_SENDER}` and `events::restarting::_ENV_FUZZER_SENDER` are removed (use `events::restarting::ENV_FUZZER_SENDER`). `ManagerKind` and `TcpManagerKind` are removed (use `spawn_broker` on the builder instead), `ClientDescription::from_safe_string` is replaced by `try_from_safe_string`, and `SimpleEventManager`'s restart state is now the `SimpleRestartState` struct.
- Enabling the `multi_machine` feature no longer starts the multi-machine hooks by itself. Set `CentralizedEventManagerBuilder::multi_machine_node_descriptor` on every node. Root nodes previously relied on the default and now need `NodeDescriptor::builder().parent_addr(None).build()`.
- To use a custom inner manager with `CentralizedEventManager`, implement `CentralizedInnerBackend` instead of calling `launch_centralized_custom`.

### libafl

- `CachedOnDiskCorpus::with_metadata_cache_max_len` enables opt-in, dirty-tracked second-chance (CLOCK) offloading of `Testcase` metadata maps to their `.<name>.metadata` files (reloaded transparently on `Corpus::get` / `get_from_all` and before `remove` / `replace`), alongside `metadata_cache_max_len()`, `flush_metadata()`, and `evict_all_metadata()`. Enabling it is rejected when `meta_format` is `None`, when `locking` is `false`, or when the corpus is non-empty.
- Snapshots of `CachedOnDiskCorpus` and `OnDiskCorpus` leave out inputs and, with metadata offloading, metadata maps that did not change since they were written to or loaded from disk. Edited ones are included.
- `InMemoryOnDiskCorpus` keeps the inputs of all enabled testcases in memory once they are added, instead of only after their first use, so it needs more memory if many are never used. Disabled testcases are dropped from memory, and snapshots leave out inputs that are on disk. Use `CachedOnDiskCorpus` or `OnDiskCorpus` where memory matters, for example for solutions.
- `InMemoryOnDiskCorpus` adds `flush_metadata()` for symmetry with `CachedOnDiskCorpus` and `OnDiskCorpus`.
- `OnDiskCorpus` adds the same opt-in `with_metadata_cache_max_len`, `metadata_cache_max_len()`, `flush_metadata()`, and `evict_all_metadata()`. Its duplicate `dir_path` field is removed (delegating to `inner`), and `with_meta_format_and_prefix` now accepts `P: AsRef<Path>`. Because offloaded metadata is deserialized on reload, all stored metadata types must be registered with `SerdeAny` (when `serdeany_autoreg` is disabled) and must round-trip through the chosen `OnDiskMetadataFormat` (prefer `Postcard` over `Json`/`JsonPretty` for active corpora or non-finite floats / non-string map keys). `OnDiskMetadataFormat` now derives `Copy, PartialEq, Eq`.
- `Testcase` adds `is_metadata_offloaded()` under `std` and panics (in both debug and release builds) if `metadata_map`, `metadata_map_mut`, `remove_metadata`, `metadata_path_mut`, or any defaulted `HasMetadata` method delegating to `metadata_map` / `metadata_map_mut` (`add_metadata`, `has_metadata`, `metadata_or_insert_with`) is called while metadata is offloaded, and returns an error from `metadata`, `metadata_mut`, and `try_add_metadata`; `metadata_path_mut` also marks metadata dirty. Borrow the `&RefCell<Testcase<I>>` returned by `Corpus::get` / `get_from_all` before calling `get` or `get_from_all` again.
- `Testcase` no longer implements `Drop` under `std`, so dropping a `Testcase` no longer attempts to unlink legacy `.<name>.lafl_lock` files.
- `StdState::load_initial_inputs_multicore` now collects and sorts input paths in a single pass for deterministic partitioning across cores, and distributes remainder files across the first `corpus_size % num_cores` cores instead of skipping them.
- `DumpToDiskMetadata` changed its serialized field layout to track per-corpus dump cursors and previously disabled entries.
- `Testcase` (under `std`), `CachedOnDiskCorpus`, and `OnDiskCorpus` changed their serialized field layout, so serialized snapshots from older versions are incompatible.
- `InMemoryOnDiskCorpus` and `OnDiskCorpus` now resolve `dir_path` via `std::path::absolute` (so stored paths survive `chdir` across restarts and re-forks; an empty path now returns an error). `InMemoryOnDiskCorpus::disable` and `enable` now only flush dirty metadata instead of calling `save_testcase` (so they no longer rewrite inputs, bump lock counters, or re-persist `exec_time`/`executions` for clean entries). With `locking = true`, `save_testcase` holds the lock across metadata and input writes, retries if the lockfile was concurrently unlinked on Unix, and picks the first unused `.<name>_<slot>.metadata` slot; `remove_testcase` truncates the decremented counter and deletes the removed entry's `.metadata` file even when the refcount remains above 1.
- `setup_panic_hook`, `setup_child_panic_hook`, and `GenericInProcessForkExecutorInner::enter_target` are now `unsafe`.
- `ProxyObserversTuple` takes the generics `<A, B, DOT, OTA, OTB>`.
- `SyncFromDiskStage` now resumes with the files left in its queue after a crash or restart, and only scans for new files once the queue is empty. `SyncFromDiskMetadata::left_to_sync` is processed from the back.
  - Scanned files are still processed FIFO (reversed on scan and popped from the back), while a manually populated `left_to_sync` is popped from the back (LIFO).

### libafl_bolts & libafl (SIMD)

- The workspace `wide` dependency now sets `default-features = false` so `libafl_bolts` builds with `--no-default-features --features wide` on bare-metal `no_std` targets without pulling in `std`.
- `VectorType` now requires `Sized`, requires `VectorType::N` to be in `1..=64` (checked via compile-time `const` assertions in its default methods and in `simplify_map_simd`, `covmap_is_interesting_simd`, `covmap_is_interesting_simd_into`, and `covmap_update_history_simd`), gates `VectorType::novelties` on `#[cfg(feature = "alloc")]`, gives it a default `max`-semantics implementation, marks it `#[deprecated]` in favor of `push_novelties_from_reduced`, and adds defaulted `splat`, `simd_and`, `to_bitmask(self) -> u64`, `all(self) -> bool`, and (under `alloc`) `push_novelties_from_reduced` methods. `simplify_map_simd` now also slices `to_slice()` to `..V::N` for padded `VectorType` implementations.
- `SimdReducer` adds a defaulted `const IDENTITY_INITIAL: Option<u8> = None` (`Some(0)` for `SimdMaxReducer`/`SimdOrReducer`, `Some(0xFF)` for `SimdMinReducer`/`SimdAndReducer`). `covmap_is_interesting_simd_into` takes `initial: u8` and masks lanes equal to `initial` whenever `R::IDENTITY_INITIAL != Some(initial)`. Legacy `covmap_is_interesting_simd` is now `#[deprecated]` in favor of `covmap_is_interesting_simd_into`; it keeps its `unsafe` signature and unmasked semantics, now checks `hist.len() >= map.len()` upfront (panicking if violated), returns reducer-aware novelties instead of hardcoding `max`, and fixes the swapped scalar-tail `(history, item)` argument order.
- Under `feature = "simd"`, `AflMapFeedback`, `MaxMapFeedback`, and `MinMapFeedback` now select `u8x32` when `any(target_feature = "avx2", all(target_arch = "aarch64", target_feature = "neon"))` and `u8x16` otherwise (instead of `u8x16` only for `MaxMapFeedback` on `x86_64` and `u8x32` elsewhere). On targets without a `wide` hardware SIMD backend (`avx2`, `sse2`, `simd128`, or little-endian `aarch64` `neon`), `std_classify_counts`, `std_simplify_map`, `covmap_is_interesting_simd`, `covmap_is_interesting_simd_into`, and `covmap_update_history_simd` fall back to scalar loops. `libafl_bolts::simd::COUNT_CLASS_LOOKUP`, `libafl_bolts::simd::std_classify_counts`, and `libafl_bolts::simd::count_non_initial` are now exported unconditionally and shared with `libafl`; `HitcountsMapObserver` delegates directly to `std_classify_counts` (dropping the 128 KiB `COUNT_CLASS_LOOKUP_16` table in favor of SIMD classification with a zero-block-skipping `COUNT_CLASS_LOOKUP` scalar fallback).
- `SimdMapFeedback` now resizes `history_map` with `observer.initial()`, masks `initial` lanes, slices `&map[..usable_count]` with `assert!` checks on `usable_count <= len` and `slice.len() >= usable_count`, updates `history_map` via `covmap_update_history_simd` in `append_metadata`, and uses the default SIMD-backed `is_interesting_introspection` under `feature = "introspection"`.
- `MapObserver` adds defaulted `as_slice_if_contiguous(&self) -> Option<&[Self::Entry]>` and `copy_into_vec(&self, out: &mut Vec<Self::Entry>)` methods; both must yield the exact same elements and length as `to_vec()`.
- On `std` `x86`/`x86_64` builds compiled without `target_feature = "avx2"`, `covmap_is_interesting_simd_into`, `covmap_update_history_simd` (for built-in reducers), and `std_simplify_map` now dispatch to AVX2 at runtime, and `std_classify_counts` dispatches to AVX2 or SSSE3 at runtime.
- `MapObserver` adds a defaulted `visit_slices_mut(&mut self, f: &mut dyn FnMut(&mut [Self::Entry])) -> bool` method (returning `false` by default) to visit backing mutable slices in logical index order.
- `MultiMapObserver` replaces its `meminterval::IntervalTree` (and stored `len`/`iter_idx`) with prefix-end offsets, changing its serialized layout, and `libafl` drops its `meminterval` dependency.

### shmem_providers

- `ShMem` adds `map_size(&self) -> usize`, `as_raw_ptr(&self) -> *const u8`, `as_raw_mut_ptr(&mut self) -> *mut u8`, and `is_sole_mapping(&self) -> bool` (with backwards-compatible defaults; implementors returning `true` must satisfy the documented synchronization contract), and `as_ptr_of`, `as_mut_ptr_of`, `description`, `write_to_env`, and `ShMemProvider::clone_ref` now use them instead of dereferencing the mapping into a slice. `SHMEM_ALIGN`, `ShMemId::LEN`, `ShMemId::try_from_str`, `ShMemDescription::{from_env, write_to_env, remove_from_env}`, and `unix_shmem::MAX_MMAP_NAME_BYTES` are now exported, `NopShMem` is aligned to `SHMEM_ALIGN` on 32-bit targets such as `i686`, and `RcShMem::drop` drops its wrapped `ShMem` after calling `release_shmem`.
- `ShMem` adds `take_ownership`, `release_ownership`, and `unlink_backing`, which do nothing by default.
- `unix_shmem_server::ServedShMemRequest::ExistingMap` and `Deregister` now take a monotonic `NonZeroU64` map ID (instead of `ShMemDescription` and `i32`), requests and replies share one length-prefixed `postcard` framing codec, and `ServedShMem::id` returns that ID as canonical lowercase hex without the `:<client_fd>` suffix so all handles to the same segment share an ID, non-canonical aliases are rejected, and released IDs are never reused.
- fd-backed `shmem_from_id_and_size` (`MmapShMem` with `use_fd_as_id = true`, `MemfdShMem`, and `AshmemShMem`) now duplicates the caller's file descriptor with `F_DUPFD_CLOEXEC` so every handle owns an independent descriptor and dropping a clone cannot close the caller's fd.
- `MmapShMem::drop` now closes its owned file descriptor and unlinks fd-addressed (`use_fd_as_id = true`) segments in the creating process. Bare filename-addressed `MmapShMem` handles remain linked across `Drop` so restarting peers can reopen them, and are unlinked by `MmapShMemProvider::release_shmem` (including via `RcShMem::drop`) in the creating process. Generated `MmapShMemProvider` names now use the shorter `la_<pid_hex>_<rand_hex>` prefix (previously `libafl_<pid>_<rand>`) to preserve entropy within the `ShMemId::LEN` limit, and retry on `EEXIST`.
- `ShMemService::start` now returns `ShMemService::Started` with a shared handle when this process already runs the service (previously `Failed`), and the service stops once the last handle is dropped instead of when its first provider is.
- `CommonUnixShMem` now records its creating PID so forked children do not issue `IPC_RMID` on the parent's segment when dropped, and logs `shmctl`/`shmdt` errors.
- `AshmemShMem::drop` now calls `munmap` and only calls `ASHMEM_UNPIN` (with `len = 0`, covering through the page-aligned end of the region) from the creating process.

### fast_rands, serde_anymap & schedulers

- `LoadedDiceSampler::new` now validates `probs` at runtime in both debug and release builds, returning `Err(IllegalArgumentError)` when `probs` is empty, contains negative or non-finite entries, or has `(sum - 1.0).abs() >= 1e-3` (note that `|sum - 1.0| < 1e-3` is looser for `n > 1` than the prior debug-only `0.999 < last_p * n < 1.001` assertion, which corresponded to `|sum - 1.0| < 1e-3 / n`), and normalizes accepted probabilities by their sum (so zero-probability entries are not promoted when `sum < 1.0`). `IllegalArgumentError`'s `Debug` output now describes all invalid-input cases, and `LoadedDiceSampler::sample` now uses `coin >= prob_of_val` so a `0.0` draw never selects a `0.0`-probability entry.
- `LoadedDiceSampler::sample` now takes `&self` instead of `&mut self` (only affects function-pointer coercion).
- `SerdeAnyMap::try_insert` and `SerdeAnyMap::try_insert_boxed` (including via `HasMetadata::try_add_metadata`) now panic when inserting an unregistered type into a vacant slot, matching `insert_boxed` and `NamedSerdeAnyMap::try_insert`.
- `TopRatedsMetadata::map` is now private and `TopRatedsMetadata` includes private dirty-tracking state (breaking struct literals and exhaustive destructuring; the serialized wire format is unchanged and deserialization resets the metadata to dirty). Use `TopRatedsMetadata::new()`, `map()`, and `map_mut()` (which marks the metadata dirty). Call `TopRatedsMetadata::mark_dirty()` before `MinimizerScheduler::cull()` after equal-count external corpus swaps performed without `RemovableScheduler::on_remove` / `on_replace`, or after removing `IsFavoredMetadata` externally.
- `WeightedScheduler::create_alias_table` now returns `Err(Error::illegal_state(...))` for negative or non-finite testcase weights and for non-finite (overflowing) weight sums without modifying the existing alias table. When all weights are `0.0`, it preserves the uniform-sampling fallback, filling `alias_probability` with `1.0` and `alias_table` with each entry's own `CorpusId` (as it now also does for leftover entries so a custom `Rand::next_float()` returning `1.0` cannot panic in `next()`).

### ll_mp

- `LlmpSender::new` now takes `PageRetention` instead of `keep_pages_forever: bool`, and `LlmpBroker::with_keep_pages` / `with_keep_pages_attach_to_tcp` (and the matching `LlmpBrokerInner` constructors) are replaced by `with_page_retention` / `with_page_retention_attach_to_tcp`. With `std` enabled (which requires 32-bit atomics), `PageRetention::UnlinkAfter(UnlinkPolicy)` enables opt-in 1-to-many page unlinking via a small permanent anchor page (sized to its header so the OS backs it with one host page); use `LlmpSender::initial_shmem_description` / `LlmpBrokerInner::initial_shmem_description` to obtain the entry-point map, `LlmpSender::prune_expired_pages` / `LlmpBrokerInner::prune_expired_pages` to evict outside `broker_once`, and `LlmpReceiver::skipped_pages` / `LlmpClient::skipped_pages` to observe skipped pages.
- `LlmpPage::magic` is now `AtomicPageU64` (published with `Release` after header initialization), and `LlmpPage` adds `channel_id: AtomicPageU64` and `page_seq: AtomicPageU64` for ABA-safe page verification. Along with the new `page_seq` field in EOP payloads and the optional anchor field in `LlmpDescription` (under `std`), the shared-memory layout and serialized `LlmpDescription` format changed, so all processes sharing an LLMP channel must use the same version.
- `LlmpSender::describe` and `LlmpSender::to_env` return an error (and `LlmpSender::reset` panics) for `PageRetention::UnlinkAfter` senders, and `LlmpSender::safe_to_unmap` returns `true` for them because anchored receivers do not mutate `receivers_joined_count`. `LlmpSender::on_existing_shmem` and `LlmpReceiver::on_existing_shmem` now return `Err` (and release the passed `ShMem`) on truncated, misaligned, or uninitialized/corrupt maps instead of panicking. `LlmpSender`, `LlmpReceiver`, and `LlmpBrokerInner` also release owned shared-memory handles (unless handed off via `to_env`/`describe`), and `LlmpBrokerInner::drop` stops background TCP listener and B2B proxy threads (in the creating process only).
- TCP-listening brokers (`LlmpBroker::with_page_retention_attach_to_tcp`, `LlmpBrokerInner::with_page_retention_attach_to_tcp`, `LlmpBrokerInner::launch_listener`, and `LlmpConnection::on_port_with_page_retention`) now reject `PageRetention::PruneWhenDrained` via `PageRetention::validate_for_tcp_broker`, because a TCP listener advertises a single initial entry-point map to late-joining and restarting clients. `LlmpSender::create_attach_to_tcp` and `LlmpClient::into_sender` support sender-only connections that never map or pin the broker's broadcast page.
- `LlmpEventManagerBuilder::page_retention` and `CentralizedEventManagerBuilder::centralized_page_retention` configure broker page retention and are validated before spawning children. Both now default to `DEFAULT_BROKER_PAGE_RETENTION` (`PageRetention::UnlinkAfter` with a 10-minute TTL, `min_retained_pages = 1`, and no hard page cap) instead of `PageRetention::KeepForever`; pass `PageRetention::KeepForever` explicitly to retain full broadcast history indefinitely. Secondary `CentralizedEventManager` instances now hold a sender-only `LlmpSender` instead of a full `LlmpClient`, so `CentralizedEventManager::describe` returns an error on secondary nodes and `to_env` / `build_existing_client_from_env` store and restore only the sender on secondary nodes.
- `LlmpMsg::as_slice_unsafe` and `LlmpMsg::as_slice_mut_unsafe` are replaced by raw-pointer methods `LlmpMsg::as_slice_raw` and `LlmpMsg::as_slice_mut_raw` to preserve payload provenance beyond the header.
- `LlmpMsg::try_as_slice` and `LlmpMsg::try_as_slice_mut` are now `unsafe` and tie the returned slice lifetime to the `LlmpSharedMap` argument.
- `LlmpSharedMap` no longer implements `Clone`, and `LlmpShutdownSignalHandler` is now a unit struct.
- `LlmpReceiver` now implements `Drop` to release its page join slot; `LlmpReceiver::describe` and `LlmpReceiver::to_env` transfer that slot on the current page to the restored receiver (so the original receiver skips leaving that page on drop or EOP). `LlmpReceiver::on_existing_shmem` registers a fresh join slot, while `on_existing_from_env`, `on_existing_from_description`, and `LlmpClient::on_existing_shmem` inherit one.
- `LlmpSender::mark_safe_to_unmap` now increments both the joined and left receiver counts so the page can be pruned; `LlmpSender::reserve`, `LlmpSender::send_buf`, `LlmpSender::send_buf_with_flags`, and `LlmpSender::{send_serialized, send_serialized_with_flags}` return an error for payloads above the maximum allocatable payload size.
- The legacy two-step send APIs `LlmpSender::{alloc_next, cancel_send, shrink_alloced}` and `LlmpClient::{alloc_next, send}` have been removed in favor of the `#[must_use]` RAII zero-copy `SendGrant` (`LlmpSender::{reserve, try_reserve_spare}` and `LlmpClient::{reserve, try_reserve_spare}`, which dereferences to the reserved `[u8]` payload, can be shortened with `SendGrant::truncate`, is published with `SendGrant::commit` or `SendGrant::commit_with_flags`, and is discarded on drop), and (under `alloc`) `LlmpSender::{send_serialized, send_serialized_with_flags}` / `LlmpClient::{send_serialized, send_serialized_with_flags}`. Passing a reserved internal `Tag` to a send or commit method now returns `Err(Error::IllegalArgument(..))` instead of `Err(Error::Unknown(..))`.
- `LlmpPage` is now cache-line isolated across 3 cache lines (768 bytes on `s390x`, 384 bytes on `x86_64`/`aarch64`/`powerpc64`, and 192 bytes elsewhere), increasing the minimum valid shared-memory page size. Its public fields were reordered and private fields (padding plus an internal recyclability flag) were added, breaking external struct-literal construction and exhaustive destructuring. The page initialization magic was bumped to `0x2B2B_1A1A_1A1A_1AF2` so mismatched binaries fail attach instead of misinterpreting header offsets.
- `LlmpConnection::describe` now returns `Err(Error::unsupported(...))` instead of panicking on `LlmpConnection::IsBroker`.
- `LlmpConnection::send_buf_with_flags` now takes `(tag, flags, buf)`, matching `LlmpSender`, `LlmpClient`, and `LlmpBrokerInner` (previously `(tag, buf, flags)`).
- `LlmpReceiver::on_existing_shmem` (and `on_existing_from_description` / `on_existing_from_env`) now eagerly validates `buf_len_padded` (bounds and alignment) and rejects `message_id > current_msg_id` for `last_msg_recvd_offset`.
- `LlmpSender::on_existing_shmem` now derives its standard page size by clamping the existing map size between the minimum and default initial map sizes and rounding up to the next power of two. `PageRetention::PruneWhenDrained` sizes rollovers from the pending allocation instead of latching the largest allocation, and recycles drained standard-size pages plus oversized pages of up to 16 MiB through a bounded best-fit reuse pool (at most 4 pages and 16 MiB, or one standard-size page if larger), releasing larger or undersized pages, and `LlmpSender::on_existing_from_env` preserves the page's `sender_id` when `_CLIENT_ID` is `_NULL`.
- `Brokers::loop_with_timeouts` now exits cleanly once `num_clients_seen - nb_listeners >= exit_cleanly_after` (previously `>`).
- The unused optional `miniz_oxide` dependency was removed and `serial_test` was moved to `dev-dependencies`, removing the implicit `ll_mp/miniz_oxide` and `ll_mp/serial_test` Cargo features (the `gzip` and `llmp_compression` feature flags remain as compatibility aliases for `alloc`). `exceptional` is now an optional OS-scoped dependency enabled via `dep:exceptional` (so no implicit `ll_mp/exceptional` feature is introduced), and `LlmpShutdownSignalHandler` remains available on `no_std` Unix.
- `send_tcp_msg` (now accepting `T: Serialize + ?Sized`) rejects encoded frames larger than the newly exported `LLMP_TCP_MAX_MSG_LEN` (128 MiB) without allocating past the limit (matching `recv_tcp_msg`), TCP handshake frames (`TcpRequest` / `TcpResponse`) are capped at 64 KiB on both send and receive, `LlmpBrokerInner::connect_b2b` applies a 10-second handshake read/write timeout and uses full-duplex TX/RX proxy threads, `LlmpBrokerInner::launch_listener` returns `Err` if the listener thread fails to initialize, and `TcpRequest`, `TcpRemoteNewMessage`, and `TcpResponse` additionally implement `TryFrom<&[u8]>` under `std`. Messages received over B2B links now set `LlmpMsg.broker` to a locally unique non-zero `BrokerId` (instead of `BrokerId(0)`, ignoring the peer-supplied `TcpResponse::RemoteBrokerAccepted` ID on outbound links; inbound `RemoteBrokerAccepted` carries that locally assigned non-zero ID). B2B receivers now reject internal/reserved control tags and disconnect, and incoming new-client shared-memory maps are validated instead of panicking (ignored with a warning under `std`, returning `Err` under `no_std`).
- `LlmpHook` and `LlmpHookTuple` no longer take `<SHM, SP>`, and the payload is now a `&[u8]`. In `on_new_message` (and `LlmpHookTuple::on_new_message_all`), replace the `broker_inner` argument with `ctx: &mut LlmpHookContext<'_>`, and remove `new_msgs`.
  - Replace `new_msgs.push((tag, flags, msg))` with `ctx.emit(tag, flags, msg)`.
  - Instead of changing `msg` in place, call `ctx.emit_as_sender(tag, flags, new_msg)` and return `Handled`.
  - `ctx` also offers `sender`, `broker`, `register_client`, and `set_exit_cleanly_after`.
- `LlmpHook` tuples accept `Box<dyn LlmpHook>`, and `LlmpMsgHookResult` implements `PartialEq` and `Eq`.
- `LlmpBroker::broker_once` now caps each client at 256 messages per turn for fairness instead of draining unboundedly, and batches `Ordering::Release` publication across all forwards within a pass (flushing on page rollover, return, error, and unwind). Hooks that rewrite a message tag to a reserved internal framing tag (unset, end-of-page, uninitialized, or new-client) are rejected with `Err(Error::IllegalArgument(..))` before forwarding, and reserved tags emitted via `ctx.emit` / `ctx.emit_as_sender` return `Err`. On incoming pages, only an uninitialized tag reaches forwarding and returns `Err` (an unset tag panics in the receiver, an end-of-page tag transitions pages, and a new-client tag is handled as a control message: logged and ignored for non-listeners or invalid payloads under `std`, and returning `Err` on malformed, duplicate, or invalid maps under `no_std`). `LlmpBroker::loop_forever`, `LlmpBroker::loop_with_timeouts`, and `Brokers::loop_with_timeouts` now skip `sleep_time` on iterations where `broker_once` did work.

### LibAFL Frida

- `IfElseRuntime` evaluates its condition during initialization and keeps the selected branch for runtime lookup, execution hooks, and deinitialization.
- `libafl_frida::allocator::Allocator::release` now returns `#[must_use] Option<ReleaseError>` instead of `()`.
- Use `FridaRuntimeTuple::match_runtime_mut` to search initialized conditional branches. Custom runtime containers can override `find_runtime_mut` and `match_runtime_mut`; existing implementations retain their flat lookup through the default methods.

### libafl (executors)

- `InProcessExecutorBuilder` and `StatefulInProcessExecutorBuilder` are now `pub type` aliases for `GenericInProcessExecutorBuilder<E, F, H, (), OT, St>` and `StatefulGenericInProcessExecutorBuilder<E, ES, F, H, (), OT, St>`. Existing builder calls remain compatible; downstream code that implements the same local trait for both the non-generic and generic builder (now a coherence conflict) or relies on distinct `TypeId` or `Debug` type names must update accordingly.

### libafl (cmplog & redqueen)

- `CmplogBytes` adds `pub const MAX_LEN: usize = 32` (also used by `libafl_targets::cmps::CMPLOG_RTN_LEN`) and `CmplogBytes::from_slice`. `CmplogBytes::from_buf_and_len` now panics in both debug and release builds when `len > 32` (previously `debug_assert!`) and zeroes trailing bytes in `buf[len..]`. `CmplogBytes`'s `Deserialize` implementation preserves the `{ buf, len }` wire format, rejects `len > 32` with a deserialization error, and zeroes trailing bytes. `CmplogBytes` equality therefore ignores trailing bytes beyond `len` while keeping derived `PartialEq`.
- `CmpMap` adds `next_usable_idx(&self, range: core::ops::Range<usize>) -> Option<usize>` (with a default implementation), returning `None` when `range.is_empty()` and panicking when `!range.is_empty()` and `range.end > self.len()`.
- `I2SRandReplace` and `I2SRandReplaceBinonly` now pick the longer match between `v0` and `v1` on shared-prefix `CmpValues::Bytes` comparisons, skip no-op replacements, and randomly choose between splicing (bounded by `HasMaxSize`) and in-place overwrite (NUL-padding shrinks, overwriting in-place when growing fits) on unequal-length full operand matches (stripping unmatched trailing C-string NULs).
- `AflppRedQueen::multi_mutate` now accumulates match flags per comparison across all input offsets (matching AFL++) when suppressing autotokens, instead of per offset. For `CmpValues::Bytes`, matches emitting fewer than 2 bytes (1-byte prefix matches, or empty or 1-byte replacements) still emit any applicable 1-byte mutation but do not suppress autotokens, no-op prefix clones are skipped, full unequal-length operand matches also emit a resized candidate (bounded by `HasMaxSize`), autotokens respect the trimmed length instead of retaining trailing NULs or padding bytes, and candidate emission stops at the remaining `max_count` budget. Across `U32`, `U64`, and `CmpValues::Bytes`, matches whose emitted candidates are truncated by `max_count` do not suppress autotokens. It also resets the taint-range cursor per comparison and treats `Range::end` as exclusive (no longer returning a zero taint length at `t.end`).
- `Tokens::add_token` takes `token: &[u8]` (was `&Vec<u8>`; `&Vec<u8>` arguments still coerce) and rejects empty tokens (returns `false`), so `Tokens` never contains empty or duplicate tokens. `Tokens::add_tokens` and `impl From<IntoIterator> for Tokens` accept any `V: AsRef<[u8]>` (was `AsRef<Vec<u8>>`), and `Tokens += &[T]` / `Tokens + &[T]` accept any `T: AsRef<[u8]>`.
- `Tokens` rebuilds its index from the ordered list, ignoring empty and duplicate entries. Non-human-readable formats (such as Postcard, bincode, CBOR, and MessagePack) keep the previous two-field `Tokens` struct layout without allocating the discarded `tokens_set` on load; JSON writes only `tokens_vec` and still reads older snapshots containing `tokens_set`.
- `libafl_targets::cmps::observers::add_to_aflpp_cmp_metadata` now stores 128-bit comparisons, and omits 8-bit, wider than 128-bit, and loop counter comparisons.
- `CmpValues` adds the variant `U128((u128, u128, bool))`, so exhaustive matches need another arm.
- `CmpValuesMetadata` no longer exposes `list` or dereferences to it. Use `len()`, `get(idx)`, `iter()`, `push(...)`, and `push_*(...)`; entries are now grouped by operand type and borrowed as `CmpValuesRef`.
- `AflppCmpValuesMetadata` replaces the public maps `orig_cmpvals` and `new_cmpvals` with `orig_row(idx)`, `new_row(idx)`, and `iter_paired_rows()`, which return `CmpRowRef`. Rows are added with `push_orig_*` and `push_new_*`, in ascending `idx` order.
- `AflppRedQueen::cmp_extend_encoding` and `AflppRedQueen::rtn_extend_encoding` have been removed. Use `AflppRedQueen::multi_mutate`.
- `AflppRedQueen` now uses an indexed comparison solver, so it returns different candidates in a different order: it also solves 128-bit and odd-width comparisons, tries every add, XOR, or case transform that explains a comparison instead of the first, and steps floats by `1.0`.
- `libafl_targets::cmps::EXTENDED_CMPLOG_MAP_PTR` is now a `*mut AflppCmpLogMap` (was `*mut CmpLogMap`), matching the layout the extended hooks write.
- `libafl_targets::map_cmplog_shared_memory` now enables recording with `cmplog_extended_instrumentation`, and then leaves `CMPLOG_MAP_PTR` alone.
- `libafl_targets::cmps::CmpLogRoutine` adds `v0_len` and `v1_len`, and `CMPLOG_MAP_RTN_H` drops from 12 to 11 on 64-bit targets. `size_of::<CmpLogMap>()` stays the same, so nothing detects a mismatch: rebuild everything that shares a `CmpLogMap` with an older `libafl_targets`, such as targets that map it from shared memory.
- `CmpValuesMetadata::add_from` and `libafl_targets::cmps::observers::add_to_aflpp_cmp_metadata` now take the map by shared reference (`cmp_map: &CM` / `&AflppCmpLogMap`) since they never mutate it; callers passing `&mut map` keep compiling.
- `StdTMinMutationalStage` no longer requires `I: Hash`.

### LibAFL Targets

- `FUNCTION_LIST` is now `pub static LazyLock<Mutex<HashMap<usize, usize>>>` instead of `pub static mut LazyCell<HashMap<usize, usize>>`.
- `LIBAFL_TARGETS_TRACE_PC_GUARD_HOOK` is now private; call `unsafe fn set_target_pc_guard_hook` instead.
- `CountersMultiMapObserver` no longer implements `Clone`, and deserialized ones have their own copy of the counters. Deserialized `DifferentialAFLMapSwapObserver`s stay detached from the global coverage maps.
- `CountersMultiMapObserver` replaces its `meminterval::IntervalTree` (and stored `len`) with prefix-end offsets, changing its serialized layout. The optional `meminterval` dependency is removed from `libafl_targets`, removing the implicit `libafl_targets/meminterval` Cargo feature (`observers` remains as an empty feature).
- `sancov_cmplog` now enables `cmplog`, and the `__sanitizer_weak_hook_*` comparison hooks require `sancov_cmplog`. `libafl_cmplog_map_extended_ptr` is gated on `cmplog_extended_instrumentation` to match `cmplog.c`.
- `CmpLogMap::values_of` returns `None` for wider/unknown comparison shapes instead of panicking, and `sanitizer_cov_pc_table` now iterates over a cloned snapshot of registered tables.
- Under `pointer_maps`, `__sanitizer_cov_trace_pc_guard_init` caps `MAX_EDGES_FOUND` at `EDGES_MAP_ALLOCATED_SIZE` instead of wrapping it back down.
- The `forkserver` feature now also enables `coverage`.
- `start_forkserver`, `map_shared_memory`, `map_input_shared_memory`, `map_cmplog_shared_memory`, `CmpLogObserver::new`, `DifferentialAFLMapSwapObserver::new`, `CountersMultiMapObserver::{differential, new, owned}`, and `LLVMFuzzerMutate` (now `pub unsafe extern "C" fn`) are now `unsafe`. They access global maps, fixed file descriptors, or raw caller-supplied buffers that the caller must keep valid and free of conflicting aliases.

### libafl_bolts

- `libafl_bolts::math::calculate_cumulative_distribution_in_place` now clamps the entire trailing plateau equal to the total sum to `f32::INFINITY`, not just the last element.

### libafl_asan_libc

- On `powerpc`, the `memcpy` and `memset` stubs now take `*mut c_void` / `*const c_void` (and `i32` for `memset`'s value) and return `*mut c_void` (previously `*mut u8` / `*const u8` / `u8` returning `()`).

### Cargo features

- Five implicit optional-dependency Cargo features were removed: `libafl/bincode`, `libafl_bolts/uds`, `shmem_providers/uuid`, and `shmem_providers/uds` (dependencies removed), and `tuple_list_ex/ownedref` (`ownedref` is now non-optional).

### ownedref, tuple_list_ex, and minibsod

- The raw variants of `OwnedRef`, `OwnedRefMut`, `OwnedPtr`, and `OwnedMutPtr` can no longer be constructed directly. Use the `unsafe` constructors, such as `OwnedRef::from_ptr`. `UnsafeMarker`, `OwnedMutSliceInner`, and `OwnedMutSizedSliceInner` are no longer public.
- `ExtractFirstRefType` and `ExtractFirstRefMutType` take the lifetime of the borrow as a parameter.
- `generate_minibsod` and `generate_minibsod_to_vec` are now `unsafe`, and so is `dump_registers` on Apple platforms.

### exceptional

- `SignalHandler` and `ExceptionHandler` now require `Sync` and take `&self` in `handle` (instead of `&mut self`), and `setup_signal_handler` / `setup_exception_handler` now take `*const T` (existing `*mut T` arguments still coerce). `CtrlHandler` now requires `Send`.
- `unix_signals::ucontext()` is now `unsafe`, clears `uc_mcontext.fpregs` to null on glibc Linux `x86`/`x86_64` (matching `uc_mcontext` on Apple), and returns `Err(Error::unsupported(...))` on Apple architectures other than `x86_64` and `aarch64`.
- On 32-bit ARM Linux, `unix_signals` now re-exports `libc::ucontext_t` (including the 8-byte-aligned `uc_regspace` field) instead of defining a custom `ucontext_t`, and the custom 32-bit ARM `mcontext_t` struct and `libc::c_ulong` re-export are removed.

### libafl (nautilus)

- `Mutator::mut_random_recursion` no longer calls its `tester`, and `NautilusRecursionMutator` returns `MutationResult::Skipped`, when the chosen recursion is too long to be repeated and the tree would stay unchanged.
- `Context::get_rules_for_nt` returns an empty list instead of panicking for a nonterminal without rules.

### libafl (mutators)

- `BytesInsertCopyMutator` and `EncodedInsertCopyMutator` are now zero-sized unit structs (their internal scratch buffers were removed).

## 0.15.0 -> 0.16.0

### LibAFL

- `EventManager` is refactored to avoid calling function from `Fuzzer`, thus we do not evaluate testcases in `EventManager` anymore.
  - Now we have `EventReceiver` in `events` module, and `EventProcessor` in `fuzzer` module.
  - `EventReceiver` is responsible for receiving testcases and delegates its evaluation to `EventProcessor`.
  - `EventProcessor` is responsible for evaluating the testcases passed by the `EventReceiver`.
  - Since we don't evaluate testcases in the `EventManager` anymore. `on_fire` and `post_exec` have been deleted from `EventManagerHook`.
  - Similarly `pre_exec` has been renamed to `pre_receive`.
- `Monitor` is refactored. Most statistics have been extracted into an individual `stats` module under `monitors`.
  - There is a `ClientStatsManager` to manage client statistics, and is owned by `EventManager`. Most of previous `Monitor`'s trait methods have been moved to the `ClientStatsManager`.
  - `user_monitor` has been renamed to `user_stats`, `introspection_monitor` has been renamed to `introspection_stats`, perf-related structure definitions have been renamed, and all were moved to the `stats` module.
  - `OnDiskTomlMonitor`, `OnDiskJsonMonitor`, `OnDiskJsonAggregateMonitor` are now no longer takes a base monitor to wrap. If you want to use multiple monitors together, simply use a `tuple_list`.
- `MultipartInput` is now implemented as key-value tuples in a `ListInput`. The interface slightly changed, all functionality is maintained.
  - Instead of names, `MultipartInput` uses generic `key`s (function names were changed accordingly).
  - If you don't need the keys to identify individual parts, consider using `ListInput` directly.
  - `StdScheduledMutator` has been renamed to `HavocScheduledMutator`.

### LibAFL QEMU
- `AsanModule` now uses a `builder()` method for constructing its instances.

- `GuestAddr` changed its internal type alias, causing some minor type mismatches.
It should be safe to cast to `GuestAddr` in most cases where it was used before.

## 0.14.1 -> 0.15.0

- `MmapShMem::new` and `MmapShMemProvider::new_shmem_with_id` now take `AsRef<Path>` instead of a byte array for the filename/id.
- The closure passed to a `DumpToDiskStage` now provides the `Testcase` instead of just the `Input`.
- `StatsStage` is deleted, and it is superceded by `AflStatsStage`
- Renamed and changed mapping mutators to take borrows directly instead of `MappedInput`s. See `baby_fuzzer_custom_input` for example usage
  - Related: `MutVecInput` is deprecated in favor of directly using `&mut Vec<u8>`
  - Related: `MappedInputFunctionMappingMutator` and `ToMappedInputFunctionMappingMutatorMapper` have been removed as now duplicates of `MappingMutator` (previously `FunctionMappingMutator`) and `ToMappingMutator` (previously `ToFunctionMappingMutatorMapper`)
  - Related: `ToOptionMappingMutatorMapper` and `ToFunctionMappingMutatorMapper` have been renamed to `ToOptionalMutator` and `ToMappingMutator` respectively
- `Qemu` cannot be used to initialize `Emulator` directly anymore. Instead, `Qemu` should be initialized through `Emulator` systematically if `Emulator` should be used.
  - Related: `EmulatorBuilder` uses a single function to provide a `Qemu` initializer: `EmulatorBuilder::qemu_parameters`. For now, it can be either a `Vec<String>` or a `QemuConfig` instance.
  - Related: Qemu's `AsanModule` does not need any special call to `Qemu` init methods anymore. It is now possible to simply initialize `AsanModule` (or `AsanGuestModule`) with a reference to the environment as parameter.
  - `CustomBufHandlers` has been deleted. Please use `EventManagerHooksTuple` from now on.
- Trait restrictions have been simplified
  - The `UsesState` and `UsesInput` traits have been removed in favor of regular Generics.
  - For the structs/traits that used to use `UsesState`, we bring back the generic for the state.
  - `Input` is now only accessible through generic. `Input` associated types have been definitely removed.
  - `HasCorpus` bound has been removed in many places it was unused before.
  - `StdMutationalStage::transforming` must now explicitly state the Inputs types. As a result, `StdMutationalStage::transforming` must be written `StdMutationalStage::<_, _, FirstInputType, SecondInputType, _, _, _>::transforming`.
  - The `State` trait is now private in favour of individual and more specific traits
- Restrictions from certain schedulers and stages that required their inner observer to implement `MapObserver` have been lifted in favor of requiring `Hash`
  - Related: removed `hash_simple` from `MapObserver`

## 0.14.0 -> 0.15.0

- Removed `with_observers` from `Executor` trait.
- `MmapShMemProvider::new_shmem_persistent` has been removed in favour of `MmapShMem::persist`. You probably want to do something like this: `let shmem = MmapShMemProvider::new()?.new_shmem(size)?.persist()?;`

## Pre 0.9 -> 0.9

- [Migrating from LibAFL <0.9 to 0.9](https://aflplus.plus/libafl-book/design/migration-0.9.html)