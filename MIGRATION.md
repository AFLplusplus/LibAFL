# Migration Notes For LibAFL Versions

## Unreleased

### libafl (events & launcher)

- `Launcher` is now a transport-agnostic process supervisor (`cores`, `overcommit`, `launch_delay`, `stdout_file`, `stderr_file`, and `spawn_mode: SpawnMode`) with no `ll_mp`, monitor, or shared-memory parameters. Call `Launcher::builder()...build().launch(mgr, run_client)` with any `LaunchableEventManager` (`LlmpEventManager::builder()`, `CentralizedEventManager::builder()`, `tcp::TcpEventManager::builder()`, `SimpleEventManager`, `NopEventManager`, or a custom implementation), optionally wrapped in `RestartingMgr` via `.restarting()` (or `.restarting_with(shmem_provider)` for a custom shared-memory provider).
- `CentralizedLauncher` is replaced by `CentralizedEventManager::builder().inner(llmp)`, passed to the same `Launcher::launch`. `DEFAULT_BROKER_PORT`, `DEFAULT_BROKER_UNLINK_TTL`, `DEFAULT_BROKER_MIN_RETAINED_PAGES`, and `DEFAULT_BROKER_PAGE_RETENTION` now live in `events::llmp` (still re-exported from `events`), and `DEFAULT_CENTRALIZED_BROKER_PORT` and `StdCentralizedInnerMgr` live in `events::centralized`.
- `setup_restarting_mgr_std`, `setup_restarting_mgr_std_adaptive`, `setup_restarting_mgr_llmp`, `setup_restarting_mgr_tcp`, `setup_restarting_mgr_tcp_internal`, `setup_generic_restarting_mgr`, and `SimpleRestartingEventManager::launch` are replaced by `RestartingMgr<B, SP>` (built via `RestartingMgr::builder()`, `.restarting()` — which defaults to `StdShMemProvider` on `SimpleEventManager`, `TcpEventManagerBuilder`, and `NopEventManager` and reuses `shmem_provider` on `LlmpEventManagerBuilder` — or `.restarting_with(shmem_provider)` for custom providers) and its `launch()` method. Brokers now run directly outside the restart loop instead of allocating a `StateRestorer` or forking an extra wrapper process.
- `Restorable` no longer takes `<S, SP>` and only produces the transport's reconnection handle (`restart_state`, `initial_oom_restart_state`, `oom_restart_state`, and `oom_restart_state_on_receive`). `RestartingEventManager` now takes `ShouldSaveState` in `new`, has tightened trait bounds (`EventRestarter` requires `S: HasCurrentStageId + Serialize`), and calls `state.on_restart()?` itself before saving state, removing `save_state` from `LlmpEventManager` and `TcpEventManager` (and their builders). `LlmpEventManager::new` removes its 4th `save_state` parameter. `CentralizedEventManagerBuilder` adds `.shmem_provider(...)`, and `LlmpEventManagerBuilder::build_*`, `TcpEventManagerBuilder::build_*`, and `CentralizedEventManagerBuilder::build_*` now read builder-configured fields (`shmem_provider`, `broker_port` / `centralized_broker_port`, and `configuration`) directly instead of taking duplicate parameters. `TcpEventManagerBuilder::build_existing_from_env` is renamed to `build_existing_client_from_env`, `CentralizedEventManagerBuilder::existing_client_from_description` is renamed to `build_existing_client_from_description`, and the redundant `LlmpEventManager::with_client`, `TcpEventManager::on_restore`, and `LlmpRestartingEventManager::detach_from_broker` methods are removed (use `LlmpEventManager::new` / `LlmpEventManager::builder().build_from_client`, `RestartableEventManager::build_restarting_client`, and `LlmpClient::detach_from_broker` / `send_exiting()`). `LlmpEventManagerBuilder` generic parameters are sorted alphabetically (`LlmpEventManagerBuilder<EMH, MT, SP>`). `TcpEventManagerBuilder` drops its unused `I, S` type parameters, adds `MT = NopMonitor`, and `TcpEventManager::builder()` moves to the monitor-independent impl. `events::tcp::{ENV_FUZZER_BROKER_CLIENT_INITIAL, _ENV_FUZZER_BROKER_CLIENT_INITIAL, ENV_FUZZER_SENDER, _ENV_FUZZER_SENDER}` and `events::restarting::_ENV_FUZZER_SENDER` are removed (use `events::restarting::ENV_FUZZER_SENDER`). `ManagerKind` and `TcpManagerKind` are removed (use `spawn_broker` on the builder instead), `ClientDescription::from_safe_string` is replaced by `try_from_safe_string`, and `SimpleEventManager`'s restart state is now the `SimpleRestartState` struct.
### libafl

- `CachedOnDiskCorpus::with_metadata_cache_max_len` enables opt-in, dirty-tracked second-chance (CLOCK) offloading of `Testcase` metadata maps to their `.<name>.metadata` files (reloaded transparently on `Corpus::get` / `get_from_all` and before `remove` / `replace`), alongside `metadata_cache_max_len()`, `flush_metadata()`, and `evict_all_metadata()`. Enabling it is rejected when `meta_format` is `None`, when `locking` is `false`, or when the corpus is non-empty.
- Serializing `CachedOnDiskCorpus` drops unborrowed cached inputs (when backed by a file on disk) and, when metadata offloading is enabled, clean unborrowed resident metadata maps without disk I/O (keeping dirty maps in the snapshot) so `StateRestorer` snapshots stay compact; callers performing periodic in-process serialization will reload those entries on next access.
- `InMemoryOnDiskCorpus` adds `flush_metadata()` for symmetry with `CachedOnDiskCorpus` and `OnDiskCorpus`.
- `OnDiskCorpus` now enables a 1-entry metadata cache by default when `meta_format` is `Some` and `locking` is `true` (and adds `with_metadata_cache_max_len` to opt out with `None` or tune it, plus `metadata_cache_max_len()`, `flush_metadata()`, and `evict_all_metadata()`). Its duplicate `dir_path` field is removed (delegating to `inner`), and `with_meta_format_and_prefix` now accepts `P: AsRef<Path>`. Because offloaded metadata is deserialized on reload, all stored metadata types must be registered with `SerdeAny` (when `serdeany_autoreg` is disabled) and must round-trip through the chosen `OnDiskMetadataFormat` (prefer `Postcard` over `Json`/`JsonPretty` for active corpora or non-finite floats / non-string map keys). `OnDiskMetadataFormat` now derives `Copy, PartialEq, Eq`.
- `Testcase` adds `is_metadata_offloaded()` under `std` and panics (in both debug and release builds) if `metadata_map` / `metadata_map_mut` is called while metadata is offloaded; borrow the `&RefCell<Testcase<I>>` returned by `Corpus::get` / `get_from_all` before calling `get`, `get_from_all`, or `Serialize` again.
- `Testcase` (under `std`), `CachedOnDiskCorpus`, and `OnDiskCorpus` changed their serialized field layout, so serialized snapshots from older versions are incompatible.
- `InMemoryOnDiskCorpus` and `OnDiskCorpus` now resolve `dir_path` via `std::path::absolute` (so stored paths survive `chdir` across restarts and re-forks; an empty path now returns an error). `InMemoryOnDiskCorpus::disable` and `enable` now only flush dirty metadata instead of calling `save_testcase` (so they no longer rewrite inputs, bump lock counters, or re-persist `exec_time`/`executions` for clean entries). With `locking = true`, `save_testcase` holds the lock across metadata and input writes, retries if the lockfile was concurrently unlinked on Unix, and picks the first unused `.<name>_<slot>.metadata` slot; `remove_testcase` truncates the decremented counter and deletes the removed entry's `.metadata` file even when the refcount remains above 1.

### shmem_providers

- `ShMem` adds `map_size(&self) -> usize`, `as_raw_ptr(&self) -> *const u8`, `as_raw_mut_ptr(&mut self) -> *mut u8`, and `is_sole_mapping(&self) -> bool` (with backwards-compatible defaults; implementors returning `true` must satisfy the documented synchronization contract), and `as_ptr_of`, `as_mut_ptr_of`, `description`, `write_to_env`, and `ShMemProvider::clone_ref` now use them instead of dereferencing the mapping into a slice. `SHMEM_ALIGN`, `ShMemId::LEN`, `ShMemId::try_from_str`, `ShMemDescription::{from_env, write_to_env, remove_from_env}`, and `unix_shmem::MAX_MMAP_NAME_BYTES` are now exported, `NopShMem` is aligned to `SHMEM_ALIGN` on 32-bit targets such as `i686`, and `RcShMem::drop` drops its wrapped `ShMem` after calling `release_shmem`.
- `unix_shmem_server::ServedShMemRequest::ExistingMap` and `Deregister` now take a monotonic `NonZeroU64` map ID (instead of `ShMemDescription` and `i32`), requests and replies share one length-prefixed `postcard` framing codec, and `ServedShMem::id` returns that ID as canonical lowercase hex without the `:<client_fd>` suffix so all handles to the same segment share an ID, non-canonical aliases are rejected, and released IDs are never reused.
- fd-backed `shmem_from_id_and_size` (`MmapShMem` with `use_fd_as_id = true`, `MemfdShMem`, and `AshmemShMem`) now duplicates the caller's file descriptor with `F_DUPFD_CLOEXEC` so every handle owns an independent descriptor and dropping a clone cannot close the caller's fd.
- `MmapShMem::drop` now closes its owned file descriptor and unlinks fd-addressed (`use_fd_as_id = true`) segments in the creating process. Bare filename-addressed `MmapShMem` handles remain linked across `Drop` so restarting peers can reopen them, and are unlinked by `MmapShMemProvider::release_shmem` (including via `RcShMem::drop`) in the creating process. Generated `MmapShMemProvider` names now use the shorter `la_<pid_hex>_<rand_hex>` prefix (previously `libafl_<pid>_<rand>`) to preserve entropy within the `ShMemId::LEN` limit, and retry on `EEXIST`.
- `CommonUnixShMem` now records its creating PID so forked children do not issue `IPC_RMID` on the parent's segment when dropped, and logs `shmctl`/`shmdt` errors.
- `AshmemShMem::drop` now calls `munmap` and only calls `ASHMEM_UNPIN` (with `len = 0`, covering through the page-aligned end of the region) from the creating process.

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
- `Brokers::loop_forever` now exits cleanly once `num_clients_seen - nb_listeners >= exit_cleanly_after` (previously `>`).
- The unused optional `miniz_oxide` dependency was removed and `serial_test` was moved to `dev-dependencies`, removing the implicit `ll_mp/miniz_oxide` and `ll_mp/serial_test` Cargo features (the `gzip` and `llmp_compression` feature flags remain as compatibility aliases for `alloc`). `exceptional` is now an optional OS-scoped dependency enabled via `dep:exceptional` (so no implicit `ll_mp/exceptional` feature is introduced), and `LlmpShutdownSignalHandler` remains available on `no_std` Unix.

### LibAFL Frida

- `IfElseRuntime` evaluates its condition during initialization and keeps the selected branch for runtime lookup, execution hooks, and deinitialization.
- Use `FridaRuntimeTuple::match_runtime_mut` to search initialized conditional branches. Custom runtime containers can override `find_runtime_mut` and `match_runtime_mut`; existing implementations retain their flat lookup through the default methods.

### LibAFL Targets

- `FUNCTION_LIST` is now `pub static LazyLock<Mutex<HashMap<usize, usize>>>` instead of `pub static mut LazyCell<HashMap<usize, usize>>`.
- `LIBAFL_TARGETS_TRACE_PC_GUARD_HOOK` is now private; call `unsafe fn set_target_pc_guard_hook` instead.
- `CountersMultiMapObserver` no longer implements `Clone`, and deserialized `CountersMultiMapObserver` / `DifferentialAFLMapSwapObserver` instances stay detached from the global coverage maps.
- `sancov_cmplog` now enables `cmplog`, and the `__sanitizer_weak_hook_*` comparison hooks require `sancov_cmplog`. `libafl_cmplog_map_extended_ptr` is gated on `cmplog_extended_instrumentation` to match `cmplog.c`.
- `CmpLogMap::values_of` returns `None` for wider/unknown comparison shapes instead of panicking, and `sanitizer_cov_pc_table` now iterates over a cloned snapshot of registered tables.
- Under `pointer_maps`, `__sanitizer_cov_trace_pc_guard_init` caps `MAX_EDGES_FOUND` at `EDGES_MAP_ALLOCATED_SIZE` instead of wrapping it back down.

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