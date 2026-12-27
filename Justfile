export ROOT_DIR := justfile_directory()
export SCRIPTS_DIR := join(justfile_directory(), "scripts")
export FUZZERS_DIR := join(justfile_directory(), "fuzzers")
export TARGET_DIR := join(justfile_directory(), "target")
export DOCS_DIR := join(justfile_directory(), "docs")
export LIBAFL_DIR := join(justfile_directory(), "crates/libafl")
export LIBAFL_BOLTS_DIR := join(justfile_directory(), "crates/libafl_bolts")
export LIBAFL_TARGETS_DIR := join(justfile_directory(), "crates/libafl_targets")
MSRV := env_var_or_default('MSRV', "")

# Crates with mutually exclusive features (e.g. usermode/systemmode) that cannot be built with --all-features

ALL_FEATURES_EXCLUDES := "--exclude libafl_qemu --exclude libafl_qemu_sys --exclude libafl_qemu_build --exclude libafl_qemu_runner --exclude libvharness_sys --exclude libafl_sugar --exclude libafl_libfuzzer"

# List all available just targets in this justfile
@help *PAT:
    if [[ '{{ PAT }}' =~ '' ]]; then just -l; else just -l | rg -i '{{ PAT }}'; fi

@_check:
    just --fmt --unstable --check

@_fmt:
    just -q _check || just --fmt --unstable

# Check, build, and test all crates with default features enabled
default feature='' ignore='': (check feature ignore) (build feature ignore) (test feature ignore)

# Check, build, and test all crates with all-features enabled
all-features: (default "--all-features")

# Build examples
examples: (default "--examples")

# Check, build, and test all crates with no-default-features
no-default-features: (default "--no-default-features")

# Run check on all projects in the workspace
check feature='' ignore='':
    cargo {{ MSRV }} check --workspace --all-targets --exclude libafl_asan_libc {{ if feature == "--all-features" { ALL_FEATURES_EXCLUDES } else { "" } }} {{ feature }}

# Run build on all projects in the workspace
build feature='' ignore='':
    cargo {{ MSRV }} build --workspace --all-targets --exclude libafl_asan_libc {{ if feature == "--all-features" { ALL_FEATURES_EXCLUDES } else { "" } }} {{ feature }}

# Run tests on all projects in the workspace
test feature='' ignore='':
    cargo {{ MSRV }} test --workspace --all-targets --exclude libafl_asan_libc --exclude libafl_asan --exclude libafl_asan_fuzz {{ if feature == "--all-features" { ALL_FEATURES_EXCLUDES } else { "" } }} {{ feature }}
    # Run libafl_asan tests serially to avoid address conflicts
    RUST_TEST_THREADS=1 cargo {{ MSRV }} test -p libafl_asan -j 1 {{ feature }}

# Runs tests without default features (for no_std)
test-no-std:
    # Run serially: no_std (non-serdeany_autoreg) tests call RegistryBuilder::register on the unsynchronized global REGISTRY
    cd {{ LIBAFL_DIR }} && cargo test --no-default-features -- --test-threads 1
    cd {{ LIBAFL_BOLTS_DIR }} && cargo test --no-default-features
    cd {{ LIBAFL_TARGETS_DIR }} && cargo test --no-default-features
    cd {{ FUZZERS_DIR }}/fuzz_anything/baby_no_std && cargo +nightly run || test $? -ne 0 || exit 1

# Build the fuzzer on aarch64 none
build-aarch64-unknown-none:
    cd {{ LIBAFL_BOLTS_DIR }} && cargo +nightly build -Zbuild-std=core,alloc --target aarch64-unknown-none --no-default-features -v --release
    cd {{ FUZZERS_DIR }}/fuzz_anything/baby_no_std && cargo +nightly build -Zbuild-std=core,alloc --target aarch64-unknown-none -v --release

clippy-thumbv6m-none-eabi:
    cd {{ LIBAFL_DIR }} && cargo clippy --target thumbv6m-none-eabi --no-default-features
    cd {{ LIBAFL_BOLTS_DIR }} && cargo clippy --target thumbv6m-none-eabi --no-default-features

# Tests the code using miri
test-miri:
    RUST_BACKTRACE=1 MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test

# Tests deexit utility
[unix]
test-deexit:
    cd utils/deexit && just test

# Tests all code in docs (macos version)
[macos]
[private]
test-docs-internal: all-features
    cd {{ DOCS_DIR }} && mdbook test -L ../target/debug/deps $(python3-config --ldflags | cut -d ' ' -f1)

# Tests all code in docs (linux version)
[linux]
[private]
test-docs-internal: all-features
    RUSTDOCFLAGS="--cfg docsrs" cargo +nightly test --doc --workspace --all-features {{ ALL_FEATURES_EXCLUDES }}
    RUSTDOCFLAGS="--cfg docsrs" cargo +nightly test --doc -p libafl_qemu --no-default-features --features usermode,python
    RUSTDOCFLAGS="--cfg docsrs" cargo +nightly test --doc -p libafl_qemu --no-default-features --features systemmode
    cargo clean
    cargo build -p libafl
    cd {{ DOCS_DIR }} && mdbook test -L ../target/debug/deps

[private]
[windows]
test-docs-internal:
    @echo "Skipping docs test on Windows"

# Tests all code in docs
test-docs: test-docs-internal
    RUSTDOCFLAGS="-Dwarnings" cargo {{ MSRV }} doc --workspace --all-features --no-deps --document-private-items {{ ALL_FEATURES_EXCLUDES }}
    RUSTDOCFLAGS="-Dwarnings" cargo {{ MSRV }} doc -p libafl_qemu --no-default-features --features usermode,python --no-deps --document-private-items

# Build documentation
doc:
    ./scripts/doc_all.py

# Build documentation simulating docs.rs
doc-docsrs:
    ./scripts/doc_docsrs.py

# Runs clippy on all crates
[private]
clippy-inner feature='':
    cargo {{ MSRV }} clippy --workspace --all-targets --exclude libafl_asan_libc {{ feature }} -- -D warnings

# Runs clippy on crates excluded from the workspace
[private]
clippy-excluded:
    # TODO: this is done because of no_link_main triggering clippy
    # the real fix is to rename this feature to smth like "external_main"
    # it is a breaking change, so it should be done in a separate PR
    RUSTFLAGS="--cap-lints warn" cargo {{ MSRV }} clippy --manifest-path crates/libafl_libfuzzer_runtime/Cargo.toml --all-targets -- -D warnings
    cargo {{ MSRV }} clippy --manifest-path bindings/pylibafl/Cargo.toml --all-targets -- -D warnings
    cargo {{ MSRV }} clippy --manifest-path utils/noaslr/Cargo.toml --workspace --all-targets -- -D warnings
    cargo {{ MSRV }} clippy --manifest-path utils/libafl_repo_tools/Cargo.toml --all-targets -- -D warnings
    cargo {{ MSRV }} clippy --manifest-path utils/gdb_qemu/Cargo.toml --all-targets -- -D warnings
    cargo {{ MSRV }} clippy --manifest-path utils/multi_machine_generator/Cargo.toml --all-targets -- -D warnings

# Run clippy on all targets and all sources
[linux]
clippy:
    cargo +nightly clippy --tests --all # --fix --allow-dirty --allow-staged
    just clippy-inner "--no-default-features --exclude libafl_jumper --exclude libafl_frida"
    just clippy-inner
    # libafl_qemu has mutually exclusive features (usermode vs systemmode) so all-features is invalid
    just clippy-inner "--all-features --exclude libafl_qemu"
    just clippy-excluded

# Run clippy on.. some things?
[macos]
clippy:
    cargo clippy --tests --all --exclude libafl_nyx --exclude symcc_runtime --exclude runtime_test
    just clippy-excluded

# Run clippy powershell script
[windows]
clippy:
    pwsh {{ SCRIPTS_DIR }}/clippy.ps1

# Check the format of all code
check-fmt:
    {{ SCRIPTS_DIR }}/fmt_all.sh check

# Format everything
fmt params="":
    {{ SCRIPTS_DIR }}/fmt_all.sh {{ params }}

# : We currently only specify minimum rust versions for the default workspace members
msrv:
    cargo hack check --rust-version -p libafl -p libafl_bolts -p libafl_derive -p libafl_cc -p libafl_targets

# Check that all fuzzers are listed below in the justfile
fuzzers-preflight:
    ./scripts/check_tested_fuzzers.sh

# Do nothing (to comment things (out))
nop comment1="" comment2="" comment3="":

test-fuzzer fuzzer_dir:
    RUN_ON_CI=1 cargo run --manifest-path {{ justfile_directory() }}/utils/ci_runner/Cargo.toml -- {{ fuzzer_dir }}

# Build libafl only
build-libafl:
    cargo build -p libafl

# Run tests serially
test-serial:
    cargo test --release -- --test-threads 1

# Check sancov pcguard edges
check-sancov-edges:
    cargo check --features=sancov_pcguard_edges

# Check features using ci_splitter
check-features instance_idx:
    LLVM_VERSION=18 CI_INSTANCES=18 cargo run --manifest-path {{ justfile_directory() }}/utils/ci_splitter/Cargo.toml -- {{ instance_idx }}

# Check i686 target
check-i686:
    cargo check --target=i686-unknown-linux-gnu

# Check for binary blobs
check-blobs:
    ./scripts/check_for_blobs.sh

# Check TOML format
check-toml:
    taplo format --check

test-fuzzers: fuzzers-preflight test-os-specific-fuzzers (nop "Baby") (test-fuzzer "./fuzzers/baby/baby_fuzzer_swap_differential") (test-fuzzer "./fuzzers/baby/tutorial") (test-fuzzer "./fuzzers/baby/baby_fuzzer") (nop "./fuzzers/baby/backtrace_baby_fuzzers") (test-fuzzer "./fuzzers/baby/baby_fuzzer_unicode") (test-fuzzer "./fuzzers/baby/baby_fuzzer_minimizing") (test-fuzzer "./fuzzers/baby/backtrace_baby_fuzzers/c_code_with_fork_executor") (test-fuzzer "./fuzzers/baby/backtrace_baby_fuzzers/c_code_with_inprocess_executor") (test-fuzzer "./fuzzers/baby/backtrace_baby_fuzzers/rust_code_with_fork_executor") (test-fuzzer "./fuzzers/baby/backtrace_baby_fuzzers/rust_code_with_inprocess_executor") (test-fuzzer "./fuzzers/baby/backtrace_baby_fuzzers/command_executor") (test-fuzzer "./fuzzers/baby/backtrace_baby_fuzzers/forkserver_executor") (test-fuzzer "./fuzzers/baby/baby_fuzzer_custom_executor") (nop "Binary-only") (test-fuzzer "./fuzzers/binary_only/frida_executable_libpng") (test-fuzzer "./fuzzers/binary_only/frida_libpng") (test-fuzzer "./fuzzers/binary_only/intel_pt_baby_fuzzer") (test-fuzzer "./fuzzers/binary_only/intel_pt_command_executor") (test-fuzzer "./fuzzers/binary_only/tinyinst_simple") (nop "Forkserver") (test-fuzzer "./fuzzers/forkserver/forkserver_simple") (test-fuzzer "./fuzzers/forkserver/forkserver_libafl_cc") (test-fuzzer "./fuzzers/forkserver/fuzzbench_forkserver") (test-fuzzer "./fuzzers/forkserver/fuzzbench_forkserver_cmplog") (test-fuzzer "./fuzzers/forkserver/fuzzbench_forkserver_sand") (test-fuzzer "./fuzzers/forkserver/libafl-fuzz") (test-fuzzer "./fuzzers/forkserver/baby_fuzzer_with_forkexecutor") (test-fuzzer "./fuzzers/forkserver/forkserver_simple_rs") (nop "Full-system") (test-fuzzer "./fuzzers/full_system/nyx_launcher") (test-fuzzer "./fuzzers/full_system/nyx_libxml2_standalone") (test-fuzzer "./fuzzers/full_system/nyx_libxml2_parallel") (test-fuzzer "./fuzzers/full_system/unicorn") (nop "Structure-aware") (test-fuzzer "./fuzzers/structure_aware/nautilus_sync") (test-fuzzer "./fuzzers/structure_aware/baby_fuzzer_grimoire") (test-fuzzer "./fuzzers/structure_aware/baby_fuzzer_gramatron") (test-fuzzer "./fuzzers/structure_aware/baby_fuzzer_tokens") (test-fuzzer "./fuzzers/structure_aware/baby_fuzzer_multi") (test-fuzzer "./fuzzers/structure_aware/baby_fuzzer_custom_input") (test-fuzzer "./fuzzers/structure_aware/baby_fuzzer_nautilus") (test-fuzzer "./fuzzers/structure_aware/forkserver_simple_nautilus") (nop "In-process") (test-fuzzer "./fuzzers/fuzz_anything/cargo_fuzz") (test-fuzzer "./fuzzers/inprocess/fuzzbench") (test-fuzzer "./fuzzers/inprocess/fuzzbench_text") (test-fuzzer "./fuzzers/inprocess/fuzzbench_ctx") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libmozjpeg") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libpng") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libpng_launcher") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libpng_accounting") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libpng_centralized") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libpng_cmin") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libpng_norestart") (test-fuzzer "./fuzzers/inprocess/libfuzzer_libpng_tcp_manager") (test-fuzzer "./fuzzers/inprocess/libfuzzer_stb_image_sugar") (test-fuzzer "./fuzzers/inprocess/libfuzzer_stb_image") (nop "./fuzzers/inprocess/sqlite_centralized_multi_machine") (nop "Fuzz Anything") (test-fuzzer "./fuzzers/fuzz_anything/push_harness") (test-fuzzer "./fuzzers/fuzz_anything/push_stage_harness") (test-fuzzer "./fuzzers/fuzz_anything/libafl_atheris") (test-fuzzer "./fuzzers/fuzz_anything/baby_no_std") (test-fuzzer "./fuzzers/fuzz_anything/baby_fuzzer_wasm")

# Windows-specific cmplog test
[windows]
test-fuzzers-gdiplus-cmplog:
    cd {{ FUZZERS_DIR }}/binary_only/frida_windows_gdiplus/ && just test_cmplog

# Fuzzers specific to linux
[linux]
test-os-specific-fuzzers: test-python-fuzzer (nop "Binary-only") (test-fuzzer "./fuzzers/binary_only/fuzzbench_fork_qemu") (test-fuzzer "./fuzzers/binary_only/fuzzbench_qemu") (nop "Full-system") (test-fuzzer "./fuzzers/full_system/qemu_baremetal") (test-fuzzer "./fuzzers/full_system/qemu_linux_kernel") (test-fuzzer "./fuzzers/full_system/qemu_linux_process") (nop "Binary only") (test-fuzzer "./fuzzers/binary_only/qemu_cmin") (test-fuzzer "./fuzzers/binary_only/qemu_coverage") (test-fuzzer "./fuzzers/binary_only/qemu_launcher")

# Fuzzers specific to MacOS
[macos]
test-os-specific-fuzzers:

# Fuzzers specific to Windows
[windows]
test-os-specific-fuzzers: (test-fuzzer "./fuzzers/inprocess/libfuzzer_windows_asan") (test-fuzzer "./fuzzers/binary_only/frida_windows_gdiplus") (test-fuzzer "fuzzers/binary_only/frida_libpng/") (test-fuzzer "fuzzers/binary_only/tinyinst_simple/") test-fuzzers-gdiplus-cmplog

# Tests the python fuzzer
[linux]
test-python-fuzzer:
    sh -c ". {{ ROOT_DIR }}/bindings/pylibafl/.env/bin/activate && cd {{ FUZZERS_DIR }}/binary_only/python_qemu/ && python3 fuzzer.py 2>&1 | grepy 'Bye'"

# Builds the python bindings
build-python:
    sh -c "cd {{ ROOT_DIR }}/bindings/pylibafl && python3 -m venv .env && . .env/bin/activate && pip install --upgrade --force-reinstall . && ./test.sh"

# Task to run clippy, rustfmt, and audit on all crates
cleanliness: clippy check-fmt

build-librasan:
    just \
        -f {{ FUZZERS_DIR }}/libafl_qemu/librasan/Justfile \
        build_everything_dev \
        build_x86_64_release

test-librasan:
    just \
        -f {{ FUZZERS_DIR }}/libafl_qemu/librasan/Justfile \
        test_everything

# Publish all crates
[unix]
publish *args:
    {{ SCRIPTS_DIR }}/publish.sh {{ args }}

# Dry run publish of all crates
[unix]
publish-dry-run *args:
    {{ SCRIPTS_DIR }}/publish.sh --dry-run --allow-dirty --no-verify {{ args }}

[unix]
autofix:
    {{ SCRIPTS_DIR }}/autofix.sh

clean:
    cargo clean
    find {{ FUZZERS_DIR }} -d -name 'target'  -exec rm -r {} \;

docker:
    docker build -t libafl {{ ROOT_DIR }}

# Runs hellcheck on the scripts folder
[unix]
shellcheck:
    shellcheck {{ SCRIPTS_DIR }}/*.sh

# Builds libafl for Android
build-android:
    cd {{ LIBAFL_DIR }} && PYO3_CROSS_PYTHON_VERSION=$(python3 -c "print('{}.{}'.format(__import__('sys').version_info.major, __import__('sys').version_info.minor))") cargo ndk -t arm64-v8a build --release

# Builds libafl for Android x86_64
build-android-x86_64:
    cd {{ LIBAFL_DIR }} && PYO3_CROSS_PYTHON_VERSION=$(python3 -c "print('{}.{}'.format(__import__('sys').version_info.major, __import__('sys').version_info.minor))") cargo ndk -t x86_64 build --release

# Builds libafl for iOS
build-ios:
    PYO3_CROSS_PYTHON_VERSION=$(python3 -c "print('{}.{}'.format(__import__('sys').version_info.major, __import__('sys').version_info.minor))") cargo build --target aarch64-apple-ios && cd {{ ROOT_DIR }}/libafl_frida && cargo build --target aarch64-apple-ios

# Increase mem limit for macos
[macos]
increase-mem-limits:
    {{ SCRIPTS_DIR }}/shmem_limits_macos.sh

[unix]
test-repro-qemu-tmin:
    cd {{ FUZZERS_DIR }}/binary_only/qemu_tmin && ./repro

# Tests everything (crates, fuzzers, docs, repro)
[linux]
test-all: test test-deexit test-fuzzers test-docs test-repro-qemu-tmin doc

# Tests everything (crates, fuzzers, docs, repro)
[macos]
test-all: test test-deexit test-fuzzers test-docs test-repro-qemu-tmin doc

# Tests everything (crates, fuzzers, docs)
[windows]
test-all: test test-fuzzers test-docs doc
