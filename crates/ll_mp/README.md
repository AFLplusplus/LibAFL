# `LL_MP`: Low Level Message Passing for fast IPC

 <img align="right" src="https://raw.githubusercontent.com/AFLplusplus/Website/main/static/libafl_logo.svg" alt="LibAFL logo" width="250" heigh="250">

This crate provides a low-level message passing (LLMP) mechanism designed for high-performance inter-process communication (IPC), particularly useful in fuzzing scenarios. It leverages shared memory to achieve lock-free communication between processes, minimizing overhead and maximizing throughput.

## How it works

To send new messages, the clients place a new message at the end of their
`client_out_mem`. If the current map is filled up, they place an end of page (`EOP`)
msg and alloc a new `shmem_providers::ShMem`.
Once the broker mapped this same page, it flags it as safe for unmapping.

```text
[client0]        [client1]    ...    [clientN]
  |                  |                 /
[client0_out] [client1_out] ... [clientN_out]
  |                 /                /
  |________________/                /
  |________________________________/
 \|/
[broker]
```

After the broker received a new message for clientN, (`clientN_out->current_id
!= last_message->message_id`) the broker will copy the message content to its
own, centralized page.

The clients periodically check (`current_broadcast_shmem->current_id !=
last_message->message_id`) for new incoming messages. If the page is filled up,
the broker instead creates a new page and places an end of page (`EOP`)
message in its queue. The `EOP` buf contains the new description to
access the shared map. The clients then switch over to read from that new
current map.

```text
[broker]
  |
[current_broadcast_shmem]
  |
  |___________________________________
  |_________________                  \
  |                 \                  \
  |                  |                  |
 \|/                \|/                \|/
[client0]        [client1]    ...    [clientN]
```

In the future, if we would need zero copy, the `current_broadcast_shmem` could instead
list the `client_out_shmem` ID an offset for each message. In that case, the clients
also need to create a new `shmem_providers::ShMem` each time their bufs are filled up.


## Usage Example

### Zero-copy channel (`LlmpSender` / `LlmpReceiver`)

```rust,no_run
#[cfg(all(feature = "std", any(windows, all(unix, not(target_os = "haiku")))))]
fn main() {
    use libafl_core::ClientId;
    use ll_mp::{LlmpReceiver, LlmpSender, PageRetention, Tag};
    use serde::{Deserialize, Serialize};
    use shmem_providers::{ShMemProvider, StdShMemProvider};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct MyMessage {
        seq: u64,
        text: String,
    }

    let mut sp = StdShMemProvider::new().unwrap();
    let mut sender =
        LlmpSender::new(sp.clone(), ClientId(1), PageRetention::PruneWhenDrained).unwrap();

    let shm = sp
        .shmem_from_description(sender.initial_shmem_description())
        .unwrap();
    let mut receiver = LlmpReceiver::on_existing_shmem(sp, shm, None).unwrap();

    // 1. Safe zero-copy RAII reservation directly in shared memory:
    let mut grant = sender.reserve(16).unwrap();
    grant[..5].copy_from_slice(b"hello");
    grant.truncate(5);
    grant.commit(Tag(1)).unwrap();
    assert_eq!(receiver.recv_buf().unwrap().unwrap().2, b"hello");

    // 2. Direct postcard serialization into shared memory (no intermediate Vec):
    let msg = MyMessage {
        seq: 42,
        text: "zero-copy".into(),
    };
    sender.send_serialized(Tag(2), &msg).unwrap();
    let (_cid, tag, buf) = receiver.recv_buf().unwrap().unwrap();
    let decoded: MyMessage = postcard::from_bytes(buf).unwrap();
    assert_eq!((tag, decoded), (Tag(2), msg));
}
#[cfg(not(all(feature = "std", any(windows, all(unix, not(target_os = "haiku"))))))]
fn main() {}
```

## Key Features

* **Zero-Copy Shared Memory IPC**: Write payloads directly into shared memory via `SendGrant` (`LlmpSender::reserve`, `LlmpSender::try_reserve_spare`) or `LlmpSender::send_serialized`, and borrow `&[u8]` slices on receive.
* **Lock-Free & Cache-Line Isolated**: Separates immutable page metadata, writer-hot publication cursors, and receiver refcounts onto distinct cache lines, with bounded refcounted page recycling.
* **Configurable Page Retention**: Choose between `PageRetention::KeepForever`, `PageRetention::PruneWhenDrained`, and (under `std`) `PageRetention::UnlinkAfter`.
* **Local & Multi-Machine Transports**: Supports shared-memory channels, TCP client registration, and broker-to-broker (B2B) proxying.
* **Zero-Copy Broker Hooks**: `LlmpHook`s inspect each message borrowed directly from the client's page, can filter or retag it, and can emit messages or control the broker via `LlmpHookContext`; the broker batches forwards and caps each client at 256 messages per turn for fairness.

## LLMP != LLVM != LLM

It is _not_ related to LLMs, nor to LLVM.
Although it is probably more related to LLVM than LLMs.

## The `LibAFL` Project

The `LibAFL` project is part of [`AFLplusplus`](https://github.com/AFLplusplus) and maintained by

* [Andrea Fioraldi](https://twitter.com/andreafioraldi) <andrea@aflplus.plus>
* [Dominik Maier](https://bsky.app/profile/dmnk.bsky.social) <dominik@aflplus.plus>
* [s1341](https://twitter.com/srubenst1341) <github@shmarya.net>
* [Dongjia Zhang](https://github.com/tokatoka) <toka@aflplus.plus>
* [Addison Crump](https://github.com/addisoncrump) <me@addisoncrump.info>

## Contributing

For bugs, feel free to open issues or contact us directly. Thank you for your support. <3

Even though we will gladly assist you in finishing up your PR, try to

* keep all the crates compiling with *stable* rust (hide the eventual non-stable code under `cfg`s.)
* run `cargo nightly fmt` on your code before pushing
* check the output of `cargo clippy --all` or `./clippy.sh`
* run `cargo build --no-default-features` to check for `no_std` compatibility (and possibly add `#[cfg(feature = "std")]`) to hide parts of your code.

Some parts in this list may sound hard, but don't be afraid to open a PR if you cannot fix them by yourself. We will gladly assist.

#### License

<sup>
Licensed under either of <a href="../LICENSE-APACHE">Apache License, Version
2.0</a> or <a href="../LICENSE-MIT">MIT license</a> at your option.
</sup>

<br>

<sub>
Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
</sub>

<br>

<sub>
Dependencies under more restrictive licenses, such as GPL or AGPL, can be enabled
using the respective feature in each crate when it is present, such as the
'agpl' feature of the libafl crate.
</sub>
