# `LL_MP`: Low Level Message Passing for fast IPC

 <img align="right" src="https://raw.githubusercontent.com/AFLplusplus/Website/main/static/libafl_logo.svg" alt="LibAFL logo" width="250" heigh="250">

This crate provides a low-level message passing (LLMP) mechanism designed for high-performance inter-process communication (IPC), particularly useful in fuzzing scenarios. It leverages shared memory to achieve lock-free communication between processes, minimizing overhead and maximizing throughput.

## How it works

To send new messages, the clients place a new message at the end of their
`client_out_mem`. If the current map is filled up, they place an end of page (`EOP`)
msg and alloc a new [`shmem_providers::ShMem`].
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
also need to create a new [`shmem_providers::ShMem`] each time their bufs are filled up.


## Usage Examples

### Zero-copy channel (`LlmpSender` / `LlmpReceiver`)

```rust,ignore
use libafl_core::ClientId;
use ll_mp::{Flags, LlmpReceiver, LlmpSender, PageRetention, SenderConfig, Tag};
use serde::{Deserialize, Serialize};
use shmem_providers::{ShMemProvider, StdShMemProvider};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MyMessage {
    seq: u64,
    text: String,
}

let mut sp = StdShMemProvider::new().unwrap();
let mut sender = LlmpSender::with_config(
    sp.clone(),
    ClientId(1),
    SenderConfig::new(PageRetention::PruneWhenDrained).with_initial_map_size(64 * 1024),
)
.unwrap();

let shm = sp
    .shmem_from_description(sender.initial_shmem_description())
    .unwrap();
let mut receiver = LlmpReceiver::on_existing_shmem(sp, shm, None).unwrap();

// 1. Safe zero-copy RAII reservation directly in shared memory:
let mut grant = sender.reserve(16).unwrap();
grant[..5].copy_from_slice(b"hello");
grant.commit_len(5, Tag(1), Flags(0)).unwrap();
assert_eq!(receiver.recv_buf().unwrap().unwrap().2, b"hello");

// 2. Zero-copy direct postcard serialization (no intermediate Vec):
let msg = MyMessage {
    seq: 42,
    text: "zero-copy".into(),
};
sender.send_serialized(Tag(2), &msg).unwrap();
let (_cid, tag, _flags, decoded): (_, _, _, MyMessage) =
    receiver.recv_deserialized().unwrap().unwrap();
assert_eq!((tag, decoded), (Tag(2), msg));

// 3. Batched publish (one atomic Release store for the entire batch):
{
    let mut batch = sender.batch();
    batch.send_buf(Tag(3), b"a").unwrap();
    batch.send_buf(Tag(4), b"b").unwrap();
}
assert_eq!(receiver.recv_buf().unwrap().unwrap().2, b"a");
assert_eq!(receiver.recv_buf().unwrap().unwrap().2, b"b");
```

### Broker with zero-copy read-only hook (`ReadOnlyHookFn`)

```rust,ignore
use ll_mp::{BrokerConfig, LlmpBroker, LlmpMsgHookResult, PageRetention, ReadOnlyHookFn, Tag};
use shmem_providers::{ShMemProvider, StdShMemProvider};
use tuple_list::tuple_list;

let sp = StdShMemProvider::new().unwrap();
let hook = ReadOnlyHookFn::new(|_client_id, tag, _flags, _payload: &[u8]| {
    if *tag == Tag(0x1) {
        Ok(LlmpMsgHookResult::Handled)
    } else {
        Ok(LlmpMsgHookResult::ForwardToClients)
    }
});

let mut broker = LlmpBroker::with_config(
    sp,
    tuple_list!(hook),
    BrokerConfig::new(PageRetention::KeepForever).with_signal_handlers(false),
)
.unwrap();
assert!(!broker.broker_once().unwrap());
```

## Key Features

* **Zero-Copy Shared Memory IPC**: Write payloads directly into shared memory via [`SendGrant`] or [`LlmpSender::send_serialized`], inspect messages zero-copy in broker read-only hooks ([`ReadOnlyHookFn`] / [`LlmpHook::IS_READ_ONLY`]), and borrow zero-copy `&[u8]` slices on receive.
* **Lock-Free & Cache-Line Isolated**: Separates immutable page metadata, writer-hot publication cursors, and receiver refcounts onto distinct cache lines, with batched atomic publication (`SendBatch`) and zero-syscall refcounted page recycling.
* **Runtime Configurable**: Configure page sizes, retention policies (`KeepForever`, `PruneWhenDrained`, `UnlinkAfter`), backpressure (`SlowReceiverPolicy`), fairness caps, bind addresses, and per-broker `ShutdownHandle`s at runtime.
* **Local & Multi-Machine Transports**: Supports TCP, Unix domain sockets (`create_attach_to_uds`), and full-duplex broker-to-broker (B2B) proxying.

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
