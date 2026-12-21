use alloc::{format, string::String, vec, vec::Vec};
use core::time::Duration;
use std::thread::sleep;

use libafl_core::ClientId;
use serde::{Deserialize, Serialize};
use serial_test::serial;
use shmem_providers::{ShMem, ShMemProvider, StdShMemProvider};

use super::{
    LlmpClient,
    LlmpConnection::{self, IsBroker, IsClient},
    LlmpPage, LlmpSharedMap, Tag,
};

#[derive(Copy, Clone)]
struct SendPagePtr(*mut LlmpPage);
unsafe impl Send for SendPagePtr {}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_connection() {
    let shmem_provider = StdShMemProvider::new().unwrap();
    let mut broker = match LlmpConnection::on_port(shmem_provider.clone(), 1337).unwrap() {
        IsClient { client: _ } => panic!("Could not bind to port as broker"),
        IsBroker { broker } => broker,
    };

    let mut client = match LlmpConnection::on_port(shmem_provider.clone(), 1337).unwrap() {
        IsBroker { broker: _ } => panic!("Second connect should be a client!"),
        IsClient { client } => client,
    };

    sleep(Duration::from_millis(100));
    broker.broker_once().unwrap();

    let tag: Tag = Tag(0x1337);
    let arr: [u8; 1] = [1_u8];
    client.send_buf(tag, &arr).unwrap();

    unsafe {
        client.to_env("_ENV_TEST").unwrap();
    }
    client = LlmpClient::on_existing_from_env(shmem_provider, "_ENV_TEST").unwrap();

    client.send_buf(tag, &arr).unwrap();

    broker.broker_once().unwrap();
    let (_sender_id, tag2, arr2) = client.recv_buf_blocking().unwrap();
    assert_eq!(tag, tag2);
    assert_eq!(arr[0], arr2[0]);
    assert_eq!(broker.inner.llmp_clients.len(), 2);
}

#[test]
#[cfg_attr(miri, ignore)]
fn test_recv_tcp_msg_truncated_does_not_panic() {
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let result = super::recv_tcp_msg(&mut stream);
        assert!(
            result.is_err(),
            "expected an Err, not a panic, on a truncated message"
        );
    });

    let mut client = TcpStream::connect(addr).unwrap();
    client.write_all(&100u32.to_be_bytes()).unwrap();
    drop(client);

    handle
        .join()
        .expect("recv_tcp_msg must not panic on a truncated message");
}

#[test]
#[cfg_attr(miri, ignore)]
fn test_recv_tcp_msg_rejects_oversized_len() {
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let result = super::recv_tcp_msg(&mut stream);
        assert!(
            result.is_err(),
            "a bogus u32::MAX length prefix must be rejected before allocating"
        );
    });

    let mut client = TcpStream::connect(addr).unwrap();
    client.write_all(&u32::MAX.to_be_bytes()).unwrap();
    handle.join().unwrap();
}

#[test]
#[serial]
#[should_panic(expected = "Map was not priviously initialized at")]
fn test_llmp_assert_uninitialized_map() {
    #[cfg(not(miri))]
    let mut shmem_provider = StdShMemProvider::new().unwrap();
    #[cfg(miri)]
    let mut shmem_provider = shmem_providers::NopShMemProvider::new().unwrap();
    let shmem = shmem_provider.new_shmem(1024).unwrap();
    let map = LlmpSharedMap::existing(shmem);
    drop(map);
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_on_existing_shmem() {
    let mut shmem_provider = StdShMemProvider::new().unwrap();
    let mut broker = match LlmpConnection::on_port(shmem_provider.clone(), 1338).unwrap() {
        IsClient { client: _ } => panic!("Could not bind to port as broker"),
        IsBroker { broker } => broker,
    };

    let client = match LlmpConnection::on_port(shmem_provider.clone(), 1338).unwrap() {
        IsBroker { broker: _ } => panic!("Second connect should be a client!"),
        IsClient { client } => client,
    };

    sleep(Duration::from_millis(100));
    broker.broker_once().unwrap();

    let out_shmem = shmem_provider
        .clone_ref(&client.sender().out_shmems.first().unwrap().shmem)
        .unwrap();
    let broker_shmem = shmem_provider
        .clone_ref(&client.receiver().current_recv_shmem.shmem)
        .unwrap();

    let mut reattached_client =
        LlmpClient::on_existing_shmem(shmem_provider, out_shmem, None, broker_shmem, None).unwrap();

    let tag = Tag(0x4242);
    let payload = [0x42_u8];
    reattached_client.send_buf(tag, &payload).unwrap();

    broker.broker_once().unwrap();
    let (_sender_id, tag2, payload2) = reattached_client.recv_buf_blocking().unwrap();
    assert_eq!(tag, tag2);
    assert_eq!(payload[0], payload2[0]);
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_in_shmem_bounds_edge_cases() {
    use core::mem::size_of;

    use super::{LlmpMsg, LlmpPage};

    let mut shmem_provider = StdShMemProvider::new().unwrap();
    let map_size = 1024;
    let shmem = shmem_provider.new_shmem(map_size).unwrap();
    let map = LlmpSharedMap::new(ClientId(0), shmem);

    let page_ptr = unsafe { map.page().cast_mut().cast::<u8>() };

    #[expect(clippy::cast_ptr_alignment)]
    let valid_msg_ptr = unsafe { page_ptr.add(size_of::<LlmpPage>()).cast::<LlmpMsg>() };
    let valid_msg = unsafe { &mut *valid_msg_ptr };
    valid_msg.buf_len_padded = 64;
    assert!(valid_msg.in_shmem(&map));

    let exact_fit_len = map_size - size_of::<LlmpPage>() - size_of::<LlmpMsg>();
    valid_msg.buf_len_padded = exact_fit_len as u64;
    assert!(valid_msg.in_shmem(&map));

    valid_msg.buf_len_padded = (exact_fit_len + 1) as u64;
    assert!(!valid_msg.in_shmem(&map));

    valid_msg.buf_len_padded = u64::MAX;
    assert!(!valid_msg.in_shmem(&map));

    #[expect(clippy::cast_ptr_alignment)]
    let invalid_header_ptr = unsafe { page_ptr.add(16).cast::<LlmpMsg>() };
    let invalid_msg = unsafe { &mut *invalid_header_ptr };
    invalid_msg.buf_len_padded = 16;
    assert!(!invalid_msg.in_shmem(&map));

    valid_msg.buf_len_padded = 64;
    valid_msg.buf_len = 65;
    assert!(!valid_msg.in_shmem(&map));
    valid_msg.buf_len = 64;
    assert!(valid_msg.in_shmem(&map));
}

#[test]
fn test_llmp_in_shmem_miri() {
    use core::mem::size_of;

    use shmem_providers::NopShMemProvider;

    use super::{BrokerId, Flags, LlmpMsg, LlmpPage, MessageId};

    let mut shmem_provider = NopShMemProvider::new().unwrap();
    let map_size = 1024;
    let shmem = shmem_provider.new_shmem(map_size).unwrap();
    let mut map = LlmpSharedMap::new(ClientId(0), shmem);

    let page_ptr = unsafe { map.page_mut().cast::<u8>() };
    assert_eq!(map.description().size, map_size);

    #[expect(clippy::cast_ptr_alignment)]
    let valid_msg_ptr = unsafe { page_ptr.add(size_of::<LlmpPage>()).cast::<LlmpMsg>() };
    unsafe {
        (*valid_msg_ptr).buf_len = 64;
        (*valid_msg_ptr).buf_len_padded = 64;
    };
    assert!(unsafe { (*valid_msg_ptr).in_shmem(&map) });

    unsafe { (*valid_msg_ptr).buf_len = 65 };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });
    unsafe { (*valid_msg_ptr).buf_len = 64 };

    let exact_fit_len = map_size - size_of::<LlmpPage>() - size_of::<LlmpMsg>();
    unsafe {
        (*valid_msg_ptr).buf_len = exact_fit_len as u64;
        (*valid_msg_ptr).buf_len_padded = exact_fit_len as u64;
    };
    assert!(unsafe { (*valid_msg_ptr).in_shmem(&map) });

    unsafe { (*valid_msg_ptr).buf_len_padded = (exact_fit_len + 1) as u64 };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

    unsafe { (*valid_msg_ptr).buf_len_padded = u64::MAX };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

    unsafe { (*valid_msg_ptr).buf_len_padded = (usize::MAX - size_of::<LlmpMsg>()) as u64 };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

    #[expect(clippy::cast_ptr_alignment)]
    let invalid_header_ptr = unsafe { page_ptr.add(16).cast::<LlmpMsg>() };
    unsafe { (*invalid_header_ptr).buf_len_padded = 16 };
    assert!(!unsafe { (*invalid_header_ptr).in_shmem(&map) });

    let before_page_dummy = LlmpMsg {
        tag: Tag(0),
        sender: ClientId(0),
        broker: BrokerId(0),
        flags: Flags(0),
        message_id: MessageId(0),
        buf_len: 10,
        buf_len_padded: 16,
        buf: [],
    };
    assert!(!before_page_dummy.in_shmem(&map));
}

#[test]
#[cfg(feature = "std")]
fn test_llmp_page_concurrent_receivers() {
    use core::sync::atomic::Ordering;
    use std::thread;

    use shmem_providers::NopShMemProvider;

    use crate::page::{PageInitMode, llmp_page_init, shmem2page_mut};

    let mut shmem_provider = NopShMemProvider::new().unwrap();
    let mut shmem = shmem_provider.new_shmem(1024).unwrap();
    unsafe {
        llmp_page_init(&mut shmem, ClientId(0), None, 0, PageInitMode::Fresh);
    }

    let page_ptr = SendPagePtr(unsafe { shmem2page_mut(&mut shmem) });
    let mut handles = vec![];

    for _ in 0..10 {
        handles.push(thread::spawn(move || {
            let page_ptr = page_ptr;
            let page = page_ptr.0.cast_const();
            for _ in 0..100 {
                unsafe {
                    LlmpPage::receiver_joined(page);
                    LlmpPage::receiver_left(page);
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let page = unsafe { &*page_ptr.0 };
    assert_eq!(page.receivers_joined_count.load(Ordering::Relaxed), 1000);
    assert_eq!(page.receivers_left_count.load(Ordering::Relaxed), 1000);
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_resume_from_offset() {
    let mut shmem_provider = StdShMemProvider::new().unwrap();
    let mut broker = match LlmpConnection::on_port(shmem_provider.clone(), 1339).unwrap() {
        IsClient { client: _ } => panic!("Could not bind to port as broker"),
        IsBroker { broker } => broker,
    };

    let mut client = match LlmpConnection::on_port(shmem_provider.clone(), 1339).unwrap() {
        IsBroker { broker: _ } => panic!("Second connect should be a client!"),
        IsClient { client } => client,
    };

    broker.broker_once().unwrap();

    let tag1 = Tag(0x1111);
    let payload1 = [0x11_u8];
    client.send_buf(tag1, &payload1).unwrap();
    broker.broker_once().unwrap();
    let (_sender_id, _tag, _recv_payload) = client.recv_buf_blocking().unwrap();

    let desc = client.describe().unwrap();
    let out_shmem = shmem_provider
        .clone_ref(&client.sender().out_shmems.first().unwrap().shmem)
        .unwrap();
    let broker_shmem = shmem_provider
        .clone_ref(&client.receiver().current_recv_shmem.shmem)
        .unwrap();

    let mut resumed_client = LlmpClient::on_existing_shmem(
        shmem_provider,
        out_shmem,
        desc.sender.last_message_offset,
        broker_shmem,
        desc.receiver.last_message_offset,
    )
    .unwrap();

    let tag2 = Tag(0x2222);
    let payload2 = [0x22_u8];
    resumed_client.send_buf(tag2, &payload2).unwrap();

    broker.broker_once().unwrap();
    let (_sender_id2, recvd_tag2, recvd_payload2) = resumed_client.recv_buf_blocking().unwrap();
    assert_eq!(tag2, recvd_tag2);
    assert_eq!(payload2[0], recvd_payload2[0]);
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_eop_page_rollover() {
    use crate::{LlmpReceiver, LlmpSender};

    let mut shmem_provider = StdShMemProvider::new().unwrap();
    let mut sender = LlmpSender::new(
        shmem_provider.clone(),
        ClientId(0),
        crate::PageRetention::PruneWhenDrained,
    )
    .unwrap();
    let sender_shmem = shmem_provider
        .clone_ref(&sender.out_shmems.first().unwrap().shmem)
        .unwrap();
    let mut receiver = LlmpReceiver::on_existing_shmem(shmem_provider, sender_shmem, None).unwrap();

    let msg_tag = Tag(0xABC);
    let large_buf = vec![0x42_u8; 120];

    for i in 0..5 {
        let mut buf = large_buf.clone();
        buf[0] = i;
        sender.send_buf(msg_tag, &buf).unwrap();
    }

    for i in 0..5 {
        let msg = unsafe { receiver.recv() }
            .unwrap()
            .expect("Should receive message");
        let slice = unsafe { crate::LlmpMsg::as_slice_raw(msg) };
        assert_eq!(slice[0], i);
        assert_eq!(unsafe { (*msg).tag }, msg_tag);
    }
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_describe_handoff_across_eop() {
    use core::sync::atomic::Ordering;

    use crate::{LlmpReceiver, LlmpSender};

    let mut shmem_provider = StdShMemProvider::new().unwrap();
    let mut sender = LlmpSender::new(
        shmem_provider.clone(),
        ClientId(0),
        crate::PageRetention::PruneWhenDrained,
    )
    .unwrap();
    let first_map_size = sender.out_shmems[0].map_size;
    let sender_shmem = shmem_provider
        .clone_ref(&sender.out_shmems[0].shmem)
        .unwrap();
    let mut receiver =
        LlmpReceiver::on_existing_shmem(shmem_provider.clone(), sender_shmem, None).unwrap();

    let tag = Tag(0xDEF);
    sender.send_buf(tag, b"first").unwrap();
    let desc = receiver.describe().unwrap();

    let second_payload = vec![0x55_u8; first_map_size];
    sender.send_buf(tag, &second_payload).unwrap();
    assert_eq!(sender.out_shmems.len(), 2);

    assert_eq!(receiver.recv_buf().unwrap().unwrap().2, b"first");
    assert_eq!(
        receiver.recv_buf().unwrap().unwrap().2,
        second_payload.as_slice()
    );
    unsafe {
        let page0 = sender.out_shmems[0].page();
        assert_eq!((*page0).receivers_joined_count.load(Ordering::Acquire), 1);
        assert_eq!((*page0).receivers_left_count.load(Ordering::Acquire), 0);
    }

    let mut restored = LlmpReceiver::on_existing_from_description(shmem_provider, &desc).unwrap();
    assert_eq!(restored.recv_buf().unwrap().unwrap().2, b"first");
    assert_eq!(
        restored.recv_buf().unwrap().unwrap().2,
        second_payload.as_slice()
    );
    unsafe {
        let page0 = sender.out_shmems[0].page();
        assert_eq!((*page0).receivers_joined_count.load(Ordering::Acquire), 1);
        assert_eq!((*page0).receivers_left_count.load(Ordering::Acquire), 1);
        sender.prune_old_pages().unwrap();
    }
    assert_eq!(sender.out_shmems.len(), 1);

    drop(receiver);
    drop(restored);
    unsafe {
        let page1 = sender.out_shmems[0].page();
        assert_eq!((*page1).receivers_joined_count.load(Ordering::Acquire), 2);
        assert_eq!((*page1).receivers_left_count.load(Ordering::Acquire), 2);
    }
}

#[test]
fn test_llmp_bounds_and_sender_lifecycle() {
    use core::mem::size_of;

    use shmem_providers::NopShMemProvider;

    use crate::{
        BrokerId, Flags, LLMP_FLAG_INITIALIZED, LLMP_PAGE_HEADER_LEN, LLMP_TAG_END_OF_PAGE,
        LlmpMsg, LlmpSender, PAGE_DEINITIALIZED_MAGIC, llmp_msg_in_map, llmp_next_msg_ptr_checked,
        llmp_page_messages_mut_ptr,
    };

    let mut sp = NopShMemProvider::new().unwrap();
    let mut sender =
        LlmpSender::new(sp, ClientId(1), crate::PageRetention::PruneWhenDrained).unwrap();
    assert!(!sender.safe_to_unmap());
    assert!(sender.reserve(usize::MAX / 2).is_err());

    sender.send_buf(Tag(0x1337), &[1, 2, 3, 4]).unwrap();
    let last = sender.last_msg_sent;
    let off = unsafe { sender.out_shmems[0].msg_to_offset(last).unwrap() };
    let rt = sender.out_shmems[0].msg_from_offset(off).unwrap();
    assert_eq!(rt.cast_const(), last);
    assert_eq!(
        unsafe { (*rt).try_as_slice(&sender.out_shmems[0]).unwrap() },
        &[1, 2, 3, 4]
    );

    let saved_ptr = sender.next_msg_ptr;
    let grant = sender.reserve(128).unwrap();
    assert!(
        grant
            .commit_len(256, Tag(0x2222), LLMP_FLAG_INITIALIZED)
            .is_err()
    );
    assert_eq!(sender.next_msg_ptr, saved_ptr);

    let mut grant = sender.reserve(128).unwrap();
    grant[..16].fill(0xAB);
    grant
        .commit_len(16, Tag(0x2223), LLMP_FLAG_INITIALIZED)
        .unwrap();
    assert_eq!(
        unsafe { (*sender.last_msg_sent).buf_len },
        16,
        "commit_len should shrink recorded buf_len"
    );

    let after_commit = sender.next_msg_ptr;
    let grant = sender.reserve(32).unwrap();
    grant.cancel();
    assert_eq!(sender.next_msg_ptr, after_commit);

    let grant = sender.reserve(32).unwrap();
    #[expect(clippy::forget_non_drop)]
    core::mem::forget(grant);
    assert_eq!(sender.next_msg_ptr, after_commit);

    unsafe { sender.reset() };
    let reset_ptr = sender.next_msg_ptr;
    {
        let _grant = sender.reserve(32).unwrap();
    }
    assert_eq!(sender.next_msg_ptr, reset_ptr);

    let map_size = 1024;
    let mut map = LlmpSharedMap::new(ClientId(0), sp.new_shmem(map_size).unwrap());
    let page_size = (map_size - LLMP_PAGE_HEADER_LEN) as u64;
    let msg_sz = size_of::<LlmpMsg>() as u64;
    assert!(map.msg_from_offset(1).is_err());
    assert!(map.msg_from_offset(page_size).is_err());
    assert!(map.msg_from_offset(page_size - msg_sz + 1).is_err());
    assert!(map.msg_from_offset(page_size - msg_sz).is_ok());
    unsafe {
        let page = map.page_mut();
        assert!(!llmp_msg_in_map(&map, page.byte_add(16).cast::<LlmpMsg>()));
        let tail = page
            .byte_add(map_size - size_of::<LlmpMsg>() - 8)
            .cast::<LlmpMsg>();
        (*tail).buf_len = 8;
        (*tail).buf_len_padded = 8;
        assert!((*tail).in_shmem(&map));

        let first = llmp_page_messages_mut_ptr(map.page_mut());
        (*first).buf_len = 16;
        (*first).buf_len_padded = 16;
        LlmpMsg::as_slice_mut_raw(first)[0] = 42;
        assert_eq!(LlmpMsg::as_slice_raw(first)[0], 42);
        assert!(llmp_next_msg_ptr_checked(&mut map, first, map_size + 1).is_err());
        (*first).buf_len_padded = u64::MAX;
        assert!(llmp_next_msg_ptr_checked(&mut map, first, 16).is_err());
        (*first).buf_len_padded = 1;
        assert!(llmp_next_msg_ptr_checked(&mut map, first, size_of::<LlmpMsg>()).is_err());
    }

    // Recycled page resets stale `broker`/`flags` on commit.
    let mut dirty = LlmpSharedMap::new(ClientId(7), sp.new_shmem(4096).unwrap());
    unsafe {
        let first = llmp_page_messages_mut_ptr(dirty.page_mut());
        (*first).broker = BrokerId(0xDEAD);
        (*first).flags = Flags(0x7);
        (*dirty.page_mut())
            .magic
            .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
        LlmpPage::receiver_joined(dirty.page_mut());
        LlmpPage::receiver_left(dirty.page_mut());
    }
    let mut recycle =
        LlmpSender::new(sp, ClientId(7), crate::PageRetention::PruneWhenDrained).unwrap();
    let crate::RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut recycle.retention
    else {
        panic!("expected PruneWhenDrained");
    };
    unused_shmem_cache.push(dirty);
    unsafe {
        recycle.out_shmems[0] = recycle.new_or_unused_shmem(ClientId(7), 2, 1024).unwrap();
        recycle.sync_active_page_for_test(0);
        recycle.current_msg_id = 0;
        let mut grant = recycle.reserve(8).unwrap();
        grant.fill(0x5A);
        grant.commit(Tag(0x3333)).unwrap();
        let fresh = recycle.last_msg_sent;
        assert_eq!(
            ((*fresh).broker, (*fresh).flags),
            (BrokerId(0), LLMP_FLAG_INITIALIZED)
        );
    }

    // Reattaching with `None` offset on a non-empty page must not overwrite msg 1 on EOP.
    let m = LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap());
    let mut s1 = LlmpSender::on_existing_shmem(sp, m.shmem, None).unwrap();
    s1.send_buf(Tag(0x1111), &[0x42; 8]).unwrap();
    s1.sync_page_header();
    let mut s2 =
        LlmpSender::on_existing_shmem(sp, s1.out_shmems.pop().unwrap().shmem, None).unwrap();
    unsafe {
        let eop = s2.alloc_eop().unwrap();
        let msg1 = llmp_page_messages_mut_ptr(s2.out_shmems[0].page_mut());
        assert_ne!(eop, msg1);
        assert_eq!((*msg1).tag, Tag(0x1111));
        assert_eq!(
            ((*eop).tag, (*eop).message_id.0),
            (LLMP_TAG_END_OF_PAGE, (*msg1).message_id.0 + 1)
        );
    }
}

#[test]
#[should_panic(expected = "The receiver/broker could not process our sent llmp messages in time")]
fn test_llmp_prune_slow_receiver_panics() {
    use shmem_providers::NopShMemProvider;

    use crate::{EOP_MSG_SIZE, LLMP_CFG_MAX_PENDING_UNREAD_PAGES, LlmpSender};

    let mut sp = NopShMemProvider::new().unwrap();
    let mut sender =
        LlmpSender::new(sp, ClientId(0), crate::PageRetention::PruneWhenDrained).unwrap();
    sender.out_shmems = (0..=LLMP_CFG_MAX_PENDING_UNREAD_PAGES)
        .map(|_| LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap()))
        .collect();
    let size_total = unsafe { (*sender.out_shmems.last().unwrap().page()).size_total };
    sender.sync_active_page_for_test(size_total - EOP_MSG_SIZE);
    sender.reserve(16).unwrap();
}

#[test]
fn test_llmp_slow_receiver_return_error_policy() {
    use shmem_providers::NopShMemProvider;

    use crate::{EOP_MSG_SIZE, LlmpSender, PageRetention, SenderConfig, SlowReceiverPolicy};

    let mut sp = NopShMemProvider::new().unwrap();
    let cfg = SenderConfig::new(PageRetention::PruneWhenDrained)
        .with_initial_map_size(4096)
        .with_max_pending_unread_pages(2)
        .with_slow_receiver_policy(SlowReceiverPolicy::ReturnError);
    let mut sender = LlmpSender::with_config(sp, ClientId(0), cfg).unwrap();
    sender.out_shmems = (0..=2)
        .map(|_| LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap()))
        .collect();
    let size_total = unsafe { (*sender.out_shmems.last().unwrap().page()).size_total };
    sender.sync_active_page_for_test(size_total - EOP_MSG_SIZE);
    assert!(sender.reserve(16).is_err());
}

#[test]
fn test_llmp_page_reuse_ordering() {
    use core::sync::atomic::Ordering;

    use shmem_providers::NopShMemProvider;

    use crate::{LLMP_TAG_UNSET, LlmpSender, PAGE_DEINITIALIZED_MAGIC, llmp_page_messages_mut_ptr};

    let mut sp = NopShMemProvider::new().unwrap();
    let mut sender =
        LlmpSender::new(sp, ClientId(0), crate::PageRetention::PruneWhenDrained).unwrap();
    let active = SendPagePtr(unsafe { sender.out_shmems[0].page_mut() });
    let mut cached = LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap());
    cached.mark_safe_to_unmap();
    let cached_ptr = SendPagePtr(unsafe { cached.page_mut() });
    unsafe {
        (*cached_ptr.0)
            .magic
            .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
    };
    let crate::RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut sender.retention
    else {
        panic!("expected PruneWhenDrained sender");
    };
    unused_shmem_cache.push(cached);

    std::thread::scope(|s| {
        s.spawn(move || unsafe {
            let (active, cached_ptr) = (active, cached_ptr);
            LlmpPage::receiver_joined(active.0.cast_const());
            assert_eq!(
                (*llmp_page_messages_mut_ptr(cached_ptr.0)).tag,
                LLMP_TAG_UNSET
            );
            LlmpPage::receiver_left(cached_ptr.0.cast_const());
        });
        unsafe {
            (*active.0).size_used = 64;
            (*active.0).max_alloc_size = 64;
            while (*cached_ptr.0).receivers_left_count.load(Ordering::Relaxed) == 0 {
                core::hint::spin_loop();
            }
            let reused = sender.new_or_unused_shmem(ClientId(0), 2, 512).unwrap();
            assert_eq!(reused.page(), cached_ptr.0.cast_const());
            assert!(matches!(
                &sender.retention,
                crate::RetentionState::PruneWhenDrained { unused_shmem_cache }
                    if unused_shmem_cache.is_empty()
            ));
        }
    });
}

#[test]
fn test_llmp_broker_hooks_and_forwarding() {
    use core::{mem::size_of, num::NonZeroUsize};

    use shmem_providers::NopShMemProvider;
    use tuple_list::tuple_list;

    use crate::{
        Broker, Flags, LLMP_TAG_CLIENT_EXIT, LlmpBroker, LlmpBrokerInner, LlmpHook, LlmpMsg,
        LlmpMsgHookResult, LlmpReceiver, LlmpSender,
    };

    #[derive(Debug)]
    struct TestHook;
    impl<SHM: ShMem, SP: ShMemProvider<ShMem = SHM>> LlmpHook<SHM, SP> for TestHook {
        fn on_new_message(
            &mut self,
            inner: &mut LlmpBrokerInner<SHM, SP>,
            _client_id: ClientId,
            tag: &mut Tag,
            flags: &mut Flags,
            msg: &mut [u8],
            _new_msgs: &mut Vec<(Tag, Flags, Vec<u8>)>,
        ) -> Result<LlmpMsgHookResult, libafl_core::Error> {
            match *tag {
                Tag(0x1) => Ok(LlmpMsgHookResult::Handled),
                Tag(0x10) => {
                    let extra = LlmpSharedMap::new(
                        ClientId(99),
                        inner.shmem_provider.new_shmem(1024).unwrap(),
                    );
                    inner.register_client(extra);
                    *tag = Tag(0x20);
                    *flags = Flags(0x3);
                    msg[0] ^= 0xFF;
                    Ok(LlmpMsgHookResult::ForwardToClients)
                }
                Tag(0x30) => {
                    *inner = LlmpBrokerInner::new(inner.shmem_provider.clone()).unwrap();
                    msg.reverse();
                    Ok(LlmpMsgHookResult::ForwardToClients)
                }
                _ => Ok(LlmpMsgHookResult::ForwardToClients),
            }
        }
    }

    let sp = NopShMemProvider::new().unwrap();
    let mut broker = LlmpBroker::new(sp, tuple_list!(TestHook)).unwrap();
    let mut s0 = LlmpSender::new(sp, ClientId(1), crate::PageRetention::KeepForever).unwrap();
    s0.send_buf(LLMP_TAG_CLIENT_EXIT, &[]).unwrap();
    s0.send_buf(Tag(0x1), &[0xAA]).unwrap();
    s0.send_buf(Tag(0x10), &[0xAA]).unwrap();
    unsafe {
        let last = s0.last_msg_sent;
        let after = last
            .cast_mut()
            .cast::<u8>()
            .add(size_of::<LlmpMsg>() + (*last).buf_len_padded as usize);
        core::ptr::write_bytes(after, 0xFE, 16);
    }
    let mut idle = LlmpSender::new(sp, ClientId(2), crate::PageRetention::KeepForever).unwrap();
    for s in [&mut s0, &mut idle] {
        let rx =
            LlmpReceiver::on_existing_shmem(sp, s.out_shmems.pop().unwrap().shmem, None).unwrap();
        broker.inner_mut().add_client(rx);
    }
    assert!(broker.broker_once().unwrap());
    unsafe {
        let fwd = broker.inner().llmp_out.last_msg_sent;
        let tail = core::slice::from_raw_parts(
            fwd.cast::<u8>().add(size_of::<LlmpMsg>() + 1),
            (*fwd).buf_len_padded as usize - 1,
        );
        assert!(tail.iter().all(|&b| b == 0));
    }
    let mut out_rx = LlmpReceiver::on_existing_shmem(
        sp,
        broker.inner_mut().llmp_out.out_shmems.pop().unwrap().shmem,
        None,
    )
    .unwrap();
    assert_eq!(
        out_rx.recv_buf_with_flags().unwrap().unwrap(),
        (ClientId(1), Tag(0x20), Flags(0x3), &[0x55][..])
    );

    let mut broker2 = LlmpBroker::new(sp, tuple_list!(TestHook)).unwrap();
    let mut s1 = LlmpSender::new(sp, ClientId(3), crate::PageRetention::KeepForever).unwrap();
    s1.send_buf(Tag(0x30), &[1, 2, 3, 4]).unwrap();
    let _id = broker2
        .inner_mut()
        .register_client(LlmpSharedMap::existing(s1.out_shmems.pop().unwrap().shmem));
    assert!(broker2.broker_once().unwrap());
    let mut out_rx2 = LlmpReceiver::on_existing_shmem(
        sp,
        broker2.inner_mut().llmp_out.out_shmems.pop().unwrap().shmem,
        None,
    )
    .unwrap();
    assert_eq!(out_rx2.recv_buf().unwrap().unwrap().2, &[4, 3, 2, 1]);

    let mut broker3 = LlmpBroker::new(sp, tuple_list!()).unwrap();
    broker3.set_exit_after(NonZeroUsize::new(1).unwrap());
    let mut s2 = LlmpSender::new(sp, ClientId(0), crate::PageRetention::KeepForever).unwrap();
    LlmpBrokerInner::announce_client_exit(&mut s2, ClientId(0)).unwrap();
    let rx2 =
        LlmpReceiver::on_existing_shmem(sp, s2.out_shmems.pop().unwrap().shmem, None).unwrap();
    broker3.inner_mut().add_client(rx2);
    broker3.loop_forever(None);
    assert!(!broker3.has_clients());
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_eop_rollover_and_reattach() {
    use core::sync::atomic::Ordering;

    use tuple_list::tuple_list;

    use crate::{LLMP_CFG_INITIAL_MAP_SIZE, LlmpBroker, LlmpReceiver, LlmpSender};

    let mut sp = StdShMemProvider::new().unwrap();
    let half_plus = vec![0x42u8; (LLMP_CFG_INITIAL_MAP_SIZE / 2) + 1024];

    let mut s_block =
        LlmpSender::new(sp.clone(), ClientId(0), crate::PageRetention::KeepForever).unwrap();
    let desc0 = s_block.initial_shmem_description();
    unsafe { s_block.handle_out_eop(0).unwrap() };
    let waiter = std::thread::spawn(move || unsafe {
        let mut bg = StdShMemProvider::new().unwrap();
        let shm = bg.shmem_from_description(desc0).unwrap();
        let mut rx = LlmpReceiver::on_existing_shmem(bg, shm, None).unwrap();
        assert_eq!((*rx.recv_blocking().unwrap()).tag, Tag(0x7777));
    });
    while unsafe {
        (*s_block.out_shmems[1].page())
            .receivers_joined_count
            .load(Ordering::Acquire)
    } == 0
    {
        core::hint::spin_loop();
    }
    s_block.send_buf(Tag(0x7777), &[0x99]).unwrap();
    waiter.join().unwrap();

    let mut broker = LlmpBroker::with_page_retention(
        sp.clone(),
        tuple_list!(),
        crate::PageRetention::PruneWhenDrained,
    )
    .unwrap();
    let init_bcast = LlmpSharedMap::existing(
        sp.clone_ref(&broker.inner().llmp_out.out_shmems[0].shmem)
            .unwrap(),
    );
    let mut client = LlmpClient::new(sp.clone(), init_bcast, ClientId(1)).unwrap();
    let _keep = sp.clone_ref(&client.sender().out_shmems[0].shmem).unwrap();
    for round in 0..6u8 {
        let cdesc = client.describe().unwrap();
        drop(client);
        broker.inner_mut().send_buf(Tag(0x500), &[round]).unwrap();
        client = LlmpClient::existing_client_from_description(sp.clone(), &cdesc).unwrap();
        unsafe {
            let page = client.receiver().current_recv_shmem.page();
            assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 1);
            assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 0);
        }
        assert_eq!(client.recv_buf().unwrap().unwrap().2, &[round]);
        broker.inner_mut().send_buf(Tag(0x501), &half_plus).unwrap();
        assert_eq!(client.recv_buf().unwrap().unwrap().2.len(), half_plus.len());
    }

    let mut bcast = LlmpBroker::with_page_retention(
        sp.clone(),
        tuple_list!(),
        crate::PageRetention::PruneWhenDrained,
    )
    .unwrap();
    let p0 = bcast.inner().initial_shmem_description();
    let mut fast =
        LlmpReceiver::on_existing_shmem(sp.clone(), sp.shmem_from_description(p0).unwrap(), None)
            .unwrap();
    let mut slow =
        LlmpReceiver::on_existing_shmem(sp.clone(), sp.shmem_from_description(p0).unwrap(), None)
            .unwrap();
    for t in [Tag(0x101), Tag(0x102), Tag(0x103)] {
        bcast.inner_mut().send_buf(t, &half_plus).unwrap();
        assert_eq!(fast.recv_buf().unwrap().unwrap().1, t);
    }
    assert!(matches!(
        &bcast.inner().llmp_out.retention,
        crate::RetentionState::PruneWhenDrained { unused_shmem_cache }
            if unused_shmem_cache.is_empty()
    ));
    for t in [Tag(0x101), Tag(0x102), Tag(0x103)] {
        assert_eq!(slow.recv_buf().unwrap().unwrap().1, t);
    }

    let mut p2p = LlmpClient::new_p2p(sp.clone(), ClientId(8)).unwrap();
    for i in 0..8u32 {
        p2p.send_buf(Tag(0x4400 + i), &half_plus).unwrap();
        assert_eq!(p2p.recv_buf().unwrap().unwrap().1, Tag(0x4400 + i));
    }
    let off = p2p.receiver().describe().unwrap().last_message_offset;
    let shm2 = sp
        .clone_ref(&p2p.receiver().current_recv_shmem.shmem)
        .unwrap();
    let mut rx2 = LlmpReceiver::on_existing_shmem(sp, shm2, off).unwrap();
    unsafe {
        let page = rx2.current_recv_shmem.page();
        assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 2);
    }
    p2p.send_buf(Tag(0x5555), &[9u8]).unwrap();
    assert_eq!(p2p.recv_buf().unwrap().unwrap().1, Tag(0x5555));
    assert_eq!(rx2.recv_buf().unwrap().unwrap().1, Tag(0x5555));
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_tcp_listener_ids() {
    use tuple_list::tuple_list;

    use crate::{Listener, LlmpBroker, transport::tcp_bind};

    let mut sp = StdShMemProvider::new().unwrap();
    let l1 = tcp_bind(0).unwrap();
    let p1 = l1.local_addr().unwrap().port();
    let mut broker = LlmpBroker::new(sp.clone(), tuple_list!()).unwrap();
    broker
        .inner_mut()
        .launch_listener(Listener::Tcp(l1))
        .unwrap();

    let mut c1 = LlmpClient::create_attach_to_tcp(sp.clone(), p1).unwrap();
    assert_eq!(c1.sender().id(), ClientId(1));
    let b2b_map = LlmpSharedMap::new(ClientId(2), sp.new_shmem(4096).unwrap());
    assert_eq!(broker.inner_mut().register_client(b2b_map), ClientId(2));

    let l2 = tcp_bind(0).unwrap();
    let p2 = l2.local_addr().unwrap().port();
    broker
        .inner_mut()
        .launch_listener(Listener::Tcp(l2))
        .unwrap();
    let c2 = LlmpClient::create_attach_to_tcp(sp, p2).unwrap();
    assert_eq!(c2.sender().id(), ClientId(4));

    c1.send_buf(Tag(0xBEEF), b"hi").unwrap();
    while broker.inner().llmp_clients.len() < 5 {
        broker.broker_once().unwrap();
        std::thread::yield_now();
    }
    assert!(broker.inner().llmp_clients.iter().map(|c| c.id.0).eq(0..5));
    assert_eq!(broker.inner().num_clients_seen, 5);
    broker.broker_once().unwrap();
    assert_eq!(
        c1.recv_buf().unwrap().unwrap(),
        (ClientId(1), Tag(0xBEEF), b"hi".as_slice())
    );
}

#[test]
fn test_send_grant_batch_and_zero_copy_serde() {
    use crate::{Flags, LlmpReceiver, LlmpSender, PageRetention, SenderConfig};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct EventPayload {
        id: u64,
        label: String,
        data: Vec<u8>,
    }

    let mut sp = crate::unlink_tests::InMemShMemProvider::new().unwrap();
    let cfg = SenderConfig::new(PageRetention::PruneWhenDrained).with_initial_map_size(4096);
    let mut sender = LlmpSender::with_config(sp.clone(), ClientId(7), cfg).unwrap();
    let shm = sp
        .shmem_from_description(sender.initial_shmem_description())
        .unwrap();
    let mut rx = LlmpReceiver::on_existing_shmem(sp, shm, None).unwrap();

    // 1. Reserve + drop cancels cleanly without advancing message stream.
    {
        let mut grant = sender.reserve(128).unwrap();
        grant[0] = 0xAA;
        grant.cancel();
    }
    assert!(rx.recv_buf().unwrap().is_none());

    // 2. Reserve + commit_len shrinks cleanly.
    let mut grant = sender.reserve(128).unwrap();
    grant[..5].copy_from_slice(b"hello");
    grant.commit_len(5, Tag(0x10), Flags(0x2)).unwrap();
    assert_eq!(
        rx.recv_buf_with_flags().unwrap().unwrap(),
        (ClientId(7), Tag(0x10), Flags(0x2), b"hello".as_slice())
    );

    // 3. Zero-copy direct postcard serialization (both fast path and EOP rollover path).
    let small = EventPayload {
        id: 42,
        label: "fast".into(),
        data: vec![1, 2, 3],
    };
    let written = sender.send_serialized(Tag(0x20), &small).unwrap();
    assert!(written > 0);
    let (cid, tag, _flags, decoded): (_, _, _, EventPayload) =
        rx.recv_deserialized().unwrap().unwrap();
    assert_eq!((cid, tag, decoded), (ClientId(7), Tag(0x20), small));

    // Oversized payload triggers EOP rollover via SizeCounter without heap staging.
    let huge = EventPayload {
        id: 99,
        label: "rollover".into(),
        data: vec![0x5A; 8192],
    };
    sender.send_serialized(Tag(0x21), &huge).unwrap();
    let (_cid, tag, _flags, decoded): (_, _, _, EventPayload) =
        rx.recv_deserialized().unwrap().unwrap();
    assert_eq!((tag, decoded), (Tag(0x21), huge));

    // 4. Batched send publishes all messages atomically on flush/drop.
    {
        let mut batch = sender.batch();
        for i in 0..8u8 {
            batch.send_buf(Tag(0x30 + u32::from(i)), &[i; 16]).unwrap();
        }
        // Nothing published before flush!
        assert!(rx.recv_buf().unwrap().is_none());
        batch.flush();
    }
    for i in 0..8u8 {
        let (_cid, tag, buf) = rx.recv_buf().unwrap().unwrap();
        assert_eq!(tag, Tag(0x30 + u32::from(i)));
        assert_eq!(buf, &[i; 16]);
    }
    assert!(rx.recv_buf().unwrap().is_none());
}

#[test]
fn test_read_only_hook_fn_fairness_and_shutdown_handle() {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use tuple_list::tuple_list;

    use crate::{
        BrokerConfig, LlmpBroker, LlmpMsgHookResult, LlmpReceiver, LlmpSender, PageRetention,
        ReadOnlyHookFn, SenderConfig,
    };

    let seen = Arc::new(AtomicUsize::new(0));
    let seen_c = Arc::clone(&seen);
    let hook = ReadOnlyHookFn::new(move |_cid, tag, _flags, payload| {
        seen_c.fetch_add(1, Ordering::Relaxed);
        if *tag == Tag(0x1) {
            assert_eq!(payload, b"drop-me");
            Ok(LlmpMsgHookResult::Handled)
        } else {
            Ok(LlmpMsgHookResult::ForwardToClients)
        }
    });

    let mut sp = crate::unlink_tests::InMemShMemProvider::new().unwrap();
    let cfg = BrokerConfig::new(PageRetention::KeepForever)
        .with_initial_map_size(16 * 1024)
        .with_max_msgs_per_client_turn(2)
        .with_signal_handlers(false);
    let mut broker = LlmpBroker::with_config(sp.clone(), tuple_list!(hook), cfg).unwrap();
    let shutdown = broker.shutdown_handle();
    assert!(!shutdown.is_shutting_down());

    let sender_cfg = SenderConfig::new(PageRetention::PruneWhenDrained).with_initial_map_size(4096);
    let mut s1 = LlmpSender::with_config(sp.clone(), ClientId(1), sender_cfg).unwrap();
    let mut s2 = LlmpSender::with_config(sp.clone(), ClientId(2), sender_cfg).unwrap();
    let rx1 = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(s1.initial_shmem_description())
            .unwrap(),
        None,
    )
    .unwrap();
    let rx2 = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(s2.initial_shmem_description())
            .unwrap(),
        None,
    )
    .unwrap();
    broker.inner_mut().add_client(rx1);
    broker.inner_mut().add_client(rx2);

    let bcast_shm = sp
        .shmem_from_description(broker.inner().initial_shmem_description())
        .unwrap();
    let mut bcast_rx = LlmpReceiver::on_existing_shmem(sp, bcast_shm, None).unwrap();

    // Client 1 sends 4 messages (2 handled + 2 forwarded); Client 2 sends 1 forwarded message.
    // With fairness budget = 2, pass 1 processes 2 from Client 1 AND 1 from Client 2!
    s1.send_buf(Tag(0x1), b"drop-me").unwrap();
    s1.send_buf(Tag(0x2), b"c1-a").unwrap();
    s1.send_buf(Tag(0x1), b"drop-me").unwrap();
    s1.send_buf(Tag(0x2), b"c1-b").unwrap();
    s2.send_buf(Tag(0x3), b"c2-a").unwrap();

    assert!(broker.broker_once().unwrap());
    assert_eq!(seen.load(Ordering::Relaxed), 3);
    let mut got = Vec::new();
    while let Some((_, tag, buf)) = bcast_rx.recv_buf().unwrap() {
        got.push((tag, buf.to_vec()));
    }
    assert_eq!(
        got,
        vec![(Tag(0x2), b"c1-a".to_vec()), (Tag(0x3), b"c2-a".to_vec())]
    );

    // Second pass finishes Client 1's remaining 2 messages.
    assert!(broker.broker_once().unwrap());
    assert_eq!(seen.load(Ordering::Relaxed), 5);
    assert_eq!(bcast_rx.recv_buf().unwrap().unwrap().2, b"c1-b");

    // Per-broker shutdown handle cleanly exits `try_loop_forever`.
    shutdown.shutdown();
    broker.try_loop_forever(None).unwrap();
    assert!(matches!(
        bcast_rx.recv_buf(),
        Err(libafl_core::Error::ShuttingDown)
    ));
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_uds_broker_and_full_duplex_b2b_latency() {
    use std::{net::TcpListener, time::Instant};

    use tuple_list::tuple_list;

    use crate::{BrokerConfig, LlmpBroker, LlmpClient, LlmpSender, PageRetention};

    // 1. Unix domain socket broker + client + sender-only attach.
    let uds_path = std::env::temp_dir().join(format!("llmp_uds_test_{}.sock", std::process::id()));
    let sp = StdShMemProvider::new().unwrap();
    let cfg = BrokerConfig::new(PageRetention::KeepForever).with_signal_handlers(false);
    let mut uds_broker =
        LlmpBroker::create_attach_to_uds(sp.clone(), tuple_list!(), &uds_path, cfg).unwrap();

    let mut uds_sender = LlmpSender::create_attach_to_uds(sp.clone(), &uds_path).unwrap();
    let mut uds_client = LlmpClient::create_attach_to_uds(sp.clone(), &uds_path).unwrap();

    uds_sender.send_buf(Tag(0x70), b"over-uds").unwrap();
    let mut received = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !received && Instant::now() < deadline {
        uds_broker.broker_once().unwrap();
        if let Some((_, tag, buf)) = uds_client.recv_buf().unwrap() {
            assert_eq!(tag, Tag(0x70));
            assert_eq!(buf, b"over-uds");
            received = true;
        }
        std::thread::yield_now();
    }
    assert!(received, "expected message via UDS broker");
    drop(uds_broker);
    assert!(!uds_path.exists(), "UDS broker drop should unlink socket");

    // 2. Full-duplex B2B forwarding must complete in milliseconds (not the old 3s stall!).
    let tcp_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_l.local_addr().unwrap().port();
    drop(tcp_l);

    let mut broker_a = LlmpBroker::create_attach_to_tcp(sp.clone(), tuple_list!(), port).unwrap();
    let mut broker_b = LlmpBroker::new(sp.clone(), tuple_list!()).unwrap();
    broker_b
        .inner_mut()
        .connect_b2b(("127.0.0.1", port))
        .unwrap();

    let mut client_a = LlmpClient::create_attach_to_tcp(sp.clone(), port).unwrap();
    let mut rx_b = crate::LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.clone()
            .shmem_from_description(broker_b.inner().initial_shmem_description())
            .unwrap(),
        None,
    )
    .unwrap();

    // Wait for both B2B endpoints and client_a to register.
    let t0 = Instant::now();
    client_a.send_buf(Tag(0x88), b"b2b-fast").unwrap();
    let mut got_on_b = false;
    while !got_on_b && t0.elapsed() < Duration::from_secs(1) {
        broker_a.broker_once().unwrap();
        broker_b.broker_once().unwrap();
        if let Some((_, tag, flags, buf)) = rx_b.recv_buf_with_flags().unwrap()
            && tag == Tag(0x88)
        {
            assert_eq!(buf, b"b2b-fast");
            assert_eq!(flags & crate::LLMP_FLAG_FROM_B2B, crate::LLMP_FLAG_FROM_B2B);
            got_on_b = true;
        }
        std::thread::yield_now();
    }
    assert!(
        got_on_b,
        "full-duplex B2B should forward in well under 1s (elapsed: {:?})",
        t0.elapsed()
    );
}

#[test]
fn test_sender_size_used_persisted_without_describe() {
    use crate::{LlmpReceiver, LlmpSender, PageRetention, SenderConfig};

    let mut sp = StdShMemProvider::new().unwrap();
    let mut sender = LlmpSender::with_config(
        sp.clone(),
        ClientId(1),
        SenderConfig::new(PageRetention::PruneWhenDrained).with_initial_map_size(64 * 1024),
    )
    .unwrap();
    let desc = sender.initial_shmem_description();
    let rx_shm = sp.shmem_from_description(desc).unwrap();
    let mut rx = LlmpReceiver::on_existing_shmem(sp.clone(), rx_shm, None).unwrap();

    // Send messages without calling `describe()` or `to_env()`.
    sender.send_buf(Tag(1), b"one").unwrap();
    sender.send_buf(Tag(2), b"two").unwrap();
    {
        let mut batch = sender.batch();
        batch.send_buf(Tag(3), b"three").unwrap();
    }
    // Simulate crash/OOM recovery: forget without describe(), reattach via `on_existing_shmem`.
    let reattach_shm = sp.shmem_from_description(desc).unwrap();
    core::mem::forget(sender);
    let mut recovered = LlmpSender::on_existing_shmem(sp, reattach_shm, None).unwrap();
    recovered.send_buf(Tag(4), b"four").unwrap();

    for (expected_tag, expected_payload) in [
        (Tag(1), &b"one"[..]),
        (Tag(2), &b"two"[..]),
        (Tag(3), &b"three"[..]),
        (Tag(4), &b"four"[..]),
    ] {
        let (_, tag, _, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
        assert_eq!((tag, buf), (expected_tag, expected_payload));
    }
    assert!(rx.recv_buf_with_flags().unwrap().is_none());
}

#[test]
fn test_broker_poll_slot_refreshed_on_hook_error_after_eop() {
    use tuple_list::tuple_list;

    use crate::{
        BrokerConfig, LlmpBroker, LlmpMsgHookResult, LlmpReceiver, LlmpSender, PageRetention,
        ReadOnlyHookFn, SenderConfig,
    };

    let mut sp = StdShMemProvider::new().unwrap();
    let hook = ReadOnlyHookFn::new(|_cid, tag, _flags, _payload: &[u8]| {
        if *tag == Tag(0xEE) {
            Err(libafl_core::Error::illegal_state("injected hook error"))
        } else {
            Ok(LlmpMsgHookResult::ForwardToClients)
        }
    });
    let mut broker = LlmpBroker::with_config(
        sp.clone(),
        tuple_list!(hook),
        BrokerConfig::new(PageRetention::KeepForever).with_signal_handlers(false),
    )
    .unwrap();
    let mut rx = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(broker.inner().initial_shmem_description())
            .unwrap(),
        None,
    )
    .unwrap();

    let mut client = LlmpSender::with_config(
        sp.clone(),
        ClientId(1),
        SenderConfig::new(PageRetention::PruneWhenDrained).with_initial_map_size(4096),
    )
    .unwrap();
    let client_map = LlmpSharedMap::try_existing_matching(
        sp.shmem_from_description(client.initial_shmem_description())
            .unwrap(),
        crate::page::ExpectedPage::Unanchored,
    )
    .unwrap_or_else(|r| panic!("failed to attach client map: {}", r.err));
    broker.inner_mut().register_client(client_map);

    // Fill the initial 4 KiB page to force EOP rollover, then trigger a hook error on the new page.
    let filler = vec![0xAAu8; 3000];
    client.send_buf(Tag(1), &filler).unwrap();
    client.send_buf(Tag(0xEE), b"boom").unwrap();
    client.send_buf(Tag(2), b"after-err").unwrap();

    assert!(broker.broker_once().is_err());
    assert!(broker.broker_once().unwrap());

    let mut saw_after_err = false;
    while let Some((_, tag, _, buf)) = rx.recv_buf_with_flags().unwrap() {
        if tag == Tag(2) {
            assert_eq!(buf, b"after-err");
            saw_after_err = true;
        }
    }
    assert!(saw_after_err, "broker must poll new page after EOP + error");
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_b2b_rejects_forged_control_tag() {
    use std::net::TcpListener;

    use tuple_list::tuple_list;

    use crate::{
        BrokerConfig, BrokerId, Flags, LLMP_TAG_UNSET, LlmpBroker, LlmpReceiver, LlmpSender,
        PageRetention, SenderConfig,
        transport::{
            TcpRemoteNewMessageRef, TcpRequest, TcpResponse, recv_stream_msg, send_stream_msg,
        },
    };

    let mut sp = StdShMemProvider::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let _dummy = LlmpSender::with_config(
        sp.clone(),
        ClientId(99),
        SenderConfig::new(PageRetention::PruneWhenDrained).with_initial_map_size(64 * 1024),
    )
    .unwrap();
    let dummy_desc = _dummy.initial_shmem_description();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        send_stream_msg(
            &mut stream,
            &TcpResponse::BrokerConnectHello {
                broker_shmem_description: dummy_desc,
                hostname: "mock-peer".into(),
            },
        )
        .unwrap();
        let _req: TcpRequest = recv_stream_msg(&mut stream).unwrap().try_into().unwrap();
        send_stream_msg(
            &mut stream,
            &TcpResponse::RemoteBrokerAccepted {
                broker_id: BrokerId(7),
            },
        )
        .unwrap();
        // Send a forged receiver-control tag followed by a normal tag that must NOT be forwarded.
        send_stream_msg(
            &mut stream,
            &TcpRemoteNewMessageRef {
                client_id: ClientId(1),
                tag: LLMP_TAG_UNSET,
                flags: Flags(0),
                payload: b"evil",
            },
        )
        .unwrap();
        let follow_up = send_stream_msg(
            &mut stream,
            &TcpRemoteNewMessageRef {
                client_id: ClientId(1),
                tag: Tag(0x77),
                flags: Flags(0),
                payload: b"after-evil",
            },
        );
        assert!(
            matches!(follow_up, Ok(()) | Err(libafl_core::Error::OsError(..))),
            "unexpected follow-up send error: {follow_up:?}"
        );
    });

    let mut broker = LlmpBroker::with_config(
        sp.clone(),
        tuple_list!(),
        BrokerConfig::new(PageRetention::KeepForever).with_signal_handlers(false),
    )
    .unwrap();
    broker.inner_mut().connect_b2b(("127.0.0.1", port)).unwrap();
    server.join().unwrap();

    let mut rx = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(broker.inner().initial_shmem_description())
            .unwrap(),
        None,
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_millis(300);
    while std::time::Instant::now() < deadline {
        broker.broker_once().unwrap();
        assert!(
            rx.recv_buf_with_flags().unwrap().is_none(),
            "forged B2B control tag and subsequent frame must be rejected"
        );
        sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_uds_bind_safety_and_drop_unlink() {
    use tuple_list::tuple_list;

    use crate::{BrokerConfig, LlmpBroker, PageRetention, transport::uds_bind};

    let base = std::env::temp_dir().join(format!(
        "llmp_uds_safety_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let reg_file = base.with_extension("reg");
    let sock_path = base.with_extension("sock");

    // 1. Refuse to overwrite a regular file.
    std::fs::write(&reg_file, b"keep").unwrap();
    assert!(uds_bind(&reg_file).is_err());
    assert_eq!(std::fs::read(&reg_file).unwrap(), b"keep");
    std::fs::remove_file(&reg_file).unwrap();

    // 2. Refuse to hijack an active UDS broker, and unlink socket on drop.
    let sp = StdShMemProvider::new().unwrap();
    let broker = LlmpBroker::create_attach_to_uds(
        sp,
        tuple_list!(),
        &sock_path,
        BrokerConfig::new(PageRetention::KeepForever).with_signal_handlers(false),
    )
    .unwrap();
    assert!(sock_path.exists());
    assert!(uds_bind(&sock_path).is_err());
    drop(broker);
    assert!(
        !sock_path.exists(),
        "broker drop should unlink owned UDS socket"
    );

    // 3. Rebind succeeds after cleaning up a stale socket file.
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    drop(listener);
    assert!(sock_path.exists());
    let rebound = uds_bind(&sock_path).unwrap();
    drop(rebound);
    std::fs::remove_file(&sock_path).unwrap();
}
