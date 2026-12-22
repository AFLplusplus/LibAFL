use alloc::vec;
use core::time::Duration;
use std::thread::sleep;

use serial_test::serial;
use shmem_providers::{ShMem, ShMemProvider, StdShMemProvider};

use super::{
    ClientId, LlmpClient,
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

    // Add the first client (2nd, actually, because of the tcp listener client)
    let mut client = match LlmpConnection::on_port(shmem_provider.clone(), 1337).unwrap() {
        IsBroker { broker: _ } => panic!("Second connect should be a client!"),
        IsClient { client } => client,
    };

    // Give the (background) tcp thread a few millis to post the message
    sleep(Duration::from_millis(100));
    broker.broker_once().unwrap();

    let tag: Tag = Tag(0x1337);
    let arr: [u8; 1] = [1_u8];
    // Send stuff
    client.send_buf(tag, &arr).unwrap();

    // # Safety
    // Test only. Should run one instance.
    unsafe {
        client.to_env("_ENV_TEST").unwrap();
    }
    #[cfg(all(feature = "llmp_debug", feature = "std"))]
    log::info!("{:?}", std::env::vars());

    for (key, value) in std::env::vars_os() {
        log::info!("{key:?}: {value:?}");
    }

    /* recreate the client from env, check if it still works */
    client = LlmpClient::on_existing_from_env(shmem_provider, "_ENV_TEST").unwrap();

    client.send_buf(tag, &arr).unwrap();

    // Forward stuff to clients
    broker.broker_once().unwrap();
    let (_sender_id, tag2, arr2) = client.recv_buf_blocking().unwrap();
    assert_eq!(tag, tag2);
    assert_eq!(arr[0], arr2[0]);

    // We want at least the tcp and sender clients.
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

    // Claim a 100-byte body...
    client.write_all(&100u32.to_be_bytes()).unwrap();

    // ...but disconnect before sending it.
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
    // No body sent at all - the size cap should reject before trying to read it.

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

    // Valid message header right after page header
    #[expect(clippy::cast_ptr_alignment)]
    let valid_msg_ptr = unsafe { page_ptr.add(size_of::<LlmpPage>()).cast::<LlmpMsg>() };
    let valid_msg = unsafe { &mut *valid_msg_ptr };
    valid_msg.buf_len_padded = 64;

    assert!(valid_msg.in_shmem(&map));

    // Message that extends exactly up to map_size
    let exact_fit_len = map_size - size_of::<LlmpPage>() - size_of::<LlmpMsg>();
    valid_msg.buf_len_padded = exact_fit_len as u64;
    assert!(valid_msg.in_shmem(&map));

    // Message that extends 1 byte past map_size (must be REJECTED)
    valid_msg.buf_len_padded = (exact_fit_len + 1) as u64;
    assert!(!valid_msg.in_shmem(&map));

    // Malicious huge buf_len_padded causing usize overflow (must be REJECTED)
    valid_msg.buf_len_padded = u64::MAX;
    assert!(!valid_msg.in_shmem(&map));

    // Header positioned inside the page header region (must be REJECTED)
    #[expect(clippy::cast_ptr_alignment)]
    let invalid_header_ptr = unsafe { page_ptr.add(16).cast::<LlmpMsg>() };
    let invalid_msg = unsafe { &mut *invalid_header_ptr };
    invalid_msg.buf_len_padded = 16;
    assert!(!invalid_msg.in_shmem(&map));

    // buf_len exceeding buf_len_padded (must be REJECTED)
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
    // `description()` must not deref `self.shmem` and invalidate `page_ptr`'s provenance.
    assert_eq!(map.description().size, map_size);

    // 1. Valid message header right after page header
    #[expect(clippy::cast_ptr_alignment)]
    let valid_msg_ptr = unsafe { page_ptr.add(size_of::<LlmpPage>()).cast::<LlmpMsg>() };
    unsafe {
        (*valid_msg_ptr).buf_len = 64;
        (*valid_msg_ptr).buf_len_padded = 64;
    };
    assert!(unsafe { (*valid_msg_ptr).in_shmem(&map) });

    // buf_len exceeding buf_len_padded (must be REJECTED)
    unsafe { (*valid_msg_ptr).buf_len = 65 };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });
    unsafe { (*valid_msg_ptr).buf_len = 64 };

    // 2. Message that extends exactly up to map_size
    let exact_fit_len = map_size - size_of::<LlmpPage>() - size_of::<LlmpMsg>();
    unsafe {
        (*valid_msg_ptr).buf_len = exact_fit_len as u64;
        (*valid_msg_ptr).buf_len_padded = exact_fit_len as u64;
    };
    assert!(unsafe { (*valid_msg_ptr).in_shmem(&map) });

    // 3. Message that extends 1 byte past map_size (must be REJECTED)
    unsafe { (*valid_msg_ptr).buf_len_padded = (exact_fit_len + 1) as u64 };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

    // 4. Malicious huge buf_len_padded causing u64/usize overflow (must be REJECTED)
    unsafe { (*valid_msg_ptr).buf_len_padded = u64::MAX };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

    unsafe { (*valid_msg_ptr).buf_len_padded = (usize::MAX - size_of::<LlmpMsg>()) as u64 };
    assert!(!unsafe { (*valid_msg_ptr).in_shmem(&map) });

    // 5. Header positioned inside page header region (offset = 16, must be REJECTED)
    #[expect(clippy::cast_ptr_alignment)]
    let invalid_header_ptr = unsafe { page_ptr.add(16).cast::<LlmpMsg>() };
    unsafe { (*invalid_header_ptr).buf_len_padded = 16 };
    assert!(!unsafe { (*invalid_header_ptr).in_shmem(&map) });

    // 6. Address before page_start (must be REJECTED)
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

    use super::{LlmpPage, PageInitMode, llmp_page_init, shmem2page_mut};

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

    let last_sent_msg = client.sender().last_msg_sent;
    let last_sent_offset = if last_sent_msg.is_null() {
        None
    } else {
        unsafe {
            client
                .sender()
                .out_shmems
                .first()
                .unwrap()
                .msg_to_offset(last_sent_msg)
                .ok()
        }
    };

    let last_recvd_msg = client.receiver().last_msg_recvd;
    let last_recvd_offset = if last_recvd_msg.is_null() {
        None
    } else {
        unsafe {
            client
                .receiver()
                .current_recv_shmem
                .msg_to_offset(last_recvd_msg)
                .ok()
        }
    };

    let out_shmem = shmem_provider
        .clone_ref(&client.sender().out_shmems.first().unwrap().shmem)
        .unwrap();

    let broker_shmem = shmem_provider
        .clone_ref(&client.receiver().current_recv_shmem.shmem)
        .unwrap();

    let mut resumed_client = LlmpClient::on_existing_shmem(
        shmem_provider,
        out_shmem,
        last_sent_offset,
        broker_shmem,
        last_recvd_offset,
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

    // Force rollover onto a second page.
    let second_payload = vec![0x55_u8; first_map_size];
    sender.send_buf(tag, &second_payload).unwrap();
    assert_eq!(sender.out_shmems.len(), 2);

    // The original receiver keeps reading across EOP; because `describe()` handed off its
    // join slot on page 0, page 0 must remain joined (left == 0) for the restored receiver.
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

    // The restored receiver inherits page 0's join slot and leaves it once on EOP.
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
        sender.prune_old_pages();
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
    use core::{mem::size_of, ptr};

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
    assert!(sender.alloc_next(usize::MAX / 2).is_err());

    sender.send_buf(Tag(0x1337), &[1, 2, 3, 4]).unwrap();
    let last = sender.last_msg_sent;
    let off = unsafe { sender.out_shmems[0].msg_to_offset(last).unwrap() };
    let rt = sender.out_shmems[0].msg_from_offset(off).unwrap();
    assert_eq!(rt.cast_const(), last);
    assert_eq!(
        unsafe { (*rt).try_as_slice(&sender.out_shmems[0]).unwrap() },
        &[1, 2, 3, 4]
    );

    // shrink_alloced, corrupted size_used, cancel_send, and reset.
    let m = sender.alloc_next(128).unwrap();
    unsafe {
        sender.shrink_alloced(m, 16).unwrap();
        assert!(sender.shrink_alloced(m, 256).is_err());
        let page = sender.out_shmems.last_mut().unwrap().page_mut();
        let saved = (*page).size_used;
        (*page).size_used = usize::MAX - 8;
        assert!(sender.shrink_alloced(m, 8).is_err());
        (*page).size_used = saved;
        sender.cancel_send(m);
        assert_eq!(sender.alloc_next(32).unwrap(), m);
        sender.reset();
        let m2 = sender.alloc_next(32).unwrap();
        sender.cancel_send(m2);
    }

    // Offset bounds, alignment, and raw slice provenance checks.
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

    // Recycled page resets stale `broker`/`flags` on `alloc_next`.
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
    let mut recycle = LlmpSender {
        id: ClientId(7),
        last_msg_sent: ptr::null(),
        out_shmems: vec![LlmpSharedMap::new(ClientId(7), sp.new_shmem(4096).unwrap())],
        retention: crate::RetentionState::PruneWhenDrained {
            unused_shmem_cache: vec![dirty],
        },
        next_page_seq: 2,
        has_unsent_message: false,
        handed_off: core::cell::Cell::new(false),
        release_fn: NopShMemProvider::release_shmem,
        shmem_provider: sp,
    };
    unsafe {
        recycle.out_shmems[0] = recycle.new_or_unused_shmem(ClientId(7), 2, 1024).unwrap();
        let fresh = recycle.alloc_next(8).unwrap();
        assert_eq!(
            ((*fresh).broker, (*fresh).flags),
            (BrokerId(0), LLMP_FLAG_INITIALIZED)
        );
        recycle.cancel_send(fresh);
    }

    // Reattaching with `None` offset on a non-empty page must not overwrite msg 1 on EOP.
    let m = LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap());
    let mut s1 = LlmpSender::on_existing_shmem(sp, m.shmem, None).unwrap();
    s1.send_buf(Tag(0x1111), &[0x42; 8]).unwrap();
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
    unsafe {
        let last = sender.out_shmems.last_mut().unwrap().page_mut();
        (*last).size_used = (*last).size_total - EOP_MSG_SIZE;
    }
    sender.alloc_next(16).unwrap();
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
    use alloc::vec::Vec;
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

    // Replacing `*inner` mid-hook must not UAF `recv_shmem`.
    let mut broker2 = LlmpBroker::new(sp, tuple_list!(TestHook)).unwrap();
    let mut s1 = LlmpSender::new(sp, ClientId(3), crate::PageRetention::KeepForever).unwrap();
    s1.send_buf(Tag(0x30), &[1, 2, 3, 4]).unwrap();
    let id = broker2
        .inner_mut()
        .register_client(LlmpSharedMap::existing(s1.out_shmems.pop().unwrap().shmem));
    unsafe { broker2.handle_new_msgs(id).unwrap() };
    let mut out_rx2 = LlmpReceiver::on_existing_shmem(
        sp,
        broker2.inner_mut().llmp_out.out_shmems.pop().unwrap().shmem,
        None,
    )
    .unwrap();
    assert_eq!(out_rx2.recv_buf().unwrap().unwrap().2, &[4, 3, 2, 1]);

    // `announce_client_exit` + `exit_cleanly_after = 1`.
    let mut broker3 = LlmpBroker::new(sp, tuple_list!()).unwrap();
    broker3.set_exit_after(NonZeroUsize::new(1).unwrap());
    let mut s2 = LlmpSender::new(sp, ClientId(0), crate::PageRetention::KeepForever).unwrap();
    LlmpBrokerInner::announce_client_exit(&mut s2, 0).unwrap();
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

    // `recv_blocking` across EOP.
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

    // Repeated client restart handoff preserves single join slot without premature pruning.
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

    // Multi-receiver hand-over-hand refcounting holds pages until slowest receiver leaves.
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

    // `new_p2p` recycles across rollovers and explicit-offset receiver joins its own slot.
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

    use crate::{Listener, LlmpBroker, tcp_bind};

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
fn test_recv_cursor_tracks_consumed_messages() {
    let sp = StdShMemProvider::new().unwrap();
    let mut client = LlmpClient::new_p2p(sp, ClientId(1)).unwrap();

    client.send_buf(Tag(1), b"a").unwrap();
    client.send_buf(Tag(2), b"b").unwrap();
    client.send_buf(Tag(3), b"c").unwrap();

    let c0 = client.receiver().recv_cursor();
    assert_eq!(client.recv_buf().unwrap().unwrap().1, Tag(1));
    let c1 = client.receiver().recv_cursor();
    assert_eq!(client.recv_buf().unwrap().unwrap().1, Tag(2));
    let c2 = client.receiver().recv_cursor();
    assert_eq!(client.recv_buf().unwrap().unwrap().1, Tag(3));
    let c3 = client.receiver().recv_cursor();

    assert_ne!(c0, c1, "cursor must advance after first message");
    assert_ne!(c1, c2, "cursor must advance after second message in burst");
    assert_ne!(c2, c3, "cursor must advance after third message in burst");
}
