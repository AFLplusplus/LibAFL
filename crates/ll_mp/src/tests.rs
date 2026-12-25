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

    use super::{LlmpPage, PageInitMode, PageReuse, llmp_page_init, shmem2page_mut};

    let mut shmem_provider = NopShMemProvider::new().unwrap();
    let mut shmem = shmem_provider.new_shmem(1024).unwrap();
    unsafe {
        llmp_page_init(
            &mut shmem,
            ClientId(0),
            None,
            0,
            PageReuse::OneShot,
            PageInitMode::Fresh,
        );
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
    use alloc::string::ToString;
    use core::{mem::size_of, sync::atomic::Ordering};

    use shmem_providers::NopShMemProvider;

    use crate::{
        BrokerId, Flags, LLMP_FLAG_INITIALIZED, LLMP_PAGE_HEADER_LEN, LLMP_TAG_END_OF_PAGE,
        LlmpMsg, LlmpReceiver, LlmpSender, MessageId, PAGE_PARKED_MAGIC,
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

    // SendGrant truncate (a no-op when growing), shrink, drop, forget, and reset.
    let saved_ptr = sender.next_msg_ptr;
    let mut grant = sender.reserve(128).unwrap();
    grant.truncate(256);
    assert_eq!(grant.len(), 128);
    drop(grant);
    assert_eq!(sender.next_msg_ptr, saved_ptr);

    let mut grant = sender.reserve(128).unwrap();
    grant[..16].fill(0xAB);
    grant.truncate(16);
    assert_eq!(grant.len(), 16);
    grant.commit(Tag(0x2223)).unwrap();
    assert_eq!(unsafe { (*sender.last_msg_sent).buf_len }, 16);

    let after_commit = sender.next_msg_ptr;
    let grant = sender.reserve(32).unwrap();
    drop(grant);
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
        let in_header = page.byte_add(16).cast::<LlmpMsg>();
        assert!(!(*in_header).in_shmem(&map));
        assert!(map.msg_to_offset(in_header).is_err());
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
        (*first).buf_len_padded = u64::MAX;
        assert!(!(*first).in_shmem(&map));
        (*first).buf_len_padded = 8;
        assert!(!(*first).in_shmem(&map));
    }

    // Overflowing, out-of-bounds, and misaligned `buf_len_padded` plus out-of-bounds header offset
    // on `LlmpReceiver::on_existing_shmem` (`apply_saved_offset`) and `LlmpReceiver::recv_buf`.
    let make_tampered = |buf_len: u64, buf_len_padded: u64, cur_msg_id| {
        let mut p = NopShMemProvider::new().unwrap();
        let mut m = LlmpSharedMap::new(ClientId(0), p.new_shmem(map_size).unwrap());
        unsafe {
            let page = m.page_mut();
            let first = llmp_page_messages_mut_ptr(page);
            (*first).tag = Tag(0x1234);
            (*first).message_id = MessageId(1);
            (*first).buf_len = buf_len;
            (*first).buf_len_padded = buf_len_padded;
            (*page).current_msg_id.store(cur_msg_id, Ordering::Release);
        }
        m.shmem
    };
    for (buf_len, padded, expected_recv_err) in [
        (0, (map_size + 1) as u64, "out of map bounds"),
        (0, u64::MAX, "out of map bounds"),
        (0, 1, "Misaligned"),
    ] {
        let err = LlmpReceiver::on_existing_shmem(sp, make_tampered(buf_len, padded, 1), Some(0))
            .unwrap_err();
        assert!(
            err.to_string().contains("out-of-bounds or misaligned"),
            "unexpected attach error for padded={padded}: {err}"
        );
        let mut rx =
            LlmpReceiver::on_existing_shmem(sp, make_tampered(buf_len, padded, 1), None).unwrap();
        let err = rx.recv_buf().unwrap_err();
        assert!(
            err.to_string().contains(expected_recv_err),
            "unexpected recv error for padded={padded}: {err}"
        );
    }
    let mut rx_len_gt_pad =
        LlmpReceiver::on_existing_shmem(sp, make_tampered(16, 8, 1), None).unwrap();
    assert!(
        rx_len_gt_pad
            .recv_buf()
            .unwrap_err()
            .to_string()
            .contains("out of map bounds")
    );
    assert!(LlmpReceiver::on_existing_shmem(sp, make_tampered(0, 0, 1), Some(page_size)).is_err());
    let mut rx_oob_hdr =
        LlmpReceiver::on_existing_shmem(sp, make_tampered(0, page_size - msg_sz, 2), Some(0))
            .unwrap();
    assert!(
        rx_oob_hdr
            .recv_buf()
            .unwrap_err()
            .to_string()
            .contains("out of sharedmap bounds")
    );

    // Recycled page resets stale `broker`/`flags` on commit.
    let mut dirty = LlmpSharedMap::new(ClientId(7), sp.new_shmem(4096).unwrap());
    unsafe {
        let first = llmp_page_messages_mut_ptr(dirty.page_mut());
        (*first).broker = BrokerId(0xDEAD);
        (*first).flags = Flags(0x7);
        (*dirty.page_mut())
            .magic
            .store_clear_release(PAGE_PARKED_MAGIC);
        LlmpPage::receiver_joined(dirty.page_mut());
        LlmpPage::receiver_left(dirty.page_mut());
    }
    let mut recycle = LlmpSender::with_initial_map_size(
        sp,
        ClientId(7),
        crate::PageRetention::PruneWhenDrained,
        4096,
    )
    .unwrap();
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
    let mut s2 =
        LlmpSender::on_existing_shmem(sp, s1.out_shmems.pop().unwrap().shmem, None).unwrap();
    unsafe {
        let eop = s2.alloc_eop();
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
    let _ = sender.reserve(16).unwrap();
}

#[test]
fn test_llmp_page_reuse_ordering() {
    use core::sync::atomic::Ordering;

    use shmem_providers::NopShMemProvider;

    use crate::{LLMP_TAG_UNSET, LlmpSender, PAGE_PARKED_MAGIC, llmp_page_messages_mut_ptr};

    let mut sp = NopShMemProvider::new().unwrap();
    let mut sender =
        LlmpSender::new(sp, ClientId(0), crate::PageRetention::PruneWhenDrained).unwrap();
    let active = SendPagePtr(unsafe { sender.out_shmems[0].page_mut() });
    let mut cached = LlmpSharedMap::new(ClientId(0), sp.new_shmem(1024).unwrap());
    cached.mark_safe_to_unmap();
    let cached_ptr = SendPagePtr(unsafe { cached.page_mut() });
    unsafe {
        (*cached_ptr.0).magic.store_clear_release(PAGE_PARKED_MAGIC);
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

type InMemSender =
    crate::LlmpSender<crate::unlink_tests::InMemShMem, crate::unlink_tests::InMemShMemProvider>;
type InMemReceiver =
    crate::LlmpReceiver<crate::unlink_tests::InMemShMem, crate::unlink_tests::InMemShMemProvider>;

fn in_mem_pair(
    id: ClientId,
    retention: crate::PageRetention,
    map_size: usize,
) -> (
    crate::unlink_tests::InMemShMemProvider,
    InMemSender,
    InMemReceiver,
) {
    let mut sp = crate::unlink_tests::InMemShMemProvider::new().unwrap();
    let sender =
        crate::LlmpSender::with_initial_map_size(sp.clone(), id, retention, map_size).unwrap();
    let shm = sp
        .shmem_from_description(sender.initial_shmem_description())
        .unwrap();
    let rx = crate::LlmpReceiver::on_existing_shmem(sp.clone(), shm, None).unwrap();
    (sp, sender, rx)
}

#[test]
fn test_send_grant_and_zero_copy_serde() {
    use alloc::{format, string::String, vec::Vec};
    use core::cell::Cell;

    use serde::{Deserialize, Serialize, Serializer};

    use crate::{Flags, LLMP_FLAG_INITIALIZED, LLMP_TAG_UNSET, PageRetention, PublishMode};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct EventPayload {
        id: u64,
        label: String,
        data: Vec<u8>,
    }

    struct Counting<'a, T> {
        inner: &'a T,
        calls: Cell<usize>,
    }

    impl<T: Serialize> Serialize for Counting<'_, T> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.calls.set(self.calls.get() + 1);
            self.inner.serialize(serializer)
        }
    }

    let (_sp, mut sender, mut rx) = in_mem_pair(ClientId(7), PageRetention::PruneWhenDrained, 4096);

    // 1. Reserve + drop leaves receiver empty; Debug does not require SHM/SP bounds.
    let mut grant = sender.reserve(128).unwrap();
    assert!(format!("{grant:?}").contains("SendGrant"));
    grant[0] = 0xAA;
    drop(grant);
    assert!(rx.recv_buf().unwrap().is_none());

    // 2. Reserve + truncate + commit_with_flags shrinks cleanly through `Deref`/`DerefMut`.
    let mut grant = sender.reserve(128).unwrap();
    grant[..5].copy_from_slice(b"hello");
    grant.truncate(5);
    assert_eq!(&*grant, b"hello");
    grant.commit_with_flags(Tag(0x10), Flags(0x2)).unwrap();
    assert_eq!(
        rx.recv_buf_with_flags().unwrap().unwrap(),
        (ClientId(7), Tag(0x10), Flags(0x2), b"hello".as_slice())
    );
    let mut full = sender.reserve(4).unwrap();
    full.copy_from_slice(b"full");
    full.commit_with_flags(Tag(0x11), Flags(0x4)).unwrap();
    assert_eq!(
        rx.recv_buf_with_flags().unwrap().unwrap(),
        (ClientId(7), Tag(0x11), Flags(0x4), b"full".as_slice())
    );

    // 3. Reserved tag fails before invoking `Serialize`; fast-path send_serialized takes 1 pass.
    let small = EventPayload {
        id: 42,
        label: "fast".into(),
        data: vec![1, 2, 3],
    };
    let counted_small = Counting {
        inner: &small,
        calls: Cell::new(0),
    };
    assert!(matches!(
        sender.send_serialized(LLMP_TAG_UNSET, &counted_small),
        Err(libafl_core::Error::IllegalArgument(..))
    ));
    assert_eq!(counted_small.calls.get(), 0);
    let written = sender.send_serialized(Tag(0x20), &counted_small).unwrap();
    assert!(written > 0);
    assert_eq!(counted_small.calls.get(), 1);
    let (cid, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
    assert_eq!(
        (
            cid,
            tag,
            flags,
            &postcard::from_bytes::<EventPayload>(buf).unwrap()
        ),
        (ClientId(7), Tag(0x20), LLMP_FLAG_INITIALIZED, &small)
    );
    // Unsized `T: Serialize + ?Sized` works directly.
    sender.send_serialized(Tag(0x22), "unsized").unwrap();
    let (_, tag, buf) = rx.recv_buf().unwrap().unwrap();
    assert_eq!(
        (tag, postcard::from_bytes::<&str>(buf).unwrap()),
        (Tag(0x22), "unsized")
    );

    // 4. Rollover send_serialized_with_flags takes 3 passes (partial to_slice + Size + to_slice).
    let huge = EventPayload {
        id: 99,
        label: "rollover".into(),
        data: vec![0x5A; 8192],
    };
    let counted_huge = Counting {
        inner: &huge,
        calls: Cell::new(0),
    };
    let huge_written = sender
        .send_serialized_with_flags(Tag(0x21), Flags(0x4), &counted_huge)
        .unwrap();
    assert_eq!(counted_huge.calls.get(), 3);
    assert_eq!(sender.out_shmems.len(), 2);
    let (_cid, tag, flags, buf) = rx.recv_buf_with_flags().unwrap().unwrap();
    assert_eq!(buf.len(), huge_written);
    assert_eq!(
        (
            tag,
            flags,
            postcard::from_bytes::<EventPayload>(buf).unwrap()
        ),
        (Tag(0x21), Flags(0x4), huge)
    );

    // 5. Deferred publish holds all messages until flush().
    for i in 0..8u8 {
        sender
            .send_buf_inner(
                Tag(0x30 + u32::from(i)),
                LLMP_FLAG_INITIALIZED,
                &[i; 16],
                PublishMode::Deferred,
            )
            .unwrap();
    }
    assert!(rx.recv_buf().unwrap().is_none());
    sender.flush();
    for i in 0..8u8 {
        let (_cid, tag, buf) = rx.recv_buf().unwrap().unwrap();
        assert_eq!(tag, Tag(0x30 + u32::from(i)));
        assert_eq!(buf, &[i; 16]);
    }
    assert!(rx.recv_buf().unwrap().is_none());

    // 6. When no spare slot remains, send_serialized still uses at most 2 passes.
    let (_full_sp, mut full_sender, mut full_rx) =
        in_mem_pair(ClientId(8), PageRetention::KeepForever, 1024);
    let mut spare = full_sender.try_reserve_spare().unwrap();
    spare.fill(0x11);
    spare.commit(Tag(0x40)).unwrap();
    assert!(full_sender.try_reserve_spare().is_none());
    let counted_after_full = Counting {
        inner: &small,
        calls: Cell::new(0),
    };
    full_sender
        .send_serialized(Tag(0x41), &counted_after_full)
        .unwrap();
    assert_eq!(counted_after_full.calls.get(), 2);
    assert_eq!(full_sender.out_shmems.len(), 2);
    assert_eq!(full_rx.recv_buf().unwrap().unwrap().1, Tag(0x40));
    let (_, tag, buf) = full_rx.recv_buf().unwrap().unwrap();
    assert_eq!(
        (tag, &postcard::from_bytes::<EventPayload>(buf).unwrap()),
        (Tag(0x41), &small)
    );

    // 7. LlmpClient::{send_serialized*, try_reserve_spare, reserve} on a small 4 KiB page.
    let (_c_sp, c_sender, c_rx) = in_mem_pair(ClientId(9), PageRetention::PruneWhenDrained, 4096);
    let mut client = LlmpClient {
        sender: c_sender,
        receiver: c_rx,
    };
    client.send_serialized(Tag(0x50), &small).unwrap();
    client
        .send_serialized_with_flags(Tag(0x53), Flags(0x2), "hi")
        .unwrap();
    let mut spare = client.try_reserve_spare().unwrap();
    spare[..3].copy_from_slice(b"abc");
    spare.truncate(3);
    spare.commit_with_flags(Tag(0x51), Flags(0x1)).unwrap();
    let mut reserved = client.reserve(8).unwrap();
    reserved[..2].copy_from_slice(b"ok");
    reserved.truncate(2);
    reserved.commit(Tag(0x52)).unwrap();
    let (_, tag, buf) = client.recv_buf().unwrap().unwrap();
    assert_eq!(
        (tag, postcard::from_bytes::<EventPayload>(buf).unwrap()),
        (Tag(0x50), small)
    );
    let (cid, tag, flags, buf) = client.recv_buf_with_flags().unwrap().unwrap();
    assert_eq!(
        (cid, tag, flags, postcard::from_bytes::<&str>(buf).unwrap()),
        (ClientId(9), Tag(0x53), Flags(0x2), "hi")
    );
    assert_eq!(
        client.recv_buf_with_flags().unwrap().unwrap(),
        (ClientId(9), Tag(0x51), Flags(0x1), b"abc".as_slice())
    );
    assert_eq!(
        client.recv_buf().unwrap().unwrap(),
        (ClientId(9), Tag(0x52), b"ok".as_slice())
    );
}

#[test]
fn test_try_reserve_spare() {
    use core::mem::size_of;

    use crate::{Flags, LLMP_TAG_UNSET, LlmpMsg, PageRetention, llmp_pad_len};

    let (_sp, mut sender, mut rx) = in_mem_pair(ClientId(3), PageRetention::PruneWhenDrained, 1024);

    // Reserved tag, drop, and a growing (no-op) `truncate` all leave the cursor untouched.
    let start = sender.next_msg_ptr;
    assert!(
        sender
            .try_reserve_spare()
            .unwrap()
            .commit(LLMP_TAG_UNSET)
            .is_err()
    );
    assert_eq!(sender.next_msg_ptr, start);
    let mut grant = sender.try_reserve_spare().unwrap();
    grant.truncate(0);
    assert!(matches!(
        grant.commit(LLMP_TAG_UNSET),
        Err(libafl_core::Error::IllegalArgument(..))
    ));
    assert_eq!(sender.next_msg_ptr, start);
    drop(sender.try_reserve_spare().unwrap());
    assert_eq!(sender.next_msg_ptr, start);
    let mut grant = sender.try_reserve_spare().unwrap();
    let spare_len = grant.len();
    grant.truncate(spare_len + 1);
    assert_eq!(grant.len(), spare_len);
    drop(grant);
    assert_eq!(sender.next_msg_ptr, start);
    assert!(rx.recv_buf().unwrap().is_none());

    // Commit in place with custom flags.
    let mut grant = sender.try_reserve_spare().unwrap();
    grant[..4].copy_from_slice(b"ping");
    grant.truncate(4);
    grant.commit_with_flags(Tag(2), Flags(0x2)).unwrap();
    assert_eq!(
        rx.recv_buf_with_flags().unwrap().unwrap(),
        (ClientId(3), Tag(2), Flags(0x2), b"ping".as_slice())
    );

    // Leave exact room for one aligned 0-byte message, commit 0 bytes, then confirm `None`
    // without rolling over.
    let zero_slot = size_of::<LlmpMsg>() + llmp_pad_len(0, 0);
    let mut grant = sender.try_reserve_spare().unwrap();
    let filled = grant.len() - zero_slot;
    assert!(filled > 0);
    grant[..filled].fill(0xCC);
    grant.truncate(filled);
    grant.commit(Tag(3)).unwrap();

    let mut zero_grant = sender.try_reserve_spare().unwrap();
    assert_eq!(zero_grant.len(), zero_slot - size_of::<LlmpMsg>());
    zero_grant.truncate(0);
    zero_grant.commit(Tag(4)).unwrap();
    assert!(sender.try_reserve_spare().is_none());
    assert_eq!(sender.out_shmems.len(), 1);
    assert_eq!(rx.recv_buf().unwrap().unwrap().2.len(), filled);
    assert_eq!(
        rx.recv_buf().unwrap().unwrap(),
        (ClientId(3), Tag(4), &[][..])
    );
    assert!(rx.recv_buf().unwrap().is_none());

    // `send_serialized` also commits a 0-byte value into an exact trailing slot without rollover.
    let (_sp2, mut sender2, mut rx2) =
        in_mem_pair(ClientId(4), PageRetention::PruneWhenDrained, 1024);
    let mut grant = sender2.try_reserve_spare().unwrap();
    let fill = grant.len() - zero_slot;
    grant[..fill].fill(0xDD);
    grant.truncate(fill);
    grant.commit(Tag(5)).unwrap();
    assert_eq!(sender2.send_serialized(Tag(6), &()).unwrap(), 0);
    assert_eq!(sender2.out_shmems.len(), 1);
    assert!(sender2.try_reserve_spare().is_none());
    assert_eq!(rx2.recv_buf().unwrap().unwrap().1, Tag(5));
    assert_eq!(
        rx2.recv_buf().unwrap().unwrap(),
        (ClientId(4), Tag(6), &[][..])
    );
}

#[test]
fn test_zero_byte_sends_roll_over_without_oob() {
    use crate::{MIN_PAGE_SIZE, PageRetention};

    for mode in 0..3 {
        let (_sp, mut sender, mut rx) =
            in_mem_pair(ClientId(1), PageRetention::KeepForever, MIN_PAGE_SIZE);

        for i in 0..20_u32 {
            let tag = Tag(0x100 + i);
            match mode {
                0 => sender.send_buf(tag, &[]).unwrap(),
                1 => sender.reserve(0).unwrap().commit(tag).unwrap(),
                _ => {
                    assert_eq!(sender.send_serialized(tag, &()).unwrap(), 0);
                }
            }
        }
        sender.send_buf(Tag(0x200), b"tail-payload").unwrap();
        assert!(
            sender.out_shmems.len() > 1,
            "expected 20 empty sends to roll over a {MIN_PAGE_SIZE}-byte page (mode={mode})"
        );

        for i in 0..20_u32 {
            let (cid, tag, buf) = rx.recv_buf().unwrap().unwrap();
            assert_eq!((cid, tag, buf), (ClientId(1), Tag(0x100 + i), &[][..]));
        }
        assert_eq!(
            rx.recv_buf().unwrap().unwrap(),
            (ClientId(1), Tag(0x200), b"tail-payload".as_slice())
        );
        assert!(rx.recv_buf().unwrap().is_none());
    }

    // Also exercise PruneWhenDrained draining across 0-byte rollovers.
    let (_sp, mut sender, mut rx) =
        in_mem_pair(ClientId(2), PageRetention::PruneWhenDrained, MIN_PAGE_SIZE);
    for i in 0..20_u32 {
        sender.send_buf(Tag(0x300 + i), &[]).unwrap();
        assert_eq!(
            rx.recv_buf().unwrap().unwrap(),
            (ClientId(2), Tag(0x300 + i), &[][..])
        );
    }
    sender.send_buf(Tag(0x400), b"ok").unwrap();
    assert_eq!(
        rx.recv_buf().unwrap().unwrap(),
        (ClientId(2), Tag(0x400), b"ok".as_slice())
    );
}

#[test]
fn test_sender_size_used_persisted_without_describe() {
    use crate::{LLMP_FLAG_INITIALIZED, LlmpSender, PageRetention, PublishMode};

    let (mut sp, mut sender, mut rx) =
        in_mem_pair(ClientId(1), PageRetention::PruneWhenDrained, 64 * 1024);
    let desc = sender.initial_shmem_description();

    // Send messages (including a flushed deferred batch) without calling `describe()` or `to_env()`.
    sender.send_buf(Tag(1), b"one").unwrap();
    sender.send_buf(Tag(2), b"two").unwrap();
    sender
        .send_buf_inner(
            Tag(3),
            LLMP_FLAG_INITIALIZED,
            b"three",
            PublishMode::Deferred,
        )
        .unwrap();
    sender.flush();

    // Reattach while keeping `sender` alive (no `mem::forget` leak; `sender` has no unflushed
    // batch so dropping it after assertions neither writes to the page nor leaks memory).
    let reattach_shm = sp.shmem_from_description(desc).unwrap();
    let mut recovered = LlmpSender::on_existing_shmem(sp.clone(), reattach_shm, None).unwrap();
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

    // Dropping a sender with an unflushed deferred batch calls `flush()`, persisting `size_used`.
    recovered
        .send_buf_inner(
            Tag(5),
            LLMP_FLAG_INITIALIZED,
            b"five-on-drop",
            PublishMode::Deferred,
        )
        .unwrap();
    let expected_size_used = recovered.size_used_bytes();
    let expected_max_alloc = recovered.max_alloc_size;
    drop(recovered);
    unsafe {
        let page = sender.out_shmems[0].page();
        assert_eq!((*page).size_used, expected_size_used);
        assert_eq!((*page).max_alloc_size, expected_max_alloc);
    }
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"five-on-drop");
    drop(rx);
    drop(sender);
    assert!(sp.shmem_from_description(desc).is_err());
}

#[test]
fn test_mid_batch_crash_recovery_and_stale_snapshot_eop() {
    use core::sync::atomic::Ordering;

    use crate::{LLMP_FLAG_INITIALIZED, LlmpSender, MessageId, PageRetention, PublishMode};

    let (mut sp, mut sender, mut rx) =
        in_mem_pair(ClientId(1), PageRetention::PruneWhenDrained, 4096);
    let desc = sender.initial_shmem_description();

    sender.send_buf(Tag(1), b"one").unwrap();
    let (pub_size_used, pub_max_alloc, pub_mid) = unsafe {
        let page = sender.out_shmems[0].page();
        (
            (*page).size_used,
            (*page).max_alloc_size,
            (*page).current_msg_id.load(Ordering::Acquire),
        )
    };
    assert_eq!(pub_mid, 1);

    // Deferred commits must not advance `size_used`, `max_alloc_size`, or `current_msg_id`.
    sender
        .send_buf_inner(
            Tag(2),
            LLMP_FLAG_INITIALIZED,
            &[0xEE; 128],
            PublishMode::Deferred,
        )
        .unwrap();
    sender
        .send_buf_inner(
            Tag(3),
            LLMP_FLAG_INITIALIZED,
            b"unflushed-three",
            PublishMode::Deferred,
        )
        .unwrap();
    unsafe {
        let page = sender.out_shmems[0].page();
        assert_eq!((*page).size_used, pub_size_used);
        assert_eq!((*page).max_alloc_size, pub_max_alloc);
        assert_eq!((*page).current_msg_id.load(Ordering::Acquire), 1);
    }
    assert!(sender.snapshot_description().is_err());
    assert!(sender.describe().is_err());
    // Returns `Err` before mutating process env vars.
    assert!(unsafe { sender.to_env("_LLMP_UNFLUSHED_TEST_UNUSED") }.is_err());

    // Simulate a crash before flush: clear `has_unflushed_batch` so `sender`'s eventual `Drop`
    // does not publish the abandoned batch, while still releasing its `InMemShMem` cleanly.
    sender.has_unflushed_batch = false;

    let reattach_shm = sp.shmem_from_description(desc).unwrap();
    let mut recovered = LlmpSender::on_existing_shmem(sp.clone(), reattach_shm, None).unwrap();
    recovered.send_buf(Tag(4), b"four").unwrap();
    recovered.send_buf(Tag(5), b"five").unwrap();

    for (expected_tag, expected_payload, expected_mid) in [
        (Tag(1), &b"one"[..], 1),
        (Tag(4), &b"four"[..], 2),
        (Tag(5), &b"five"[..], 3),
    ] {
        let (_, tag, buf) = rx.recv_buf().unwrap().unwrap();
        assert_eq!((tag, buf), (expected_tag, expected_payload));
        assert_eq!(rx.recv_cursor().1, MessageId(expected_mid));
    }
    assert!(rx.recv_buf().unwrap().is_none());

    // Restoring from a stale `snapshot_description` whose first send triggers EOP must not
    // overwrite messages committed after the snapshot was taken.
    let stale_snap = recovered.snapshot_description().unwrap();
    recovered.send_buf(Tag(6), b"after-snapshot").unwrap();
    let mut recovered2 = LlmpSender::on_existing_from_description(sp, &stale_snap).unwrap();
    let big = vec![0x77_u8; 4096];
    recovered2.send_buf(Tag(7), &big).unwrap();
    assert_eq!(recovered2.out_shmems.len(), 2);

    assert_eq!(
        rx.recv_buf().unwrap().unwrap(),
        (ClientId(1), Tag(6), b"after-snapshot".as_slice())
    );
    let (_, tag, buf) = rx.recv_buf().unwrap().unwrap();
    assert_eq!(tag, Tag(7));
    assert_eq!(buf, big.as_slice());
    assert!(rx.recv_buf().unwrap().is_none());

    drop(recovered2);
    drop(recovered);
    drop(rx);
    drop(sender);
}

#[test]
fn test_prune_when_drained_oversized_page_recycled_not_latched() {
    use core::mem::size_of;

    use crate::{
        LLMP_CFG_ALIGNNMENT, LlmpMsg, LlmpSender, MAX_CACHED_PAGE_BYTES, PAGE_PARKED_MAGIC,
        PageRetention, PageReuse, ReceiverMode, RetentionState, is_recyclable_page_size,
    };

    // Standard pages are always recyclable, oversized pages only within the cache budget, and
    // undersized pages never (they could not satisfy any rollover).
    assert!(is_recyclable_page_size(1 << 28, 1 << 28));
    assert!(is_recyclable_page_size(MAX_CACHED_PAGE_BYTES, 4096));
    assert!(!is_recyclable_page_size(MAX_CACHED_PAGE_BYTES * 2, 4096));
    assert!(!is_recyclable_page_size(2048, 4096));

    let (mut sp, mut sender, mut rx) =
        in_mem_pair(ClientId(1), PageRetention::PruneWhenDrained, 4096);
    let p0_id = sender.out_shmems[0].id;

    // Roll P0 (4 KiB) -> P1 (4 KiB) and drain so P0 is prunable and cached on `rx`.
    sender.send_buf(Tag(1), b"p0").unwrap();
    unsafe { sender.handle_out_eop(64).unwrap() };
    let p1_id = sender.out_shmems.last().unwrap().id;
    assert_eq!(sender.out_shmems.last().unwrap().map_size, 4096);
    sender.send_buf(Tag(2), b"p1").unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().1, Tag(1));
    assert_eq!(rx.recv_buf().unwrap().unwrap().1, Tag(2));
    assert!(matches!(
        &rx.mode,
        ReceiverMode::Refcounted { cached_maps, .. } if cached_maps.len() == 1
    ));

    // Oversized send rolls to P2 (16 KiB, recyclable within the budget) and parks P0.
    let oversized = vec![0xAB_u8; 6000];
    sender.send_buf(Tag(3), &oversized).unwrap();
    let (p2_id, p2_size) = {
        let p2 = sender.out_shmems.last().unwrap();
        assert_eq!(
            unsafe { (*p2.page()).recyclable },
            PageReuse::Recyclable.as_u8()
        );
        (p2.id, p2.map_size)
    };
    assert_eq!(p2_size, 16 * 1024);
    assert!(matches!(
        &sender.retention,
        RetentionState::PruneWhenDrained { unused_shmem_cache }
            if unused_shmem_cache.iter().any(|m| {
                m.id == p0_id
                    && m.map_size == 4096
                    && unsafe { (*m.page()).magic.load_acquire() } == PAGE_PARKED_MAGIC
            })
    ));

    // Transitioning to an oversized page retains standard-size P0 (parked) and P1 on `rx`.
    assert_eq!(rx.recv_buf().unwrap().unwrap().2.len(), oversized.len());
    assert!(matches!(
        &rx.mode,
        ReceiverMode::Refcounted { cached_maps, .. }
            if cached_maps.len() == 2
                && cached_maps.iter().any(|m| m.id == p0_id)
                && cached_maps.iter().any(|m| m.id == p1_id)
    ));

    // A second oversized rollover needs a fresh 16 KiB page (P2 is still being read), and `rx`
    // caches drained P2 next to the standard-size pages.
    let oversized_alloc = oversized.len() + size_of::<LlmpMsg>() + LLMP_CFG_ALIGNNMENT;
    unsafe { sender.handle_out_eop(oversized_alloc).unwrap() };
    let p2b_id = sender.out_shmems.last().unwrap().id;
    assert_ne!(p2b_id, p2_id);
    assert_eq!(sender.out_shmems.last().unwrap().map_size, p2_size);
    sender.send_buf(Tag(4), &oversized).unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().1, Tag(4));
    assert!(matches!(
        &rx.mode,
        ReceiverMode::Refcounted { cached_maps, .. }
            if cached_maps.len() == 3 && cached_maps.iter().any(|m| m.id == p2_id)
    ));

    // A third oversized rollover recycles drained P2 (best fit) with a receiver cache hit, so
    // repeated large messages neither allocate nor reopen shared maps.
    unsafe { sender.handle_out_eop(oversized_alloc).unwrap() };
    assert_eq!(sender.out_shmems.last().unwrap().id, p2_id);
    sender.send_buf(Tag(5), &oversized).unwrap();
    let opens_before = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().1, Tag(5));
    assert_eq!(sp.opens(), opens_before);

    // The next small rollover returns to a 4 KiB page (best fit, not latched to 16 KiB) with a
    // receiver cache hit, keeping drained P2b parked for future large messages.
    unsafe { sender.handle_out_eop(64).unwrap() };
    let p3 = sender.out_shmems.last().unwrap();
    assert_eq!(p3.map_size, 4096);
    assert!(p3.id == p0_id || p3.id == p1_id);
    sender.send_buf(Tag(6), b"back-to-small").unwrap();
    let opens_before = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"back-to-small");
    assert_eq!(sp.opens(), opens_before);
    assert!(matches!(
        &sender.retention,
        RetentionState::PruneWhenDrained { unused_shmem_cache }
            if unused_shmem_cache.iter().any(|m| m.id == p2b_id && m.map_size == p2_size)
    ));

    // `reset()` on an oversized page within the budget keeps it recyclable.
    let mut reset_sender = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(3),
        PageRetention::PruneWhenDrained,
        4096,
    )
    .unwrap();
    reset_sender.send_buf(Tag(7), &oversized).unwrap();
    assert_eq!(reset_sender.out_shmems.last().unwrap().map_size, 16 * 1024);
    unsafe {
        reset_sender.reset();
        assert_eq!(
            (*reset_sender.out_shmems.last().unwrap().page()).recyclable,
            PageReuse::Recyclable.as_u8()
        );
    }

    // `on_existing_shmem` clamps `initial_map_size` to `LLMP_CFG_INITIAL_MAP_SIZE`.
    let small_map = LlmpSharedMap::new(ClientId(2), sp.new_shmem(4096).unwrap());
    let small_re = LlmpSender::on_existing_shmem(sp.clone(), small_map.shmem, None).unwrap();
    assert_eq!(small_re.initial_map_size, 4096);
    #[cfg(feature = "llmp_small_maps")]
    {
        let big_size = crate::LLMP_CFG_INITIAL_MAP_SIZE * 2;
        let big_map = LlmpSharedMap::new(ClientId(2), sp.new_shmem(big_size).unwrap());
        let big_re = LlmpSender::on_existing_shmem(sp, big_map.shmem, None).unwrap();
        assert_eq!(big_re.initial_map_size, crate::LLMP_CFG_INITIAL_MAP_SIZE);
    }
}

#[test]
fn test_on_existing_shmem_non_power_of_two() {
    use crate::{
        EOP_MSG_SIZE, LLMP_PAGE_HEADER_LEN, LlmpReceiver, LlmpSender, MIN_PAGE_SIZE,
        RetentionState, next_shmem_size, unlink_tests::InMemShMemProvider,
    };

    assert_eq!(next_shmem_size(64, 4096), 4096);
    assert_eq!(next_shmem_size(64, 4097), 8192);

    let mut sp = InMemShMemProvider::new().unwrap();
    for (raw_size, expected_std) in [
        (LLMP_PAGE_HEADER_LEN + EOP_MSG_SIZE, MIN_PAGE_SIZE),
        (4097, 8192),
        (5000, 8192),
        (12288, 16384),
    ] {
        let p0 = LlmpSharedMap::new(ClientId(5), sp.new_shmem(raw_size).unwrap());
        let p0_id = p0.id;
        let p0_desc = p0.description();
        let mut sender = LlmpSender::on_existing_shmem(sp.clone(), p0.shmem, None).unwrap();
        assert_eq!(sender.initial_map_size, expected_std);
        let rx_shm = sp.shmem_from_description(p0_desc).unwrap();
        let mut rx = LlmpReceiver::on_existing_shmem(sp.clone(), rx_shm, None).unwrap();

        // Roll P0 (non-standard) -> P1 (expected_std) and drain P0.
        unsafe { sender.handle_out_eop(0).unwrap() };
        let p1_id = sender.out_shmems.last().unwrap().id;
        assert_eq!(sender.out_shmems.last().unwrap().map_size, expected_std);
        sender.send_buf(Tag(1), b"").unwrap();
        assert_eq!(rx.recv_buf().unwrap().unwrap().1, Tag(1));

        // Roll P1 -> P2: P0 must be released (never stranded as a zombie in the reuse cache).
        unsafe { sender.handle_out_eop(0).unwrap() };
        let p2_id = sender.out_shmems.last().unwrap().id;
        assert_ne!(p2_id, p0_id);
        assert_eq!(sender.out_shmems.last().unwrap().map_size, expected_std);
        assert!(matches!(
            &sender.retention,
            RetentionState::PruneWhenDrained { unused_shmem_cache } if unused_shmem_cache.is_empty()
        ));
        assert!(sp.shmem_from_id_and_size(p0_id, raw_size).is_err());
        sender.send_buf(Tag(2), b"").unwrap();
        assert_eq!(rx.recv_buf().unwrap().unwrap().1, Tag(2));

        // Roll P2 -> P3: drained P1 recycles and hits the receiver's EOP cache.
        unsafe { sender.handle_out_eop(0).unwrap() };
        assert_eq!(sender.out_shmems.last().unwrap().id, p1_id);
        sender.send_buf(Tag(3), b"").unwrap();
        let opens_before = sp.opens();
        assert_eq!(rx.recv_buf().unwrap().unwrap().1, Tag(3));
        assert_eq!(sp.opens(), opens_before);
    }
}

#[test]
fn test_eop_cache_page_seq_and_keep_forever_skip() {
    use core::sync::atomic::Ordering;

    use shmem_providers::ShMemDescription;

    use crate::{
        LlmpPageLink, LlmpSender, PAGE_DEINITIALIZED_MAGIC, PAGE_PARKED_MAGIC, PageRetention,
        ReceiverMode, llmp_msg_buf_mut_ptr,
    };

    let write_eop = |sender: &mut InMemSender, page_seq: u64, desc: ShMemDescription| unsafe {
        let eop = sender.alloc_eop();
        llmp_msg_buf_mut_ptr(eop)
            .cast::<LlmpPageLink>()
            .write_unaligned(LlmpPageLink::from_description(page_seq, desc));
        let mid = sender.current_msg_id + 1;
        (*eop).sender = sender.id;
        (*sender.active_page).size_used = sender.size_used_bytes();
        (*sender.active_page)
            .current_msg_id
            .store(mid, Ordering::Release);
        sender.current_msg_id = mid;
    };

    // 1. KeepForever channels never populate the receiver's EOP cache.
    let (sp, mut kf_sender, mut kf_rx) = in_mem_pair(ClientId(1), PageRetention::KeepForever, 4096);
    for i in 0..3_u32 {
        unsafe { kf_sender.handle_out_eop(64).unwrap() };
        kf_sender.send_buf(Tag(10 + i), b"kf").unwrap();
        let opens_before = sp.opens();
        assert_eq!(kf_rx.recv_buf().unwrap().unwrap().1, Tag(10 + i));
        assert_eq!(sp.opens(), opens_before + 1);
        assert!(matches!(
            &kf_rx.mode,
            ReceiverMode::Refcounted { cached_maps, .. } if cached_maps.is_empty()
        ));
    }

    // 2. PruneWhenDrained hits the EOP cache when `page_seq` matches.
    let (sp, mut sender, mut rx) = in_mem_pair(ClientId(2), PageRetention::PruneWhenDrained, 4096);
    let p0_id = sender.out_shmems[0].id;

    unsafe { sender.handle_out_eop(64).unwrap() };
    let p1_id = sender.out_shmems.last().unwrap().id;
    sender.send_buf(Tag(1), b"on-p1").unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"on-p1");

    // Roll P1 -> recycled P0 (page_seq = 3).
    unsafe { sender.handle_out_eop(64).unwrap() };
    assert_eq!(sender.out_shmems.last().unwrap().id, p0_id);
    sender.send_buf(Tag(2), b"on-p0-reused").unwrap();
    let opens_before_hit = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"on-p0-reused");
    assert_eq!(
        sp.opens(),
        opens_before_hit,
        "expected zero-syscall EOP cache hit"
    );

    // 3. Stale cached P1 (magic == INIT, page_seq == 2) must be rejected when EOP specifies
    //    page_seq == 4 for a reused ShMemId pointing to a new backing segment.
    let fresh_shm = sp.replace_with_unanchored_page(p1_id, ClientId(2), 4, 4096);
    let mut fresh_sender = LlmpSender::on_existing_shmem(sp.clone(), fresh_shm, None).unwrap();
    fresh_sender.send_buf(Tag(3), b"fresh-seg").unwrap();
    write_eop(
        &mut sender,
        4,
        ShMemDescription {
            id: p1_id,
            size: 4096,
        },
    );

    let opens_before_miss = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"fresh-seg");
    assert_eq!(
        sp.opens(),
        opens_before_miss + 1,
        "stale cached page with mismatched page_seq must be rejected and reopened"
    );

    // 4. Cached entries whose magic becomes PAGE_DEINITIALIZED_MAGIC are evicted on next EOP.
    let ReceiverMode::Refcounted { cached_maps, .. } = &rx.mode else {
        panic!("expected Refcounted");
    };
    assert_eq!(cached_maps.len(), 1);
    let stale_id = cached_maps[0].id;
    unsafe {
        (*cached_maps[0].page)
            .magic
            .store_clear_release(PAGE_DEINITIALIZED_MAGIC);
        fresh_sender.handle_out_eop(64).unwrap();
    }
    fresh_sender.send_buf(Tag(4), b"after-evict").unwrap();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"after-evict");
    assert!(matches!(
        &rx.mode,
        ReceiverMode::Refcounted { cached_maps, .. }
            if cached_maps.len() == 1 && cached_maps[0].id == p1_id && cached_maps[0].id != stale_id
    ));

    // 5. Same-ID / different-size cached entry is evicted and reopened even if `page_seq` matches.
    let resized_shm = sp.replace_with_unanchored_page(p1_id, ClientId(2), 4, 8192);
    let mut resized_sender = LlmpSender::on_existing_shmem(sp.clone(), resized_shm, None).unwrap();
    resized_sender.send_buf(Tag(5), b"resized-seg").unwrap();
    write_eop(
        &mut fresh_sender,
        4,
        ShMemDescription {
            id: p1_id,
            size: 8192,
        },
    );
    let opens_before_resize = sp.opens();
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"resized-seg");
    assert_eq!(sp.opens(), opens_before_resize + 1);
    assert!(matches!(
        &rx.mode,
        ReceiverMode::Refcounted { cached_maps, .. }
            if cached_maps.iter().all(|m| m.id != p1_id)
    ));

    // 6. A 3-page burst keeps idle parked pages cached on the receiver until the sender drops them.
    let (burst_sp, mut burst_sender, mut burst_rx) =
        in_mem_pair(ClientId(6), PageRetention::PruneWhenDrained, 4096);
    let b0 = burst_sender.out_shmems[0].id;
    let mut burst_ids = vec![b0];
    for i in 0..3_u32 {
        burst_sender.send_buf(Tag(20 + i), b"burst").unwrap();
        unsafe { burst_sender.handle_out_eop(64).unwrap() };
        burst_ids.push(burst_sender.out_shmems.last().unwrap().id);
    }
    burst_sender.send_buf(Tag(23), b"burst").unwrap();
    for i in 0..4_u32 {
        assert_eq!(burst_rx.recv_buf().unwrap().unwrap().1, Tag(20 + i));
    }
    // Prunes b0, b1, b2 (parked with PAGE_PARKED_MAGIC) and pops b2 LIFO for the new page.
    unsafe { burst_sender.handle_out_eop(64).unwrap() };
    assert_eq!(burst_sender.out_shmems.last().unwrap().id, burst_ids[2]);
    burst_sender.send_buf(Tag(24), b"reused-b2").unwrap();
    let opens_before_burst_hit = burst_sp.opens();
    assert_eq!(burst_rx.recv_buf().unwrap().unwrap().2, b"reused-b2");
    assert_eq!(burst_sp.opens(), opens_before_burst_hit);
    let ReceiverMode::Refcounted { cached_maps, .. } = &burst_rx.mode else {
        panic!("expected Refcounted");
    };
    assert_eq!(cached_maps.len(), 3);
    for parked_id in [burst_ids[0], burst_ids[1]] {
        let entry = cached_maps.iter().find(|m| m.id == parked_id).unwrap();
        assert_eq!(
            unsafe { (*entry.page()).magic.load_acquire() },
            PAGE_PARKED_MAGIC
        );
    }
    assert!(cached_maps.iter().any(|m| m.id == burst_ids[3]));

    // Dropping the sender marks parked pages permanently deinitialized so receivers can evict them.
    drop(burst_sender);
    let ReceiverMode::Refcounted { cached_maps, .. } = &burst_rx.mode else {
        panic!("expected Refcounted");
    };
    for parked_id in [burst_ids[0], burst_ids[1]] {
        let entry = cached_maps.iter().find(|m| m.id == parked_id).unwrap();
        assert_eq!(
            unsafe { (*entry.page()).magic.load_acquire() },
            PAGE_DEINITIALIZED_MAGIC
        );
    }
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_sender_on_existing_from_env_null_client_id() {
    use alloc::format;

    use shmem_providers::ShMemDescription;

    use crate::{LlmpSender, NULL_ENV_STR, PageRetention, unlink_tests::is_reexec_child};

    const PREFIX: &str = "LLMP_SENDER_NULL_CLIENT_ID_TEST";

    struct EnvCleanup;
    impl Drop for EnvCleanup {
        fn drop(&mut self) {
            // # Safety
            // Dedicated single-threaded child process.
            unsafe {
                ShMemDescription::remove_from_env(PREFIX);
                std::env::remove_var(format!("{PREFIX}_CLIENT_ID"));
                std::env::remove_var(format!("{PREFIX}_OFFSET"));
            }
        }
    }

    if !is_reexec_child(
        "LLMP_SENDER_NULL_CLIENT_ID_CHILD",
        "tests::test_sender_on_existing_from_env_null_client_id",
    ) {
        return;
    }

    let _cleanup = EnvCleanup;
    let (sp, mut sender, mut rx) = in_mem_pair(ClientId(42), PageRetention::PruneWhenDrained, 4096);
    sender.send_buf(Tag(1), b"before").unwrap();
    sender.set_id(ClientId(99));

    // # Safety
    // Dedicated single-threaded child process.
    unsafe { sender.to_env(PREFIX).unwrap() };
    let explicit = LlmpSender::on_existing_from_env(sp.clone(), PREFIX).unwrap();
    assert_eq!(explicit.id(), ClientId(99));
    drop(explicit);

    // # Safety
    // Dedicated single-threaded child process.
    unsafe { std::env::set_var(format!("{PREFIX}_CLIENT_ID"), NULL_ENV_STR) };
    let mut restored = LlmpSender::on_existing_from_env(sp, PREFIX).unwrap();
    assert_eq!(restored.id(), ClientId(42));
    restored.send_buf(Tag(2), b"after").unwrap();

    assert_eq!(
        rx.recv_buf().unwrap().unwrap(),
        (ClientId(42), Tag(1), b"before".as_slice())
    );
    assert_eq!(
        rx.recv_buf().unwrap().unwrap(),
        (ClientId(42), Tag(2), b"after".as_slice())
    );
    drop(restored);
    drop(rx);
    drop(sender);
}

#[test]
fn test_on_existing_shmem_validation_and_limits() {
    use core::sync::atomic::Ordering;

    use crate::{
        BrokerId, LLMP_FLAG_INITIALIZED, LLMP_TAG_END_OF_PAGE, LLMP_TAG_NEW_SHM_CLIENT,
        LLMP_TAG_UNINITIALIZED, LLMP_TAG_UNSET, LlmpBroker, LlmpReceiver, LlmpSender, MAX_MAP_SIZE,
        MessageId, PageRetention, PublishMode, RetentionState, UnlinkPolicy,
        llmp_page_messages_mut_ptr, unlink_tests::InMemShMemProvider,
    };

    let mut sp = InMemShMemProvider::new().unwrap();

    // `page_seq == u64::MAX` returns Err and releases the passed ShMem.
    let mut overflow_map = LlmpSharedMap::new(ClientId(1), sp.new_shmem(4096).unwrap());
    let overflow_id = overflow_map.id;
    unsafe {
        (*overflow_map.page_mut()).page_seq.store_relaxed(u64::MAX);
    }
    assert!(LlmpSender::on_existing_shmem(sp.clone(), overflow_map.shmem, None).is_err());
    assert!(sp.shmem_from_id_and_size(overflow_id, 4096).is_err());

    // `apply_saved_offset` rejects `message_id > current_msg_id` and caches `highest_msg_id`.
    let mut bad_rx_map = LlmpSharedMap::new(ClientId(1), sp.new_shmem(4096).unwrap());
    let bad_rx_id = bad_rx_map.id;
    unsafe {
        let page = bad_rx_map.page_mut();
        let first = llmp_page_messages_mut_ptr(page);
        (*first).message_id = MessageId(5);
        (*first).buf_len = 0;
        (*first).buf_len_padded = 0;
        (*page).current_msg_id.store(1, Ordering::Release);
    }
    assert!(LlmpReceiver::on_existing_shmem(sp.clone(), bad_rx_map.shmem, Some(0)).is_err());
    assert!(sp.shmem_from_id_and_size(bad_rx_id, 4096).is_err());

    let mut sender = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(1),
        PageRetention::PruneWhenDrained,
        4096,
    )
    .unwrap();
    sender.send_buf(Tag(1), b"a").unwrap();
    sender.send_buf(Tag(2), b"b").unwrap();
    let rx_shm = sp
        .shmem_from_description(sender.initial_shmem_description())
        .unwrap();
    let mut rx = LlmpReceiver::on_existing_shmem(sp.clone(), rx_shm, Some(0)).unwrap();
    assert_eq!(rx.highest_msg_id, MessageId(2));
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"b");

    // `initial_map_size` rounding past `MAX_MAP_SIZE` (`isize::MAX`) is rejected.
    assert!(
        LlmpSender::with_initial_map_size(
            sp.clone(),
            ClientId(1),
            PageRetention::KeepForever,
            MAX_MAP_SIZE + 1,
        )
        .is_err()
    );
    assert!(
        LlmpSender::with_initial_map_size(
            sp.clone(),
            ClientId(1),
            PageRetention::KeepForever,
            usize::MAX,
        )
        .is_err()
    );

    // `forward_buf_inner` rejects reserved framing tags.
    for reserved in [
        LLMP_TAG_UNSET,
        LLMP_TAG_UNINITIALIZED,
        LLMP_TAG_END_OF_PAGE,
        LLMP_TAG_NEW_SHM_CLIENT,
    ] {
        assert!(
            sender
                .forward_buf_inner(
                    ClientId(1),
                    BrokerId::LOCAL,
                    reserved,
                    LLMP_FLAG_INITIALIZED,
                    b"x",
                    PublishMode::Immediate,
                )
                .is_err()
        );
    }

    // `LlmpConnection::describe` returns `Err` instead of panicking on `IsBroker`.
    let broker =
        LlmpBroker::with_initial_map_size(sp, (), PageRetention::KeepForever, 4096).unwrap();
    let conn = IsBroker { broker };
    assert!(matches!(
        conn.describe(),
        Err(libafl_core::Error::Unsupported(..))
    ));

    // `UnlinkPolicy::max_retained_pages = Some(0)` does not retain reusable pages.
    let mut sole_sp = InMemShMemProvider::with_sole_reclaim();
    let policy = UnlinkPolicy::new(Duration::from_mins(1))
        .with_min_retained_pages(0)
        .with_max_retained_pages(Some(0));
    let mut unlink_sender = LlmpSender::with_initial_map_size(
        sole_sp.clone(),
        ClientId(0),
        PageRetention::UnlinkAfter(policy),
        4096,
    )
    .unwrap();
    let first_id = unlink_sender.out_shmems[0].id;
    unsafe { unlink_sender.handle_out_eop(64).unwrap() };
    assert!(matches!(
        &unlink_sender.retention,
        RetentionState::UnlinkAfter(state) if state.reusable_pages.is_empty()
    ));
    assert!(sole_sp.shmem_from_id_and_size(first_id, 4096).is_err());
}
