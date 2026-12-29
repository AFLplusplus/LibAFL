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

fn os_page_size() -> usize {
    // # Safety
    // `_SC_PAGESIZE` is a standard read-only `sysconf` query.
    let size = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };
    usize::try_from(size).expect("sysconf(_SC_PAGESIZE) returned invalid size")
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_connection() {
    let shmem_provider = StdShMemProvider::new().unwrap();
    let (mut broker, port) =
        super::LlmpBroker::create_attach_to_ephemeral_tcp(shmem_provider.clone(), ()).unwrap();

    // Add the first client (2nd, actually, because of the tcp listener client)
    let mut client = match LlmpConnection::on_port(shmem_provider.clone(), port).unwrap() {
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
    assert_eq!(broker.inner.clients_for_test().len(), 2);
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
    let (mut broker, port) =
        super::LlmpBroker::create_attach_to_ephemeral_tcp(shmem_provider.clone(), ()).unwrap();

    let client = match LlmpConnection::on_port(shmem_provider.clone(), port).unwrap() {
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
    let (mut broker, port) =
        super::LlmpBroker::create_attach_to_ephemeral_tcp(shmem_provider.clone(), ()).unwrap();

    let mut client = match LlmpConnection::on_port(shmem_provider.clone(), port).unwrap() {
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

    unsafe { sender.reset().unwrap() };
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
    use core::{mem::size_of, num::NonZeroUsize};

    use shmem_providers::NopShMemProvider;
    use tuple_list::tuple_list;

    use crate::{
        Broker, Flags, LLMP_TAG_CLIENT_EXIT, LlmpBroker, LlmpBrokerInner, LlmpHook,
        LlmpHookContext, LlmpMsg, LlmpMsgHookResult, LlmpReceiver, LlmpSender,
    };

    #[derive(Debug)]
    struct TestHook;
    impl LlmpHook for TestHook {
        fn on_new_message(
            &mut self,
            ctx: &mut LlmpHookContext<'_>,
            _client_id: ClientId,
            tag: &mut Tag,
            flags: &mut Flags,
            msg: &[u8],
        ) -> Result<LlmpMsgHookResult, libafl_core::Error> {
            match *tag {
                Tag(0x1) => Ok(LlmpMsgHookResult::Handled),
                Tag(0x10) => {
                    *tag = Tag(0x20);
                    *flags = Flags(0x3);
                    Ok(LlmpMsgHookResult::ForwardToClients)
                }
                Tag(0x30) => {
                    // Rewrite the payload: emit a replacement and drop the original.
                    let mut rewritten = msg.to_vec();
                    rewritten.reverse();
                    assert_eq!(
                        (ctx.sender(), ctx.broker()),
                        (ClientId(3), crate::BrokerId::LOCAL)
                    );
                    ctx.emit_as_sender(Tag(0x31), *flags, rewritten);
                    Ok(LlmpMsgHookResult::Handled)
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
        (ClientId(1), Tag(0x20), Flags(0x3), &[0xAA][..])
    );

    // Payload rewrites go through `emit_as_sender`.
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
    assert_eq!(
        out_rx2.recv_buf().unwrap().unwrap(),
        (ClientId(3), Tag(0x31), &[4, 3, 2, 1][..])
    );
    assert!(out_rx2.recv_buf().unwrap().is_none());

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
    let off = p2p
        .receiver()
        .snapshot_description()
        .unwrap()
        .last_message_offset;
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
    while broker.inner().clients_for_test().len() < 5 {
        broker.broker_once().unwrap();
        std::thread::yield_now();
    }
    assert!(
        broker
            .inner()
            .clients_for_test()
            .iter()
            .map(|c| c.id.0)
            .eq(0..5)
    );
    assert_eq!(broker.inner().num_clients_seen, 5);
    broker.broker_once().unwrap();
    assert_eq!(
        c1.recv_buf().unwrap().unwrap(),
        (ClientId(1), Tag(0xBEEF), b"hi".as_slice())
    );
}

#[test]
#[serial]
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

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_llmp_listener_addrs() {
    use core::net::{Ipv4Addr, SocketAddr};
    use std::net::TcpListener;

    use tuple_list::tuple_list;

    use crate::{Listener, LlmpBroker, PageRetention, unlink_tests::InMemShMemProvider};

    const MAP_SIZE: usize = 64 * 1024;

    let sp = StdShMemProvider::new().unwrap();
    let mut broker =
        LlmpBroker::with_initial_map_size(sp, tuple_list!(), PageRetention::KeepForever, MAP_SIZE)
            .unwrap();
    assert_eq!(broker.listener_addrs(), []);
    assert_eq!(broker.inner().listener_addrs(), []);

    // Wildcard bind (`0.0.0.0:0`) is normalized to `127.0.0.1:<port>`.
    let wildcard_listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let wildcard_port = wildcard_listener.local_addr().unwrap().port();
    assert_ne!(wildcard_port, 0);
    let expected_first = SocketAddr::from((Ipv4Addr::LOCALHOST, wildcard_port));
    let jh1 = broker
        .inner_mut()
        .launch_listener(Listener::Tcp(wildcard_listener))
        .unwrap();
    assert_eq!(broker.listener_addrs(), &[expected_first]);
    assert_eq!(broker.inner().listener_addrs(), &[expected_first]);

    // Subsequent listeners preserve launch order (including `launch_ephemeral_tcp_listener`).
    let (ephemeral_port, jh2) = broker.inner_mut().launch_ephemeral_tcp_listener().unwrap();
    assert_ne!(ephemeral_port, 0);
    let expected_second = SocketAddr::from((Ipv4Addr::LOCALHOST, ephemeral_port));
    assert_eq!(broker.listener_addrs(), &[expected_first, expected_second]);
    assert_eq!(
        broker.inner().listener_addrs(),
        &[expected_first, expected_second]
    );

    drop(broker);
    jh1.join().unwrap();
    jh2.join().unwrap();

    // Ephemeral constructor returns the assigned port directly without magic port `0`.
    let (ephemeral_broker, assigned_port) =
        LlmpBroker::create_attach_to_ephemeral_tcp(StdShMemProvider::new().unwrap(), tuple_list!())
            .unwrap();
    assert_ne!(assigned_port, 0);
    assert_eq!(ephemeral_broker.listener_addrs().len(), 1);
    assert_eq!(ephemeral_broker.listener_addrs()[0].port(), assigned_port);
    drop(ephemeral_broker);

    // Failed `launch_listener` must not append an address.
    let inmem_sp = InMemShMemProvider::new().unwrap();
    let mut inmem_broker = LlmpBroker::with_initial_map_size(
        inmem_sp,
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    assert_eq!(inmem_broker.listener_addrs(), []);
    let fail_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    assert!(
        inmem_broker
            .inner_mut()
            .launch_listener(Listener::Tcp(fail_listener))
            .is_err()
    );
    assert_eq!(inmem_broker.listener_addrs(), []);
    assert_eq!(inmem_broker.inner().listener_addrs(), []);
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
        reset_sender.reset().unwrap();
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
    let ReceiverMode::Refcounted { cached_maps, .. } = &rx.mode else {
        panic!("expected Refcounted");
    };
    unsafe { (*cached_maps[0].page).page_seq.store_relaxed(6) };
    let resized_shm = sp.replace_with_unanchored_page(p1_id, ClientId(2), 6, 8192);
    let mut resized_sender = LlmpSender::on_existing_shmem(sp.clone(), resized_shm, None).unwrap();
    resized_sender.send_buf(Tag(5), b"resized-seg").unwrap();
    write_eop(
        &mut fresh_sender,
        6,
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
fn test_llmp_refcounted_rejects_non_monotonic_eop_and_cycle() {
    use core::sync::atomic::Ordering;

    use shmem_providers::ShMemDescription;

    use crate::{LlmpPageLink, PageRetention, llmp_msg_buf_mut_ptr};

    let map_size = os_page_size();
    for forged_seq in [1_u64, 2_u64, 3_u64] {
        let (_sp, mut sender, mut rx) =
            in_mem_pair(ClientId(1), PageRetention::KeepForever, map_size);
        let p0_id = sender.out_shmems[0].id;
        unsafe { sender.handle_out_eop(64).unwrap() };
        sender.send_buf(Tag(1), b"on-p1").unwrap();
        assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"on-p1");

        // Link p1 (seq 2) back to p0 (seq 1): seq 1/2 fail monotonicity, seq 3 fails seq match.
        unsafe {
            let eop = sender.alloc_eop();
            llmp_msg_buf_mut_ptr(eop)
                .cast::<LlmpPageLink>()
                .write_unaligned(LlmpPageLink::from_description(
                    forged_seq,
                    ShMemDescription {
                        id: p0_id,
                        size: map_size,
                    },
                ));
            let mid = sender.current_msg_id + 1;
            (*eop).sender = sender.id;
            (*sender.active_page).size_used = sender.size_used_bytes();
            (*sender.active_page)
                .current_msg_id
                .store(mid, Ordering::Release);
            sender.current_msg_id = mid;
        }
        assert!(
            rx.recv_buf().is_err(),
            "expected error for seq {forged_seq}"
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
    let mut conn = IsBroker { broker };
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

#[test]
fn test_tcp_remote_new_message_ref_roundtrip_and_framing() {
    use alloc::{collections::VecDeque, vec::Vec};
    use std::io::{self, Cursor, Read};

    use crate::{
        Flags, LLMP_FLAG_COMPRESSED, LLMP_FLAG_FROM_B2B, TcpRemoteNewMessage,
        transport::{
            LLMP_STREAM_BUF_SHRINK_TO, LLMP_TCP_MAX_HANDSHAKE_LEN, LLMP_TCP_MAX_MSG_LEN,
            RecvOutcome, TcpRemoteNewMessageRef, recv_stream_msg_into,
            recv_stream_msg_into_interruptible, send_stream_msg_with_limit, shrink_stream_buf,
        },
    };

    struct ScriptedReader(VecDeque<io::Result<Vec<u8>>>);

    impl Read for ScriptedReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            match self.0.pop_front() {
                None => Ok(0),
                Some(Err(err)) => Err(err),
                Some(Ok(chunk)) => {
                    let n = chunk.len().min(out.len());
                    out[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.0.push_front(Ok(chunk[n..].to_vec()));
                    }
                    Ok(n)
                }
            }
        }
    }

    // 1. `TcpRemoteNewMessage` <-> `TcpRemoteNewMessageRef` wire-format identity and borrowing.
    let samples: [Vec<u8>; 3] = [
        Vec::new(),
        b"hello-b2b".to_vec(),
        (0..4096_usize).map(|i| (i & 0xFF) as u8).collect(),
    ];
    for (idx, payload) in samples.into_iter().enumerate() {
        let client_id = ClientId(if idx == 0 { 0 } else { 0x1234_5678 });
        let tag = Tag(0xABCD_0000 + idx as u32);
        let flags = if idx == 1 {
            LLMP_FLAG_COMPRESSED | LLMP_FLAG_FROM_B2B
        } else {
            Flags(0)
        };
        let owned = TcpRemoteNewMessage {
            client_id,
            tag,
            flags,
            payload: payload.clone(),
        };
        let borrowed = TcpRemoteNewMessageRef {
            client_id,
            tag,
            flags,
            payload: &payload,
        };
        let owned_bytes = postcard::to_allocvec(&owned).unwrap();
        let borrowed_bytes = postcard::to_allocvec(&borrowed).unwrap();
        assert_eq!(owned_bytes, borrowed_bytes);

        let decoded_ref: TcpRemoteNewMessageRef<'_> = postcard::from_bytes(&owned_bytes).unwrap();
        assert_eq!(decoded_ref.client_id, client_id);
        assert_eq!(decoded_ref.tag, tag);
        assert_eq!(decoded_ref.flags, flags);
        assert_eq!(decoded_ref.payload, payload.as_slice());
        if !payload.is_empty() {
            let start = owned_bytes.as_ptr().addr();
            let end = start + owned_bytes.len();
            let p = decoded_ref.payload.as_ptr().addr();
            assert!(
                p >= start && p + decoded_ref.payload.len() <= end,
                "expected deserialized payload to borrow directly from input slice"
            );
        }

        let from_slice = TcpRemoteNewMessage::try_from(borrowed_bytes.as_slice()).unwrap();
        let from_ref = TcpRemoteNewMessage::try_from(&borrowed_bytes).unwrap();
        let from_vec = TcpRemoteNewMessage::try_from(borrowed_bytes).unwrap();
        for msg in [from_slice, from_ref, from_vec] {
            assert_eq!(msg.client_id, client_id);
            assert_eq!(msg.tag, tag);
            assert_eq!(msg.flags, flags);
            assert_eq!(msg.payload, payload);
        }
    }

    // 2. Handshake cap rejection (64 KiB + 1) without allocating, plus shrink on read error.
    let mut buf = Vec::new();
    let mut oversized = Cursor::new((LLMP_TCP_MAX_HANDSHAKE_LEN + 1).to_be_bytes());
    assert!(recv_stream_msg_into(&mut oversized, &mut buf, LLMP_TCP_MAX_HANDSHAKE_LEN).is_err());
    assert_eq!(buf.len(), 0);
    assert_eq!(buf.capacity(), 0);

    let mut big_buf = vec![0xAA_u8; 256 * 1024];
    let mut truncated = Cursor::new(16_u32.to_be_bytes());
    assert!(
        recv_stream_msg_into(&mut truncated, &mut big_buf, LLMP_TCP_MAX_HANDSHAKE_LEN).is_err()
    );
    assert_eq!(big_buf.len(), 0);
    assert!(big_buf.capacity() >= LLMP_STREAM_BUF_SHRINK_TO);
    assert!(big_buf.capacity() < 256 * 1024);

    // 3. `send_stream_msg_with_limit` rejects oversized frames and shrinks, and both it and
    //    `shrink_stream_buf` shrink buffers above the 1 MiB high-water mark.
    let mut frame_buf = Vec::with_capacity(256 * 1024);
    let mut sink = io::sink();
    let small_msg = TcpRemoteNewMessageRef {
        client_id: ClientId(1),
        tag: Tag(2),
        flags: Flags(0),
        payload: &[7_u8; 64],
    };
    assert!(send_stream_msg_with_limit(&mut sink, &small_msg, &mut frame_buf, 32).is_err());
    assert_eq!(frame_buf.len(), 0);
    assert!(frame_buf.capacity() < 256 * 1024);

    let large_payload = vec![0x55_u8; 1024 * 1024 + 1024];
    let large_msg = TcpRemoteNewMessageRef {
        client_id: ClientId(1),
        tag: Tag(3),
        flags: Flags(0),
        payload: &large_payload,
    };
    send_stream_msg_with_limit(&mut sink, &large_msg, &mut frame_buf, LLMP_TCP_MAX_MSG_LEN)
        .unwrap();
    assert_eq!(frame_buf.len(), 0);
    assert!(frame_buf.capacity() >= LLMP_STREAM_BUF_SHRINK_TO);
    assert!(frame_buf.capacity() < 1024 * 1024);

    let mut recv_buf = large_payload;
    shrink_stream_buf(&mut recv_buf);
    assert_eq!(recv_buf.len(), 0);
    assert!(recv_buf.capacity() < 1024 * 1024);

    // 4. Interruptible framing preserves partial reads across Interrupted/WouldBlock/TimedOut.
    let body = b"partial-frame-ok";
    let hdr = (body.len() as u32).to_be_bytes();
    let mut reader = ScriptedReader(VecDeque::from([
        Ok(hdr[..2].to_vec()),
        Err(io::Error::from(io::ErrorKind::WouldBlock)),
        Err(io::Error::from(io::ErrorKind::Interrupted)),
        Ok(hdr[2..].to_vec()),
        Err(io::Error::from(io::ErrorKind::TimedOut)),
        Ok(body[..7].to_vec()),
        Err(io::Error::from(io::ErrorKind::TimedOut)),
        Ok(body[7..].to_vec()),
    ]));
    let mut out = vec![0xFF_u8; 4];
    assert_eq!(
        recv_stream_msg_into_interruptible(&mut reader, &mut out, 1024, || false).unwrap(),
        RecvOutcome::Message
    );
    assert_eq!(out, body);

    // Clean EOF on frame boundary.
    let mut empty = ScriptedReader(VecDeque::new());
    assert_eq!(
        recv_stream_msg_into_interruptible(&mut empty, &mut out, 1024, || false).unwrap(),
        RecvOutcome::Eof
    );
    assert_eq!(out.len(), 0);

    // Zero-length payload frame succeeds without triggering `EofAtStart`.
    let mut zero_len = ScriptedReader(VecDeque::from([Ok(0_u32.to_be_bytes().to_vec())]));
    out.extend_from_slice(b"stale");
    assert_eq!(
        recv_stream_msg_into_interruptible(&mut zero_len, &mut out, 1024, || false).unwrap(),
        RecvOutcome::Message
    );
    assert_eq!(out.len(), 0);

    // Stop requested mid-payload on `TimedOut` (after allowing the preceding partial read).
    let mut stop_reader = ScriptedReader(VecDeque::from([
        Ok(hdr.to_vec()),
        Ok(body[..3].to_vec()),
        Err(io::Error::from(io::ErrorKind::TimedOut)),
    ]));
    let mut stop_checks = 0_usize;
    assert_eq!(
        recv_stream_msg_into_interruptible(&mut stop_reader, &mut out, 1024, || {
            stop_checks += 1;
            stop_checks >= 2
        })
        .unwrap(),
        RecvOutcome::Stopped
    );
    assert_eq!(stop_checks, 2);
    assert!(stop_reader.0.is_empty());
    assert_eq!(out.len(), 0);

    // Stop requested immediately after a partial `Ok(n)` read (guards against slow-trickle peers).
    let mut trickle_reader = ScriptedReader(VecDeque::from([
        Ok(hdr.to_vec()),
        Ok(body[..3].to_vec()),
        Ok(body[3..].to_vec()),
    ]));
    assert_eq!(
        recv_stream_msg_into_interruptible(&mut trickle_reader, &mut out, 1024, || true).unwrap(),
        RecvOutcome::Stopped
    );
    assert_eq!(trickle_reader.0.len(), 1);
    assert_eq!(out.len(), 0);

    // Mid-header and mid-payload EOF must report `UnexpectedEof`.
    for chunks in [
        vec![Ok(hdr[..2].to_vec())],
        vec![Ok(hdr.to_vec())],
        vec![Ok(hdr.to_vec()), Ok(body[..5].to_vec())],
    ] {
        let mut r = ScriptedReader(VecDeque::from(chunks));
        let err = recv_stream_msg_into_interruptible(&mut r, &mut out, 1024, || false).unwrap_err();
        assert!(
            matches!(err, libafl_core::Error::OsError(ref e, ..) if e.kind() == io::ErrorKind::UnexpectedEof),
            "expected UnexpectedEof, got {err:?}"
        );
        assert_eq!(out.len(), 0);
    }
}

#[test]
fn test_tcp_bounded_send_and_vectored_framing() {
    use alloc::{collections::VecDeque, vec::Vec};
    use std::io::{self, Cursor, IoSlice, Read, Write};

    use libafl_core::Error;
    use serde::{Serialize, Serializer};

    use crate::{
        Flags, LLMP_FLAG_COMPRESSED, LLMP_FLAG_FROM_B2B, TcpRemoteNewMessage,
        transport::{
            LLMP_TCP_MAX_MSG_LEN, SendOutcome, TcpRemoteNewMessageRef, recv_stream_msg_into,
            send_remote_msg_interruptible, send_stream_msg_with_limit, shrink_stream_buf,
        },
    };

    struct ScriptedWriter {
        steps: VecDeque<io::Result<usize>>,
        written: Vec<u8>,
    }

    impl Write for ScriptedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_vectored(&[IoSlice::new(buf)])
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            let mut rem = self.steps.pop_front().unwrap_or(Ok(usize::MAX))?;
            let mut copied = 0;
            for buf in bufs {
                let n = buf.len().min(rem);
                self.written.extend_from_slice(&buf[..n]);
                copied += n;
                rem -= n;
                if rem == 0 {
                    break;
                }
            }
            Ok(copied)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailingSer;

    impl Serialize for FailingSer {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("boom"))
        }
    }

    // 1. `send_remote_msg_interruptible` matches framed `TcpRemoteNewMessage` byte-for-byte across
    //    varint boundaries and enforces the exact `header + payload <= max_len` cap.
    let cases = [
        (ClientId(0), Tag(0), Flags(0), 0_usize),
        (ClientId(1), Tag(127), LLMP_FLAG_FROM_B2B, 127),
        (
            ClientId(0x1234_5678),
            Tag(128),
            LLMP_FLAG_COMPRESSED | LLMP_FLAG_FROM_B2B,
            128,
        ),
        (ClientId(u32::MAX), Tag(u32::MAX), Flags(u32::MAX), 16_384),
    ];
    let mut expected_frame = Vec::new();
    let mut scratch = Vec::new();
    for (client_id, tag, flags, len) in cases {
        let payload: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
        let owned = TcpRemoteNewMessage {
            client_id,
            tag,
            flags,
            payload: payload.clone(),
        };
        expected_frame.clear();
        send_stream_msg_with_limit(
            &mut expected_frame,
            &owned,
            &mut scratch,
            LLMP_TCP_MAX_MSG_LEN,
        )
        .unwrap();
        let body_len = u32::try_from(expected_frame.len() - size_of::<u32>()).unwrap();

        let borrowed = TcpRemoteNewMessageRef {
            client_id,
            tag,
            flags,
            payload: &payload,
        };
        let mut actual = Vec::new();
        assert_eq!(
            send_remote_msg_interruptible(&mut actual, &borrowed, body_len, || false).unwrap(),
            SendOutcome::Sent
        );
        assert_eq!(actual, expected_frame);

        // One byte below `body_len` (even when `payload.len() <= max_len`) rejects before writing.
        let mut rejected = Vec::new();
        let err = send_remote_msg_interruptible(&mut rejected, &borrowed, body_len - 1, || false)
            .unwrap_err();
        assert!(matches!(err, Error::IllegalState(..)), "got {err:?}");
        assert_eq!(rejected.len(), 0);
    }

    // 2. Partial vectored writes across header, header/payload boundary, and payload, plus
    //    retryable errors, `Stopped`, and `WriteZero`.
    let msg = TcpRemoteNewMessageRef {
        client_id: ClientId(0x1234),
        tag: Tag(0x5678),
        flags: LLMP_FLAG_FROM_B2B,
        payload: b"vectored-payload-data",
    };
    expected_frame.clear();
    send_stream_msg_with_limit(
        &mut expected_frame,
        &msg,
        &mut scratch,
        LLMP_TCP_MAX_MSG_LEN,
    )
    .unwrap();
    let header_len = expected_frame.len() - msg.payload.len();

    let mut writer = ScriptedWriter {
        steps: VecDeque::from([
            Ok(2),
            Err(io::Error::from(io::ErrorKind::Interrupted)),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Ok(header_len - 2 + 5), // crosses header -> payload boundary
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Ok(4),
            Ok(usize::MAX),
        ]),
        written: Vec::new(),
    };
    assert_eq!(
        send_remote_msg_interruptible(&mut writer, &msg, LLMP_TCP_MAX_MSG_LEN, || false).unwrap(),
        SendOutcome::Sent
    );
    assert_eq!(writer.written, expected_frame);

    let mut stop_on_timeout = ScriptedWriter {
        steps: VecDeque::from([Ok(3), Err(io::Error::from(io::ErrorKind::TimedOut))]),
        written: Vec::new(),
    };
    let mut checks = 0_usize;
    assert_eq!(
        send_remote_msg_interruptible(&mut stop_on_timeout, &msg, LLMP_TCP_MAX_MSG_LEN, || {
            checks += 1;
            checks >= 2
        })
        .unwrap(),
        SendOutcome::Stopped
    );
    assert_eq!(checks, 2);
    assert!(stop_on_timeout.steps.is_empty());

    let mut stop_on_partial = ScriptedWriter {
        steps: VecDeque::from([Ok(3), Ok(usize::MAX)]),
        written: Vec::new(),
    };
    assert_eq!(
        send_remote_msg_interruptible(&mut stop_on_partial, &msg, LLMP_TCP_MAX_MSG_LEN, || true)
            .unwrap(),
        SendOutcome::Stopped
    );
    assert_eq!(stop_on_partial.steps.len(), 1);

    let mut zero_writer = ScriptedWriter {
        steps: VecDeque::from([Ok(2), Ok(0)]),
        written: Vec::new(),
    };
    let err = send_remote_msg_interruptible(&mut zero_writer, &msg, LLMP_TCP_MAX_MSG_LEN, || false)
        .unwrap_err();
    assert!(
        matches!(err, Error::OsError(ref e, ..) if e.kind() == io::ErrorKind::WriteZero),
        "expected WriteZero, got {err:?}"
    );

    // 3. Bounded serialization stops at `max_len` without pre-allocating, and preserves buffer
    //    capacity on `Serialize` error.
    let big = vec![0xAB_u8; 64 * 1024];
    let big_ref = TcpRemoteNewMessageRef {
        client_id: ClientId(1),
        tag: Tag(2),
        flags: Flags(0),
        payload: &big,
    };
    let mut sink = io::sink();
    let mut bounded_bulk = Vec::new();
    let err = send_stream_msg_with_limit(&mut sink, &big_ref, &mut bounded_bulk, 32).unwrap_err();
    assert!(matches!(err, Error::IllegalState(..)), "got {err:?}");
    assert!(bounded_bulk.capacity() <= 32 + size_of::<u32>());

    let mut bounded_seq = Vec::new();
    let err = send_stream_msg_with_limit(&mut sink, &big, &mut bounded_seq, 32).unwrap_err();
    assert!(matches!(err, Error::IllegalState(..)), "got {err:?}");
    assert!(bounded_seq.capacity() <= 32 + size_of::<u32>());

    let mut bounded_zero = Vec::new();
    assert!(send_stream_msg_with_limit(&mut sink, &1_u8, &mut bounded_zero, 0).is_err());
    assert!(bounded_zero.capacity() <= size_of::<u32>());

    let mut preserved = Vec::with_capacity(4096);
    assert!(send_stream_msg_with_limit(&mut sink, &FailingSer, &mut preserved, 1024).is_err());
    assert_eq!(preserved.len(), 0);
    assert!(preserved.capacity() >= 4096);

    // 4. Growing into `(512 KiB, 1 MiB]` clamps at the 1 MiB high-water mark instead of doubling
    //    past it and immediately shrinking back down.
    let mut recv_buf = Vec::with_capacity(600 * 1024);
    let mut frame_700k = Cursor::new((700 * 1024_u32).to_be_bytes()).chain(io::repeat(0x33));
    recv_stream_msg_into(&mut frame_700k, &mut recv_buf, LLMP_TCP_MAX_MSG_LEN).unwrap();
    let cap_after_700k = recv_buf.capacity();
    let ptr_after_700k = recv_buf.as_ptr();
    assert!(cap_after_700k <= 1024 * 1024);
    shrink_stream_buf(&mut recv_buf);
    assert_eq!(recv_buf.capacity(), cap_after_700k);

    let mut frame_701k = Cursor::new((701 * 1024_u32).to_be_bytes()).chain(io::repeat(0x44));
    recv_stream_msg_into(&mut frame_701k, &mut recv_buf, LLMP_TCP_MAX_MSG_LEN).unwrap();
    assert_eq!(recv_buf.capacity(), cap_after_700k);
    assert_eq!(recv_buf.as_ptr(), ptr_after_700k);

    let mut send_buf = Vec::with_capacity(600 * 1024);
    let mid_msg = TcpRemoteNewMessageRef {
        client_id: ClientId(1),
        tag: Tag(4),
        flags: Flags(0),
        payload: &recv_buf[..700 * 1024],
    };
    send_stream_msg_with_limit(&mut sink, &mid_msg, &mut send_buf, LLMP_TCP_MAX_MSG_LEN).unwrap();
    assert!(send_buf.capacity() >= 700 * 1024);
    assert!(send_buf.capacity() <= 1024 * 1024);
}

fn attach_local_client<HT>(
    sp: &mut StdShMemProvider,
    broker: &mut crate::LlmpBroker<HT, shmem_providers::StdShMem, StdShMemProvider>,
    map_size: usize,
) -> (
    crate::LlmpSender<shmem_providers::StdShMem, StdShMemProvider>,
    crate::LlmpReceiver<shmem_providers::StdShMem, StdShMemProvider>,
) {
    let mut sender = crate::LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(0),
        crate::PageRetention::PruneWhenDrained,
        map_size,
    )
    .unwrap();
    let raw = sp
        .shmem_from_description(sender.initial_shmem_description())
        .unwrap();
    let map = LlmpSharedMap::try_existing_matching(raw, crate::ExpectedPage::Unanchored)
        .unwrap_or_else(|r| panic!("attach failed: {}", r.release_into(sp)));
    sender.id = broker.inner.register_client(map);
    let bcast = sp
        .shmem_from_description(broker.inner.initial_shmem_description())
        .unwrap();
    let rx = crate::LlmpReceiver::on_existing_shmem(sp.clone(), bcast, None).unwrap();
    (sender, rx)
}

fn accept_mock_b2b_peer(
    listener: &std::net::TcpListener,
    broker_shmem_description: shmem_providers::ShMemDescription,
    accepted_broker_id: crate::BrokerId,
    timeout: Duration,
) -> std::net::TcpStream {
    use crate::{
        TcpRequest, TcpResponse, send_tcp_msg,
        transport::{LLMP_TCP_MAX_HANDSHAKE_LEN, recv_stream_msg},
    };

    let (mut stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    send_tcp_msg(
        &mut stream,
        &TcpResponse::BrokerConnectHello {
            broker_shmem_description,
            hostname: "mock-peer".into(),
        },
    )
    .unwrap();
    let req: TcpRequest = recv_stream_msg(&mut stream, LLMP_TCP_MAX_HANDSHAKE_LEN)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(matches!(req, TcpRequest::RemoteBrokerHello { .. }));
    send_tcp_msg(
        &mut stream,
        &TcpResponse::RemoteBrokerAccepted {
            broker_id: accepted_broker_id,
        },
    )
    .unwrap();
    stream
}

fn spawn_mock_b2b_server<F>(
    broker_shmem_description: shmem_providers::ShMemDescription,
    accepted_broker_id: crate::BrokerId,
    timeout: Duration,
    handler: F,
) -> (core::net::SocketAddr, std::thread::JoinHandle<()>)
where
    F: FnOnce(std::net::TcpStream) + Send + 'static,
{
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let stream = accept_mock_b2b_peer(
            &listener,
            broker_shmem_description,
            accepted_broker_id,
            timeout,
        );
        handler(stream);
    });
    (addr, handle)
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_b2b_full_duplex_bidirectional() {
    use alloc::{sync::Arc, vec::Vec};
    use std::{net::TcpListener, time::Instant};

    use tuple_list::tuple_list;

    use crate::{LLMP_FLAG_FROM_B2B, Listener, LlmpBroker, PageRetention};

    const MAP_SIZE: usize = 64 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);
    const COUNT: u8 = 8;

    let mut sp = StdShMemProvider::new().unwrap();
    let mut broker_a = LlmpBroker::with_initial_map_size(
        sp.clone(),
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    let tcp_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_a = tcp_l.local_addr().unwrap();
    let jh_a = broker_a
        .inner_mut()
        .launch_listener(Listener::Tcp(tcp_l))
        .unwrap();

    let mut broker_b = LlmpBroker::with_initial_map_size(
        sp.clone(),
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    broker_b.inner_mut().connect_b2b(addr_a).unwrap();

    let (mut tx_a, mut rx_a) = attach_local_client(&mut sp, &mut broker_a, MAP_SIZE);
    let (mut tx_b, mut rx_b) = attach_local_client(&mut sp, &mut broker_b, MAP_SIZE);

    // Send simultaneously in both directions.
    for i in 0..COUNT {
        tx_a.send_buf(Tag(0xA0), &[i]).unwrap();
        tx_b.send_buf(Tag(0xB0), &[i]).unwrap();
    }

    let mut got_on_a = Vec::new();
    let mut got_on_b = Vec::new();
    let start = Instant::now();
    while (got_on_a.len() < COUNT as usize || got_on_b.len() < COUNT as usize)
        && start.elapsed() < TIMEOUT
    {
        let worked = broker_a.broker_once().unwrap() | broker_b.broker_once().unwrap();
        while let Some((_, tag, flags, buf)) = rx_a.recv_buf_with_flags().unwrap() {
            if tag == Tag(0xB0) {
                assert_eq!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B);
                got_on_a.push(buf[0]);
            } else if tag == Tag(0xA0) {
                assert_ne!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B, "echo to A");
            }
        }
        while let Some((_, tag, flags, buf)) = rx_b.recv_buf_with_flags().unwrap() {
            if tag == Tag(0xA0) {
                assert_eq!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B);
                got_on_b.push(buf[0]);
            } else if tag == Tag(0xB0) {
                assert_ne!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B, "echo to B");
            }
        }
        if !worked {
            sleep(Duration::from_millis(1));
        }
    }
    let expected: Vec<u8> = (0..COUNT).collect();
    assert_eq!(got_on_a, expected, "B -> A messages missing");
    assert_eq!(got_on_b, expected, "A -> B messages missing");

    let tracker_a = Arc::clone(&broker_a.inner().listener_tracker);
    let tracker_b = Arc::clone(&broker_b.inner().listener_tracker);
    drop(broker_b);
    drop(broker_a);
    assert_eq!(tracker_a.lock_state().active, 0);
    assert_eq!(tracker_b.lock_state().active, 0);
    jh_a.join().unwrap();
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_b2b_hub_and_spoke_forwarding() {
    use alloc::sync::Arc;
    use std::{net::TcpListener, time::Instant};

    use tuple_list::tuple_list;

    use crate::{LLMP_FLAG_FROM_B2B, Listener, LlmpBroker, PageRetention};

    const MAP_SIZE: usize = 64 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    let mut sp = StdShMemProvider::new().unwrap();
    let new_broker = |sp: &StdShMemProvider| {
        LlmpBroker::with_initial_map_size(
            sp.clone(),
            tuple_list!(),
            PageRetention::KeepForever,
            MAP_SIZE,
        )
        .unwrap()
    };
    // Hub A with two spokes B and C.
    let mut hub_a = new_broker(&sp);
    let tcp_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_a = tcp_l.local_addr().unwrap();
    let jh_a = hub_a
        .inner_mut()
        .launch_listener(Listener::Tcp(tcp_l))
        .unwrap();

    let mut spoke_b = new_broker(&sp);
    let mut spoke_c = new_broker(&sp);
    spoke_b.inner_mut().connect_b2b(addr_a).unwrap();
    spoke_c.inner_mut().connect_b2b(addr_a).unwrap();

    let (mut tx_b, mut rx_b) = attach_local_client(&mut sp, &mut spoke_b, MAP_SIZE);
    let (mut tx_c, mut rx_c) = attach_local_client(&mut sp, &mut spoke_c, MAP_SIZE);

    // Send B -> A -> C.
    tx_b.send_buf(Tag(0xB1), b"from-b").unwrap();

    let mut c_saw_b = false;
    let mut b_saw_c_ack = false;
    let mut b_local_copies = 0_usize;
    let mut b_echo_copies = 0_usize;
    let start = Instant::now();
    while !b_saw_c_ack && start.elapsed() < TIMEOUT {
        let worked = hub_a.broker_once().unwrap()
            | spoke_b.broker_once().unwrap()
            | spoke_c.broker_once().unwrap();
        while let Some((_, tag, flags, buf)) = rx_c.recv_buf_with_flags().unwrap() {
            if tag == Tag(0xB1) {
                assert_eq!(buf, b"from-b");
                assert_eq!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B);
                assert!(!c_saw_b, "duplicate B -> A -> C delivery");
                c_saw_b = true;
                // Send a reply C -> A -> B as a causal barrier: once B receives `0xC1`, hub A's
                // TX thread to B has already scanned past `0xB1` on A's broadcast page.
                tx_c.send_buf(Tag(0xC1), b"ack-from-c").unwrap();
            }
        }
        while let Some((_, tag, flags, buf)) = rx_b.recv_buf_with_flags().unwrap() {
            if tag == Tag(0xB1) {
                if (flags & LLMP_FLAG_FROM_B2B) == LLMP_FLAG_FROM_B2B {
                    b_echo_copies += 1;
                } else {
                    b_local_copies += 1;
                }
            } else if tag == Tag(0xC1) {
                assert_eq!(buf, b"ack-from-c");
                assert_eq!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B);
                b_saw_c_ack = true;
            }
        }
        if !worked {
            sleep(Duration::from_millis(1));
        }
    }

    assert!(c_saw_b, "expected B -> A -> C forwarding");
    assert!(b_saw_c_ack, "expected C -> A -> B reply");
    assert_eq!(b_local_copies, 1);
    assert_eq!(
        b_echo_copies, 0,
        "hub A must not echo B's message back to B"
    );

    let trackers = [
        Arc::clone(&hub_a.inner().listener_tracker),
        Arc::clone(&spoke_b.inner().listener_tracker),
        Arc::clone(&spoke_c.inner().listener_tracker),
    ];
    drop(spoke_b);
    drop(spoke_c);
    drop(hub_a);
    for t in trackers {
        assert_eq!(t.lock_state().active, 0);
    }
    jh_a.join().unwrap();
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_b2b_rejects_forged_control_tags() {
    use std::{io::Read, net::TcpListener, time::Instant};

    use tuple_list::tuple_list;

    use crate::{
        BrokerId, Flags, LLMP_SLOW_RECEIVER_PANIC, LLMP_TAG_CLIENT_EXIT, LLMP_TAG_END_OF_PAGE,
        LLMP_TAG_EXITING, LLMP_TAG_NEW_SHM_CLIENT, LLMP_TAG_UNINITIALIZED, LLMP_TAG_UNSET,
        LlmpBroker, LlmpReceiver, PageRetention, send_tcp_msg, transport::TcpRemoteNewMessageRef,
    };

    const MAP_SIZE: usize = 64 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);
    const FORGED_TAGS: [Tag; 7] = [
        LLMP_TAG_UNSET,
        LLMP_TAG_CLIENT_EXIT,
        LLMP_TAG_NEW_SHM_CLIENT,
        LLMP_TAG_END_OF_PAGE,
        LLMP_TAG_UNINITIALIZED,
        LLMP_TAG_EXITING,
        LLMP_SLOW_RECEIVER_PANIC,
    ];

    let mut sp = StdShMemProvider::new().unwrap();
    let mut broker = LlmpBroker::with_initial_map_size(
        sp.clone(),
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    let dummy_desc = broker.inner().initial_shmem_description();
    let mut rx = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(dummy_desc).unwrap(),
        None,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for forged_tag in FORGED_TAGS {
            let mut stream = accept_mock_b2b_peer(&listener, dummy_desc, BrokerId(7), TIMEOUT);
            // Send a forged control tag followed by a normal frame that must NOT be forwarded.
            send_tcp_msg(
                &mut stream,
                &TcpRemoteNewMessageRef {
                    client_id: ClientId(1),
                    tag: forged_tag,
                    flags: Flags(0),
                    payload: &[0_u8; 8],
                },
            )
            .unwrap();
            let follow_up = send_tcp_msg(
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
                "unexpected follow-up send error for {forged_tag:?}: {follow_up:?}"
            );
            // Keep the socket open until the broker shuts it down in response to the forged tag.
            let mut probe = [0_u8; 1];
            match stream.read(&mut probe) {
                Ok(0) => {}
                Err(err)
                    if !matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) => {}
                other => panic!("expected broker to close socket on {forged_tag:?}, got {other:?}"),
            }
        }
    });

    for forged_tag in FORGED_TAGS {
        broker.inner_mut().connect_b2b(addr).unwrap();
        assert!(broker.inner().has_clients());

        let start = Instant::now();
        while broker.inner().has_clients() && start.elapsed() < TIMEOUT {
            broker.broker_once().unwrap();
            assert!(
                rx.recv_buf_with_flags().unwrap().is_none(),
                "forged B2B tag {forged_tag:?} and follow-up frame must not be forwarded"
            );
            sleep(Duration::from_millis(1));
        }
        assert!(
            !broker.inner().has_clients(),
            "broker must remove B2B client after rejecting {forged_tag:?}"
        );
    }
    server.join().unwrap();
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_b2b_connect_eop_rollover_before_broker_once() {
    use alloc::{sync::Arc, vec::Vec};
    use std::{io::Read, net::Shutdown, time::Instant};

    use tuple_list::tuple_list;

    use crate::{
        BrokerId, Flags, LLMP_FLAG_FROM_B2B, LlmpBroker, LlmpReceiver, PageRetention, send_tcp_msg,
        transport::TcpRemoteNewMessageRef,
    };

    const MAP_SIZE: usize = 4096;
    // Larger than both 4 KiB and a 16 KiB OS page so page 0 always rolls over to page 1.
    const PAYLOAD_LEN: usize = 20 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    let mut sp = StdShMemProvider::new().unwrap();
    let mut broker = LlmpBroker::with_initial_map_size(
        sp.clone(),
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    let bcast_desc = broker.inner().initial_shmem_description();
    let mut rx = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(bcast_desc).unwrap(),
        None,
    )
    .unwrap();

    let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i & 0xFF) as u8).collect();
    let send_payload = payload.clone();
    let (addr, server) = spawn_mock_b2b_server(bcast_desc, BrokerId(3), TIMEOUT, move |mut s| {
        send_tcp_msg(
            &mut s,
            &TcpRemoteNewMessageRef {
                client_id: ClientId(9),
                tag: Tag(0xE0),
                flags: Flags(0),
                payload: &send_payload,
            },
        )
        .unwrap();
        // Half-close and wait for the broker's RX thread to shut down the socket, proving it has
        // written the rolled-over frame, observed EOF, and entered teardown before `broker_once`.
        s.shutdown(Shutdown::Write).unwrap();
        let mut probe = [0_u8; 1];
        match s.read(&mut probe) {
            Ok(0) => {}
            Err(err)
                if !matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            other => panic!("expected RX thread to shut down socket after EOF, got {other:?}"),
        }
    });

    broker.inner_mut().connect_b2b(addr).unwrap();
    assert!(
        broker.inner().clients_for_test()[0]
            .current_recv_shmem
            .map_size
            < payload.len(),
        "payload must exceed initial page size to force an EOP rollover"
    );
    server.join().unwrap();

    // Wait for TX to exit and verify RX remains alive holding the unmapped rollover page.
    let tracker = Arc::clone(&broker.inner().listener_tracker);
    let start = Instant::now();
    while tracker.lock_state().active > 1 && start.elapsed() < TIMEOUT {
        sleep(Duration::from_millis(1));
    }
    sleep(Duration::from_millis(20));
    assert_eq!(
        tracker.lock_state().active,
        1,
        "B2B RX must wait for safe_to_unmap() on the rolled-over page before exiting"
    );

    let mut saw_msg = false;
    let start = Instant::now();
    while (!saw_msg || broker.inner().has_clients()) && start.elapsed() < TIMEOUT {
        broker.broker_once().unwrap();
        while let Some((_, tag, flags, buf)) = rx.recv_buf_with_flags().unwrap() {
            if tag == Tag(0xE0) {
                assert_eq!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B);
                assert_eq!(buf, payload.as_slice());
                saw_msg = true;
            }
        }
        sleep(Duration::from_millis(1));
    }
    assert!(saw_msg, "rolled-over B2B message was not delivered");
    assert!(!broker.inner().has_clients());

    let start = Instant::now();
    while tracker.lock_state().active > 0 && start.elapsed() < TIMEOUT {
        sleep(Duration::from_millis(1));
    }
    assert_eq!(tracker.lock_state().active, 0);
}

/// A burst from another broker has to wait until the local broker attached to the pages.
#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_b2b_burst_before_broker_once() {
    use std::{io::Read, net::Shutdown, time::Instant};

    use crate::{
        BrokerId, Flags, LlmpBroker, PageRetention, send_tcp_msg, transport::TcpRemoteNewMessageRef,
    };

    const TIMEOUT: Duration = Duration::from_secs(10);
    const COUNT: u8 = 10;

    let map_size = os_page_size();
    // `next_shmem_size` doubles `3 * map_size` + overhead to `8 * map_size`, fitting 2 frames per
    // page so `COUNT` frames force 5 rollovers (past `LLMP_CFG_MAX_PENDING_UNREAD_PAGES`).
    let payload_len = map_size * 3;
    let mut sp = StdShMemProvider::new().unwrap();
    let mut broker =
        LlmpBroker::with_initial_map_size(sp.clone(), (), PageRetention::KeepForever, map_size)
            .unwrap();
    let (_tx, mut rx) = attach_local_client(&mut sp, &mut broker, map_size);
    let desc = broker.inner().initial_shmem_description();
    let (addr, server) = spawn_mock_b2b_server(desc, BrokerId(3), TIMEOUT, move |mut stream| {
        for i in 0..COUNT {
            let msg = TcpRemoteNewMessageRef {
                client_id: ClientId(9),
                tag: Tag(1),
                flags: Flags(0),
                payload: &vec![i; payload_len],
            };
            send_tcp_msg(&mut stream, &msg).unwrap();
        }
        stream.shutdown(Shutdown::Write).unwrap();
        // Keep the connection open until the broker read everything.
        stream.read_to_end(&mut vec![]).unwrap();
    });
    broker.inner_mut().connect_b2b(addr).unwrap();
    sleep(Duration::from_millis(200));

    let start = Instant::now();
    let mut received = 0;
    while received < COUNT && start.elapsed() < TIMEOUT {
        broker.broker_once().unwrap();
        while let Some((_, _, buf)) = rx.recv_buf().unwrap() {
            assert_eq!(buf[0], received);
            received += 1;
        }
        sleep(Duration::from_millis(1));
    }
    assert_eq!(received, COUNT);
    server.join().unwrap();
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_b2b_assigns_unique_nonzero_broker_ids() {
    use std::time::Instant;

    use tuple_list::tuple_list;

    use crate::{
        BrokerId, Flags, LLMP_FLAG_FROM_B2B, LlmpBroker, LlmpReceiver, PageRetention, send_tcp_msg,
        transport::TcpRemoteNewMessageRef,
    };

    const MAP_SIZE: usize = 16 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    let mut sp = StdShMemProvider::new().unwrap();
    // No listener attached first so `next_client_id` starts at 0.
    let mut broker = LlmpBroker::with_initial_map_size(
        sp.clone(),
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    let bcast_desc = broker.inner().initial_shmem_description();
    let mut rx = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(bcast_desc).unwrap(),
        None,
    )
    .unwrap();

    // Peer 1 tries to spoof `BrokerId(0)` (`BrokerId::LOCAL`); peer 2 returns `BrokerId(1)`, which
    // would collide with peer 1's locally assigned `BrokerId(1)` if trusted.
    let (addr_1, srv_1) = spawn_mock_b2b_server(bcast_desc, BrokerId(0), TIMEOUT, |mut s| {
        send_tcp_msg(
            &mut s,
            &TcpRemoteNewMessageRef {
                client_id: ClientId(1),
                tag: Tag(0xD1),
                flags: Flags(0),
                payload: b"p1",
            },
        )
        .unwrap();
    });
    let (addr_2, srv_2) = spawn_mock_b2b_server(bcast_desc, BrokerId(1), TIMEOUT, |mut s| {
        send_tcp_msg(
            &mut s,
            &TcpRemoteNewMessageRef {
                client_id: ClientId(1),
                tag: Tag(0xD2),
                flags: Flags(0),
                payload: b"p2",
            },
        )
        .unwrap();
    });

    broker.inner_mut().connect_b2b(addr_1).unwrap();
    broker.inner_mut().connect_b2b(addr_2).unwrap();

    let mut seen_1 = None;
    let mut seen_2 = None;
    let start = Instant::now();
    while (seen_1.is_none() || seen_2.is_none() || broker.inner().has_clients())
        && start.elapsed() < TIMEOUT
    {
        broker.broker_once().unwrap();
        // # Safety
        // `recv_checked` returns a validated, published `LlmpMsg` pointer in `rx`'s mapped page,
        // and we copy `broker` and `flags` before calling `recv_checked` again.
        while let Some((msg, tag, _)) = unsafe { rx.recv_checked() }.unwrap() {
            let (msg_broker, flags) = unsafe { ((*msg).broker, (*msg).flags) };
            assert_eq!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B);
            match tag {
                Tag(0xD1) => seen_1 = Some(msg_broker),
                Tag(0xD2) => seen_2 = Some(msg_broker),
                other => panic!("unexpected tag {other:?}"),
            }
        }
        sleep(Duration::from_millis(1));
    }
    let id_1 = seen_1.expect("missing message from peer 1");
    let id_2 = seen_2.expect("missing message from peer 2");
    assert_ne!(id_1, BrokerId::LOCAL);
    assert_ne!(id_2, BrokerId::LOCAL);
    assert_ne!(id_1, id_2);
    assert!(!broker.inner().has_clients());

    srv_1.join().unwrap();
    srv_2.join().unwrap();
}

#[test]
#[serial]
#[cfg_attr(miri, ignore)]
fn test_listener_handshake_limits_invalid_map_and_b2b_lifecycle() {
    use alloc::sync::Arc;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        time::Instant,
    };

    use tuple_list::tuple_list;

    use crate::{
        BrokerId, Flags, LLMP_FLAG_FROM_B2B, Listener, LlmpBroker, LlmpReceiver, LlmpSender,
        PageRetention, send_tcp_msg,
        transport::{
            LLMP_TCP_MAX_HANDSHAKE_LEN, TcpRemoteNewMessageRef, TcpRequest, TcpResponse,
            recv_stream_msg,
        },
        unlink_tests::InMemShMemProvider,
    };

    const MAP_SIZE: usize = 64 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    let mut sp = StdShMemProvider::new().unwrap();
    let mut broker = LlmpBroker::with_initial_map_size(
        sp.clone(),
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    let tcp_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp_l.local_addr().unwrap();
    let jh = broker
        .inner_mut()
        .launch_listener(Listener::Tcp(tcp_l))
        .unwrap();

    // 1. Listener rejects a `> 64 KiB` handshake frame immediately without waiting for a body.
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let _hello: TcpResponse = recv_stream_msg(&mut stream, LLMP_TCP_MAX_HANDSHAKE_LEN)
        .unwrap()
        .try_into()
        .unwrap();
    let t0 = Instant::now();
    stream
        .write_all(&(LLMP_TCP_MAX_HANDSHAKE_LEN + 1).to_be_bytes())
        .unwrap();
    let mut probe = [0_u8; 1];
    let read_res = stream.read(&mut probe);
    assert!(
        matches!(read_res, Ok(0))
            || matches!(
                read_res,
                Err(ref e)
                    if !matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    )
            ),
        "expected listener to close oversized handshake, got {read_res:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "oversized handshake should be rejected before the 10s read timeout"
    );

    // 2. `connect_b2b` rejects a `> 64 KiB` `BrokerConnectHello`.
    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    let bad_server = std::thread::spawn(move || {
        let (mut s, _) = bad_listener.accept().unwrap();
        s.write_all(&(LLMP_TCP_MAX_HANDSHAKE_LEN + 1).to_be_bytes())
            .unwrap();
    });
    let err = broker.inner_mut().connect_b2b(bad_addr).unwrap_err();
    assert!(
        matches!(err, libafl_core::Error::IllegalState(..)),
        "expected IllegalState for oversized B2B hello, got {err:?}"
    );
    bad_server.join().unwrap();

    // 3. Inbound `RemoteBrokerHello` that sends one message and disconnects before `broker_once`
    //    must wait for `safe_to_unmap()` so the broker still receives the message and exit notice.
    let mut rx = LlmpReceiver::on_existing_shmem(
        sp.clone(),
        sp.shmem_from_description(broker.inner().initial_shmem_description())
            .unwrap(),
        None,
    )
    .unwrap();
    {
        let mut peer = TcpStream::connect(addr).unwrap();
        peer.set_read_timeout(Some(TIMEOUT)).unwrap();
        let _hello: TcpResponse = recv_stream_msg(&mut peer, LLMP_TCP_MAX_HANDSHAKE_LEN)
            .unwrap()
            .try_into()
            .unwrap();
        send_tcp_msg(
            &mut peer,
            &TcpRequest::RemoteBrokerHello {
                hostname: "ephemeral-peer".into(),
            },
        )
        .unwrap();
        let ack: TcpResponse = recv_stream_msg(&mut peer, LLMP_TCP_MAX_HANDSHAKE_LEN)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(matches!(
            ack,
            TcpResponse::RemoteBrokerAccepted { broker_id } if broker_id != BrokerId::LOCAL
        ));
        send_tcp_msg(
            &mut peer,
            &TcpRemoteNewMessageRef {
                client_id: ClientId(42),
                tag: Tag(0x55),
                flags: Flags(0),
                payload: b"fast-close",
            },
        )
        .unwrap();
    }
    sleep(Duration::from_millis(25));
    let mut saw_fast_close = false;
    let start = Instant::now();
    while (!saw_fast_close || broker.inner().has_clients()) && start.elapsed() < TIMEOUT {
        broker.broker_once().unwrap();
        while let Some((_, tag, flags, buf)) = rx.recv_buf_with_flags().unwrap() {
            if tag == Tag(0x55) {
                assert_eq!(buf, b"fast-close");
                assert_eq!(flags & LLMP_FLAG_FROM_B2B, LLMP_FLAG_FROM_B2B);
                saw_fast_close = true;
            }
        }
        sleep(Duration::from_millis(1));
    }
    assert!(
        saw_fast_close,
        "inbound B2B message lost on early disconnect"
    );
    assert!(!broker.inner().has_clients());

    // 4. Uninitialized client map sent in `LocalClientHello` is rejected without panicking.
    let mut invalid_shm = sp.new_shmem(4096).unwrap();
    let invalid_desc = invalid_shm.description();
    let send_local_hello = |desc| {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(TIMEOUT)).unwrap();
        let _hello: TcpResponse = recv_stream_msg(&mut c, LLMP_TCP_MAX_HANDSHAKE_LEN)
            .unwrap()
            .try_into()
            .unwrap();
        send_tcp_msg(
            &mut c,
            &TcpRequest::LocalClientHello {
                shmem_description: desc,
            },
        )
        .unwrap();
        let resp: TcpResponse = recv_stream_msg(&mut c, LLMP_TCP_MAX_HANDSHAKE_LEN)
            .unwrap()
            .try_into()
            .unwrap();
        match resp {
            TcpResponse::LocalClientAccepted { client_id } => client_id,
            other => panic!("unexpected response: {other:?}"),
        }
    };
    let invalid_id = send_local_hello(invalid_desc);
    let valid_sender = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(0),
        PageRetention::PruneWhenDrained,
        4096,
    )
    .unwrap();
    let valid_id = send_local_hello(valid_sender.initial_shmem_description());
    let start = Instant::now();
    while !broker
        .inner()
        .clients_for_test()
        .iter()
        .any(|c| c.id == valid_id)
        && start.elapsed() < TIMEOUT
    {
        broker.broker_once().unwrap();
        sleep(Duration::from_millis(1));
    }
    assert!(
        broker
            .inner()
            .clients_for_test()
            .iter()
            .any(|c| c.id == valid_id)
    );
    assert!(
        broker
            .inner()
            .clients_for_test()
            .iter()
            .all(|c| c.id != invalid_id),
        "uninitialized client map must be rejected"
    );
    sp.release_shmem(&mut invalid_shm);

    // 5. `launch_listener` and `b2b_tx_loop` init failures (isolated `InMemShMemProvider::new()`)
    //    return `Err` and clean up background threads and control shared memory without leaking.
    let inmem_sp = InMemShMemProvider::new().unwrap();
    let mut inmem_broker = LlmpBroker::with_initial_map_size(
        inmem_sp.clone(),
        tuple_list!(),
        PageRetention::KeepForever,
        MAP_SIZE,
    )
    .unwrap();
    let inmem_tracker = Arc::clone(&inmem_broker.inner().listener_tracker);
    let maps_before = inmem_sp.map_count();
    let fail_l = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(
        inmem_broker
            .inner_mut()
            .launch_listener(Listener::Tcp(fail_l))
            .is_err()
    );
    assert_eq!(inmem_broker.inner().listeners.len(), 0);
    assert!(inmem_broker.inner().clients_for_test().is_empty());
    assert_eq!(inmem_tracker.lock_state().active, 0);
    assert_eq!(
        inmem_sp.map_count(),
        maps_before,
        "failed launch_listener must release tcp_out_shmem"
    );

    let dummy_desc = valid_sender.initial_shmem_description();
    let (mock_addr, mock_srv) = spawn_mock_b2b_server(dummy_desc, BrokerId(1), TIMEOUT, |mut s| {
        let mut b = [0_u8; 1];
        let _ = s.read(&mut b);
    });
    assert!(inmem_broker.inner_mut().connect_b2b(mock_addr).is_err());
    let start = Instant::now();
    while inmem_tracker.lock_state().active > 0 && start.elapsed() < TIMEOUT {
        sleep(Duration::from_millis(1));
    }
    assert_eq!(
        inmem_tracker.lock_state().active,
        0,
        "failed B2B TX init must shut down both TX and RX threads"
    );
    mock_srv.join().unwrap();
    drop(inmem_broker);

    let tracker = Arc::clone(&broker.inner().listener_tracker);
    drop(broker);
    assert_eq!(tracker.lock_state().active, 0);
    // Listener socket must already be dropped when `active == 0`, before `jh.join()`.
    drop(TcpListener::bind(addr).unwrap());
    jh.join().unwrap();
}

type InMemBroker<HT> =
    crate::LlmpBroker<HT, crate::unlink_tests::InMemShMem, crate::unlink_tests::InMemShMemProvider>;

fn open_in_mem_rx(
    sp: &mut crate::unlink_tests::InMemShMemProvider,
    desc: shmem_providers::ShMemDescription,
) -> InMemReceiver {
    let shm = sp.shmem_from_description(desc).unwrap();
    crate::LlmpReceiver::on_existing_shmem(sp.clone(), shm, None).unwrap()
}

fn attach_in_mem_sender<HT>(
    sp: &mut crate::unlink_tests::InMemShMemProvider,
    broker: &mut InMemBroker<HT>,
    id: ClientId,
    retention: crate::PageRetention,
    map_size: usize,
) -> InMemSender
where
    HT: crate::LlmpHookTuple,
{
    let sender =
        crate::LlmpSender::with_initial_map_size(sp.clone(), id, retention, map_size).unwrap();
    let rx = open_in_mem_rx(sp, sender.initial_shmem_description());
    broker.inner_mut().add_client(rx);
    sender
}

fn in_mem_broker_with_client<HT>(
    sp: &mut crate::unlink_tests::InMemShMemProvider,
    hooks: HT,
    broker_map_size: usize,
    client_retention: crate::PageRetention,
    client_map_size: usize,
) -> (InMemBroker<HT>, InMemSender, InMemReceiver)
where
    HT: crate::LlmpHookTuple,
{
    let mut broker = crate::LlmpBroker::with_initial_map_size(
        sp.clone(),
        hooks,
        crate::PageRetention::KeepForever,
        broker_map_size,
    )
    .unwrap();
    let sender = attach_in_mem_sender(
        sp,
        &mut broker,
        ClientId(1),
        client_retention,
        client_map_size,
    );
    let out = open_in_mem_rx(sp, broker.inner().initial_shmem_description());
    (broker, sender, out)
}

#[test]
fn test_llmp_hook_dyn_compat_rewrite_and_fairness() {
    use alloc::{boxed::Box, sync::Arc, vec::Vec};
    use core::sync::atomic::{AtomicUsize, Ordering};

    use libafl_core::Error;
    use tuple_list::tuple_list;

    use crate::{
        Broker, Flags, LlmpHook, LlmpHookContext, LlmpMsgHookResult, PageRetention,
        broker::MAX_MSGS_PER_CLIENT_TURN, unlink_tests::InMemShMemProvider,
    };

    struct FilterHook {
        seen: Arc<AtomicUsize>,
        timeouts: Arc<AtomicUsize>,
    }

    impl FilterHook {
        fn new(seen: Arc<AtomicUsize>) -> Self {
            Self {
                seen,
                timeouts: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl LlmpHook for FilterHook {
        fn on_new_message(
            &mut self,
            ctx: &mut LlmpHookContext<'_>,
            _client_id: ClientId,
            msg_tag: &mut Tag,
            _msg_flags: &mut Flags,
            _msg: &[u8],
        ) -> Result<LlmpMsgHookResult, Error> {
            self.seen.fetch_add(1, Ordering::Relaxed);
            match *msg_tag {
                Tag(1) => Ok(LlmpMsgHookResult::Handled),
                Tag(4) => {
                    ctx.emit(Tag(5), Flags(0), b"emitted");
                    Ok(LlmpMsgHookResult::ForwardToClients)
                }
                _ => Ok(LlmpMsgHookResult::ForwardToClients),
            }
        }

        fn on_timeout(&mut self) -> Result<(), Error> {
            self.timeouts.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Rewrites every payload by emitting the reversed bytes and dropping the original.
    struct ReverseRewriteHook;

    impl LlmpHook for ReverseRewriteHook {
        fn on_new_message(
            &mut self,
            ctx: &mut LlmpHookContext<'_>,
            _client_id: ClientId,
            msg_tag: &mut Tag,
            msg_flags: &mut Flags,
            msg: &[u8],
        ) -> Result<LlmpMsgHookResult, Error> {
            let reversed: Vec<u8> = msg.iter().rev().copied().collect();
            ctx.emit(*msg_tag, *msg_flags, reversed);
            Ok(LlmpMsgHookResult::Handled)
        }
    }

    // 1. A boxed hook gets messages and timeouts, and payloads are replaced with `emit`.
    let mut sp = InMemShMemProvider::new().unwrap();
    let mixed_seen = Arc::new(AtomicUsize::new(0));
    let boxed = FilterHook::new(Arc::clone(&mixed_seen));
    let timeouts = Arc::clone(&boxed.timeouts);
    let (mut mixed_broker, mut ms, mut mixed_out) = in_mem_broker_with_client(
        &mut sp,
        tuple_list!(Box::new(boxed) as Box<dyn LlmpHook>, ReverseRewriteHook),
        16 * 1024,
        PageRetention::PruneWhenDrained,
        4096,
    );
    ms.send_buf(Tag(1), b"drop").unwrap();
    ms.send_buf(Tag(2), b"abcd").unwrap();
    assert!(mixed_broker.broker_once().unwrap());
    Broker::on_timeout(&mut mixed_broker).unwrap();
    assert_eq!(mixed_seen.load(Ordering::Relaxed), 2);
    assert_eq!(timeouts.load(Ordering::Relaxed), 1);
    assert_eq!(
        mixed_out.recv_buf().unwrap().unwrap(),
        (ClientId(0), Tag(2), &b"dcba"[..])
    );
    assert!(mixed_out.recv_buf().unwrap().is_none());

    // 2. 256-msg-per-client-turn fairness cap.
    let ro_seen = Arc::new(AtomicUsize::new(0));
    let (mut broker, mut s1, mut out) = in_mem_broker_with_client(
        &mut sp,
        tuple_list!(FilterHook::new(Arc::clone(&ro_seen))),
        64 * 1024,
        PageRetention::PruneWhenDrained,
        64 * 1024,
    );
    let mut s2 = attach_in_mem_sender(
        &mut sp,
        &mut broker,
        ClientId(2),
        PageRetention::PruneWhenDrained,
        4096,
    );

    let extra = 10_usize;
    for i in 0..(MAX_MSGS_PER_CLIENT_TURN + extra) {
        s1.send_buf(Tag(2), &(i as u32).to_le_bytes()).unwrap();
    }
    s2.send_buf(Tag(3), b"c2").unwrap();

    assert!(broker.broker_once().unwrap());
    let mut c1_first = 0_usize;
    let mut c2_first = 0_usize;
    while let Some((_, t, _)) = out.recv_buf().unwrap() {
        if t == Tag(2) {
            c1_first += 1;
        } else if t == Tag(3) {
            c2_first += 1;
        }
    }
    assert_eq!(c1_first, MAX_MSGS_PER_CLIENT_TURN);
    assert_eq!(c2_first, 1);

    assert!(broker.broker_once().unwrap());
    let mut c1_second = 0_usize;
    while let Some((_, t, _)) = out.recv_buf().unwrap() {
        assert_eq!(t, Tag(2));
        c1_second += 1;
    }
    assert_eq!(c1_second, extra);
    assert!(!broker.broker_once().unwrap());
    assert_eq!(
        ro_seen.load(Ordering::Relaxed),
        MAX_MSGS_PER_CLIENT_TURN + extra + 1
    );

    // 3. Inline emitted messages inside a burst, and a `Handled`-only message
    //    immediately preceding `send_exiting()` still reports `Ok(true)`.
    s1.send_buf(Tag(4), b"orig").unwrap();
    s1.send_buf(Tag(2), b"next").unwrap();
    assert!(broker.broker_once().unwrap());
    assert_eq!(broker.new_msgs_buf_len_for_test(), 0);
    assert_eq!(out.recv_buf().unwrap().unwrap().2, b"orig");
    assert_eq!(out.recv_buf().unwrap().unwrap().2, b"emitted");
    assert_eq!(out.recv_buf().unwrap().unwrap().2, b"next");
    assert!(out.recv_buf().unwrap().is_none());

    s2.send_buf(Tag(1), b"handled-before-exit").unwrap();
    s2.send_exiting().unwrap();
    assert!(broker.broker_once().unwrap());
    assert_eq!(broker.inner().clients_for_test().len(), 1);
    assert!(out.recv_buf().unwrap().is_none());
}

#[test]
fn test_broker_new_msgs_buf_capacity_capped() {
    use libafl_core::Error;
    use tuple_list::tuple_list;

    use crate::{
        Flags, LlmpHook, LlmpHookContext, LlmpMsgHookResult, PageRetention,
        broker::NEW_MSGS_BUF_MAX_RETAINED, unlink_tests::InMemShMemProvider,
    };

    const BURST: usize = NEW_MSGS_BUF_MAX_RETAINED + 32;

    struct BurstEmitHook;
    impl LlmpHook for BurstEmitHook {
        fn on_new_message(
            &mut self,
            ctx: &mut LlmpHookContext<'_>,
            _: ClientId,
            tag: &mut Tag,
            _: &mut Flags,
            _: &[u8],
        ) -> Result<LlmpMsgHookResult, Error> {
            for _ in 0..BURST {
                ctx.emit(Tag(0x70), Flags(0), [1]);
            }
            assert!(ctx.new_msgs.capacity() > NEW_MSGS_BUF_MAX_RETAINED);
            if *tag == Tag(0xEE) {
                return Err(Error::illegal_state("burst error"));
            }
            Ok(LlmpMsgHookResult::Handled)
        }
    }

    let mut sp = InMemShMemProvider::new().unwrap();
    let (mut broker, mut sender, mut out) = in_mem_broker_with_client(
        &mut sp,
        tuple_list!(BurstEmitHook),
        64 * 1024,
        PageRetention::PruneWhenDrained,
        4096,
    );

    // Normal drain and error exit after bursting both clear and shrink `new_msgs_buf` to the cap.
    for (tag, expected_emitted) in [(Tag(1), Some(BURST)), (Tag(0xEE), None)] {
        sender.send_buf(tag, b"x").unwrap();
        assert_eq!(broker.broker_once().ok(), expected_emitted.map(|_| true));
        assert_eq!(broker.new_msgs_buf_len_for_test(), 0);
        assert!(broker.new_msgs_buf_capacity_for_test() <= NEW_MSGS_BUF_MAX_RETAINED);
        let mut emitted = 0;
        while let Some((id, tag, _)) = out.recv_buf().unwrap() {
            assert_eq!((id, tag), (ClientId(0), Tag(0x70)));
            emitted += 1;
        }
        assert_eq!(emitted, expected_emitted.unwrap_or(0));
    }
}

#[test]
fn test_broker_rejects_reserved_tags_from_hooks() {
    use alloc::boxed::Box;

    use libafl_core::Error;
    use tuple_list::tuple_list;

    use crate::{
        Flags, LLMP_TAG_END_OF_PAGE, LLMP_TAG_NEW_SHM_CLIENT, LLMP_TAG_UNINITIALIZED,
        LLMP_TAG_UNSET, LlmpHook, LlmpHookContext, LlmpHookTuple, LlmpMsgHookResult, PageRetention,
        llmp_page_messages_mut_ptr, unlink_tests::InMemShMemProvider,
    };

    struct RewriteTag(Tag);
    impl LlmpHook for RewriteTag {
        fn on_new_message(
            &mut self,
            ctx: &mut LlmpHookContext<'_>,
            _client_id: ClientId,
            msg_tag: &mut Tag,
            _msg_flags: &mut Flags,
            _msg: &[u8],
        ) -> Result<LlmpMsgHookResult, Error> {
            *msg_tag = self.0;
            ctx.emit(Tag(0x99), Flags(0), b"side");
            Ok(LlmpMsgHookResult::ForwardToClients)
        }
    }

    fn assert_rejects_rewrite<HT: LlmpHookTuple>(
        sp: &mut InMemShMemProvider,
        hooks: HT,
        reserved: Tag,
        label: &str,
    ) {
        let (mut broker, mut s, mut out) =
            in_mem_broker_with_client(sp, hooks, 16 * 1024, PageRetention::PruneWhenDrained, 4096);
        s.send_buf(Tag(1), b"payload").unwrap();
        assert!(
            matches!(broker.broker_once(), Err(Error::IllegalArgument(..))),
            "{label} hook must reject {reserved:?}"
        );
        assert_eq!(broker.new_msgs_buf_len_for_test(), 0);
        assert!(out.recv_buf().unwrap().is_none());
    }

    fn assert_rejects_tampered_uninit<HT: LlmpHookTuple>(
        sp: &mut InMemShMemProvider,
        hooks: HT,
        label: &str,
    ) {
        let (mut broker, mut s, mut out) =
            in_mem_broker_with_client(sp, hooks, 16 * 1024, PageRetention::PruneWhenDrained, 4096);
        s.send_buf(Tag(1), b"tampered").unwrap();
        unsafe {
            (*llmp_page_messages_mut_ptr(s.active_page)).tag = LLMP_TAG_UNINITIALIZED;
        }
        assert!(
            matches!(
                broker.broker_once(),
                Err(Error::IllegalArgument(ref msg, _)) if msg.contains("Reserved tag supplied to send")
            ),
            "{label} path must reject unmodified LLMP_TAG_UNINITIALIZED via forward_buf_inner"
        );
        assert_eq!(broker.new_msgs_buf_len_for_test(), 0);
        assert!(out.recv_buf().unwrap().is_none());
    }

    let mut sp = InMemShMemProvider::new().unwrap();
    for reserved in [
        LLMP_TAG_UNSET,
        LLMP_TAG_END_OF_PAGE,
        LLMP_TAG_UNINITIALIZED,
        LLMP_TAG_NEW_SHM_CLIENT,
    ] {
        assert_rejects_rewrite(
            &mut sp,
            tuple_list!(RewriteTag(reserved)),
            reserved,
            "static",
        );
        assert_rejects_rewrite(
            &mut sp,
            tuple_list!(Box::new(RewriteTag(reserved)) as Box<dyn LlmpHook>),
            reserved,
            "boxed dyn",
        );
    }

    // Tampered client page carrying `LLMP_TAG_UNINITIALIZED` (unchanged `local_tag == tag`) is
    // rejected consistently by `forward_buf_inner` (without blaming the hook) with and without hooks,
    // and `new_msgs_buf` is cleared.
    assert_rejects_tampered_uninit(&mut sp, tuple_list!(), "hookless");
    assert_rejects_tampered_uninit(
        &mut sp,
        tuple_list!(RewriteTag(LLMP_TAG_UNINITIALIZED)),
        "hooked",
    );
}

#[test]
fn test_broker_poll_slot_refreshed_on_eop_error_and_panic() {
    use alloc::vec::Vec;

    use libafl_core::Error;
    use tuple_list::tuple_list;

    use crate::{
        ExpectedPage, Flags, LlmpBroker, LlmpHook, LlmpHookContext, LlmpMsgHookResult, LlmpSender,
        PageRetention, ReceiverMode, UnlinkPolicy, unlink_tests::InMemShMemProvider,
    };

    struct ErrOrPanicHook;
    impl LlmpHook for ErrOrPanicHook {
        fn on_new_message(
            &mut self,
            ctx: &mut LlmpHookContext<'_>,
            _client_id: ClientId,
            msg_tag: &mut Tag,
            _msg_flags: &mut Flags,
            _msg: &[u8],
        ) -> Result<LlmpMsgHookResult, Error> {
            match *msg_tag {
                Tag(0xEE) => {
                    ctx.emit(Tag(0x99), Flags(0), b"dropped-on-err");
                    Err(Error::illegal_state("injected hook error"))
                }
                Tag(0xFA) => {
                    ctx.emit(Tag(0x99), Flags(0), b"dropped-on-panic");
                    panic!("injected hook panic");
                }
                _ => Ok(LlmpMsgHookResult::ForwardToClients),
            }
        }
    }

    let mut sp = InMemShMemProvider::new().unwrap();

    // 1. Refcounted EOP rollover (via `register_client`) + hook error on the new page.
    {
        let mut broker = LlmpBroker::with_initial_map_size(
            sp.clone(),
            tuple_list!(ErrOrPanicHook),
            PageRetention::KeepForever,
            64 * 1024,
        )
        .unwrap();
        let mut rx = open_in_mem_rx(&mut sp, broker.inner().initial_shmem_description());
        let mut client = LlmpSender::with_initial_map_size(
            sp.clone(),
            ClientId(1),
            PageRetention::PruneWhenDrained,
            4096,
        )
        .unwrap();
        let raw = sp
            .shmem_from_description(client.initial_shmem_description())
            .unwrap();
        let client_map = LlmpSharedMap::try_existing_matching(raw, ExpectedPage::Unanchored)
            .unwrap_or_else(|r| panic!("attach failed: {}", r.release_into(&mut sp)));
        broker.inner_mut().register_client(client_map);
        let p0_ptr = broker.inner().poll_slot_ptr_for_test(0);

        client.send_buf(Tag(1), &vec![0xAA_u8; 3000]).unwrap();
        client.send_buf(Tag(1), &vec![0xBB_u8; 1024]).unwrap();
        assert!(
            client.out_shmems.len() >= 2,
            "expected EOP rollover on 4 KiB page"
        );
        client.send_buf(Tag(0xEE), b"boom").unwrap();
        client.send_buf(Tag(2), b"after-err").unwrap();

        assert!(broker.broker_once().is_err());
        assert_eq!(broker.new_msgs_buf_len_for_test(), 0);
        assert!(!broker.inner().llmp_out.has_unflushed_batch);
        let slot_ptr = broker.inner().poll_slot_ptr_for_test(0);
        assert_eq!(
            slot_ptr,
            broker.inner().clients_for_test()[0].current_msg_id_ptr
        );
        assert_ne!(slot_ptr, p0_ptr);

        assert!(broker.broker_once().unwrap());
        let mut saw_after_err = false;
        while let Some((_, tag, buf)) = rx.recv_buf().unwrap() {
            if tag == Tag(2) {
                assert_eq!(buf, b"after-err");
                saw_after_err = true;
            }
        }
        assert!(saw_after_err, "broker must poll new page after EOP + error");
    }

    // 2. More than 4 EOPs in a single turn (exceeding `MAX_CACHED_PAGES = 4`, with `KeepForever`
    //    also skipping the receiver EOP cache) + hook error on the final page.
    {
        let (mut broker, mut client, mut rx) = in_mem_broker_with_client(
            &mut sp,
            tuple_list!(ErrOrPanicHook),
            64 * 1024,
            PageRetention::KeepForever,
            4096,
        );
        let p0_ptr = broker.inner().poll_slot_ptr_for_test(0);

        for step in 0..6_u8 {
            client.send_buf(Tag(1), &[step]).unwrap();
            unsafe { client.handle_out_eop(64).unwrap() };
        }
        assert!(client.out_shmems.len() > 6);
        client.send_buf(Tag(0xEE), b"boom-6").unwrap();
        client.send_buf(Tag(2), b"after-6-eops").unwrap();

        assert!(broker.broker_once().is_err());
        assert_eq!(broker.new_msgs_buf_len_for_test(), 0);
        let slot_ptr = broker.inner().poll_slot_ptr_for_test(0);
        assert_eq!(
            slot_ptr,
            broker.inner().clients_for_test()[0].current_msg_id_ptr
        );
        assert_ne!(slot_ptr, p0_ptr);
        assert!(matches!(
            &broker.inner().clients_for_test()[0].mode,
            ReceiverMode::Refcounted { cached_maps, .. } if cached_maps.is_empty()
        ));

        assert!(broker.broker_once().unwrap());
        let mut tags = Vec::new();
        while let Some((_, tag, buf)) = rx.recv_buf().unwrap() {
            tags.push((tag, buf.to_vec()));
        }
        assert_eq!(tags.len(), 7);
        assert_eq!(tags[6], (Tag(2), b"after-6-eops".to_vec()));
    }

    let evict_policy = UnlinkPolicy::new(Duration::from_mins(1))
        .with_min_retained_pages(0)
        .with_max_retained_pages(Some(0));
    // 3. `Anchored` receiver unmaps & frees `p0` on EOP, then the hook panics:
    //    `PollSlotGuard` refreshes `poll_slots[0]`, `ClearOnDrop` clears `new_msgs_buf`, and
    //    `FlushOnDrop` publishes deferred forwards.
    #[cfg(panic = "unwind")]
    {
        let (mut broker, mut client, mut bcast_rx) = in_mem_broker_with_client(
            &mut sp,
            tuple_list!(ErrOrPanicHook),
            16 * 1024,
            PageRetention::UnlinkAfter(evict_policy),
            4096,
        );
        let p0_id = client.out_shmems[0].id;
        let p0_ptr = broker.inner().poll_slot_ptr_for_test(0);

        client.send_buf(Tag(1), b"before-eop").unwrap();
        unsafe { client.handle_out_eop(64).unwrap() };
        assert!(sp.shmem_from_id_and_size(p0_id, 4096).is_err());
        client.send_buf(Tag(2), b"before-panic").unwrap();
        client.send_buf(Tag(0xFA), b"panic").unwrap();
        client.send_buf(Tag(3), b"after-panic").unwrap();

        let panicked =
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| broker.broker_once()));
        assert!(panicked.is_err());

        // Deferred writes prior to the panic must already be flushed, and queued side messages cleared.
        assert!(!broker.inner().llmp_out.has_unflushed_batch);
        assert_eq!(broker.new_msgs_buf_len_for_test(), 0);
        assert_eq!(bcast_rx.recv_buf().unwrap().unwrap().2, b"before-eop");
        assert_eq!(bcast_rx.recv_buf().unwrap().unwrap().2, b"before-panic");
        assert!(bcast_rx.recv_buf().unwrap().is_none());

        // Poll slot must point to the live `p1` page, not the freed `p0`.
        let slot_ptr = broker.inner().poll_slot_ptr_for_test(0);
        assert_eq!(
            slot_ptr,
            broker.inner().clients_for_test()[0].current_msg_id_ptr
        );
        assert_ne!(slot_ptr, p0_ptr);

        assert!(broker.broker_once().unwrap());
        assert_eq!(bcast_rx.recv_buf().unwrap().unwrap().2, b"after-panic");
        assert!(bcast_rx.recv_buf().unwrap().is_none());
    }
}

/// Hooks can register clients and set the exit count while the broker owns the loop.
#[test]
fn test_hook_controls_broker() {
    use core::num::NonZeroUsize;

    use libafl_core::Error;
    use shmem_providers::{ShMemDescription, ShMemId};
    use tuple_list::tuple_list;

    use crate::{
        Flags, LlmpHook, LlmpHookContext, LlmpMsgHookResult, PageRetention,
        unlink_tests::InMemShMemProvider,
    };

    const REGISTER: Tag = Tag(0x1);

    struct RegisterHook(ShMemDescription);
    impl LlmpHook for RegisterHook {
        fn on_new_message(
            &mut self,
            ctx: &mut LlmpHookContext<'_>,
            _client_id: ClientId,
            msg_tag: &mut Tag,
            _msg_flags: &mut Flags,
            _msg: &[u8],
        ) -> Result<LlmpMsgHookResult, Error> {
            if *msg_tag == REGISTER {
                // The broker ignores maps that do not exist.
                ctx.register_client(ShMemDescription {
                    size: 4096,
                    id: ShMemId::from_string("no_such_map"),
                });
                assert_eq!(ctx.register_client(self.0), ClientId(2));
                ctx.set_exit_cleanly_after(NonZeroUsize::new(2).unwrap());
            }
            Ok(LlmpMsgHookResult::ForwardToClients)
        }
    }

    let mut sp = InMemShMemProvider::new().unwrap();
    let retention = PageRetention::PruneWhenDrained;
    let mut second =
        crate::LlmpSender::with_initial_map_size(sp.clone(), ClientId(0), retention, 4096).unwrap();
    let hook = RegisterHook(second.initial_shmem_description());
    let (mut broker, mut first, mut out) =
        in_mem_broker_with_client(&mut sp, tuple_list!(hook), 16 * 1024, retention, 4096);

    first.send_buf(REGISTER, &[]).unwrap();
    first.send_buf(Tag(0x9), b"first").unwrap();
    first.send_exiting().unwrap();
    second.send_buf(Tag(0x9), b"second").unwrap();
    second.send_exiting().unwrap();
    broker.loop_forever(None);

    assert_eq!(out.recv_buf().unwrap().unwrap().1, REGISTER);
    assert_eq!(out.recv_buf().unwrap().unwrap().2, b"first");
    assert_eq!(out.recv_buf().unwrap().unwrap().2, b"second");
}

/// Postcard reports a full buffer in `collect_str` as `CollectStrError`.
#[test]
fn test_send_serialized_collect_str_rolls_over() {
    use crate::{LlmpSender, PageRetention, unlink_tests::InMemShMemProvider};

    let mut sp = InMemShMemProvider::new().unwrap();
    let mut tx = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(1),
        PageRetention::KeepForever,
        4096,
    )
    .unwrap();
    let mut rx = open_in_mem_rx(&mut sp, tx.initial_shmem_description());
    for i in 0..5 {
        tx.send_serialized(Tag(1), &format_args!("{i:01500}"))
            .unwrap();
    }
    assert!(tx.out_shmems.len() > 1);
    for i in 0..5 {
        let (_, _, buf) = rx.recv_buf().unwrap().unwrap();
        let text: &str = postcard::from_bytes(buf).unwrap();
        assert!(text.len() == 1500 && text.parse() == Ok(i));
    }
}

/// A restarted sender continues after the last published message, no matter how far the previous
/// one got since the description was taken.
#[test]
fn test_sender_restores_from_stale_description() {
    use core::sync::atomic::Ordering;

    use crate::{
        LlmpSender, PageRetention, llmp_page_messages_mut_ptr, unlink_tests::InMemShMemProvider,
    };

    /// Where the sender got killed.
    #[derive(Debug, PartialEq)]
    enum Killed {
        AfterRollover,
        /// After it wrote the message and the size of the page, but before it published both.
        BeforePublishing,
        BeforePublishingEndOfPage,
    }

    for killed in [
        Killed::AfterRollover,
        Killed::BeforePublishing,
        Killed::BeforePublishingEndOfPage,
    ] {
        let mut sp = InMemShMemProvider::new().unwrap();
        let mut tx = LlmpSender::with_initial_map_size(
            sp.clone(),
            ClientId(9),
            PageRetention::PruneWhenDrained,
            4096,
        )
        .unwrap();
        let mut rx = open_in_mem_rx(&mut sp, tx.initial_shmem_description());
        tx.send_buf(Tag(1), b"first").unwrap();
        let stale = tx.snapshot_description().unwrap();
        let page = tx.active_page;
        match killed {
            Killed::AfterRollover => unsafe {
                tx.handle_out_eop(64).unwrap();
                tx.handle_out_eop(64).unwrap();
            },
            Killed::BeforePublishing => tx.send_buf(Tag(2), b"unpublished").unwrap(),
            Killed::BeforePublishingEndOfPage => unsafe { tx.handle_out_eop(64).unwrap() },
        }
        if killed != Killed::AfterRollover {
            unsafe { (*page).current_msg_id.store(1, Ordering::Release) };
        }
        core::mem::forget(tx);

        let mut tx = LlmpSender::on_existing_from_description(sp.clone(), &stale).unwrap();
        tx.send_buf(Tag(3), b"restored").unwrap();
        for (tag, msg) in [(Tag(1), &b"first"[..]), (Tag(3), b"restored")] {
            assert_eq!(
                rx.recv_buf().unwrap().unwrap(),
                (ClientId(9), tag, msg),
                "{killed:?}"
            );
        }
        assert!(rx.recv_buf().unwrap().is_none());

        let desc = tx.snapshot_description().unwrap();
        unsafe { (*llmp_page_messages_mut_ptr(tx.active_page)).buf_len_padded = u64::MAX };
        assert!(LlmpSender::on_existing_from_description(sp, &desc).is_err());
    }
}

/// All brokers get timeouts, and messages from before `should_stop` returned `true` are handled.
#[test]
fn test_brokers_timeouts_and_stop() {
    use alloc::{boxed::Box, sync::Arc};
    use core::sync::atomic::{AtomicUsize, Ordering};

    use libafl_core::Error;
    use tuple_list::tuple_list;

    use crate::{
        Brokers, Flags, LlmpHook, LlmpHookContext, LlmpMsgHookResult, PageRetention,
        unlink_tests::InMemShMemProvider,
    };

    struct CountTimeouts(Arc<AtomicUsize>);
    impl LlmpHook for CountTimeouts {
        fn on_new_message(
            &mut self,
            _ctx: &mut LlmpHookContext<'_>,
            _client_id: ClientId,
            _msg_tag: &mut Tag,
            _msg_flags: &mut Flags,
            _msg: &[u8],
        ) -> Result<LlmpMsgHookResult, Error> {
            Ok(LlmpMsgHookResult::ForwardToClients)
        }

        fn on_timeout(&mut self) -> Result<(), Error> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let mut sp = InMemShMemProvider::new().unwrap();
    let timeouts = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
    let mut brokers = Brokers::new();
    let mut ends = timeouts.each_ref().map(|count| {
        let hooks = tuple_list!(CountTimeouts(Arc::clone(count)));
        let retention = PageRetention::PruneWhenDrained;
        let (broker, tx, rx) = in_mem_broker_with_client(&mut sp, hooks, 16384, retention, 4096);
        brokers.add(Box::new(broker));
        (tx, rx)
    });

    brokers.loop_with_timeouts_until(Duration::from_millis(5), None, |attached| {
        assert_eq!(attached, 1);
        if timeouts[0].load(Ordering::Relaxed) == 0 {
            return false;
        }
        for (tx, _) in &mut ends {
            tx.send_buf(Tag(1), b"last words").unwrap();
        }
        true
    });

    for (count, (_, rx)) in timeouts.iter().zip(&mut ends) {
        assert!(count.load(Ordering::Relaxed) > 0);
        assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"last words");
        assert!(matches!(rx.recv_buf(), Err(Error::ShuttingDown)));
    }
}

/// Clients that got killed or `Ctrl-C` do not remove their pages.
#[cfg(not(target_os = "android"))]
#[test]
#[cfg_attr(miri, ignore)]
fn test_broker_removes_leftover_client_pages() {
    use shmem_providers::MmapShMemProvider;

    use crate::{LlmpBroker, LlmpReceiver, LlmpSender, PageRetention};

    let mut sp = MmapShMemProvider::with_filename_as_id();
    let retention = PageRetention::PruneWhenDrained;
    let killed =
        LlmpSender::with_initial_map_size(sp.clone(), ClientId(1), retention, os_page_size())
            .unwrap();
    let desc = killed.initial_shmem_description();
    core::mem::forget(killed);

    let mut broker = LlmpBroker::new(sp.clone(), ()).unwrap();
    let page = sp.shmem_from_description(desc).unwrap();
    let receiver = LlmpReceiver::on_existing_shmem(sp.clone(), page, None).unwrap();
    broker.inner_mut().add_client(receiver);
    broker.loop_with_timeouts_until(Duration::MAX, None, |_| true);
    drop(broker);
    assert!(sp.shmem_from_description(desc).is_err());
}

/// Restoring across EOP links releases drained pages immediately, retains active and unjoined
/// intermediate pages in order until drained/dropped, and cleans up retained pages on error.
#[cfg(not(target_os = "android"))]
#[test]
#[cfg_attr(miri, ignore)]
fn test_sender_restore_eop_page_ownership() {
    use alloc::vec::Vec;

    use shmem_providers::MmapShMemProvider;

    use crate::{LlmpReceiver, LlmpSender, PageRetention};

    let page_size = os_page_size();
    let mut sp = MmapShMemProvider::with_filename_as_id();
    let mut tx = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(9),
        PageRetention::PruneWhenDrained,
        page_size,
    )
    .unwrap();
    let p0 = sp
        .shmem_from_description(tx.initial_shmem_description())
        .unwrap();
    let mut rx = LlmpReceiver::on_existing_shmem(sp.clone(), p0, None).unwrap();
    tx.send_buf(Tag(1), b"m0").unwrap();
    let stale = tx.snapshot_description().unwrap();

    for (tag, msg) in [(2, &b"m1"[..]), (3, b"m2"), (4, b"m3")] {
        // # Safety
        // `tx` is the sole writer and has fewer than `LLMP_CFG_MAX_PENDING_UNREAD_PAGES` unjoined.
        unsafe { tx.handle_out_eop(64).unwrap() };
        tx.send_buf(Tag(tag), msg).unwrap();
    }
    let descs: Vec<_> = tx
        .out_shmems
        .iter()
        .map(LlmpSharedMap::description)
        .collect();
    assert_eq!(descs.len(), 4);

    // Advance `rx` off `descs[0]` (drained) onto `descs[1]` (active); `descs[2]` stays unjoined.
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"m0");
    assert_eq!(rx.recv_buf().unwrap().unwrap().2, b"m1");
    core::mem::forget(tx);

    let mut restored = LlmpSender::on_existing_from_description(sp.clone(), &stale).unwrap();
    assert!(sp.shmem_from_description(descs[0]).is_err());
    for desc in &descs[1..] {
        assert!(sp.shmem_from_description(*desc).is_ok());
    }
    let retained_ids: Vec<_> = restored.out_shmems.iter().map(|m| m.id).collect();
    assert_eq!(retained_ids, vec![descs[1].id, descs[2].id, descs[3].id]);

    restored.send_buf(Tag(5), b"m4").unwrap();
    for expected in [&b"m2"[..], b"m3", b"m4"] {
        assert_eq!(rx.recv_buf().unwrap().unwrap().2, expected);
    }
    // # Safety
    // `restored` is the sole writer under `PageRetention::PruneWhenDrained`.
    unsafe { restored.prune_old_pages() };
    assert_eq!(restored.out_shmems.len(), 1);
    assert_eq!(restored.out_shmems[0].id, descs[3].id);

    drop(restored);
    drop(rx);
    for desc in &descs {
        assert!(sp.shmem_from_description(*desc).is_err());
    }

    // Error path: if opening a subsequent EOP page fails, previously traversed pages are released.
    let mut broken = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(10),
        PageRetention::PruneWhenDrained,
        page_size,
    )
    .unwrap();
    let broken_stale = broken.snapshot_description().unwrap();
    // # Safety
    // `broken` is the sole writer and stays below `LLMP_CFG_MAX_PENDING_UNREAD_PAGES`.
    unsafe {
        broken.handle_out_eop(64).unwrap();
        broken.handle_out_eop(64).unwrap();
    }
    let broken_descs: Vec<_> = broken
        .out_shmems
        .iter()
        .map(LlmpSharedMap::description)
        .collect();
    core::mem::forget(broken);
    let mut missing = sp.shmem_from_description(broken_descs[2]).unwrap();
    missing.take_ownership();
    sp.release_shmem(&mut missing);

    assert!(LlmpSender::on_existing_from_description(sp.clone(), &broken_stale).is_err());
    for desc in &broken_descs {
        assert!(sp.shmem_from_description(*desc).is_err());
    }
}

/// `unlink_out_maps` mirrors `Drop` for handed-off `KeepForever` and non-handed-off `UnlinkAfter`.
#[cfg(not(target_os = "android"))]
#[test]
#[cfg_attr(miri, ignore)]
fn test_unlink_out_maps_matches_drop_retention() {
    use shmem_providers::MmapShMemProvider;

    use crate::{LlmpSender, PageRetention, UnlinkPolicy};

    let page_size = os_page_size();
    let mut sp = MmapShMemProvider::with_filename_as_id();

    let mut keep = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(1),
        PageRetention::KeepForever,
        page_size,
    )
    .unwrap();
    // # Safety
    // `keep` is the sole writer on this channel.
    unsafe { keep.handle_out_eop(64).unwrap() };
    let d0 = keep.out_shmems[0].description();
    let d1 = keep.out_shmems[1].description();
    let _desc = keep.describe().unwrap();
    keep.unlink_out_maps();
    assert!(sp.shmem_from_description(d0).is_ok());
    assert!(sp.shmem_from_description(d1).is_ok());
    drop(keep);
    for desc in [d0, d1] {
        let mut map = sp.shmem_from_description(desc).unwrap();
        map.take_ownership();
        sp.release_shmem(&mut map);
    }

    let mut unlinked = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(2),
        PageRetention::UnlinkAfter(UnlinkPolicy::new(Duration::from_mins(1))),
        page_size,
    )
    .unwrap();
    let anchor = unlinked.initial_shmem_description();
    let data = unlinked.out_shmems[0].description();
    unlinked.unlink_out_maps();
    assert!(sp.shmem_from_description(data).is_err());
    assert!(sp.shmem_from_description(anchor).is_err());
}

/// `Brokers::loop_with_timeouts_until` shuts down a broker removed by `exit_cleanly_after`.
#[test]
fn test_brokers_exit_cleanly_after_shuts_down() {
    use alloc::boxed::Box;
    use core::num::NonZeroUsize;

    use libafl_core::Error;

    use crate::{Brokers, MIN_PAGE_SIZE, PageRetention, unlink_tests::InMemShMemProvider};

    let mut sp = InMemShMemProvider::new().unwrap();
    let (mut broker, mut tx, mut rx) = in_mem_broker_with_client(
        &mut sp,
        (),
        MIN_PAGE_SIZE * 4,
        PageRetention::PruneWhenDrained,
        MIN_PAGE_SIZE,
    );
    broker
        .inner_mut()
        .set_exit_cleanly_after(NonZeroUsize::new(1).unwrap());
    let mut brokers = Brokers::new();
    brokers.add(Box::new(broker));

    tx.send_exiting().unwrap();
    brokers.loop_with_timeouts_until(Duration::MAX, None, |_| false);
    assert!(matches!(rx.recv_buf(), Err(Error::ShuttingDown)));
}

/// `describe` and `to_env` reject double handoff across sender, receiver (refcounted and
/// anchored), and client, while `LlmpClient` rolls back the receiver when the sender fails.
#[test]
fn test_double_handoff_rejected_and_client_rollback() {
    use core::sync::atomic::Ordering;

    use libafl_core::Error;

    use crate::{LlmpBroker, LlmpReceiver, LlmpSender, MIN_PAGE_SIZE, PageRetention, UnlinkPolicy};

    let (mut sp, mut tx, mut rx) =
        in_mem_pair(ClientId(1), PageRetention::PruneWhenDrained, MIN_PAGE_SIZE);
    // Non-transferring snapshots may be taken repeatedly before handoff.
    let _snap1 = tx.snapshot_description().unwrap();
    let _snap2 = rx.snapshot_description().unwrap();

    let _tx_desc = tx.describe().unwrap();
    assert!(matches!(tx.describe(), Err(Error::IllegalState(..))));
    // # Safety
    // Returns `Err` before mutating process env vars.
    assert!(matches!(
        unsafe { tx.to_env("_LLMP_DOUBLE_HANDOFF_UNUSED") },
        Err(Error::IllegalState(..))
    ));

    let rx_desc = rx.describe().unwrap();
    assert!(matches!(rx.describe(), Err(Error::IllegalState(..))));
    // # Safety
    // Returns `Err` before mutating process env vars.
    assert!(matches!(
        unsafe { rx.to_env("_LLMP_DOUBLE_HANDOFF_UNUSED") },
        Err(Error::IllegalState(..))
    ));
    let restored_rx = LlmpReceiver::on_existing_from_description(sp.clone(), &rx_desc).unwrap();
    drop(rx);
    // # Safety
    // `restored_rx` holds the live inherited page mapping.
    unsafe {
        let page = restored_rx.current_recv_shmem.page();
        assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 1);
        assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 0);
    }
    drop(restored_rx);

    // Anchored receivers also reject double handoff on the same page.
    let anchored_tx = LlmpSender::with_initial_map_size(
        sp.clone(),
        ClientId(2),
        PageRetention::UnlinkAfter(UnlinkPolicy::new(Duration::from_mins(1))),
        MIN_PAGE_SIZE,
    )
    .unwrap();
    let mut anchored_rx = open_in_mem_rx(&mut sp, anchored_tx.initial_shmem_description());
    let _anchored_desc = anchored_rx.describe().unwrap();
    assert!(matches!(
        anchored_rx.describe(),
        Err(Error::IllegalState(..))
    ));

    // `LlmpClient::describe` and `to_env` roll back / leave the receiver untouched if the sender
    // cannot be handed off (e.g. already handed off or unflushed batch).
    let broker = LlmpBroker::with_initial_map_size(
        sp.clone(),
        (),
        PageRetention::KeepForever,
        MIN_PAGE_SIZE,
    )
    .unwrap();
    let bcast = LlmpSharedMap::existing(
        sp.clone_ref(&broker.inner().llmp_out.out_shmems[0].shmem)
            .unwrap(),
    );
    let mut client = LlmpClient::new(sp, bcast, ClientId(3)).unwrap();
    client.sender_mut().has_unflushed_batch = true;
    assert!(matches!(client.describe(), Err(Error::IllegalState(..))));
    assert!(client.receiver().mode.leave_on_drop());
    // # Safety
    // Returns `Err` before mutating process env vars.
    assert!(matches!(
        unsafe { client.to_env("_LLMP_DOUBLE_HANDOFF_UNUSED") },
        Err(Error::IllegalState(..))
    ));
    assert!(client.receiver().mode.leave_on_drop());

    client.sender_mut().has_unflushed_batch = false;
    let _client_desc = client.describe().unwrap();
    assert!(matches!(client.describe(), Err(Error::IllegalState(..))));
}
