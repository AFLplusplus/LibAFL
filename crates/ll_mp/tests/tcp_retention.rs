#![cfg(all(feature = "std", not(miri)))]

use core::{sync::atomic::Ordering, time::Duration};
use std::{net::TcpListener, thread};

use ll_mp::{
    Listener, LlmpBroker, LlmpClient, LlmpConnection, LlmpPage, LlmpSender, PageRetention, Tag,
    UnlinkPolicy,
};
use serial_test::serial;
use shmem_providers::{ShMem, ShMemProvider, StdShMemProvider};
use tuple_list::tuple_list;

const LONG_TTL: Duration = Duration::from_secs(60);

fn free_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

#[test]
#[serial]
fn tcp_broker_rejects_prune_when_drained_and_invalid_policy() {
    let invalid_unlink = PageRetention::UnlinkAfter(
        UnlinkPolicy::new(LONG_TTL)
            .with_min_retained_pages(3)
            .with_max_retained_pages(Some(1)),
    );
    let valid_unlink =
        PageRetention::UnlinkAfter(UnlinkPolicy::new(LONG_TTL).with_max_retained_pages(Some(1)));

    assert!(PageRetention::KeepForever.validate_for_tcp_broker().is_ok());
    assert!(valid_unlink.validate_for_tcp_broker().is_ok());
    assert!(
        PageRetention::PruneWhenDrained
            .validate_for_tcp_broker()
            .is_err()
    );
    assert!(invalid_unlink.validate_for_tcp_broker().is_err());

    let sp = StdShMemProvider::new().expect("shmem provider");
    let port = free_local_port();
    assert!(
        LlmpBroker::with_page_retention_attach_to_tcp(
            sp.clone(),
            tuple_list!(),
            port,
            PageRetention::PruneWhenDrained,
        )
        .is_err()
    );
    assert!(
        LlmpConnection::on_port_with_page_retention(
            sp.clone(),
            port,
            PageRetention::PruneWhenDrained,
        )
        .is_err()
    );

    let mut broker =
        LlmpBroker::with_page_retention(sp, tuple_list!(), PageRetention::PruneWhenDrained)
            .expect("in-process PruneWhenDrained broker");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    assert!(
        broker
            .inner_mut()
            .launch_listener(Listener::Tcp(listener))
            .is_err()
    );
}

#[test]
#[serial]
fn sender_only_tcp_attach_does_not_join_or_pin_broadcast_page() {
    let mut sp = StdShMemProvider::new().expect("shmem provider");
    let port = free_local_port();
    let mut broker = LlmpBroker::with_page_retention_attach_to_tcp(
        sp.clone(),
        tuple_list!(),
        port,
        PageRetention::KeepForever,
    )
    .expect("broker");
    let bcast_desc = broker.inner().initial_shmem_description();

    // Two sender-only clients must never join the broker's broadcast page.
    let mut sender_a = LlmpSender::create_attach_to_tcp(sp.clone(), port).expect("sender_a");
    let mut sender_b = LlmpSender::create_attach_to_tcp(sp.clone(), port).expect("sender_b");
    let mut probe = sp.shmem_from_description(bcast_desc).expect("probe map");
    let page = probe.as_mut_ptr_of::<LlmpPage>().expect("aligned LlmpPage");
    // SAFETY: `page` points to the live initialized broadcast `LlmpPage` owned by `broker`.
    unsafe {
        assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 0);
        assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 0);
    }

    // One full client joins, receives messages from both sender-only clients, then drops its receiver.
    let mut reader = LlmpClient::create_attach_to_tcp(sp.clone(), port).expect("reader");
    // SAFETY: `page` points to the live initialized broadcast `LlmpPage` owned by `broker`.
    unsafe {
        assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 1);
        assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 0);
    }

    sender_a.send_buf(Tag(0x11), b"from-a").expect("send a");
    sender_b.send_buf(Tag(0x22), b"from-b").expect("send b");

    let mut received = 0_usize;
    let mut got_a = false;
    let mut got_b = false;
    while received < 2 {
        broker.broker_once().expect("broker_once");
        while let Some((_cid, tag, payload)) = reader.recv_buf().expect("recv_buf") {
            if tag == Tag(0x11) && payload == b"from-a" {
                got_a = true;
                received += 1;
            } else if tag == Tag(0x22) && payload == b"from-b" {
                got_b = true;
                received += 1;
            }
        }
        thread::yield_now();
    }
    assert!(got_a && got_b);

    let mut downgraded = reader.into_sender();
    // SAFETY: `page` points to the live initialized broadcast `LlmpPage` owned by `broker`.
    unsafe {
        assert_eq!((*page).receivers_joined_count.load(Ordering::Acquire), 1);
        assert_eq!((*page).receivers_left_count.load(Ordering::Acquire), 1);
    }

    sp.release_shmem(&mut probe);
    sender_a.send_exiting().expect("exit a");
    sender_b.send_exiting().expect("exit b");
    downgraded.send_exiting().expect("exit downgraded");
}

#[test]
#[serial]
fn on_port_with_unlink_after_accepts_sender_only_and_full_clients() {
    let sp = StdShMemProvider::new().expect("shmem provider");
    let port = free_local_port();
    let retention =
        PageRetention::UnlinkAfter(UnlinkPolicy::new(LONG_TTL).with_max_retained_pages(Some(1)));

    let LlmpConnection::IsBroker { mut broker } =
        LlmpConnection::on_port_with_page_retention(sp.clone(), port, retention).expect("broker")
    else {
        panic!("expected broker on unused port");
    };

    let mut sender = LlmpSender::create_attach_to_tcp(sp.clone(), port).expect("sender");
    let mut reader = LlmpClient::create_attach_to_tcp(sp, port).expect("reader");

    sender
        .send_buf(Tag(0x33), b"anchored-msg")
        .expect("send msg");
    let mut seen = false;
    while !seen {
        broker.broker_once().expect("broker_once");
        if let Some((_cid, tag, payload)) = reader.recv_buf().expect("recv_buf") {
            assert_eq!(tag, Tag(0x33));
            assert_eq!(payload, b"anchored-msg");
            seen = true;
        }
        thread::yield_now();
    }
    assert_eq!(reader.skipped_pages(), 0);
}

#[cfg(feature = "llmp_small_maps")]
#[test]
#[serial]
fn sender_only_with_unlink_after_rolls_over_and_allows_late_reader_skip() {
    // 256 KiB keeps `next_shmem_size` at the 1 MiB initial map size (3 messages per page).
    const CHUNK_LEN: usize = 256 * 1024;
    const TOTAL_MSGS: u8 = 10;

    let sp = StdShMemProvider::new().expect("shmem provider");
    let port = free_local_port();
    let retention =
        PageRetention::UnlinkAfter(UnlinkPolicy::new(LONG_TTL).with_max_retained_pages(Some(0)));
    let mut broker =
        LlmpBroker::with_page_retention_attach_to_tcp(sp.clone(), tuple_list!(), port, retention)
            .expect("broker");

    let mut sender = LlmpSender::create_attach_to_tcp(sp.clone(), port).expect("sender");
    let mut paused_reader = LlmpClient::create_attach_to_tcp(sp.clone(), port).expect("reader");
    while !sender.safe_to_unmap() || !paused_reader.sender().safe_to_unmap() {
        broker.broker_once().expect("broker_once");
        thread::yield_now();
    }

    // Force multiple 1 MiB page rollovers while `paused_reader` stays on page 1.
    for seq in 1..=TOTAL_MSGS {
        let payload = vec![seq; CHUNK_LEN];
        sender
            .send_buf(Tag(u32::from(seq)), &payload)
            .expect("send chunk");
        while !broker.broker_once().expect("broker_once") {
            thread::yield_now();
        }
    }

    // A late-joining reader starts on the current live page (P4) with 0 skipped pages.
    let mut late_reader = LlmpClient::create_attach_to_tcp(sp, port).expect("late reader");
    let (_cid, late_tag, late_payload) = late_reader
        .recv_buf()
        .expect("late recv")
        .expect("live message");
    assert_eq!(late_tag, Tag(u32::from(TOTAL_MSGS)));
    assert_eq!(late_payload.len(), CHUNK_LEN);
    assert_eq!(late_reader.skipped_pages(), 0);

    // The paused reader finishes page 1 (1..=3) and skips evicted pages 2 and 3 to reach page 4.
    let mut tags = Vec::new();
    while let Some((_cid, tag, _payload)) = paused_reader.recv_buf().expect("paused recv") {
        tags.push(tag);
    }
    assert_eq!(
        tags,
        vec![Tag(1), Tag(2), Tag(3), Tag(u32::from(TOTAL_MSGS))]
    );
    assert_eq!(paused_reader.skipped_pages(), 2);
}
