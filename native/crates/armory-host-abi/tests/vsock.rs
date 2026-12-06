//! Synthetic tests for the kwvsock device and host protocol. No guest and
//! no Wasmtime: guest packets are built by hand and host packets are read
//! back from the device queue.

use armory_host_abi::{
    ConnKey, ConnState, VsockBlocker, VsockClose, VsockConfig, VsockConnSnapshot, VsockErrorCode,
    VsockEvent, VsockHeader, VsockHost, VsockRestore, VsockSnapshot, VSOCK_GUEST_CID,
    VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VSOCK_INIT_ENODEV, VSOCK_OP_CREDIT_UPDATE, VSOCK_OP_REQUEST,
    VSOCK_OP_RESPONSE, VSOCK_OP_RST, VSOCK_OP_RW, VSOCK_OP_SHUTDOWN, VSOCK_SEND_EAGAIN,
    VSOCK_SHUTDOWN_RCV, VSOCK_SHUTDOWN_SEND, VSOCK_TYPE_STREAM,
};

const BUF: u32 = 256 * 1024;

fn packet(
    src_port: u32,
    dst_port: u32,
    op: u16,
    flags: u32,
    payload: &[u8],
    buf_alloc: u32,
    fwd_cnt: u32,
) -> Vec<u8> {
    VsockHeader {
        src_cid: VSOCK_GUEST_CID,
        dst_cid: VSOCK_HOST_CID,
        src_port,
        dst_port,
        len: payload.len() as u32,
        kind: VSOCK_TYPE_STREAM,
        op,
        flags,
        buf_alloc,
        fwd_cnt,
    }
    .encode_packet(payload)
}

fn guest(host: &mut VsockHost, src_port: u32, dst_port: u32, op: u16, payload: &[u8]) -> i32 {
    let pkt = packet(src_port, dst_port, op, 0, payload, BUF, 0);
    host.guest_send(&pkt)
}

fn drain(host: &mut VsockHost) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(pkt) = host.recv_packet() {
        out.push(pkt);
    }
    out
}

fn parse(pkt: &[u8]) -> (VsockHeader, Vec<u8>) {
    let (header, payload) = VsockHeader::parse(pkt).expect("a well-formed packet");
    (header, payload.to_vec())
}

fn event_kinds(events: &[VsockEvent]) -> Vec<&'static str> {
    events
        .iter()
        .map(|event| match event {
            VsockEvent::DeviceReady { .. } => "ready",
            VsockEvent::Connected { .. } => "connected",
            VsockEvent::ConnectFailed { .. } => "connect-failed",
            VsockEvent::Accepted { .. } => "accepted",
            VsockEvent::Data { .. } => "data",
            VsockEvent::Shutdown { .. } => "shutdown",
            VsockEvent::Closed { .. } => "closed",
            VsockEvent::Adopted { .. } => "adopted",
        })
        .collect()
}

#[test]
fn header_layout_and_parse() {
    let header = VsockHeader {
        src_cid: 3,
        dst_cid: 2,
        src_port: 1022,
        dst_port: 49152,
        len: 0,
        kind: VSOCK_TYPE_STREAM,
        op: VSOCK_OP_REQUEST,
        flags: 0,
        buf_alloc: 262_144,
        fwd_cnt: 7,
    };
    let bytes = header.encode();
    assert_eq!(bytes.len(), VSOCK_HEADER_SIZE);
    assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 1022);
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 49152);
    assert_eq!(u16::from_le_bytes(bytes[28..30].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(bytes[30..32].try_into().unwrap()), 1);
    assert_eq!(
        u32::from_le_bytes(bytes[36..40].try_into().unwrap()),
        262_144
    );
    assert_eq!(VsockHeader::decode(&bytes).unwrap(), header);

    let pkt = header.encode_packet(b"abc");
    let (parsed, payload) = VsockHeader::parse(&pkt).unwrap();
    assert_eq!(parsed.len, 3);
    assert_eq!(payload, b"abc");

    assert!(VsockHeader::decode(&bytes[..43]).is_err());
    let mut bad = pkt.clone();
    bad[24..28].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(
        VsockHeader::parse(&bad).unwrap_err().code,
        VsockErrorCode::Protocol
    );
}

#[test]
fn init_keep_and_snapshot_presence() {
    let mut host = VsockHost::new();
    assert!(host.enabled());
    assert!(!host.probed());
    assert_eq!(host.init(3, 65_536), 0);
    assert!(host.probed());
    assert_eq!(host.guest_cid(), 3);
    assert_eq!(host.rx_max(), 65_536);
    assert_eq!(host.max_payload(), 65_536 - 44);
    assert_eq!(host.keep(1022, 49152), 0);
    assert_eq!(
        host.keep_set().len(),
        0,
        "a fresh host keeps no 9p connection"
    );
    host.set_keep([armory_host_abi::KeepKey::new(1022, 49152)]);
    assert_eq!(host.keep(1022, 49152), 1);
    assert_eq!(host.keep(1022, 49153), 0);
    assert!(host.present());

    let disabled = VsockHost::with_config(VsockConfig {
        enabled: false,
        ..VsockConfig::default()
    });
    let mut disabled = disabled;
    assert_eq!(disabled.init(3, 65_536), VSOCK_INIT_ENODEV);
    assert!(disabled.probed());
    assert!(!disabled.present());
    assert!(disabled.save_state().is_err());
}

#[test]
fn recv_partial_copy_and_drop() {
    let mut host = VsockHost::new();
    host.init(3, 4096);
    let pkt = packet(1, 2, VSOCK_OP_RW, 0, b"0123456789", BUF, 0);
    let len = pkt.len();
    host.deliver(pkt.clone()).unwrap();
    assert_eq!(host.rx_len() as usize, len);
    let mut memory = vec![0u8; 64];
    let copied = host.recv_into(&mut memory, Some(8), 50);
    assert_eq!(copied as usize, len);
    assert_eq!(&memory[8..8 + 44], &pkt[..44]);
    assert_eq!(&memory[8 + 44..8 + 50], b"012345");
    assert_eq!(host.rx_len(), 0);
    assert_eq!(host.stats().to_guest, 1);

    host.deliver(packet(1, 2, VSOCK_OP_RW, 0, b"abcdef", BUF, 0))
        .unwrap();
    assert_eq!(
        host.recv_into(&mut memory, None, 0) as usize,
        VSOCK_HEADER_SIZE + 6
    );
    assert_eq!(host.rx_len(), 0);

    // An out-of-bounds copy leaves the packet queued rather than dropping it.
    let pkt = packet(1, 2, VSOCK_OP_RW, 0, b"x", BUF, 0);
    host.deliver(pkt).unwrap();
    assert_eq!(host.recv_into(&mut memory, Some(1000), 1), 0);
    assert_eq!(host.rx_len(), VSOCK_HEADER_SIZE as u32 + 1);
}

#[test]
fn guest_to_host_listener_accept_data_and_close() {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    host.listen(1020).unwrap();
    assert_eq!(host.keep(1020, 40000), 0);

    // Guest connects to host port 1020 from its port 40000.
    let request = packet(40000, 1020, VSOCK_OP_REQUEST, 0, &[], 65_536, 0);
    assert_eq!(host.guest_send(&request), 0);
    let events = host.drain_events();
    assert_eq!(event_kinds(&events), vec!["ready", "accepted"]);
    let conn = host.accept(1020).expect("the accepted connection");
    assert_eq!(conn, ConnKey::new(1020, 40000));
    assert_eq!(host.connection_state(conn), Some(ConnState::Established));
    assert_eq!(host.open_connections(), 1);
    assert_eq!(host.pending_connections(1020), 0);

    // The host answered with RESPONSE and its credit.
    let out = drain(&mut host);
    assert_eq!(out.len(), 1);
    let (response, _) = parse(&out[0]);
    assert_eq!(response.op, VSOCK_OP_RESPONSE);
    assert_eq!(response.src_cid, VSOCK_HOST_CID);
    assert_eq!(response.dst_cid, VSOCK_GUEST_CID);
    assert_eq!(response.src_port, 1020);
    assert_eq!(response.dst_port, 40000);
    assert_eq!(response.buf_alloc, BUF);

    // Data from the guest, then the host reads it.
    assert_eq!(guest(&mut host, 40000, 1020, VSOCK_OP_RW, b"hello"), 0);
    assert_eq!(host.rx_available(conn), 5);
    assert_eq!(host.take_rx(conn, 4), b"hell");
    assert_eq!(host.take_rx(conn, 10), b"o");
    assert_eq!(host.rx_available(conn), 0);
    let events = host.drain_events();
    assert!(events.iter().any(|e| matches!(e, VsockEvent::Data { .. })));

    // The guest shuts both directions down: the host sends RST and closes.
    let shutdown = packet(
        40000,
        1020,
        VSOCK_OP_SHUTDOWN,
        VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND,
        &[],
        65_536,
        0,
    );
    host.guest_send(&shutdown);
    assert_eq!(host.connection_state(conn), Some(ConnState::Closed));
    assert!(host.drain_events().iter().any(|e| matches!(
        e,
        VsockEvent::Closed {
            how: VsockClose::Closed,
            ..
        }
    )));
    assert!(drain(&mut host)
        .iter()
        .any(|p| parse(p).0.op == VSOCK_OP_RST));
    assert_eq!(host.reap_closed(), 1);
    assert!(host.connection_state(conn).is_none());
}

#[test]
fn host_connect_credit_and_reset() {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    let conn = host.connect(1022, 0).unwrap();
    assert_eq!(host.connection_state(conn), Some(ConnState::Connecting));
    let out = drain(&mut host);
    let (request, _) = parse(&out[0]);
    assert_eq!(request.op, VSOCK_OP_REQUEST);
    assert_eq!(request.src_port, conn.local_port);
    assert_eq!(request.dst_port, 1022);
    assert_eq!(request.buf_alloc, BUF);

    // The guest accepts with a tiny 8-byte receive window.
    let response = packet(1022, conn.local_port, VSOCK_OP_RESPONSE, 0, &[], 8, 0);
    host.guest_send(&response);
    assert_eq!(host.connection_state(conn), Some(ConnState::Established));
    assert!(host
        .drain_events()
        .iter()
        .any(|e| matches!(e, VsockEvent::Connected { .. })));

    host.write(conn, b"0123456789").unwrap();
    assert_eq!(host.tx_pending(conn), 2, "only 8 bytes fit the credit");
    let out = drain(&mut host);
    assert_eq!(out.len(), 2, "the 8-byte RW and a CREDIT_REQUEST");
    let rw = out
        .iter()
        .map(|p| parse(p))
        .find(|(header, _)| header.op == VSOCK_OP_RW)
        .expect("an RW packet");
    assert_eq!(rw.1, b"01234567");
    assert_eq!(host.stats().bytes_out, 8);

    // The guest consumed 8 bytes and offers the same window again.
    let update = packet(1022, conn.local_port, VSOCK_OP_CREDIT_UPDATE, 0, &[], 8, 8);
    host.guest_send(&update);
    assert_eq!(host.tx_pending(conn), 0);
    let out = drain(&mut host);
    assert_eq!(out.len(), 1);
    let (data, payload) = parse(&out[0]);
    assert_eq!(data.op, VSOCK_OP_RW);
    assert_eq!(payload, b"89");

    // A credit stall sends CREDIT_REQUEST.
    let update = packet(1022, conn.local_port, VSOCK_OP_CREDIT_UPDATE, 0, &[], 8, 10);
    host.guest_send(&update);
    host.write(conn, b"abcdefghij").unwrap();
    assert_eq!(host.tx_pending(conn), 2);
    let _ = drain(&mut host); // whatever was still queued
    let update = packet(1022, conn.local_port, VSOCK_OP_CREDIT_UPDATE, 0, &[], 0, 18);
    host.guest_send(&update);
    host.poll(0);
    host.poll(500);
    let out = drain(&mut host);
    assert!(out.iter().any(|p| parse(p).0.op == 7), "a CREDIT_REQUEST");

    let reset = packet(1022, conn.local_port, VSOCK_OP_RST, 0, &[], 0, 0);
    host.guest_send(&reset);
    assert_eq!(host.connection_state(conn), Some(ConnState::Closed));
    assert_eq!(host.stats().resets, 1);
    assert!(host.drain_events().iter().any(|e| matches!(
        e,
        VsockEvent::Closed {
            how: VsockClose::Reset,
            ..
        }
    )));
}

#[test]
fn eagain_refusal_and_queue_limits() {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    host.listen(1020).unwrap();
    let request = packet(40000, 1020, VSOCK_OP_REQUEST, 0, &[], 65_536, 0);
    host.set_refuse_send(true);
    assert_eq!(host.guest_send(&request), VSOCK_SEND_EAGAIN);
    assert!(host.retry_pending());
    assert_eq!(host.stats().send_refused, 1);
    host.set_refuse_send(false);
    assert_eq!(host.guest_send(&request), 0);
    assert!(!host.retry_pending());

    let mut small = VsockHost::with_config(VsockConfig {
        max_queued_packets: 3,
        ..VsockConfig::default()
    });
    small.init(3, 65_536);
    small.listen(1020).unwrap();
    let request = packet(40001, 1020, VSOCK_OP_REQUEST, 0, &[], 65_536, 0);
    // Three queued packets fill the device queue; the send import refuses
    // before doing any work, so the guest can retry the same packet.
    assert!(small.deliver(vec![0u8; 44]).is_ok());
    assert!(small.deliver(vec![0u8; 44]).is_ok());
    assert!(small.deliver(vec![0u8; 44]).is_ok());
    assert_eq!(
        small.deliver(vec![0u8; 44]).unwrap_err().code,
        VsockErrorCode::QueueFull
    );
    assert_eq!(small.guest_send(&request), VSOCK_SEND_EAGAIN);
    assert_eq!(small.stats().send_refused, 1);
}

#[test]
fn guest_send_from_guest_memory() {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    host.listen(1020).unwrap();
    let mut memory = vec![0u8; 4096];
    let header = packet(40000, 1020, VSOCK_OP_REQUEST, 0, &[], 65_536, 0);
    memory[100..100 + VSOCK_HEADER_SIZE].copy_from_slice(&header[..VSOCK_HEADER_SIZE]);
    memory[200..203].copy_from_slice(b"abc");
    assert_eq!(host.guest_send_from(&memory, 100, 200, 0), 0);
    assert!(host.accept(1020).is_some());

    // Reading past the end is a violation, consumed without a panic.
    let before = host.stats().violations;
    assert_eq!(host.guest_send_from(&memory, 4000, 0, 1000), 0);
    assert_eq!(host.stats().violations, before + 1);
}

#[test]
fn connect_timeout_and_close_timeout() {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    let conn = host.connect_with_timeout(1022, 100, 0).unwrap();
    host.poll(99);
    assert_eq!(host.connection_state(conn), Some(ConnState::Connecting));
    host.poll(100);
    assert_eq!(host.connection_state(conn), Some(ConnState::Closed));
    let events = host.drain_events();
    assert!(events.iter().any(|e| matches!(
        e,
        VsockEvent::ConnectFailed {
            error,
            ..
        } if error.code == VsockErrorCode::TimedOut
    )));
    assert!(drain(&mut host)
        .iter()
        .any(|p| parse(p).0.op == VSOCK_OP_RST));

    // Graceful close: SHUTDOWN both ways, then the guest RST ends it.
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    let conn = host.connect(1022, 0).unwrap();
    let _ = drain(&mut host);
    let response = packet(1022, conn.local_port, VSOCK_OP_RESPONSE, 0, &[], BUF, 0);
    host.guest_send(&response);
    host.close(conn);
    assert_eq!(host.connection_state(conn), Some(ConnState::Closing));
    let out = drain(&mut host);
    let (shutdown, _) = parse(&out[0]);
    assert_eq!(shutdown.op, VSOCK_OP_SHUTDOWN);
    let rst = packet(1022, conn.local_port, VSOCK_OP_RST, 0, &[], 0, 0);
    host.guest_send(&rst);
    assert_eq!(host.connection_state(conn), Some(ConnState::Closed));
    assert!(host.drain_events().iter().any(|e| matches!(
        e,
        VsockEvent::Closed {
            how: VsockClose::Closed,
            ..
        }
    )));
    assert_eq!(host.stats().resets, 0, "an answered shutdown is orderly");
}

#[test]
fn snapshot_restore_keep_and_adopt() {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    host.listen(564).unwrap();
    let request = packet(4000, 564, VSOCK_OP_REQUEST, 0, &[], BUF, 0);
    host.guest_send(&request);
    let conn = host.accept(564).expect("accepted");
    assert_eq!(
        host.save_state().unwrap_err(),
        VsockBlocker::PacketsQueued(1)
    );
    let _ = drain(&mut host);
    let snapshot = host.save_state().unwrap();
    assert_eq!(
        snapshot,
        VsockSnapshot {
            guest_cid: 3,
            rx_max: 65_536
        }
    );
    assert_eq!(
        serde_json::from_str::<VsockSnapshot>(&serde_json::to_string(&snapshot).unwrap()).unwrap(),
        snapshot
    );

    let mut restore = VsockRestore {
        device: snapshot,
        keep: [conn.keep_key()].into_iter().collect(),
    };
    let mut restored = VsockHost::new();
    restored.restore(&restore).unwrap();
    assert!(restored.was_restored());
    assert_eq!(restored.guest_cid(), 3);
    assert_eq!(restored.rx_max(), 65_536);
    assert_eq!(restored.keep(4000, 564), 1);
    assert_eq!(restored.keep(4000, 565), 0);
    // A new host instance has no old connections; the kernel resets them.
    assert!(restored.drain_events().is_empty());

    // Restoring *this* host closes its live connections with `Restored`.
    host.restore(&VsockRestore {
        device: VsockSnapshot {
            guest_cid: 3,
            rx_max: 65_536,
        },
        keep: [conn.keep_key()].into_iter().collect(),
    })
    .unwrap();
    assert!(host.drain_events().iter().any(|e| matches!(
        e,
        VsockEvent::Closed {
            how: VsockClose::Restored,
            ..
        }
    )));

    let adopted = restored
        .adopt(&VsockConnSnapshot {
            local_port: 564,
            remote_port: 4000,
            rx_cnt: 0,
            fwd_cnt: 0,
            sent_fwd: 0,
            peer_buf_alloc: BUF,
            peer_fwd_cnt: 0,
            tx_cnt: 0,
        })
        .unwrap();
    assert_eq!(adopted, ConnKey::new(564, 4000));
    assert_eq!(
        restored.connection_state(adopted),
        Some(ConnState::Established)
    );
    assert_eq!(restored.keep(4000, 564), 1);
    assert!(restored
        .drain_events()
        .iter()
        .any(|e| matches!(e, VsockEvent::Adopted { .. })));

    // A host without the device cannot restore a snapshot that has one.
    let mut disabled = VsockHost::with_config(VsockConfig {
        enabled: false,
        ..VsockConfig::default()
    });
    restore.keep.clear();
    assert_eq!(
        disabled.restore(&restore).unwrap_err().code,
        VsockErrorCode::NoDevice
    );
}

#[test]
fn guest_credit_violation_resets_connection() {
    let mut host = VsockHost::with_config(VsockConfig {
        buffer_size: 4096,
        ..VsockConfig::default()
    });
    host.init(3, 65_536);
    host.listen(1020).unwrap();
    let request = packet(40000, 1020, VSOCK_OP_REQUEST, 0, &[], 65_536, 0);
    host.guest_send(&request);
    let conn = host.accept(1020).unwrap();
    let _ = drain(&mut host);
    let too_much = vec![7u8; 5000];
    let rw = packet(40000, 1020, VSOCK_OP_RW, 0, &too_much, 65_536, 0);
    host.guest_send(&rw);
    assert_eq!(host.connection_state(conn), Some(ConnState::Closed));
    assert!(host.stats().violations > 0);
    assert!(drain(&mut host)
        .iter()
        .any(|p| parse(p).0.op == VSOCK_OP_RST));
}

#[test]
fn kernel_shutdown_closes_everything() {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    host.listen(1020).unwrap();
    let conn = host.connect(1022, 0).unwrap();
    let _ = drain(&mut host);
    let response = packet(1022, conn.local_port, VSOCK_OP_RESPONSE, 0, &[], BUF, 0);
    host.guest_send(&response);
    let _ = host.drain_events();
    host.shutdown("guest exited");
    assert_eq!(host.connection_state(conn), Some(ConnState::Closed));
    assert!(!host.is_listening(1020));
    assert_eq!(host.down_reason(), Some("guest exited"));
    assert!(host.drain_events().iter().any(|e| matches!(
        e,
        VsockEvent::Closed {
            how: VsockClose::KernelExited,
            ..
        }
    )));
    assert!(host.listen(1020).is_err());
    assert!(host.connect(1022, 0).is_err());
    assert_eq!(host.rx_len(), 0);
}
