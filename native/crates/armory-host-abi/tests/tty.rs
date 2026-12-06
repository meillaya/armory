//! Synthetic kwtty tests: a fake guest drives the host through raw vsock
//! packets, so every frame and credit counter is under the test's control.

use armory_host_abi::{
    encode_attach_payload, encode_open_payload, AttachOptions, DetachRequest, ExecRequest,
    KwttyErrorCode, KwttyEvent, KwttyHost, PtyEnd, SessionKey, SpawnRequest, TermSize, TtyFrame,
    TtyFrameParser, TtySessionSnapshot, VsockEvent, VsockHeader, VsockHost, VsockRestore, TTY_DATA,
    TTY_EXIT, TTY_FEATURE_DETACH, TTY_FEATURE_PIPES, TTY_FLAG_CRITICAL, TTY_OPEN, TTY_OPT_ARG,
    TTY_OPT_ATTACH, TTY_OPT_CRITICAL, TTY_OPT_CWD, TTY_OPT_DETACH, TTY_OPT_ENV, TTY_OPT_PIPES,
    TTY_OPT_REPLAY, TTY_OPT_TERM, TTY_OPT_USER, TTY_PORT, TTY_SIGNAL, TTY_VERSION, VSOCK_GUEST_CID,
    VSOCK_HOST_CID, VSOCK_OP_REQUEST, VSOCK_OP_RESPONSE, VSOCK_OP_RST, VSOCK_OP_RW,
    VSOCK_TYPE_STREAM,
};

const GUEST_BUF: u32 = 1024 * 1024;

fn wire_packet(
    src_port: u32,
    dst_port: u32,
    op: u16,
    payload: &[u8],
    flags: u32,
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
        buf_alloc: GUEST_BUF,
        fwd_cnt,
    }
    .encode_packet(payload)
}

#[derive(Debug, Clone, Copy)]
struct Wire {
    local: u32,
    remote: u32,
    fwd: u32,
}

impl Wire {
    fn send_response(&mut self, host: &mut VsockHost, features: u32) {
        let _ = features;
        let pkt = wire_packet(self.remote, self.local, VSOCK_OP_RESPONSE, &[], 0, self.fwd);
        assert_eq!(host.guest_send(&pkt), 0);
    }

    fn send_frame(&mut self, host: &mut VsockHost, frame: &[u8]) {
        let pkt = wire_packet(self.remote, self.local, VSOCK_OP_RW, frame, 0, self.fwd);
        assert_eq!(host.guest_send(&pkt), 0);
    }

    fn send_raw(&mut self, host: &mut VsockHost, bytes: &[u8]) {
        let pkt = wire_packet(self.remote, self.local, VSOCK_OP_RW, bytes, 0, self.fwd);
        assert_eq!(host.guest_send(&pkt), 0);
    }

    fn reset(&mut self, host: &mut VsockHost) {
        let pkt = wire_packet(self.remote, self.local, VSOCK_OP_RST, &[], 0, self.fwd);
        assert_eq!(host.guest_send(&pkt), 0);
    }
}

fn request(host: &mut VsockHost) -> Wire {
    let pkt = host.recv_packet().expect("a host vsock packet");
    let (header, payload) = VsockHeader::parse(&pkt).unwrap();
    assert_eq!(header.op, VSOCK_OP_REQUEST);
    assert!(payload.is_empty());
    assert_eq!(header.src_cid, VSOCK_HOST_CID);
    assert_eq!(header.dst_cid, VSOCK_GUEST_CID);
    Wire {
        local: header.src_port,
        remote: header.dst_port,
        fwd: 0,
    }
}

fn host_packet(host: &mut VsockHost) -> Vec<u8> {
    host.recv_packet().expect("a host vsock packet")
}

fn host_frame(host: &mut VsockHost) -> TtyFrame {
    let pkt = host_packet(host);
    let (header, payload) = VsockHeader::parse(&pkt).unwrap();
    assert_eq!(header.op, VSOCK_OP_RW, "expected a frame packet");
    let mut parser = TtyFrameParser::new();
    parser.push(payload);
    parser.next().expect("a whole frame")
}

fn opened(pid: u32, pts: u32, features: u32, version: u16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(14);
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&features.to_le_bytes());
    payload.extend_from_slice(&pid.to_le_bytes());
    payload.extend_from_slice(&pts.to_le_bytes());
    framed(TTY_OPEN, 0, &payload)
}

fn framed(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, flags];
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn exit(how: u8, code: u8, core: u8) -> Vec<u8> {
    framed(TTY_EXIT, 0, &[how, code, core])
}

fn data(bytes: &[u8]) -> Vec<u8> {
    framed(TTY_DATA, 0, bytes)
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
    out
}

fn options(payload: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut at = 10;
    while at < payload.len() {
        let tag = payload[at];
        let len = usize::from(payload[at + 1]) | (usize::from(payload[at + 2]) << 8);
        out.push((tag, &payload[at + 3..at + 3 + len]));
        at += 3 + len;
    }
    out
}

fn new_host() -> VsockHost {
    let mut host = VsockHost::new();
    host.init(3, 65_536);
    host
}

/// Spawn, read the REQUEST, accept it with RESPONSE, and return the wire.
fn open_session(
    kwtty: &mut KwttyHost,
    host: &mut VsockHost,
    request: &SpawnRequest,
) -> (SessionKey, Wire) {
    let key = kwtty.spawn(host, request, 0).unwrap();
    let mut wire = request_conn(host);
    wire.send_response(host, 0);
    (key, wire)
}

fn request_conn(host: &mut VsockHost) -> Wire {
    request(host)
}

#[test]
fn open_payload_is_exact_and_opened_parses() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let req = SpawnRequest::new("ls")
        .arg("-l")
        .arg("")
        .cwd("/tmp")
        .env("A", "1")
        .term("vt100")
        .pty_size(TermSize::new(100, 30).with_pixels(800, 600));
    let key = kwtty.spawn(&mut host, &req, 0).unwrap();
    let mut wire = request(&mut host);
    assert_eq!(wire.remote, TTY_PORT);
    wire.send_response(&mut host, 0);

    let frame = host_frame(&mut host);
    assert_eq!(frame.kind, TTY_OPEN);
    assert_eq!(frame.flags, 0);
    let mut expected = Vec::new();
    expected.extend_from_slice(&1u16.to_le_bytes());
    expected.extend_from_slice(&30u16.to_le_bytes());
    expected.extend_from_slice(&100u16.to_le_bytes());
    expected.extend_from_slice(&800u16.to_le_bytes());
    expected.extend_from_slice(&600u16.to_le_bytes());
    expected.extend_from_slice(&tlv(TTY_OPT_TERM, b"vt100"));
    expected.extend_from_slice(&tlv(TTY_OPT_ENV, b"A=1"));
    expected.extend_from_slice(&tlv(TTY_OPT_ARG | TTY_OPT_CRITICAL, b"ls"));
    expected.extend_from_slice(&tlv(TTY_OPT_ARG | TTY_OPT_CRITICAL, b"-l"));
    expected.extend_from_slice(&tlv(TTY_OPT_ARG | TTY_OPT_CRITICAL, b""));
    expected.extend_from_slice(&tlv(TTY_OPT_CWD | TTY_OPT_CRITICAL, b"/tmp"));
    expected.extend_from_slice(&tlv(TTY_OPT_USER, b""));
    assert_eq!(frame.payload, expected);
    assert_eq!(encode_open_payload(&req).unwrap(), expected);

    // OPENED split across two vsock packets.
    let opened_frame = opened(1234, 7, 0, TTY_VERSION);
    wire.send_raw(&mut host, &opened_frame[..5]);
    let events = kwtty.poll(&mut host, 1);
    assert!(events.is_empty(), "no whole frame yet");
    wire.send_raw(&mut host, &opened_frame[5..]);
    let events = kwtty.poll(&mut host, 2);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Opened {
            session,
            pid: 1234,
            pts: 7,
            ..
        } if *session == key
    )));
    let session = kwtty.session(key).unwrap();
    assert!(session.is_open());
    assert_eq!(session.pid(), Some(1234));
    assert_eq!(session.pts(), Some(7));
    assert_eq!(session.version(), Some(TTY_VERSION));
    assert_eq!(session.size(), TermSize::new(100, 30).with_pixels(800, 600));

    // Output chunks keep their frame boundaries; empty DATA is skipped.
    wire.send_frame(&mut host, &data(b"hello"));
    wire.send_frame(&mut host, &data(b""));
    wire.send_frame(&mut host, &data(b" world"));
    kwtty.poll(&mut host, 3);
    assert_eq!(kwtty.take_stdout(key), Some(b"hello".to_vec()));
    assert_eq!(kwtty.take_stdout(key), Some(b" world".to_vec()));
    assert_eq!(kwtty.take_stdout(key), None);

    wire.send_frame(&mut host, &exit(0, 3, 0));
    let events = kwtty.poll(&mut host, 4);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Exited {
            session,
            end: PtyEnd::Exit { code: 3 },
        } if *session == key
    )));
    assert_eq!(
        kwtty.session(key).unwrap().end(),
        Some(PtyEnd::Exit { code: 3 })
    );
}

#[test]
fn exec_feeds_input_and_collects_output() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let req = ExecRequest::new("cat")
        .input(b"h\xc3\xa9llo".to_vec())
        .arg("x")
        .max_buffer(1024);
    let key = kwtty.exec(&mut host, &req, 0).unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);

    let open = host_frame(&mut host);
    assert_eq!(open.kind, TTY_OPEN);
    let payload = &open.payload;
    assert_eq!(&payload[0..2], &1u16.to_le_bytes());
    assert_eq!(&payload[2..10], &[0, 0, 0, 0, 0, 0, 0, 0], "pipes size 0");
    assert!(
        payload
            .windows(3)
            .any(|w| w == [TTY_OPT_PIPES | TTY_OPT_CRITICAL, 0, 0]),
        "PIPES critical"
    );
    assert!(!options(payload).iter().any(|(tag, _)| *tag == TTY_OPT_TERM));
    assert!(payload
        .windows(3)
        .any(|w| w == [TTY_OPT_ARG | TTY_OPT_CRITICAL, 3, 0]));

    wire.send_frame(&mut host, &opened(77, 0xffff_ffff, TTY_FEATURE_PIPES, 1));
    kwtty.poll(&mut host, 1);

    // The input and EOF are queued automatically after OPENED.
    let mut frames = Vec::new();
    while let Some(packet) = host.recv_packet() {
        let (header, bytes) = VsockHeader::parse(&packet).unwrap();
        assert_eq!(header.op, VSOCK_OP_RW);
        let mut parser = TtyFrameParser::new();
        parser.push(bytes);
        for frame in parser {
            frames.push(frame);
        }
    }
    assert_eq!(frames.len(), 2, "DATA and EOF");
    assert_eq!(frames[0].kind, TTY_DATA);
    assert_eq!(frames[0].payload, b"h\xc3\xa9llo");
    assert_eq!(frames[1].kind, 7);
    assert!(frames[1].payload.is_empty());

    wire.send_frame(&mut host, &data(b"out"));
    wire.send_frame(&mut host, &framed(8, 0, b"err"));
    wire.send_frame(&mut host, &exit(0, 2, 0));
    let events = kwtty.poll(&mut host, 2);
    assert!(events
        .iter()
        .any(|e| matches!(e, KwttyEvent::Exited { session, .. } if *session == key)));
    let result = kwtty.take_exec_result(key).unwrap().unwrap();
    assert_eq!(result.stdout, b"out");
    assert_eq!(result.stderr, b"err");
    assert_eq!(result.exit_code, Some(2));
    assert_eq!(result.signal, None);
    assert_eq!(kwtty.session(key).unwrap().pts(), None);
}

#[test]
fn partial_and_coalesced_frames() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let (key, mut wire) = open_session(&mut kwtty, &mut host, &SpawnRequest::new("cat"));
    let _open = host_frame(&mut host);

    let mut stream = Vec::new();
    stream.extend_from_slice(&opened(5, 1, 0, 1));
    stream.extend_from_slice(&data(b"hello "));
    stream.extend_from_slice(&data(b"world"));
    wire.send_raw(&mut host, &stream[..7]);
    let events = kwtty.poll(&mut host, 1);
    assert!(events.is_empty());
    wire.send_raw(&mut host, &stream[7..16]);
    kwtty.poll(&mut host, 2);
    let mut at = 16;
    while at < stream.len() {
        let n = (stream.len() - at).min(3);
        wire.send_raw(&mut host, &stream[at..at + n]);
        kwtty.poll(&mut host, 3);
        at += n;
    }
    assert_eq!(kwtty.drain_stdout(key), b"hello world");
    let session = kwtty.session(key).unwrap();
    assert!(session.is_open());
    assert_eq!(session.pid(), Some(5));
}

#[test]
fn resize_write_and_kill_ordering() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let (key, mut wire) = open_session(&mut kwtty, &mut host, &SpawnRequest::new("sh"));
    let _open = host_frame(&mut host);
    wire.send_frame(&mut host, &opened(9, 4, 0, 1));
    kwtty.poll(&mut host, 1);

    kwtty.write(&mut host, key, b"a").unwrap();
    kwtty
        .resize(&mut host, key, TermSize::new(132, 50).with_pixels(10, 20))
        .unwrap();
    assert_eq!(
        kwtty.kill(&mut host, key, Some("TEMR")).unwrap_err().code,
        KwttyErrorCode::Invalid
    );
    kwtty.kill(&mut host, key, Some("SIGTERM")).unwrap();
    kwtty.kill(&mut host, key, Some("INT")).unwrap();

    let frames: Vec<TtyFrame> = std::iter::from_fn(|| {
        host.recv_packet().map(|packet| {
            let (_, bytes) = VsockHeader::parse(&packet).unwrap();
            let mut parser = TtyFrameParser::new();
            parser.push(bytes);
            parser.next().unwrap()
        })
    })
    .collect();
    assert_eq!(frames.len(), 4);
    assert_eq!(
        (frames[0].kind, frames[0].payload.as_slice()),
        (TTY_DATA, b"a".as_slice())
    );
    assert_eq!(
        (frames[1].kind, frames[1].payload.as_slice()),
        (3, &[50, 0, 132, 0, 10, 0, 20, 0][..])
    );
    assert_eq!(
        (
            frames[2].kind,
            frames[2].payload.as_slice(),
            frames[2].flags
        ),
        (TTY_SIGNAL, b"TERM".as_slice(), TTY_FLAG_CRITICAL)
    );
    assert_eq!(
        (frames[3].kind, frames[3].payload.as_slice()),
        (TTY_SIGNAL, b"INT".as_slice())
    );
    assert_eq!(
        kwtty.session(key).unwrap().size(),
        TermSize::new(132, 50).with_pixels(10, 20)
    );

    wire.send_frame(&mut host, &exit(1, 15, 1));
    kwtty.poll(&mut host, 2);
    assert_eq!(
        kwtty.session(key).unwrap().end(),
        Some(PtyEnd::Signal {
            signal: 15,
            core_dumped: true
        })
    );
}

#[test]
fn pipes_stdin_eof_and_write_after_end() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let req = SpawnRequest::new("cat").pipes();
    let key = kwtty.spawn(&mut host, &req, 0).unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let open = host_frame(&mut host);
    assert!(open
        .payload
        .windows(3)
        .any(|w| w == [TTY_OPT_PIPES | TTY_OPT_CRITICAL, 0, 0]));
    wire.send_frame(&mut host, &opened(42, 0xffff_ffff, TTY_FEATURE_PIPES, 1));
    kwtty.poll(&mut host, 1);

    kwtty.write(&mut host, key, b"in").unwrap();
    kwtty.send_eof(&mut host, key).unwrap();
    let packet = host_packet(&mut host);
    let (_, bytes) = VsockHeader::parse(&packet).unwrap();
    let mut parser = TtyFrameParser::new();
    parser.push(bytes);
    assert_eq!(parser.next().unwrap().kind, TTY_DATA);
    let packet = host_packet(&mut host);
    let (_, bytes) = VsockHeader::parse(&packet).unwrap();
    let mut parser = TtyFrameParser::new();
    parser.push(bytes);
    assert_eq!(parser.next().unwrap().kind, 7);
    assert_eq!(
        kwtty.write(&mut host, key, b"late").unwrap_err().code,
        KwttyErrorCode::BrokenPipe
    );
}

#[test]
fn detach_snapshot_restore_and_attach() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let req = SpawnRequest::new("sh")
        .pty_size(TermSize::new(100, 30))
        .detach(DetachRequest::new("abc.DEF_1-2").with_timeout_ms(5_000));
    let key = kwtty.spawn(&mut host, &req, 0).unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let open = host_frame(&mut host);
    let tail = &open.payload[open.payload.len() - (3 + 4 + 11)..];
    assert_eq!(tail[0], TTY_OPT_DETACH);
    assert_eq!(u32::from_le_bytes(tail[3..7].try_into().unwrap()), 5_000);
    assert_eq!(&tail[7..], b"abc.DEF_1-2");

    wire.send_frame(&mut host, &opened(9, 4, TTY_FEATURE_DETACH | 7, 1));
    kwtty.poll(&mut host, 1);
    assert_eq!(
        kwtty.ttys(),
        vec![TtySessionSnapshot {
            id: "abc.DEF_1-2".to_string(),
            pid: 9,
            pts: 4,
            cols: 100,
            rows: 30,
        }]
    );
    kwtty
        .resize(&mut host, key, TermSize::new(120, 40))
        .unwrap();
    assert_eq!(kwtty.ttys()[0].cols, 120);
    assert_eq!(kwtty.ttys()[0].rows, 40);
    let _ = host.recv_packet();

    let saved = kwtty.ttys();
    let device = host.save_state().unwrap();
    assert_eq!(device.guest_cid, 3);
    host.restore(&VsockRestore {
        device,
        keep: Default::default(),
    })
    .unwrap();
    let events = kwtty.poll(&mut host, 2);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Exited {
            session,
            end: PtyEnd::Lost,
        } if *session == key
    )));
    assert!(
        kwtty.ttys().is_empty(),
        "the stopped host has no live session"
    );

    let options = AttachOptions::default();
    let attached = kwtty.attach(&mut host, &saved[0], &options, 3).unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let open = host_frame(&mut host);
    let mut expected = Vec::new();
    expected.extend_from_slice(&1u16.to_le_bytes());
    expected.extend_from_slice(&40u16.to_le_bytes());
    expected.extend_from_slice(&120u16.to_le_bytes());
    expected.extend_from_slice(&0u16.to_le_bytes());
    expected.extend_from_slice(&0u16.to_le_bytes());
    expected.extend_from_slice(&tlv(TTY_OPT_ATTACH | TTY_OPT_CRITICAL, b"abc.DEF_1-2"));
    expected.extend_from_slice(&tlv(TTY_OPT_REPLAY, b""));
    assert_eq!(open.payload, expected);
    assert_eq!(
        encode_attach_payload("abc.DEF_1-2", TermSize::new(120, 40), true).unwrap(),
        expected
    );

    wire.send_frame(&mut host, &opened(9, 4, TTY_FEATURE_DETACH | 7, 1));
    wire.send_frame(&mut host, &data(b"replayed"));
    kwtty.poll(&mut host, 4);
    assert_eq!(kwtty.drain_stdout(attached), b"replayed");
    assert_eq!(
        kwtty.session(attached).unwrap().session_id(),
        Some("abc.DEF_1-2")
    );
    assert_eq!(kwtty.ttys().len(), 1);
    wire.send_frame(&mut host, &exit(0, 0, 0));
    kwtty.poll(&mut host, 5);
    assert_eq!(
        kwtty.session(attached).unwrap().end(),
        Some(PtyEnd::Exit { code: 0 })
    );
}

#[test]
fn attach_mismatch_and_enoent() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let saved = TtySessionSnapshot {
        id: "s1".to_string(),
        pid: 9,
        pts: 4,
        cols: 80,
        rows: 24,
    };
    let key = kwtty
        .attach(&mut host, &saved, &AttachOptions::default(), 0)
        .unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let _open = host_frame(&mut host);
    wire.send_frame(&mut host, &opened(10, 5, TTY_FEATURE_DETACH, 1));
    let events = kwtty.poll(&mut host, 1);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::AttachMismatch {
            session,
            expected_pid: 9,
            expected_pts: 4,
            actual_pid: 10,
            actual_pts: 5,
        } if *session == key
    )));
    assert!(kwtty.session(key).unwrap().is_open());

    let key = kwtty
        .attach_by_id(&mut host, "gone", &AttachOptions::default(), 2)
        .unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let _open = host_frame(&mut host);
    wire.send_frame(
        &mut host,
        &framed(5, 0, b"ENOENT: no detachable session gone"),
    );
    let events = kwtty.poll(&mut host, 3);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Failed {
            session,
            error,
        } if *session == key && error.code == KwttyErrorCode::NoEntry
    )));
}

#[test]
fn opening_timeout_retry_and_lost() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let key = kwtty
        .spawn(&mut host, &SpawnRequest::new("sh").timeout_ms(350), 0)
        .unwrap();
    let mut first = request(&mut host);
    first.reset(&mut host);
    let events = kwtty.poll(&mut host, 0);
    assert!(events.is_empty());
    let events = kwtty.poll(&mut host, 100);
    assert!(events.is_empty());
    assert!(host.rx_len() > 0, "a REQUEST is queued for the retry");
    let _second = request(&mut host);
    let events = kwtty.poll(&mut host, 351);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Failed {
            session,
            error,
        } if *session == key && error.code == KwttyErrorCode::TimedOut
    )));
    assert!(host
        .recv_packet()
        .is_some_and(|packet| VsockHeader::parse(&packet).unwrap().0.op == VSOCK_OP_RST));

    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let (key, mut wire) = open_session(&mut kwtty, &mut host, &SpawnRequest::new("sh"));
    let _open = host_frame(&mut host);
    wire.send_frame(&mut host, &opened(1, 2, 0, 1));
    kwtty.poll(&mut host, 1);
    wire.reset(&mut host);
    let events = kwtty.poll(&mut host, 2);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Exited {
            session,
            end: PtyEnd::Lost,
        } if *session == key
    )));
}

#[test]
fn protocol_errors_and_unknown_critical_frames() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let key = kwtty.spawn(&mut host, &SpawnRequest::new("sh"), 0).unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let _open = host_frame(&mut host);
    wire.send_frame(&mut host, &data(b"early"));
    let events = kwtty.poll(&mut host, 1);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Failed { session, error }
            if *session == key && error.code == KwttyErrorCode::Protocol
    )));

    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let key = kwtty.spawn(&mut host, &SpawnRequest::new("sh"), 0).unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let _open = host_frame(&mut host);
    wire.send_frame(&mut host, &opened(1, 2, 0, 1));
    kwtty.poll(&mut host, 1);
    wire.send_frame(&mut host, &framed(200, TTY_FLAG_CRITICAL, b"x"));
    let events = kwtty.poll(&mut host, 2);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Failed { session, error }
            if *session == key && error.code == KwttyErrorCode::Protocol
    )));

    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let key = kwtty
        .attach_by_id(&mut host, "a", &AttachOptions::default(), 0)
        .unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let _open = host_frame(&mut host);
    wire.send_frame(&mut host, &framed(5, 0, b"unknown critical OPEN option"));
    let events = kwtty.poll(&mut host, 1);
    assert!(events.iter().any(|e| matches!(
        e,
        KwttyEvent::Failed { session, error }
            if *session == key && error.code == KwttyErrorCode::NoEntry
    )));
}

#[test]
fn multiple_sessions_are_independent() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let a = kwtty.spawn(&mut host, &SpawnRequest::new("a"), 0).unwrap();
    let mut wa = request(&mut host);
    let b = kwtty.spawn(&mut host, &SpawnRequest::new("b"), 0).unwrap();
    let mut wb = request(&mut host);
    wa.send_response(&mut host, 0);
    wb.send_response(&mut host, 0);
    let _open_a = host_frame(&mut host);
    let _open_b = host_frame(&mut host);
    wa.send_frame(&mut host, &opened(11, 1, 0, 1));
    wb.send_frame(&mut host, &opened(12, 2, 0, 1));
    kwtty.poll(&mut host, 1);
    assert_eq!(kwtty.session(a).unwrap().pid(), Some(11));
    assert_eq!(kwtty.session(b).unwrap().pid(), Some(12));

    wa.send_frame(&mut host, &data(b"from-a"));
    wb.send_frame(&mut host, &data(b"from-b"));
    kwtty.poll(&mut host, 2);
    assert_eq!(kwtty.drain_stdout(a), b"from-a");
    assert_eq!(kwtty.drain_stdout(b), b"from-b");

    kwtty.close(&mut host, a).unwrap();
    assert!(kwtty.session(a).unwrap().is_ended());
    assert!(kwtty.session(b).unwrap().is_open());
    assert_eq!(kwtty.session_count(), 2);
    assert!(kwtty.remove_session(a).is_some());
    assert_eq!(kwtty.session_count(), 1);
}

#[test]
fn exec_max_buffer_kills_and_reports_enobufs() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();
    let req = ExecRequest::new("yes").max_buffer(4);
    let key = kwtty.exec(&mut host, &req, 0).unwrap();
    let mut wire = request(&mut host);
    wire.send_response(&mut host, 0);
    let _open = host_frame(&mut host);
    wire.send_frame(&mut host, &opened(5, 0xffff_ffff, TTY_FEATURE_PIPES, 1));
    kwtty.poll(&mut host, 1);
    // OPENED queues the empty input + EOF first; drain them, then overflow.
    let mut saw_eof = false;
    while let Some(packet) = host.recv_packet() {
        let (_, bytes) = VsockHeader::parse(&packet).unwrap();
        let mut parser = TtyFrameParser::new();
        parser.push(bytes);
        for frame in parser {
            saw_eof |= frame.kind == 7;
        }
    }
    assert!(saw_eof);
    wire.send_frame(&mut host, &data(b"12345"));
    let events = kwtty.poll(&mut host, 2);
    assert!(!events
        .iter()
        .any(|e| matches!(e, KwttyEvent::Exited { .. })));
    let kill = host_frame(&mut host);
    assert_eq!(kill.kind, TTY_SIGNAL);
    assert_eq!(kill.flags, TTY_FLAG_CRITICAL);
    assert_eq!(kill.payload, b"KILL");
    wire.send_frame(&mut host, &exit(0, 0, 0));
    let events = kwtty.poll(&mut host, 3);
    assert!(events
        .iter()
        .any(|e| matches!(e, KwttyEvent::Exited { session, .. } if *session == key)));
    let result = kwtty.take_exec_result(key).unwrap();
    assert_eq!(result.unwrap_err().code, KwttyErrorCode::NoBuffers);
}

#[test]
fn bad_options_fail_before_connecting() {
    let mut host = new_host();
    let mut kwtty = KwttyHost::new();

    let mut req = SpawnRequest::new("a");
    req.env.insert("A=B".to_string(), "c".to_string());
    assert_eq!(
        kwtty.spawn(&mut host, &req, 0).unwrap_err().code,
        KwttyErrorCode::Invalid
    );

    let mut req = SpawnRequest::new("a");
    req.term = Some("a\tb".to_string());
    assert_eq!(
        kwtty.spawn(&mut host, &req, 0).unwrap_err().code,
        KwttyErrorCode::Invalid
    );

    let mut req = SpawnRequest::new("a");
    req.user = Some("a:b".to_string());
    assert_eq!(
        kwtty.spawn(&mut host, &req, 0).unwrap_err().code,
        KwttyErrorCode::Invalid
    );

    let mut req = SpawnRequest::new("a");
    req.pty = armory_host_abi::PtyMode::Pipes;
    req.detach = Some(DetachRequest::new("x"));
    assert_eq!(
        kwtty.spawn(&mut host, &req, 0).unwrap_err().code,
        KwttyErrorCode::Invalid
    );

    let mut req = SpawnRequest::new("a");
    req.program = Some(String::new());
    assert_eq!(
        kwtty.spawn(&mut host, &req, 0).unwrap_err().code,
        KwttyErrorCode::Invalid
    );

    assert_eq!(host.rx_len(), 0, "no connect for bad options");
    assert_eq!(kwtty.session_count(), 0);
}

#[test]
fn kwtty_poll_leaves_foreign_vsock_events_queued() {
    let mut host = new_host();
    host.listen(564).unwrap();
    let mut kwtty = KwttyHost::new();
    let request = wire_packet(4000, 564, VSOCK_OP_REQUEST, &[], 0, 0);
    host.guest_send(&request);
    let events = kwtty.poll(&mut host, 0);
    assert!(events.is_empty());
    // The Accepted event (a future 9p server's) is still available.
    assert!(host
        .drain_events()
        .iter()
        .any(|event| matches!(event, VsockEvent::Accepted { listener: 564, .. })));
    assert!(host.accept(564).is_some());
}
