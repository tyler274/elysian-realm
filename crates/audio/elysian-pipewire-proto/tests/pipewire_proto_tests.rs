//! Host and Miri integration tests for `elysian-pipewire-proto`.

use elysian_pipewire_proto::header::{
    FdKind, FdSlotTable, MAX_FDS_PER_MSG, MAX_MSG_BYTES, ProtoError, PwHeader, decode_header,
    encode_header,
};
use elysian_pipewire_proto::pod::{MAX_POD_DEPTH, SpaPod, decode_pod, encode_pod};
use elysian_pipewire_proto::proxy::{AtomicProtoLatch, ProxyKind, ProxyTable};

#[test]
fn header_roundtrip_and_bounds_checks() {
    let h = PwHeader {
        id: 7,
        opcode: 3,
        size: 128,
        seq: 42,
        n_fds: 2,
    };
    let raw = encode_header(h).expect("encode header");
    assert_eq!(decode_header(&raw), Ok(h));
    assert_eq!(decode_header(&raw[..15]), Err(ProtoError::Truncated));

    let too_big = PwHeader {
        size: MAX_MSG_BYTES + 1,
        ..h
    };
    assert_eq!(encode_header(too_big), Err(ProtoError::MessageTooLarge));

    let too_many_fds = PwHeader {
        n_fds: MAX_FDS_PER_MSG + 1,
        ..h
    };
    assert_eq!(encode_header(too_many_fds), Err(ProtoError::TooManyFds));
}

#[test]
fn fd_slot_table_enforces_uniqueness_and_capacity() {
    let mut table = FdSlotTable::new();
    assert_eq!(table.push(FdKind::MemFd, -1), Err(ProtoError::InvalidFd));
    let s0 = table.push(FdKind::MemFd, 10).expect("push memfd");
    assert_eq!(table.push(FdKind::DmaBuf, 10), Err(ProtoError::InvalidFd));
    let s1 = table.push(FdKind::EventFd, 11).expect("push eventfd");
    assert_eq!(s0, 0);
    assert_eq!(s1, 1);
    assert_eq!(table.len(), 2);

    for i in 2..MAX_FDS_PER_MSG {
        table.push(FdKind::DmaBuf, 20 + i as i32).expect("fill");
    }
    assert_eq!(table.push(FdKind::MemFd, 99), Err(ProtoError::FdTableFull));
    assert_eq!(table.take(0).expect("take").kind, FdKind::MemFd);
}

#[test]
fn spa_pod_roundtrip_and_malformed_rejection() {
    let pod = SpaPod::Object {
        object_type: 2,
        object_id: 3,
        props: vec![
            (1, 0, SpaPod::Bool(true)),
            (2, 0, SpaPod::Id(48_000)),
            (3, 0, SpaPod::Int(-12)),
            (4, 0, SpaPod::Long(123_456_789)),
            (5, 0, SpaPod::FloatBits(0x3F80_0000)),
            (6, 0, SpaPod::String(String::from("elysian-audio"))),
            (7, 0, SpaPod::Bytes(vec![1, 2, 3, 4, 5])),
            (8, 0, SpaPod::Struct(vec![SpaPod::None, SpaPod::Int(9)])),
        ],
    };
    let wire = encode_pod(&pod).expect("encode pod");
    assert_eq!(wire.len() % 8, 0);
    assert_eq!(decode_pod(&wire), Ok(pod));
    assert_eq!(
        decode_pod(&wire[..wire.len() - 1]),
        Err(ProtoError::Truncated)
    );

    let mut deep = SpaPod::None;
    for _ in 0..=MAX_POD_DEPTH + 1 {
        deep = SpaPod::Struct(vec![deep]);
    }
    assert_eq!(encode_pod(&deep), Err(ProtoError::PodDepthExceeded));

    // Reject interior NUL in String pod.
    assert_eq!(
        encode_pod(&SpaPod::String(String::from("a\0b"))),
        Err(ProtoError::MalformedPod)
    );
}

#[test]
fn proxy_table_and_absorbing_proto_latch() {
    let mut proxies = ProxyTable::with_core();
    assert_eq!(proxies.get(0), Some(ProxyKind::Core));
    assert_eq!(
        proxies.insert(0, ProxyKind::Registry),
        Err(ProtoError::ProxyTableError)
    );
    proxies.insert(1, ProxyKind::Registry).expect("reg");
    proxies.insert(2, ProxyKind::Node).expect("node");
    proxies.insert(3, ProxyKind::Port).expect("port");
    proxies.insert(4, ProxyKind::Link).expect("link");
    proxies.insert(5, ProxyKind::Client).expect("client");
    proxies.insert(6, ProxyKind::Metadata).expect("meta");
    assert_eq!(
        proxies.insert(2, ProxyKind::Node),
        Err(ProtoError::ProxyTableError)
    );
    assert_eq!(proxies.remove(0), Err(ProtoError::ProxyTableError));
    assert_eq!(proxies.remove(6), Ok(ProxyKind::Metadata));
    assert_eq!(proxies.remove(6), Err(ProtoError::UnknownProxy));

    let latch = AtomicProtoLatch::new();
    latch.latch_fault();
    let ep = latch.bump_epoch();
    assert!(latch.snapshot().0);
    assert!(ep >= 2);
}
