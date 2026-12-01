use super::*;
use crate::live::offload::ETH_GSTRING_LEN;
use std::collections::VecDeque;

const OUT: u32 = 7;
const IN: u32 = 8;
const LO: u32 = 1;
const UP: u32 = IFF_UP | IFF_RUNNING;

/// The required names plus a few the policy allows to stay on.
const TABLE: &[&str] = &[
    "tx-scatter-gather",
    "tx-checksum-ipv4",
    "tx-checksum-ip-generic",
    "highdma",
    "tx-vlan-hw-insert",
    "rx-vlan-hw-parse",
    "tx-generic-segmentation",
    "tx-lockless",
    "rx-gro",
    "rx-lro",
    "tx-tcp-segmentation",
    "rx-checksum",
];

fn table(active: &[&str]) -> (Vec<u8>, Vec<FeatureBlock>) {
    let mut names = Vec::new();
    let mut word = 0u32;
    for (index, name) in TABLE.iter().enumerate() {
        let mut slot = [0u8; ETH_GSTRING_LEN];
        slot[..name.len()].copy_from_slice(name.as_bytes());
        names.extend(slot);
        if active.contains(name) {
            word |= 1 << index;
        }
    }
    (
        names,
        vec![FeatureBlock {
            available: word,
            requested: word,
            active: word,
            never_changed: 0,
        }],
    )
}

fn port(ifindex: u32, name: &str, active: &[&str]) -> PortState {
    let (names, blocks) = table(active);
    PortState {
        ifindex,
        name: name.to_string(),
        flags: UP,
        mtu: 1500,
        master: false,
        names,
        blocks,
    }
}

const QUIET: &[&str] = &["tx-scatter-gather", "highdma", "tx-lockless"];

fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = ((4 + payload.len()) as u16).to_ne_bytes().to_vec();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(payload);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
}

fn name_attr(name: &str) -> Vec<u8> {
    let mut payload = name.as_bytes().to_vec();
    payload.push(0);
    attr(IFLA_IFNAME, &payload)
}

fn message(kind: u16, ifindex: u32, flags: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0u8, 0];
    body.extend(1u16.to_ne_bytes());
    body.extend((ifindex as i32).to_ne_bytes());
    body.extend(flags.to_ne_bytes());
    body.extend(0u32.to_ne_bytes());
    for attr in attrs {
        body.extend(attr);
    }
    let mut bytes = ((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes().to_vec();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(0u16.to_ne_bytes());
    bytes.extend(0u32.to_ne_bytes());
    bytes.extend(0u32.to_ne_bytes());
    bytes.extend(body);
    bytes
}

/// `RTM_NEWLINK` as `netdev_features_change` sends it: same name, flags
/// and MTU, plus `IFLA_EVENT = IFLA_EVENT_FEATURES`.
fn feature_change(ifindex: u32, name: &str) -> Vec<u8> {
    message(
        RTM_NEWLINK,
        ifindex,
        UP,
        &[
            name_attr(name),
            attr(IFLA_MTU, &1500u32.to_ne_bytes()),
            attr(44, &2u32.to_ne_bytes()),
        ],
    )
}

/// Scripted kernel: port state, a notification queue, and the frames that
/// actually left.
struct Kernel {
    ports: [PortState; 2],
    queue: VecDeque<Result<Vec<u8>, GuardError>>,
    sent: Vec<(usize, Vec<u8>)>,
    reads: usize,
}

impl Kernel {
    fn new() -> Self {
        Self {
            ports: [port(OUT, "out0", QUIET), port(IN, "in0", QUIET)],
            queue: VecDeque::new(),
            sent: Vec::new(),
            reads: 0,
        }
    }

    fn guard(&self, now: Instant) -> Guard {
        Guard::new(self.ports.clone(), Some(LO), now).unwrap()
    }

    /// `ethtool -K out0 <name> on`: the feature word changes and the
    /// kernel queues one notification before the command returns.
    fn ethtool_on(&mut self, name: &str) {
        let mut active = QUIET.to_vec();
        active.push(name);
        let (names, blocks) = table(&active);
        self.ports[0].names = names;
        self.ports[0].blocks = blocks;
        self.queue.push_back(Ok(feature_change(OUT, "out0")));
    }
}

impl PortIo for Kernel {
    fn link_datagram(&mut self, buffer: &mut Vec<u8>) -> Result<bool, GuardError> {
        match self.queue.pop_front() {
            None => Ok(false),
            Some(Ok(datagram)) => {
                buffer.clear();
                buffer.extend(datagram);
                Ok(true)
            }
            Some(Err(error)) => Err(error),
        }
    }

    fn read_port(&mut self, port: usize) -> Result<PortState, GuardError> {
        self.reads += 1;
        Ok(self.ports[port].clone())
    }

    fn transmit(&mut self, port: usize, image: &[u8]) -> Result<(), GuardError> {
        self.sent.push((port, image.to_vec()));
        Ok(())
    }
}

fn clean(len: usize) -> FrameMeta {
    FrameMeta {
        len,
        status: Some(1),
    }
}

fn frame(tag: u8) -> Vec<Vec<u8>> {
    vec![vec![tag; 70]]
}

#[test]
fn feature_enabled_after_start_stops_forwarding_before_the_next_frame() {
    let start = Instant::now();
    for name in [
        "rx-gro",
        "rx-checksum",
        "tx-tcp-segmentation",
        "rx-vlan-hw-parse",
    ] {
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        assert_eq!(
            guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
            Ok(1),
            "{name}"
        );
        kernel.ethtool_on(name);
        // Same instant: the periodic re-read is not due. Only the queued
        // notification can stop this frame.
        assert_eq!(
            guard.forward(&mut kernel, 0, &clean(70), &frame(2), start),
            Err(GuardError::Changed {
                port: "out0".to_string(),
                what: "offload state changed",
            }),
            "{name}"
        );
        assert_eq!(kernel.sent, vec![(1, vec![1u8; 70])], "{name}");
    }
}

#[test]
fn unsignalled_change_stops_forwarding_within_the_recheck_interval() {
    let start = Instant::now();
    let mut kernel = Kernel::new();
    let mut guard = kernel.guard(start);
    let (names, blocks) = table(&["tx-scatter-gather", "highdma", "tx-lockless", "rx-gro"]);
    kernel.ports[0].names = names;
    kernel.ports[0].blocks = blocks;
    // No notification. Inside the interval the change is not yet seen.
    let early = start + RECHECK_INTERVAL / 2;
    assert_eq!(
        guard.forward(&mut kernel, 0, &clean(70), &frame(1), early),
        Ok(1)
    );
    let due = start + RECHECK_INTERVAL;
    assert_eq!(
        guard.forward(&mut kernel, 0, &clean(70), &frame(2), due),
        Err(GuardError::Changed {
            port: "out0".to_string(),
            what: "offload state changed",
        })
    );
    assert_eq!(kernel.sent, vec![(1, vec![1u8; 70])]);
}

#[test]
fn idle_tick_stops_on_a_change_without_traffic() {
    let start = Instant::now();
    let mut kernel = Kernel::new();
    let mut guard = kernel.guard(start);
    kernel.ethtool_on("rx-gro");
    assert!(guard.tick(&mut kernel, start).is_err());
    assert!(kernel.sent.is_empty());
}

#[test]
fn link_down_rename_removal_and_master_stop_forwarding() {
    let start = Instant::now();
    let cases = [
        (
            message(RTM_NEWLINK, OUT, IFF_UP, &[name_attr("out0")]),
            "link went down or up",
        ),
        (
            message(RTM_NEWLINK, OUT, 0, &[name_attr("out0")]),
            "link went down or up",
        ),
        (
            message(RTM_NEWLINK, OUT, UP, &[name_attr("evil0")]),
            "interface was renamed",
        ),
        (
            message(RTM_DELLINK, OUT, UP, &[name_attr("out0")]),
            "interface was removed",
        ),
        (
            message(
                RTM_NEWLINK,
                OUT,
                UP,
                &[name_attr("out0"), attr(IFLA_MASTER, &9u32.to_ne_bytes())],
            ),
            "interface gained a master",
        ),
        (
            message(
                RTM_NEWLINK,
                OUT,
                UP,
                &[name_attr("out0"), attr(IFLA_MTU, &9000u32.to_ne_bytes())],
            ),
            "MTU changed",
        ),
    ];
    for (datagram, what) in cases {
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        kernel.queue.push_back(Ok(datagram));
        assert_eq!(
            guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
            Err(GuardError::Changed {
                port: "out0".to_string(),
                what,
            })
        );
        assert!(kernel.sent.is_empty(), "{what}");
    }
}

#[test]
fn replaced_or_renamed_device_is_caught_by_the_re_read() {
    let start = Instant::now();
    for (ifindex, name, what) in [
        (
            OUT + 10,
            "out0",
            "interface index changed (device replaced)",
        ),
        (OUT, "other0", "interface was renamed"),
    ] {
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        kernel.ports[0].ifindex = ifindex;
        kernel.ports[0].name = name.to_string();
        assert_eq!(
            guard.forward(
                &mut kernel,
                0,
                &clean(70),
                &frame(1),
                start + RECHECK_INTERVAL
            ),
            Err(GuardError::Changed {
                port: "out0".to_string(),
                what,
            })
        );
        assert!(kernel.sent.is_empty());
    }
}

#[test]
fn other_interfaces_and_name_takeover_stop_forwarding() {
    let start = Instant::now();
    for (datagram, port, what) in [
        (
            message(RTM_NEWLINK, 30, UP, &[name_attr("veth9")]),
            "ifindex 30",
            "an unselected interface appeared or changed in the bridge namespace",
        ),
        (
            message(RTM_NEWLINK, 31, UP, &[name_attr("in0")]),
            "in0",
            "another interface now has this port's name",
        ),
    ] {
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        kernel.queue.push_back(Ok(datagram));
        assert_eq!(
            guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
            Err(GuardError::Changed {
                port: port.to_string(),
                what,
            })
        );
        assert!(kernel.sent.is_empty());
    }
}

#[test]
fn lost_or_malformed_notifications_stop_forwarding() {
    let start = Instant::now();
    let mut truncated = feature_change(OUT, "out0");
    truncated.truncate(20);
    for queued in [
        Err(GuardError::Notification("lost (ENOBUFS)")),
        Ok(truncated),
        Ok(message(NLMSG_OVERRUN, OUT, UP, &[])),
        Ok(message(20, OUT, UP, &[])),
    ] {
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        kernel.queue.push_back(queued);
        assert!(matches!(
            guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
            Err(GuardError::Notification(_))
        ));
        assert!(kernel.sent.is_empty());
    }
}

#[test]
fn frame_metadata_from_offload_is_not_forwarded() {
    let start = Instant::now();
    for (meta, what) in [
        (
            FrameMeta {
                len: 70,
                status: None,
            },
            "frame arrived without PACKET_AUXDATA",
        ),
        (
            FrameMeta {
                len: 70,
                status: Some(1 | TP_STATUS_CSUMNOTREADY),
            },
            "frame checksum is unfinished (CHECKSUM_PARTIAL)",
        ),
        (
            FrameMeta {
                len: 70,
                status: Some(1 | TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID),
            },
            "VLAN tag was moved out of the frame",
        ),
        (
            FrameMeta {
                len: 70,
                status: Some(1 | TP_STATUS_GSO_TCP),
            },
            "frame is a TCP GSO train",
        ),
        (
            FrameMeta {
                len: 1500 + ETH_HLEN + 1,
                status: Some(1),
            },
            "frame is longer than MTU plus Ethernet header (coalesced)",
        ),
    ] {
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        assert_eq!(
            guard.forward(&mut kernel, 0, &meta, &frame(1), start),
            Err(GuardError::Frame {
                port: "out0".to_string(),
                what,
            })
        );
        assert!(kernel.sent.is_empty(), "{what}");
    }
}

#[test]
fn change_during_a_batch_stops_the_remaining_images() {
    let start = Instant::now();
    let mut kernel = Kernel::new();
    let mut guard = kernel.guard(start);
    struct Racing<'a>(&'a mut Kernel);
    impl PortIo for Racing<'_> {
        fn link_datagram(&mut self, buffer: &mut Vec<u8>) -> Result<bool, GuardError> {
            self.0.link_datagram(buffer)
        }
        fn read_port(&mut self, port: usize) -> Result<PortState, GuardError> {
            self.0.read_port(port)
        }
        fn transmit(&mut self, port: usize, image: &[u8]) -> Result<(), GuardError> {
            self.0.transmit(port, image)?;
            // The change lands while the first image is on its way.
            self.0.ethtool_on("rx-gro");
            Ok(())
        }
    }
    let images = [vec![1u8; 60], vec![2u8; 60], vec![3u8; 60]];
    assert!(guard
        .forward(&mut Racing(&mut kernel), 0, &clean(70), &images, start)
        .is_err());
    assert_eq!(kernel.sent, vec![(1, vec![1u8; 60])]);
}

#[test]
fn active_bit_beyond_the_names_is_refused_at_start_and_on_re_read() {
    // TABLE names 12 features in one block; bits 12..=31 have no name.
    let start = Instant::now();
    let mut tailed = port(OUT, "out0", QUIET);
    tailed.blocks[0].active |= 1 << 31;
    assert!(matches!(
        Guard::new([tailed, port(IN, "in0", QUIET)], Some(LO), start),
        Err(GuardError::Offload { .. })
    ));
    let mut kernel = Kernel::new();
    let mut guard = kernel.guard(start);
    kernel.ports[0].blocks[0].active |= 1 << 12;
    assert_eq!(
        guard.forward(
            &mut kernel,
            0,
            &clean(70),
            &frame(1),
            start + RECHECK_INTERVAL
        ),
        Err(GuardError::Changed {
            port: "out0".to_string(),
            what: "offload state changed",
        })
    );
    assert!(kernel.sent.is_empty());
}

#[test]
fn harmless_notifications_keep_forwarding() {
    let start = Instant::now();
    let mut kernel = Kernel::new();
    let mut guard = kernel.guard(start);
    // Loopback activity, and a port notification that changes nothing
    // (for example a queue length change), cost one re-read each.
    kernel
        .queue
        .push_back(Ok(message(RTM_NEWLINK, LO, UP, &[name_attr("lo")])));
    kernel.queue.push_back(Ok(feature_change(IN, "in0")));
    assert_eq!(
        guard.forward(&mut kernel, 1, &clean(70), &frame(5), start),
        Ok(1)
    );
    assert_eq!(kernel.sent, vec![(0, vec![5u8; 70])]);
    assert_eq!(kernel.reads, 1);
    // The snapshot is exact: even an allowed feature turning off stops
    // the port.
    let mut allowed = QUIET.to_vec();
    allowed.retain(|name| *name != "tx-scatter-gather");
    let (names, blocks) = table(&allowed);
    kernel.ports[1].names = names;
    kernel.ports[1].blocks = blocks;
    kernel.queue.push_back(Ok(feature_change(IN, "in0")));
    assert_eq!(
        guard.forward(&mut kernel, 1, &clean(70), &frame(6), start),
        Err(GuardError::Changed {
            port: "in0".to_string(),
            what: "offload state changed",
        })
    );
    assert_eq!(kernel.sent.len(), 1);
}

#[test]
fn periodic_re_read_is_bounded_by_the_interval() {
    let start = Instant::now();
    let mut kernel = Kernel::new();
    let mut guard = kernel.guard(start);
    for step in 0..10u32 {
        guard
            .tick(&mut kernel, start + RECHECK_INTERVAL * step / 4)
            .unwrap();
    }
    // Ten wakes over 2.25 intervals: two re-reads of two ports.
    assert_eq!(kernel.reads, 4);
}

#[test]
fn startup_refuses_unusable_ports() {
    let start = Instant::now();
    let down = PortState {
        flags: IFF_UP,
        ..port(OUT, "out0", QUIET)
    };
    assert_eq!(
        Guard::new([down, port(IN, "in0", QUIET)], Some(LO), start).err(),
        Some(GuardError::Changed {
            port: "out0".to_string(),
            what: "link must be up with carrier before forwarding",
        })
    );
    let enslaved = PortState {
        master: true,
        ..port(OUT, "out0", QUIET)
    };
    assert!(Guard::new([enslaved, port(IN, "in0", QUIET)], Some(LO), start).is_err());
    assert!(matches!(
        Guard::new(
            [port(OUT, "out0", &["rx-gro"]), port(IN, "in0", QUIET)],
            Some(LO),
            start
        ),
        Err(GuardError::Offload { .. })
    ));
    assert!(Guard::new(
        [port(OUT, "out0", QUIET), port(OUT, "out0", QUIET)],
        Some(LO),
        start
    )
    .is_err());
    assert!(Guard::new(
        [port(LO, "lo", QUIET), port(IN, "in0", QUIET)],
        Some(LO),
        start
    )
    .is_err());
}

#[test]
fn link_messages_parse_kernel_layout() {
    let mut datagram = feature_change(OUT, "out0");
    datagram.extend(message(RTM_DELLINK, 9, 0, &[name_attr("x")]));
    datagram.extend(message(NLMSG_NOOP, 0, 0, &[]));
    assert_eq!(
        link_messages(&datagram).unwrap(),
        vec![
            LinkMessage {
                removed: false,
                ifindex: OUT,
                flags: UP,
                name: Some("out0".to_string()),
                mtu: Some(1500),
                master: None,
            },
            LinkMessage {
                removed: true,
                ifindex: 9,
                flags: 0,
                name: Some("x".to_string()),
                mtu: None,
                master: None,
            },
        ]
    );
    // Nested-attribute flag bits are masked off the type.
    let nested = message(
        RTM_NEWLINK,
        OUT,
        UP,
        &[attr(IFLA_IFNAME | 0x8000, b"out0\0")],
    );
    assert_eq!(
        link_messages(&nested).unwrap()[0].name.as_deref(),
        Some("out0")
    );
}

#[test]
fn link_messages_refuse_malformed_input() {
    let good = feature_change(OUT, "out0");
    let mut bad_len = good.clone();
    bad_len[0..4].copy_from_slice(&((good.len() + 4) as u32).to_ne_bytes());
    let mut bad_attr = good.clone();
    bad_attr[NLMSG_HDRLEN + IFINFOMSG_LEN..NLMSG_HDRLEN + IFINFOMSG_LEN + 2]
        .copy_from_slice(&200u16.to_ne_bytes());
    let unterminated = message(RTM_NEWLINK, OUT, UP, &[attr(IFLA_IFNAME, b"out0")]);
    let long = message(RTM_NEWLINK, OUT, UP, &[name_attr("a-name-of-16-byte")]);
    let duplicate = message(
        RTM_NEWLINK,
        OUT,
        UP,
        &[name_attr("out0"), name_attr("out1")],
    );
    let short_mtu = message(RTM_NEWLINK, OUT, UP, &[attr(IFLA_MTU, &[1, 2])]);
    let no_index = message(RTM_NEWLINK, 0, UP, &[]);
    let error = message(NLMSG_ERROR, 0, 0, &[]);
    let mut short_body = message(RTM_NEWLINK, OUT, UP, &[]);
    short_body.truncate(NLMSG_HDRLEN + 8);
    short_body[0..4].copy_from_slice(&((NLMSG_HDRLEN + 8) as u32).to_ne_bytes());
    for datagram in [
        Vec::new(),
        good[..10].to_vec(),
        bad_len,
        bad_attr,
        unterminated,
        long,
        duplicate,
        short_mtu,
        no_index,
        error,
        short_body,
    ] {
        assert!(
            matches!(link_messages(&datagram), Err(GuardError::Notification(_))),
            "{datagram:?}"
        );
    }
}

#[test]
fn display_names_the_port_and_the_stop() {
    assert_eq!(
        GuardError::Changed {
            port: "out0".to_string(),
            what: "offload state changed",
        }
        .to_string(),
        "out0: offload state changed; forwarding stopped"
    );
    assert_eq!(
        GuardError::Frame {
            port: "in0".to_string(),
            what: "frame is a TCP GSO train",
        }
        .to_string(),
        "in0: frame is a TCP GSO train; frame not forwarded, forwarding stopped"
    );
}
