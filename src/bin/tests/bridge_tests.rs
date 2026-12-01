#[test]
fn offload_is_checked_before_the_packet_socket_exists() {
    let src = include_str!("../bridge.rs");
    let socket_fn = src.find("fn socket(").expect("socket");
    let body = &src[socket_fn..];
    let check = body.find("ensure_offload_disabled").expect("offload check");
    let packet = body.find("AF_PACKET").expect("packet socket");
    assert!(
        check < packet,
        "offload must be refused before an AF_PACKET socket exists"
    );
}
#[test]
fn ethtool_ioctl_number_matches_libc() {
    assert_eq!(super::SIOCETHTOOL, libc::SIOCETHTOOL);
}
#[test]
fn loopback_checksum_offload_is_refused_without_unrelated_fixed_features() {
    let error = super::ensure_offload_disabled("lo").expect_err("lo keeps fixed checksum offload");
    let text = error.to_string();
    let list = text
        .split_once("frames: ")
        .unwrap_or_else(|| panic!("{text}"))
        .1
        .split(", ")
        .collect::<Vec<_>>();
    for name in ["rx-checksum", "tx-checksum-ip-generic", "tx-checksum-sctp"] {
        assert!(list.contains(&name), "{text}");
    }
    for name in [
        "tx-scatter-gather",
        "tx-scatter-gather-fraglist",
        "highdma",
        "vlan-challenged",
        "tx-lockless",
        "netns-local",
        "loopback",
        "tx-gso-robust",
        "rx-lro",
        "rx-vlan-hw-parse",
        "tx-vlan-hw-insert",
        "rx-vlan-stag-hw-parse",
        "tx-vlan-stag-hw-insert",
    ] {
        assert!(!list.contains(&name), "{name} in {text}");
    }
    let mut sorted = list.clone();
    sorted.sort();
    assert_eq!(list, sorted, "{text}");
}
#[test]
fn frames_leave_only_through_the_guarded_transmit() {
    let src = include_str!("../bridge.rs");
    let send = ["libc::", "send("].concat();
    assert_eq!(src.matches(send.as_str()).count(), 1);
    for other in ["sendto(", "sendmsg(", "write("] {
        assert!(!src.contains(&["libc::", other].concat()), "{other}");
    }
    let transmit = &src[src.find("fn transmit(").expect("transmit")..];
    let body = &transmit[..transmit.find("\n        }\n").expect("end")];
    assert!(body.contains(send.as_str()));
    let run = &src[src.find("pub fn run(").expect("run")..];
    assert!(run.contains("guard.forward(&mut kernel"));
}
#[test]
fn link_notifications_are_subscribed_before_any_port_is_read() {
    let src = include_str!("../bridge.rs");
    let run = &src[src.find("pub fn run(").expect("run")..];
    let order = [
        "Kernel::open(",
        "isolated_ports(&args",
        "socket(&args[1]",
        "socket(&args[2]",
        "Guard::new(",
        "guard.recheck_all(",
        "bounded bridge ready",
    ]
    .map(|needle| run.find(needle).unwrap_or_else(|| panic!("{needle}")));
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
}
#[test]
fn loopback_state_is_read_by_name_and_index() {
    use std::os::fd::AsRawFd;
    let control = super::control_socket().unwrap();
    let state = super::port_state(control.as_raw_fd(), "lo", None).unwrap();
    assert_eq!(Some(state.ifindex), super::name_to_index("lo"));
    assert_eq!(state.name, "lo");
    assert_eq!(super::index_to_name(state.ifindex).as_deref(), Some("lo"));
    assert!(state.mtu > 0);
    assert!(!state.master);
    let count = state.names.len() / frivane_geneva::live::offload::ETH_GSTRING_LEN;
    assert!(count > 0);
    assert_eq!(state.blocks.len(), count.div_ceil(32));
    // lo keeps fixed checksum offload, so the guard refuses it too.
    assert!(matches!(
        state.usable(),
        Err(super::GuardError::Offload { .. })
    ));
    assert!(matches!(
        super::port_state(control.as_raw_fd(), "absent-port0", None),
        Err(super::GuardError::Changed { .. })
    ));
}
#[test]
fn link_subscription_delivers_only_kernel_link_messages() {
    use super::PortIo;
    let mut kernel = super::Kernel::open(["lo".to_string(), "lo".to_string()]).unwrap();
    let mut buffer = Vec::new();
    for _ in 0..64 {
        if !kernel.link_datagram(&mut buffer).unwrap() {
            return;
        }
        frivane_geneva::live::guard::link_messages(&buffer).unwrap();
    }
    panic!("link notifications did not drain");
}
