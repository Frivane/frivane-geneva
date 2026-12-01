//! Runtime guard for the lab AF_PACKET bridge.
//!
//! [`super::offload::assess`] checks one feature table at startup. That table
//! can change while the bridge runs: `ethtool -K` on a port, a link that goes
//! down or loses carrier, a rename, a driver reload, or a new device that
//! takes the port's name. A frame read after such a change can be a coalesced
//! superframe, carry a pseudo-header checksum residue or have lost its VLAN
//! tag, the same as with offload left on at startup.
//!
//! The guard only ever stops the bridge. It never turns forwarding back on.
//! Three sources feed it:
//!
//! 1. Link notifications (`RTNLGRP_LINK`). The kernel queues `RTM_NEWLINK`
//!    for every feature change (`NETDEV_FEAT_CHANGE`), admin up/down, carrier
//!    change, rename, MTU change and master change, and `RTM_DELLINK` when a
//!    device goes away. The message is queued inside the system call that
//!    makes the change, before `ethtool -K` or `ip link` returns. The bridge
//!    subscribes before it reads either port. It drains the queue after it
//!    reads a frame and before each image it sends. So a change whose command
//!    has returned before a frame is read stops the bridge before that frame
//!    or any later one is forwarded. This is not atomic with `send`: a change
//!    that lands between the last drain and a `send` is seen at the next
//!    drain, and the image already in flight comes from a frame read before
//!    the change. A lost notification (`ENOBUFS`), one that does not parse,
//!    or one about an interface other than loopback and the two ports is a
//!    stop too.
//! 2. A full re-read of both ports at least [`RECHECK_INTERVAL`] apart, on
//!    every wake of the bridge, busy or idle. It compares name and ifindex
//!    both ways, the up/running flags, MTU, master and every active feature
//!    word with the startup snapshot. It bounds a change that sent no
//!    notification.
//! 3. Per-frame `PACKET_AUXDATA`. A frame the kernel marks as
//!    `CHECKSUM_PARTIAL`, a frame whose VLAN tag was moved into metadata, a
//!    TCP GSO train or a frame longer than MTU plus the Ethernet header is not
//!    forwarded. This covers a frame coalesced in the instant between a
//!    feature write and its notification.
//!
//! The guard does not watch XDP or tc programs, xfrm states, addresses or
//! sysctls. Those are checked once at startup or not at all; see
//! `docs/geneva-live-bridge.md`.

use super::offload::{self, FeatureBlock, OffloadError};
use std::fmt;
use std::time::{Duration, Instant};

/// Longest gap between two full re-reads of the ports while the bridge runs.
/// The bridge also wakes at least this often, so a change that sends no
/// notification stops it within two intervals.
pub const RECHECK_INTERVAL: Duration = Duration::from_millis(100);
/// Ethernet header without a VLAN tag.
pub const ETH_HLEN: usize = 14;
/// Link notifications drained in one call. More than this is treated as a
/// storm, not as a backlog to skip.
pub const MAX_NOTIFICATIONS: usize = 1024;

/// Linux interface administratively-up flag.
pub const IFF_UP: u32 = 0x1;
/// Linux interface carrier-running flag.
pub const IFF_RUNNING: u32 = 0x40;
/// Flags whose change means the link went up or down. Both `SIOCGIFFLAGS` and
/// `ifinfomsg.ifi_flags` carry them.
const LINK_FLAGS: u32 = IFF_UP | IFF_RUNNING;

/// `tpacket_auxdata.tp_status` bits (`linux/if_packet.h`).
pub const TP_STATUS_CSUMNOTREADY: u32 = 1 << 3;
/// Auxdata contains a stripped VLAN tag.
pub const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
/// Auxdata contains a stripped VLAN protocol identifier.
pub const TP_STATUS_VLAN_TPID_VALID: u32 = 1 << 6;
/// Auxdata identifies a TCP GSO frame.
pub const TP_STATUS_GSO_TCP: u32 = 1 << 8;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
/// Linux new or changed link notification type.
pub const RTM_NEWLINK: u16 = 16;
/// Linux removed link notification type.
pub const RTM_DELLINK: u16 = 17;
const IFINFOMSG_LEN: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const NLA_TYPE_MASK: u16 = 0x3fff;
const IFNAMSIZ: usize = 16;

/// Kernel state of one bridge port at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortState {
    /// Kernel interface index.
    pub ifindex: u32,
    /// Interface name.
    pub name: String,
    /// Linux interface flags.
    pub flags: u32,
    /// Interface MTU.
    pub mtu: u32,
    /// Whether a master exists, or its index in a notification.
    pub master: bool,
    /// `ETH_SS_FEATURES` name table, `ETH_GSTRING_LEN` bytes per feature.
    pub names: Vec<u8>,
    /// Native ethtool feature words.
    pub blocks: Vec<FeatureBlock>,
}

impl PortState {
    /// A port the bridge may forward on: offload policy satisfied, link up
    /// with carrier, no master.
    pub fn usable(&self) -> Result<(), GuardError> {
        offload::assess(&self.names, &self.blocks).map_err(|error| GuardError::Offload {
            port: self.name.clone(),
            error,
        })?;
        if self.ifindex == 0 || self.mtu == 0 {
            return Err(self.changed("interface has no index or MTU"));
        }
        if self.flags & LINK_FLAGS != LINK_FLAGS {
            return Err(self.changed("link must be up with carrier before forwarding"));
        }
        if self.master {
            return Err(self.changed("interface has a master"));
        }
        Ok(())
    }

    fn active(&self) -> impl Iterator<Item = u32> + '_ {
        self.blocks.iter().map(|block| block.active)
    }

    fn changed(&self, what: &'static str) -> GuardError {
        GuardError::Changed {
            port: self.name.clone(),
            what,
        }
    }
}

/// What the kernel reported about one received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    /// Length of the frame on the socket (the `MSG_TRUNC` result).
    pub len: usize,
    /// `tpacket_auxdata.tp_status`, `None` when no auxdata arrived.
    pub status: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
/// A condition requiring the caller to stop forwarding.
pub enum GuardError {
    /// The interface offload policy refused the port.
    Offload {
        /// Port that failed admission.
        port: String,
        /// Underlying offload refusal.
        error: OffloadError,
    },
    /// Selected interface state changed.
    Changed {
        /// Port that changed.
        port: String,
        /// Description of the change.
        what: &'static str,
    },
    /// Received frame metadata is unsafe for forwarding.
    Frame {
        /// Ingress port.
        port: String,
        /// Unsafe frame condition.
        what: &'static str,
    },
    /// Link notification state is lost or malformed.
    Notification(&'static str),
    /// Kernel state access or transmit failed.
    Io {
        /// Port or notification source.
        port: String,
        /// Operating system error description.
        reason: String,
    },
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offload { port, error } => write!(f, "{port}: {error}"),
            Self::Changed { port, what } => write!(f, "{port}: {what}; forwarding stopped"),
            Self::Frame { port, what } => {
                write!(f, "{port}: {what}; frame not forwarded, forwarding stopped")
            }
            Self::Notification(what) => {
                write!(f, "link notifications: {what}; forwarding stopped")
            }
            Self::Io { port, reason } => write!(f, "{port}: {reason}"),
        }
    }
}

impl std::error::Error for GuardError {}

/// Kernel access the guard needs. The bridge implements it over real
/// sockets. Tests implement it over a scripted kernel.
pub trait PortIo {
    /// Copy the next queued link notification datagram into `buffer` without
    /// blocking. `Ok(false)` means none is queued. A lost notification is an
    /// error, not an empty queue.
    fn link_datagram(&mut self, buffer: &mut Vec<u8>) -> Result<bool, GuardError>;
    /// Read the current state of `port` (0 or 1) by its startup name and
    /// bound ifindex.
    fn read_port(&mut self, port: usize) -> Result<PortState, GuardError>;
    /// Send one image out of `port`.
    fn transmit(&mut self, port: usize, image: &[u8]) -> Result<(), GuardError>;
}

/// One `RTM_NEWLINK` or `RTM_DELLINK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkMessage {
    /// Whether the interface was removed.
    pub removed: bool,
    /// Kernel interface index.
    pub ifindex: u32,
    /// Linux interface flags.
    pub flags: u32,
    /// Interface name.
    pub name: Option<String>,
    /// Interface MTU.
    pub mtu: Option<u32>,
    /// Whether a master exists, or its index in a notification.
    pub master: Option<u32>,
}

fn align4(len: usize) -> usize {
    len.next_multiple_of(4)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Parse one rtnetlink datagram from the link group. Anything other than
/// link messages and no-ops is an error: the bridge subscribes to nothing
/// else.
pub fn link_messages(datagram: &[u8]) -> Result<Vec<LinkMessage>, GuardError> {
    if datagram.is_empty() {
        return Err(GuardError::Notification("empty datagram"));
    }
    let mut messages = Vec::new();
    let mut rest = datagram;
    while !rest.is_empty() {
        if rest.len() < NLMSG_HDRLEN {
            return Err(GuardError::Notification("truncated message header"));
        }
        let len = u32_at(rest, 0) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return Err(GuardError::Notification("message length"));
        }
        let body = &rest[NLMSG_HDRLEN..len];
        match u16_at(rest, 4) {
            NLMSG_NOOP | NLMSG_DONE => {}
            NLMSG_ERROR => return Err(GuardError::Notification("kernel reported an error")),
            NLMSG_OVERRUN => return Err(GuardError::Notification("kernel reported lost messages")),
            kind @ (RTM_NEWLINK | RTM_DELLINK) => {
                messages.push(link_message(kind == RTM_DELLINK, body)?)
            }
            _ => return Err(GuardError::Notification("unexpected message type")),
        }
        let step = align4(len);
        if step >= rest.len() {
            break;
        }
        rest = &rest[step..];
    }
    Ok(messages)
}

fn link_message(removed: bool, body: &[u8]) -> Result<LinkMessage, GuardError> {
    if body.len() < IFINFOMSG_LEN {
        return Err(GuardError::Notification("truncated ifinfomsg"));
    }
    let ifindex = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    if ifindex <= 0 {
        return Err(GuardError::Notification(
            "link message without an interface index",
        ));
    }
    let mut message = LinkMessage {
        removed,
        ifindex: ifindex as u32,
        flags: u32_at(body, 8),
        name: None,
        mtu: None,
        master: None,
    };
    let mut rest = &body[IFINFOMSG_LEN..];
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(GuardError::Notification("truncated attribute header"));
        }
        let len = u16_at(rest, 0) as usize;
        if len < 4 || len > rest.len() {
            return Err(GuardError::Notification("attribute length"));
        }
        let payload = &rest[4..len];
        match u16_at(rest, 2) & NLA_TYPE_MASK {
            IFLA_IFNAME => {
                let end = payload
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(GuardError::Notification("interface name is not terminated"))?;
                if end == 0 || end >= IFNAMSIZ {
                    return Err(GuardError::Notification("interface name length"));
                }
                let name = std::str::from_utf8(&payload[..end])
                    .map_err(|_| GuardError::Notification("interface name is not UTF-8"))?;
                if message.name.replace(name.to_string()).is_some() {
                    return Err(GuardError::Notification("duplicate interface name"));
                }
            }
            IFLA_MTU => message.mtu = Some(single_u32(payload, message.mtu, "MTU attribute")?),
            IFLA_MASTER => {
                message.master = Some(single_u32(payload, message.master, "master attribute")?)
            }
            _ => {}
        }
        let step = align4(len);
        if step >= rest.len() {
            break;
        }
        rest = &rest[step..];
    }
    Ok(message)
}

/// A 4-byte attribute that may appear once.
fn single_u32(payload: &[u8], seen: Option<u32>, what: &'static str) -> Result<u32, GuardError> {
    if payload.len() != 4 || seen.is_some() {
        return Err(GuardError::Notification(what));
    }
    Ok(u32_at(payload, 0))
}

/// Startup snapshot of both ports plus the rules that stop forwarding.
pub struct Guard {
    ports: [PortState; 2],
    loopback: Option<u32>,
    checked: Instant,
    buffer: Vec<u8>,
}

impl Guard {
    /// `ports` are the states read before the packet sockets were bound.
    /// `loopback` is the namespace's `lo` ifindex: its notifications are
    /// ignored. A notification about any other interface stops the bridge,
    /// because the namespace must contain only `lo` and the two ports.
    pub fn new(
        ports: [PortState; 2],
        loopback: Option<u32>,
        now: Instant,
    ) -> Result<Self, GuardError> {
        for port in &ports {
            port.usable()?;
            if Some(port.ifindex) == loopback {
                return Err(port.changed("loopback cannot be a bridge port"));
            }
        }
        if ports[0].ifindex == ports[1].ifindex || ports[0].name == ports[1].name {
            return Err(ports[0].changed("both bridge ports are the same interface"));
        }
        Ok(Self {
            ports,
            loopback,
            checked: now,
            buffer: Vec::new(),
        })
    }

    /// Largest frame `port` can deliver without coalescing.
    pub fn frame_limit(&self, port: usize) -> usize {
        self.ports[port].mtu as usize + ETH_HLEN
    }

    /// Refuse a frame whose kernel metadata shows offload at work.
    pub fn admit(&self, port: usize, frame: &FrameMeta) -> Result<(), GuardError> {
        let refuse = |what| {
            Err(GuardError::Frame {
                port: self.ports[port].name.clone(),
                what,
            })
        };
        let Some(status) = frame.status else {
            return refuse("frame arrived without PACKET_AUXDATA");
        };
        if status & TP_STATUS_CSUMNOTREADY != 0 {
            return refuse("frame checksum is unfinished (CHECKSUM_PARTIAL)");
        }
        if status & (TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID) != 0 {
            return refuse("VLAN tag was moved out of the frame");
        }
        if status & TP_STATUS_GSO_TCP != 0 {
            return refuse("frame is a TCP GSO train");
        }
        if frame.len > self.frame_limit(port) {
            return refuse("frame is longer than MTU plus Ethernet header (coalesced)");
        }
        Ok(())
    }

    /// Drain queued link notifications, then re-read both ports if the last
    /// re-read is at least [`RECHECK_INTERVAL`] old.
    pub fn tick<I: PortIo>(&mut self, io: &mut I, now: Instant) -> Result<(), GuardError> {
        self.drain(io)?;
        if now.saturating_duration_since(self.checked) >= RECHECK_INTERVAL {
            self.recheck_all(io, now)?;
        }
        Ok(())
    }

    /// Drain notifications and re-read both ports now. The bridge calls this
    /// once after both packet sockets are bound: the subscription predates
    /// the startup reads, so a change in between is in the queue or in the
    /// re-read.
    pub fn recheck_all<I: PortIo>(&mut self, io: &mut I, now: Instant) -> Result<(), GuardError> {
        self.drain(io)?;
        for port in 0..2 {
            self.recheck(io, port)?;
        }
        self.checked = now;
        Ok(())
    }

    /// Gate one received frame, then send its images out of the other port.
    /// Every image is preceded by a drain, so nothing is sent after a queued
    /// notification shows a change.
    pub fn forward<I: PortIo>(
        &mut self,
        io: &mut I,
        port: usize,
        frame: &FrameMeta,
        images: &[Vec<u8>],
        now: Instant,
    ) -> Result<u64, GuardError> {
        self.admit(port, frame)?;
        self.tick(io, now)?;
        for (index, image) in images.iter().enumerate() {
            if index > 0 {
                self.drain(io)?;
            }
            io.transmit(1 - port, image)?;
        }
        Ok(images.len() as u64)
    }

    fn drain<I: PortIo>(&mut self, io: &mut I) -> Result<(), GuardError> {
        let mut count = 0;
        while io.link_datagram(&mut self.buffer)? {
            count += 1;
            if count > MAX_NOTIFICATIONS {
                return Err(GuardError::Notification("too many notifications at once"));
            }
            for message in link_messages(&self.buffer)? {
                self.observe(io, &message)?;
            }
        }
        Ok(())
    }

    fn observe<I: PortIo>(&self, io: &mut I, message: &LinkMessage) -> Result<(), GuardError> {
        let Some(port) = self
            .ports
            .iter()
            .position(|state| state.ifindex == message.ifindex)
        else {
            if let Some(name) = &message.name {
                if let Some(state) = self.ports.iter().find(|state| state.name == *name) {
                    return Err(state.changed("another interface now has this port's name"));
                }
            }
            if Some(message.ifindex) == self.loopback && !message.removed {
                return Ok(());
            }
            return Err(GuardError::Changed {
                port: format!("ifindex {}", message.ifindex),
                what: "an unselected interface appeared or changed in the bridge namespace",
            });
        };
        let base = &self.ports[port];
        if message.removed {
            return Err(base.changed("interface was removed"));
        }
        if message
            .name
            .as_deref()
            .is_some_and(|name| name != base.name)
        {
            return Err(base.changed("interface was renamed"));
        }
        if message.flags & LINK_FLAGS != base.flags & LINK_FLAGS {
            return Err(base.changed("link went down or up"));
        }
        if message.mtu.is_some_and(|mtu| mtu != base.mtu) {
            return Err(base.changed("MTU changed"));
        }
        if message.master.is_some_and(|master| master != 0) {
            return Err(base.changed("interface gained a master"));
        }
        // A feature change shows nothing above. Re-read before going on.
        self.recheck(io, port)
    }

    fn recheck<I: PortIo>(&self, io: &mut I, port: usize) -> Result<(), GuardError> {
        let now = io.read_port(port)?;
        let base = &self.ports[port];
        if now.ifindex != base.ifindex {
            return Err(base.changed("interface index changed (device replaced)"));
        }
        if now.name != base.name {
            return Err(base.changed("interface was renamed"));
        }
        if now.flags & LINK_FLAGS != base.flags & LINK_FLAGS {
            return Err(base.changed("link went down or up"));
        }
        if now.mtu != base.mtu {
            return Err(base.changed("MTU changed"));
        }
        if now.master {
            return Err(base.changed("interface gained a master"));
        }
        if now.names != base.names {
            return Err(base.changed("feature name table changed"));
        }
        if !now.active().eq(base.active()) {
            return Err(base.changed("offload state changed"));
        }
        now.usable()
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
