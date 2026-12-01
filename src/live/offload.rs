//! Startup offload policy for the lab AF_PACKET bridge.
//!
//! `recv` and `send` on a raw packet socket exchange one Ethernet image. The
//! bridge does not negotiate `PACKET_VNET_HDR`. With offload left at device
//! defaults that image is not the frame on the wire:
//!
//! - GRO, hardware GRO, list GRO and LRO coalesce segments into one oversized
//!   skb. The strategy engine would treat that superframe as a single packet:
//!   one TCP header, a length above the path MTU, and a checksum that matches
//!   no segment. GSO, TSO and the other `tx-*-segmentation` features are the
//!   same glue in the transmit direction, which is also how a peer veth
//!   delivers one skb. `PACKET_VNET_HDR` could carry `gso_type` and `gso_size`,
//!   but only a segmenter could turn that back into wire frames. This engine
//!   is not one.
//! - Transmit checksum offload leaves `CHECKSUM_PARTIAL` bytes on veth and
//!   virtio: the checksum field is a pseudo-header residue. A pass-through
//!   copies it. A strategy that recomputes a checksum starts from that residue,
//!   and a deliberate bad checksum can be repaired by the device on the way
//!   out. Receive checksum offload does not write a reliable value back into
//!   those partial frames before `AF_PACKET` copies them.
//! - VLAN and S-tag hardware offload strip the tag into skb metadata. Plain
//!   `recv` does not return it, so a tagged frame is forwarded untagged
//!   instead of failing closed. Putting the tag back would require reading
//!   `tpacket_auxdata` and re-inserting it. This bridge does not re-insert
//!   tags. With VLAN offload off, the tag stays in the Ethernet header and
//!   EtherType 0x8100 is refused by the wire decoder. The runtime guard reads
//!   `PACKET_AUXDATA` only to refuse a frame whose tag was stripped anyway.
//!
//! `assess` therefore refuses a port when any feature outside a short
//! allowlist is active. The allowlist names features that cannot change the
//! bytes `recv` returns or `send` puts on the wire (see [`ALLOWED`]). Every
//! other active feature is refused: the segmentation, checksum and VLAN
//! features above, the other kernel features that rewrite, append to,
//! decrypt or steer frames, and any name this policy has never classified.
//! A fixed-on feature gets no exception: if it is not on the allowlist the
//! port cannot be used. A truncated, duplicate or unnamed-but-active table is
//! refused too, including an active bit after the last name in the final
//! 32-bit block, and a block count that does not match the names. An unread offload bit is not evidence that the bit is off.
//! `never_changed` does not excuse an active bit.
//!
//! This is a startup check. [`super::guard`] repeats it while the bridge runs.

use std::collections::BTreeSet;
use std::fmt;

/// Size in bytes of one Linux ethtool feature-name slot.
pub const ETH_GSTRING_LEN: usize = 32;
const MAX_FEATURES: usize = 512;

/// One Linux `ethtool_get_features_block`.
///
/// Word order is the UAPI order: available, requested, active, never_changed.
/// Only `active` describes frames the device is producing now.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureBlock {
    /// Features available to change.
    pub available: u32,
    /// Features requested by the operator.
    pub requested: u32,
    /// Features currently active on frames.
    pub active: u32,
    /// Features fixed by the device.
    pub never_changed: u32,
}

const _: () = assert!(std::mem::size_of::<FeatureBlock>() == 16);

#[derive(Debug, PartialEq, Eq)]
/// Offload state could not be admitted safely.
pub enum OffloadError {
    /// The feature table is malformed or incomplete.
    Unreadable(&'static str),
    /// Names of active features outside the allowlist.
    Enabled(Vec<String>),
}

impl fmt::Display for OffloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(reason) => write!(f, "ethtool offload state unreadable: {reason}"),
            Self::Enabled(names) => write!(
                f,
                "interface offload must be disabled before the bridge forwards frames: {}",
                names.join(", ")
            ),
        }
    }
}

impl std::error::Error for OffloadError {}

const REQUIRED: &[&str] = &[
    "rx-gro",
    "rx-lro",
    "tx-generic-segmentation",
    "tx-tcp-segmentation",
    "rx-checksum",
    "tx-checksum-ipv4",
    "tx-checksum-ip-generic",
    "rx-vlan-hw-parse",
    "tx-vlan-hw-insert",
];

/// Features that may stay active, with the reason each one leaves the
/// Ethernet image alone. Everything else that is active refuses the port.
pub const ALLOWED: &[(&str, &str)] = &[
    (
        "tx-scatter-gather",
        "the device may transmit from paged buffers; the bytes sent are the same",
    ),
    (
        "tx-scatter-gather-fraglist",
        "the device accepts skb fragment lists on transmit; a packet-socket send is one skb and the bytes are the same",
    ),
    ("highdma", "DMA addressing capability only"),
    ("tx-lockless", "driver transmit locking only"),
    ("netns-local", "the device cannot leave its network namespace"),
    (
        "vlan-challenged",
        "the device cannot carry VLAN frames; it never adds or strips a tag",
    ),
    ("loopback", "marks the loopback device; no frame rewrite"),
    (
        "tx-gso-robust",
        "qualifies GSO skbs from untrusted sources; every feature that could build one is refused and a packet-socket send never is one",
    ),
    (
        "rx-vlan-filter",
        "drops frames for unconfigured VLAN IDs; it never rewrites, and tagged frames are refused by the decoder",
    ),
    (
        "rx-vlan-stag-filter",
        "drops frames for unconfigured S-VLAN IDs; it never rewrites",
    ),
    (
        "rx-hashing",
        "stores a flow hash in skb metadata; frame bytes are unchanged",
    ),
    (
        "tx-nocache-copy",
        "how socket payload is copied into an skb; frame bytes are unchanged",
    ),
    (
        "tls-hw-tx-offload",
        "encrypts only records of kernel TLS sockets; bridged frames carry no TLS offload context and outgoing frames are not captured",
    ),
    (
        "hsr-fwd-offload",
        "acts only while the port is an HSR slave; a port with a master is refused and the runtime guard stops on a new master",
    ),
];

fn allowed(name: &str) -> bool {
    ALLOWED.iter().any(|(allowed, _)| *allowed == name)
}

/// Decode native-endian Linux ethtool feature blocks.
pub fn feature_blocks(bytes: &[u8]) -> Result<Vec<FeatureBlock>, OffloadError> {
    if !bytes.len().is_multiple_of(16) {
        return Err(OffloadError::Unreadable("feature block length"));
    }
    if bytes.len() / 16 > MAX_FEATURES.div_ceil(32) {
        return Err(OffloadError::Unreadable("feature block count"));
    }
    Ok(bytes
        .chunks_exact(16)
        .map(|chunk| FeatureBlock {
            available: u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
            requested: u32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            active: u32::from_ne_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
            never_changed: u32::from_ne_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]),
        })
        .collect())
}

fn feature_name(slot: &[u8]) -> Result<String, OffloadError> {
    let end = slot
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(OffloadError::Unreadable(
            "feature name is not NUL-terminated",
        ))?;
    if slot[end + 1..].iter().any(|byte| *byte != 0) {
        return Err(OffloadError::Unreadable("feature name padding"));
    }
    let bytes = &slot[..end];
    if bytes.is_empty() {
        return Ok(String::new());
    }
    std::str::from_utf8(bytes)
        .map(|name| name.to_string())
        .map_err(|_| OffloadError::Unreadable("feature name is not UTF-8"))
}

/// Refuse a port whose feature table shows any active feature outside
/// [`ALLOWED`], fixed or not, or any active bit without a name. A table
/// that is not a complete `ETH_SS_FEATURES` response is refused as
/// unreadable.
pub fn assess(names: &[u8], blocks: &[FeatureBlock]) -> Result<(), OffloadError> {
    if !names.len().is_multiple_of(ETH_GSTRING_LEN) {
        return Err(OffloadError::Unreadable("feature name table is truncated"));
    }
    let count = names.len() / ETH_GSTRING_LEN;
    if count == 0 {
        return Err(OffloadError::Unreadable("no features"));
    }
    if count > MAX_FEATURES {
        return Err(OffloadError::Unreadable("too many features"));
    }
    if blocks.len() != count.div_ceil(32) {
        return Err(OffloadError::Unreadable("feature block count"));
    }
    // The last block may hold bits past the last name. Such a bit has no
    // name to classify, so an active one refuses the port like an unnamed
    // slot does. With exactly 32 x n names there is no such bit.
    let used = count % 32;
    if used != 0 && blocks[blocks.len() - 1].active & (u32::MAX << used) != 0 {
        return Err(OffloadError::Unreadable(
            "active feature bit beyond the name table",
        ));
    }
    let mut parsed = Vec::with_capacity(count);
    for (index, slot) in names.chunks_exact(ETH_GSTRING_LEN).enumerate() {
        let bit = 1u32 << ((index % 32) as u32);
        let active = (blocks[index / 32].active & bit) != 0;
        parsed.push((feature_name(slot)?, active));
    }
    let mut seen = BTreeSet::new();
    let mut enabled = Vec::new();
    for (name, active) in &parsed {
        if name.is_empty() {
            if *active {
                return Err(OffloadError::Unreadable("unnamed feature is active"));
            }
            continue;
        }
        if !seen.insert(name.clone()) {
            return Err(OffloadError::Unreadable("duplicate feature name"));
        }
        if *active && !allowed(name) {
            enabled.push(name.clone());
        }
    }
    for name in REQUIRED {
        if !seen.contains(*name) {
            return Err(OffloadError::Unreadable("required feature name absent"));
        }
    }
    if enabled.is_empty() {
        Ok(())
    } else {
        enabled.sort();
        Err(OffloadError::Enabled(enabled))
    }
}

#[cfg(test)]
#[path = "offload_tests.rs"]
mod tests;
