//! Existing Aegis AST semantics on real frames, without implicit repair of
//! explicit checksum/data-offset tampering or silently truncated expansion.
use crate::{
    actions::{payload, tamper},
    packet::{
        field::{Field, Proto},
        model::{Direction, IpHeader, Packet, TcpHeader, IP_FLAG_MORE_FRAGMENTS},
    },
    syntax::{
        action::{Action, FragmentOrder},
        strategy::Strategy,
    },
};
use rand::Rng;

/// Largest accepted Ethernet frame in bytes.
pub const MAX_FRAME: usize = 65549;
/// Maximum output frames in one atomic batch.
pub const MAX_OUTPUTS: usize = 64;
/// Maximum aggregate output bytes in one batch.
pub const MAX_BATCH_BYTES: usize = 262144;
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
/// Failure to decode or atomically transform a wire image.
pub enum WireError {
    #[error("unsupported or malformed Ethernet/IPv4 frame")]
    /// Unsupported or malformed input frame.
    Frame,
    #[error("action cannot be represented exactly on this wire packet")]
    /// An action cannot be represented exactly for this frame.
    Unrepresentable,
    #[error("atomic frame expansion budget exceeded")]
    /// The complete output would exceed a resource budget.
    Budget,
}

#[derive(Clone)]
struct Image {
    ethernet: Vec<u8>,
    ip: Vec<u8>,
    tcp: Option<Vec<u8>>,
    tcp_options: Option<super::options::Rows>,
    packet: Packet,
    offset: usize,
    ip_override: bool,
    tcp_override: bool,
    fragmented: bool,
    ip_dirty: bool,
    tcp_dirty: bool,
    overrides: std::collections::BTreeSet<Field>,
    plan: Option<PlanCursor>,
}

#[derive(Clone)]
struct PlanCursor {
    specs: std::rc::Rc<Vec<super::program::FragmentSpec>>,
    cursor: std::rc::Rc<std::cell::Cell<usize>>,
    payloads: std::rc::Rc<Vec<Proto>>,
    payload_cursor: std::rc::Rc<std::cell::Cell<usize>>,
    tampers: std::rc::Rc<Vec<Option<super::program::LiveTamper>>>,
    tamper_cursor: std::rc::Rc<std::cell::Cell<usize>>,
}
impl PlanCursor {
    fn new(plan: super::program::RulePlan) -> Self {
        Self {
            specs: std::rc::Rc::new(plan.fragments),
            tampers: std::rc::Rc::new(plan.tampers),
            tamper_cursor: std::rc::Rc::new(std::cell::Cell::new(0)),
            payloads: std::rc::Rc::new(plan.payloads),
            payload_cursor: std::rc::Rc::new(std::cell::Cell::new(0)),
            cursor: std::rc::Rc::new(std::cell::Cell::new(0)),
        }
    }
    fn next(&self) -> Result<super::program::FragmentSpec, WireError> {
        let index = self.cursor.get();
        let spec = self
            .specs
            .get(index)
            .ok_or(WireError::Unrepresentable)?
            .clone();
        self.cursor.set(index + 1);
        Ok(spec)
    }
    fn next_payload(&self) -> Result<Proto, WireError> {
        let index = self.payload_cursor.get();
        let proto = *self.payloads.get(index).ok_or(WireError::Unrepresentable)?;
        self.payload_cursor.set(index + 1);
        Ok(proto)
    }
    fn next_tamper(&self) -> Result<Option<super::program::LiveTamper>, WireError> {
        let index = self.tamper_cursor.get();
        let spec = self
            .tampers
            .get(index)
            .ok_or(WireError::Unrepresentable)?
            .clone();
        self.tamper_cursor.set(index + 1);
        Ok(spec)
    }
    fn complete(&self) -> bool {
        self.cursor.get() == self.specs.len()
            && self.payload_cursor.get() == self.payloads.len()
            && self.tamper_cursor.get() == self.tampers.len()
    }
}

fn u16_at(b: &[u8], n: usize) -> u16 {
    u16::from_be_bytes([b[n], b[n + 1]])
}
fn u32_at(b: &[u8], n: usize) -> u32 {
    u32::from_be_bytes(b[n..n + 4].try_into().unwrap())
}
fn put16(b: &mut [u8], n: usize, v: u16) {
    b[n..n + 2].copy_from_slice(&v.to_be_bytes());
}
fn put32(b: &mut [u8], n: usize, v: u32) {
    b[n..n + 4].copy_from_slice(&v.to_be_bytes());
}
fn checksum(b: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in b.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
impl Image {
    fn decode(b: &[u8], direction: Direction) -> Result<Self, WireError> {
        if b.len() < 34 || b.len() > MAX_FRAME || u16_at(b, 12) != 0x0800 || b[14] >> 4 != 4 {
            return Err(WireError::Frame);
        }
        let ihl = usize::from(b[14] & 15) * 4;
        let total = usize::from(u16_at(b, 16));
        if ihl < 20 || total < ihl || b.len() < 14 + total {
            return Err(WireError::Frame);
        }
        let bits = u16_at(b, 20);
        let offset = usize::from(bits & 0x1fff) * 8;
        let fragmented = offset != 0 || bits & IP_FLAG_MORE_FRAGMENTS != 0;
        let body = &b[14 + ihl..14 + total];
        let mut tcp = None;
        let mut model_tcp = None;
        let mut data = body.to_vec();
        if b[23] == 6 && offset == 0 {
            if body.len() >= 20 {
                let thl = usize::from(body[12] >> 4) * 4;
                if thl < 20 || thl > body.len() {
                    if !fragmented {
                        return Err(WireError::Frame);
                    }
                } else {
                    tcp = Some(body[..thl].to_vec());
                    model_tcp = Some(TcpHeader {
                        flags: u16::from(body[13]) | (u16::from(body[12] & 1) << 8),
                        seq: u32_at(body, 4),
                        ack: u32_at(body, 8),
                        window: u16_at(body, 14),
                        checksum: u16_at(body, 16),
                        data_offset: body[12] >> 4,
                    });
                    data = body[thl..].to_vec();
                }
            } else if !fragmented {
                return Err(WireError::Frame);
            }
        }
        if b[23] == 17 && offset == 0 && body.len() < 8 && !fragmented {
            return Err(WireError::Frame);
        }
        let mut wire_fields = std::collections::BTreeMap::new();
        for (field, value) in [
            (Field::IpVersion, u32::from(b[14] >> 4)),
            (Field::IpIhl, u32::from(b[14] & 15)),
            (Field::IpTos, u32::from(b[15])),
            (Field::IpLength, total as u32),
            (Field::IpFragment, (offset / 8) as u32),
            (Field::IpProtocol, u32::from(b[23])),
            (Field::IpSource, u32_at(b, 26)),
            (Field::IpDestination, u32_at(b, 30)),
        ] {
            wire_fields.insert(field, value);
        }
        if tcp.is_some() {
            for (field, value) in [
                (Field::TcpSource, u32::from(u16_at(body, 0))),
                (Field::TcpDestination, u32::from(u16_at(body, 2))),
                (Field::TcpReserved, u32::from((body[12] >> 1) & 7)),
                (Field::TcpUrgent, u32::from(u16_at(body, 18))),
            ] {
                wire_fields.insert(field, value);
            }
        }
        if b[23] == 17 && offset == 0 && body.len() >= 8 {
            for (field, value) in [
                (Field::UdpSource, u32::from(u16_at(body, 0))),
                (Field::UdpDestination, u32::from(u16_at(body, 2))),
                (Field::UdpLength, u32::from(u16_at(body, 4))),
                (Field::UdpChecksum, u32::from(u16_at(body, 6))),
            ] {
                wire_fields.insert(field, value);
            }
        }
        Ok(Self {
            ethernet: b[..14].to_vec(),
            ip: b[14..14 + ihl].to_vec(),
            tcp,
            tcp_options: None,
            packet: Packet {
                wire_fields,
                ip: IpHeader {
                    ttl: b[22],
                    flags: bits & 0xe000,
                    id: u16_at(b, 18),
                    checksum: u16_at(b, 24),
                    frag_offset: offset as u16,
                },
                tcp: model_tcp,
                payload: data,
                direction,
            },
            offset,
            ip_override: false,
            tcp_override: false,
            fragmented,
            ip_dirty: false,
            tcp_dirty: false,
            overrides: Default::default(),
            plan: None,
        })
    }
    fn dns_data(&self) -> Result<Option<(&[u8], usize)>, WireError> {
        let tcp = self.packet.tcp.is_some();
        let fields = &self.packet.wire_fields;
        let ports = if tcp {
            (
                fields.get(&Field::TcpSource),
                fields.get(&Field::TcpDestination),
            )
        } else {
            (
                fields.get(&Field::UdpSource),
                fields.get(&Field::UdpDestination),
            )
        };
        if ![ports.0, ports.1].into_iter().flatten().any(|p| *p == 53) {
            return Ok(None);
        }
        if self.fragmented {
            return Err(WireError::Unrepresentable);
        }
        let prefix = if tcp { 2 } else { 8 };
        let dns = self.packet.payload.get(prefix..).ok_or(WireError::Frame)?;
        if dns.len() < 12 {
            return Err(WireError::Frame);
        }
        if tcp && usize::from(u16_at(&self.packet.payload, 0)) != dns.len() {
            return Err(WireError::Unrepresentable);
        }
        Ok(Some((dns, prefix)))
    }
    fn dns_trigger_data(&self) -> Result<Option<(&[u8], usize)>, WireError> {
        if self.packet.tcp.is_some() && !self.fragmented {
            // A TCP segment need not contain one complete DNS message, even on
            // port 53. Lifecycle packets, split/coalesced messages, and other
            // bytes are nonmatches; this packet runner does not reassemble TCP.
            // Keep strict extraction for actions and fragmented inputs.
            let payload = &self.packet.payload;
            let Some(prefix) = payload.get(..2) else {
                return Ok(None);
            };
            let declared = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
            if declared < 12 || declared != payload.len() - 2 {
                return Ok(None);
            }
        }
        self.dns_data()
    }
    fn has_layer(&self, proto: Proto) -> bool {
        match proto {
            Proto::Ip => true,
            Proto::Tcp => self.packet.tcp.is_some(),
            Proto::Udp => self.packet.wire_fields.contains_key(&Field::UdpSource),
        }
    }
    fn load(&self, proto: Proto) -> Option<&[u8]> {
        if !self.has_layer(proto) {
            return None;
        }
        if self.packet.wire_fields.contains_key(&Field::UdpSource) {
            self.packet.payload.get(8..)
        } else {
            Some(&self.packet.payload)
        }
    }
    fn matches_text(&self, spec: &super::program::TextTrigger) -> Result<bool, WireError> {
        use super::program::TextTrigger;
        Ok(match spec {
            TextTrigger::Dns {
                field,
                value,
                wildcard,
            } => {
                if let Some((dns, _)) = self.dns_trigger_data()? {
                    let actual = super::dns::get(dns, *field)?;
                    actual.is_some_and(|actual| {
                        if *wildcard {
                            actual.contains(value)
                        } else {
                            actual == *value
                        }
                    })
                } else {
                    false
                }
            }
            TextTrigger::Option {
                name,
                value,
                wildcard,
            } => {
                if let Some(tcp) = &self.tcp {
                    let actual = super::options::get(tcp, *name)?;
                    if *wildcard {
                        actual.contains(value)
                    } else {
                        actual == *value
                    }
                } else {
                    false
                }
            }
            TextTrigger::Flags {
                proto,
                value,
                wildcard,
            } => {
                let bits = match proto {
                    Proto::Ip => Some(self.packet.ip.flags),
                    Proto::Tcp => self.packet.tcp.as_ref().map(|t| t.flags),
                    Proto::Udp => None,
                };
                bits.is_some_and(|bits| {
                    let actual = super::values::flags_text(*proto, bits);
                    if *wildcard {
                        actual.contains(value)
                    } else {
                        actual == *value
                    }
                })
            }
            TextTrigger::Address { field, value } => self
                .packet
                .get(*field)
                .is_some_and(|v| std::net::Ipv4Addr::from(v).to_string().contains(value)),
            TextTrigger::Load {
                proto,
                value,
                wildcard,
            } => self.load(*proto).is_some_and(|bytes| {
                let actual = super::values::quote_utf8_ignore(bytes);
                if *wildcard {
                    actual.contains(value)
                } else {
                    actual == *value
                }
            }),
        })
    }
    fn transport(&self) -> Result<Vec<u8>, WireError> {
        let mut body = self.tcp.clone().unwrap_or_default();
        if let Some(t) = &self.packet.tcp {
            if t.flags & !0x01ff != 0 || t.data_offset > 15 {
                return Err(WireError::Unrepresentable);
            }
            put32(&mut body, 4, t.seq);
            put32(&mut body, 8, t.ack);
            body[12] = (t.data_offset << 4) | (body[12] & 0x0e) | ((t.flags >> 8) as u8 & 1);
            body[13] = t.flags as u8;
            put16(&mut body, 14, t.window);
            put16(&mut body, 16, t.checksum);
        }
        body.extend_from_slice(&self.packet.payload);
        let w = &self.packet.wire_fields;
        if self.packet.tcp.is_some() {
            put16(&mut body, 0, w[&Field::TcpSource] as u16);
            put16(&mut body, 2, w[&Field::TcpDestination] as u16);
            body[12] = (body[12] & !0x0e) | ((w[&Field::TcpReserved] as u8) << 1);
            put16(&mut body, 18, w[&Field::TcpUrgent] as u16);
        }
        if w.contains_key(&Field::UdpSource) {
            if body.len() < 8 {
                return Err(WireError::Unrepresentable);
            }
            put16(&mut body, 0, w[&Field::UdpSource] as u16);
            put16(&mut body, 2, w[&Field::UdpDestination] as u16);
            let len = if self.overrides.contains(&Field::UdpLength) || self.fragmented {
                w[&Field::UdpLength] as u16
            } else {
                body.len() as u16
            };
            put16(&mut body, 4, len);
            put16(&mut body, 6, w[&Field::UdpChecksum] as u16);
        }
        if self.packet.tcp.is_some() && !self.tcp_override && !self.fragmented && self.tcp_dirty {
            put16(&mut body, 16, 0);
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&w[&Field::IpSource].to_be_bytes());
            pseudo.extend_from_slice(&w[&Field::IpDestination].to_be_bytes());
            pseudo.extend_from_slice(&[0, w[&Field::IpProtocol] as u8]);
            if body.len() > 65535 {
                return Err(WireError::Unrepresentable);
            }
            pseudo.extend_from_slice(&(body.len() as u16).to_be_bytes());
            pseudo.extend_from_slice(&body);
            let sum = checksum(&pseudo);
            put16(&mut body, 16, sum);
        }
        if w.contains_key(&Field::UdpSource)
            && self.tcp_dirty
            && !self.fragmented
            && !self.overrides.contains(&Field::UdpChecksum)
        {
            if body.len() > 65535 {
                return Err(WireError::Unrepresentable);
            }
            put16(&mut body, 6, 0);
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&w[&Field::IpSource].to_be_bytes());
            pseudo.extend_from_slice(&w[&Field::IpDestination].to_be_bytes());
            pseudo.extend_from_slice(&[0, w[&Field::IpProtocol] as u8]);
            pseudo.extend_from_slice(&(body.len() as u16).to_be_bytes());
            pseudo.extend_from_slice(&body);
            let sum = checksum(&pseudo);
            put16(&mut body, 6, if sum == 0 { 65535 } else { sum });
        }
        Ok(body)
    }
    fn render(&self) -> Result<Vec<u8>, WireError> {
        if !self.offset.is_multiple_of(8)
            || self.offset / 8 > 8191
            || self.packet.ip.flags & !0xe000 != 0
        {
            return Err(WireError::Unrepresentable);
        }
        let body = self.transport()?;
        let total = self.ip.len() + body.len();
        if total > 65535
            || self.packet.ip.flags & IP_FLAG_MORE_FRAGMENTS != 0 && body.len() % 8 != 0
        {
            return Err(WireError::Unrepresentable);
        }
        let mut ip = self.ip.clone();
        let w = &self.packet.wire_fields;
        ip[0] = ((w[&Field::IpVersion] as u8) << 4) | (w[&Field::IpIhl] as u8);
        ip[1] = w[&Field::IpTos] as u8;
        ip[9] = w[&Field::IpProtocol] as u8;
        put32(&mut ip, 12, w[&Field::IpSource]);
        put32(&mut ip, 16, w[&Field::IpDestination]);
        put16(
            &mut ip,
            2,
            if self.overrides.contains(&Field::IpLength) {
                w[&Field::IpLength] as u16
            } else {
                total as u16
            },
        );
        put16(&mut ip, 4, self.packet.ip.id);
        put16(&mut ip, 6, self.packet.ip.flags | (self.offset / 8) as u16);
        ip[8] = self.packet.ip.ttl;
        put16(
            &mut ip,
            10,
            if self.ip_override || !self.ip_dirty {
                self.packet.ip.checksum
            } else {
                0
            },
        );
        if !self.ip_override && self.ip_dirty {
            let sum = checksum(&ip);
            put16(&mut ip, 10, sum);
        }
        let mut frame = self.ethernet.clone();
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&body);
        Ok(frame)
    }
}
include!("wire_emit.rs");
/// Execute atomically: callers receive either the entire ordered batch or an
/// error and MUST send no frames. ARP alone is passed byte-for-byte; VLAN,
/// IPv6 and malformed/unknown link protocols fail closed.
pub fn execute<R: Rng + ?Sized>(
    strategy: &Strategy,
    frame: &[u8],
    direction: Direction,
    rng: &mut R,
) -> Result<Vec<Vec<u8>>, WireError> {
    if frame.len() >= 42 && frame.len() <= MAX_FRAME && u16_at(frame, 12) == 0x0806 {
        if u16_at(frame, 14) != 1
            || u16_at(frame, 16) != 0x0800
            || frame[18] != 6
            || frame[19] != 4
            || ![1, 2].contains(&u16_at(frame, 20))
        {
            return Err(WireError::Frame);
        }
        return Ok(vec![frame.to_vec()]);
    }
    let image = Image::decode(frame, direction)?;
    let Some(rule) = strategy.first_match(&image.packet) else {
        return Ok(vec![frame.to_vec()]);
    };
    // An explicit pass is also byte-preserving, including deliberately bad incoming checksums.
    if rule.action == Action::Pass {
        return Ok(vec![frame.to_vec()]);
    }
    let mut output = Vec::new();
    emit(&rule.action, image, rng, &mut output, &mut 0, 0)?;
    Ok(output)
}

/// Which side of an atomic refusal failed. Both sides emit nothing and leave
/// every rule counter unchanged; only the owner differs.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The admitted frame's own bytes: link, IPv4 or transport decoding, or a
    /// trigger field (DNS, TCP option) evaluated on them. Trigger fields are
    /// validated when the program is parsed, so only the frame can fail here.
    Input(WireError),
    /// The trusted program or one of its actions cannot be executed exactly
    /// on a decoded frame, or its output exceeds the batch budget.
    Program(WireError),
}

impl Refusal {
    pub(super) fn error(self) -> WireError {
        match self {
            Self::Input(error) | Self::Program(error) => error,
        }
    }
}

/// Atomic forest execution with the refusal owner kept. Input refusals occur
/// only before or while triggers are evaluated; every later failure is the
/// program's or its action's.
pub(super) fn execute_forest<R: Rng + ?Sized>(
    strategy: &Strategy,
    gas: &mut [Option<i32>],
    bombs: &[bool],
    fragments: &[super::program::RulePlan],
    frame: &[u8],
    direction: Direction,
    rng: &mut R,
) -> Result<Vec<Vec<u8>>, Refusal> {
    // The stateless entrypoint owns the exact ARP validation contract.
    if frame.len() >= 14 && u16_at(frame, 12) == 0x0806 {
        return execute(&Strategy::identity(), frame, direction, rng).map_err(Refusal::Input);
    }
    let image = Image::decode(frame, direction).map_err(Refusal::Input)?;
    let rules = strategy.rules_for(direction);
    if gas.len() != rules.len() || bombs.len() != rules.len() || fragments.len() != rules.len() {
        return Err(Refusal::Program(WireError::Unrepresentable));
    }
    let mut next = gas.to_vec();
    let mut output = Vec::new();
    let mut bytes = 0;
    let mut fired = false;
    for (((rule, counter), bomb), specs) in
        rules.iter().zip(next.iter_mut()).zip(bombs).zip(fragments)
    {
        let matches = match &specs.trigger {
            Some(spec) => image.matches_text(spec).map_err(Refusal::Input)?,
            None => rule.trigger.matches(&image.packet),
        };
        if !matches {
            continue;
        }
        let run = match counter {
            None => true,
            Some(n) if *n < 0 => {
                *n += 1;
                false
            }
            Some(0) => *bomb,
            Some(n) => {
                *n -= 1;
                true
            }
        };
        if !run {
            continue;
        }
        fired = true;
        if rule.action == Action::Pass {
            bytes += frame.len();
            if output.len() >= MAX_OUTPUTS || bytes > MAX_BATCH_BYTES {
                return Err(Refusal::Program(WireError::Budget));
            }
            output.push(frame.to_vec());
        } else {
            let mut original = image.clone();
            let plan = PlanCursor::new(specs.clone());
            original.plan = Some(plan.clone());
            emit(&rule.action, original, rng, &mut output, &mut bytes, 0)
                .map_err(Refusal::Program)?;
            if !plan.complete() {
                return Err(Refusal::Program(WireError::Unrepresentable));
            }
        }
    }
    if !fired {
        output.push(frame.to_vec());
    }
    gas.clone_from_slice(&next);
    Ok(output)
}

#[cfg(test)]
#[path = "wire_dns_trigger_tests.rs"]
mod dns_trigger_tests;

#[cfg(test)]
#[path = "wire_admitted_input_tests.rs"]
mod admitted_input_tests;

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
