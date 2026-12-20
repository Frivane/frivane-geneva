fn emit<R: Rng + ?Sized>(
    action: &Action,
    mut image: Image,
    rng: &mut R,
    out: &mut Vec<Vec<u8>>,
    bytes: &mut usize,
    depth: usize,
) -> Result<(), WireError> {
    if depth >= crate::syntax::action::MAX_DEPTH {
        return Err(WireError::Budget);
    }
    match action {
        Action::Pass => {
            let frame = image.render()?;
            *bytes = bytes.checked_add(frame.len()).ok_or(WireError::Budget)?;
            if out.len() >= MAX_OUTPUTS || *bytes > MAX_BATCH_BYTES {
                return Err(WireError::Budget);
            }
            out.push(frame);
        }
        Action::Drop => {}
        Action::TlsRecordSplit { .. } => return Err(WireError::Unrepresentable),
        Action::Duplicate { left, right } => {
            emit(left, image.clone(), rng, out, bytes, depth + 1)?;
            emit(right, image, rng, out, bytes, depth + 1)?;
        }
        Action::Tamper { field, mode, next } => {
            if let Some(spec) = image
                .plan
                .as_ref()
                .map(PlanCursor::next_tamper)
                .transpose()?
                .flatten()
            {
                match &spec {
                    super::program::LiveTamper::TcpOption(spec) => {
                        if let Some(tcp) = image.tcp.as_mut() {
                            if image.fragmented {
                                return Err(WireError::Unrepresentable);
                            }
                            super::options::apply(tcp, spec, &mut image.tcp_options, rng)?;
                            let data_offset = (tcp.len() / 4) as u8;
                            image
                                .packet
                                .tcp
                                .as_mut()
                                .ok_or(WireError::Unrepresentable)?
                                .data_offset = data_offset;
                            image.overrides.remove(&Field::DataOffset);
                            image.overrides.remove(&Field::IpLength);
                            image.overrides.remove(&Field::TcpChecksum);
                            image.overrides.remove(&Field::IpChecksum);
                            image.ip_override = false;
                            image.tcp_override = false;
                            image.ip_dirty = true;
                            image.tcp_dirty = true;
                        }
                    }
                    super::program::LiveTamper::Dns(spec) => {
                        if let Some((dns_bytes, prefix)) = image.dns_data()? {
                            if matches!(spec.mode, super::dns::Mode::Compress)
                                && (image.packet.tcp.is_some() || u16_at(dns_bytes, 4) == 0)
                            {
                                emit(next, image, rng, out, bytes, depth + 1)?;
                                return Ok(());
                            }
                            let changed = super::dns::apply(
                                dns_bytes,
                                spec,
                                image.packet.tcp.is_some(),
                                rng,
                            )?;
                            image.packet.payload.truncate(prefix);
                            image.packet.payload.extend_from_slice(&changed);
                            if image.packet.tcp.is_some() {
                                let len = changed.len();
                                if len > 65535 {
                                    return Err(WireError::Budget);
                                }
                                put16(&mut image.packet.payload, 0, len as u16);
                            }
                            image.ip_override = false;
                            image.tcp_override = false;
                            image.ip_dirty = true;
                            image.tcp_dirty = true;
                            for field in [
                                Field::IpLength,
                                Field::IpChecksum,
                                Field::TcpChecksum,
                                Field::UdpLength,
                                Field::UdpChecksum,
                            ] {
                                image.overrides.remove(&field);
                            }
                        }
                    }
                }
                emit(next, image, rng, out, bytes, depth + 1)?;
                return Ok(());
            }
            let before = image.packet.clone();
            let applicable = image.packet.get(*field).is_some();
            if image.plan.is_some() && applicable {
                image.ip_override = false;
                image.tcp_override = false;
                image.ip_dirty = true;
                image.tcp_dirty = true;
                image.overrides.remove(&Field::IpChecksum);
                image.overrides.remove(&Field::TcpChecksum);
            }
            let mode =
                if image.plan.is_some() && *mode == crate::syntax::action::TamperMode::Corrupt {
                    match field {
                        Field::IpFlags => crate::syntax::action::TamperMode::Replace(u32::from(
                            rng.gen::<u16>() & 0xe000,
                        )),
                        Field::TcpFlags => crate::syntax::action::TamperMode::Replace(u32::from(
                            rng.gen::<u16>() & 511,
                        )),
                        Field::DataOffset => crate::syntax::action::TamperMode::Replace(u32::from(
                            rng.gen::<u8>() & 15,
                        )),
                        _ => mode.clone(),
                    }
                } else {
                    mode.clone()
                };
            let present = tamper::apply(&mut image.packet, *field, &mode, rng);
            image.ip_dirty |= image.packet != before;
            image.tcp_dirty |=
                image.packet.tcp != before.tcp || image.packet.wire_fields != before.wire_fields;
            if present {
                image.overrides.insert(*field);
            }
            if present && *field == Field::IpFragment {
                image.offset = image.packet.wire_fields[field] as usize * 8;
            }
            if present && *field == Field::IpChecksum {
                image.ip_override = true;
            }
            if present && *field == Field::TcpChecksum {
                image.tcp_override = true;
            }
            emit(next, image, rng, out, bytes, depth + 1)?;
        }
        Action::TamperPayload { mode, next } => {
            let proto = image
                .plan
                .as_ref()
                .map(PlanCursor::next_payload)
                .transpose()?
                .unwrap_or(Proto::Tcp);
            if !image.has_layer(proto) {
                if image.plan.is_none() {
                    return Err(WireError::Unrepresentable);
                }
                emit(next, image, rng, out, bytes, depth + 1)?;
                return Ok(());
            }
            let header = if image.packet.wire_fields.contains_key(&Field::UdpSource) {
                8
            } else {
                0
            };
            let before = image.packet.payload.clone();
            let mut packet = image.packet.clone();
            packet.payload = image
                .load(proto)
                .ok_or(WireError::Unrepresentable)?
                .to_vec();
            let selected =
                if image.plan.is_some() && *mode == crate::actions::payload::PayloadMode::Corrupt {
                    let value = match rng.gen_range(0..4) {
                        0 => Vec::new(),
                        1 => super::values::unquote("__DNS_REQUEST__")
                            .map_err(|_| WireError::Unrepresentable)?,
                        2 => super::values::unquote("__HTTP_REQUEST__")
                            .map_err(|_| WireError::Unrepresentable)?,
                        _ => {
                            const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
                            (0..10)
                                .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())])
                                .collect()
                        }
                    };
                    crate::actions::payload::PayloadMode::Replace(value)
                } else {
                    mode.clone()
                };
            payload::apply(&mut packet, &selected, rng);
            if proto == Proto::Ip && image.plan.is_some() {
                // Layer.set_load replaces IP.payload with Raw, including any old
                // TCP/UDP layer. Subsequent actions cannot access that old layer.
                image.tcp = None;
                image.tcp_options = None;
                image.packet.tcp = None;
                image
                    .packet
                    .wire_fields
                    .retain(|field, _| field.proto() == Proto::Ip);
                image.packet.payload = packet.payload;
            } else {
                image.packet.payload.truncate(header);
                image.packet.payload.extend_from_slice(&packet.payload);
            }
            if image.plan.is_some() {
                image.ip_override = false;
                image.tcp_override = false;
                image.overrides.remove(&Field::IpLength);
                image.overrides.remove(&Field::IpChecksum);
                image.overrides.remove(&Field::TcpChecksum);
                image.ip_dirty = true;
                image.tcp_dirty = true;
            } else {
                image.ip_dirty |= image.packet.payload != before;
                image.tcp_dirty |= image.packet.payload != before;
            }
            emit(next, image, rng, out, bytes, depth + 1)?;
        }
        Action::Fragment {
            proto,
            offset,
            order,
            left,
            right,
        } => {
            let spec = image.plan.as_ref().map(PlanCursor::next).transpose()?;
            let mut split = usize::from(*offset).min(image.packet.payload.len());
            if let Some(spec) = &spec {
                if *proto == Proto::Tcp {
                    let len = image.packet.payload.len();
                    split = if spec.size == -1 || spec.size as usize >= len {
                        len / 2
                    } else {
                        spec.size as usize
                    };
                }
            }
            let mut a = image.clone();
            let mut b = image.clone();
            a.ip_dirty = true;
            b.ip_dirty = true;
            match proto {
                Proto::Udp => {
                    return Err(WireError::Unrepresentable);
                }
                Proto::Tcp => {
                    if image.packet.tcp.is_none() || image.packet.payload.is_empty() {
                        if spec.is_none() {
                            return Err(WireError::Unrepresentable);
                        }
                        a.ip_dirty = image.ip_dirty;
                        b.ip_dirty = image.ip_dirty;
                        emit(left, a, rng, out, bytes, depth + 1)?;
                        emit(right, b, rng, out, bytes, depth + 1)?;
                        return Ok(());
                    }
                    if image.fragmented {
                        return Err(WireError::Unrepresentable);
                    }
                    if spec.is_some() {
                        for part in [&mut a, &mut b] {
                            part.ip_override = false;
                            part.tcp_override = false;
                            part.overrides.remove(&Field::IpLength);
                            part.overrides.remove(&Field::TcpChecksum);
                            part.overrides.remove(&Field::IpChecksum);
                            part.packet.tcp.as_mut().unwrap().data_offset =
                                (part.tcp.as_ref().unwrap().len() / 4) as u8;
                        }
                    }
                    a.tcp_dirty = true;
                    b.tcp_dirty = true;
                    a.packet.payload.truncate(
                        split
                            + spec.as_ref().map_or(0, |s| {
                                usize::from(s.overlap).min(image.packet.payload.len() - split)
                            }),
                    );
                    b.packet.payload = image.packet.payload[split..].to_vec();
                    let t = b.packet.tcp.as_mut().unwrap();
                    t.seq = t.seq.wrapping_add(split as u32);
                }
                Proto::Ip => {
                    if spec.is_some() && image.load(Proto::Ip).is_some_and(|data| data.is_empty()) {
                        a.ip_dirty = image.ip_dirty;
                        b.ip_dirty = image.ip_dirty;
                        emit(left, a, rng, out, bytes, depth + 1)?;
                        emit(right, b, rng, out, bytes, depth + 1)?;
                        return Ok(());
                    }
                    // Freeze the transport checksum over the complete pre-fragment datagram.
                    let body = image.transport()?;
                    let prefix = image.tcp.as_ref().map_or(0, Vec::len);
                    let cut = if let Some(spec) = &spec {
                        if body.is_empty() {
                            a.ip_dirty = image.ip_dirty;
                            b.ip_dirty = image.ip_dirty;
                            emit(left, a, rng, out, bytes, depth + 1)?;
                            emit(right, b, rng, out, bytes, depth + 1)?;
                            return Ok(());
                        }
                        let requested = spec.size as i64 * 8;
                        let cut = if spec.size == -1
                            || requested > body.len() as i64
                            || body.len() <= 8
                        {
                            (body.len() / 2 / 8) * 8
                        } else {
                            requested as usize
                        };
                        if cut == 0 || cut >= body.len() {
                            a.ip_dirty = image.ip_dirty;
                            b.ip_dirty = image.ip_dirty;
                            emit(left, a, rng, out, bytes, depth + 1)?;
                            emit(right, b, rng, out, bytes, depth + 1)?;
                            return Ok(());
                        }
                        cut
                    } else {
                        prefix + split
                    };
                    if !cut.is_multiple_of(8) || image.offset + cut > 65528 {
                        return Err(WireError::Unrepresentable);
                    }
                    if let Some(t) = a.packet.tcp.as_mut() {
                        t.checksum = u16_at(&body, 16);
                    }
                    if spec.is_some() {
                        a.ip_override = false;
                        b.ip_override = false;
                        a.overrides.remove(&Field::IpLength);
                        b.overrides.remove(&Field::IpLength);
                    }
                    if cut < prefix {
                        a.tcp = None;
                        a.packet.tcp = None;
                        a.packet
                            .wire_fields
                            .retain(|field, _| field.proto() == Proto::Ip);
                        a.packet.payload = body[..cut].to_vec();
                    } else {
                        a.packet.payload.truncate(cut - prefix);
                    }
                    a.packet.ip.flags |= IP_FLAG_MORE_FRAGMENTS;
                    a.fragmented = true;
                    a.tcp_override = true;
                    if a.packet.wire_fields.contains_key(&Field::UdpChecksum) {
                        a.packet
                            .wire_fields
                            .insert(Field::UdpChecksum, u32::from(u16_at(&body, 6)));
                    }
                    b.tcp = None;
                    b.packet.tcp = None;
                    b.packet
                        .wire_fields
                        .retain(|field, _| field.proto() == Proto::Ip);
                    b.packet.payload = body[cut..].to_vec();
                    b.offset = image.offset + cut;
                    b.packet.ip.frag_offset = b.offset as u16;
                    b.packet
                        .wire_fields
                        .insert(Field::IpFragment, (b.offset / 8) as u32);
                    b.fragmented = true;
                    if spec.is_some() && body.len() > cut.saturating_mul(2) {
                        // Upstream coalesces third-and-later Scapy fragments into
                        // the second packet and explicitly writes its flags to DF.
                        b.packet.ip.flags = 0x4000;
                    }
                }
            }
            if *order == FragmentOrder::Reversed {
                std::mem::swap(&mut a, &mut b);
            }
            emit(left, a, rng, out, bytes, depth + 1)?;
            emit(right, b, rng, out, bytes, depth + 1)?;
        }
    }
    Ok(())
}
