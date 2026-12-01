use super::*;
use crate::live::program::Program;
use rand::{rngs::StdRng, SeedableRng};
fn rng() -> StdRng {
    StdRng::seed_from_u64(45)
}
// Synthetic frames use RFC 5737 documentation addresses and locally administered MACs.
fn frame() -> Vec<u8> {
    let mut b = vec![0u8; 14 + 24 + 24 + 16];
    b[..12].copy_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]);
    put16(&mut b, 12, 0x0800);
    b[14] = 0x46;
    let total = (b.len() - 14) as u16;
    put16(&mut b, 16, total);
    put16(&mut b, 18, 42);
    b[22] = 64;
    b[23] = 6;
    b[26..34].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
    b[34..38].copy_from_slice(&[1, 1, 0, 0]);
    let t = 38;
    put16(&mut b, t, 1234);
    put16(&mut b, t + 2, 443);
    put32(&mut b, t + 4, u32::MAX - 2);
    put32(&mut b, t + 8, 10);
    b[t + 12] = 0x60;
    b[t + 13] = 0x18;
    put16(&mut b, t + 14, 4096);
    b[t + 20..t + 24].copy_from_slice(&[1, 1, 0, 0]);
    b[t + 24..].copy_from_slice(b"abcdefghijklmnop");
    let mut pseudo = b[26..34].to_vec();
    pseudo.extend_from_slice(&[0, 6, 0, 40]);
    pseudo.extend_from_slice(&b[t..]);
    let tcp = checksum(&pseudo);
    put16(&mut b, t + 16, tcp);
    let ip = checksum(&b[14..38]);
    put16(&mut b, 24, ip);
    b
}
fn run(text: &str, b: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
    execute(
        &Strategy::parse(text).unwrap(),
        b,
        Direction::Outbound,
        &mut rng(),
    )
}
#[test]
fn duplicates_preserve_headers_options_and_bad_checksums() {
    let mut b = frame();
    put16(&mut b, 24, 12);
    put16(&mut b, 54, 34);
    assert_eq!(
        run("[IP:ttl:64]-duplicate(,)-|", &b).unwrap(),
        vec![b.clone(), b]
    );
}
#[test]
fn tcp_segments_are_real_ordered_frames_with_wrapped_sequence_and_valid_checksums() {
    let b = frame();
    let out = run("[TCP:flags:PA]-fragment{TCP:3:reversed}(,)-|", &b).unwrap();
    assert_eq!(&out[0][62..], b"defghijklmnop");
    assert_eq!(u32_at(&out[0], 42), 0);
    assert_eq!(&out[1][62..], b"abc");
    for f in out {
        assert_eq!(&f[26..34], &b[26..34]);
        assert_eq!(&f[58..62], &b[58..62]);
        assert_eq!(checksum(&f[14..38]), 0);
        let mut pseudo = f[26..34].to_vec();
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((f.len() - 38) as u16).to_be_bytes());
        pseudo.extend_from_slice(&f[38..]);
        assert_eq!(checksum(&pseudo), 0);
    }
}
#[test]
fn ip_fragments_cover_transport_bytes_and_absolute_offsets() {
    let b = frame();
    let out = run("[IP:ttl:64]-fragment{IP:8:in-order}(,)-|", &b).unwrap();
    assert_eq!(u16_at(&out[0], 20) & 0x2000, 0x2000);
    assert_eq!(u16_at(&out[1], 20) & 0x1fff, 4);
    let mut payload = out[0][38..].to_vec();
    payload.extend_from_slice(&out[1][38..]);
    assert_eq!(payload, b[38..]);
    assert_eq!(u16_at(&out[0], 18), u16_at(&out[1], 18));
}
#[test]
fn unaligned_ip_fragment_is_atomic_refusal() {
    assert_eq!(
        run(
            "[IP:ttl:64]-duplicate(,fragment{IP:3:in-order}(,))-|",
            &frame()
        ),
        Err(WireError::Unrepresentable)
    );
}
#[test]
fn inbound_branching_executes_both_children() {
    let p =
        Strategy::parse("\\/ [IP:ttl:64]-duplicate(tamper{IP:ttl:replace:4}(),drop)-|").unwrap();
    let out = execute(&p, &frame(), Direction::Inbound, &mut rng()).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0][22], 4);
}
#[test]
fn explicit_checksum_equal_to_original_is_not_repaired_after_payload_change() {
    let b = frame();
    let sum = u16_at(&b, 54);
    let out = run(
        &format!(
            "[IP:ttl:64]-tamper{{TCP:chksum:replace:{sum}}}(tamper{{TCP:load:truncate:1}}())-|"
        ),
        &b,
    )
    .unwrap();
    assert_eq!(u16_at(&out[0], 54), sum);
    assert_eq!(&out[0][62..], b"a");
}
#[test]
fn numeric_fields_and_add_rewrite_real_wire_bits() {
    let b = frame();
    let out = run(
        "[TCP:sport:1234]-tamper{TCP:sport:add:-234}(tamper{IP:tos:replace:16}())-|",
        &b,
    )
    .unwrap();
    assert_eq!(u16_at(&out[0], 38), 1000);
    assert_eq!(out[0][15], 16);
    assert_eq!(checksum(&out[0][14..38]), 0);
}
#[test]
fn udp_trigger_and_tamper_uses_real_datagram_fields() {
    let mut b = frame();
    b[23] = 17;
    b.truncate(38 + 8 + 8);
    let len = (b.len() - 14) as u16;
    put16(&mut b, 16, len);
    put16(&mut b, 38, 1234);
    put16(&mut b, 40, 53);
    put16(&mut b, 42, 16);
    put16(&mut b, 44, 0);
    b[46..].copy_from_slice(b"abcdefgh");
    let ip = checksum(&b[14..38]);
    put16(&mut b, 24, ip);
    let out = run("[UDP:dport:53]-tamper{UDP:sport:add:1}()-|", &b).unwrap();
    assert_eq!(u16_at(&out[0], 38), 1235);
    let mut pseudo = out[0][26..34].to_vec();
    pseudo.extend_from_slice(&[0, 17, 0, 16]);
    pseudo.extend_from_slice(&out[0][38..]);
    assert_eq!(checksum(&pseudo), 0);
}
#[test]
fn all_forest_matches_use_independent_original_copies() {
    let mut p = Program::parse(
        "[IP:ttl:64]-tamper{IP:ttl:replace:3}()-| [IP:ttl:64]-tamper{IP:ttl:replace:5}()-|",
    )
    .unwrap();
    let out = p
        .execute(&frame(), Direction::Outbound, &mut rng())
        .unwrap();
    assert_eq!(out.iter().map(|b| b[22]).collect::<Vec<_>>(), vec![3, 5]);
}
#[test]
fn gas_positive_zero_negative_and_direction_counters_are_stateful() {
    let b = frame();
    let mut p = Program::parse("[IP:ttl:64]-drop-| \\/ [IP:ttl:64:2]-drop-|").unwrap();
    assert!(p
        .execute(&b, Direction::Outbound, &mut rng())
        .unwrap()
        .is_empty());
    for _ in 0..2 {
        assert!(p
            .execute(&b, Direction::Inbound, &mut rng())
            .unwrap()
            .is_empty());
    }
    assert_eq!(
        p.execute(&b, Direction::Inbound, &mut rng()).unwrap(),
        vec![b.clone()]
    );
    let mut bomb = Program::parse("[IP:ttl:64:-2]-drop-|").unwrap();
    for _ in 0..2 {
        assert_eq!(
            bomb.execute(&b, Direction::Outbound, &mut rng()).unwrap(),
            vec![b.clone()]
        );
    }
    for _ in 0..3 {
        assert!(bomb
            .execute(&b, Direction::Outbound, &mut rng())
            .unwrap()
            .is_empty());
    }
    let mut zero = Program::parse("[IP:ttl:64:0]-drop-|").unwrap();
    assert_eq!(
        zero.execute(&b, Direction::Outbound, &mut rng()).unwrap(),
        vec![b]
    );
}
#[test]
fn forest_expansion_limit_returns_no_partial_batch() {
    let text = "[IP:ttl:64]-duplicate(,)-| ".repeat(33);
    let mut p = Program::parse(&text).unwrap();
    assert_eq!(
        p.execute(&frame(), Direction::Outbound, &mut rng()),
        Err(WireError::Budget)
    );
}
#[test]
fn extended_declared_length_is_an_intentional_wire_override() {
    let out = run("[IP:ttl:64]-tamper{IP:len:replace:1}()-|", &frame()).unwrap();
    assert_eq!(u16_at(&out[0], 16), 1);
    assert_eq!(out[0].len(), 78);
}
#[test]
fn header_only_ip_fragment_duplicates_before_checksum_repair() {
    let mut b = frame();
    b.truncate(62);
    put16(&mut b, 16, 48);
    let mut p = Program::parse("[TCP:flags:PA]-fragment{IP:1:True}(,)-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()).unwrap(),
        vec![b.clone(), b]
    );
}
#[test]
fn dns_compress_tcp_is_untouched_and_record_sections_remain_before_raw_queries() {
    let udp = dns_frame();
    let dns = &udp[46..];
    let mut tcp = frame();
    tcp.truncate(62);
    put16(&mut tcp, 40, 53);
    tcp.extend_from_slice(&(dns.len() as u16).to_be_bytes());
    tcp.extend_from_slice(dns);
    let len = tcp.len() - 14;
    put16(&mut tcp, 16, len as u16);
    let mut p = Program::parse("[DNS:id:4660]-tamper{DNS:qd:compress}()-|").unwrap();
    assert_eq!(
        p.execute(&tcp, Direction::Outbound, &mut rng()).unwrap(),
        vec![tcp]
    );
    let mut message = dns.to_vec();
    put16(&mut message, 6, 1);
    message.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    let spec = super::super::dns::Spec::parse("DNS", "qd", &["compress"]).unwrap();
    let out = super::super::dns::apply(&message, &spec, false, &mut rng()).unwrap();
    assert_eq!(u16_at(&out, 4), 2);
    assert_eq!(u16_at(&out, 6), 1);
    assert_eq!(&out[12..29], b"\x03www\x07example\x03com\x00");
    assert_eq!(&out[39..43], &[192, 0, 2, 1]);
    // Faithful original oddity: records precede appended raw queries, while
    // the forward pointer still uses the original 12-byte header base.
    assert_eq!(
        &out[43..],
        b"\x03www\xc0\x16\x00\x01\x00\x01\x07example\x03com\x00\x00\x01\x00\x01"
    );
}
#[test]
fn live_midpoint_overlap_and_boolean_order_use_upstream_tcp_semantics() {
    let b = frame();
    let mut p = Program::parse("[TCP:flags:PA]-fragment{TCP:-1:False:3}(,)-|").unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(&out[0][62..], b"ijklmnop");
    assert_eq!(&out[1][62..], b"abcdefghijk");
    assert_eq!(u32_at(&out[0], 42), 5);
    let mut over = Program::parse("[TCP:flags:PA]-fragment{TCP:60000:True}(,)-|").unwrap();
    let out = over.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(&out[0][62..], b"abcdefgh");
    assert_eq!(&out[1][62..], b"ijklmnop");
}
#[test]
fn live_ip_cut_counts_eight_byte_transport_units_including_partial_tcp_header() {
    let b = frame();
    let mut p = Program::parse("[IP:ttl:64]-fragment{IP:-1:True}(,)-|").unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(out[0].len(), 38 + 16);
    assert_eq!(u16_at(&out[1], 20) & 8191, 2);
    let mut full = out[0][38..].to_vec();
    full.extend_from_slice(&out[1][38..]);
    assert_eq!(full, b[38..]);
    let mut one = Program::parse("[IP:ttl:64]-fragment{IP:1:True}(,)-|").unwrap();
    let out = one.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(out[0].len(), 38 + 8);
    assert_eq!(u16_at(&out[1], 20) & 8191, 1);
}
#[test]
fn live_fragment_metadata_is_executed_in_nested_preorder_without_silent_alias() {
    let b = frame();
    let mut p = Program::parse(
        "[IP:ttl:64]-duplicate(fragment{TCP:3:True:2}(,),fragment{TCP:-1:False}(,))-| \\/",
    )
    .unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(
        out.iter().map(|f| f[62..].to_vec()).collect::<Vec<_>>(),
        vec![
            b"abcde".to_vec(),
            b"defghijklmnop".to_vec(),
            b"ijklmnop".to_vec(),
            b"abcdefgh".to_vec()
        ]
    );
    let mut ignored_overlap = Program::parse("[IP:ttl:64]-fragment{IP:1:True:2}(,)-|").unwrap();
    let overlap_out = ignored_overlap
        .execute(&b, Direction::Outbound, &mut rng())
        .unwrap();
    let mut plain = Program::parse("[IP:ttl:64]-fragment{IP:1:True}(,)-|").unwrap();
    assert_eq!(
        overlap_out,
        plain.execute(&b, Direction::Outbound, &mut rng()).unwrap()
    );
    assert_eq!(u16_at(&overlap_out[1], 20) & 0xe000, 0x4000);
    assert!(Program::parse("[IP:ttl:64]-fragment{TCP:-2:True}(,)-|").is_err());
}
#[test]
fn absent_tcp_segmentation_duplicates_without_rewriting_original_checksums() {
    let mut b = frame();
    b[23] = 1;
    put16(&mut b, 24, 12);
    let mut p = Program::parse("[IP:ttl:64]-fragment{TCP:-1:True}(,)-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()).unwrap(),
        vec![b.clone(), b]
    );
}
#[test]
fn unknown_protocol_vlan_ipv6_bad_layer_and_large_frame_refuse() {
    for b in [vec![0u8; 10], vec![0u8; MAX_FRAME + 1]] {
        assert_eq!(run("", &b), Err(WireError::Frame));
    }
    let mut b = frame();
    put16(&mut b, 12, 0x86dd);
    assert_eq!(run("", &b), Err(WireError::Frame));
    assert!(Program::parse("[DNS:qd:1]-drop-|").is_err());
    assert!(Program::parse("[IP:ttl:64:1:2]-drop-|").is_err());
    assert!(Program::parse("\u{2003}[IP:ttl:64]-drop-|").is_err());
}
#[test]
fn live_text_flags_addresses_and_encoded_load_match_real_fields() {
    let b = frame();
    for trigger in [
        "TCP:flags:P*",
        "IP:src:192.0.2.*",
        "TCP:load:abcd*",
        "IP:load:abcdefghijklmnop",
    ] {
        let mut p = Program::parse(&format!("[{trigger}]-drop-|")).unwrap();
        assert!(p
            .execute(&b, Direction::Outbound, &mut rng())
            .unwrap()
            .is_empty());
    }
    let mut p = Program::parse("[TCP:load:xyz*]-drop-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()).unwrap(),
        vec![b.clone()]
    );
    let mut b = b;
    put16(&mut b, 20, 0x6000);
    let mut p = Program::parse("[IP:flags:MF+DF]-drop-|").unwrap();
    assert!(p
        .execute(&b, Direction::Outbound, &mut rng())
        .unwrap()
        .is_empty());
    let mut p = Program::parse("[IP:flags:DF+MF]-drop-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()).unwrap(),
        vec![b]
    );
}
#[test]
fn live_payload_escapes_and_layer_semantics_are_wire_execution() {
    let b = frame();
    let mut p = Program::parse("[IP:ttl:64]-tamper{TCP:load:replace:GET%20/%3A%7B%7D%2D%7C}(tamper{TCP:flags:replace:ECN}())-|").unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(&out[0][62..], b"GET /:{}-|");
    assert_eq!(out[0][50] & 1, 1);
    assert_eq!(out[0][51], 0xc0);
    assert_eq!(checksum(&out[0][14..38]), 0);
    let mut p = Program::parse("[IP:ttl:64]-tamper{UDP:load:replace:refused-on-TCP}()-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()).unwrap(),
        vec![b]
    );
}
#[test]
fn ip_load_replaces_transport_layer_and_chained_old_tcp_action_is_missing() {
    let b = frame();
    let mut program = Program::parse(
        "[IP:ttl:64]-tamper{IP:load:replace:Raw%3A}(tamper{TCP:flags:replace:ECN}())-|",
    )
    .unwrap();
    let output = program
        .execute(&b, Direction::Outbound, &mut rng())
        .unwrap();
    assert_eq!(&output[0][38..], b"Raw:");
    assert_eq!(output[0][23], 6); // Declared protocol is intentionally retained.
    assert_eq!(u16_at(&output[0], 16), 28);
    assert_eq!(checksum(&output[0][14..38]), 0);
}
#[test]
fn live_program_checksum_override_obeys_upstream_last_write_order() {
    let b = frame();
    let mut p =
        Program::parse("[IP:ttl:64]-tamper{TCP:chksum:replace:0}(tamper{IP:ttl:replace:63}())-|")
            .unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_ne!(u16_at(&out[0], 54), 0);
    let mut p =
        Program::parse("[IP:ttl:64]-tamper{IP:ttl:replace:63}(tamper{TCP:chksum:replace:0}())-|")
            .unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(u16_at(&out[0], 54), 0);
}
#[test]
fn load_quote_decode_matches_upstream_utf8_ignore_and_escaped_delimiters() {
    assert_eq!(
        super::super::values::quote_utf8_ignore(&[b'A', 0xff, b' ', b':']),
        "A%20%3A"
    );
    assert_eq!(
        super::super::values::unquote("a%3Ab%7Dc%2A").unwrap(),
        b"a:b}c*"
    );
    assert!(super::super::values::unquote("%zz").is_err());
    assert!(Program::parse("[IP:ttl:64]-tamper{TCP:load:replace:%zz}()-|").is_err());
    assert!(Program::parse(&format!(
        "[IP:ttl:64]-{}drop{}-|",
        "duplicate(".repeat(10000),
        ",)".repeat(10000)
    ))
    .is_err());
}
#[test]
fn live_tcp_options_execute_all_original_option_kinds_and_checksums() {
    let original = frame();
    let mut b = original[..58].to_vec();
    b[50] = 0x50;
    b.extend_from_slice(b"data");
    put16(&mut b, 16, 48);
    for (name, value, expected) in [
        ("mss", "1460", "1460"),
        ("wscale", "7", "7"),
        ("timestamp", "1234", "1234"),
        ("altchksum", "1", "1"),
        ("uto", "23", "23"),
        (
            "md5header",
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b0c0d0e0f",
        ),
        ("altchksumopt", "abcd", "abcd"),
        ("sack", "", ""),
        ("sackok", "", ""),
        ("nop", "", ""),
        ("eol", "", ""),
    ] {
        let mut p = Program::parse(&format!(
            "[IP:ttl:64]-tamper{{TCP:options-{name}:replace:{value}}}()-|"
        ))
        .unwrap();
        let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
        let image = Image::decode(&out[0], Direction::Outbound).unwrap();
        assert_eq!(
            super::super::options::get(
                image.tcp.as_ref().unwrap(),
                super::super::options::Name::parse(name).unwrap()
            )
            .unwrap(),
            expected,
            "{}",
            name
        );
        assert_eq!(image.packet.payload, b"data");
        assert_eq!(checksum(&out[0][14..38]), 0);
        let mut pseudo = out[0][26..34].to_vec();
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((out[0].len() - 38) as u16).to_be_bytes());
        pseudo.extend_from_slice(&out[0][38..]);
        assert_eq!(checksum(&pseudo), 0);
    }
}
#[test]
fn live_options_trigger_and_wrapped_add_observe_real_option_bytes() {
    let b = frame();
    let mut p=Program::parse("[TCP:options-mss:]-tamper{TCP:options-mss:replace:65535}(tamper{TCP:options-mss:add:2}())-|").unwrap();
    // Scapy appends missing options after an existing EOL; preserve that ordering.
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    // Chained Add sees the logical option list even though the receiver stops at EOL.
    assert_eq!(&out[0][58..66], &[1, 1, 0, 2, 4, 0, 1, 0]);
    assert_eq!(
        super::super::options::get(&out[0][38..66], super::super::options::Name::Mss).unwrap(),
        ""
    );
    let mut b = b[..58].to_vec();
    b[50] = 0x50;
    put16(&mut b, 16, 44);
    let mut p=Program::parse("[TCP:options-mss:]-tamper{TCP:options-mss:replace:65535}(tamper{TCP:options-mss:add:2}())-|").unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    let mut p = Program::parse("[TCP:options-mss:1]-drop-|").unwrap();
    assert!(p
        .execute(&out[0], Direction::Outbound, &mut rng())
        .unwrap()
        .is_empty());
    assert!(Program::parse("[TCP:options-mss:1*]-drop-|").is_err());
    assert!(Program::parse("[IP:ttl:64]-tamper{TCP:options-md5header:replace:01}()-|").is_err());
}
#[test]
fn malformed_option_access_and_option_header_overflow_are_atomic_refusal() {
    let mut b = frame();
    b[58..62].copy_from_slice(&[2, 8, 0, 0]);
    let mut p = Program::parse("[TCP:options-mss:]-drop-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()),
        Err(WireError::Frame)
    );
    let b = frame();
    let mut p=Program::parse("[IP:ttl:64]-duplicate(,tamper{TCP:options-altchksumopt:replace:00000000000000000000000000000000000000000000000000000000000000000000000000}())-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()),
        Err(WireError::Budget)
    );
}
fn dns_frame() -> Vec<u8> {
    let mut b = frame()[..38].to_vec();
    b[23] = 17;
    let mut dns = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    b.extend_from_slice(&[0x04, 0xd2, 0, 53, 0, 0, 0, 0]);
    b.extend_from_slice(&dns);
    let total = b.len() - 14;
    put16(&mut b, 16, total as u16);
    put16(&mut b, 42, (total - 24) as u16);
    b
}
#[test]
fn dns_and_question_fields_trigger_and_tamper_actual_udp_wire() {
    let b = dns_frame();
    let mut p = Program::parse(
        "[DNSQR:qname:example*]-tamper{DNS:rcode:replace:3}(tamper{DNSQR:qtype:replace:28}())-|",
    )
    .unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    let dns = &out[0][46..];
    assert_eq!(u16_at(dns, 2) & 15, 3);
    assert_eq!(
        super::super::dns::get(dns, super::super::dns::Field::Qtype).unwrap(),
        Some("28".into())
    );
    let mut p =
        Program::parse("[DNS:id:4660]-tamper{DNSQR:qname:replace:changed.test.}()-|").unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(
        super::super::dns::get(&out[0][46..], super::super::dns::Field::Qname).unwrap(),
        Some("changed.test.".into())
    );
    assert_eq!(checksum(&out[0][14..38]), 0);
    let mut pseudo = out[0][26..34].to_vec();
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&((out[0].len() - 38) as u16).to_be_bytes());
    pseudo.extend_from_slice(&out[0][38..]);
    assert_eq!(checksum(&pseudo), 0);
    let mut p = Program::parse("[DNS:rd:1]-tamper{DNS:id:add:-4660}()-|").unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    assert_eq!(u16_at(&out[0], 46), 0);
}
#[test]
fn original_dns_compress_emits_real_forward_pointer_and_two_questions() {
    let b = dns_frame();
    let mut p = Program::parse("[DNSQR:qtype:1]-tamper{DNS:qd:compress}()-|").unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    let dns = &out[0][46..];
    assert_eq!(u16_at(dns, 4), 2);
    assert_eq!(u16_at(dns, 16), 0xc016);
    assert_eq!(
        super::super::dns::get(dns, super::super::dns::Field::Qname).unwrap(),
        Some("www.example.com.".into())
    );
    assert_eq!(u16_at(&out[0], 42) as usize, out[0].len() - 38);
    assert_eq!(u16_at(&out[0], 16) as usize, out[0].len() - 14);
}
#[test]
fn dns_name_pointer_cycle_and_unrepresentable_record_rewrite_refuse_atomically() {
    let mut b = dns_frame();
    b[58..60].copy_from_slice(&[0xc0, 12]);
    let mut p = Program::parse("[IP:ttl:64]--| [DNSQR:qname:example*]-drop-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()),
        Err(WireError::Frame)
    );
    let mut b = dns_frame();
    put16(&mut b, 52, 1);
    let mut p =
        Program::parse("[DNS:id:4660]-tamper{DNSQR:qname:replace:changed.test.}()-|").unwrap();
    assert_eq!(
        p.execute(&b, Direction::Outbound, &mut rng()),
        Err(WireError::Frame)
    );
    assert!(Program::parse("[DNS:qd:1]-drop-|").is_err());
    assert!(
        Program::parse("[IP:ttl:64]-tamper{DNS:qd:replace:arbitrary-python-object}()-|").is_err()
    );
}
#[test]
fn qname_rewrite_relocates_compressed_answer_names_without_corrupting_address_bytes() {
    let mut b = dns_frame();
    put16(&mut b, 52, 2);
    b.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 16]);
    b.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    let len = (b.len() - 14) as u16;
    put16(&mut b, 16, len);
    put16(&mut b, 42, len - 24);
    let mut p =
        Program::parse("[DNSQR:qname:example*]-tamper{DNSQR:qname:replace:changed.test.}()-|")
            .unwrap();
    let out = p.execute(&b, Direction::Outbound, &mut rng()).unwrap();
    let dns = &out[0][46..];
    assert_eq!(
        super::super::dns::get(dns, super::super::dns::Field::Qname).unwrap(),
        Some("changed.test.".into())
    );
    assert!(dns.windows(13).any(|w| w == b"\x07example\x03com\x00"));
    assert_eq!(&dns[dns.len() - 4..], &[192, 0, 2, 1]);
    assert_eq!(u16_at(dns, 6), 2);
    assert_eq!(checksum(&out[0][14..38]), 0);
}

#[test]
fn dns_payload_template_remains_framed_and_decodable_after_wire_replacement() {
    let mut program =
        Program::parse("[IP:ttl:64]-tamper{TCP:load:replace:__DNS_REQUEST__}()-|").unwrap();
    let output = program
        .execute(&frame(), Direction::Outbound, &mut rng())
        .unwrap();
    let payload = &output[0][62..];
    assert_eq!(u16_at(payload, 0) as usize, payload.len() - 2);
    let message = &payload[2..];
    assert_eq!(
        super::super::dns::get(message, super::super::dns::Field::Qname).unwrap(),
        Some("example.test.".into())
    );
    assert_eq!(u16_at(message, 6), 1);
    assert_eq!(
        &message[message.len() - 15..message.len() - 11],
        &[192, 0, 2, 1]
    );
    assert_eq!(checksum(&output[0][14..38]), 0);
    let image = Image::decode(&output[0], Direction::Outbound).unwrap();
    assert_eq!(image.packet.payload, payload);
}
