use super::*;

/// Features whose active bit must refuse the port. VLAN and S-tag parse
/// and insert are included because they remove the tag from the Ethernet
/// image; PACKET_AUXDATA would be required to put it back.
const FORBIDDEN: &[&str] = &[
    "rx-gro",
    "rx-gro-hw",
    "rx-gro-list",
    "rx-udp-gro-forwarding",
    "rx-lro",
    "tx-generic-segmentation",
    "tx-gso-partial",
    "tx-gso-list",
    "tx-tcp-segmentation",
    "tx-tcp-ecn-segmentation",
    "tx-tcp-mangleid-segmentation",
    "tx-tcp6-segmentation",
    "tx-udp-segmentation",
    "tx-fcoe-segmentation",
    "tx-gre-segmentation",
    "tx-gre-csum-segmentation",
    "tx-ipxip4-segmentation",
    "tx-ipxip6-segmentation",
    "tx-udp_tnl-segmentation",
    "tx-udp_tnl-csum-segmentation",
    "tx-sctp-segmentation",
    "tx-esp-segmentation",
    "tx-tunnel-remcsum-segmentation",
    "rx-checksum",
    "tx-checksum-ipv4",
    "tx-checksum-ip-generic",
    "tx-checksum-ipv6",
    "tx-checksum-fcoe-crc",
    "tx-checksum-sctp",
    "esp-tx-csum-hw-offload",
    "rx-vlan-hw-parse",
    "tx-vlan-hw-insert",
    "rx-vlan-stag-hw-parse",
    "tx-vlan-stag-hw-insert",
];

const REQUIRED_NAMES: &[&str] = &[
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

fn pack(rows: &[(&str, bool)]) -> (Vec<u8>, Vec<FeatureBlock>) {
    let mut names = Vec::with_capacity(rows.len() * ETH_GSTRING_LEN);
    let mut active = vec![0u32; rows.len().div_ceil(32)];
    for (index, (name, on)) in rows.iter().enumerate() {
        assert!(name.len() < ETH_GSTRING_LEN, "{name}");
        let mut slot = [0u8; ETH_GSTRING_LEN];
        slot[..name.len()].copy_from_slice(name.as_bytes());
        names.extend(slot);
        if *on {
            active[index / 32] |= 1u32 << ((index % 32) as u32);
        }
    }
    let blocks = active
        .into_iter()
        .map(|word| FeatureBlock {
            available: word,
            requested: word,
            active: word,
            never_changed: 0,
        })
        .collect();
    (names, blocks)
}

fn quiet() -> Vec<(&'static str, bool)> {
    let mut rows: Vec<_> = FORBIDDEN
        .iter()
        .copied()
        .map(|name| (name, false))
        .collect();
    rows.push(("", false));
    rows.push(("", false));
    rows
}

fn assess_rows(rows: &[(&str, bool)]) -> Result<(), OffloadError> {
    let (names, blocks) = pack(rows);
    assess(&names, &blocks)
}

fn with_only(name: &str) -> Result<(), OffloadError> {
    let mut rows = quiet();
    let mut found = false;
    for row in &mut rows {
        if row.0 == name {
            row.1 = true;
            found = true;
        }
    }
    assert!(found, "{name} is not in the forbidden set");
    assess_rows(&rows)
}

#[test]
fn required_names_are_inside_the_forbidden_set() {
    for name in REQUIRED_NAMES {
        assert!(FORBIDDEN.contains(name), "{name}");
    }
}

#[test]
fn feature_blocks_reject_a_short_or_oversized_buffer() {
    assert_eq!(
        feature_blocks(&[0u8; 8]),
        Err(OffloadError::Unreadable("feature block length"))
    );
    assert_eq!(
        feature_blocks(&vec![0u8; 17 * 16]),
        Err(OffloadError::Unreadable("feature block count"))
    );
    let (names, blocks) = pack(&quiet());
    let mut raw = Vec::new();
    for block in &blocks {
        raw.extend(block.available.to_ne_bytes());
        raw.extend(block.requested.to_ne_bytes());
        raw.extend(block.active.to_ne_bytes());
        raw.extend(block.never_changed.to_ne_bytes());
    }
    assert_eq!(feature_blocks(&raw).unwrap(), blocks);
    assert!(assess(&names, &feature_blocks(&raw).unwrap()).is_ok());
}

#[test]
fn inactive_offload_including_unnamed_holes_is_accepted() {
    assert!(assess_rows(&quiet()).is_ok());
}

#[test]
fn unrelated_active_features_are_accepted() {
    let mut rows = quiet();
    for name in [
        "highdma",
        "tx-scatter-gather",
        "tx-scatter-gather-fraglist",
        "vlan-challenged",
        "tx-lockless",
        "netns-local",
        "loopback",
        "tx-gso-robust",
        "rx-vlan-filter",
        "rx-vlan-stag-filter",
        "rx-hashing",
        "tls-hw-tx-offload",
        "hsr-fwd-offload",
    ] {
        rows.push((name, true));
    }
    assert!(assess_rows(&rows).is_ok());
}

#[test]
fn requested_and_available_bits_are_not_offload() {
    let mut rows = quiet();
    for row in &mut rows {
        if row.0 == "rx-gro" {
            row.1 = false;
        }
    }
    let (names, mut blocks) = pack(&rows);
    assert_eq!(&names[..6], b"rx-gro");
    blocks[0].available = 1;
    blocks[0].requested = 1;
    blocks[0].active = 0;
    assert!(assess(&names, &blocks).is_ok());
}

#[test]
fn active_word_refuses_that_feature() {
    let (names, mut blocks) = pack(&quiet());
    assert_eq!(&names[..6], b"rx-gro");
    let mut raw = Vec::new();
    blocks[0].active = 1;
    for block in &blocks {
        raw.extend(block.available.to_ne_bytes());
        raw.extend(block.requested.to_ne_bytes());
        raw.extend(block.active.to_ne_bytes());
        raw.extend(block.never_changed.to_ne_bytes());
    }
    let parsed = feature_blocks(&raw).unwrap();
    assert_eq!(
        assess(&names, &parsed).unwrap_err(),
        OffloadError::Enabled(vec!["rx-gro".to_string()])
    );
}

#[test]
fn active_gro_is_named_in_the_refusal() {
    assert_eq!(
        with_only("rx-gro").unwrap_err().to_string(),
        "interface offload must be disabled before the bridge forwards frames: rx-gro"
    );
}

#[test]
fn each_forbidden_feature_alone_is_refused() {
    for name in FORBIDDEN {
        assert_eq!(
            with_only(name).unwrap_err(),
            OffloadError::Enabled(vec![(*name).to_string()]),
            "{name}"
        );
    }
}

#[test]
fn forbidden_set_is_refused_together_and_unrelated_features_are_not() {
    let mut rows = quiet();
    for row in &mut rows {
        if FORBIDDEN.contains(&row.0) {
            row.1 = true;
        }
    }
    for name in ["highdma", "tx-gso-robust", "loopback", "tx-scatter-gather"] {
        rows.push((name, true));
    }
    match assess_rows(&rows) {
        Err(OffloadError::Enabled(got)) => {
            let mut expect: Vec<_> = FORBIDDEN.iter().map(|name| (*name).to_string()).collect();
            expect.sort();
            assert_eq!(got, expect);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn vlan_offload_is_refused_so_the_tag_stays_in_the_frame() {
    for name in [
        "rx-vlan-hw-parse",
        "tx-vlan-hw-insert",
        "rx-vlan-stag-hw-parse",
        "tx-vlan-stag-hw-insert",
    ] {
        assert_eq!(
            with_only(name).unwrap_err(),
            OffloadError::Enabled(vec![name.to_string()]),
            "{name}"
        );
    }
}

#[test]
fn second_feature_word_is_honored() {
    let pads: Vec<String> = (0..32).map(|index| format!("pad-{index:02}")).collect();
    let mut rows: Vec<(&str, bool)> = pads.iter().map(|name| (name.as_str(), false)).collect();
    let mut rest = quiet();
    for row in &mut rest {
        if row.0 == "rx-gro" {
            row.1 = true;
        }
    }
    rows.extend(rest);
    assert_eq!(rows[32].0, "rx-gro");
    assert_eq!(
        assess_rows(&rows).unwrap_err(),
        OffloadError::Enabled(vec!["rx-gro".to_string()])
    );
}

#[test]
fn fixed_active_feature_is_still_refused() {
    let (names, mut blocks) = pack(&quiet());
    blocks[0].active = 1;
    blocks[0].never_changed = 1;
    assert_eq!(
        assess(&names, &blocks).unwrap_err(),
        OffloadError::Enabled(vec!["rx-gro".to_string()])
    );
}

#[test]
fn synthetic_multi_block_table_reports_all_enabled_forbidden_features() {
    // Generated from policy names, with inactive empty slots. No host snapshot.
    let mut rows = quiet();
    rows.extend(ALLOWED.iter().map(|(name, _)| (*name, true)));
    for row in &mut rows {
        if FORBIDDEN.contains(&row.0) {
            row.1 = true;
        }
    }
    let mut expected = FORBIDDEN
        .iter()
        .map(|name| name.to_string())
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(
        assess_rows(&rows).unwrap_err(),
        OffloadError::Enabled(expected)
    );
}

#[test]
fn missing_duplicate_unnamed_and_truncated_tables_are_unreadable() {
    let dropped: Vec<_> = quiet()
        .into_iter()
        .filter(|(name, _)| *name != "rx-lro")
        .collect();
    assert_eq!(
        assess_rows(&dropped).unwrap_err(),
        OffloadError::Unreadable("required feature name absent")
    );
    let mut duplicated = quiet();
    duplicated.push(("rx-gro", false));
    assert_eq!(
        assess_rows(&duplicated).unwrap_err(),
        OffloadError::Unreadable("duplicate feature name")
    );
    let mut unnamed = quiet();
    unnamed.push(("", true));
    assert_eq!(
        assess_rows(&unnamed).unwrap_err(),
        OffloadError::Unreadable("unnamed feature is active")
    );
    let (mut names, blocks) = pack(&quiet());
    names.pop();
    assert_eq!(
        assess(&names, &blocks).unwrap_err(),
        OffloadError::Unreadable("feature name table is truncated")
    );
    assert_eq!(
        assess(&[], &[]).unwrap_err(),
        OffloadError::Unreadable("no features")
    );
    let wide = vec![0u8; 513 * ETH_GSTRING_LEN];
    let wide_blocks = vec![
        FeatureBlock {
            available: 0,
            requested: 0,
            active: 0,
            never_changed: 0,
        };
        513_usize.div_ceil(32)
    ];
    assert_eq!(
        assess(&wide, &wide_blocks).unwrap_err(),
        OffloadError::Unreadable("too many features")
    );
    let (names, mut blocks) = pack(&quiet());
    blocks.pop();
    assert_eq!(
        assess(&names, &blocks).unwrap_err(),
        OffloadError::Unreadable("feature block count")
    );
    let (mut names, blocks) = pack(&quiet());
    names[..ETH_GSTRING_LEN].fill(b'A');
    assert_eq!(
        assess(&names, &blocks).unwrap_err(),
        OffloadError::Unreadable("feature name is not NUL-terminated")
    );
    let (mut names, blocks) = pack(&quiet());
    names[0] = 0xff;
    assert_eq!(
        assess(&names, &blocks).unwrap_err(),
        OffloadError::Unreadable("feature name is not UTF-8")
    );
    let (mut names, blocks) = pack(&quiet());
    names[31] = 1;
    assert_eq!(
        assess(&names, &blocks).unwrap_err(),
        OffloadError::Unreadable("feature name padding")
    );
}

#[test]
fn unknown_active_feature_is_refused() {
    // A name this policy has never classified, as a newer kernel or
    // driver may report. Not recognising it is not evidence that it
    // leaves the frame alone.
    let mut rows = quiet();
    rows.push(("rx-future-coalesce", true));
    assert_eq!(
        assess_rows(&rows).unwrap_err(),
        OffloadError::Enabled(vec!["rx-future-coalesce".to_string()])
    );
}

#[test]
fn fixed_unclassified_active_feature_is_refused() {
    // `available` clear and `never_changed` set: ethtool shows it as
    // "on [fixed]". It cannot be turned off, so the port is unusable.
    let mut rows = quiet();
    rows.push(("rx-fcs", true));
    let index = rows.len() - 1;
    let (names, mut blocks) = pack(&rows);
    blocks[index / 32].available &= !(1 << (index % 32));
    blocks[index / 32].requested &= !(1 << (index % 32));
    blocks[index / 32].never_changed |= 1 << (index % 32);
    assert_eq!(
        assess(&names, &blocks).unwrap_err(),
        OffloadError::Enabled(vec!["rx-fcs".to_string()])
    );
}

#[test]
fn kernel_features_outside_the_old_deny_list_are_refused() {
    // Real `netdev_features_strings` names that can change the image
    // AF_PACKET reads or sends: appended FCS, errored frames, hardware tc
    // rewrite, in-place ESP/TLS/MACsec decryption, HSR tag insert/strip,
    // L2 forwarding to a hardware queue, flow steering, FCoE jumbo MTU and
    // tunnel-port parsing.
    for name in [
        "rx-fcs",
        "rx-all",
        "hw-tc-offload",
        "esp-hw-offload",
        "tls-hw-rx-offload",
        "tls-hw-record",
        "macsec-hw-offload",
        "hsr-tag-ins-offload",
        "hsr-tag-rm-offload",
        "hsr-dup-offload",
        "l2-fwd-offload",
        "rx-ntuple-filter",
        "fcoe-mtu",
        "rx-udp_tunnel-port-offload",
    ] {
        let mut rows = quiet();
        rows.push((name, true));
        assert_eq!(
            assess_rows(&rows).unwrap_err(),
            OffloadError::Enabled(vec![name.to_string()]),
            "{name}"
        );
    }
}

#[test]
fn active_bit_beyond_the_named_count_is_refused() {
    // ETHTOOL_GFEATURES returns whole 32-bit blocks. A bit past the last
    // ETH_SS_FEATURES name has no name and cannot be classified.
    let rows = quiet();
    assert_ne!(rows.len() % 32, 0);
    for bit in [rows.len(), 63] {
        let (names, mut blocks) = pack(&rows);
        blocks[bit / 32].active |= 1 << (bit % 32);
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Unreadable("active feature bit beyond the name table"),
            "{bit}"
        );
    }
    // A whole block beyond the names, quiet or active, is a count mismatch.
    for active in [0, 1] {
        let (names, mut blocks) = pack(&rows);
        blocks.push(FeatureBlock {
            available: active,
            requested: active,
            active,
            never_changed: 0,
        });
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Unreadable("feature block count")
        );
    }
}

#[test]
fn block_boundaries_have_no_off_by_one() {
    let pads: Vec<String> = (0..64).map(|index| format!("pad-{index:02}")).collect();
    for count in [32usize, 33, 63, 64, 65] {
        let mut rows: Vec<(&str, bool)> =
            REQUIRED_NAMES.iter().map(|name| (*name, false)).collect();
        rows.extend(
            pads.iter()
                .take(count - REQUIRED_NAMES.len())
                .map(|name| (name.as_str(), false)),
        );
        assert_eq!(rows.len(), count);
        let (names, blocks) = pack(&rows);
        assert_eq!(blocks.len(), count.div_ceil(32), "{count}");
        assert!(assess(&names, &blocks).is_ok(), "{count}");
        // The last named bit is classified by its name.
        let (names, mut last) = pack(&rows);
        last[(count - 1) / 32].active |= 1 << ((count - 1) % 32);
        assert_eq!(
            assess(&names, &last).unwrap_err(),
            OffloadError::Enabled(vec![rows[count - 1].0.to_string()]),
            "{count}"
        );
        if count % 32 != 0 {
            // The first bit after the names is unnamed.
            let (names, mut tail) = pack(&rows);
            tail[count / 32].active |= 1 << (count % 32);
            assert_eq!(
                assess(&names, &tail).unwrap_err(),
                OffloadError::Unreadable("active feature bit beyond the name table"),
                "{count}"
            );
        } else {
            // Exactly 32 x n names: one more block is a count mismatch.
            let (names, mut extra) = pack(&rows);
            extra.push(FeatureBlock {
                available: 1,
                requested: 1,
                active: 1,
                never_changed: 0,
            });
            assert_eq!(
                assess(&names, &extra).unwrap_err(),
                OffloadError::Unreadable("feature block count"),
                "{count}"
            );
        }
    }
}

#[test]
fn allowlist_is_disjoint_from_the_refused_set_and_each_entry_is_accepted() {
    for (name, reason) in ALLOWED {
        assert!(!FORBIDDEN.contains(name), "{name}");
        assert!(!reason.is_empty(), "{name}");
        let mut rows = quiet();
        rows.push((name, true));
        assert!(assess_rows(&rows).is_ok(), "{name}");
    }
    let mut names: Vec<_> = ALLOWED.iter().map(|(name, _)| *name).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), ALLOWED.len());
}

#[test]
fn unknown_and_known_refusals_are_reported_together_and_sorted() {
    let mut rows = quiet();
    for row in &mut rows {
        if row.0 == "rx-gro" {
            row.1 = true;
        }
    }
    rows.push(("zz-new-offload", true));
    rows.push(("esp-hw-offload", true));
    rows.push(("highdma", true));
    assert_eq!(
        assess_rows(&rows).unwrap_err(),
        OffloadError::Enabled(vec![
            "esp-hw-offload".to_string(),
            "rx-gro".to_string(),
            "zz-new-offload".to_string(),
        ])
    );
}

#[test]
fn inactive_unknown_feature_is_accepted() {
    let mut rows = quiet();
    rows.push(("rx-future-coalesce", false));
    assert!(assess_rows(&rows).is_ok());
}
