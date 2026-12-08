// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, LazyLock},
};

use anyhow::{Context, anyhow};
use futures::TryStreamExt;
use oxnet::MulticastMac;

use ::common::counters::SERVICE_PORT_LABEL;
use ::common::network::MacAddr;
use dpd_client::Error;
use dpd_client::MCAST_TAG_MISMATCH_ERROR_CODE;
use dpd_client::MISSING_NAT_TARGET_ERROR_CODE;
use dpd_client::types;
use dpd_types::mcast::{
    ExternalMulticastIp, MulticastTag, UnderlayMulticastIpv6,
};
use packet::{
    Endpoint, L3Endpoint, L4Endpoint, Packet, eth, geneve, ipv4, ipv6, sidecar,
    udp,
};

use crate::integration_tests::common;
use crate::integration_tests::common::prelude::*;
use crate::integration_tests::common::reset_after;
use crate::integration_tests::counters::{
    check_counter_incremented, check_counter_unchanged,
    check_counters_unchanged, one_counted_test,
};

const MULTICAST_TEST_IPV4: Ipv4Addr = Ipv4Addr::new(224, 0, 1, 0);
const MULTICAST_TEST_IPV6: Ipv6Addr =
    Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 1, 0x1010);
const MULTICAST_TEST_IPV4_SSM: Ipv4Addr = Ipv4Addr::new(232, 123, 45, 67);
const MULTICAST_TEST_IPV6_SSM: Ipv6Addr =
    Ipv6Addr::new(0xff3e, 0, 0, 0, 0, 0, 0xf000, 0x1111);
const MULTICAST_NAT_IP: Ipv6Addr =
    Ipv6Addr::new(ADMIN_LOCAL_MULTICAST_PREFIX, 0, 0, 0, 0, 0, 0, 1);
const GIMLET_MAC: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
const GIMLET_IP: Ipv6Addr =
    Ipv6Addr::new(0xfd00, 0x1122, 0x7788, 0x0101, 0, 0, 0, 4);

/// Tag used for multicast group validation in tests.
static TEST_TAG: LazyLock<MulticastTag> =
    LazyLock::new(|| "mcast_integration_test".parse().unwrap());

static TAG_A: LazyLock<MulticastTag> =
    LazyLock::new(|| "tag_a".parse().unwrap());
static TAG_B: LazyLock<MulticastTag> =
    LazyLock::new(|| "tag_b".parse().unwrap());
static TAG_WRONG: LazyLock<MulticastTag> =
    LazyLock::new(|| "wrong_tag".parse().unwrap());
static TAG_DIFFERENT: LazyLock<MulticastTag> =
    LazyLock::new(|| "different_tag".parse().unwrap());

/// Count table entries matching a specific IP address in any key field.
fn count_entries_for_ip(entries: &[types::TableEntry], ip: &str) -> usize {
    entries.iter().filter(|e| e.keys.values().any(|v| v.contains(ip))).count()
}

/// Check if any table entry for the given IP has a `forward_vlan` action with
/// the specified VLAN ID.
fn has_vlan_action_for_ip(
    entries: &[types::TableEntry],
    ip: &str,
    vlan: u16,
) -> bool {
    entries.iter().any(|e| {
        e.keys.values().any(|v| v.contains(ip))
            && e.action_args
                .get("vlan_id")
                .map(|v| v == &vlan.to_string())
                .unwrap_or(false)
    })
}

async fn create_test_multicast_group(
    switch: &Switch,
    group_ip: IpAddr,
    tag: Option<&MulticastTag>,
    ports: &[(PhysPort, types::Direction)],
    nat_target: Option<types::ExternalNatTarget>,
    external_forwarding: types::ExternalForwarding,
    sources: Option<Vec<types::IpSrc>>,
) -> types::MulticastGroupResponse {
    let members = ports
        .iter()
        .map(|(port, dir)| {
            let (port_id, link_id) = switch.link_id(*port).unwrap();
            types::MulticastGroupMember {
                port_id: port_id.clone(),
                link_id,
                direction: *dir,
            }
        })
        .collect();

    match group_ip {
        IpAddr::V4(_) => {
            // IPv4 groups are always external and require NAT targets
            let external_entry = types::MulticastGroupCreateExternalEntry {
                group_ip: group_ip.try_into().unwrap(),
                tag: tag.map(ToString::to_string),
                internal_forwarding: types::ExternalInternalForwarding {
                    nat_target: nat_target.expect(
                        "external multicast group requires a NAT target",
                    ),
                },
                external_forwarding,
                sources,
            };

            let resp = switch
                .client
                .multicast_group_create_external(&external_entry)
                .await
                .expect("Failed to create external multicast group")
                .into_inner();

            types::MulticastGroupResponse::External {
                external_group_id: resp.external_group_id,
                group_ip: resp.group_ip,
                tag: resp.tag,
                internal_forwarding: resp.internal_forwarding,
                external_forwarding: resp.external_forwarding,
                sources: resp.sources,
            }
        }
        IpAddr::V6(ipv6) => {
            if oxnet::Ipv6Net::new_unchecked(ipv6, 128)
                .is_admin_local_multicast()
            {
                // Admin-local IPv6 groups are internal
                let admin_local_ip =
                    UnderlayMulticastIpv6::try_from(ipv6).unwrap();
                let internal_entry = types::MulticastGroupCreateUnderlayEntry {
                    group_ip: admin_local_ip,
                    tag: tag.map(ToString::to_string),
                    members,
                };

                let resp = switch
                    .client
                    .multicast_group_create_underlay(&internal_entry)
                    .await
                    .expect("Failed to create internal multicast group")
                    .into_inner();

                types::MulticastGroupResponse::Underlay {
                    external_group_id: resp.external_group_id,
                    group_ip: resp.group_ip,
                    members: resp.members,
                    tag: resp.tag,
                    underlay_group_id: resp.underlay_group_id,
                }
            } else {
                // Non-admin-local IPv6 groups are external-only and require NAT targets
                let external_entry = types::MulticastGroupCreateExternalEntry {
                    group_ip: group_ip.try_into().unwrap(),
                    tag: tag.map(ToString::to_string),
                    internal_forwarding: types::ExternalInternalForwarding {
                        nat_target: nat_target.expect(
                            "external multicast group requires a NAT target",
                        ),
                    },
                    external_forwarding,
                    sources,
                };

                let resp = switch
                    .client
                    .multicast_group_create_external(&external_entry)
                    .await
                    .expect("Failed to create external multicast group")
                    .into_inner();

                types::MulticastGroupResponse::External {
                    external_group_id: resp.external_group_id,
                    group_ip: resp.group_ip,
                    tag: resp.tag,
                    internal_forwarding: resp.internal_forwarding,
                    external_forwarding: resp.external_forwarding,
                    sources: resp.sources,
                }
            }
        }
    }
}

/// Clean up a test group, failing if it cannot be deleted properly.
async fn cleanup_test_group(
    switch: &Switch,
    group_ip: IpAddr,
    tag: &MulticastTag,
) -> TestResult {
    switch
        .client
        .multicast_group_delete(&group_ip, tag)
        .await
        .map_err(|e| {
            anyhow!("Failed to delete test group {}: {:?}", group_ip, e)
        })
        .map(|_| ())
}

fn get_group_ip(response: &types::MulticastGroupResponse) -> IpAddr {
    match response {
        types::MulticastGroupResponse::Underlay { group_ip, .. } => {
            (*group_ip).into()
        }
        types::MulticastGroupResponse::External { group_ip, .. } => {
            (*group_ip).into()
        }
    }
}

fn get_external_group_id(response: &types::MulticastGroupResponse) -> u16 {
    match response {
        types::MulticastGroupResponse::Underlay {
            external_group_id, ..
        } => *external_group_id,
        types::MulticastGroupResponse::External {
            external_group_id, ..
        } => *external_group_id,
    }
}

fn get_underlay_group_id(
    response: &types::MulticastGroupResponse,
) -> Option<u16> {
    match response {
        types::MulticastGroupResponse::Underlay {
            underlay_group_id, ..
        } => Some(*underlay_group_id),
        types::MulticastGroupResponse::External { .. } => None,
    }
}

fn get_members(
    response: &types::MulticastGroupResponse,
) -> Option<&Vec<types::MulticastGroupMember>> {
    match response {
        types::MulticastGroupResponse::Underlay { members, .. } => {
            Some(members)
        }
        types::MulticastGroupResponse::External { .. } => None,
    }
}

fn get_sources(
    response: &types::MulticastGroupResponse,
) -> Option<Vec<types::IpSrc>> {
    match response {
        types::MulticastGroupResponse::Underlay { .. } => None,
        types::MulticastGroupResponse::External { sources, .. } => {
            sources.clone()
        }
    }
}

fn get_nat_target(
    response: &types::MulticastGroupResponse,
) -> Option<&types::ExternalNatTarget> {
    match response {
        types::MulticastGroupResponse::Underlay { .. } => None,
        types::MulticastGroupResponse::External {
            internal_forwarding, ..
        } => Some(&internal_forwarding.nat_target),
    }
}

fn get_tag(response: &types::MulticastGroupResponse) -> &String {
    match response {
        types::MulticastGroupResponse::Underlay { tag, .. } => tag,
        types::MulticastGroupResponse::External { tag, .. } => tag,
    }
}

fn create_nat_target_ipv4() -> types::ExternalNatTarget {
    types::ExternalNatTarget {
        internal_ip: MULTICAST_NAT_IP.try_into().unwrap(),
        inner_mac: MacAddr::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66).into(),
        vni: 100.try_into().unwrap(),
    }
}

fn create_nat_target_ipv6() -> types::ExternalNatTarget {
    types::ExternalNatTarget {
        internal_ip: MULTICAST_NAT_IP.try_into().unwrap(),
        inner_mac: MacAddr::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66).into(),
        vni: 101.try_into().unwrap(),
    }
}

fn create_ipv4_multicast_packet(
    multicast_ip_addr: IpAddr,
    src_mac: MacAddr,
    src_ip: &str,
    src_port: u16,
    dst_port: u16,
    vlan_id: Option<u16>,
) -> packet::Packet {
    let multicast_ip = match multicast_ip_addr {
        IpAddr::V4(addr) => addr,
        _ => panic!("Expected IPv4 address"),
    };

    // Create the multicast MAC address following RFC 1112
    let mac_bytes = [
        0x01,
        0x00,
        0x5e,
        multicast_ip.octets()[1] & 0x7f,
        multicast_ip.octets()[2],
        multicast_ip.octets()[3],
    ];
    let multicast_mac = MacAddr::from(mac_bytes);

    let src_endpoint = Endpoint::L4(L4Endpoint {
        mac: src_mac,
        ip: src_ip.parse().unwrap(),
        port: src_port,
    });

    let dst_endpoint = Endpoint::L4(L4Endpoint {
        mac: multicast_mac,
        ip: multicast_ip.into(),
        port: dst_port,
    });

    let mut pkt = common::gen_udp_packet(src_endpoint, dst_endpoint);
    if let Some(vlan_id) = vlan_id {
        eth::EthHdr::add_8021q(
            &mut pkt,
            eth::EthQHdr { eth_pcp: 0, eth_dei: 0, eth_vlan_tag: vlan_id },
        );
    }
    pkt
}

fn create_ipv6_multicast_packet(
    multicast_ip_addr: IpAddr,
    src_mac: MacAddr,
    src_ip: &str,
    src_port: u16,
    dst_port: u16,
    vlan_id: Option<u16>,
) -> packet::Packet {
    let multicast_ip = match multicast_ip_addr {
        IpAddr::V6(addr) => addr,
        _ => panic!("Expected IPv6 address"),
    };

    // Create the multicast MAC address following RFC 2464
    // IPv6 multicast addresses use the prefix 33:33 followed by
    // the last 32 bits of the IPv6 address
    let mac_bytes = [
        0x33,
        0x33,
        multicast_ip.octets()[12],
        multicast_ip.octets()[13],
        multicast_ip.octets()[14],
        multicast_ip.octets()[15],
    ];
    let multicast_mac = MacAddr::from(mac_bytes);

    let src_endpoint = Endpoint::L4(L4Endpoint {
        mac: src_mac,
        ip: src_ip.parse().unwrap(),
        port: src_port,
    });

    let dst_endpoint = Endpoint::L4(L4Endpoint {
        mac: multicast_mac,
        ip: multicast_ip.into(),
        port: dst_port,
    });

    let mut pkt = common::gen_udp_packet(src_endpoint, dst_endpoint);
    if let Some(vlan_id) = vlan_id {
        eth::EthHdr::add_8021q(
            &mut pkt,
            eth::EthQHdr { eth_pcp: 0, eth_dei: 0, eth_vlan_tag: vlan_id },
        );
    }
    pkt
}

/// Prepare the expected packet for multicast testing that either goes
/// through NAT or is forwarded directly.
fn prepare_expected_pkt(
    switch: &Switch,
    send_pkt: &packet::Packet,
    vlan: Option<u16>,
    nat_target: Option<&types::ExternalNatTarget>,
    switch_port: PhysPort,
) -> packet::Packet {
    match nat_target {
        Some(nat) => {
            // Deparse the incoming packet so we can copy it into the encapsulated
            // packet. The P4 pipeline strips the VLAN tag before Geneve
            // encapsulation (hdr.vlan.setInvalid()), so remove it here.
            let ingress_payload = {
                let mut encapped = send_pkt.clone();
                let eth = encapped.hdrs.eth_hdr.as_mut().unwrap();
                eth.eth_smac = MacAddr::new(0, 0, 0, 0, 0, 0);
                eth.eth_dmac = nat.inner_mac.clone().into();
                eth.eth_8021q = None;
                encapped.deparse().unwrap().to_vec()
            };

            let switch_port_mac = switch.get_port_mac(switch_port).unwrap();

            let mut forward_pkt = common::gen_external_geneve_packet(
                L3Endpoint::new(switch_port_mac, Ipv6Addr::UNSPECIFIED.into()),
                L3Endpoint::new(
                    Ipv6Addr::from(nat.internal_ip)
                        .derive_multicast_mac()
                        .into(),
                    nat.internal_ip.into(),
                ),
                common::tofino_flow_hash(
                    send_pkt.src().unwrap(),
                    send_pkt.dst().unwrap(),
                    L4Protocol::Udp,
                ),
                nat.vni.as_u32(),
                &ingress_payload,
            );

            ipv6::Ipv6Hdr::adjust_hlim(&mut forward_pkt, -1);
            udp::UdpHdr::update_checksum(&mut forward_pkt);

            forward_pkt
        }
        None => {
            // For non-NAT case, just forward the packet with proper TTL/hop limit adjustment
            let mut recv_pkt = send_pkt.clone();

            if recv_pkt.hdrs.ipv4_hdr.is_some() {
                ipv4::Ipv4Hdr::adjust_ttl(&mut recv_pkt, -1);
            } else if recv_pkt.hdrs.ipv6_hdr.is_some() {
                ipv6::Ipv6Hdr::adjust_hlim(&mut recv_pkt, -1);
            }

            // Set the egress VLAN tag to match the group config. The P4
            // pipeline applies the group's VLAN on egress via forward_vlan.
            if let Some(vlan_id) = vlan {
                let eth = recv_pkt.hdrs.eth_hdr.as_mut().unwrap();
                eth.eth_8021q = Some(eth::EthQHdr {
                    eth_pcp: 0,
                    eth_dei: 0,
                    eth_vlan_tag: vlan_id,
                });
            }

            // Rewrite src mac
            let port_mac = switch.get_port_mac(switch_port).unwrap();
            recv_pkt.hdrs.eth_hdr.as_mut().unwrap().eth_smac = port_mac;

            recv_pkt
        }
    }
}

#[tokio::test]
#[ignore]
async fn test_nonexisting_group() {
    let switch = &*get_switch().await;

    // Test retrieving by IP address
    let group_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let res = switch
        .client
        .multicast_group_get(&group_ip)
        .await
        .expect_err("Should not be able to get non-existent group by IP");

    match res {
        Error::ErrorResponse(inner) => {
            assert_eq!(
                inner.status(),
                404,
                "Expected 404 Not Found status code"
            );
        }
        _ => panic!(
            "Expected ErrorResponse when getting a non-existent multicast group"
        ),
    }
}

#[tokio::test]
#[ignore]
async fn test_group_creation_with_validation() -> TestResult {
    let switch = &*get_switch().await;

    // Test the bifurcated multicast design:
    // - IPv4 external groups require NAT targets pointing to internal groups
    // - Internal groups handle Geneve encapsulated replication infrastructure
    let nat_target = create_nat_target_ipv4();
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);

    let egress1 = PhysPort(28);
    let internal_group = create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(egress1, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    assert_ne!(
        get_external_group_id(&internal_group),
        get_underlay_group_id(&internal_group).unwrap(),
        "Group IDs should be different"
    );

    // Test creating a group with invalid parameters (e.g., invalid VLAN ID)
    // IPv4 groups are always external
    let external_invalid = types::MulticastGroupCreateExternalEntry {
        group_ip: IpAddr::V4(MULTICAST_TEST_IPV4).try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding {
            vlan_id: Some(4096), // Invalid: VLAN ID must be 1-4094
        },
        sources: None,
    };

    let res = switch
        .client
        .multicast_group_create_external(&external_invalid)
        .await
        .expect_err("Should fail with invalid group ID");

    match res {
        Error::ErrorResponse(inner) => {
            assert_eq!(
                inner.status(),
                400,
                "Expected 400 Bad Request status code"
            );
        }
        _ => panic!("Expected ErrorResponse for invalid group ID"),
    }

    // Test with the null VLAN ID 0 (also invalid)
    let external_vlan0 = types::MulticastGroupCreateExternalEntry {
        group_ip: IpAddr::V4(MULTICAST_TEST_IPV4).try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding {
            vlan_id: Some(0), // Invalid: VLAN 0 is the null VID
        },
        sources: None,
    };

    let res = switch
        .client
        .multicast_group_create_external(&external_vlan0)
        .await
        .expect_err("Should fail with null VLAN ID 0");

    match res {
        Error::ErrorResponse(inner) => {
            assert_eq!(
                inner.status(),
                400,
                "Expected 400 Bad Request status code for VLAN 0"
            );
        }
        _ => panic!("Expected ErrorResponse for null VLAN ID 0"),
    }

    // Test with reserved VLAN ID 4095 (also invalid)
    let external_vlan4095 = types::MulticastGroupCreateExternalEntry {
        group_ip: IpAddr::V4(MULTICAST_TEST_IPV4).try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding {
            vlan_id: Some(4095), // Invalid: VLAN 4095 is reserved
        },
        sources: None,
    };

    let res = switch
        .client
        .multicast_group_create_external(&external_vlan4095)
        .await
        .expect_err("Should fail with reserved VLAN ID 4095");

    match res {
        Error::ErrorResponse(inner) => {
            assert_eq!(
                inner.status(),
                400,
                "Expected 400 Bad Request status code for VLAN 4095"
            );
        }
        _ => panic!("Expected ErrorResponse for reserved VLAN ID 4095"),
    }

    // Test with valid parameters
    // IPv4 groups are always external
    let external_valid = types::MulticastGroupCreateExternalEntry {
        group_ip: IpAddr::V4(MULTICAST_TEST_IPV4_SSM).try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![types::IpSrc::Exact(
            "192.168.1.1".parse::<IpAddr>().unwrap(),
        )]),
    };

    let created = switch
        .client
        .multicast_group_create_external(&external_valid)
        .await
        .expect("Should successfully create valid group")
        .into_inner();

    assert_eq!(
        get_external_group_id(&internal_group),
        created.external_group_id,
        "External group should reference the same external group ID as the internal group"
    );

    assert_eq!(
        IpAddr::from(created.group_ip),
        IpAddr::V4(MULTICAST_TEST_IPV4_SSM)
    );
    assert_eq!(created.tag, TEST_TAG.as_ref());
    assert_eq!(created.internal_forwarding.nat_target, nat_target.clone());
    assert_eq!(created.external_forwarding.vlan_id, Some(10));
    assert_eq!(
        created.sources,
        Some(vec![types::IpSrc::Exact(
            "192.168.1.1".parse::<IpAddr>().unwrap(),
        )])
    );

    // Clean up external first (references internal via NAT target), then internal
    cleanup_test_group(switch, created.group_ip.into(), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_underlay_ipv6_validation() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id, link_id) = switch.link_id(PhysPort(15)).unwrap();

    // Admin-scoped IPv6 groups work correctly
    let internal_group = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::2".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: port_id.clone(),
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let created = switch
        .client
        .multicast_group_create_underlay(&internal_group)
        .await
        .expect("Should create internal IPv6 group")
        .into_inner();

    assert_ne!(
        created.external_group_id, created.underlay_group_id,
        "Group IDs should be different"
    );

    // Test update works correctly (must use same tag for validation).
    let update_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![types::MulticastGroupMember {
            port_id,
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let updated = switch
        .client
        .multicast_group_update_underlay(
            &created.group_ip,
            &TEST_TAG,
            &update_entry,
        )
        .await
        .expect("Should update internal IPv6 group")
        .into_inner();

    assert_eq!(updated.tag, TEST_TAG.as_ref());

    cleanup_test_group(switch, IpAddr::from(created.group_ip), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_vlan_propagation_to_internal() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id, link_id) = switch.link_id(PhysPort(30)).unwrap();

    // Create internal IPv6 group first
    let internal_group_entry = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::200".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![
            types::MulticastGroupMember {
                port_id: port_id.clone(),
                link_id,
                direction: types::Direction::External, // External member for bifurcation
            },
            types::MulticastGroupMember {
                port_id: port_id.clone(),
                link_id,
                direction: types::Direction::Underlay, // Underlay member for bifurcation
            },
        ],
    };

    let created_admin = switch
        .client
        .multicast_group_create_underlay(&internal_group_entry)
        .await
        .expect("Should create admin-scoped group")
        .into_inner();

    // Create external group that references the admin-scoped group
    let nat_target = types::ExternalNatTarget {
        internal_ip: "ff04::200".parse().unwrap(), // References admin-scoped group
        inner_mac: MacAddr::new(0x03, 0x00, 0x00, 0x00, 0x00, 0x03).into(),
        vni: 200.try_into().unwrap(),
    };

    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: "224.1.2.3".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding { nat_target },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(42) }, // This VLAN should be used by admin-scoped group
        sources: None,
    };

    let created_external = switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create external group with NAT target")
        .into_inner();

    assert_eq!(created_external.external_forwarding.vlan_id, Some(42));
    assert_eq!(
        created_external.internal_forwarding.nat_target.internal_ip,
        "ff04::200".parse::<UnderlayMulticastIpv6>().unwrap()
    );

    // Verify IPv4 route table has one entry for the VLAN group.
    // Route tables use simple destination address matching with
    // forward_vlan(vlan_id) action.
    let route_table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await
        .expect("Should dump IPv4 route table")
        .into_inner();
    let group_entries: Vec<_> = route_table
        .entries
        .iter()
        .filter(|e| e.keys.values().any(|v| v.contains("224.1.2.3")))
        .collect();
    assert_eq!(
        group_entries.len(),
        1,
        "Route table uses dst_addr only -> 1 entry per group"
    );
    // Verify the action is forward_vlan with VLAN 42
    assert!(
        group_entries[0]
            .action_args
            .get("vlan_id")
            .map(|v| v == "42")
            .unwrap_or(false),
        "Route entry should have forward_vlan(42) action"
    );

    // Verify NAT ingress table has a single entry keyed on the destination
    // address, regardless of the group's VLAN.
    let nat_table = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should dump NAT ingress table")
        .into_inner();
    assert_eq!(
        count_entries_for_ip(&nat_table.entries, "224.1.2.3"),
        1,
        "NAT table should have 1 entry per group (dst_addr only)"
    );

    // Verify the admin-scoped group now has access to the VLAN via NAT target
    // reference.
    let bitmap_table = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should clean up internal group")
        .into_inner();

    // Verify the admin-scoped group's bitmap entry has VLAN 42 from external
    // group propagation.
    let bitmap_entry = bitmap_table
        .entries
        .iter()
        .find(|entry| {
            entry.keys.get("mcast_external_grp")
                == Some(&created_admin.external_group_id.to_string())
        })
        .expect("Internal group bitmap entry should exist");
    assert_eq!(bitmap_entry.action, "set_decap_ports_and_vlan");
    assert_eq!(
        bitmap_entry.action_args.get("vlan_id").map(String::as_str),
        Some("42"),
    );

    let second_admin = switch
        .client
        .multicast_group_create_underlay(
            &types::MulticastGroupCreateUnderlayEntry {
                group_ip: "ff04::201".parse().unwrap(),
                ..internal_group_entry.clone()
            },
        )
        .await?
        .into_inner();

    let mut port_args = bitmap_entry.action_args.clone();
    port_args.remove("vlan_id");
    let mut update = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: external_group.internal_forwarding.clone(),
        external_forwarding: external_group.external_forwarding.clone(),
        sources: None,
    };

    for (target, vlan_id) in [
        (&second_admin, Some(42)),
        (&created_admin, None),
        (&created_admin, Some(42)),
    ] {
        update.internal_forwarding.nat_target.internal_ip = target.group_ip;
        update.external_forwarding.vlan_id = vlan_id;
        let updated = switch
            .client
            .multicast_group_update_external(
                &created_external.group_ip,
                &TEST_TAG,
                &update,
            )
            .await?
            .into_inner();
        assert_eq!(updated.external_group_id, target.external_group_id);
        assert_eq!(updated.internal_forwarding, update.internal_forwarding);
        assert_eq!(updated.external_forwarding.vlan_id, vlan_id);

        let bitmaps = switch
            .client
            .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
            .await?
            .into_inner();

        for group in [&created_admin, &second_admin] {
            let entry = bitmaps
                .entries
                .iter()
                .find(|entry| {
                    entry.keys.get("mcast_external_grp")
                        == Some(&group.external_group_id.to_string())
                })
                .unwrap();
            let group_vlan =
                if group.external_group_id == target.external_group_id {
                    vlan_id
                } else {
                    None
                };
            let mut expected_args = port_args.clone();
            let expected_action = match group_vlan {
                Some(vlan_id) => {
                    expected_args.insert("vlan_id".into(), vlan_id.to_string());
                    "set_decap_ports_and_vlan"
                }
                None => "set_decap_ports",
            };
            assert_eq!(entry.action, expected_action);
            assert_eq!(entry.action_args, expected_args);
        }
    }

    // Delete external group first since it references the internal group via
    // NAT target
    cleanup_test_group(switch, created_external.group_ip.into(), &TEST_TAG)
        .await
        .unwrap();

    let recreated = switch
        .client
        .multicast_group_create_external(
            &types::MulticastGroupCreateExternalEntry {
                external_forwarding: types::ExternalForwarding {
                    vlan_id: None,
                },
                ..external_group
            },
        )
        .await?
        .into_inner();
    assert_eq!(recreated.external_group_id, created_admin.external_group_id);
    assert_eq!(recreated.external_forwarding.vlan_id, None);

    let bitmaps = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await?
        .into_inner();
    let entry = bitmaps
        .entries
        .iter()
        .find(|entry| {
            entry.keys.get("mcast_external_grp")
                == Some(&created_admin.external_group_id.to_string())
        })
        .unwrap();
    assert_eq!(entry.action, "set_decap_ports");
    assert_eq!(entry.action_args, port_args);
    cleanup_test_group(switch, recreated.group_ip.into(), &TEST_TAG).await?;
    cleanup_test_group(switch, IpAddr::from(second_admin.group_ip), &TEST_TAG)
        .await?;
    cleanup_test_group(switch, IpAddr::from(created_admin.group_ip), &TEST_TAG)
        .await
}

#[tokio::test]
#[ignore]
async fn test_group_api_lifecycle() {
    let switch = &*get_switch().await;

    let egress1 = PhysPort(28);
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(egress1, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create IPv4 external group with NAT target referencing the underlay group
    let group_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan_id = 10;
    let nat_target = create_nat_target_ipv4();
    let external_create = types::MulticastGroupCreateExternalEntry {
        group_ip: group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding {
            vlan_id: Some(vlan_id),
        },
        sources: None,
    };

    let created = switch
        .client
        .multicast_group_create_external(&external_create)
        .await
        .expect("Should be able to create group")
        .into_inner();

    let external_group_id = created.external_group_id;

    assert_eq!(IpAddr::from(created.group_ip), IpAddr::V4(MULTICAST_TEST_IPV4));
    assert_eq!(created.tag, TEST_TAG.as_ref());
    assert_eq!(created.internal_forwarding.nat_target, nat_target.clone());
    assert_eq!(created.external_forwarding.vlan_id, Some(vlan_id));

    // Route table: 1 entry (dst_addr only, VLAN via action)
    let route_table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await
        .expect("Should dump route table")
        .into_inner();
    let route_entries: Vec<_> = route_table
        .entries
        .iter()
        .filter(|e| e.keys.values().any(|v| v.contains("224.0.1.0")))
        .collect();
    assert_eq!(
        route_entries.len(),
        1,
        "Route table should have 1 entry per group (dst_addr only)"
    );

    // NAT table: 1 entry per group (dst_addr only)
    let nat_table = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should dump NAT table")
        .into_inner();
    let nat_entries: Vec<_> = nat_table
        .entries
        .iter()
        .filter(|e| e.keys.values().any(|v| v.contains("224.0.1.0")))
        .collect();
    assert_eq!(
        nat_entries.len(),
        1,
        "NAT table should have 1 entry per group (dst_addr only)"
    );

    // Get all groups and verify our group is included
    let groups = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups");

    let found_in_list =
        groups.iter().any(|g| get_external_group_id(g) == external_group_id);
    assert!(found_in_list, "Created group should be in the list");

    // Get groups by tag
    let tagged_groups = switch
        .client
        .multicast_groups_list_by_tag_stream(&TEST_TAG, None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to get groups by tag");

    assert!(!tagged_groups.is_empty(), "Tagged group list should not be empty");
    let found_by_tag = tagged_groups
        .iter()
        .any(|g| get_external_group_id(g) == external_group_id);
    assert!(found_by_tag, "Created group should be found by tag");

    // Get the specific group
    let group = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to get group by ID");

    assert_eq!(get_external_group_id(&group[0]), external_group_id);
    assert_eq!(get_tag(&group[0]), TEST_TAG.as_ref());

    // Also test getting by IP address
    let group_by_ip = switch
        .client
        .multicast_group_get(&group_ip)
        .await
        .expect("Should be able to get group by IP");

    assert_eq!(
        get_external_group_id(&group_by_ip.into_inner()),
        external_group_id
    );

    // Update the group
    let updated_nat_target = types::ExternalNatTarget {
        internal_ip: MULTICAST_NAT_IP.try_into().unwrap(),
        inner_mac: MacAddr::from(MULTICAST_NAT_IP.derive_multicast_mac())
            .into(),
        vni: 200.try_into().unwrap(),
    };

    let external_update = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: updated_nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(20) },
        sources: None,
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &TEST_TAG,
            &external_update,
        )
        .await
        .expect("Should be able to update group")
        .into_inner();

    assert_eq!(updated.external_group_id, external_group_id);
    assert_eq!(updated.tag, TEST_TAG.as_ref());
    assert_eq!(updated.internal_forwarding.nat_target, updated_nat_target);
    assert_eq!(updated.external_forwarding.vlan_id, Some(20));
    assert_eq!(updated.sources, None);

    // Delete the group (must provide matching tag)
    switch
        .client
        .multicast_group_delete(&group_ip, &TEST_TAG)
        .await
        .expect("Should be able to delete group");

    // Verify group was deleted
    let result = switch
        .client
        .multicast_group_get(&group_ip)
        .await
        .expect_err("Should not be able to get deleted group");

    match result {
        Error::ErrorResponse(inner) => {
            assert_eq!(
                inner.status(),
                404,
                "Expected 404 Not Found status code"
            );
        }
        _ => panic!("Expected ErrorResponse when getting a deleted group"),
    }

    // Verify group no longer appears in the list
    let groups_after_delete = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups");

    // Check if the specific deleted group is still in the list
    let deleted_group_still_in_list =
        groups_after_delete.iter().any(|g| get_group_ip(g) == group_ip);
    assert!(
        !deleted_group_still_in_list,
        "Deleted group should not be in the list"
    );

    // Clean up the internal group (external was already deleted above)
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await.unwrap();
}

/// Tests tag validation behavior on multicast group deletion.
///
/// The tag parameter on delete serves as authorization:
/// - All groups have tags (auto-generated if not provided at creation)
/// - Deletion requires a matching tag for validation
/// - Mismatched tags result in a 400 Bad Request error
#[tokio::test]
#[ignore]
async fn test_multicast_del_tag_validation() -> TestResult {
    let switch = &*get_switch().await;

    // Setup: create internal admin-scoped group for NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(PhysPort(11), types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Test Case 1: Delete with mismatched tag should fail
    let tagged_group_ip = IpAddr::V4(Ipv4Addr::new(224, 0, 10, 1));
    let external_tagged = types::MulticastGroupCreateExternalEntry {
        group_ip: tagged_group_ip.try_into().unwrap(),
        tag: Some(TAG_A.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: create_nat_target_ipv4(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    switch
        .client
        .multicast_group_create_external(&external_tagged)
        .await
        .expect("Should create tagged group");

    // Attempt delete with wrong tag - should fail
    let wrong_tag_result =
        switch.client.multicast_group_delete(&tagged_group_ip, &TAG_B).await;

    match &wrong_tag_result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(
                resp.status(),
                400,
                "Wrong tag should return 400 Bad Request"
            );
            assert_eq!(
                resp.error_code.as_deref(),
                Some(MCAST_TAG_MISMATCH_ERROR_CODE)
            );
        }
        _ => panic!(
            "Expected ErrorResponse for tag mismatch, got: {:?}",
            wrong_tag_result
        ),
    }

    // Case: Empty string should fail client-side validation (schema enforces minLength: 1)
    assert!(
        "".parse::<MulticastTag>().is_err(),
        "Empty tag should fail client-side validation"
    );

    // Verify group still exists after failed delete attempts
    let group_still_exists =
        switch.client.multicast_group_get(&tagged_group_ip).await;
    assert!(
        group_still_exists.is_ok(),
        "Group should still exist after failed delete attempts"
    );

    // Case: Delete with correct tag should succeed
    switch
        .client
        .multicast_group_delete(&tagged_group_ip, &TAG_A)
        .await
        .expect("Should delete group with matching tag");

    // Verify group was deleted
    let deleted_result =
        switch.client.multicast_group_get(&tagged_group_ip).await;
    match deleted_result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(resp.status(), 404, "Deleted group should return 404");
        }
        _ => panic!("Expected 404 for deleted group"),
    }

    // Case: Create group without explicit tag (uses default generated tag)
    // then delete with the generated tag
    let auto_tagged_group_ip = IpAddr::V4(Ipv4Addr::new(224, 0, 10, 2));
    let external_auto_tagged = types::MulticastGroupCreateExternalEntry {
        group_ip: auto_tagged_group_ip.try_into().unwrap(),
        tag: None, // Will get auto-generated tag
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: create_nat_target_ipv4(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let created = switch
        .client
        .multicast_group_create_external(&external_auto_tagged)
        .await
        .expect("Should create group with auto-generated tag")
        .into_inner();

    // The group should have an auto-generated tag
    assert!(!created.tag.is_empty(), "Group should have auto-generated tag");
    let auto_tag: MulticastTag = created.tag.parse().unwrap();

    // Delete with correct auto-generated tag should succeed
    switch
        .client
        .multicast_group_delete(&auto_tagged_group_ip, &auto_tag)
        .await
        .expect("Should delete group with matching auto-generated tag");

    // Clean up internal group
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_tagged_groups_management() {
    let switch = &*get_switch().await;

    // Create multiple groups with the same tag
    let tag: MulticastTag = "test_tag_management".parse().unwrap();
    let internal_tag: MulticastTag =
        format!("{}_internal", tag).parse().unwrap();

    //  Create admin-scoped IPv6 internal group for actual replication
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&internal_tag),
        &[(PhysPort(11), types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let additional_internal_ips: [Ipv6Addr; 2] =
        ["ff04::2", "ff04::3"].map(|ip| ip.parse().unwrap());

    for internal_ip in additional_internal_ips {
        create_test_multicast_group(
            switch,
            IpAddr::V6(internal_ip),
            Some(&internal_tag),
            &[(PhysPort(11), types::Direction::Underlay)],
            None,
            types::ExternalForwarding { vlan_id: None },
            None,
        )
        .await;
    }

    let nat_target = create_nat_target_ipv4();
    let group_ip = IpAddr::V4(MULTICAST_TEST_IPV4);

    // Create first IPv4 external group (entry point only, no members)
    let external_group1 = types::MulticastGroupCreateExternalEntry {
        group_ip: group_ip.try_into().unwrap(),
        tag: Some(tag.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let created1 = switch
        .client
        .multicast_group_create_external(&external_group1)
        .await
        .expect("Should create first group")
        .into_inner();

    // Create second IPv4 external group (same tag, different IP)
    let external_group2 = types::MulticastGroupCreateExternalEntry {
        group_ip: "224.0.1.2".parse().unwrap(), // Different IP
        tag: Some(tag.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: types::ExternalNatTarget {
                internal_ip: additional_internal_ips[0].try_into().unwrap(),
                ..nat_target.clone()
            },
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let created2 = switch
        .client
        .multicast_group_create_external(&external_group2)
        .await
        .expect("Should create second group")
        .into_inner();

    // Create third IPv4 external group (different tag)
    let external_group3 = types::MulticastGroupCreateExternalEntry {
        group_ip: "224.0.1.3".parse().unwrap(), // Different IP
        tag: Some(TAG_DIFFERENT.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: types::ExternalNatTarget {
                internal_ip: additional_internal_ips[1].try_into().unwrap(),
                ..nat_target.clone()
            },
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let created3 = switch
        .client
        .multicast_group_create_external(&external_group3)
        .await
        .expect("Should create third group")
        .into_inner();

    // List groups by tag
    let tagged_groups = switch
        .client
        .multicast_groups_list_by_tag_stream(&tag, None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should list groups by tag");

    assert_eq!(tagged_groups.len(), 2, "Should find 2 groups with the tag");

    let group_ips: HashSet<_> =
        tagged_groups.iter().map(get_group_ip).collect();
    assert!(group_ips.contains(&IpAddr::from(created1.group_ip)));
    assert!(group_ips.contains(&IpAddr::from(created2.group_ip)));
    assert!(!group_ips.contains(&IpAddr::from(created3.group_ip)));

    // Delete all groups with the tag
    switch
        .client
        .multicast_reset_by_tag(&tag)
        .await
        .expect("Should delete all groups with tag");

    // Verify the groups with the tag are gone
    let remaining_groups = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should list remaining groups");

    let remaining_ips: HashSet<_> =
        remaining_groups.iter().map(get_group_ip).collect();
    assert!(!remaining_ips.contains(&IpAddr::from(created1.group_ip)));
    assert!(!remaining_ips.contains(&IpAddr::from(created2.group_ip)));
    assert!(remaining_ips.contains(&IpAddr::from(created3.group_ip)));

    cleanup_test_group(switch, IpAddr::from(created3.group_ip), &TAG_DIFFERENT)
        .await
        .unwrap();
    for internal_ip in [
        MULTICAST_NAT_IP,
        additional_internal_ips[0],
        additional_internal_ips[1],
    ] {
        cleanup_test_group(switch, IpAddr::V6(internal_ip), &internal_tag)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore]
async fn test_api_internal_ipv6_bifurcated_replication() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id1, link_id1) = switch.link_id(PhysPort(11)).unwrap();
    let (port_id2, link_id2) = switch.link_id(PhysPort(12)).unwrap();

    // Create admin-scoped IPv6 group with both external and underlay members
    let admin_scoped_group = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::100".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![
            types::MulticastGroupMember {
                port_id: port_id1.clone(),
                link_id: link_id1,
                direction: types::Direction::External,
            },
            types::MulticastGroupMember {
                port_id: port_id2.clone(),
                link_id: link_id2,
                direction: types::Direction::Underlay,
            },
        ],
    };

    let created = switch
        .client
        .multicast_group_create_underlay(&admin_scoped_group)
        .await
        .expect("Should create bifurcated admin-scoped group")
        .into_inner();

    assert_ne!(
        created.external_group_id, created.underlay_group_id,
        "Internal group should have different external and underlay group IDs"
    );
    assert!(
        created.external_group_id > 0,
        "External group ID should be allocated and non-zero"
    );
    assert!(
        created.underlay_group_id > 0,
        "Underlay group ID should be allocated and non-zero"
    );

    // Verify members are preserved
    assert_eq!(
        created.members.iter().collect::<HashSet<_>>(),
        admin_scoped_group.members.iter().collect::<HashSet<_>>(),
    );

    cleanup_test_group(switch, IpAddr::from(created.group_ip), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_api_internal_ipv6_underlay_only() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();

    // Create admin-local IPv6 group with only underlay members
    let underlay_only_group = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::200".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: port_id.clone(),
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let created = switch
        .client
        .multicast_group_create_underlay(&underlay_only_group)
        .await
        .expect("Should create underlay-only admin-local group")
        .into_inner();

    // Verify only underlay members
    assert_eq!(created.members.len(), 1);
    assert_eq!(created.members[0].direction, types::Direction::Underlay);

    cleanup_test_group(switch, IpAddr::from(created.group_ip), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_api_internal_ipv6_external_only() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();

    // Create admin-local IPv6 group with only external members
    let external_members_only_group =
        types::MulticastGroupCreateUnderlayEntry {
            group_ip: "ff04::300".parse().unwrap(),
            tag: Some(TEST_TAG.to_string()),
            members: vec![types::MulticastGroupMember {
                port_id: port_id.clone(),
                link_id,
                direction: types::Direction::External,
            }],
        };

    let created = switch
        .client
        .multicast_group_create_underlay(&external_members_only_group)
        .await
        .expect("Should create external members-only admin-scoped group")
        .into_inner();

    // Verify only external members
    assert_eq!(created.members.len(), 1);
    assert_eq!(created.members[0].direction, types::Direction::External);

    cleanup_test_group(switch, IpAddr::from(created.group_ip), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_api_invalid_combinations() -> TestResult {
    let switch = &*get_switch().await;

    // First create the internal admin-scoped group that will be the NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(PhysPort(26), types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // IPv4 with underlay members should fail
    let ipv4_with_underlay = types::MulticastGroupCreateExternalEntry {
        group_ip: "224.1.0.200".parse().unwrap(), // Avoid 224.0.0.0/24 reserved range
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: create_nat_target_ipv4(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    // This should succeed via external API (IPv4 groups are external-only)
    let created_ipv4 = switch
        .client
        .multicast_group_create_external(&ipv4_with_underlay)
        .await
        .expect("IPv4 external group should be created")
        .into_inner();

    let internal_multicast_ip2 = "ff04::2".parse().unwrap();
    create_test_multicast_group(
        switch,
        IpAddr::V6(internal_multicast_ip2),
        Some(&TEST_TAG),
        &[(PhysPort(26), types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Non-admin-scoped IPv6 should use external API
    let non_admin_ipv6 = types::MulticastGroupCreateExternalEntry {
        group_ip: "ff0e::400".parse().unwrap(), // Global scope, not admin-scoped
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: types::ExternalNatTarget {
                internal_ip: internal_multicast_ip2.try_into().unwrap(),
                ..create_nat_target_ipv6()
            },
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(20) },
        sources: None,
    };

    let created_non_admin = switch
        .client
        .multicast_group_create_external(&non_admin_ipv6)
        .await
        .expect("Non-admin-scoped IPv6 should use external API")
        .into_inner();

    assert!("ff04::500".parse::<ExternalMulticastIp>().is_err());

    cleanup_test_group(switch, created_ipv4.group_ip.into(), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, created_non_admin.group_ip.into(), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, IpAddr::V6(internal_multicast_ip2), &TEST_TAG)
        .await
}

#[tokio::test]
#[ignore]
async fn test_ipv4_multicast_invalid_destination_mac() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);

    // Create admin-scoped IPv6 multicast group for underlay replication
    // This group handles replication within the rack infrastructure
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);

    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(egress1, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create IPv4 external multicast group with NAT target
    // This group handles external traffic and references the underlay group via NAT target
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();

    let ipv4_addr = match multicast_ip {
        IpAddr::V4(addr) => addr,
        _ => panic!("Expected IPv4 address"),
    };

    let src_ip = "192.168.1.10";
    let src_port = 3333;
    let dst_port = 4444;

    // Create an INVALID multicast MAC address - doesn't follow RFC 1112
    // Using a unicast MAC instead of the proper multicast MAC
    let invalid_mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);

    let src_endpoint = Endpoint::L4(L4Endpoint {
        mac: src_mac,
        ip: src_ip.parse().unwrap(),
        port: src_port,
    });

    let dst_endpoint = Endpoint::L4(L4Endpoint {
        mac: invalid_mac,
        ip: ipv4_addr.into(),
        port: dst_port,
    });

    // Generate packet with invalid MAC
    let to_send = common::gen_udp_packet(src_endpoint, dst_endpoint);

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    // Expect no output packets (invalid MAC should be dropped)
    let expected_pkts = vec![];

    let ctr_baseline =
        switch.get_counter("multicast_invalid_mac", None).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "multicast_invalid_mac",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    // Cleanup: Remove both external IPv4 group and underlay IPv6 group
    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv6_multicast_invalid_destination_mac() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);

    // Create admin-scoped IPv6 multicast group
    let multicast_ip = IpAddr::V6("ff04::300".parse().unwrap()); // Admin-scoped

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[(egress1, types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();

    let ipv6_addr = match multicast_ip {
        IpAddr::V6(addr) => addr,
        _ => panic!("Expected IPv6 address"),
    };

    // Create an INVALID multicast MAC address - doesn't follow RFC 2464
    // Using a unicast MAC instead of the proper 33:33:xx:xx:xx:xx format
    let invalid_mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);

    let src_endpoint = Endpoint::L4(L4Endpoint {
        mac: src_mac,
        ip: "2001:db8::1".parse().unwrap(),
        port: 3333,
    });

    let dst_endpoint = Endpoint::L4(L4Endpoint {
        mac: invalid_mac,
        ip: ipv6_addr.into(),
        port: 4444,
    });

    // Generate packet with invalid MAC
    let to_send = common::gen_udp_packet(src_endpoint, dst_endpoint);

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    // Expect no output packets (invalid MAC should be dropped)
    let expected_pkts = vec![];

    let ctr_baseline =
        switch.get_counter("multicast_invalid_mac", None).await.unwrap();

    let port_label_ingress = switch.port_label(ingress).unwrap();

    // Check the Multicast_Drop counter baseline for the ingress port
    let drop_mcast_baseline = switch
        .get_counter(&port_label_ingress, Some("multicast_drop"))
        .await
        .unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "multicast_invalid_mac",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    // Verify that the Multicast_Drop counter also incremented
    check_counter_incremented(
        switch,
        &port_label_ingress,
        drop_mcast_baseline,
        1,
        Some("multicast_drop"),
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_ttl_zero() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);

    // First create the internal admin-scoped group that will be the NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(egress1, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create IPv4 multicast group with two egress ports
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();

    let src_ip = "192.168.1.20";
    let src_port = 4444;
    let dst_port = 5555;

    let mut to_send = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Set TTL to 0 (should be dropped)
    ipv4::Ipv4Hdr::adjust_ttl(&mut to_send, -255); // Set to 0

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    // Expect no output packets (should be dropped due to TTL=0)
    let expected_pkts = vec![];

    let ctr_baseline =
        switch.get_counter("ipv4_ttl_invalid", None).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "ipv4_ttl_invalid",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_ttl_one() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);

    // First create the internal admin-scoped group that will be the NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(egress1, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create IPv4 multicast group with two egress ports
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let src_ip = "192.168.1.20";
    let src_port = 4444;
    let dst_port = 5555;

    let mut to_send = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Set TTL to 1 - this should be dropped for multicast
    // because the switch decrements it to 0 during processing
    ipv4::Ipv4Hdr::adjust_ttl(&mut to_send, -254); // Set to 1

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    // Expect no output packets (should be dropped due to TTL=1)
    let expected_pkts = vec![];

    let ctr_baseline =
        switch.get_counter("multicast_ttl_exceeded", None).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "multicast_ttl_exceeded",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv4_multicast_basic_replication_nat_ingress() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(19);

    // Create admin-scoped IPv6 multicast group for underlay replication
    // This handles the actual packet replication within the rack infrastructure
    // after NAT ingress processing
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let underlay_members = [
        (egress1, types::Direction::Underlay),
        (egress3, types::Direction::Underlay),
    ];
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &underlay_members,
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create IPv4 external multicast group with NAT target
    // This group handles external traffic and references the underlay group via NAT target
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan = Some(10);

    let external_members = [
        (egress1, types::Direction::External),
        (egress2, types::Direction::External),
    ];
    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &external_members,
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: vlan },
        None,
    )
    .await;

    let (port_id1, link_id1) = switch.link_id(egress1).unwrap();
    let (port_id3, link_id3) = switch.link_id(egress3).unwrap();
    let port_mac1 = switch.get_port_mac(egress1).unwrap();
    let port_mac3 = switch.get_port_mac(egress3).unwrap();

    // Set MAC addresses for rewriting
    switch
        .client
        .link_mac_set(&port_id1, &link_id1, &port_mac1.into())
        .await
        .expect("Should set link MAC");
    switch
        .client
        .link_mac_set(&port_id3, &link_id3, &port_mac3.into())
        .await
        .expect("Should set link MAC");

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let src_ip = "192.168.1.10";
    let src_port = 3333;
    let dst_port = 4444;

    // The ingress VLAN (20) differs from the group's (10). NAT ingress
    // matches on the destination IP, meaning that the packet is still
    // admitted, and the ingress tag isn't preserved into the encapsulated
    // frame.
    //
    // See oxidecomputer/sidecar-lite#152 (discussion_r4317211007).
    let to_send = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(20),
    );

    let to_recv1 = prepare_expected_pkt(
        switch,
        &to_send,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );
    let to_recv2 = prepare_expected_pkt(
        switch,
        &to_send,
        vlan,
        get_nat_target(&created_group),
        egress3,
    );

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    let expected_pkts = vec![
        TestPacket { packet: Arc::new(to_recv1), port: egress1 },
        TestPacket { packet: Arc::new(to_recv2), port: egress3 },
    ];

    let port_label_ingress = switch.port_label(ingress).unwrap();

    let ctr_baseline_ingress =
        switch.get_counter(&port_label_ingress, Some("ingress")).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        &port_label_ingress,
        ctr_baseline_ingress,
        1,
        Some("ingress"),
    )
    .await
    .unwrap();

    // Cleanup external first, then internal
    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

/// Returns a deparsed copy of the packet without any VLAN header.
fn deparse_without_vlan(pkt: &Packet) -> anyhow::Result<Vec<u8>> {
    if pkt.hdrs.eth_hdr.is_none_or(|hdr| hdr.eth_8021q.is_none()) {
        return Ok(pkt.deparse()?.to_vec());
    }

    let mut copy = pkt.clone();
    copy.hdrs.eth_hdr.as_mut().unwrap().eth_8021q = None;
    Ok(copy.deparse()?.to_vec())
}

#[tokio::test]
#[ignore]
async fn test_encapped_multicast_geneve_mcast_tag_to_external_members()
-> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    //  Create admin-scoped IPv6 group for actual replication first
    // This group uses the MULTICAST_NAT_IP address that the external group will reference
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let replication_members = [
        (egress1, types::Direction::External),
        (egress2, types::Direction::External),
    ];
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &replication_members,
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create IPv4 external multicast group with NAT target (no members)
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan = Some(10);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: vlan },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let src_ip = "192.168.1.10";
    let src_port = 3333;
    let dst_port = 4444;

    // Create the original packet
    let og_pkt = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Modify the original packet to set the multicast tag, Vlan ID,
    // decrement the ttl/hlim, and update the desination MAC to the
    // Egress port MAC
    let expected_pkt1 =
        prepare_expected_pkt(switch, &og_pkt, vlan, None, egress1);

    let expected_pkt2 =
        prepare_expected_pkt(switch, &og_pkt, vlan, None, egress2);

    // Use same NAT target as the one used in the original packet
    let nat_target = create_nat_target_ipv4();

    // Create the Geneve packet with mcast_tag = 0
    // According to mcast_tag_check table, when geneve.isValid() is true and
    // mcast_tag is 0, it should invalidate the underlay group and set decap
    let geneve_pkt = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        0, // mcast_tag = 0
        &self::deparse_without_vlan(&og_pkt)?,
    );

    let test_pkt = TestPacket { packet: Arc::new(geneve_pkt), port: ingress };

    // We expect the packet to be decapsulated and forwarded to both egress
    // ports
    let expected_pkts = vec![
        TestPacket { packet: Arc::new(expected_pkt1), port: egress1 },
        TestPacket { packet: Arc::new(expected_pkt2), port: egress2 },
    ];

    let port_label_ingress = switch.port_label(ingress).unwrap();
    let port_label_egress1 = switch.port_label(egress1).unwrap();
    let port_label_egress2 = switch.port_label(egress2).unwrap();

    let ctr_baseline_ingress =
        switch.get_counter(&port_label_ingress, Some("ingress")).await.unwrap();
    let ctr_baseline_external_egress1 = switch
        .get_counter(&port_label_egress1, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_external_egress2 = switch
        .get_counter(&port_label_egress2, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_underlay_egress1 = switch
        .get_counter(&port_label_egress1, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_underlay_egress2 = switch
        .get_counter(&port_label_egress2, Some("multicast_underlay"))
        .await
        .unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        &port_label_ingress,
        ctr_baseline_ingress,
        1,
        Some("ingress"),
    )
    .await
    .unwrap();

    // Decapped replicas to external members must be attributed to the
    // external counter, not the underlay one.
    check_counter_incremented(
        switch,
        &port_label_egress1,
        ctr_baseline_external_egress1,
        1,
        Some("multicast_external"),
    )
    .await
    .unwrap();
    check_counter_incremented(
        switch,
        &port_label_egress2,
        ctr_baseline_external_egress2,
        1,
        Some("multicast_external"),
    )
    .await
    .unwrap();

    let ctr_underlay_egress1 = switch
        .get_counter(&port_label_egress1, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_underlay_egress2 = switch
        .get_counter(&port_label_egress2, Some("multicast_underlay"))
        .await
        .unwrap();
    assert_eq!(
        ctr_underlay_egress1, ctr_baseline_underlay_egress1,
        "decapped replicas must not hit the underlay counter"
    );
    assert_eq!(
        ctr_underlay_egress2, ctr_baseline_underlay_egress2,
        "decapped replicas must not hit the underlay counter"
    );

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, MULTICAST_NAT_IP.into(), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_encapped_multicast_geneve_mcast_tag_to_underlay_members()
-> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress3 = PhysPort(19);
    let egress4 = PhysPort(20);

    //  Create admin-scoped IPv6 group for underlay replication first
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress3, types::Direction::Underlay),
            (egress4, types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create IPv4 external multicast group with NAT target (no members)
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let src_ip = "192.168.1.10";
    let src_port = 3333;
    let dst_port = 4444;

    // Create the original packet
    let og_pkt = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Emulate Nat Target from previous packet in the chain.
    let nat_target = create_nat_target_ipv6();

    let geneve_src = L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into());
    let geneve_dst = L3Endpoint::new(
        Ipv6Addr::from(nat_target.internal_ip).derive_multicast_mac().into(),
        nat_target.internal_ip.into(),
    );

    // Create the Geneve packet with mcast_tag = 1
    // According to mcast_tag_check table, when geneve.isValid() is true and
    // mcast_tag is 1, it should invalidate the external group and not decap
    let geneve_pkt = common::gen_geneve_packet_with_mcast_tag(
        geneve_src,
        geneve_dst,
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        1, // mcast_tag = 1
        &self::deparse_without_vlan(&og_pkt)?,
    );

    let test_pkt =
        TestPacket { packet: Arc::new(geneve_pkt.clone()), port: ingress };

    // Vlan should be stripped and we only replicate to underlay ports
    let recv_pkt1 =
        prepare_expected_pkt(switch, &geneve_pkt, None, None, egress3);
    let recv_pkt2 =
        prepare_expected_pkt(switch, &geneve_pkt, None, None, egress4);

    // We expect the packet not be decapped and forwarded to both egress
    // ports
    let expected_pkts = vec![
        TestPacket { packet: Arc::new(recv_pkt1), port: egress3 },
        TestPacket { packet: Arc::new(recv_pkt2), port: egress4 },
    ];

    let port_label_ingress = switch.port_label(ingress).unwrap();
    let port_label_egress3 = switch.port_label(egress3).unwrap();
    let port_label_egress4 = switch.port_label(egress4).unwrap();

    let ctr_baseline_ingress =
        switch.get_counter(&port_label_ingress, Some("ingress")).await.unwrap();
    let ctr_baseline_underlay_egress3 = switch
        .get_counter(&port_label_egress3, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_underlay_egress4 = switch
        .get_counter(&port_label_egress4, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_external_egress3 = switch
        .get_counter(&port_label_egress3, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_external_egress4 = switch
        .get_counter(&port_label_egress4, Some("multicast_external"))
        .await
        .unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        &port_label_ingress,
        ctr_baseline_ingress,
        1,
        Some("ingress"),
    )
    .await
    .unwrap();

    // Encapped replicas to underlay members increment the underlay counter.
    check_counter_incremented(
        switch,
        &port_label_egress3,
        ctr_baseline_underlay_egress3,
        1,
        Some("multicast_underlay"),
    )
    .await
    .unwrap();
    check_counter_incremented(
        switch,
        &port_label_egress4,
        ctr_baseline_underlay_egress4,
        1,
        Some("multicast_underlay"),
    )
    .await
    .unwrap();

    let ctr_external_egress3 = switch
        .get_counter(&port_label_egress3, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_external_egress4 = switch
        .get_counter(&port_label_egress4, Some("multicast_external"))
        .await
        .unwrap();
    assert_eq!(
        ctr_external_egress3, ctr_baseline_external_egress3,
        "underlay-tagged replicas must not hit the external counter"
    );
    assert_eq!(
        ctr_external_egress4, ctr_baseline_external_egress4,
        "underlay-tagged replicas must not hit the external counter"
    );

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, MULTICAST_NAT_IP.into(), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_encapped_multicast_geneve_mcast_tag_to_underlay_and_external_members()
-> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(19);
    let egress4 = PhysPort(20);

    //  Create admin-scoped IPv6 group for bifurcated replication first
    // This group has both External and Underlay direction members
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
            (egress3, types::Direction::Underlay),
            (egress4, types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create IPv4 external multicast group with NAT target (no members)
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan = Some(10);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: vlan },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let src_ip = "192.168.1.10";
    let src_port = 3333;
    let dst_port = 4444;

    // Create the original packet
    let og_pkt = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Emulate Nat Target from previous packet in the chain.
    let nat_target = create_nat_target_ipv6();

    // Create the Geneve packet with mcast_tag = 2
    // According to mcast_tag_check table, when geneve.isValid() is true and
    // mcast_tag is 2, it should not invalidate any group, decapping only the
    // external group(s)
    let geneve_pkt = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        2, // mcast_tag = 2
        &self::deparse_without_vlan(&og_pkt)?,
    );

    let test_pkt =
        TestPacket { packet: Arc::new(geneve_pkt.clone()), port: ingress };

    // External ports should be replicated with Vlan information
    let recv_pkt1 = prepare_expected_pkt(switch, &og_pkt, vlan, None, egress1);

    let recv_pkt2 = prepare_expected_pkt(switch, &og_pkt, vlan, None, egress2);

    // Vlan should be stripped when we replicate to underlay ports
    let recv_pkt3 =
        prepare_expected_pkt(switch, &geneve_pkt, None, None, egress3);
    let recv_pkt4 =
        prepare_expected_pkt(switch, &geneve_pkt, None, None, egress4);

    // We expect 2 packets to be decapped and forwarded to external ports
    // and 2 packets to be forwarded to underlay ports (still encapped)
    let expected_pkts = vec![
        TestPacket { packet: Arc::new(recv_pkt1), port: egress1 },
        TestPacket { packet: Arc::new(recv_pkt2), port: egress2 },
        TestPacket { packet: Arc::new(recv_pkt3), port: egress3 },
        TestPacket { packet: Arc::new(recv_pkt4), port: egress4 },
    ];

    let port_label_ingress = switch.port_label(ingress).unwrap();
    let port_label_egress1 = switch.port_label(egress1).unwrap();
    let port_label_egress2 = switch.port_label(egress2).unwrap();
    let port_label_egress3 = switch.port_label(egress3).unwrap();
    let port_label_egress4 = switch.port_label(egress4).unwrap();

    let ctr_baseline_ingress =
        switch.get_counter(&port_label_ingress, Some("ingress")).await.unwrap();
    let ctr_baseline_underlay_egress1 = switch
        .get_counter(&port_label_egress1, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_underlay_egress2 = switch
        .get_counter(&port_label_egress2, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_underlay_egress3 = switch
        .get_counter(&port_label_egress3, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_underlay_egress4 = switch
        .get_counter(&port_label_egress4, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_external_egress1 = switch
        .get_counter(&port_label_egress1, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_external_egress2 = switch
        .get_counter(&port_label_egress2, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_external_egress3 = switch
        .get_counter(&port_label_egress3, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_external_egress4 = switch
        .get_counter(&port_label_egress4, Some("multicast_external"))
        .await
        .unwrap();

    let userspace_table = Some("multicast_userspace");
    let mut userspace_baselines = Vec::new();
    for label in [
        port_label_egress1.as_str(),
        port_label_egress2.as_str(),
        port_label_egress3.as_str(),
        port_label_egress4.as_str(),
    ] {
        let baseline = switch.get_counter(label, userspace_table).await?;
        userspace_baselines.push((label, baseline));
    }

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        &port_label_ingress,
        ctr_baseline_ingress,
        1,
        Some("ingress"),
    )
    .await
    .unwrap();

    // Still-encapsulated replicas to underlay members count as underlay,
    // not external, for UNDERLAY_EXTERNAL tagged groups.
    check_counter_incremented(
        switch,
        &port_label_egress3,
        ctr_baseline_underlay_egress3,
        1,
        Some("multicast_underlay"),
    )
    .await
    .unwrap();
    check_counter_incremented(
        switch,
        &port_label_egress4,
        ctr_baseline_underlay_egress4,
        1,
        Some("multicast_underlay"),
    )
    .await
    .unwrap();

    // Decapped replicas to external members count as external.
    check_counter_incremented(
        switch,
        &port_label_egress1,
        ctr_baseline_external_egress1,
        1,
        Some("multicast_external"),
    )
    .await
    .unwrap();
    check_counter_incremented(
        switch,
        &port_label_egress2,
        ctr_baseline_external_egress2,
        1,
        Some("multicast_external"),
    )
    .await
    .unwrap();

    let ctr_external_egress3 = switch
        .get_counter(&port_label_egress3, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_external_egress4 = switch
        .get_counter(&port_label_egress4, Some("multicast_external"))
        .await
        .unwrap();
    assert_eq!(
        ctr_external_egress3, ctr_baseline_external_egress3,
        "underlay replicas must not hit the external counter"
    );
    assert_eq!(
        ctr_external_egress4, ctr_baseline_external_egress4,
        "underlay replicas must not hit the external counter"
    );

    let ctr_underlay_egress1 = switch
        .get_counter(&port_label_egress1, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_underlay_egress2 = switch
        .get_counter(&port_label_egress2, Some("multicast_underlay"))
        .await
        .unwrap();
    assert_eq!(
        ctr_underlay_egress1, ctr_baseline_underlay_egress1,
        "decapped replicas must not hit the underlay counter"
    );
    assert_eq!(
        ctr_underlay_egress2, ctr_baseline_underlay_egress2,
        "decapped replicas must not hit the underlay counter"
    );

    check_counters_unchanged(switch, &userspace_baselines, userspace_table)
        .await?;

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, MULTICAST_NAT_IP.into(), &TEST_TAG).await
}

fn build_inner_ttl_geneve_pkt(
    external_ip: IpAddr,
    src_mac: MacAddr,
    vlan: Option<u16>,
    nat_target: &types::ExternalNatTarget,
    inner_ttl: u8,
    mcast_tag: u8,
    inner_eth: bool,
) -> (packet::Packet, packet::Packet) {
    let src_port = 3333;
    let dst_port = 4444;

    let og_pkt = match external_ip {
        IpAddr::V4(_) => {
            let mut pkt = create_ipv4_multicast_packet(
                external_ip,
                src_mac,
                "192.168.1.10",
                src_port,
                dst_port,
                vlan,
            );
            let current = pkt.hdrs.ipv4_hdr.as_ref().unwrap().ipv4_ttl;
            ipv4::Ipv4Hdr::adjust_ttl(
                &mut pkt,
                i16::from(inner_ttl) - i16::from(current),
            );
            pkt
        }
        IpAddr::V6(_) => {
            let mut pkt = create_ipv6_multicast_packet(
                external_ip,
                src_mac,
                "2001:db8::1",
                src_port,
                dst_port,
                vlan,
            );
            let current = pkt.hdrs.ipv6_hdr.as_ref().unwrap().ipv6_hop_lim;
            ipv6::Ipv6Hdr::adjust_hlim(
                &mut pkt,
                i16::from(inner_ttl) - i16::from(current),
            );
            pkt
        }
    };

    let (payload, ether_type) = if inner_eth {
        (self::deparse_without_vlan(&og_pkt).unwrap(), eth::ETHER_ETHER)
    } else {
        let eth_hdr_len = og_pkt.hdrs.eth_hdr.as_ref().unwrap().hdr_len();
        let ether_type = match external_ip {
            IpAddr::V4(_) => eth::ETHER_IPV4,
            IpAddr::V6(_) => eth::ETHER_IPV6,
        };
        (og_pkt.deparse().unwrap()[eth_hdr_len..].to_vec(), ether_type)
    };

    let mut geneve_pkt = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        mcast_tag,
        &payload,
    );
    if ether_type != eth::ETHER_ETHER {
        geneve_pkt.hdrs.geneve_hdr.as_mut().unwrap().protocol = ether_type;
    }
    udp::UdpHdr::update_checksum(&mut geneve_pkt);

    (og_pkt, geneve_pkt)
}

async fn run_bifurcated_inner_ttl_test(
    switch: &Switch,
    external_ip: IpAddr,
    inner_ttl: u8,
    drop_label: Option<&str>,
    inner_eth: bool,
) -> TestResult {
    let ingress = PhysPort(10);
    let egress_external = PhysPort(15);
    let egress_underlay = PhysPort(19);

    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress_external, types::Direction::External),
            (egress_underlay, types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let vlan = Some(10);
    let nat_target = match external_ip {
        IpAddr::V4(_) => create_nat_target_ipv4(),
        IpAddr::V6(_) => create_nat_target_ipv6(),
    };

    let created_group = create_test_multicast_group(
        switch,
        external_ip,
        Some(&TEST_TAG),
        &[],
        Some(nat_target.clone()),
        types::ExternalForwarding { vlan_id: vlan },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let (og_pkt, geneve_pkt) = build_inner_ttl_geneve_pkt(
        external_ip,
        src_mac,
        vlan,
        &nat_target,
        inner_ttl,
        2,
        inner_eth,
    );

    let test_pkt =
        TestPacket { packet: Arc::new(geneve_pkt.clone()), port: ingress };

    let underlay_pkt =
        prepare_expected_pkt(switch, &geneve_pkt, None, None, egress_underlay);

    let mut expected_pkts = Vec::new();
    if drop_label.is_none() {
        let external_pkt =
            prepare_expected_pkt(switch, &og_pkt, vlan, None, egress_external);
        expected_pkts.push(TestPacket {
            packet: Arc::new(external_pkt),
            port: egress_external,
        });
    }
    expected_pkts.push(TestPacket {
        packet: Arc::new(underlay_pkt),
        port: egress_underlay,
    });

    let port_label_external = switch.port_label(egress_external).unwrap();
    let port_label_underlay = switch.port_label(egress_underlay).unwrap();

    let ctr_baseline_external = switch
        .get_counter(&port_label_external, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_underlay = switch
        .get_counter(&port_label_underlay, Some("multicast_underlay"))
        .await
        .unwrap();
    let ctr_baseline_drop_port = switch
        .get_counter(&port_label_external, Some("egress_drop_port"))
        .await
        .unwrap();
    let ctr_baseline_drop_reason = match drop_label {
        Some(label) => {
            switch.get_counter(label, Some("egress_drop_reason")).await.unwrap()
        }
        None => 0,
    };

    let matched =
        switch.packet_test_matched(vec![test_pkt], expected_pkts).unwrap();
    let underlay_got =
        matched.iter().find(|p| p.port == egress_underlay).unwrap();
    assert_eq!(
        underlay_got.packet.body, geneve_pkt.body,
        "underlay replica must carry the unmodified inner frame"
    );

    check_counter_incremented(
        switch,
        &port_label_underlay,
        ctr_baseline_underlay,
        1,
        Some("multicast_underlay"),
    )
    .await
    .unwrap();

    match drop_label {
        Some(label) => {
            check_counter_incremented(
                switch,
                label,
                ctr_baseline_drop_reason,
                1,
                Some("egress_drop_reason"),
            )
            .await
            .unwrap();
            check_counter_incremented(
                switch,
                &port_label_external,
                ctr_baseline_drop_port,
                1,
                Some("egress_drop_port"),
            )
            .await
            .unwrap();

            let ctr_external = switch
                .get_counter(&port_label_external, Some("multicast_external"))
                .await
                .unwrap();
            assert_eq!(
                ctr_external, ctr_baseline_external,
                "dropped external replica must not hit the external counter"
            );
        }
        None => {
            check_counter_incremented(
                switch,
                &port_label_external,
                ctr_baseline_external,
                1,
                Some("multicast_external"),
            )
            .await
            .unwrap();

            let ctr_drop_port = switch
                .get_counter(&port_label_external, Some("egress_drop_port"))
                .await
                .unwrap();
            assert_eq!(
                ctr_drop_port, ctr_baseline_drop_port,
                "forwarded external replica must not be counted as dropped"
            );
        }
    }

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, MULTICAST_NAT_IP.into(), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v4_zero() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        0,
        Some("multicast_ttl_exceeded"),
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v4_one() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        1,
        Some("multicast_ttl_exceeded"),
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v4_two() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        2,
        None,
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v6_zero() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        0,
        Some("multicast_ttl_exceeded"),
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v6_one() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        1,
        Some("multicast_ttl_exceeded"),
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v6_two() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        2,
        None,
        false,
    )
    .await
}

async fn run_external_only_inner_ttl_test(
    switch: &Switch,
    external_ip: IpAddr,
    inner_ttl: u8,
    expect_drop: bool,
    inner_eth: bool,
) -> TestResult {
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let vlan = Some(10);
    let nat_target = match external_ip {
        IpAddr::V4(_) => create_nat_target_ipv4(),
        IpAddr::V6(_) => create_nat_target_ipv6(),
    };

    let created_group = create_test_multicast_group(
        switch,
        external_ip,
        Some(&TEST_TAG),
        &[],
        Some(nat_target.clone()),
        types::ExternalForwarding { vlan_id: vlan },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let (og_pkt, geneve_pkt) = build_inner_ttl_geneve_pkt(
        external_ip,
        src_mac,
        vlan,
        &nat_target,
        inner_ttl,
        0,
        inner_eth,
    );

    let test_pkt = TestPacket { packet: Arc::new(geneve_pkt), port: ingress };

    let expected_pkts = if expect_drop {
        Vec::new()
    } else {
        vec![
            TestPacket {
                packet: Arc::new(prepare_expected_pkt(
                    switch, &og_pkt, vlan, None, egress1,
                )),
                port: egress1,
            },
            TestPacket {
                packet: Arc::new(prepare_expected_pkt(
                    switch, &og_pkt, vlan, None, egress2,
                )),
                port: egress2,
            },
        ]
    };

    let port_label_ingress = switch.port_label(ingress).unwrap();
    let port_label_egress1 = switch.port_label(egress1).unwrap();
    let port_label_egress2 = switch.port_label(egress2).unwrap();

    let ctr_baseline_drop_reason =
        switch.get_counter("multicast_ttl_exceeded", None).await.unwrap();
    let ctr_baseline_drop_port = switch
        .get_counter(&port_label_ingress, Some("ingress_drop_port"))
        .await
        .unwrap();
    let ctr_baseline_external_egress1 = switch
        .get_counter(&port_label_egress1, Some("multicast_external"))
        .await
        .unwrap();
    let ctr_baseline_external_egress2 = switch
        .get_counter(&port_label_egress2, Some("multicast_external"))
        .await
        .unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    if expect_drop {
        check_counter_incremented(
            switch,
            "multicast_ttl_exceeded",
            ctr_baseline_drop_reason,
            1,
            None,
        )
        .await
        .unwrap();
        check_counter_incremented(
            switch,
            &port_label_ingress,
            ctr_baseline_drop_port,
            1,
            Some("ingress_drop_port"),
        )
        .await
        .unwrap();

        let ctr_external_egress1 = switch
            .get_counter(&port_label_egress1, Some("multicast_external"))
            .await
            .unwrap();
        let ctr_external_egress2 = switch
            .get_counter(&port_label_egress2, Some("multicast_external"))
            .await
            .unwrap();
        assert_eq!(
            ctr_external_egress1, ctr_baseline_external_egress1,
            "dropped packet must not be replicated to external members"
        );
        assert_eq!(
            ctr_external_egress2, ctr_baseline_external_egress2,
            "dropped packet must not be replicated to external members"
        );
    } else {
        check_counter_incremented(
            switch,
            &port_label_egress1,
            ctr_baseline_external_egress1,
            1,
            Some("multicast_external"),
        )
        .await
        .unwrap();
        check_counter_incremented(
            switch,
            &port_label_egress2,
            ctr_baseline_external_egress2,
            1,
            Some("multicast_external"),
        )
        .await
        .unwrap();

        let ctr_drop_reason =
            switch.get_counter("multicast_ttl_exceeded", None).await.unwrap();
        assert_eq!(
            ctr_drop_reason, ctr_baseline_drop_reason,
            "forwarded packet must not be counted as a TTL drop"
        );
    }

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, MULTICAST_NAT_IP.into(), &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v4_zero() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        0,
        true,
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v4_one() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        1,
        true,
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v4_two() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        2,
        false,
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v6_zero() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        0,
        true,
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v6_one() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        1,
        true,
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v6_two() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        2,
        false,
        false,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v4_eth_one() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        1,
        Some("multicast_ttl_exceeded"),
        true,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v6_eth_one() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        1,
        Some("multicast_ttl_exceeded"),
        true,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v4_eth_one() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        1,
        true,
        true,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v6_eth_one() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        1,
        true,
        true,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v4_eth_two() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        2,
        None,
        true,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_bifurcated_v6_eth_two() -> TestResult {
    let switch = &*get_switch().await;
    run_bifurcated_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        2,
        None,
        true,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v4_eth_two() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V4(MULTICAST_TEST_IPV4),
        2,
        false,
        true,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_inner_ttl_external_v6_eth_two() -> TestResult {
    let switch = &*get_switch().await;
    run_external_only_inner_ttl_test(
        switch,
        IpAddr::V6(MULTICAST_TEST_IPV6),
        2,
        false,
        true,
    )
    .await
}

const USERSPACE_SC_EGRESS: PhysPort = PhysPort(23);

async fn packet_test_userspace_mcast(
    switch: &Switch,
    send: TestPacket,
    expected: Vec<TestPacket>,
    sc_egress: PhysPort,
    link_local: bool,
) -> TestResult {
    let label = switch.port_label(sc_egress).unwrap();
    let mcast = switch.get_counter(&label, Some("multicast")).await?;
    let link_local_mcast =
        switch.get_counter(&label, Some("multicast_link_local")).await?;
    let external_mcast =
        switch.get_counter(&label, Some("multicast_external")).await?;
    let underlay_mcast =
        switch.get_counter(&label, Some("multicast_underlay")).await?;
    let userspace_mcast =
        switch.get_counter(&label, Some("multicast_userspace")).await?;
    let ucast = switch.get_counter(&label, Some("unicast")).await?;
    let fw_from_user =
        switch.get_counter("fw_from_user", Some("service")).await?;

    switch.packet_test(vec![send], expected)?;

    check_counter_incremented(
        switch,
        "fw_from_user",
        fw_from_user,
        1,
        Some("service"),
    )
    .await?;
    check_counter_incremented(switch, &label, mcast, 1, Some("multicast"))
        .await?;

    let (counted, uncounted) = if link_local {
        (
            (link_local_mcast, "multicast_link_local"),
            (userspace_mcast, "multicast_userspace"),
        )
    } else {
        (
            (userspace_mcast, "multicast_userspace"),
            (link_local_mcast, "multicast_link_local"),
        )
    };
    check_counter_incremented(switch, &label, counted.0, 1, Some(counted.1))
        .await?;
    check_counter_unchanged(switch, &label, uncounted.0, Some(uncounted.1))
        .await?;
    check_counter_unchanged(switch, &label, ucast, Some("unicast")).await?;
    check_counter_unchanged(
        switch,
        &label,
        external_mcast,
        Some("multicast_external"),
    )
    .await?;
    check_counter_unchanged(
        switch,
        &label,
        underlay_mcast,
        Some("multicast_underlay"),
    )
    .await?;

    Ok(())
}

async fn run_userspace_multicast_forward_test(
    switch: &Switch,
    to_send: packet::Packet,
    nat_target: types::ExternalNatTarget,
) -> TestResult {
    let sc_egress = USERSPACE_SC_EGRESS;
    let egress1 = PhysPort(15);
    let egress3 = PhysPort(19);

    let multicast_ip = to_send.dst().unwrap().get_ip("destination").unwrap();
    let geneve_pkt = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        1,
        &deparse_without_vlan(&to_send)?,
    );

    let pkts = [to_send, geneve_pkt];
    let from_userspace = |mut pkt: packet::Packet| {
        common::add_sidecar_hdr(
            switch,
            &mut pkt,
            sidecar::SC_FWD_FROM_USERSPACE,
            NO_PORT,
            sc_egress,
            None,
        );
        TestPacket { packet: Arc::new(pkt), port: SERVICE_PORT }
    };
    let forwarded = |pkt: &packet::Packet| {
        vec![TestPacket { packet: Arc::new(pkt.clone()), port: sc_egress }]
    };

    for pkt in &pkts {
        packet_test_userspace_mcast(
            switch,
            from_userspace(pkt.clone()),
            forwarded(pkt),
            sc_egress,
            false,
        )
        .await?;
    }

    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::Underlay),
            (egress3, types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[],
        Some(nat_target),
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    for pkt in &pkts {
        packet_test_userspace_mcast(
            switch,
            from_userspace(pkt.clone()),
            forwarded(pkt),
            sc_egress,
            false,
        )
        .await?;
    }

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_userspace_multicast_v4_forwarded() -> TestResult {
    let switch = &*get_switch().await;

    let mut to_send = create_ipv4_multicast_packet(
        IpAddr::V4(MULTICAST_TEST_IPV4),
        MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab),
        "10.10.10.10",
        3333,
        4444,
        None,
    );
    to_send.hdrs.ipv4_hdr.as_mut().unwrap().ipv4_ttl = 1;
    ipv4::Ipv4Hdr::update_checksum(&mut to_send);

    run_userspace_multicast_forward_test(
        switch,
        to_send,
        create_nat_target_ipv4(),
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_userspace_multicast_v6_forwarded() -> TestResult {
    let switch = &*get_switch().await;

    let mut to_send = create_ipv6_multicast_packet(
        IpAddr::V6(MULTICAST_TEST_IPV6),
        MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab),
        "fd00:1122:7788:101::4",
        3333,
        4444,
        None,
    );
    to_send.hdrs.ipv6_hdr.as_mut().unwrap().ipv6_hop_lim = 1;

    run_userspace_multicast_forward_test(
        switch,
        to_send,
        create_nat_target_ipv6(),
    )
    .await
}

async fn userspace_mcast_forward_case(
    switch: &Switch,
    destination: IpAddr,
    vlan_id: Option<u16>,
    dst_mac: Option<MacAddr>,
    ttl: u8,
) -> TestResult {
    let src_mac = MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab);
    let mut to_send = match destination {
        IpAddr::V4(_) => {
            let mut pkt = create_ipv4_multicast_packet(
                destination,
                src_mac,
                "10.10.10.10",
                3333,
                4444,
                vlan_id,
            );
            pkt.hdrs.ipv4_hdr.as_mut().unwrap().ipv4_ttl = ttl;
            pkt
        }
        IpAddr::V6(_) => {
            let mut pkt = create_ipv6_multicast_packet(
                destination,
                src_mac,
                "fd00:1122:7788:0101::4",
                3333,
                4444,
                vlan_id,
            );
            pkt.hdrs.ipv6_hdr.as_mut().unwrap().ipv6_hop_lim = ttl;
            pkt
        }
    };

    if let Some(dst_mac) = dst_mac {
        to_send.hdrs.eth_hdr.as_mut().unwrap().eth_dmac = dst_mac;
    }
    if to_send.hdrs.ipv4_hdr.is_some() {
        ipv4::Ipv4Hdr::update_checksum(&mut to_send);
    }

    let mut send = to_send.clone();
    common::add_sidecar_hdr(
        switch,
        &mut send,
        sidecar::SC_FWD_FROM_USERSPACE,
        NO_PORT,
        USERSPACE_SC_EGRESS,
        None,
    );

    let link_local = matches!(
        destination,
        IpAddr::V6(ip) if ip.segments()[0] == 0xff02
    );
    packet_test_userspace_mcast(
        switch,
        TestPacket { packet: Arc::new(send), port: SERVICE_PORT },
        vec![TestPacket {
            packet: Arc::new(to_send),
            port: USERSPACE_SC_EGRESS,
        }],
        USERSPACE_SC_EGRESS,
        link_local,
    )
    .await
}

#[tokio::test]
#[ignore]
async fn test_userspace_multicast_mac_and_vlan_forwarded() -> TestResult {
    let switch = &*get_switch().await;

    let v4 = IpAddr::V4(MULTICAST_TEST_IPV4);
    let v4_local_control = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1));
    let v6 = IpAddr::V6(MULTICAST_TEST_IPV6);
    let ll = IpAddr::V6("ff02::1".parse().unwrap());
    let bad_v4 = MacAddr::new(0x02, 0, 0, 0, 0, 0x01);
    let bad_ll = MacAddr::new(0x33, 0x33, 0, 0, 0, 0x02);
    let cases = [
        ("ipv4_bad_dst_mac", v4, None, Some(bad_v4)),
        ("link_local_bad_dst_mac", ll, None, Some(bad_ll)),
        ("ipv4_local_control", v4_local_control, None, None),
        ("ipv4_vlan", v4, Some(10), None),
        ("ipv6_vlan", v6, Some(10), None),
        ("link_local_vlan", ll, Some(10), None),
    ];

    for (name, destination, vlan_id, dst_mac) in cases {
        userspace_mcast_forward_case(switch, destination, vlan_id, dst_mac, 1)
            .await
            .with_context(|| format!("userspace multicast case {name}"))?;
    }

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_userspace_link_local_multicast_hop_limit_zero_forwarded()
-> TestResult {
    let switch = &*get_switch().await;

    let ll = IpAddr::V6("ff02::1".parse().unwrap());
    for vlan_id in [None, Some(10)] {
        userspace_mcast_forward_case(switch, ll, vlan_id, None, 0)
            .await
            .with_context(|| format!("vlan {vlan_id:?}"))?;
    }

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_userspace_interface_local_multicast_dropped() -> TestResult {
    let switch = &*get_switch().await;

    let src =
        Endpoint::parse("e0:d5:5e:67:89:ab", "fd00:1122:7788:0101::4", 3333)
            .unwrap();
    let dst = Endpoint::parse("33:33:00:00:00:01", "ff01::1", 4444).unwrap();

    let mut send = common::gen_udp_packet(src, dst);
    common::add_sidecar_hdr(
        switch,
        &mut send,
        sidecar::SC_FWD_FROM_USERSPACE,
        NO_PORT,
        USERSPACE_SC_EGRESS,
        None,
    );
    one_counted_test(
        switch,
        TestPacket { packet: Arc::new(send), port: SERVICE_PORT },
        None,
        "multicast_to_local_interface",
        None,
    )
    .await?;

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_userspace_multicast_ttl_zero_dropped() -> TestResult {
    let switch = &*get_switch().await;

    let src_mac = MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab);

    for vlan_id in [None, Some(10)] {
        let mut v4_pkt = create_ipv4_multicast_packet(
            IpAddr::V4(MULTICAST_TEST_IPV4),
            src_mac,
            "10.10.10.10",
            3333,
            4444,
            vlan_id,
        );
        v4_pkt.hdrs.ipv4_hdr.as_mut().unwrap().ipv4_ttl = 0;
        ipv4::Ipv4Hdr::update_checksum(&mut v4_pkt);

        let mut v6_pkt = create_ipv6_multicast_packet(
            IpAddr::V6(MULTICAST_TEST_IPV6),
            src_mac,
            "fd00:1122:7788:101::4",
            3333,
            4444,
            vlan_id,
        );
        v6_pkt.hdrs.ipv6_hdr.as_mut().unwrap().ipv6_hop_lim = 0;

        for (drop_label, mut pkt) in
            [("ipv4_ttl_invalid", v4_pkt), ("ipv6_ttl_invalid", v6_pkt)]
        {
            common::add_sidecar_hdr(
                switch,
                &mut pkt,
                sidecar::SC_FWD_FROM_USERSPACE,
                NO_PORT,
                USERSPACE_SC_EGRESS,
                None,
            );
            one_counted_test(
                switch,
                TestPacket { packet: Arc::new(pkt), port: SERVICE_PORT },
                None,
                drop_label,
                None,
            )
            .await
            .with_context(|| format!("{drop_label}, vlan {vlan_id:?}"))?;
        }
    }

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_service_port_multicast_ttl_one_dropped() -> TestResult {
    let switch = &*get_switch().await;
    let src_mac = MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab);

    for vlan_id in [None, Some(10)] {
        let mut v4_pkt = create_ipv4_multicast_packet(
            IpAddr::V4(MULTICAST_TEST_IPV4),
            src_mac,
            "10.10.10.10",
            3333,
            4444,
            vlan_id,
        );
        v4_pkt.hdrs.ipv4_hdr.as_mut().unwrap().ipv4_ttl = 1;
        ipv4::Ipv4Hdr::update_checksum(&mut v4_pkt);

        let mut v6_pkt = create_ipv6_multicast_packet(
            IpAddr::V6(MULTICAST_TEST_IPV6),
            src_mac,
            "fd00:1122:7788:101::4",
            3333,
            4444,
            vlan_id,
        );
        v6_pkt.hdrs.ipv6_hdr.as_mut().unwrap().ipv6_hop_lim = 1;

        for (family, pkt) in [("ipv4", v4_pkt), ("ipv6", v6_pkt)] {
            one_counted_test(
                switch,
                TestPacket { packet: Arc::new(pkt), port: SERVICE_PORT },
                None,
                "multicast_ttl_exceeded",
                None,
            )
            .await
            .with_context(|| {
                format!(
                    "service-port {family} multicast without Sidecar, \
                     vlan {vlan_id:?}"
                )
            })?;
        }
    }

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_unexpected_sidecar_hdr_dropped() -> TestResult {
    let switch = &*get_switch().await;

    let ingress = PhysPort(22);
    let port_label_ingress = switch.port_label(ingress).unwrap();
    let src_mac = MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab);
    let dst_mac = switch.get_port_mac(ingress).unwrap().to_string();

    let drop_mcast_baseline =
        switch.get_counter(&port_label_ingress, Some("multicast_drop")).await?;
    for vlan_id in [None, Some(10)] {
        for (src_ip, dst_ip) in [
            ("10.10.10.10", "10.20.30.40"),
            ("fd00:1122:7788:101::4", "2001:db8::1"),
        ] {
            let mut unicast = common::gen_udp_packet(
                Endpoint::parse(&src_mac.to_string(), src_ip, 3333).unwrap(),
                Endpoint::parse(&dst_mac, dst_ip, 4444).unwrap(),
            );
            unicast.hdrs.eth_hdr.as_mut().unwrap().eth_8021q =
                vlan_id.map(|vlan| eth::EthQHdr {
                    eth_pcp: 0,
                    eth_dei: 0,
                    eth_vlan_tag: vlan,
                });
            common::add_sidecar_hdr(
                switch,
                &mut unicast,
                sidecar::SC_FWD_FROM_USERSPACE,
                NO_PORT,
                PhysPort(15),
                None,
            );
            one_counted_test(
                switch,
                TestPacket { packet: Arc::new(unicast), port: ingress },
                None,
                "unexpected_sidecar_hdr",
                None,
            )
            .await
            .with_context(|| format!("unicast {dst_ip}, vlan {vlan_id:?}"))?;
        }
    }
    check_counter_unchanged(
        switch,
        &port_label_ingress,
        drop_mcast_baseline,
        Some("multicast_drop"),
    )
    .await?;

    for vlan_id in [None, Some(10)] {
        let pkts = [
            create_ipv4_multicast_packet(
                IpAddr::V4(MULTICAST_TEST_IPV4),
                src_mac,
                "10.10.10.10",
                3333,
                4444,
                vlan_id,
            ),
            create_ipv6_multicast_packet(
                IpAddr::V6(MULTICAST_TEST_IPV6),
                src_mac,
                "fd00:1122:7788:0101::4",
                3333,
                4444,
                vlan_id,
            ),
            create_ipv6_multicast_packet(
                IpAddr::V6("ff02::1".parse().unwrap()),
                src_mac,
                "fd00:1122:7788:0101::4",
                3333,
                4444,
                vlan_id,
            ),
        ];

        for mut send in pkts {
            if let Some(ipv4_hdr) = send.hdrs.ipv4_hdr.as_mut() {
                ipv4_hdr.ipv4_ttl = 1;
                ipv4::Ipv4Hdr::update_checksum(&mut send);
            } else {
                send.hdrs.ipv6_hdr.as_mut().unwrap().ipv6_hop_lim = 1;
            }
            common::add_sidecar_hdr(
                switch,
                &mut send,
                sidecar::SC_FWD_FROM_USERSPACE,
                NO_PORT,
                PhysPort(15),
                None,
            );
            let drop_mcast_baseline = switch
                .get_counter(&port_label_ingress, Some("multicast_drop"))
                .await?;

            one_counted_test(
                switch,
                TestPacket { packet: Arc::new(send), port: ingress },
                None,
                "unexpected_sidecar_hdr",
                None,
            )
            .await
            .with_context(|| format!("vlan {vlan_id:?}"))?;
            check_counter_incremented(
                switch,
                &port_label_ingress,
                drop_mcast_baseline,
                1,
                Some("multicast_drop"),
            )
            .await?;
        }
    }

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_link_local_multicast_inbound_counter_attribution() -> TestResult {
    let switch = &*get_switch().await;

    let ingress = PhysPort(10);

    let src =
        Endpoint::parse("e0:d5:5e:67:89:ab", "fd00:1122:7788:0101::4", 3333)
            .unwrap();
    let dst = Endpoint::parse("33:33:00:00:00:01", "ff02::1", 4444).unwrap();

    let send = TestPacket {
        packet: Arc::new(common::gen_udp_packet(src, dst)),
        port: ingress,
    };
    let mut recv = common::gen_udp_packet(src, dst);
    common::add_sidecar_hdr(
        switch,
        &mut recv,
        sidecar::SC_FWD_TO_USERSPACE,
        ingress,
        NO_PORT,
        None,
    );
    let expected_pkts =
        vec![TestPacket { packet: Arc::new(recv), port: SERVICE_PORT }];

    let ctr_baseline_link_local = switch
        .get_counter(SERVICE_PORT_LABEL, Some("multicast_link_local"))
        .await?;
    let ctr_baseline_unicast =
        switch.get_counter(SERVICE_PORT_LABEL, Some("unicast")).await?;
    let inbound_link_local =
        switch.get_counter("inbound_link_local", Some("service")).await?;

    switch.packet_test(vec![send], expected_pkts)?;

    check_counter_incremented(
        switch,
        "inbound_link_local",
        inbound_link_local,
        1,
        Some("service"),
    )
    .await?;
    check_counter_incremented(
        switch,
        SERVICE_PORT_LABEL,
        ctr_baseline_link_local,
        1,
        Some("multicast_link_local"),
    )
    .await?;
    check_counter_unchanged(
        switch,
        SERVICE_PORT_LABEL,
        ctr_baseline_unicast,
        Some("unicast"),
    )
    .await?;

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_ipv4_multicast_drops_ingress_is_egress_port() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);

    // First create the underlay admin-scoped IPv6 group for NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(ingress, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None }, // No NAT target for admin-scoped group
        None,
    )
    .await;

    // Create IPv4 external multicast group with NAT target (no members)
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let src_ip = "192.168.1.10";
    let src_port = 3333;
    let dst_port = 4444;

    let to_send = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        None,
    );

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    let expected_pkts = vec![];

    let port_label_ingress = switch.port_label(ingress).unwrap();

    let ctr_baseline_ingress =
        switch.get_counter(&port_label_ingress, Some("ingress")).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        &port_label_ingress,
        ctr_baseline_ingress,
        1,
        Some("ingress"),
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv6_multicast_hop_limit_zero() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    //  Create admin-scoped IPv6 group for actual replication first
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create external IPv6 group with NAT target (no members)
    let multicast_ip = IpAddr::V6(MULTICAST_TEST_IPV6);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();

    let mut to_send = create_ipv6_multicast_packet(
        multicast_ip,
        src_mac,
        "2001:db8::1",
        3333,
        4444,
        Some(10),
    );

    // Set Hop Limit to 0 (should be dropped)
    ipv6::Ipv6Hdr::adjust_hlim(&mut to_send, -255); // Set to 0

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    // Expect no output packets (should be dropped due to Hop Limit=0)
    let expected_pkts = vec![];

    let ctr_baseline =
        switch.get_counter("ipv6_ttl_invalid", None).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "ipv6_ttl_invalid",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv6_multicast_hop_limit_one() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    //  Create admin-scoped IPv6 group for actual replication first
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create external IPv6 group with NAT target (no members)
    let multicast_ip = IpAddr::V6(MULTICAST_TEST_IPV6);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();
    let src_ip = "2001:db8::1";
    let src_port = 4444;
    let dst_port = 5555;

    let mut to_send = create_ipv6_multicast_packet(
        multicast_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Set Hop Limit to 1 - this should be dropped for multicast
    // because the switch decrements it to 0 during processing
    ipv6::Ipv6Hdr::adjust_hlim(&mut to_send, -254); // Set to 1 (255 - 254 = 1)

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    // Expect no output packets (should be dropped due to Hop Limit=1)
    let expected_pkts = vec![];

    let ctr_baseline =
        switch.get_counter("multicast_ttl_exceeded", None).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "multicast_ttl_exceeded",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv6_multicast_basic_replication_nat_ingress() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);

    //  Create admin-scoped IPv6 group for underlay replication first
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let underlay_members = [(egress1, types::Direction::Underlay)];

    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &underlay_members,
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create external IPv6 group with NAT target (no members)
    let multicast_ip = IpAddr::V6(MULTICAST_TEST_IPV6);
    let vlan = Some(10);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: vlan },
        None,
    )
    .await;

    let (port_id1, link_id1) = switch.link_id(egress1).unwrap();
    let port_mac1 = switch.get_port_mac(egress1).unwrap();

    // Set MAC addresses for rewriting
    switch
        .client
        .link_mac_set(&port_id1, &link_id1, &port_mac1.into())
        .await
        .expect("Should set link MAC");

    let src_mac = switch.get_port_mac(ingress).unwrap();

    // The ingress VLAN (20) differs from the group's (10). NAT ingress
    // matches on the destination IP, meaning that the packet is still
    // admitted, and the ingress tag isn't preserved into the encapsulated
    // frame.
    //
    // See oxidecomputer/sidecar-lite#152 (discussion_r4317211007).
    let to_send = create_ipv6_multicast_packet(
        multicast_ip,
        src_mac,
        "2001:db8::1",
        3333,
        4444,
        Some(20),
    );

    let to_recv1 = prepare_expected_pkt(
        switch,
        &to_send,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );

    let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

    let expected_pkts =
        vec![TestPacket { packet: Arc::new(to_recv1), port: egress1 }];

    let port_label_ingress = switch.port_label(ingress).unwrap();

    let ctr_baseline_ingress =
        switch.get_counter(&port_label_ingress, Some("ingress")).await.unwrap();

    switch.packet_test(vec![test_pkt], expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        &port_label_ingress,
        ctr_baseline_ingress,
        1,
        Some("ingress"),
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv4_multicast_source_filtering_exact_match() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress1 = PhysPort(10);
    let ingress2 = PhysPort(11);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    // First create the underlay admin-scoped IPv6 group for NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let vlan = Some(10);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create IPv4 SSM external group with source filtering and NAT target (no members)
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4_SSM);
    let allowed_src_ip: IpAddr = "192.168.1.5".parse().unwrap();
    let filtered_src_ip: IpAddr = "192.168.1.6".parse().unwrap();
    let allowed_src = types::IpSrc::Exact(allowed_src_ip);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        Some(vec![allowed_src]),
    )
    .await;

    let src_mac1 = switch.get_port_mac(ingress1).unwrap();
    let src_mac2 = switch.get_port_mac(ingress2).unwrap();

    // Create test packets - one from allowed source, one from filtered source
    let allowed_pkt = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac1,
        &allowed_src_ip.to_string(),
        3333,
        4444,
        Some(10),
    );

    let filtered_pkt = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac2,
        &filtered_src_ip.to_string(),
        3333,
        4444,
        Some(10),
    );

    let to_recv11 = prepare_expected_pkt(
        switch,
        &allowed_pkt,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );

    let to_recv12 = prepare_expected_pkt(
        switch,
        &allowed_pkt,
        vlan,
        get_nat_target(&created_group),
        egress2,
    );

    let test_pkts = vec![
        TestPacket { packet: Arc::new(allowed_pkt), port: ingress1 },
        TestPacket { packet: Arc::new(filtered_pkt), port: ingress2 },
    ];

    // Only expect packets from the allowed source
    let expected_pkts = vec![
        TestPacket { packet: Arc::new(to_recv11), port: egress1 },
        TestPacket { packet: Arc::new(to_recv12), port: egress2 },
    ];

    let ctr_baseline =
        switch.get_counter("multicast_src_filtered", None).await.unwrap();

    switch.packet_test(test_pkts, expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "multicast_src_filtered",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv4_multicast_source_filtering_multiple_exact() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress1 = PhysPort(10);
    let ingress2 = PhysPort(11);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    // First create the underlay admin-scoped IPv6 group for NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let vlan = Some(10);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create multicast group with two egress ports and source filtering
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4_SSM);

    let allowed_src_ip1: IpAddr = "192.168.1.5".parse().unwrap();
    let allowed_src_ip2: IpAddr = "192.168.1.10".parse().unwrap();
    let filtered_src_ip: IpAddr = "10.0.0.5".parse().unwrap();

    // Allow both source IPs explicitly
    let allowed_sources = vec![
        types::IpSrc::Exact(allowed_src_ip1),
        types::IpSrc::Exact(allowed_src_ip2),
    ];

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        Some(allowed_sources),
    )
    .await;

    let src_mac1 = switch.get_port_mac(ingress1).unwrap();
    let src_mac2 = switch.get_port_mac(ingress2).unwrap();

    // Create test packets - two from allowed source, one from filtered source
    let allowed_pkt1 = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac1,
        &allowed_src_ip1.to_string(),
        3333,
        4444,
        Some(10),
    );

    let allowed_pkt2 = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac1,
        &allowed_src_ip2.to_string(),
        3333,
        4444,
        Some(10),
    );

    let filtered_pkt = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac2,
        &filtered_src_ip.to_string(),
        3333,
        4444,
        Some(10),
    );

    let to_recv11 = prepare_expected_pkt(
        switch,
        &allowed_pkt1,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );

    let to_recv22 = prepare_expected_pkt(
        switch,
        &allowed_pkt2,
        vlan,
        get_nat_target(&created_group),
        egress2,
    );

    let to_recv12 = prepare_expected_pkt(
        switch,
        &allowed_pkt1,
        vlan,
        get_nat_target(&created_group),
        egress2,
    );

    let to_recv21 = prepare_expected_pkt(
        switch,
        &allowed_pkt2,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );

    let test_pkts = vec![
        TestPacket { packet: Arc::new(allowed_pkt1), port: ingress1 },
        TestPacket { packet: Arc::new(allowed_pkt2), port: ingress2 },
        TestPacket { packet: Arc::new(filtered_pkt), port: ingress2 },
    ];

    // Only expect packets from the allowed sources
    let expected_pkts = vec![
        TestPacket { packet: Arc::new(to_recv11), port: egress1 },
        TestPacket { packet: Arc::new(to_recv22), port: egress2 },
        TestPacket { packet: Arc::new(to_recv12), port: egress2 },
        TestPacket { packet: Arc::new(to_recv21), port: egress1 },
    ];

    let ctr_baseline =
        switch.get_counter("multicast_src_filtered", None).await.unwrap();

    switch.packet_test(test_pkts, expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "multicast_src_filtered",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_ipv6_multicast_multiple_source_filtering() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress1 = PhysPort(10);
    let ingress2 = PhysPort(11);
    let ingress3 = PhysPort(12);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    //  Create admin-scoped IPv6 group for actual replication first
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create external IPv6 SSM group with source filtering and NAT target (no members)
    let multicast_ip = IpAddr::V6(MULTICAST_TEST_IPV6_SSM);
    let vlan = Some(10);

    let allowed_src_ip1 = "2001:db8::1".parse().unwrap();
    let allowed_src_ip2 = "2001:db8::2".parse().unwrap();

    let sources = vec![
        types::IpSrc::Exact(allowed_src_ip1),
        types::IpSrc::Exact(allowed_src_ip2),
    ];

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: vlan },
        Some(sources),
    )
    .await;

    let src_mac1 = switch.get_port_mac(ingress1).unwrap();
    let src_mac2 = switch.get_port_mac(ingress2).unwrap();
    let src_mac3 = switch.get_port_mac(ingress3).unwrap();

    // Create test packets from different sources and a filtered source
    let allowed_pkt1 = create_ipv6_multicast_packet(
        multicast_ip,
        src_mac1,
        &allowed_src_ip1.to_string(),
        3333,
        4444,
        Some(10),
    );

    let allowed_pkt2 = create_ipv6_multicast_packet(
        multicast_ip,
        src_mac2,
        &allowed_src_ip2.to_string(),
        3333,
        4444,
        Some(10),
    );

    let filtered_pkt = create_ipv6_multicast_packet(
        multicast_ip,
        src_mac3,
        "2001:db8::3", // Not in the allowed sources list
        3333,
        4444,
        Some(10),
    );

    let to_recv11 = prepare_expected_pkt(
        switch,
        &allowed_pkt1,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );

    let to_recv22 = prepare_expected_pkt(
        switch,
        &allowed_pkt2,
        vlan,
        get_nat_target(&created_group),
        egress2,
    );

    let to_recv12 = prepare_expected_pkt(
        switch,
        &allowed_pkt1,
        vlan,
        get_nat_target(&created_group),
        egress2,
    );

    let to_recv21 = prepare_expected_pkt(
        switch,
        &allowed_pkt2,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );

    let test_pkts = vec![
        TestPacket { packet: Arc::new(allowed_pkt1), port: ingress1 },
        TestPacket { packet: Arc::new(allowed_pkt2), port: ingress2 },
        TestPacket { packet: Arc::new(filtered_pkt), port: ingress3 },
    ];

    // Only expect packets from the allowed sources
    let expected_pkts = vec![
        // First allowed source
        TestPacket { packet: Arc::new(to_recv11), port: egress1 },
        TestPacket { packet: Arc::new(to_recv12), port: egress2 },
        // Second allowed source
        TestPacket { packet: Arc::new(to_recv21), port: egress1 },
        TestPacket { packet: Arc::new(to_recv22), port: egress2 },
    ];

    let ctr_baseline =
        switch.get_counter("multicast_src_filtered", None).await.unwrap();

    switch.packet_test(test_pkts, expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        "multicast_src_filtered",
        ctr_baseline,
        1,
        None,
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_dynamic_membership() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(19);

    //  Create admin-scoped IPv6 internal group with initial replication members
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create IPv4 external group as entry point with NAT target
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan = Some(10);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    // First test with initial configuration
    let src_mac = switch.get_port_mac(ingress).unwrap();

    let to_send = create_ipv4_multicast_packet(
        multicast_ip,
        src_mac,
        "192.168.1.10",
        3333,
        4444,
        Some(10),
    );
    let to_recv1 = prepare_expected_pkt(
        switch,
        &to_send,
        vlan,
        get_nat_target(&created_group),
        egress1,
    );

    let to_recv2 = prepare_expected_pkt(
        switch,
        &to_send,
        vlan,
        get_nat_target(&created_group),
        egress2,
    );

    let test_pkt =
        TestPacket { packet: Arc::new(to_send.clone()), port: ingress };

    let expected_pkts = vec![
        TestPacket { packet: Arc::new(to_recv1), port: egress1 },
        TestPacket { packet: Arc::new(to_recv2), port: egress2 },
    ];

    let result1 = switch.packet_test(vec![test_pkt], expected_pkts);
    assert!(result1.is_ok(), "Initial test failed: {:?}", result1);

    // Now update the external group - external groups don't have members to update,
    // but we can update their NAT target, vlan, and sources.
    // Must pass same tag for validation.
    let external_update_entry = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: create_nat_target_ipv4(),
        }, // Keep the same NAT target
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) }, // Test with VLAN like reference test
        sources: None,
    };

    switch
        .client
        .multicast_group_update_external(
            &get_group_ip(&created_group).try_into().unwrap(),
            &TEST_TAG,
            &external_update_entry,
        )
        .await
        .expect("Should be able to update group");

    // Update the admin-scoped group membership to demonstrate dynamic membership
    let (port_id2, link_id2) = switch.link_id(egress2).unwrap();
    let (port_id3, link_id3) = switch.link_id(egress3).unwrap();

    // Must pass same tag for validation.
    let internal_update_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![
            types::MulticastGroupMember {
                port_id: port_id2,
                link_id: link_id2,
                direction: types::Direction::External,
            },
            types::MulticastGroupMember {
                port_id: port_id3,
                link_id: link_id3,
                direction: types::Direction::External,
            },
        ],
    };

    let ipv6 = match internal_multicast_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    };

    switch
        .client
        .multicast_group_update_underlay(
            &UnderlayMulticastIpv6::try_from(ipv6).unwrap(),
            &TEST_TAG,
            &internal_update_entry,
        )
        .await
        .expect("Should be able to update admin-scoped group membership");

    // Test with updated configuration
    let to_recv1_new = prepare_expected_pkt(
        switch,
        &to_send,
        vlan,
        get_nat_target(&created_group),
        egress2,
    );
    let to_recv2_new = prepare_expected_pkt(
        switch,
        &to_send,
        vlan,
        get_nat_target(&created_group),
        egress3,
    );

    let test_pkt_new = TestPacket { packet: Arc::new(to_send), port: ingress };

    let expected_pkts_new = vec![
        TestPacket { packet: Arc::new(to_recv1_new), port: egress2 },
        TestPacket { packet: Arc::new(to_recv2_new), port: egress3 },
    ];

    switch.packet_test(vec![test_pkt_new], expected_pkts_new).unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_multiple_groups() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(19);
    let egress4 = PhysPort(21);

    //  Create admin-scoped IPv6 group for actual replication first
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
            (egress3, types::Direction::External),
            (egress4, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create first IPv4 external group with NAT target (no members)
    let multicast_ip1 = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan1 = Some(10);

    let created_group1 = create_test_multicast_group(
        switch,
        multicast_ip1,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let internal_multicast_ip2 = "ff04::2".parse().unwrap();
    create_test_multicast_group(
        switch,
        IpAddr::V6(internal_multicast_ip2),
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
            (egress3, types::Direction::External),
            (egress4, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create second IPv4 external group with NAT target (no members)
    let multicast_ip2 = IpAddr::V4(Ipv4Addr::new(224, 1, 2, 0)); // Changed to valid range
    let vlan2 = Some(20);

    let created_group2 = create_test_multicast_group(
        switch,
        multicast_ip2,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(types::ExternalNatTarget {
            internal_ip: internal_multicast_ip2.try_into().unwrap(),
            ..create_nat_target_ipv4()
        }),
        types::ExternalForwarding { vlan_id: Some(20) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();

    let to_send1 = create_ipv4_multicast_packet(
        multicast_ip1,
        src_mac,
        "192.168.1.10",
        3333,
        4444,
        Some(10),
    );

    let to_send2 = create_ipv4_multicast_packet(
        multicast_ip2,
        src_mac,
        "192.168.1.10",
        3333,
        4444,
        Some(20),
    );

    let to_recv1_1 = prepare_expected_pkt(
        switch,
        &to_send1,
        vlan1,
        get_nat_target(&created_group1),
        egress1,
    );

    let to_recv1_2 = prepare_expected_pkt(
        switch,
        &to_send1,
        vlan1,
        get_nat_target(&created_group1),
        egress2,
    );

    let to_recv2_1 = prepare_expected_pkt(
        switch,
        &to_send2,
        vlan2,
        get_nat_target(&created_group2),
        egress3,
    );

    let to_recv2_2 = prepare_expected_pkt(
        switch,
        &to_send2,
        vlan2,
        get_nat_target(&created_group2),
        egress4,
    );

    let to_recv1_3 = prepare_expected_pkt(
        switch,
        &to_send1,
        vlan1,
        get_nat_target(&created_group1),
        egress3,
    );

    let to_recv1_4 = prepare_expected_pkt(
        switch,
        &to_send1,
        vlan1,
        get_nat_target(&created_group1),
        egress4,
    );

    let to_recv2_3 = prepare_expected_pkt(
        switch,
        &to_send2,
        vlan2,
        get_nat_target(&created_group2),
        egress1,
    );

    let to_recv2_4 = prepare_expected_pkt(
        switch,
        &to_send2,
        vlan2,
        get_nat_target(&created_group2),
        egress2,
    );

    let test_pkts = vec![
        TestPacket { packet: Arc::new(to_send1), port: ingress },
        TestPacket { packet: Arc::new(to_send2), port: ingress },
    ];

    let expected_pkts = vec![
        TestPacket { packet: Arc::new(to_recv1_1), port: egress1 },
        TestPacket { packet: Arc::new(to_recv1_2), port: egress2 },
        TestPacket { packet: Arc::new(to_recv1_3), port: egress3 },
        TestPacket { packet: Arc::new(to_recv1_4), port: egress4 },
        // Second multicast group - also replicates to all ports
        TestPacket { packet: Arc::new(to_recv2_3), port: egress1 },
        TestPacket { packet: Arc::new(to_recv2_4), port: egress2 },
        TestPacket { packet: Arc::new(to_recv2_1), port: egress3 },
        TestPacket { packet: Arc::new(to_recv2_2), port: egress4 },
    ];

    switch.packet_test(test_pkts, expected_pkts).unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group1), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, get_group_ip(&created_group2), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, IpAddr::V6(internal_multicast_ip2), &TEST_TAG)
        .await
}

#[tokio::test]
#[ignore]
async fn test_multicast_reset_all_tables() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);

    // Create multicast groups with different configurations to populate all tables

    //  Create admin-scoped IPv6 groups for NAT targets first
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::External),
            (egress2, types::Direction::External),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    let additional_internal_ips: [Ipv6Addr; 3] =
        ["ff04::3", "ff04::4", "ff04::5"].map(|ip| ip.parse().unwrap());

    for internal_ip in additional_internal_ips {
        create_test_multicast_group(
            switch,
            IpAddr::V6(internal_ip),
            Some(&TEST_TAG),
            &[
                (egress1, types::Direction::External),
                (egress2, types::Direction::External),
            ],
            None,
            types::ExternalForwarding { vlan_id: None },
            None,
        )
        .await;
    }

    // IPv4 external group with NAT and VLAN
    let multicast_ip1 = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan1 = Some(10);

    let created_group1 = create_test_multicast_group(
        switch,
        multicast_ip1,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: vlan1 },
        None,
    )
    .await;

    // IPv6 external group (non-admin-scoped must use external API)
    let multicast_ip2 = IpAddr::V6(MULTICAST_TEST_IPV6);
    let vlan2 = Some(10);

    let created_group2 = create_test_multicast_group(
        switch,
        multicast_ip2,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(types::ExternalNatTarget {
            internal_ip: additional_internal_ips[0].try_into().unwrap(),
            ..create_nat_target_ipv6()
        }),
        types::ExternalForwarding { vlan_id: vlan2 },
        None, // No sources for this group
    )
    .await;

    // 2b. Admin-local IPv6 group to test internal API with custom replication parameters
    let ipv6 = Ipv6Addr::new(ADMIN_LOCAL_MULTICAST_PREFIX, 0, 0, 0, 0, 0, 0, 2);

    let group_entry2b = types::MulticastGroupCreateUnderlayEntry {
        group_ip: UnderlayMulticastIpv6::try_from(ipv6).unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: switch.link_id(egress1).unwrap().0,
            link_id: switch.link_id(egress1).unwrap().1,
            direction: types::Direction::Underlay,
        }],
    };

    let created_group2b = switch
        .client
        .multicast_group_create_underlay(&group_entry2b)
        .await
        .expect("Failed to create admin-scoped IPv6 multicast group")
        .into_inner();

    // 3. IPv4 SSM group with source filters
    let multicast_ip3 = IpAddr::V4(MULTICAST_TEST_IPV4_SSM);
    let vlan3 = Some(30);
    let sources = Some(vec![
        types::IpSrc::Exact("192.168.1.5".parse().unwrap()),
        types::IpSrc::Exact("192.168.2.1".parse().unwrap()),
    ]);

    let created_group3 = create_test_multicast_group(
        switch,
        multicast_ip3,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(types::ExternalNatTarget {
            internal_ip: additional_internal_ips[1].try_into().unwrap(),
            ..create_nat_target_ipv4()
        }),
        types::ExternalForwarding { vlan_id: vlan3 },
        sources.clone(),
    )
    .await;

    // IPv6 SSM external group with source filters
    let multicast_ip4 = IpAddr::V6(MULTICAST_TEST_IPV6_SSM);
    let vlan4 = Some(40);
    let ipv6_sources =
        Some(vec![types::IpSrc::Exact("2001:db8::1".parse().unwrap())]);

    let created_group4 = create_test_multicast_group(
        switch,
        multicast_ip4,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(types::ExternalNatTarget {
            internal_ip: additional_internal_ips[2].try_into().unwrap(),
            ..create_nat_target_ipv6()
        }),
        types::ExternalForwarding { vlan_id: vlan4 },
        ipv6_sources.clone(),
    )
    .await;

    // Verify all tables have entries before reset

    // Check replication tables
    // Note: Only IPv6 has a replication table; IPv4 uses different mechanisms
    let ipv6_repl_table_before = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_replication_ipv6", false)
        .await
        .expect("Should be able to dump IPv6 replication table");

    assert!(
        !ipv6_repl_table_before.entries.is_empty(),
        "IPv6 replication table should have entries before reset"
    );

    // Check route tables
    let ipv4_route_table_before = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await
        .expect("Should be able to dump IPv4 route table");

    let ipv6_route_table_before = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter6.tbl", false)
        .await
        .expect("Should be able to dump IPv6 route table");

    assert!(
        !ipv4_route_table_before.entries.is_empty(),
        "IPv4 route table should have entries before reset"
    );
    assert!(
        !ipv6_route_table_before.entries.is_empty(),
        "IPv6 route table should have entries before reset"
    );

    // Check NAT tables
    let ipv4_nat_table_before = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should be able to dump IPv4 NAT table");

    let ipv6_nat_table_before = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv6_mcast", false)
        .await
        .expect("Should be able to dump IPv6 NAT table");

    assert!(
        !ipv4_nat_table_before.entries.is_empty(),
        "IPv4 NAT table should have entries before reset"
    );
    assert!(
        !ipv6_nat_table_before.entries.is_empty(),
        "IPv6 NAT table should have entries before reset"
    );

    // Check source filter tables
    let ipv4_src_filter_table_before = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_source_filter_ipv4", false)
        .await
        .expect("Should be able to dump IPv4 source filter table");

    let ipv6_src_filter_table_before = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_source_filter_ipv6", false)
        .await
        .expect("Should be able to dump IPv6 source filter table");

    assert!(
        !ipv4_src_filter_table_before.entries.is_empty(),
        "IPv4 source filter table should have entries before reset"
    );
    assert!(
        !ipv6_src_filter_table_before.entries.is_empty(),
        "IPv6 source filter table should have entries before reset"
    );
    assert!(has_any_source_entry(switch, multicast_ip1).await);
    assert!(has_any_source_entry(switch, multicast_ip2).await);

    // Perform full reset
    switch
        .client
        .multicast_reset()
        .await
        .expect("Should be able to reset all multicast groups");

    // Verify all tables are empty after reset

    // Check replication tables after reset
    // Note: Only IPv6 has a replication table; IPv4 uses different mechanisms
    let ipv6_repl_table_after = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_replication_ipv6", false)
        .await
        .expect("Should be able to dump IPv6 replication table");

    assert!(
        ipv6_repl_table_after.entries.is_empty(),
        "IPv6 replication table should be empty after reset"
    );

    // Check route tables after reset
    let ipv4_route_table_after = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await
        .expect("Should be able to dump IPv4 route table");

    let ipv6_route_table_after = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter6.tbl", false)
        .await
        .expect("Should be able to dump IPv6 route table");

    assert!(
        ipv4_route_table_after.entries.is_empty(),
        "IPv4 route table should be empty after reset"
    );
    assert!(
        ipv6_route_table_after.entries.is_empty(),
        "IPv6 route table should be empty after reset"
    );

    // Check NAT tables after reset
    let ipv4_nat_table_after = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should be able to dump IPv4 NAT table");

    let ipv6_nat_table_after = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv6_mcast", false)
        .await
        .expect("Should be able to dump IPv6 NAT table");

    assert!(
        ipv4_nat_table_after.entries.is_empty(),
        "IPv4 NAT table should be empty after reset"
    );
    assert!(
        ipv6_nat_table_after.entries.is_empty(),
        "IPv6 NAT table should be empty after reset"
    );

    // Check source filter tables after reset
    let ipv4_src_filter_table_after = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_source_filter_ipv4", false)
        .await
        .expect("Should be able to dump IPv4 source filter table");

    let ipv6_src_filter_table_after = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_source_filter_ipv6", false)
        .await
        .expect("Should be able to dump IPv6 source filter table");

    assert!(
        ipv4_src_filter_table_after.entries.is_empty(),
        "IPv4 source filter table should be empty after reset"
    );
    assert!(
        ipv6_src_filter_table_after.entries.is_empty(),
        "IPv6 source filter table should be empty after reset"
    );
    for table in [ANY_SOURCE_IPV4_TABLE, ANY_SOURCE_IPV6_TABLE] {
        let dump = switch.client.table_dump(table, false).await?;
        assert!(dump.entries.is_empty(), "{table} should be empty after reset");
    }

    // Verify that all groups no longer exist
    let groups_after = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups");

    assert!(groups_after.is_empty(), "No groups should exist after reset");

    // Try to get each group specifically
    for group_ip in [
        get_group_ip(&created_group1),
        get_group_ip(&created_group2),
        IpAddr::from(created_group2b.group_ip),
        get_group_ip(&created_group3),
        get_group_ip(&created_group4),
        internal_multicast_ip,
        IpAddr::V6(additional_internal_ips[0]),
        IpAddr::V6(additional_internal_ips[1]),
        IpAddr::V6(additional_internal_ips[2]),
    ] {
        let result = switch.client.multicast_group_get(&group_ip).await;

        assert!(
            result.is_err(),
            "Group {} should be deleted after reset",
            group_ip
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_multicast_multiple_packets() -> TestResult {
    let switch = &*get_switch().await;

    // Define test ports
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(19);

    //  Create admin-scoped IPv6 underlay group for actual replication
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[
            (egress1, types::Direction::Underlay),
            (egress2, types::Direction::Underlay),
            (egress3, types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None }, // Admin-scoped groups don't need NAT targets
        None,
    )
    .await;

    // Create IPv4 external group as entry point with NAT target
    let multicast_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let vlan = Some(10);

    let created_group = create_test_multicast_group(
        switch,
        multicast_ip,
        Some(&TEST_TAG),
        &[], // External groups have no members
        Some(create_nat_target_ipv4()),
        types::ExternalForwarding { vlan_id: Some(10) },
        None,
    )
    .await;

    let src_mac = switch.get_port_mac(ingress).unwrap();

    // Number of packets to send
    const NUM_PACKETS: usize = 10;

    let mut test_pkts = Vec::with_capacity(NUM_PACKETS);
    let mut expected_pkts = Vec::with_capacity(NUM_PACKETS * 3); // 3 egress ports

    for i in 0..NUM_PACKETS {
        // Create a unique source port for each packet to differentiate them
        let src_port = 3000 + i as u16;
        let dst_port = 4444;

        let to_send = create_ipv4_multicast_packet(
            multicast_ip,
            src_mac,
            "192.168.1.10",
            src_port,
            dst_port,
            Some(10),
        );

        let to_recv1 = prepare_expected_pkt(
            switch,
            &to_send,
            vlan,
            get_nat_target(&created_group),
            egress1,
        );

        let to_recv2 = prepare_expected_pkt(
            switch,
            &to_send,
            vlan,
            get_nat_target(&created_group),
            egress2,
        );

        let to_recv3 = prepare_expected_pkt(
            switch,
            &to_send,
            vlan,
            get_nat_target(&created_group),
            egress3,
        );

        test_pkts.push(TestPacket { packet: Arc::new(to_send), port: ingress });

        expected_pkts
            .push(TestPacket { packet: Arc::new(to_recv1), port: egress1 });
        expected_pkts
            .push(TestPacket { packet: Arc::new(to_recv2), port: egress2 });
        expected_pkts
            .push(TestPacket { packet: Arc::new(to_recv3), port: egress3 });
    }

    let port_label_ingress = switch.port_label(ingress).unwrap();

    let ctr_baseline_ingress =
        switch.get_counter(&port_label_ingress, Some("ingress")).await.unwrap();

    switch.packet_test(test_pkts, expected_pkts).unwrap();

    check_counter_incremented(
        switch,
        &port_label_ingress,
        ctr_baseline_ingress,
        NUM_PACKETS as u64,
        Some("ingress"),
    )
    .await
    .unwrap();

    cleanup_test_group(switch, get_group_ip(&created_group), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_no_group() -> TestResult {
    let switch = &*get_switch().await;
    multicast_no_group(switch, PhysPort(10)).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_no_group_on_uplink() -> TestResult {
    let switch = &*get_switch().await;
    let ingress = PhysPort(10);
    let nat_miss_baseline =
        switch.get_counter("nat_ingress_miss", None).await?;

    switch.set_uplink(ingress, true).await;
    let result = multicast_no_group(switch, ingress).await;
    switch.set_uplink(ingress, false).await;
    result?;

    assert_eq!(
        switch.get_counter("nat_ingress_miss", None).await?,
        nat_miss_baseline
    );
    Ok(())
}

async fn multicast_no_group(switch: &Switch, ingress: PhysPort) -> TestResult {
    // Use unique multicast IP addresses that we will not configure any group for
    let unconfigured_multicast_ipv4 = IpAddr::V4(Ipv4Addr::new(224, 1, 255, 1)); // Unique IPv4 multicast
    let unconfigured_multicast_ipv6 =
        IpAddr::V6(Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 255, 1)); // Unique IPv6 multicast

    let src_mac = switch.get_port_mac(ingress).unwrap();

    // Get baseline counter before any test packets
    let initial_ctr_baseline =
        switch.get_counter("multicast_no_group", None).await?;

    // Test IPv4 multicast with no configured group
    {
        let to_send = create_ipv4_multicast_packet(
            unconfigured_multicast_ipv4,
            src_mac,
            "192.168.1.10",
            3333,
            4444,
            None,
        );

        let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

        let expected_pkts = vec![];

        switch.packet_test(vec![test_pkt], expected_pkts)?;

        // Verify counter incremented for IPv4
        check_counter_incremented(
            switch,
            "multicast_no_group",
            initial_ctr_baseline,
            1,
            None,
        )
        .await?;
    }

    // Test IPv6 multicast with no configured group
    {
        let to_send = create_ipv6_multicast_packet(
            unconfigured_multicast_ipv6,
            src_mac,
            "2001:db8::1",
            3333,
            4444,
            None,
        );

        let test_pkt = TestPacket { packet: Arc::new(to_send), port: ingress };

        // Expect no output packets - should be dropped
        let expected_pkts = vec![];

        switch.packet_test(vec![test_pkt], expected_pkts)?;

        // Verify counter incremented for IPv6 - expect 2 total drops now
        check_counter_incremented(
            switch,
            "multicast_no_group",
            initial_ctr_baseline,
            2,
            None,
        )
        .await?;
    }

    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_external_group_nat_target_validation() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();

    // Creating external group with NAT target referencing non-existent group should fail
    let nonexistent_nat_target = types::ExternalNatTarget {
        internal_ip: "ff04::1".parse().unwrap(), // Admin-scoped IPv6 that does not exist
        inner_mac: MacAddr::new(0x03, 0x00, 0x00, 0x00, 0x00, 0x01).into(),
        vni: 100.try_into().unwrap(),
    };

    let group_with_invalid_nat = types::MulticastGroupCreateExternalEntry {
        group_ip: "224.1.0.101".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nonexistent_nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let res = switch
        .client
        .multicast_group_create_external(&group_with_invalid_nat)
        .await
        .expect_err("Should fail with non-existent NAT target");

    match res {
        Error::ErrorResponse(inner) => {
            assert_eq!(inner.status(), 409, "Expected 409 Conflict");
            assert_eq!(
                inner.error_code.as_deref(),
                Some(MISSING_NAT_TARGET_ERROR_CODE)
            );
        }
        _ => panic!("Expected ErrorResponse for invalid NAT target"),
    }

    // Create admin-scoped IPv6 group first, then external group with valid NAT target
    let admin_scoped_group = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::1".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: port_id.clone(),
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let created_admin = switch
        .client
        .multicast_group_create_underlay(&admin_scoped_group)
        .await
        .expect("Should create admin-scoped group")
        .into_inner();

    // Test with NAT: internal group created first with no NAT members gets IDs allocated
    assert_ne!(
        created_admin.external_group_id, created_admin.underlay_group_id,
        "Internal group should have different external and underlay group IDs"
    );
    assert!(
        created_admin.external_group_id > 0,
        "Internal group should have allocated external group ID"
    );
    assert!(
        created_admin.underlay_group_id > 0,
        "Internal group should have allocated underlay group ID"
    );

    // Test 3: Now create external group with valid NAT target
    let valid_nat_target = types::ExternalNatTarget {
        internal_ip: "ff04::1".parse().unwrap(), // References the admin-scoped group we just created
        inner_mac: MacAddr::new(0x03, 0x00, 0x00, 0x00, 0x00, 0x02).into(),
        vni: 100.try_into().unwrap(),
    };

    let group_with_valid_nat = types::MulticastGroupCreateExternalEntry {
        group_ip: "224.1.0.102".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: valid_nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let created_external = switch
        .client
        .multicast_group_create_external(&group_with_valid_nat)
        .await
        .expect("Should create external group with valid NAT target")
        .into_inner();

    // External group should share the same external ID as the internal group it references
    assert_eq!(
        created_external.external_group_id, created_admin.external_group_id,
        "External group should reuse the internal group's external_group_id"
    );

    // Verify NAT target configuration
    assert_eq!(
        created_external.internal_forwarding.nat_target.internal_ip,
        valid_nat_target.internal_ip,
        "External group's NAT target should point to the correct internal IP"
    );

    let update_with_missing_nat_target =
        types::MulticastGroupUpdateExternalEntry {
            internal_forwarding: types::ExternalInternalForwarding {
                nat_target: types::ExternalNatTarget {
                    internal_ip: "ff04::2".parse().unwrap(),
                    inner_mac: MacAddr::new(0x03, 0x00, 0x00, 0x00, 0x00, 0x03)
                        .into(),
                    vni: 101.try_into().unwrap(),
                },
            },
            external_forwarding: types::ExternalForwarding {
                vlan_id: Some(10),
            },
            sources: None,
        };

    let res = switch
        .client
        .multicast_group_update_external(
            &created_external.group_ip,
            &TEST_TAG,
            &update_with_missing_nat_target,
        )
        .await
        .expect_err("Should reject an update with a missing NAT target");

    match res {
        Error::ErrorResponse(inner) => {
            assert_eq!(inner.status(), 409, "Expected 409 Conflict");
            assert_eq!(
                inner.error_code.as_deref(),
                Some(MISSING_NAT_TARGET_ERROR_CODE)
            );
        }
        _ => panic!("Expected ErrorResponse for missing NAT target"),
    }

    let second_admin = switch
        .client
        .multicast_group_create_underlay(
            &types::MulticastGroupCreateUnderlayEntry {
                group_ip: "ff04::2".parse().unwrap(),
                ..admin_scoped_group.clone()
            },
        )
        .await?
        .into_inner();

    let second_external = switch
        .client
        .multicast_group_create_external(
            &types::MulticastGroupCreateExternalEntry {
                group_ip: "224.1.0.103".parse().unwrap(),
                internal_forwarding: update_with_missing_nat_target
                    .internal_forwarding
                    .clone(),
                ..group_with_valid_nat.clone()
            },
        )
        .await?
        .into_inner();

    let err = switch
        .client
        .multicast_group_create_external(&group_with_invalid_nat)
        .await
        .expect_err("Should reject an already owned NAT target");

    let Error::ErrorResponse(response) = err else {
        panic!("Unexpected NAT target error: {err:?}");
    };
    assert_eq!(response.status(), 400);
    assert!(response.message.contains("already referenced"));

    let err = switch
        .client
        .multicast_group_update_external(
            &created_external.group_ip,
            &TEST_TAG,
            &update_with_missing_nat_target,
        )
        .await
        .expect_err("Should reject an already owned NAT target");

    let Error::ErrorResponse(response) = err else {
        panic!("Unexpected NAT target error: {err:?}");
    };
    assert_eq!(response.status(), 400);
    assert!(response.message.contains("already referenced"));

    let group_after_rejected_update = switch
        .client
        .multicast_group_get(&created_external.group_ip.into())
        .await
        .expect("Should retain the external group after the rejected update")
        .into_inner();
    assert_eq!(
        get_nat_target(&group_after_rejected_update),
        Some(&valid_nat_target),
    );

    // Delete external group first since it references the internal group via
    // NAT target
    cleanup_test_group(switch, created_external.group_ip.into(), &TEST_TAG)
        .await
        .unwrap();
    cleanup_test_group(switch, second_external.group_ip.into(), &TEST_TAG)
        .await?;
    cleanup_test_group(switch, IpAddr::from(second_admin.group_ip), &TEST_TAG)
        .await?;
    cleanup_test_group(switch, IpAddr::from(created_admin.group_ip), &TEST_TAG)
        .await
}

#[tokio::test]
#[ignore]
async fn test_ipv6_multicast_scope_validation() {
    let switch = &*get_switch().await;
    let (egress_port, egress_link) = switch.link_id(PhysPort(11)).unwrap();

    // Test all IPv6 multicast scope types for proper API routing

    // Admin-local scope (ff04::/16) - should work with internal API
    let admin_local_group = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::100".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: egress_port.clone(),
            link_id: egress_link,
            direction: types::Direction::External,
        }],
    };

    let admin_local_result =
        switch.client.multicast_group_create_underlay(&admin_local_group).await;
    assert!(
        admin_local_result.is_ok(),
        "Admin-local scope (ff04::/16) should work with internal API"
    );

    // Underlay groups must fall within the internal ff04::/64 block, so
    // site-local (ff05), organization-local (ff08), and global (ff0e) scopes
    // fail to parse as `UnderlayMulticastIpv6` before any request reaches
    // dpd.
    assert!("ff05::200".parse::<UnderlayMulticastIpv6>().is_err());
    assert!("ff08::300".parse::<UnderlayMulticastIpv6>().is_err());
    assert!("ff0e::400".parse::<UnderlayMulticastIpv6>().is_err());

    // Test the reverse: admin-scoped should be rejected by external API
    // First create an admin-scoped group to reference
    let admin_target_group = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::1000".parse().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: egress_port.clone(),
            link_id: egress_link,
            direction: types::Direction::External,
        }],
    };

    let target_result = switch
        .client
        .multicast_group_create_underlay(&admin_target_group)
        .await
        .expect("Should create target group");

    assert!("ff04::500".parse::<ExternalMulticastIp>().is_err());

    // Cleanup all created groups
    let admin_local_group = admin_local_result.unwrap().into_inner();
    let target_group = target_result.into_inner();

    switch
        .client
        .multicast_group_delete(
            &IpAddr::from(admin_local_group.group_ip),
            &TEST_TAG,
        )
        .await
        .ok();

    switch
        .client
        .multicast_group_delete(&IpAddr::from(target_group.group_ip), &TEST_TAG)
        .await
        .ok();
}

#[tokio::test]
#[ignore]
async fn test_multicast_group_id_recycling() -> TestResult {
    let switch = &*get_switch().await;

    // Use admin-scoped IPv6 addresses that get group IDs assigned
    let group1_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        10,
    ));
    let group2_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        11,
    ));
    let group3_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        12,
    ));

    // Create first group and capture its group IDs
    let group1 = create_test_multicast_group(
        switch,
        group1_ip,
        Some(&TEST_TAG),
        &[(PhysPort(11), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create second group and capture its group IDs
    let group2 = create_test_multicast_group(
        switch,
        group2_ip,
        Some(&TEST_TAG),
        &[(PhysPort(12), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    assert_ne!(get_external_group_id(&group1), get_external_group_id(&group2));

    // Delete the first group
    switch
        .client
        .multicast_group_delete(&group1_ip, &TEST_TAG)
        .await
        .expect("Should be able to delete first group");

    // Verify group1 was actually deleted
    let groups_after_delete1 = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups");
    assert!(
        !groups_after_delete1.iter().any(|g| get_group_ip(g) == group1_ip),
        "Group1 should be deleted"
    );

    // Create third group - should reuse the first group's ID
    let group3 = create_test_multicast_group(
        switch,
        group3_ip,
        Some(&TEST_TAG),
        &[(PhysPort(13), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Verify that ID recycling is working - group3 should get an ID that was
    // previously used
    assert_ne!(
        get_external_group_id(&group2),
        get_external_group_id(&group3),
        "Third group should get a different ID than the active second group"
    );

    // Create a fourth group after deleting group2, it should reuse group2's ID
    switch
        .client
        .multicast_group_delete(&group2_ip, &TEST_TAG)
        .await
        .expect("Should be able to delete second group");

    // Verify group2 was actually deleted
    let groups_after_delete2 = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups");
    assert!(
        !groups_after_delete2.iter().any(|g| get_group_ip(g) == group2_ip),
        "Group2 should be deleted"
    );

    let group4_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        13,
    ));
    let group4 = create_test_multicast_group(
        switch,
        group4_ip,
        Some(&TEST_TAG),
        &[(PhysPort(14), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Group4 should reuse Group2's underlay ID (LIFO: underlay ID was allocated last, returned first)
    assert_eq!(
        get_underlay_group_id(&group2),
        Some(get_external_group_id(&group4)),
        "Fourth group should reuse Group2's underlay ID due to LIFO recycling"
    );

    cleanup_test_group(switch, group3_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, group4_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_empty_then_add_members_ipv6() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        100,
    ));
    let external_group_ip =
        IpAddr::V6(Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, 100));

    // Create internal admin-scoped group (empty, no members)
    create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[], // No members (Omicron setup)
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create external group that references the internal group (empty, no members)
    let ipv6 = match internal_group_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    };

    let nat_target = types::ExternalNatTarget {
        internal_ip: ipv6.try_into().unwrap(),
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x00, 0x00, 0x01).into(),
        vni: 100.try_into().unwrap(),
    };

    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) }, // Test with VLAN like reference test
        sources: None,
    };

    switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create empty external IPv6 group");

    // Verify both groups have no members initially
    let groups = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups");

    let internal_group = groups
        .iter()
        .find(|g| get_group_ip(g) == internal_group_ip)
        .expect("Should find the created internal group");

    let external_group = groups
        .iter()
        .find(|g| get_group_ip(g) == external_group_ip)
        .expect("Should find the created external group");

    assert!(
        get_members(internal_group).map(|m| m.is_empty()).unwrap_or(true),
        "Empty internal group should have no members initially"
    );
    assert!(
        get_members(external_group).map(|m| m.is_empty()).unwrap_or(true),
        "Empty external group should have no members initially"
    );

    // Test: Send Geneve packet targeting internal group when empty - should have no replication
    let ingress_port = PhysPort(10);
    let src_ip = "2001:db8::1";
    let src_port = 3333;
    let dst_port = 4444;

    // Create the original IPv6 packet payload
    let src_mac = switch.get_port_mac(ingress_port).unwrap();
    let og_pkt = create_ipv6_multicast_packet(
        external_group_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Create Geneve packet targeting the internal group
    let geneve_pkt = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        2, // mcast_tag = 2 (allows both external and underlay replication)
        &self::deparse_without_vlan(&og_pkt)?,
    );

    let send =
        TestPacket { packet: Arc::new(geneve_pkt.clone()), port: ingress_port };

    // Verify no packets are replicated when group is empty
    switch.packet_test(vec![send], Vec::new())?;

    // Verify bitmap table is initially empty for both group IDs
    let bitmap_table_initial = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table initially");
    // Should have no bitmap entries when groups are empty
    assert!(
        bitmap_table_initial.entries.is_empty(),
        "Bitmap table should be empty when groups have no members"
    );

    // Test: Add members to the internal group using update (mix of External and Underlay)
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(18);
    let (port_id1, link_id1) = switch.link_id(egress1).unwrap();
    let (port_id2, link_id2) = switch.link_id(egress2).unwrap();
    let (port_id3, link_id3) = switch.link_id(egress3).unwrap();

    let external_member1 = types::MulticastGroupMember {
        port_id: port_id1,
        link_id: link_id1,
        direction: types::Direction::External,
    };

    let external_member2 = types::MulticastGroupMember {
        port_id: port_id2,
        link_id: link_id2,
        direction: types::Direction::External,
    };

    let underlay_member = types::MulticastGroupMember {
        port_id: port_id3,
        link_id: link_id3,
        direction: types::Direction::Underlay,
    };

    // Update the internal group to add members (2 external, 1 underlay)
    // Meaning: two decap/port-bitmap members.
    let update_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![
            external_member1.clone(),
            external_member2.clone(),
            underlay_member.clone(),
        ],
    };

    let ipv6_update: UnderlayMulticastIpv6 = match internal_group_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    }
    .try_into()
    .unwrap();

    switch
        .client
        .multicast_group_update_underlay(&ipv6_update, &TEST_TAG, &update_entry)
        .await
        .expect("Should update internal group with members");

    // Verify members were added
    let updated_groups = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list updated groups");

    let updated_internal = updated_groups
        .iter()
        .find(|g| get_group_ip(g) == internal_group_ip)
        .expect("Should find the updated internal group");

    assert_eq!(
        get_members(updated_internal).map(|m| m.len()).unwrap_or(0),
        3,
        "Internal group should now have 3 members (2 external, 1 underlay)"
    );

    // Test: Send Geneve packet again targeting internal group -
    // This should now replicate to all 3 members (2 external + 1 underlay)
    let og_pkt2 = create_ipv6_multicast_packet(
        external_group_ip,
        src_mac,
        "2001:db8::2", // Different source IP to differentiate packets
        3334,
        4445,
        Some(10),
    );

    // Test packet for use in final assertion
    let to_send_final = og_pkt2.clone();

    // Create Geneve packet for the underlay to underlay replication, no decap
    let to_send_again = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        2, // mcast_tag = 2 (allows both external and underlay replication)
        &self::deparse_without_vlan(&og_pkt2)?,
    );

    // Create expected packets for all three egress ports
    let expected1 = prepare_expected_pkt(
        switch,
        &og_pkt2,
        Some(10), // VLAN should come from external group
        None,     // No NAT target for external members
        egress1,
    );

    let expected2 = prepare_expected_pkt(
        switch,
        &og_pkt2,
        Some(10), // VLAN should come from external group
        None,     // No NAT target for external members (like reference test)
        egress2,
    );

    // Underlay member gets the Geneve packet unchanged
    let expected3 = prepare_expected_pkt(
        switch,
        &to_send_again,
        None, // No VLAN
        None, // No NAT target for underlay member
        egress3,
    );

    let send_again =
        TestPacket { packet: Arc::new(to_send_again), port: ingress_port };

    let expected_pkts = vec![
        TestPacket { packet: Arc::new(expected1), port: egress1 },
        TestPacket { packet: Arc::new(expected2), port: egress2 },
        TestPacket { packet: Arc::new(expected3), port: egress3 },
    ];

    // Verify packets are now replicated to all 3 members (2 external + 1 underlay)
    switch.packet_test(vec![send_again], expected_pkts)?;

    // Verify bitmap table now has entry for external group ID only (1 entry with bitmap of 2 ports)
    let bitmap_table_with_members = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table with members");
    assert_eq!(
        bitmap_table_with_members.entries.len(),
        1,
        "Bitmap table should have entry for external group ID when group has members"
    );

    // Test: Update internal group back to empty (remove all members).
    // Must pass same tag for validation.
    let empty_update_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![], // Remove all members
    };

    let ipv6_update: UnderlayMulticastIpv6 = match internal_group_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    }
    .try_into()
    .unwrap();

    switch
        .client
        .multicast_group_update_underlay(
            &ipv6_update,
            &TEST_TAG,
            &empty_update_entry,
        )
        .await
        .expect("Should update internal group back to empty");

    // Verify the group is now empty
    let groups_after_empty = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups after emptying");

    let empty_internal = groups_after_empty
        .iter()
        .find(|g| get_group_ip(g) == internal_group_ip)
        .expect("Should find the internal group");

    assert_eq!(
        get_members(empty_internal).map(|m| m.len()).unwrap_or(0),
        0,
        "Internal group should be empty again"
    );

    // Verify bitmap table is empty again after removing all members
    let bitmap_table_final = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table after emptying");
    // Should have no bitmap entries when group is empty again
    assert!(
        bitmap_table_final.entries.is_empty(),
        "Bitmap table should be empty again when group has no members"
    );

    let send_final =
        TestPacket { packet: Arc::new(to_send_final), port: ingress_port };

    // Should only see packet on ingress, no replication to egress ports
    let expected_final = vec![];

    switch.packet_test(vec![send_final], expected_final)?;

    // Re-add members after removing all. This exercises the full
    // empty -> members -> empty -> members cycle and verifies that
    // ASIC port state is properly cleaned up during the transition
    // to empty, so that re-adding does not fail with a duplicate
    // port error.
    let readd_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![external_member1, external_member2, underlay_member],
    };

    switch
        .client
        .multicast_group_update_underlay(&ipv6_update, &TEST_TAG, &readd_entry)
        .await
        .expect("Should re-add members after removing all");

    let groups_after_readd = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should list groups after re-add");

    let readd_internal = groups_after_readd
        .iter()
        .find(|g| get_group_ip(g) == internal_group_ip)
        .expect("Should find the internal group");

    assert_eq!(
        get_members(readd_internal).map(|m| m.len()).unwrap_or(0),
        3,
        "Internal group should have 3 members after re-add"
    );

    cleanup_test_group(switch, external_group_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_empty_then_add_members_ipv4() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        101,
    ));
    let external_group_ip = IpAddr::V4(Ipv4Addr::new(224, 1, 2, 100));

    // Create internal admin-scoped group (empty, no members)
    create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[], // No members
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create external group that references the internal group (empty, no members)
    let nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6 address"),
        },
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x02, 0x64).into(),
        vni: 100.try_into().unwrap(),
    };

    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) }, // Test with VLAN like reference test
        sources: None,
    };

    switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create empty external IPv4 group");

    // Verify both groups have no members initially
    let groups = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups");

    let internal_group = groups
        .iter()
        .find(|g| get_group_ip(g) == internal_group_ip)
        .expect("Should find the created internal group");

    let external_group = groups
        .iter()
        .find(|g| get_group_ip(g) == external_group_ip)
        .expect("Should find the created external group");

    assert!(
        get_members(internal_group).map(|m| m.is_empty()).unwrap_or(true),
        "Empty internal group should have no members initially"
    );
    assert!(
        get_members(external_group).map(|m| m.is_empty()).unwrap_or(true),
        "Empty external group should have no members initially"
    );

    // Test: Send Geneve packet targeting internal group when empty - should have no replication
    let ingress_port = PhysPort(10);
    let src_ip = "192.168.1.10";
    let src_port = 3333;
    let dst_port = 4444;

    // Create the original IPv4 packet payload
    let src_mac = switch.get_port_mac(ingress_port).unwrap();
    let og_pkt = create_ipv4_multicast_packet(
        external_group_ip,
        src_mac,
        src_ip,
        src_port,
        dst_port,
        Some(10),
    );

    // Create Geneve packet targeting the internal group
    let geneve_pkt = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        2, // mcast_tag = 2 (allows both external and underlay replication)
        &self::deparse_without_vlan(&og_pkt)?,
    );

    let send =
        TestPacket { packet: Arc::new(geneve_pkt.clone()), port: ingress_port };

    // Verify no packets are replicated when group is empty
    switch.packet_test(vec![send], Vec::new())?;

    // Verify bitmap table is initially empty for both group IDs
    let bitmap_table_initial = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table initially");
    // Should have no bitmap entries when groups are empty
    assert!(
        bitmap_table_initial.entries.is_empty(),
        "Bitmap table should be empty when groups have no members"
    );

    // Test: Add members to the internal group using update (mix of External and Underlay)
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(18);
    let (port_id1, link_id1) = switch.link_id(egress1).unwrap();
    let (port_id2, link_id2) = switch.link_id(egress2).unwrap();
    let (port_id3, link_id3) = switch.link_id(egress3).unwrap();

    let external_member1 = types::MulticastGroupMember {
        port_id: port_id1,
        link_id: link_id1,
        direction: types::Direction::External,
    };

    let external_member2 = types::MulticastGroupMember {
        port_id: port_id2,
        link_id: link_id2,
        direction: types::Direction::External,
    };

    let underlay_member = types::MulticastGroupMember {
        port_id: port_id3,
        link_id: link_id3,
        direction: types::Direction::Underlay,
    };

    // Update the internal group to add members (2 external, 1 underlay)
    let update_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![external_member1, external_member2, underlay_member],
    };

    let ipv6_update: UnderlayMulticastIpv6 = match internal_group_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    }
    .try_into()
    .unwrap();

    switch
        .client
        .multicast_group_update_underlay(&ipv6_update, &TEST_TAG, &update_entry)
        .await
        .expect("Should update internal group with members");

    // Verify members were added to the internal group
    let updated_groups = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list updated groups");

    let updated_internal = updated_groups
        .iter()
        .find(|g| get_group_ip(g) == internal_group_ip)
        .expect("Should find the updated internal group");

    assert_eq!(
        get_members(updated_internal).map(|m| m.len()).unwrap_or(0),
        3,
        "Internal group should now have 3 members (2 external, 1 underlay)"
    );

    // Test: Send Geneve packet again targeting internal group
    // This should now replicate to all 3 members
    let og_pkt2 = create_ipv4_multicast_packet(
        external_group_ip,
        src_mac,
        "10.1.1.2",
        1235,
        5679,
        Some(10),
    );

    // Test packet for use in final assertion
    let to_send_final = og_pkt2.clone();

    // Create Geneve packet for the second test
    let test_packet2 = common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        2, // mcast_tag = 2 (allows both external and underlay replication)
        &self::deparse_without_vlan(&og_pkt2)?,
    );

    // Create expected packets for all three egress ports
    let expected1 = prepare_expected_pkt(
        switch,
        &og_pkt2,
        Some(10), // VLAN should come from external group
        None,     // No NAT target for external members (like reference test)
        egress1,
    );

    let expected2 = prepare_expected_pkt(
        switch,
        &og_pkt2,
        Some(10), // VLAN should come from external group
        None,     // No NAT target for external members (like reference test)
        egress2,
    );

    // Underlay member gets the Geneve packet unchanged (like test_encapped_multicast_geneve_mcast_tag_to_underlay_members)
    let expected3 = prepare_expected_pkt(
        switch,
        &test_packet2,
        None, // No VLAN
        None, // No NAT target for underlay member
        egress3,
    );

    let send_again =
        TestPacket { packet: Arc::new(test_packet2), port: ingress_port };

    let expected_pkts = vec![
        TestPacket { packet: Arc::new(expected1), port: egress1 },
        TestPacket { packet: Arc::new(expected2), port: egress2 },
        TestPacket { packet: Arc::new(expected3), port: egress3 },
    ];

    // Verify packets are now replicated to all 3 members via NAT target
    switch.packet_test(vec![send_again], expected_pkts)?;

    // Verify bitmap table now has entry for external group ID only (underlay doesn't need decap bitmap)
    let bitmap_table_with_members = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table with members");
    // Should have bitmap entry for external group ID only (underlay doesn't need decap bitmap)
    assert_eq!(
        bitmap_table_with_members.entries.len(),
        1,
        "Bitmap table should have entry for external group ID when group has members"
    );

    // Test: Update internal group back to empty (remove all members)
    let empty_update_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![], // Remove all members
    };

    let ipv6_update: UnderlayMulticastIpv6 = match internal_group_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    }
    .try_into()
    .unwrap();

    switch
        .client
        .multicast_group_update_underlay(
            &ipv6_update,
            &TEST_TAG,
            &empty_update_entry,
        )
        .await
        .expect("Should update internal group back to empty");

    // Verify the group is now empty
    let groups_after_empty = switch
        .client
        .multicast_groups_list_stream(None)
        .try_collect::<Vec<_>>()
        .await
        .expect("Should be able to list groups after emptying");

    let empty_internal = groups_after_empty
        .iter()
        .find(|g| get_group_ip(g) == internal_group_ip)
        .expect("Should find the internal group");

    assert_eq!(
        get_members(empty_internal).map(|m| m.len()).unwrap_or(0),
        0,
        "Internal group should be empty again"
    );

    // Verify bitmap table is empty again after removing all members
    let bitmap_table_final = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table after emptying");
    // Should have no bitmap entries when group is empty again
    assert!(
        bitmap_table_final.entries.is_empty(),
        "Bitmap table should be empty again when group has no members"
    );

    // Test: Send packet again - should now only reach ingress (no replication)
    let send_final =
        TestPacket { packet: Arc::new(to_send_final), port: ingress_port };

    // Should only see packet on ingress, no replication to egress ports
    let expected_final = vec![];

    switch.packet_test(vec![send_final], expected_final)?;

    cleanup_test_group(switch, external_group_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_create_missing_nat_target_preserves_state() -> TestResult
{
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        102,
    ));
    let external_group_ip = IpAddr::V4(Ipv4Addr::new(224, 1, 2, 102));

    // Create internal group with members first
    create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[
            (PhysPort(15), types::Direction::External),
            (PhysPort(17), types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Get initial state - should have internal group but no external group
    let initial_groups = switch
        .client
        .multicast_groups_list(None, None)
        .await
        .expect("Should be able to list initial groups");
    let initial_internal_count = initial_groups.items.len();

    // Get initial table states
    let initial_route_table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await
        .expect("Should be able to dump route table");
    let initial_nat_table = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should be able to dump NAT table");
    let initial_bitmap_table = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table");
    let initial_src_filter_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should be able to dump source filter table");

    // Attempt to create external group that will cause failure during validation
    // Use a non-existent internal group IP to trigger "NAT target must be a tracked multicast group" error
    let invalid_internal_ip = match internal_group_ip {
        IpAddr::V6(ipv6) => {
            // Create a different admin-scoped IP that doesn't exist
            let mut bytes = ipv6.octets();
            bytes[15] = bytes[15].wrapping_add(1); // Change last byte
            Ipv6Addr::from(bytes)
        }
        _ => panic!("Expected IPv6 address"),
    };
    let nat_target = types::ExternalNatTarget {
        internal_ip: invalid_internal_ip.try_into().unwrap(),
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x02, 0x66).into(),
        vni: 200.try_into().unwrap(),
    };

    let external_entry = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: None,
        internal_forwarding: types::ExternalInternalForwarding { nat_target },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    // This should fail and trigger rollback
    let result =
        switch.client.multicast_group_create_external(&external_entry).await;

    // Verify the creation failed
    assert!(result.is_err(), "External group creation should have failed");

    // Verify rollback worked - check that no state was left behind

    // Group count should be unchanged
    let post_failure_groups = switch
        .client
        .multicast_groups_list(None, None)
        .await
        .expect("Should be able to list groups after rollback");
    assert_eq!(
        post_failure_groups.items.len(),
        initial_internal_count,
        "Group count should be unchanged after rollback"
    );

    // No external group should exist
    let external_groups: Vec<_> = post_failure_groups
        .items
        .iter()
        .filter(|g| get_group_ip(g) == external_group_ip)
        .collect();

    assert!(
        external_groups.is_empty(),
        "No external group should exist after rollback"
    );

    // Table states should be unchanged
    let post_route_table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await
        .expect("Should be able to dump route table");

    assert_eq!(
        post_route_table.entries.len(),
        initial_route_table.entries.len(),
        "Route table should be unchanged after rollback"
    );

    let post_nat_table = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should be able to dump NAT table");

    assert_eq!(
        post_nat_table.entries.len(),
        initial_nat_table.entries.len(),
        "NAT table should be unchanged after rollback"
    );

    let post_bitmap_table = switch
        .client
        .table_dump("Egress.mcast_egress.tbl_decap_ports", false)
        .await
        .expect("Should be able to dump bitmap table");

    assert_eq!(
        post_bitmap_table.entries.len(),
        initial_bitmap_table.entries.len(),
        "Bitmap table should be unchanged after rollback"
    );

    let post_src_filter_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should be able to dump source filter table");

    assert_eq!(
        post_src_filter_table.entries.len(),
        initial_src_filter_table.entries.len(),
        "Source filter table should be unchanged after rollback"
    );

    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_rollback_member_update_failure() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        103,
    ));

    // Create internal group with initial members
    create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[
            (PhysPort(15), types::Direction::External),
            (PhysPort(17), types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Get initial state
    let initial_group = switch
        .client
        .multicast_group_get(&internal_group_ip)
        .await
        .expect("Should be able to get initial group state");
    let initial_member_count =
        get_members(&initial_group.into_inner()).map(|m| m.len()).unwrap_or(0);

    // Try to add a member that should cause ASIC operations to fail
    // Use a valid port but with an invalid link ID that should cause issues
    let (valid_port_id, _) = switch.link_id(PhysPort(15)).unwrap(); // Use valid port 15
    let invalid_members = vec![types::MulticastGroupMember {
        port_id: valid_port_id,
        link_id: types::LinkId(255), // Use max u8 value which should cause ASIC failure
        direction: types::Direction::External,
    }];

    let update_request =
        types::MulticastGroupUpdateUnderlayEntry { members: invalid_members };

    let ipv6_update: UnderlayMulticastIpv6 = match internal_group_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    }
    .try_into()
    .unwrap();

    // This should fail and trigger rollback
    let result = switch
        .client
        .multicast_group_update_underlay(
            &ipv6_update,
            &TEST_TAG,
            &update_request,
        )
        .await;

    // Verify the update failed
    assert!(result.is_err(), "Member update should have failed");

    // Verify rollback worked - group should be unchanged
    let post_failure_group = switch
        .client
        .multicast_group_get(&internal_group_ip)
        .await
        .expect("Should be able to get group state after rollback")
        .into_inner();

    assert_eq!(
        get_members(&post_failure_group).map(|m| m.len()).unwrap_or(0),
        initial_member_count,
        "Member count should be unchanged after rollback"
    );

    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_update_invalid_nat_mac_preserves_state() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        104,
    ));
    let external_group_ip = IpAddr::V4(Ipv4Addr::new(224, 1, 2, 104));

    // Create internal group
    create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[(PhysPort(15), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Create external group with NAT
    let nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6 address"),
        },
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x02, 0x68).into(),
        vni: 104.try_into().unwrap(),
    };

    let external_entry = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    switch
        .client
        .multicast_group_create_external(&external_entry)
        .await
        .expect("Should create external group for NAT rollback test");

    // Get initial external group state
    let initial_external_group = switch
        .client
        .multicast_group_get(&external_group_ip)
        .await
        .expect("Should be able to get initial external group state");

    // Get initial NAT table state
    let initial_nat_table = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should be able to dump NAT table");

    // Attempt to update NAT target to invalid configuration that should fail
    let invalid_nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6 address"),
        },
        // Invalid MAC (not multicast)
        inner_mac: MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x00, 0x00).into(),
        vni: 300.try_into().unwrap(),
    };

    let invalid_update = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: invalid_nat_target,
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    // This should fail and trigger NAT rollback
    let result = switch
        .client
        .multicast_group_update_external(
            &external_group_ip.try_into().unwrap(),
            &TEST_TAG,
            &invalid_update,
        )
        .await;

    // Verify the update failed
    assert!(result.is_err(), "NAT update should have failed");

    // Verify rollback worked - external group should be unchanged
    let post_failure_external_group =
        switch.client.multicast_group_get(&external_group_ip).await.expect(
            "Should be able to get external group state after rollback",
        );

    // NAT target should be unchanged
    let initial_group_inner = initial_external_group.into_inner();
    let post_failure_group_inner = post_failure_external_group.into_inner();

    let initial_nat = get_nat_target(&initial_group_inner);
    let current_nat = get_nat_target(&post_failure_group_inner);

    assert!(initial_nat.is_some(), "Initial group should have NAT target");
    assert!(current_nat.is_some(), "Current group should have NAT target");

    if let (Some(original), Some(current)) = (initial_nat, current_nat) {
        assert_eq!(
            current.vni, original.vni,
            "VNI should be unchanged after rollback"
        );
        assert_eq!(
            current.inner_mac, original.inner_mac,
            "MAC should be unchanged after rollback"
        );
    }

    // Verify NAT table state is unchanged
    let post_nat_table = switch
        .client
        .table_dump("Ingress.nat_ingress.ingress_ipv4_mcast", false)
        .await
        .expect("Should be able to dump NAT table");

    assert_eq!(
        post_nat_table.entries.len(),
        initial_nat_table.entries.len(),
        "NAT table should be unchanged after rollback"
    );

    cleanup_test_group(switch, external_group_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_update_invalid_source_preserves_state() -> TestResult {
    let switch = &*get_switch().await;

    // First create the internal admin-scoped group that will be the NAT target
    let internal_multicast_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let egress1 = PhysPort(28);
    create_test_multicast_group(
        switch,
        internal_multicast_ip,
        Some(&TEST_TAG),
        &[(egress1, types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None }, // No NAT needed for internal groups
        None,
    )
    .await;

    // Create IPv4 SSM group that supports source filters
    let group_ip = IpAddr::V4(Ipv4Addr::new(232, 1, 1, 100)); // SSM range
    let nat_target = types::ExternalNatTarget {
        internal_ip: MULTICAST_NAT_IP.try_into().unwrap(),
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x01, 0x64).into(),
        vni: 100.try_into().unwrap(),
    };

    // Create initial SSM group with source filters
    let initial_sources = vec![
        types::IpSrc::Exact("10.1.1.1".parse().unwrap()),
        types::IpSrc::Exact("10.1.1.2".parse().unwrap()),
    ];

    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding { nat_target },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(initial_sources.clone()),
    };

    switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create SSM group with initial source filters");

    // Get initial source filter table state
    let initial_src_table = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_source_filter_ipv4", false)
        .await
        .expect("Should be able to dump source filter table");

    // Try to update with invalid sources that should cause validation failure and rollback
    let invalid_sources = vec![
        types::IpSrc::Exact("10.2.2.1".parse().unwrap()), // Valid source
        types::IpSrc::Exact("224.1.1.1".parse().unwrap()), // Invalid: multicast IP as source - should cause rollback
    ];

    let failing_update_entry = types::MulticastGroupUpdateExternalEntry {
        sources: Some(invalid_sources),
        internal_forwarding: external_group.internal_forwarding.clone(),
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
    };

    // This update should fail due to invalid multicast source IP
    let result = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &TEST_TAG,
            &failing_update_entry,
        )
        .await;

    // Verify the update failed
    assert!(
        result.is_err(),
        "Update should have failed with invalid multicast source IP"
    );

    // Verify rollback worked - original sources should still be in place
    let post_rollback_group = switch
        .client
        .multicast_group_get(&group_ip)
        .await
        .expect("Should be able to get group after rollback");

    let rollback_sources = get_sources(&post_rollback_group.into_inner())
        .as_ref()
        .map_or(0, |s| s.len());

    assert_eq!(
        rollback_sources,
        initial_sources.len(),
        "Source count should be unchanged after rollback"
    );

    // Verify source filter table is back to initial state (rollback worked)
    let post_rollback_src_table = switch
        .client
        .table_dump("Ingress.mcast_ingress.mcast_source_filter_ipv4", false)
        .await
        .expect("Should be able to dump source filter table after rollback");

    assert_eq!(
        post_rollback_src_table.entries.len(),
        initial_src_table.entries.len(),
        "Source filter table should be unchanged after rollback"
    );

    // Clean up external group first (it references internal group via NAT target)
    cleanup_test_group(switch, group_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, internal_multicast_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
async fn test_multicast_rollback_partial_member_addition() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        106,
    ));

    // Create internal group with initial members
    create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[
            (PhysPort(15), types::Direction::External),
            (PhysPort(16), types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let initial_group = switch
        .client
        .multicast_group_get(&internal_group_ip)
        .await
        .expect("Should be able to get initial group state");
    let initial_member_count =
        get_members(&initial_group.into_inner()).map(|m| m.len()).unwrap_or(0);

    // Create a mix of valid and invalid members to trigger partial addition failure
    let (valid_port_1, valid_link_1) = switch.link_id(PhysPort(17)).unwrap();
    let (valid_port_2, valid_link_2) = switch.link_id(PhysPort(18)).unwrap();
    let (valid_port_3, _) = switch.link_id(PhysPort(19)).unwrap();

    let mixed_members = vec![
        // Valid member - should be added successfully
        types::MulticastGroupMember {
            port_id: valid_port_1,
            link_id: valid_link_1,
            direction: types::Direction::External,
        },
        // Valid member - should be added successfully
        types::MulticastGroupMember {
            port_id: valid_port_2,
            link_id: valid_link_2,
            direction: types::Direction::Underlay,
        },
        // Invalid member - should cause failure after partial success
        types::MulticastGroupMember {
            port_id: valid_port_3,
            link_id: types::LinkId(250), // Invalid link ID
            direction: types::Direction::External,
        },
    ];

    let update_request =
        types::MulticastGroupUpdateUnderlayEntry { members: mixed_members };

    let ipv6_update: UnderlayMulticastIpv6 = match internal_group_ip {
        IpAddr::V6(ipv6) => ipv6,
        _ => panic!("Expected IPv6 address"),
    }
    .try_into()
    .unwrap();

    // This should fail after partially adding some members, triggering incremental rollback
    let result = switch
        .client
        .multicast_group_update_underlay(
            &ipv6_update,
            &TEST_TAG,
            &update_request,
        )
        .await;

    // Verify the update failed
    assert!(
        result.is_err(),
        "Partial member addition should have failed with invalid link ID"
    );

    // Verify rollback worked - should be back to original state
    let post_failure_group = switch
        .client
        .multicast_group_get(&internal_group_ip)
        .await
        .expect("Should be able to get group state after rollback")
        .into_inner();

    assert_eq!(
        get_members(&post_failure_group).map(|m| m.len()).unwrap_or(0),
        initial_member_count,
        "Member count should be unchanged after partial addition rollback"
    );

    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

#[tokio::test]
#[ignore]
#[allow(dead_code)]
async fn test_multicast_group_get_underlay() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        200,
    ));

    // Create an internal/underlay group
    let _created_group = create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[
            (PhysPort(10), types::Direction::External),
            (PhysPort(12), types::Direction::Underlay),
        ],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let retrieved_underlay = switch
        .client
        .multicast_group_get_underlay(
            &match internal_group_ip {
                IpAddr::V6(ipv6) => ipv6,
                _ => panic!("Expected IPv6 address"),
            }
            .try_into()
            .unwrap(),
        )
        .await
        .expect(
            "Should be able to get underlay group via admin-scoped endpoint",
        )
        .into_inner();

    // Verify the response matches what we created
    assert_eq!(IpAddr::from(retrieved_underlay.group_ip), internal_group_ip);
    assert_eq!(retrieved_underlay.tag, TEST_TAG.as_ref());
    assert_eq!(retrieved_underlay.members.len(), 2);

    // Compare with generic GET endpoint result
    let retrieved_generic = switch
        .client
        .multicast_group_get(&internal_group_ip)
        .await
        .expect("Should be able to get group via generic endpoint")
        .into_inner();

    // Verify both endpoints return consistent data for underlay groups
    match retrieved_generic {
        types::MulticastGroupResponse::Underlay {
            group_ip,
            tag,
            members,
            external_group_id,
            underlay_group_id,
        } => {
            assert_eq!(group_ip, retrieved_underlay.group_ip);
            assert_eq!(tag, retrieved_underlay.tag);
            assert_eq!(members, retrieved_underlay.members);
            assert_eq!(external_group_id, retrieved_underlay.external_group_id);
            assert_eq!(underlay_group_id, retrieved_underlay.underlay_group_id);
        }
        _ => {
            panic!(
                "Admin-scoped IPv6 group should return underlay response only"
            );
        }
    }
    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

const SOURCE_FILTER_IPV4_TABLE: &str =
    "Ingress.mcast_ingress.mcast_source_filter_ipv4";
const SOURCE_FILTER_IPV6_TABLE: &str =
    "Ingress.mcast_ingress.mcast_source_filter_ipv6";
const ANY_SOURCE_IPV4_TABLE: &str =
    "Ingress.mcast_ingress.mcast_any_source_ipv4";
const ANY_SOURCE_IPV6_TABLE: &str =
    "Ingress.mcast_ingress.mcast_any_source_ipv6";

async fn has_any_source_entry(switch: &Switch, group: IpAddr) -> bool {
    let table = match group {
        IpAddr::V4(_) => ANY_SOURCE_IPV4_TABLE,
        IpAddr::V6(_) => ANY_SOURCE_IPV6_TABLE,
    };
    let group = group.to_string();
    let dump = switch.client.table_dump(table, false).await.unwrap();
    dump.entries.iter().any(|entry| entry.keys.get("dst_addr") == Some(&group))
}

#[tokio::test]
#[ignore]
async fn test_source_filter_ipv4_collapses_to_any() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        0x300,
    ));
    let external_group_ip = IpAddr::V4(Ipv4Addr::new(239, 1, 1, 100));

    // Create internal group first
    let _internal = create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[(PhysPort(10), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6"),
        },
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x01, 0x64).into(),
        vni: 100.try_into().unwrap(),
    };

    // Get baseline source filter table state
    let baseline_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump source filter table");
    let baseline_count = baseline_table.entries.len();

    // Create external group with mixed sources: specific + `Any`
    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![
            types::IpSrc::Exact("192.168.1.1".parse().unwrap()),
            types::IpSrc::Exact("192.168.1.2".parse().unwrap()),
            types::IpSrc::Any,
        ]),
    };

    let created = switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create external group with sources")
        .into_inner();

    // Verify sources are normalized to None when `Any` is present
    // (`Any` subsumes all other sources, so they collapse to `None` in
    // the response)
    assert_eq!(
        created.sources, None,
        "Sources containing Any should be normalized to None"
    );

    let after_create_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump source filter table after create");

    assert_eq!(
        after_create_table.entries.len(),
        baseline_count,
        "Any should not add exact source entries"
    );
    assert!(has_any_source_entry(switch, external_group_ip).await);

    // Verify deletion ordering: attempting to delete internal group first should fail
    // because the external group still references it via NAT target
    let delete_internal_first_result = switch
        .client
        .multicast_group_delete(&internal_group_ip, &TEST_TAG)
        .await;

    if let Err(Error::ErrorResponse(resp)) = &delete_internal_first_result {
        let error_msg = format!("{resp:?}");
        assert!(
            error_msg.contains("still referenced"),
            "Error should mention the group is still referenced: {error_msg}"
        );
    } else {
        panic!("Expected ErrorResponse, got: {delete_internal_first_result:?}");
    }

    // Cleanup in correct order: external first, then internal
    cleanup_test_group(switch, external_group_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

/// Test IPv6 source filter collapsing when `IpSrc::Any` is present.
#[tokio::test]
#[ignore]
async fn test_source_filter_ipv6_collapses_to_any() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        0x310,
    ));
    // Non-admin-local IPv6 multicast address for external group
    let external_group_ip =
        IpAddr::V6(Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, 0x100));

    // Create internal group first
    let _internal = create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[(PhysPort(10), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6"),
        },
        inner_mac: MacAddr::new(0x33, 0x33, 0x00, 0x00, 0x01, 0x00).into(),
        vni: 100.try_into().unwrap(),
    };

    let baseline_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV6_TABLE, false)
        .await
        .expect("Should dump IPv6 source filter table");
    let baseline_count = baseline_table.entries.len();

    // Create external group with mixed sources: specific + `Any`
    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![
            types::IpSrc::Exact("2001:db8::1".parse().unwrap()),
            types::IpSrc::Exact("2001:db8::2".parse().unwrap()),
            types::IpSrc::Any,
        ]),
    };

    let created = switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create external group with sources")
        .into_inner();

    // Verify sources are normalized to `None` when `Any` is present
    assert_eq!(
        created.sources, None,
        "Sources containing Any should be normalized to None"
    );

    let after_create_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV6_TABLE, false)
        .await
        .expect("Should dump IPv6 source filter table after create");

    assert_eq!(
        after_create_table.entries.len(),
        baseline_count,
        "Any should not add exact source entries"
    );
    assert!(has_any_source_entry(switch, external_group_ip).await);

    // Verify deletion ordering: attempting to delete internal group first should fail
    // because the external group still references it via NAT target.
    // This is particularly important for IPv6 where external groups (ff0e::*)
    // sort AFTER internal groups (ff04::*) in BTreeMap iteration order.
    let delete_internal_first_result = switch
        .client
        .multicast_group_delete(&internal_group_ip, &TEST_TAG)
        .await;

    if let Err(Error::ErrorResponse(resp)) = &delete_internal_first_result {
        let error_msg = format!("{resp:?}");
        assert!(
            error_msg.contains("still referenced"),
            "Error should mention the group is still referenced: {error_msg}"
        );
    } else {
        panic!("Expected ErrorResponse, got: {delete_internal_first_result:?}");
    }

    // Cleanup in correct order: external first, then internal
    cleanup_test_group(switch, external_group_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

/// Test that updating a group from specific sources to include `Any`
/// results in the source filter table being updated correctly.
#[tokio::test]
#[ignore]
async fn test_source_filter_update_to_any() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        0x301,
    ));
    let external_group_ip = IpAddr::V4(Ipv4Addr::new(239, 1, 1, 101));

    // Create internal group
    let _internal = create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[(PhysPort(10), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6"),
        },
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x01, 0x65).into(),
        vni: 100.try_into().unwrap(),
    };

    let baseline_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump source filter table");
    let baseline_count = baseline_table.entries.len();

    // Create external group with only specific sources (no `Any`)
    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![
            types::IpSrc::Exact("192.168.1.1".parse().unwrap()),
            types::IpSrc::Exact("192.168.1.2".parse().unwrap()),
        ]),
    };

    switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create external group");

    // Should have 2 specific entries
    let after_create_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump table after create");

    assert_eq!(
        after_create_table.entries.len(),
        baseline_count + 2,
        "Should have 2 specific source entries"
    );

    // Update to include `Any`, simulating an "any source" member joining
    let update_entry = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![
            types::IpSrc::Exact("192.168.1.1".parse().unwrap()),
            types::IpSrc::Exact("192.168.1.2".parse().unwrap()),
            types::IpSrc::Any,
        ]),
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &external_group_ip.try_into().unwrap(),
            &TEST_TAG,
            &update_entry,
        )
        .await
        .expect("Should update external group")
        .into_inner();

    // Verify sources are normalized to `None` when `Any` is present
    assert_eq!(
        updated.sources, None,
        "Sources containing Any should be normalized to None after update"
    );

    let after_update_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump table after update");

    assert_eq!(
        after_update_table.entries.len(),
        baseline_count,
        "Widening should remove the exact source entries"
    );
    assert!(has_any_source_entry(switch, external_group_ip).await);

    // Narrow to specific sources for (*,G) -> (S,G) transitions, which is
    // exercised below with `sources: None`.
    let narrow_entry = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![
            types::IpSrc::Exact("192.168.1.1".parse().unwrap()),
            types::IpSrc::Exact("192.168.1.2".parse().unwrap()),
        ]),
    };

    let narrowed = switch
        .client
        .multicast_group_update_external(
            &external_group_ip.try_into().unwrap(),
            &TEST_TAG,
            &narrow_entry,
        )
        .await
        .expect("Should narrow external group sources")
        .into_inner();

    assert_eq!(
        narrowed.sources.as_deref().map(<[_]>::len),
        Some(2),
        "Narrowing should restore 2 specific sources"
    );

    let after_narrowed_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump table after narrowing");

    assert_eq!(
        after_narrowed_table.entries.len(),
        baseline_count + 2,
        "Narrowing should restore 2 specific entries"
    );
    assert!(!has_any_source_entry(switch, external_group_ip).await);

    let keep_entry = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let kept = switch
        .client
        .multicast_group_update_external(
            &external_group_ip.try_into().unwrap(),
            &TEST_TAG,
            &keep_entry,
        )
        .await
        .expect("Should update external group with sources: None")
        .into_inner();

    assert_eq!(
        kept.sources, narrowed.sources,
        "sources: None must preserve the current filter"
    );

    // Round-trip via GET to confirm the stored representation matches.
    let fetched = switch
        .client
        .multicast_group_get(&external_group_ip)
        .await
        .expect("Should get external group")
        .into_inner();

    assert_eq!(
        get_sources(&fetched),
        kept.sources,
        "GET after sources: None must agree with the update response"
    );

    let after_keep_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump table after sources: None");

    assert_eq!(
        after_keep_table.entries.len(),
        baseline_count + 2,
        "sources: None must keep the 2 specific entries"
    );

    // Cleanup in correct order: external first, then internal
    cleanup_test_group(switch, external_group_ip, &TEST_TAG).await.unwrap();
    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

/// Test that source filter entries are properly cleaned up when a group is deleted.
#[tokio::test]
#[ignore]
async fn test_source_filter_cleanup_on_delete() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        0x302,
    ));
    let external_group_ip = IpAddr::V4(Ipv4Addr::new(239, 1, 1, 102));

    // Create internal group
    let _internal = create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[(PhysPort(10), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6"),
        },
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x01, 0x66).into(),
        vni: 100.try_into().unwrap(),
    };

    let baseline_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump source filter table");
    let baseline_count = baseline_table.entries.len();

    // Create external group with sources
    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![
            types::IpSrc::Exact("192.168.1.1".parse().unwrap()),
            types::IpSrc::Exact("192.168.1.2".parse().unwrap()),
        ]),
    };

    switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create external group");

    // Verify entries were added
    let after_create_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump table after create");

    assert_eq!(
        after_create_table.entries.len(),
        baseline_count + 2,
        "Should have 2 source entries after create"
    );

    // Delete the external group
    cleanup_test_group(switch, external_group_ip, &TEST_TAG)
        .await
        .expect("Should delete external group");

    // Verify source filter entries were cleaned up
    let after_delete_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump table after delete");

    assert_eq!(
        after_delete_table.entries.len(),
        baseline_count,
        "Source filter entries should be cleaned up after group deletion"
    );

    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

/// Test that empty sources `Some(vec![])` is normalized to None and adds /0 entry.
#[tokio::test]
#[ignore]
async fn test_source_filter_empty_vec_normalizes_to_any() -> TestResult {
    let switch = &*get_switch().await;

    let internal_group_ip = IpAddr::V6(Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        0x303,
    ));
    let external_group_ip = IpAddr::V4(Ipv4Addr::new(239, 1, 1, 103));

    // Create internal group
    let _internal = create_test_multicast_group(
        switch,
        internal_group_ip,
        Some(&TEST_TAG),
        &[(PhysPort(10), types::Direction::External)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let nat_target = types::ExternalNatTarget {
        internal_ip: match internal_group_ip {
            IpAddr::V6(ipv6) => ipv6.try_into().unwrap(),
            _ => panic!("Expected IPv6"),
        },
        inner_mac: MacAddr::new(0x01, 0x00, 0x5e, 0x01, 0x01, 0x67).into(),
        vni: 100.try_into().unwrap(),
    };

    let baseline_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump source filter table");
    let baseline_count = baseline_table.entries.len();

    let external_group = types::MulticastGroupCreateExternalEntry {
        group_ip: external_group_ip.try_into().unwrap(),
        tag: Some(TEST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: Some(vec![]), // Empty vec should normalize to None
    };

    let created = switch
        .client
        .multicast_group_create_external(&external_group)
        .await
        .expect("Should create external group with empty sources")
        .into_inner();

    // Verify sources are normalized to None
    assert_eq!(
        created.sources, None,
        "Empty sources vec should be normalized to None"
    );

    let after_create_table = switch
        .client
        .table_dump(SOURCE_FILTER_IPV4_TABLE, false)
        .await
        .expect("Should dump source filter table after create");

    assert_eq!(
        after_create_table.entries.len(),
        baseline_count,
        "Empty sources should not add exact source entries"
    );
    assert!(has_any_source_entry(switch, external_group_ip).await);

    // Cleanup
    cleanup_test_group(switch, external_group_ip, &TEST_TAG).await.unwrap();

    assert!(!has_any_source_entry(switch, external_group_ip).await);

    cleanup_test_group(switch, internal_group_ip, &TEST_TAG).await
}

/// Test that updating non-existent groups returns 404.
#[tokio::test]
#[ignore]
async fn test_update_nonexistent_group_returns_404() -> TestResult {
    let switch = &*get_switch().await;
    let tag: MulticastTag = "nonexistent_test".parse().unwrap();

    // Case: Update non-existent underlay group
    let nonexistent_underlay: UnderlayMulticastIpv6 =
        Ipv6Addr::new(ADMIN_LOCAL_MULTICAST_PREFIX, 0, 0, 0, 0, 0, 0, 0xdead)
            .try_into()
            .unwrap();

    let (port_id, link_id) = switch.link_id(PhysPort(15)).unwrap();
    let underlay_update = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![types::MulticastGroupMember {
            port_id,
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let result = switch
        .client
        .multicast_group_update_underlay(
            &nonexistent_underlay,
            &tag,
            &underlay_update,
        )
        .await;

    match result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(resp.status(), 404, "Expected 404 for underlay update");
        }
        Ok(_) => panic!("Expected error for non-existent underlay group"),
        Err(e) => panic!("Expected ErrorResponse, got {:?}", e),
    }

    // Case: Update non-existent external group
    let nonexistent_external = IpAddr::V4(Ipv4Addr::new(239, 255, 255, 254));

    let external_update = types::MulticastGroupUpdateExternalEntry {
        external_forwarding: types::ExternalForwarding { vlan_id: Some(100) },
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: types::ExternalNatTarget {
                internal_ip: "ff04::1".parse().unwrap(),
                inner_mac: MacAddr::new(1, 0, 94, 0, 0, 1).into(),
                vni: 100.try_into().unwrap(),
            },
        },

        sources: None,
    };

    let result = switch
        .client
        .multicast_group_update_external(
            &nonexistent_external.try_into().unwrap(),
            &tag,
            &external_update,
        )
        .await;

    match result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(resp.status(), 404, "Expected 404 for external update");
        }
        Ok(_) => panic!("Expected error for non-existent external group"),
        Err(e) => panic!("Expected ErrorResponse, got {:?}", e),
    }

    Ok(())
}

/// Test that deleting non-existent groups returns 404, even with a tag.
///
/// Verifies that tag validation doesn't produce a misleading error when
/// the group doesn't exist in the first place.
#[tokio::test]
#[ignore]
async fn test_delete_nonexistent_group_returns_404() -> TestResult {
    let switch = &*get_switch().await;

    // Case: Delete non-existent group with a tag provided
    let nonexistent_ip = IpAddr::V4(Ipv4Addr::new(239, 255, 255, 253));

    let del_tag: MulticastTag = "some_tag".parse().unwrap();
    let result =
        switch.client.multicast_group_delete(&nonexistent_ip, &del_tag).await;

    match result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(
                resp.status(),
                404,
                "Expected 404 for non-existent group"
            );
        }
        Ok(_) => panic!("Expected error for non-existent group"),
        Err(e) => panic!("Expected ErrorResponse, got {:?}", e),
    }

    Ok(())
}

/// Test the delete+recreate recovery pattern for underlay groups.
///
/// Simulates Omicron's recovery flow when it encounters a 404.
#[tokio::test]
#[ignore]
async fn test_underlay_delete_recreate_recovery_flow() -> TestResult {
    let switch = &*get_switch().await;

    let group_ip: UnderlayMulticastIpv6 =
        Ipv6Addr::new(ADMIN_LOCAL_MULTICAST_PREFIX, 0, 0, 0, 0, 0, 0, 0x501)
            .try_into()
            .unwrap();
    let tag: MulticastTag = "recovery_flow_test".parse().unwrap();

    // Case: Create underlay group with initial member
    let (port_id_1, link_id_1) = switch.link_id(PhysPort(15)).unwrap();
    let create_entry = types::MulticastGroupCreateUnderlayEntry {
        group_ip,
        members: vec![types::MulticastGroupMember {
            port_id: port_id_1.clone(),
            link_id: link_id_1,
            direction: types::Direction::Underlay,
        }],
        tag: Some(tag.to_string()),
    };

    let created = switch
        .client
        .multicast_group_create_underlay(&create_entry)
        .await
        .expect("Should create underlay group");

    assert_eq!(created.into_inner().members.len(), 1);

    // Case: Delete the group (simulating recovery from stale state)
    switch
        .client
        .multicast_group_delete(&IpAddr::from(group_ip), &tag)
        .await
        .expect("Should delete group during recovery");

    // Case: Verify 404 on get after deletion
    let get_result =
        switch.client.multicast_group_get_underlay(&group_ip).await;

    match get_result {
        Err(Error::ErrorResponse(resp)) if resp.status() == 404 => {}
        _ => panic!("Expected 404 after delete, got {:?}", get_result),
    }

    // Case: Recreate with updated members
    let (port_id_2, link_id_2) = switch.link_id(PhysPort(17)).unwrap();
    let recreate_entry = types::MulticastGroupCreateUnderlayEntry {
        group_ip,
        members: vec![
            types::MulticastGroupMember {
                port_id: port_id_1.clone(),
                link_id: link_id_1,
                direction: types::Direction::Underlay,
            },
            types::MulticastGroupMember {
                port_id: port_id_2.clone(),
                link_id: link_id_2,
                direction: types::Direction::Underlay,
            },
        ],
        tag: Some(tag.to_string()),
    };

    let recreated = switch
        .client
        .multicast_group_create_underlay(&recreate_entry)
        .await
        .expect("Should recreate underlay group");

    // Case: Verify recreated group has correct state
    let recreated_inner = recreated.into_inner();
    assert_eq!(
        recreated_inner.members.len(),
        2,
        "Recreated group should have 2 members"
    );
    assert_eq!(recreated_inner.tag, tag.as_ref());

    // Verify we can fetch it
    let fetched = switch
        .client
        .multicast_group_get_underlay(&group_ip)
        .await
        .expect("Should fetch recreated group");

    assert_eq!(fetched.into_inner().members.len(), 2);

    // Cleanup
    switch
        .client
        .multicast_reset_by_tag(&tag)
        .await
        .expect("Should cleanup by tag");

    Ok(())
}

/// Tests the VLAN lifecycle for multicast groups, verifying route action
/// transitions through None -> Some(10) -> Some(20) -> None.
#[tokio::test]
#[ignore]
async fn test_vlan_lifecycle_route_entries() -> TestResult {
    let switch = &*get_switch().await;
    let tag: MulticastTag = "vlan_lifecycle_test".parse().unwrap();

    // Setup: create internal admin-scoped group for NAT target
    let internal_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let egress_port = PhysPort(28);
    create_test_multicast_group(
        switch,
        internal_ip,
        Some(&tag),
        &[(egress_port, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let group_ip = IpAddr::V4(MULTICAST_TEST_IPV4);
    let nat_target = create_nat_target_ipv4();
    let test_ip = "224.0.1.0";

    // Create without VLAN
    let create_no_vlan = types::MulticastGroupCreateExternalEntry {
        group_ip: group_ip.try_into().unwrap(),
        tag: Some(tag.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: None },
        sources: None,
    };

    switch
        .client
        .multicast_group_create_external(&create_no_vlan)
        .await
        .expect("Should create group without VLAN");

    // Update to add VLAN 10
    let update_add_vlan = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &tag,
            &update_add_vlan,
        )
        .await
        .expect("Should update group to add VLAN");
    assert_eq!(updated.into_inner().external_forwarding.vlan_id, Some(10));

    let table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await?
        .into_inner();
    assert!(
        has_vlan_action_for_ip(&table.entries, test_ip, 10),
        "Route entry should have forward_vlan(10) action"
    );

    // Update to change VLAN 10 -> 20, verify no stale entries
    let update_change_vlan = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(20) },
        sources: None,
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &tag,
            &update_change_vlan,
        )
        .await
        .expect("Should update group to change VLAN");
    assert_eq!(updated.into_inner().external_forwarding.vlan_id, Some(20));

    let table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await?
        .into_inner();
    assert!(
        has_vlan_action_for_ip(&table.entries, test_ip, 20),
        "Route entry should have forward_vlan(20) action"
    );
    assert!(
        !has_vlan_action_for_ip(&table.entries, test_ip, 10),
        "Should not have stale forward_vlan(10) action"
    );

    // Update to remove VLAN
    let update_remove_vlan = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: None },
        sources: None,
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &tag,
            &update_remove_vlan,
        )
        .await
        .expect("Should update group to remove VLAN");
    assert_eq!(updated.into_inner().external_forwarding.vlan_id, None);

    let table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter4.tbl", false)
        .await?
        .into_inner();
    assert!(
        !has_vlan_action_for_ip(&table.entries, test_ip, 20),
        "Should not have forward_vlan action after VLAN removal"
    );

    // Cleanup
    switch
        .client
        .multicast_reset_by_tag(&tag)
        .await
        .expect("Should cleanup by tag");

    Ok(())
}

/// IPv6 version of the VLAN lifecycle test. Exercises the same
/// None -> Some(10) -> Some(20) -> None transitions on an IPv6
/// external multicast group, verifying route and NAT table entries.
#[tokio::test]
#[ignore]
async fn test_vlan_lifecycle_route_entries_ipv6() -> TestResult {
    let switch = &*get_switch().await;
    let tag: MulticastTag = "vlan_lifecycle_v6_test".parse().unwrap();

    // Setup: create internal admin-scoped group for NAT target
    let internal_ip = IpAddr::V6(MULTICAST_NAT_IP);
    let egress_port = PhysPort(28);
    create_test_multicast_group(
        switch,
        internal_ip,
        Some(&tag),
        &[(egress_port, types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    // Use a distinct IPv6 multicast address (global scope, external group)
    let group_ip: IpAddr = "ff0e::1:2020".parse().unwrap();
    let nat_target = create_nat_target_ipv6();
    let test_ip = "ff0e::1:2020";

    // Create without VLAN
    let create_no_vlan = types::MulticastGroupCreateExternalEntry {
        group_ip: group_ip.try_into().unwrap(),
        tag: Some(tag.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: None },
        sources: None,
    };

    switch
        .client
        .multicast_group_create_external(&create_no_vlan)
        .await
        .expect("Should create IPv6 group without VLAN");

    // Update to add VLAN 10
    let update_add_vlan = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &tag,
            &update_add_vlan,
        )
        .await
        .expect("Should update IPv6 group to add VLAN");
    assert_eq!(updated.into_inner().external_forwarding.vlan_id, Some(10));

    let table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter6.tbl", false)
        .await?
        .into_inner();
    assert!(
        has_vlan_action_for_ip(&table.entries, test_ip, 10),
        "Route entry should have forward_vlan(10) action"
    );

    // Update to change VLAN 10 -> 20, verify no stale entries
    let update_change_vlan = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(20) },
        sources: None,
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &tag,
            &update_change_vlan,
        )
        .await
        .expect("Should update IPv6 group to change VLAN");
    assert_eq!(updated.into_inner().external_forwarding.vlan_id, Some(20));

    let table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter6.tbl", false)
        .await?
        .into_inner();
    assert!(
        has_vlan_action_for_ip(&table.entries, test_ip, 20),
        "Route entry should have forward_vlan(20) action"
    );
    assert!(
        !has_vlan_action_for_ip(&table.entries, test_ip, 10),
        "Should not have stale forward_vlan(10) action"
    );

    // Update to remove VLAN
    let update_remove_vlan = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: nat_target.clone(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: None },
        sources: None,
    };

    let updated = switch
        .client
        .multicast_group_update_external(
            &group_ip.try_into().unwrap(),
            &tag,
            &update_remove_vlan,
        )
        .await
        .expect("Should update IPv6 group to remove VLAN");
    assert_eq!(updated.into_inner().external_forwarding.vlan_id, None);

    let table = switch
        .client
        .table_dump("Ingress.l3_router.MulticastRouter6.tbl", false)
        .await?
        .into_inner();
    assert!(
        !has_vlan_action_for_ip(&table.entries, test_ip, 20),
        "Should not have forward_vlan action after VLAN removal"
    );

    // Cleanup
    switch
        .client
        .multicast_reset_by_tag(&tag)
        .await
        .expect("Should cleanup by tag");

    Ok(())
}

/// Tests that update operations validate tags.
///
/// When updating a multicast group, the provided tag must match the existing
/// group's tag. This prevents unauthorized modifications.
#[tokio::test]
#[ignore]
async fn test_underlay_update_rejects_tag_mismatch() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();

    // Create underlay group with explicit tag
    let create_entry = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::700".parse().unwrap(),
        tag: Some(TAG_A.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: port_id.clone(),
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let created = switch
        .client
        .multicast_group_create_underlay(&create_entry)
        .await
        .expect("Should create underlay group")
        .into_inner();

    let group_ip = created.group_ip;

    // Attempt update with wrong tag
    let update_entry = types::MulticastGroupUpdateUnderlayEntry {
        members: vec![types::MulticastGroupMember {
            port_id: port_id.clone(),
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let result = switch
        .client
        .multicast_group_update_underlay(&group_ip, &TAG_WRONG, &update_entry)
        .await;

    match &result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(
                resp.status(),
                400,
                "Update with wrong tag should return 400"
            );
            assert_eq!(
                resp.error_code.as_deref(),
                Some(MCAST_TAG_MISMATCH_ERROR_CODE)
            );
            // Security: error should not reveal the correct tag
            let body = format!("{:?}", resp);
            assert!(
                !body.contains(TAG_A.as_ref()),
                "Error message should not reveal correct tag"
            );
        }
        _ => {
            panic!("Expected ErrorResponse for tag mismatch, got: {:?}", result)
        }
    }

    // Cleanup
    switch
        .client
        .multicast_group_delete(&IpAddr::from(group_ip), &TAG_A)
        .await
        .expect("Should delete with correct tag");

    Ok(())
}

/// Tests tag validation on delete for underlay groups.
///
/// Complements test_multicast_del_tag_validation which tests external groups.
/// This test verifies underlay-specific delete behavior and includes explicit
/// GET verification after failed delete attempts.
#[tokio::test]
#[ignore]
async fn test_tag_validation_on_delete() -> TestResult {
    let switch = &*get_switch().await;

    let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();

    // Create underlay group
    let create_entry = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::800".parse().unwrap(),
        tag: Some(TAG_A.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: port_id.clone(),
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let created = switch
        .client
        .multicast_group_create_underlay(&create_entry)
        .await
        .expect("Should create underlay group")
        .into_inner();

    let group_ip = created.group_ip;

    // Attempt delete with wrong tag
    let result = switch
        .client
        .multicast_group_delete(&IpAddr::from(group_ip), &TAG_WRONG)
        .await;

    match &result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(
                resp.status(),
                400,
                "Delete with wrong tag should return 400"
            );
            assert_eq!(
                resp.error_code.as_deref(),
                Some(MCAST_TAG_MISMATCH_ERROR_CODE)
            );
        }
        _ => {
            panic!("Expected ErrorResponse for tag mismatch, got: {:?}", result)
        }
    }

    // Verify group still exists via GET
    let fetched = switch
        .client
        .multicast_group_get_underlay(&group_ip)
        .await
        .expect("Group should still exist after failed delete");

    assert_eq!(
        fetched.into_inner().tag,
        TAG_A.as_ref(),
        "Tag should be preserved"
    );

    // Delete with correct tag
    switch
        .client
        .multicast_group_delete(&IpAddr::from(group_ip), &TAG_A)
        .await
        .expect("Should delete with correct tag");

    Ok(())
}

/// Tests additional tag validation scenarios:
/// - External group update with wrong tag
/// - Case-sensitive tag matching
/// - Reset by non-existent tag (no-op)
#[tokio::test]
#[ignore]
async fn test_tag_validation() -> TestResult {
    let switch = &*get_switch().await;

    // Case: External group update with wrong tag

    // Create internal group for NAT target
    let internal_ip: IpAddr = MULTICAST_NAT_IP.into();
    create_test_multicast_group(
        switch,
        internal_ip,
        Some(&TEST_TAG),
        &[(PhysPort(11), types::Direction::Underlay)],
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let external_ip = IpAddr::V4(Ipv4Addr::new(224, 0, 12, 1));
    let create_entry = types::MulticastGroupCreateExternalEntry {
        group_ip: external_ip.try_into().unwrap(),
        tag: Some(TAG_A.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: create_nat_target_ipv4(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(10) },
        sources: None,
    };

    switch
        .client
        .multicast_group_create_external(&create_entry)
        .await
        .expect("Should create external group");

    let update_entry = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: create_nat_target_ipv4(),
        },
        external_forwarding: types::ExternalForwarding { vlan_id: Some(20) },
        sources: None,
    };

    let result = switch
        .client
        .multicast_group_update_external(
            &external_ip.try_into().unwrap(),
            &TAG_WRONG,
            &update_entry,
        )
        .await;

    match &result {
        Err(Error::ErrorResponse(resp)) => {
            assert_eq!(
                resp.status(),
                400,
                "Update with wrong tag should return 400"
            );
            assert_eq!(
                resp.error_code.as_deref(),
                Some(MCAST_TAG_MISMATCH_ERROR_CODE)
            );
            assert!(
                !format!("{:?}", resp).contains(TAG_A.as_ref()),
                "Error should not reveal tag"
            );
        }
        _ => panic!("Expected ErrorResponse for tag mismatch"),
    }

    cleanup_test_group(switch, external_ip, &TAG_A).await.unwrap();
    cleanup_test_group(switch, internal_ip, &TEST_TAG).await.unwrap();

    // Case: Case-sensitive tag matching

    let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();

    let case_tag: MulticastTag = "CaseSensitiveTag".parse().unwrap();
    let create_entry = types::MulticastGroupCreateUnderlayEntry {
        group_ip: "ff04::900".parse().unwrap(),
        tag: Some(case_tag.to_string()),
        members: vec![types::MulticastGroupMember {
            port_id: port_id.clone(),
            link_id,
            direction: types::Direction::Underlay,
        }],
    };

    let created = switch
        .client
        .multicast_group_create_underlay(&create_entry)
        .await
        .expect("Should create group")
        .into_inner();

    let case_group_ip = created.group_ip;

    let del_tag: MulticastTag = "casesensitivetag".parse().unwrap();
    let result = switch
        .client
        .multicast_group_delete(&IpAddr::from(case_group_ip), &del_tag)
        .await;

    assert!(
        matches!(&result, Err(Error::ErrorResponse(resp)) if resp.status() == 400),
        "Case-insensitive tag should fail"
    );

    switch
        .client
        .multicast_group_delete(&IpAddr::from(case_group_ip), &case_tag)
        .await
        .expect("Should delete with correct case");

    // Case: Reset by non-existent tag (no-op)

    let nonexistent_tag: MulticastTag = "nonexistent_tag_xyz".parse().unwrap();
    switch
        .client
        .multicast_reset_by_tag(&nonexistent_tag)
        .await
        .expect("Reset with non-existent tag should succeed");

    Ok(())
}

fn encap_from_sled(
    og_pkt: &packet::Packet,
    nat_target: &types::ExternalNatTarget,
    mcast_tag: u8,
) -> anyhow::Result<packet::Packet> {
    Ok(common::gen_geneve_packet_with_mcast_tag(
        L3Endpoint::new(GIMLET_MAC.into(), GIMLET_IP.into()),
        L3Endpoint::new(
            Ipv6Addr::from(nat_target.internal_ip)
                .derive_multicast_mac()
                .into(),
            nat_target.internal_ip.into(),
        ),
        geneve::GENEVE_UDP_PORT,
        nat_target.vni.as_u32(),
        mcast_tag,
        &self::deparse_without_vlan(og_pkt)?,
    ))
}

fn source_pkt(
    switch: &Switch,
    group_ip: IpAddr,
    src_ip: IpAddr,
) -> packet::Packet {
    let src_mac = switch.get_port_mac(PhysPort(10)).unwrap();
    let src_ip = src_ip.to_string();
    match group_ip {
        IpAddr::V4(_) => create_ipv4_multicast_packet(
            group_ip,
            src_mac,
            &src_ip,
            3333,
            4444,
            Some(10),
        ),
        IpAddr::V6(_) => create_ipv6_multicast_packet(
            group_ip,
            src_mac,
            &src_ip,
            3333,
            4444,
            Some(10),
        ),
    }
}

/// Test that traffic is replicated for groups past index 1024 once 2048
/// underlay and 2048 external groups are installed.
///
/// A packet from a sled goes to the last group, and a packet from an uplink
/// goes through NAT ingress to the second-to-last group.
///
/// The capacity tests in `table_tests.rs` fill the tables without sending
/// traffic.
#[tokio::test]
#[ignore]
async fn test_encapped_high_index_group_delivered() -> TestResult {
    const GROUPS: usize = 2048;
    let switch = &*get_switch().await;

    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let egress3 = PhysPort(19);
    let external_members = [
        (egress1, types::Direction::External),
        (egress2, types::Direction::External),
    ];
    let underlay_members = [(egress3, types::Direction::Underlay)];
    let base_group: u32 = Ipv4Addr::new(239, 2, 0, 0).into();

    reset_after(switch, &TEST_TAG, async {
        let mut groups = Vec::with_capacity(GROUPS);
        for idx in 0..GROUPS {
            let members: &[_] = if idx == GROUPS - 2 {
                &underlay_members
            } else {
                &external_members
            };
            let idx = u16::try_from(idx).unwrap();
            let underlay_ip = Ipv6Addr::new(
                ADMIN_LOCAL_MULTICAST_PREFIX,
                0,
                0,
                0,
                0,
                0,
                1,
                idx,
            );
            create_test_multicast_group(
                switch,
                IpAddr::V6(underlay_ip),
                Some(&TEST_TAG),
                members,
                None,
                types::ExternalForwarding { vlan_id: None },
                None,
            )
            .await;

            let group_ip = IpAddr::V4((base_group + u32::from(idx)).into());
            let nat_target = types::ExternalNatTarget {
                internal_ip: underlay_ip.try_into().unwrap(),
                ..create_nat_target_ipv4()
            };
            create_test_multicast_group(
                switch,
                group_ip,
                Some(&TEST_TAG),
                &[],
                Some(nat_target.clone()),
                types::ExternalForwarding { vlan_id: None },
                None,
            )
            .await;
            groups.push((group_ip, nat_target));
        }

        let (sled_group, sled_nat) = &groups[GROUPS - 1];
        let (nat_group, nat_target) = &groups[GROUPS - 2];
        let og_pkt = create_ipv4_multicast_packet(
            *sled_group,
            switch.get_port_mac(ingress).unwrap(),
            "192.168.1.5",
            3333,
            4444,
            None,
        );
        let ext_pkt =
            source_pkt(switch, *nat_group, "192.168.1.6".parse().unwrap());
        let test_pkts = vec![
            TestPacket {
                packet: Arc::new(encap_from_sled(&og_pkt, sled_nat, 0)?),
                port: ingress,
            },
            TestPacket { packet: Arc::new(ext_pkt.clone()), port: ingress },
        ];
        let mut expected_pkts: Vec<_> = [egress1, egress2]
            .into_iter()
            .map(|port| TestPacket {
                packet: Arc::new(prepare_expected_pkt(
                    switch, &og_pkt, None, None, port,
                )),
                port,
            })
            .collect();
        expected_pkts.push(TestPacket {
            packet: Arc::new(prepare_expected_pkt(
                switch,
                &ext_pkt,
                None,
                Some(nat_target),
                egress3,
            )),
            port: egress3,
        });

        switch.packet_test(test_pkts, expected_pkts)
    })
    .await
}

async fn table_entry_pkts(
    switch: &Switch,
    table: &str,
    keys: &[(&str, IpAddr)],
) -> anyhow::Result<Option<u64>> {
    let entries = switch.client.table_counters(table, true).await?.into_inner();
    entries
        .iter()
        .find(|entry| {
            keys.iter().all(|(name, ip)| {
                entry.keys.get(*name).and_then(|value| value.parse().ok())
                    == Some(*ip)
            })
        })
        .map(|entry| {
            entry.data.pkts.with_context(|| {
                format!("no packet count in {table} for {keys:?}")
            })
        })
        .transpose()
}

async fn await_table_entry_pkts(
    switch: &Switch,
    table: &str,
    keys: &[(&str, IpAddr)],
    expected: u64,
) -> TestResult {
    let mut observed = None;
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        observed = table_entry_pkts(switch, table, keys).await?;
        if observed == Some(expected) {
            return Ok(());
        }
    }
    Err(anyhow!(
        "{table} entry {keys:?} expected {expected} packets, \
         observed {observed:?}"
    ))
}

async fn create_external_with_underlay(
    switch: &Switch,
    underlay_ip: Ipv6Addr,
    group_ip: IpAddr,
    members: &[(PhysPort, types::Direction)],
    vlan: Option<u16>,
    sources: Option<Vec<types::IpSrc>>,
) -> types::ExternalNatTarget {
    create_test_multicast_group(
        switch,
        IpAddr::V6(underlay_ip),
        Some(&TEST_TAG),
        members,
        None,
        types::ExternalForwarding { vlan_id: None },
        None,
    )
    .await;

    let template = match group_ip {
        IpAddr::V4(_) => create_nat_target_ipv4(),
        IpAddr::V6(_) => create_nat_target_ipv6(),
    };
    let nat_target = types::ExternalNatTarget {
        internal_ip: underlay_ip.try_into().unwrap(),
        ..template
    };
    create_test_multicast_group(
        switch,
        group_ip,
        Some(&TEST_TAG),
        &[],
        Some(nat_target.clone()),
        types::ExternalForwarding { vlan_id: vlan },
        sources,
    )
    .await;
    nat_target
}

async fn run_source_filter_counters_test(
    switch: &Switch,
    any_source_group: IpAddr,
    exact_source_group: IpAddr,
    any_group_source: &str,
    allowed_source: &str,
    unlisted_source: &str,
) -> TestResult {
    let ingress = PhysPort(10);
    let egress1 = PhysPort(15);
    let egress2 = PhysPort(17);
    let members = [
        (egress1, types::Direction::External),
        (egress2, types::Direction::External),
    ];
    let vlan = Some(10);
    let any_group_source: IpAddr = any_group_source.parse()?;
    let allowed_source: IpAddr = allowed_source.parse()?;
    let unlisted_source: IpAddr = unlisted_source.parse()?;
    let (any_source_table, source_filter_table) = match any_source_group {
        IpAddr::V4(_) => (ANY_SOURCE_IPV4_TABLE, SOURCE_FILTER_IPV4_TABLE),
        IpAddr::V6(_) => (ANY_SOURCE_IPV6_TABLE, SOURCE_FILTER_IPV6_TABLE),
    };

    let any_source_nat = create_external_with_underlay(
        switch,
        "ff04::2:1".parse()?,
        any_source_group,
        &members,
        vlan,
        None,
    )
    .await;
    let exact_source_nat = create_external_with_underlay(
        switch,
        "ff04::2:2".parse()?,
        exact_source_group,
        &members,
        vlan,
        Some(vec![types::IpSrc::Exact(allowed_source)]),
    )
    .await;

    let any_source_og_pkt =
        source_pkt(switch, any_source_group, any_group_source);
    let allowed_og_pkt = source_pkt(switch, exact_source_group, allowed_source);
    let unlisted_og_pkt =
        source_pkt(switch, exact_source_group, unlisted_source);

    let test_pkts = vec![
        TestPacket {
            packet: Arc::new(encap_from_sled(
                &any_source_og_pkt,
                &any_source_nat,
                0,
            )?),
            port: ingress,
        },
        TestPacket {
            packet: Arc::new(encap_from_sled(
                &allowed_og_pkt,
                &exact_source_nat,
                0,
            )?),
            port: ingress,
        },
        TestPacket {
            packet: Arc::new(encap_from_sled(
                &unlisted_og_pkt,
                &exact_source_nat,
                0,
            )?),
            port: ingress,
        },
    ];
    let expected_pkts = [&any_source_og_pkt, &allowed_og_pkt]
        .into_iter()
        .flat_map(|og_pkt| {
            [egress1, egress2].into_iter().map(move |port| TestPacket {
                packet: Arc::new(prepare_expected_pkt(
                    switch, og_pkt, vlan, None, port,
                )),
                port,
            })
        })
        .collect();

    let any_source_keys = [("dst_addr", any_source_group)];
    let allowed_keys =
        [("src_addr", allowed_source), ("dst_addr", exact_source_group)];
    let unlisted_keys =
        [("src_addr", unlisted_source), ("dst_addr", exact_source_group)];

    let any_source_baseline =
        table_entry_pkts(switch, any_source_table, &any_source_keys)
            .await?
            .with_context(|| {
                format!("no {any_source_table} entry for {any_source_group}")
            })?;
    let allowed_baseline =
        table_entry_pkts(switch, source_filter_table, &allowed_keys)
            .await?
            .with_context(|| {
                format!("no {source_filter_table} entry for {allowed_keys:?}")
            })?;
    anyhow::ensure!(
        table_entry_pkts(switch, source_filter_table, &unlisted_keys)
            .await?
            .is_none(),
        "unexpected {source_filter_table} entry for {unlisted_keys:?}"
    );
    let filtered_baseline =
        switch.get_counter("multicast_src_filtered", None).await?;

    switch.packet_test(test_pkts, expected_pkts)?;

    check_counter_incremented(
        switch,
        "multicast_src_filtered",
        filtered_baseline,
        1,
        None,
    )
    .await?;
    await_table_entry_pkts(
        switch,
        any_source_table,
        &any_source_keys,
        any_source_baseline + 1,
    )
    .await?;
    await_table_entry_pkts(
        switch,
        source_filter_table,
        &allowed_keys,
        allowed_baseline + 1,
    )
    .await?;
    anyhow::ensure!(
        table_entry_pkts(switch, source_filter_table, &unlisted_keys)
            .await?
            .is_none(),
        "filtered source created a {source_filter_table} entry for \
         {unlisted_keys:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore]
async fn test_mcast_source_filter_counters() -> TestResult {
    let switch = &*get_switch().await;

    for (any_source_group, exact_source_group, sources) in [
        (
            IpAddr::V4(MULTICAST_TEST_IPV4),
            IpAddr::V4(MULTICAST_TEST_IPV4_SSM),
            ["10.1.1.1", "192.168.1.5", "192.168.1.6"],
        ),
        (
            IpAddr::V6(MULTICAST_TEST_IPV6),
            IpAddr::V6(MULTICAST_TEST_IPV6_SSM),
            ["2001:db8::99", "2001:db8::1", "2001:db8::2"],
        ),
    ] {
        let [any_group_source, allowed_source, unlisted_source] = sources;
        reset_after(
            switch,
            &TEST_TAG,
            run_source_filter_counters_test(
                switch,
                any_source_group,
                exact_source_group,
                any_group_source,
                allowed_source,
                unlisted_source,
            ),
        )
        .await?;
    }
    Ok(())
}
