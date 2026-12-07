// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::sync::Arc;

use packet::Endpoint;
use packet::L3Endpoint;
use packet::Packet;
use packet::eth;

use crate::integration_tests::common;
use crate::integration_tests::common::PktCallbacks;
use crate::integration_tests::common::prelude::*;

// Build a UDP packet with a Geneve payload.  Because it isn't addressed to a
// switch IP address, the switch should forward it unmolested.
#[tokio::test]
#[ignore]
async fn test_geneve() -> TestResult {
    let switch = &*get_switch().await;
    test_geneve_impl(switch, |_| Ok(())).await
}

/// Encapsulated IPv4 fragments are forwarded without complaint.
///
/// OPTE doesn't currently support this, but sidecar has no issue with it.
#[tokio::test]
#[ignore]
async fn test_geneve_first_ipv4_fragment() -> TestResult {
    let switch = &*get_switch().await;
    self::test_geneve_impl(switch, PktCallbacks::first_fragment).await
}

/// Test above but for a later fragment.
#[tokio::test]
#[ignore]
async fn test_geneve_last_ipv4_fragment() -> TestResult {
    let switch = &*get_switch().await;
    self::test_geneve_impl(switch, PktCallbacks::last_fragment).await
}

/// Runs a packet test between VPC peers.
///
/// The `modify_inner` callback can be used to arbitrarily
/// change the packet before encapsulation.
async fn test_geneve_impl(
    switch: &Switch,
    modify_inner: impl FnOnce(&mut Packet) -> anyhow::Result<()>,
) -> TestResult {
    let ingress_port = PhysPort(10);
    let uplink_port = PhysPort(14);
    let router_ip = "fd00:1122:3344:0101::1";
    let uplink_route = "fd00:1122:3344:0101::/56";
    let router_mac = "02:aa:bb:cc:dd:ee".parse()?;
    common::set_route_ipv6(switch, uplink_route, uplink_port, router_ip)
        .await?;
    common::add_neighbor_ipv6(switch, router_ip, router_mac).await?;

    let vpc_src_ip = "172.16.10.33";
    let vpc_src_mac = "04:01:01:01:01:01";
    let vpc_src_port = 3333;
    let vpc_dst_ip = "10.10.10.2";
    let vpc_dst_mac = "04:01:01:01:01:02";
    let vpc_dst_port = 4444;
    let mut inner = common::gen_udp_packet(
        Endpoint::parse(vpc_src_mac, vpc_src_ip, vpc_src_port).unwrap(),
        Endpoint::parse(vpc_dst_mac, vpc_dst_ip, vpc_dst_port).unwrap(),
    );
    modify_inner(&mut inner)?;
    let payload = inner.deparse().unwrap().to_vec();

    let mut to_send = common::gen_geneve_packet(
        L3Endpoint::new(
            "e0:d5:5e:67:89:ab".parse()?,
            "fd00:1122:7788:0101::4".parse()?,
        ),
        L3Endpoint::new(
            "e0:d5:5e:67:89:ac".parse()?,
            "fd00:1122:3344:0101::5".parse()?,
        ),
        3333,
        345,
        &[],
        &payload,
    );
    eth::EthHdr::rewrite_dmac(&mut to_send, router_mac);
    let to_recv = common::gen_packet_routed(switch, uplink_port, &to_send);
    let send = TestPacket { packet: Arc::new(to_send), port: ingress_port };
    let expected = TestPacket { packet: Arc::new(to_recv), port: uplink_port };

    // These tests are a bit slower, for non-obvious reasons.
    switch.packet_test(vec![send], vec![expected])
}

// Sidecar can carry several geneve options between underlay ports.
// Note: we do not guarantee this is order-preserving!
#[tokio::test]
#[ignore]
async fn test_geneve_multiopt() -> TestResult {
    let switch = &*get_switch().await;

    let ingress_port = PhysPort(10);
    let uplink_port = PhysPort(14);
    let router_ip = "fd00:1122:3344:0101::1";
    let uplink_route = "fd00:1122:3344:0101::/56";
    let router_mac = "02:aa:bb:cc:dd:ee".parse()?;
    common::set_route_ipv6(switch, uplink_route, uplink_port, router_ip)
        .await?;
    common::add_neighbor_ipv6(switch, router_ip, router_mac).await?;

    let vpc_src_ip = "172.16.10.33";
    let vpc_src_mac = "04:01:01:01:01:01";
    let vpc_src_port = 3333;
    let vpc_dst_ip = "10.10.10.2";
    let vpc_dst_mac = "04:01:01:01:01:02";
    let vpc_dst_port = 4444;
    let payload = common::gen_udp_packet(
        Endpoint::parse(vpc_src_mac, vpc_src_ip, vpc_src_port).unwrap(),
        Endpoint::parse(vpc_dst_mac, vpc_dst_ip, vpc_dst_port).unwrap(),
    )
    .deparse()
    .unwrap()
    .to_vec();

    let mut to_send = common::gen_geneve_packet(
        L3Endpoint::new(
            "e0:d5:5e:67:89:ab".parse()?,
            "fd00:1122:7788:0101::4".parse()?,
        ),
        L3Endpoint::new(
            "e0:d5:5e:67:89:ac".parse()?,
            "fd00:1122:3344:0101::5".parse()?,
        ),
        3333,
        345,
        &[
            // Does this combination make sense? Maybe not today, but
            // we could have a type-zero-with-body (if we have it carry the
            // VNI origin for e.g. VPC peering) combined with MSS.
            // Ditto for its combination with multicast info.
            common::OxideGeneveOption::External,
            common::OxideGeneveOption::Mss(1448),
        ],
        &payload,
    );
    eth::EthHdr::rewrite_dmac(&mut to_send, router_mac);
    let to_recv = common::gen_packet_routed(switch, uplink_port, &to_send);
    let send = TestPacket { packet: Arc::new(to_send), port: ingress_port };
    let to_recv = Arc::new(to_recv);
    let expected =
        TestPacket { packet: Arc::clone(&to_recv), port: uplink_port };

    switch.packet_test(vec![send], vec![expected])?;

    // Now, verify that options are present (but canonically ordered)
    // if we put them in in a different order.
    let mut to_send = common::gen_geneve_packet(
        L3Endpoint::new(
            "e0:d5:5e:67:89:ab".parse()?,
            "fd00:1122:7788:0101::4".parse()?,
        ),
        L3Endpoint::new(
            "e0:d5:5e:67:89:ac".parse()?,
            "fd00:1122:3344:0101::5".parse()?,
        ),
        3333,
        345,
        &[
            // Swapped!
            common::OxideGeneveOption::Mss(1448),
            common::OxideGeneveOption::External,
        ],
        &payload,
    );
    eth::EthHdr::rewrite_dmac(&mut to_send, router_mac);
    let send = TestPacket { packet: Arc::new(to_send), port: ingress_port };
    let expected = TestPacket { packet: to_recv, port: uplink_port };

    // Sidecar, at least for today, orders options by ID.
    switch.packet_test(vec![send], vec![expected])
}
