// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use ::common::network::MacAddr;
use ::common::table::TableType;
use futures::TryStreamExt;
use oxnet::Ipv4Net;
use oxnet::Ipv6Net;
use oxnet::MulticastMac;
use reqwest::StatusCode;

use dpd_client::ClientInfo;
use dpd_client::ResponseValue;
use dpd_client::types;
use dpd_types::mcast::{MulticastTag, UnderlayMulticastIpv6};

use crate::integration_tests::common::prelude::*;
use crate::integration_tests::common::reset_after;

// The expected sizes of each table.  The values are copied from constants.p4.
//
// Note: Some tables appear to be 1 entry smaller than the p4 code would
// suggest.  This happens because the SDE reserves a single entry for the
// default action in each table.  For most tables, it also silently increases
// the size of the table to account for that entry.  These tables are so densely
// packed in the TCAM or SRAM that there is no room for the growth.
//
// TODO: Add an API that exports the table usage data currently shipped to
// oximeter, which will let this test query dpd for the table size rather than
// hardcoding it below.
//
// LPM lookups live in TCAM, placing entries without hash conflicts.
// The exact-match index->target tables behind them are cuckoo-managed SRAM
// (see pipe_mgr/cuckoo_move.h in p4lang/open-p4studio). Without enough
// hash ways, cuckoo conflicts can cap capacity a few % below what's
// declared. The @ways(8) annotation on those route tables helps us reach full
// occupancy on this build. It is normal for these sizes to change slightly
// after updating the P4 code. If the table size appears to change
// dramatically, that's worth investigating. If it only changes by an
// entry or two, it's fine to just adjust the constant below to match the
// observed result.
const IPV4_LPM_SIZE: usize = 8191; // ipv4 forwarding table
const IPV6_LPM_SIZE: usize = 8191; // ipv6 forwarding table

const SWITCH_IPV4_ADDRS_SIZE: usize = 511; // ipv4 addrs assigned to our ports
const SWITCH_IPV6_ADDRS_SIZE: usize = 511; // ipv6 addrs assigned to our ports
const IPV4_NAT_TABLE_SIZE: usize = 1024; // nat routing table
const IPV6_NAT_TABLE_SIZE: usize = 1024; // nat routing table
const IPV4_ARP_SIZE: usize = 512; // arp cache
const IPV6_NEIGHBOR_SIZE: usize = 512; // ipv6 neighbor cache
const IPV4_EXTERNAL_MULTICAST_GROUPS: usize = 8192;
const IPV6_EXTERNAL_MULTICAST_GROUPS: usize = 4096;
const IPV6_UNDERLAY_MULTICAST_GROUPS: usize =
    IPV4_EXTERNAL_MULTICAST_GROUPS + IPV6_EXTERNAL_MULTICAST_GROUPS;
const IPV6_MULTICAST_ROUTE_TABLE_SIZE: usize =
    IPV6_UNDERLAY_MULTICAST_GROUPS + IPV6_EXTERNAL_MULTICAST_GROUPS;
const MCAST_SOURCE_FILTER_IPV4_SIZE: usize = 4096;
const MCAST_SOURCE_FILTER_IPV6_SIZE: usize = 2048;
const SSM_SOURCES_PER_GROUP: usize = 8;
const MCAST_TAG: &str = "mcast_table_test"; // multicast group tag

// The result of a table insert or delete API operation.
type OpResult<T> =
    Result<ResponseValue<T>, dpd_client::Error<dpd_client::types::Error>>;

fn gen_ipv4_addr(idx: usize) -> Ipv4Addr {
    let base_addr: u32 = Ipv4Addr::new(192, 168, 0, 0).into();
    (base_addr + idx as u32).into()
}

fn gen_ipv6_addr(idx: usize) -> Ipv6Addr {
    Ipv6Addr::new(0xfc00, 0xaabb, 0xccdd, 0x18, 0x8, 0x20ff, 0xfe1d, idx as u16)
}

fn gen_ipv4_cidr(idx: usize) -> Ipv4Net {
    Ipv4Net::new(gen_ipv4_addr(idx), 32).unwrap()
}

fn gen_ipv6_cidr(idx: usize) -> Ipv6Net {
    Ipv6Net::new(gen_ipv6_addr(idx), 128).unwrap()
}

// Generates valid IPv6 multicast addresses that are admin-local (scope 4).
fn gen_ipv6_multicast_addr(idx: usize) -> Ipv6Addr {
    // Use admin-local multicast addresses (ff04::/16)
    // This ensures they will be created as internal groups
    Ipv6Addr::new(
        ADMIN_LOCAL_MULTICAST_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        (1000 + idx) as u16,
    )
}

// For each table we want to test, we define functions to insert, delete, and
// count entries.
trait TableTest<I = (), D = ()> {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<I>;
    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<D>;
    async fn count_entries(switch: &Switch) -> usize;
}

fn assert_table_full_at<T: std::fmt::Debug>(
    result: OpResult<T>,
    table: TableType,
) {
    let error = result.expect_err("expected a table capacity error");
    let dpd_client::Error::ErrorResponse(inner) = error else {
        panic!("Expected an error response exceeding {table}: {error:?}");
    };
    assert_eq!(inner.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(
        inner.message,
        table.to_string(),
        "expected {table} to be the full table"
    );
}

async fn test_table_capacity<T, I, D>(table_size: usize) -> TestResult
where
    T: TableTest<I, D>,
    I: std::fmt::Debug,
{
    let switch = &*get_switch().await;
    fill_table_capacity::<T, I, D>(switch, table_size).await
}

// Verify that we can fill and empty a table, and that it has exactly the
// capacity that we expect.
async fn fill_table_capacity<T, I, D>(
    switch: &Switch,
    table_size: usize,
) -> TestResult
where
    T: TableTest<I, D>,
    I: std::fmt::Debug,
{
    // Verify that the table is now empty
    assert_eq!(T::count_entries(switch).await, 0);

    // Add one entry at a time until we reach the expected capacity of the table
    for i in 0..table_size {
        T::insert_entry(switch, i)
            .await
            .unwrap_or_else(|e| panic!("failed to insert entry {i}: {e:?}"));
    }

    // Add another entry, which we expect to fail as we overflow the table
    let res = T::insert_entry(switch, table_size).await.unwrap_err();
    let dpd_client::Error::ErrorResponse(inner) = res else {
        panic!(
            "Expected an error response exceeding table size.
	    response: {res:?}",
        );
    };
    assert_eq!(inner.status(), StatusCode::INSUFFICIENT_STORAGE);

    // Verify that the total entries in the table matches the capacity of the
    // table
    assert_eq!(T::count_entries(switch).await, table_size);

    // Remove each entry from the table individually
    for i in 0..table_size {
        T::delete_entry(switch, i)
            .await
            .unwrap_or_else(|e| panic!("failed to delete entry {i}: {e:?}"));
    }

    // Verify that the table is now empty
    assert_eq!(T::count_entries(switch).await, 0);
    Ok(())
}

impl TableTest for types::Ipv4Entry {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        switch
            .client
            .link_ipv4_create(
                &port_id,
                &link_id,
                &switch.client.ipv4_entry(gen_ipv4_addr(idx)),
            )
            .await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        let tag = Some(switch.client.inner().tag.as_str());
        switch
            .client
            .link_ipv4_delete(&port_id, &link_id, &gen_ipv4_addr(idx), tag)
            .await
    }

    async fn count_entries(switch: &Switch) -> usize {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        switch
            .client
            .link_ipv4_list_stream(&port_id, &link_id, None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_ipv4_full() -> TestResult {
    // The limit for the switch port addresses is half the size of the table
    // because each address consumes two table entries: one to "accept" on the
    // correct port and one to "drop" on all the other ports.
    test_table_capacity::<types::Ipv4Entry, (), ()>(SWITCH_IPV4_ADDRS_SIZE / 2)
        .await
}

impl TableTest for types::Ipv6Entry {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        switch
            .client
            .link_ipv6_create(
                &port_id,
                &link_id,
                &switch.client.ipv6_entry(gen_ipv6_addr(idx)),
            )
            .await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        let tag = Some(switch.client.inner().tag.as_str());
        switch
            .client
            .link_ipv6_delete(&port_id, &link_id, &gen_ipv6_addr(idx), tag)
            .await
    }

    async fn count_entries(switch: &Switch) -> usize {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        switch
            .client
            .link_ipv6_list_stream(&port_id, &link_id, None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_ipv6_full() -> TestResult {
    // The limit for the switch port addresses is half the size of the table
    // because each address consumes two table entries: one to "accept" on the
    // correct port and one to "drop" on all the other ports.
    test_table_capacity::<types::Ipv6Entry, (), ()>(SWITCH_IPV6_ADDRS_SIZE / 2)
        .await
}

impl TableTest for types::ArpEntry {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let entry = types::ArpEntry {
            ip: gen_ipv4_addr(idx).into(),
            mac: MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab).into(),
            tag: switch.client.inner().tag.clone(),
            update: String::new(),
        };
        switch.client.arp_create(&entry).await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        switch.client.arp_delete(&gen_ipv4_addr(idx)).await
    }

    async fn count_entries(switch: &Switch) -> usize {
        switch
            .client
            .arp_list_stream(None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_arp_full() -> TestResult {
    test_table_capacity::<types::ArpEntry, (), ()>(IPV4_ARP_SIZE).await
}

struct NdpEntry {}

impl TableTest for NdpEntry {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let entry = types::ArpEntry {
            ip: gen_ipv6_addr(idx).into(),
            mac: MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab).into(),
            tag: switch.client.inner().tag.clone(),
            update: String::new(),
        };
        switch.client.ndp_create(&entry).await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        switch.client.ndp_delete(&gen_ipv6_addr(idx)).await
    }

    async fn count_entries(switch: &Switch) -> usize {
        switch
            .client
            .ndp_list_stream(None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_ndp_full() -> TestResult {
    test_table_capacity::<NdpEntry, (), ()>(IPV6_NEIGHBOR_SIZE).await
}

impl TableTest for types::Ipv4Nat {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let external_ip = Ipv4Addr::new(192, 168, 0, 1);

        let tgt = types::NatTarget {
            internal_ip: Ipv6Addr::new(
                ADMIN_LOCAL_MULTICAST_PREFIX,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
            ),
            inner_mac: MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab).into(),
            vni: 0.try_into().unwrap(),
        };
        switch
            .client
            .nat_ipv4_create(&external_ip, idx as u16, idx as u16, &tgt)
            .await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let external_ip = Ipv4Addr::new(192, 168, 0, 1);
        switch.client.nat_ipv4_delete(&external_ip, idx as u16).await
    }

    async fn count_entries(switch: &Switch) -> usize {
        let external_ip = Ipv4Addr::new(192, 168, 0, 1);
        switch
            .client
            .nat_ipv4_list_stream(&external_ip, None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_natv4_full() -> TestResult {
    test_table_capacity::<types::Ipv4Nat, (), ()>(IPV4_NAT_TABLE_SIZE).await
}

impl TableTest for types::Ipv6Nat {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let external_ip = "fd00:1122:1122:0101::4".parse::<Ipv6Addr>().unwrap();

        let tgt = types::NatTarget {
            internal_ip: "fd00:1122:7788:0101::4".parse::<Ipv6Addr>().unwrap(),
            inner_mac: MacAddr::new(0xe0, 0xd5, 0x5e, 0x67, 0x89, 0xab).into(),
            vni: 0.try_into().unwrap(),
        };
        switch
            .client
            .nat_ipv6_create(&external_ip, idx as u16, idx as u16, &tgt)
            .await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let external_ip = "fd00:1122:1122:0101::4".parse::<Ipv6Addr>().unwrap();
        switch.client.nat_ipv6_delete(&external_ip, idx as u16).await
    }

    async fn count_entries(switch: &Switch) -> usize {
        let external_ip = "fd00:1122:1122:0101::4".parse::<Ipv6Addr>().unwrap();
        switch
            .client
            .nat_ipv6_list_stream(&external_ip, None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_natv6_full() -> TestResult {
    test_table_capacity::<types::Ipv6Nat, (), ()>(IPV6_NAT_TABLE_SIZE).await
}

struct RouteV4 {}

impl TableTest for RouteV4 {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        let route = types::Ipv4RouteUpdate {
            cidr: gen_ipv4_cidr(idx),
            target: types::RouteTarget::V4(types::Ipv4Route {
                tag: switch.client.inner().tag.clone(),
                port_id,
                link_id,
                tgt_ip: "10.10.10.1".parse::<Ipv4Addr>().unwrap(),
                vlan_id: None,
            }),
            replace: false,
        };
        switch.client.route_ipv4_set(&route).await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let cidr = gen_ipv4_cidr(idx);
        switch.client.route_ipv4_delete(&cidr).await
    }

    async fn count_entries(switch: &Switch) -> usize {
        switch
            .client
            .route_ipv4_list_stream(None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_routev4_full() -> TestResult {
    test_table_capacity::<RouteV4, (), ()>(IPV4_LPM_SIZE).await
}

struct RouteV6 {}

impl TableTest for RouteV6 {
    async fn insert_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let (port_id, link_id) = switch.link_id(PhysPort(11)).unwrap();
        let route = types::Ipv6RouteUpdate {
            cidr: gen_ipv6_cidr(idx),
            target: types::Ipv6Route {
                tag: switch.client.inner().tag.clone(),
                port_id,
                link_id,
                tgt_ip: "fd00:1122:1122:0101::4".parse::<Ipv6Addr>().unwrap(),
                vlan_id: None,
            },
            replace: false,
        };
        switch.client.route_ipv6_set(&route).await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let cidr = gen_ipv6_cidr(idx);
        switch.client.route_ipv6_delete(&cidr).await
    }

    async fn count_entries(switch: &Switch) -> usize {
        switch
            .client
            .route_ipv6_list_stream(None)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_routev6_full() -> TestResult {
    test_table_capacity::<RouteV6, (), ()>(IPV6_LPM_SIZE).await
}
struct MulticastReplicationTableTest {}
impl TableTest<types::MulticastGroupUnderlayResponse, ()>
    for MulticastReplicationTableTest
{
    async fn insert_entry(
        switch: &Switch,
        idx: usize,
    ) -> OpResult<types::MulticastGroupUnderlayResponse> {
        let (port_id1, link_id1) = switch.link_id(PhysPort(11)).unwrap();
        let (port_id2, link_id2) = switch.link_id(PhysPort(12)).unwrap();

        // Only IPv6 admin-local multicast addresses for replication table testing
        let group_ip = gen_ipv6_multicast_addr(idx);

        // Admin-local IPv6 groups are internal with replication info and members
        let internal_entry = types::MulticastGroupCreateUnderlayEntry {
            group_ip: UnderlayMulticastIpv6::try_from(group_ip).unwrap(),
            tag: Some(MCAST_TAG.to_string()),
            members: vec![
                types::MulticastGroupMember {
                    port_id: port_id1.clone(),
                    link_id: link_id1,
                    direction: types::Direction::External,
                },
                types::MulticastGroupMember {
                    port_id: port_id2.clone(),
                    link_id: link_id2,
                    direction: types::Direction::External,
                },
            ],
        };
        switch.client.multicast_group_create_underlay(&internal_entry).await
    }

    async fn delete_entry(switch: &Switch, idx: usize) -> OpResult<()> {
        let ip = IpAddr::V6(gen_ipv6_multicast_addr(idx));
        let del_tag: MulticastTag =
            MCAST_TAG.parse().expect("tag should parse");
        switch.client.multicast_group_delete(&ip, &del_tag).await
    }

    async fn count_entries(switch: &Switch) -> usize {
        // Count only underlay groups with our test tag (since this tests replication table capacity)
        switch
            .client
            .multicast_groups_list_by_tag_stream(
                &MCAST_TAG.parse::<MulticastTag>().unwrap(),
                None,
            )
            .try_collect::<Vec<_>>()
            .await
            .expect("Should be able to list groups by tag paginated")
            .len()
    }
}

#[tokio::test]
#[ignore]
async fn test_multicast_replication_table_full() -> TestResult {
    let switch = &*get_switch().await;
    assert_table_sizes(
        switch,
        &[
            (TableType::McastIpv6, IPV6_UNDERLAY_MULTICAST_GROUPS),
            (TableType::McastEgressDecapPorts, IPV6_UNDERLAY_MULTICAST_GROUPS),
        ],
    )
    .await;
    let tag = MCAST_TAG.parse().expect("tag should parse");
    reset_after(
        switch,
        &tag,
        fill_table_capacity::<
            MulticastReplicationTableTest,
            types::MulticastGroupUnderlayResponse,
            (),
        >(switch, IPV6_UNDERLAY_MULTICAST_GROUPS),
    )
    .await
}

async fn assert_table_sizes(switch: &Switch, expected: &[(TableType, usize)]) {
    for &(table, size) in expected {
        let dump = switch
            .client
            .table_dump(&table.to_string(), false)
            .await
            .unwrap_or_else(|error| panic!("dump {table}: {error:?}"));
        assert_eq!(usize::try_from(dump.size).unwrap(), size, "{table} size");
    }
}

fn gen_ipv4_multicast_addr(idx: usize) -> Ipv4Addr {
    let base_addr: u32 = Ipv4Addr::new(239, 1, 0, 0).into();
    (base_addr + u32::try_from(idx).unwrap()).into()
}

fn gen_ipv4_ssm_addr(idx: usize) -> Ipv4Addr {
    let base_addr: u32 = Ipv4Addr::new(232, 1, 0, 0).into();
    (base_addr + u32::try_from(idx).unwrap()).into()
}

fn gen_ipv6_external_addr(idx: usize) -> Ipv6Addr {
    Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 1, u16::try_from(idx).unwrap())
}

fn gen_ipv6_ssm_addr(idx: usize) -> Ipv6Addr {
    Ipv6Addr::new(0xff3e, 0, 0, 0, 0, 0, 0xf000, u16::try_from(idx).unwrap())
}

fn gen_ipv4_source(idx: usize) -> IpAddr {
    let base_addr: u32 = Ipv4Addr::new(10, 1, 0, 1).into();
    IpAddr::V4((base_addr + u32::try_from(idx).unwrap()).into())
}

fn gen_ipv6_source(idx: usize) -> IpAddr {
    let last = u16::try_from(idx + 1).unwrap();
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
}

async fn create_underlay(
    switch: &Switch,
    idx: usize,
) -> OpResult<types::MulticastGroupUnderlayResponse> {
    let underlay = types::MulticastGroupCreateUnderlayEntry {
        group_ip: gen_ipv6_multicast_addr(idx).try_into().unwrap(),
        tag: Some(MCAST_TAG.to_string()),
        members: Vec::new(),
    };
    switch.client.multicast_group_create_underlay(&underlay).await
}

async fn create_external(
    switch: &Switch,
    group_ip: IpAddr,
    underlay_idx: usize,
    sources: Option<Vec<types::IpSrc>>,
) -> OpResult<types::MulticastGroupExternalResponse> {
    let external = types::MulticastGroupCreateExternalEntry {
        group_ip: group_ip.try_into().unwrap(),
        tag: Some(MCAST_TAG.to_string()),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: types::ExternalNatTarget {
                internal_ip: gen_ipv6_multicast_addr(underlay_idx)
                    .try_into()
                    .unwrap(),
                inner_mac: MacAddr::from(group_ip.derive_multicast_mac())
                    .into(),
                vni: 100.try_into().unwrap(),
            },
        },
        external_forwarding: types::ExternalForwarding { vlan_id: None },
        sources,
    };
    switch.client.multicast_group_create_external(&external).await
}

async fn del_group(switch: &Switch, group_ip: IpAddr) {
    let tag: MulticastTag = MCAST_TAG.parse().expect("tag should parse");
    switch
        .client
        .multicast_group_delete(&group_ip, &tag)
        .await
        .unwrap_or_else(|error| panic!("delete {group_ip}: {error:?}"));
}

async fn table_actions(switch: &Switch, table: TableType) -> Vec<String> {
    switch
        .client
        .table_dump(&table.to_string(), false)
        .await
        .unwrap_or_else(|error| panic!("dump {table}: {error:?}"))
        .into_inner()
        .entries
        .into_iter()
        .map(|entry| entry.action)
        .collect()
}

fn count_actions(actions: &[String], prefix: &str) -> usize {
    actions.iter().filter(|action| action.starts_with(prefix)).count()
}

async fn exact_source_entries(switch: &Switch) -> usize {
    table_actions(switch, TableType::McastIpv4SrcFilter).await.len()
        + table_actions(switch, TableType::McastIpv6SrcFilter).await.len()
}

async fn any_source_entries(switch: &Switch) -> usize {
    table_actions(switch, TableType::McastIpv4AnySource).await.len()
        + table_actions(switch, TableType::McastIpv6AnySource).await.len()
}

#[tokio::test]
#[ignore]
async fn test_multicast_any_source_table_full() -> TestResult {
    let switch = &*get_switch().await;
    assert_table_sizes(
        switch,
        &[
            (TableType::NatIngressIpv4Mcast, IPV4_EXTERNAL_MULTICAST_GROUPS),
            (TableType::RouteIpv4Mcast, IPV4_EXTERNAL_MULTICAST_GROUPS),
            (TableType::McastIpv4AnySource, IPV4_EXTERNAL_MULTICAST_GROUPS),
            (TableType::NatIngressIpv6Mcast, IPV6_EXTERNAL_MULTICAST_GROUPS),
            (TableType::McastIpv6AnySource, IPV6_EXTERNAL_MULTICAST_GROUPS),
            (TableType::RouteIpv6Mcast, IPV6_MULTICAST_ROUTE_TABLE_SIZE),
        ],
    )
    .await;

    let tag = MCAST_TAG.parse().expect("tag should parse");
    reset_after(switch, &tag, async {
        for idx in 0..IPV6_UNDERLAY_MULTICAST_GROUPS {
            create_underlay(switch, idx).await.unwrap_or_else(|error| {
                panic!("create underlay {idx}: {error:?}")
            });
        }
        for idx in 0..IPV4_EXTERNAL_MULTICAST_GROUPS {
            let group_ip = IpAddr::V4(gen_ipv4_multicast_addr(idx));
            create_external(switch, group_ip, idx, None)
                .await
                .unwrap_or_else(|error| panic!("create {group_ip}: {error:?}"));
        }
        for idx in 0..IPV6_EXTERNAL_MULTICAST_GROUPS {
            let group_ip = IpAddr::V6(gen_ipv6_external_addr(idx));
            let underlay_idx = IPV4_EXTERNAL_MULTICAST_GROUPS + idx;
            create_external(switch, group_ip, underlay_idx, None)
                .await
                .unwrap_or_else(|error| panic!("create {group_ip}: {error:?}"));
        }

        for (table, size, action) in [
            (
                TableType::McastIpv4AnySource,
                IPV4_EXTERNAL_MULTICAST_GROUPS,
                "allow_any_mcastv4",
            ),
            (
                TableType::McastIpv6AnySource,
                IPV6_EXTERNAL_MULTICAST_GROUPS,
                "allow_any_mcastv6",
            ),
        ] {
            let actions = table_actions(switch, table).await;
            assert_eq!(actions.len(), size, "{table} entries");
            assert_eq!(count_actions(&actions, action), size, "{table}");
        }
        assert_eq!(exact_source_entries(switch).await, 0);

        let v6_first = IpAddr::V6(gen_ipv6_external_addr(0));
        let v6_first_underlay = IPV4_EXTERNAL_MULTICAST_GROUPS;
        del_group(switch, v6_first).await;
        let v4_next =
            IpAddr::V4(gen_ipv4_multicast_addr(IPV4_EXTERNAL_MULTICAST_GROUPS));
        assert_table_full_at(
            create_external(switch, v4_next, v6_first_underlay, None).await,
            TableType::McastIpv4AnySource,
        );
        assert_eq!(
            table_actions(switch, TableType::McastIpv4AnySource).await.len(),
            IPV4_EXTERNAL_MULTICAST_GROUPS,
        );

        let v4_first = IpAddr::V4(gen_ipv4_multicast_addr(0));
        del_group(switch, v4_first).await;
        create_external(switch, v6_first, v6_first_underlay, None)
            .await
            .expect("Should recreate the first IPv6 external group");
        let v6_next =
            IpAddr::V6(gen_ipv6_external_addr(IPV6_EXTERNAL_MULTICAST_GROUPS));
        assert_table_full_at(
            create_external(switch, v6_next, 0, None).await,
            TableType::McastIpv6AnySource,
        );
        assert_eq!(
            table_actions(switch, TableType::McastIpv6AnySource).await.len(),
            IPV6_EXTERNAL_MULTICAST_GROUPS,
        );
    })
    .await;

    assert_eq!(any_source_entries(switch).await, 0);
    assert_eq!(exact_source_entries(switch).await, 0);
    Ok(())
}

struct McastCapacityCase {
    ssm_group: fn(usize) -> IpAddr,
    source: fn(usize) -> IpAddr,
    asm_group: IpAddr,
    source_filter: TableType,
    source_action: &'static str,
    filter_size: usize,
    any_source: TableType,
    any_action: &'static str,
}

async fn check_exact_source_capacity(
    switch: &Switch,
    underlay_base: usize,
    case: McastCapacityCase,
) {
    let McastCapacityCase {
        ssm_group,
        source,
        asm_group,
        source_filter,
        source_action,
        filter_size,
        any_source,
        any_action,
    } = case;
    let ssm_groups = filter_size / SSM_SOURCES_PER_GROUP;
    let exact = |sources: std::ops::Range<usize>| {
        Some(sources.map(|idx| types::IpSrc::Exact(source(idx))).collect())
    };

    for idx in 0..ssm_groups {
        let underlay_idx = underlay_base + idx;
        create_underlay(switch, underlay_idx).await.unwrap_or_else(|error| {
            panic!("create underlay {underlay_idx}: {error:?}")
        });
        let group_ip = ssm_group(idx);
        let first = idx * SSM_SOURCES_PER_GROUP;
        create_external(
            switch,
            group_ip,
            underlay_idx,
            exact(first..first + SSM_SOURCES_PER_GROUP),
        )
        .await
        .unwrap_or_else(|error| panic!("create {group_ip}: {error:?}"));
    }
    assert!(table_actions(switch, any_source).await.is_empty());

    let next_underlay = underlay_base + ssm_groups;
    create_underlay(switch, next_underlay).await.unwrap_or_else(|error| {
        panic!("create underlay {next_underlay}: {error:?}")
    });
    assert_table_full_at(
        create_external(
            switch,
            ssm_group(ssm_groups),
            next_underlay,
            exact(filter_size..filter_size + 1),
        )
        .await,
        source_filter,
    );
    create_external(switch, asm_group, next_underlay, None)
        .await
        .unwrap_or_else(|error| panic!("create {asm_group}: {error:?}"));

    let actions = table_actions(switch, source_filter).await;
    assert_eq!(actions.len(), filter_size, "{source_filter} entries");
    assert_eq!(count_actions(&actions, source_action), filter_size);
    let actions = table_actions(switch, any_source).await;
    assert_eq!(actions.len(), 1, "{any_source} entries");
    assert_eq!(count_actions(&actions, any_action), 1);
}

#[tokio::test]
#[ignore]
async fn test_multicast_exact_source_table_full() -> TestResult {
    let switch = &*get_switch().await;
    assert_table_sizes(
        switch,
        &[
            (TableType::McastIpv4SrcFilter, MCAST_SOURCE_FILTER_IPV4_SIZE),
            (TableType::McastIpv6SrcFilter, MCAST_SOURCE_FILTER_IPV6_SIZE),
        ],
    )
    .await;
    assert_eq!(exact_source_entries(switch).await, 0);
    assert_eq!(any_source_entries(switch).await, 0);

    let tag = MCAST_TAG.parse().expect("tag should parse");
    reset_after(switch, &tag, async {
        check_exact_source_capacity(
            switch,
            0,
            McastCapacityCase {
                ssm_group: |idx| IpAddr::V4(gen_ipv4_ssm_addr(idx)),
                source: gen_ipv4_source,
                asm_group: IpAddr::V4(gen_ipv4_multicast_addr(0)),
                source_filter: TableType::McastIpv4SrcFilter,
                source_action: "allow_source_mcastv4",
                filter_size: MCAST_SOURCE_FILTER_IPV4_SIZE,
                any_source: TableType::McastIpv4AnySource,
                any_action: "allow_any_mcastv4",
            },
        )
        .await;
        check_exact_source_capacity(
            switch,
            MCAST_SOURCE_FILTER_IPV4_SIZE / SSM_SOURCES_PER_GROUP + 1,
            McastCapacityCase {
                ssm_group: |idx| IpAddr::V6(gen_ipv6_ssm_addr(idx)),
                source: gen_ipv6_source,
                asm_group: IpAddr::V6(gen_ipv6_external_addr(0)),
                source_filter: TableType::McastIpv6SrcFilter,
                source_action: "allow_source_mcastv6",
                filter_size: MCAST_SOURCE_FILTER_IPV6_SIZE,
                any_source: TableType::McastIpv6AnySource,
                any_action: "allow_any_mcastv6",
            },
        )
        .await;
    })
    .await;

    assert_eq!(exact_source_entries(switch).await, 0);
    assert_eq!(any_source_entries(switch).await, 0);
    Ok(())
}
