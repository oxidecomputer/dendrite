// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use softnpu_lib::p4rs::TableEntry;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use clap::{Parser, Subcommand, ValueEnum};
use macaddr::MacAddr6;
use softnpu_client::{dump_tables_propolis, p9::load_program};
use softnpu_lib::{
    ManagementRequest, ManagementResponse, TableAdd, TableRemove,
};
use tokio::net::UnixDatagram;

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum Mode {
    Propolis,
    Standalone,
}

#[derive(Parser, Debug)]
#[command(version, about, long_about = None, styles = get_styles())]
struct Cli {
    #[clap(subcommand)]
    command: Commands,

    #[arg(value_enum)]
    mode: Mode,

    #[arg(short, long, default_value = "/opt/softnpu/stuff/client")]
    client: String,

    #[arg(short, long, default_value = "/opt/softnpu/stuff/server")]
    server: String,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Add an IPv4 route to the routing table.
    AddRoute4 {
        /// Destination address for the route.
        destination: Ipv4Addr,

        /// Subnet mask for the destination.
        mask: u8,

        /// Outbound port for the route.
        port: u16,

        /// Next Hop
        nexthop: Ipv4Addr,
    },

    /// Remove a route from the routing table.
    RemoveRoute4 {
        /// Destination address for the route.
        destination: Ipv4Addr,

        /// Subnet mask for the destination.
        mask: u8,
    },

    /// Add an IPv6 route to the routing table.
    AddRoute6 {
        /// Destination address for the route.
        destination: Ipv6Addr,

        /// Subnet mask for the destination.
        mask: u8,

        /// Outbound port for the route.
        port: u16,

        /// Next Hop
        nexthop: Ipv6Addr,
    },

    /// Remove a route from the routing table.
    RemoveRoute6 {
        /// Destination address for the route.
        destination: Ipv6Addr,

        /// Subnet mask for the destination.
        mask: u8,
    },

    /// Add an IPv6 address to the router.
    AddAddress6 {
        /// Address to add.
        address: Ipv6Addr,
    },

    /// Remove an IPv6 address from the router.
    RemoveAddress6 {
        /// Address to add.
        address: Ipv6Addr,
    },

    /// Add an IPv4 address to the router.
    AddAddress4 {
        /// Address to add.
        address: Ipv4Addr,
    },

    /// Remove an IPv4 address from the router.
    RemoveAddress4 {
        /// Address to add.
        address: Ipv4Addr,
    },

    /// Specify MAC address for a port.
    SetMac {
        /// Port to set MAC for.
        port: u16,
        /// The MAC address.
        mac: MacAddr6,
    },

    /// Clear a port's MAC address.
    ClearMac { port: u16 },

    /// Show port count
    PortCount,

    /// Add a static NDP entry
    AddNdpEntry { l3: Ipv6Addr, l2: MacAddr6 },

    /// Remove a static NDP entry
    RemoveNdpEntry { l3: Ipv6Addr },

    /// Add a static ARP entry
    AddArpEntry { l3: Ipv4Addr, l2: MacAddr6 },

    /// Remove a static ARP entry
    RemoveArpEntry { l3: Ipv4Addr },

    /// Dump all tables
    DumpState,

    /// Add an IPv6 NAT entry
    AddNat6 {
        /// Destination address for ingress NAT packets.
        dst: Ipv6Addr,
        /// Beginning of L4 port range for this entry.
        begin: u16,
        /// End of L4 port range for this entry.
        end: u16,
        /// Underlay IPv6 address to send encapsulated packets to.
        target: Ipv6Addr,
        /// VNI to encapsulate packets onto.
        vni: u32,
        /// Mac address to use for inner-packet L2 destination.
        mac: MacAddr6,
    },

    /// Remove an IPv6 NAT entry
    RemoveNat6 { dst: Ipv6Addr, begin: u16, end: u16 },

    /// Add an IPv4 NAT entry
    AddNat4 {
        /// Destination address for ingress NAT packets.
        dst: Ipv4Addr,
        /// Beginning of L4 port range for this entry.
        begin: u16,
        /// End of L4 port range for this entry.
        end: u16,
        /// Underlay IPv6 address to send encapsulated packets to.
        target: Ipv6Addr,
        /// VNI to encapsulate packets onto.
        vni: u32,
        /// Mac address to use for inner-packet L2 destination.
        mac: MacAddr6,
    },

    /// Remove an IPv4 NAT entry
    RemoveNat4 { dst: Ipv4Addr, begin: u16, end: u16 },

    /// Add a proxy ARP entry.
    AddProxyArp { begin: Ipv4Addr, end: Ipv4Addr, mac: MacAddr6 },

    /// Remove a proxy ARP entry.
    RemoveProxyArp { begin: Ipv4Addr, end: Ipv4Addr },

    /// Add an IPv6 multicast replication entry.
    AddMcastReplication6 {
        /// Multicast group address.
        group: Ipv6Addr,
        /// Replication ID, used to look up egress decap ports.
        rid: u16,
        /// External replication-bitmap egress ports.
        #[arg(long, value_delimiter = ',')]
        external: Vec<u16>,
        /// Underlay replication-bitmap egress ports.
        #[arg(long, value_delimiter = ',')]
        underlay: Vec<u16>,
    },

    /// Remove an IPv6 multicast replication entry.
    RemoveMcastReplication6 {
        /// Multicast group address.
        group: Ipv6Addr,
    },

    /// Add an IPv4 multicast source-filter entry.
    AddMcastSourceFilter4 {
        /// Allowed inner source prefix address.
        src: Ipv4Addr,
        /// Allowed inner source prefix length.
        #[arg(value_parser = clap::value_parser!(u8).range(0..=32))]
        src_prefix_len: u8,
        /// Inner multicast group address.
        group: Ipv4Addr,
    },

    /// Remove an IPv4 multicast source-filter entry.
    RemoveMcastSourceFilter4 {
        /// Allowed inner source prefix address.
        src: Ipv4Addr,
        /// Allowed inner source prefix length.
        #[arg(value_parser = clap::value_parser!(u8).range(0..=32))]
        src_prefix_len: u8,
        /// Inner multicast group address.
        group: Ipv4Addr,
    },

    /// Add an IPv6 multicast source-filter entry.
    AddMcastSourceFilter6 {
        /// Allowed inner source prefix address.
        src: Ipv6Addr,
        /// Allowed inner source prefix length.
        #[arg(value_parser = clap::value_parser!(u8).range(0..=128))]
        src_prefix_len: u8,
        /// Inner multicast group address.
        group: Ipv6Addr,
    },

    /// Remove an IPv6 multicast source-filter entry.
    RemoveMcastSourceFilter6 {
        /// Allowed inner source prefix address.
        src: Ipv6Addr,
        /// Allowed inner source prefix length.
        #[arg(value_parser = clap::value_parser!(u8).range(0..=128))]
        src_prefix_len: u8,
        /// Inner multicast group address.
        group: Ipv6Addr,
    },

    /// Add an IPv4 multicast NAT entry.
    AddMcastNat4 {
        /// Outer multicast group address.
        dst: Ipv4Addr,
        /// Underlay IPv6 address to send encapsulated packets to.
        target: Ipv6Addr,
        /// VNI to encapsulate packets onto.
        vni: u32,
        /// Inner-packet L2 destination MAC.
        mac: MacAddr6,
    },

    /// Remove an IPv4 multicast NAT entry.
    RemoveMcastNat4 {
        /// Outer multicast group address.
        dst: Ipv4Addr,
    },

    /// Add an IPv6 multicast NAT entry.
    AddMcastNat6 {
        /// Outer multicast group address.
        dst: Ipv6Addr,
        /// Underlay IPv6 address to send encapsulated packets to.
        target: Ipv6Addr,
        /// VNI to encapsulate packets onto.
        vni: u32,
        /// Inner-packet L2 destination MAC.
        mac: MacAddr6,
    },

    /// Remove an IPv6 multicast NAT entry.
    RemoveMcastNat6 {
        /// Outer multicast group address.
        dst: Ipv6Addr,
    },

    /// Add a multicast egress decap-ports entry.
    AddMcastDecapPorts {
        /// Replication ID this decap bitmap applies to.
        rid: u16,
        /// Logical port numbers (see `asic_id_to_port`) that receive
        /// decapsulated traffic.
        #[arg(long, value_delimiter = ',')]
        ports: Vec<u16>,
        /// VLAN ID to apply on decap.
        ///
        /// When set, this programs the vlan action.
        #[arg(long)]
        vlan: Option<u16>,
    },

    /// Remove a multicast egress decap-ports entry.
    RemoveMcastDecapPorts {
        /// Replication ID this decap bitmap applies to.
        rid: u16,
    },

    /// Add a multicast egress source-MAC rewrite entry.
    AddMcastSrcMac {
        /// Egress port the rewrite applies to.
        port: u16,
        /// Source MAC to stamp on replicated copies leaving this port.
        mac: MacAddr6,
    },

    /// Remove a multicast egress source-MAC rewrite entry.
    RemoveMcastSrcMac {
        /// Egress port the rewrite applies to.
        port: u16,
    },

    /// Add an egress ASIC-port to logical-port mapping for decap bitmaps.
    AddAsicIdToPort {
        /// Egress port as seen by the pipeline.
        port: u16,
        /// Logical port number used as the bit index in decap bitmaps.
        port_number: u8,
    },

    /// Remove an egress ASIC-port to logical-port mapping.
    RemoveAsicIdToPort {
        /// Egress port as seen by the pipeline.
        port: u16,
    },

    /// Load a program onto the SoftNPU ASIC emulator
    LoadProgram { path: String },

    /// Save current table state to a JSON file to restore later.
    Save {
        /// The filename to save to.
        #[arg(short, long, default_value = "tables.json")]
        filename: String,
    },

    /// Restore saved table state from a JSON file produced by `save`.
    Restore {
        /// The filename to restore from.
        #[arg(short, long, default_value = "tables.json")]
        filename: String,
    },
}

const ROUTER_V4_RT: &str = "ingress.router.v4_route.rtr";
const ROUTER_V4_IDX: &str = "ingress.router.v4_idx.rtr";
const ROUTER_V6_RT: &str = "ingress.router.v6_route.rtr";
const ROUTER_V6_IDX: &str = "ingress.router.v6_idx.rtr";
const LOCAL_V6: &str = "ingress.local.local_v6";
const LOCAL_V4: &str = "ingress.local.local_v4";
const NAT_V4: &str = "ingress.nat.nat_v4";
const NAT_V6: &str = "ingress.nat.nat_v6";
const ATTACHED_SUBNET_V4: &str = "ingress.attached.attached_subnet_v4";
const ATTACHED_SUBNET_V6: &str = "ingress.attached.attached_subnet_v6";
const RESOLVER_V4: &str = "ingress.resolver.resolver_v4";
const RESOLVER_V6: &str = "ingress.resolver.resolver_v6";
const MAC_REWRITE: &str = "ingress.mac.mac_rewrite";
const PROXY_ARP: &str = "ingress.pxarp.proxy_arp";
const MCAST_REPLICATION_V6: &str = "ingress.mcast.mcast_replication_v6";
const MCAST_SOURCE_FILTER_V4: &str = "ingress.mcast.mcast_source_filter_v4";
const MCAST_SOURCE_FILTER_V6: &str = "ingress.mcast.mcast_source_filter_v6";
const NAT_V4_MCAST: &str = "ingress.nat.nat_v4_mcast";
const NAT_V6_MCAST: &str = "ingress.nat.nat_v6_mcast";
const DECAP_PORTS: &str = "egress.tbl_decap_ports";
const MCAST_SRC_MAC: &str = "egress.mcast_src_mac";
const ASIC_ID_TO_PORT: &str = "egress.asic_id_to_port";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Cidr {
    address: IpAddr,
    mask: u8,
}

enum RouteType {
    V4,
    V6,
}

struct RouteData {
    data: BTreeMap<Cidr, u16>,
}

impl RouteData {
    // Given the full set of tables, extract the data from the route->idx table
    fn extract_route_idx(
        typ: RouteType,
        full: &BTreeMap<String, Vec<TableEntry>>,
    ) -> BTreeMap<Cidr, u16> {
        let mut data = BTreeMap::new();
        let table = match typ {
            RouteType::V4 => ROUTER_V4_IDX,
            RouteType::V6 => ROUTER_V6_IDX,
        };
        for e in full.get(table).unwrap() {
            let subnet = match get_addr_subnet(&e.keyset_data) {
                Some((address, mask)) => Cidr { address, mask },
                _ => continue,
            };
            let idx = match get_idx_slots(&e.parameter_data) {
                Some((idx, _slots)) => idx,
                None => continue,
            };
            data.insert(subnet, idx);
        }
        data
    }

    // Fetch the route->idx table
    pub async fn load(typ: RouteType, cli: &Cli) -> Self {
        let data = match cli.mode {
            Mode::Standalone => {
                let (tx, rx) = std::sync::mpsc::channel();
                let uds = bind_uds(cli);
                let j = tokio::spawn(async move {
                    if let ManagementResponse::DumpResponse(ref tables) =
                        recv_uds(uds).await
                    {
                        let table = RouteData::extract_route_idx(typ, tables);
                        tx.send(table).unwrap();
                    }
                });
                send(ManagementRequest::DumpRequest, cli).await;
                j.await.unwrap();
                rx.recv().unwrap().clone()
            }
            Mode::Propolis => {
                RouteData::extract_route_idx(typ, &dump_tables_propolis())
            }
        };
        Self { data }
    }

    // Given a route destination, find the corresponding table index
    pub fn lookup(&self, address: IpAddr, mask: u8) -> Option<u16> {
        let cidr = Cidr { address, mask };
        self.data.get(&cidr).copied()
    }

    // Find an open slot in the route table
    pub fn find_available(&self) -> u16 {
        let used: BTreeSet<u16> = self.data.values().cloned().collect();
        let mut i = 0;
        while used.contains(&i) {
            i += 1;
        }
        i
    }
}

pub fn main() {
    oxide_tokio_rt::run(main_impl())
}

async fn main_impl() {
    let cli = Cli::parse();

    match cli.command {
        Commands::AddRoute4 { destination, mask, port, nexthop } => {
            let table = RouteData::load(RouteType::V4, &cli).await;
            let idx = table.find_available();

            // Add idx->route to the route table
            let keyset_data: Vec<u8> = idx.to_le_bytes().to_vec();

            let mut parameter_data = port.to_le_bytes().to_vec();
            let mut nexthop_data: Vec<u8> = nexthop.octets().into();
            nexthop_data.reverse();
            parameter_data.extend_from_slice(&nexthop_data);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: ROUTER_V4_RT.into(),
                    action: "forward".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;

            // Now add cidr->idx to the index table
            let mut keyset_data: Vec<u8> = destination.octets().into();
            keyset_data.push(mask);

            // Hardcoded slot count.
            let mut parameter_data = idx.to_le_bytes().to_vec();
            parameter_data.extend_from_slice(&1u8.to_le_bytes());

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: ROUTER_V4_IDX.into(),
                    action: "index".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }
        Commands::RemoveRoute4 { destination, mask } => {
            let table = RouteData::load(RouteType::V4, &cli).await;
            if let Some(idx) = table.lookup(IpAddr::V4(destination), mask) {
                // Remove the entry from the subnet->idx table
                let mut keyset_data: Vec<u8> = destination.octets().into();
                keyset_data.push(mask);

                send(
                    ManagementRequest::TableRemove(TableRemove {
                        table: ROUTER_V4_IDX.into(),
                        keyset_data,
                    }),
                    &cli,
                )
                .await;

                // Remove the entry from the idx->route table table
                let mut keyset_data: Vec<u8> = idx.to_le_bytes().to_vec();
                keyset_data.push(mask);
                send(
                    ManagementRequest::TableRemove(TableRemove {
                        table: ROUTER_V4_RT.into(),
                        keyset_data,
                    }),
                    &cli,
                )
                .await;
            }
        }

        Commands::AddRoute6 { destination, mask, port, nexthop } => {
            let table = RouteData::load(RouteType::V6, &cli).await;
            let idx = table.find_available();

            // Add idx->route to the route table
            let keyset_data: Vec<u8> = idx.to_le_bytes().to_vec();

            let mut parameter_data = port.to_le_bytes().to_vec();
            let mut nexthop_data: Vec<u8> = nexthop.octets().into();
            nexthop_data.reverse();
            parameter_data.extend_from_slice(&nexthop_data);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: ROUTER_V6_RT.into(),
                    action: "forward".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;

            // Now add cidr->idx to the index table
            let mut keyset_data: Vec<u8> = destination.octets().into();
            keyset_data.push(mask);

            // Hardcoded slot count.
            let mut parameter_data = idx.to_le_bytes().to_vec();
            parameter_data.extend_from_slice(&1u8.to_le_bytes());

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: ROUTER_V6_IDX.into(),
                    action: "index".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }
        Commands::RemoveRoute6 { destination, mask } => {
            let table = RouteData::load(RouteType::V6, &cli).await;
            if let Some(idx) = table.lookup(IpAddr::V6(destination), mask) {
                // Remove the entry from the subnet->idx table
                let mut keyset_data: Vec<u8> = destination.octets().into();
                keyset_data.push(mask);

                send(
                    ManagementRequest::TableRemove(TableRemove {
                        table: ROUTER_V6_IDX.into(),
                        keyset_data,
                    }),
                    &cli,
                )
                .await;

                // Remove the entry from the idx->route table table
                let mut keyset_data: Vec<u8> = idx.to_le_bytes().to_vec();
                keyset_data.push(mask);
                send(
                    ManagementRequest::TableRemove(TableRemove {
                        table: ROUTER_V6_RT.into(),
                        keyset_data,
                    }),
                    &cli,
                )
                .await;
            }
        }

        Commands::AddNat4 { dst, begin, end, target, vni, ref mac } => {
            if vni >= 1 << 24 {
                println!("vni too big, only 24 bits");
                std::process::exit(1);
            }

            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();
            keyset_data.extend_from_slice(&begin.to_le_bytes());
            keyset_data.extend_from_slice(&end.to_le_bytes());

            let mut parameter_data: Vec<u8> = target.octets().into();
            parameter_data.reverse();
            let vni_bits = vni.to_le_bytes();
            parameter_data.extend_from_slice(&vni_bits[0..3]);
            let mut mac = mac.as_bytes().to_vec();
            mac.reverse();
            parameter_data.extend_from_slice(&mac);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: NAT_V4.into(),
                    action: "forward_to_sled".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveNat4 { dst, begin, end } => {
            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();
            keyset_data.extend_from_slice(&begin.to_le_bytes());
            keyset_data.extend_from_slice(&end.to_le_bytes());

            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: NAT_V4.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddNat6 { dst, begin, end, target, vni, ref mac } => {
            if vni >= 1 << 24 {
                println!("vni too big, only 24 bits");
                std::process::exit(1);
            }

            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();
            keyset_data.extend_from_slice(&begin.to_le_bytes());
            keyset_data.extend_from_slice(&end.to_le_bytes());

            let mut parameter_data: Vec<u8> = target.octets().into();
            parameter_data.reverse();
            let vni_bits = vni.to_le_bytes();
            parameter_data.extend_from_slice(&vni_bits[0..3]);
            let mut mac = mac.as_bytes().to_vec();
            mac.reverse();
            parameter_data.extend_from_slice(&mac);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: NAT_V6.into(),
                    action: "forward_to_sled".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }
        Commands::RemoveNat6 { dst, begin, end } => {
            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();
            keyset_data.extend_from_slice(&begin.to_le_bytes());
            keyset_data.extend_from_slice(&end.to_le_bytes());

            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: NAT_V6.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddAddress4 { address } => {
            let mut keyset_data: Vec<u8> = address.octets().into();
            keyset_data.reverse();
            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: LOCAL_V4.into(),
                    action: "local".into(),
                    keyset_data,
                    ..Default::default()
                }),
                &cli,
            )
            .await;
        }
        Commands::RemoveAddress4 { address } => {
            let mut keyset_data: Vec<u8> = address.octets().into();
            keyset_data.reverse();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: LOCAL_V4.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddAddress6 { address } => {
            let mut keyset_data: Vec<u8> = address.octets().into();
            keyset_data.reverse();
            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: LOCAL_V6.into(),
                    action: "local".into(),
                    keyset_data,
                    ..Default::default()
                }),
                &cli,
            )
            .await;
        }
        Commands::RemoveAddress6 { address } => {
            let mut keyset_data: Vec<u8> = address.octets().into();
            keyset_data.reverse();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: LOCAL_V6.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::SetMac { port, ref mac } => {
            let keyset_data: Vec<u8> = port.to_le_bytes().to_vec();
            let parameter_data: Vec<u8> = mac.as_bytes().into();
            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: MAC_REWRITE.into(),
                    action: "rewrite".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }
        Commands::ClearMac { port } => {
            let keyset_data: Vec<u8> = port.to_le_bytes().to_vec();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: MAC_REWRITE.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::PortCount => match cli.mode {
            Mode::Standalone => {
                let uds = bind_uds(&cli);
                let j = tokio::spawn(async move {
                    if let ManagementResponse::RadixResponse(n) =
                        recv_uds(uds).await
                    {
                        println!("{n}")
                    }
                });
                send(ManagementRequest::RadixRequest, &cli).await;
                j.await.unwrap();
            }
            Mode::Propolis => {
                let mut f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/tty03")
                    .unwrap();

                let msg = ManagementRequest::RadixRequest;
                let mut buf = Vec::new();
                buf.push(0b11100101);
                let mut js = serde_json::to_vec(&msg).unwrap();
                js.retain(|x| *x != b'\n');
                buf.extend_from_slice(&js);
                buf.push(b'\n');

                f.write_all(&buf).unwrap();
                f.sync_all().unwrap();

                let mut buf = [0u8; 1024];
                let n = f.read(&mut buf).unwrap();
                let radix: u16 = std::str::from_utf8(&buf[..n - 1])
                    .unwrap()
                    .parse()
                    .unwrap();
                println!("{radix:?}");
            }
        },

        Commands::AddNdpEntry { l3, ref l2 } => {
            let mut keyset_data: Vec<u8> = l3.octets().into();
            keyset_data.reverse();
            let mut parameter_data: Vec<u8> = l2.as_bytes().into();
            parameter_data.reverse();
            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: RESOLVER_V6.into(),
                    action: "rewrite_dst".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }
        Commands::RemoveNdpEntry { l3 } => {
            let keyset_data: Vec<u8> = l3.octets().into();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: RESOLVER_V6.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddArpEntry { l3, ref l2 } => {
            let mut keyset_data: Vec<u8> = l3.octets().into();
            keyset_data.reverse();
            let mut parameter_data: Vec<u8> = l2.as_bytes().into();
            parameter_data.reverse();
            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: RESOLVER_V4.into(),
                    action: "rewrite_dst".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }
        Commands::RemoveArpEntry { l3 } => {
            let keyset_data: Vec<u8> = l3.octets().into();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: RESOLVER_V4.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::DumpState => match cli.mode {
            Mode::Standalone => {
                let uds = bind_uds(&cli);
                let j = tokio::spawn(async move {
                    if let ManagementResponse::DumpResponse(ref tables) =
                        recv_uds(uds).await
                    {
                        dump_tables(tables);
                    }
                });
                send(ManagementRequest::DumpRequest, &cli).await;
                j.await.unwrap();
            }
            Mode::Propolis => {
                let d = dump_tables_propolis();
                dump_tables(&d);
            }
        },

        Commands::AddProxyArp { begin, end, ref mac } => {
            let mut keyset_data: Vec<u8> =
                u32::from(begin).to_le_bytes().into();
            keyset_data.extend_from_slice(&u32::from(end).to_le_bytes());

            let mut parameter_data: Vec<u8> = mac.as_bytes().into();
            parameter_data.reverse();

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: PROXY_ARP.into(),
                    action: "proxy_arp_reply".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveProxyArp { begin, end } => {
            let mut keyset_data: Vec<u8> =
                u32::from(begin).to_le_bytes().into();
            keyset_data.extend_from_slice(&u32::from(end).to_le_bytes());

            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: PROXY_ARP.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddMcastReplication6 {
            group,
            rid,
            ref external,
            ref underlay,
        } => {
            let mut keyset_data: Vec<u8> = group.octets().into();
            keyset_data.reverse();

            let parameter_data =
                mcast_replication_param(external, underlay, rid);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: MCAST_REPLICATION_V6.into(),
                    action: "set_port_bitmap".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveMcastReplication6 { group } => {
            let mut keyset_data: Vec<u8> = group.octets().into();
            keyset_data.reverse();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: MCAST_REPLICATION_V6.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddMcastSourceFilter4 { src, src_prefix_len, group } => {
            let keyset_data = mcast_source_filter_key(
                &src.octets(),
                src_prefix_len,
                &group.octets(),
            );

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: MCAST_SOURCE_FILTER_V4.into(),
                    action: "allow_source".into(),
                    keyset_data,
                    parameter_data: Vec::new(),
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveMcastSourceFilter4 { src, src_prefix_len, group } => {
            let keyset_data = mcast_source_filter_key(
                &src.octets(),
                src_prefix_len,
                &group.octets(),
            );

            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: MCAST_SOURCE_FILTER_V4.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddMcastSourceFilter6 { src, src_prefix_len, group } => {
            let keyset_data = mcast_source_filter_key(
                &src.octets(),
                src_prefix_len,
                &group.octets(),
            );

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: MCAST_SOURCE_FILTER_V6.into(),
                    action: "allow_source".into(),
                    keyset_data,
                    parameter_data: Vec::new(),
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveMcastSourceFilter6 { src, src_prefix_len, group } => {
            let keyset_data = mcast_source_filter_key(
                &src.octets(),
                src_prefix_len,
                &group.octets(),
            );

            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: MCAST_SOURCE_FILTER_V6.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddMcastNat4 { dst, target, vni, ref mac } => {
            if vni >= 1 << 24 {
                println!("vni too big, only 24 bits");
                std::process::exit(1);
            }

            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();

            let parameter_data = forward_to_sled_param(&target, vni, mac);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: NAT_V4_MCAST.into(),
                    action: "forward_to_sled".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveMcastNat4 { dst } => {
            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();

            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: NAT_V4_MCAST.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddMcastNat6 { dst, target, vni, ref mac } => {
            if vni >= 1 << 24 {
                println!("vni too big, only 24 bits");
                std::process::exit(1);
            }

            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();

            let parameter_data = forward_to_sled_param(&target, vni, mac);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: NAT_V6_MCAST.into(),
                    action: "forward_to_sled".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveMcastNat6 { dst } => {
            let mut keyset_data: Vec<u8> = dst.octets().into();
            keyset_data.reverse();

            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: NAT_V6_MCAST.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddMcastDecapPorts { rid, ref ports, vlan } => {
            let keyset_data: Vec<u8> = rid.to_le_bytes().to_vec();
            let (parameter_data, action) = mcast_decap_ports_param(ports, vlan);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: DECAP_PORTS.into(),
                    action: action.into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveMcastDecapPorts { rid } => {
            let keyset_data: Vec<u8> = rid.to_le_bytes().to_vec();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: DECAP_PORTS.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddMcastSrcMac { port, ref mac } => {
            // rewrite_src_mac assigns hdr.ethernet.src, and the runtime
            // byte-reverses multibyte header fields on deparse, so the MAC is
            // reversed here like in the nat/resolver paths and dendrite's
            // softnpu backend.
            let keyset_data: Vec<u8> = port.to_le_bytes().to_vec();
            let parameter_data = mcast_src_mac_param(mac);

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: MCAST_SRC_MAC.into(),
                    action: "rewrite_src_mac".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveMcastSrcMac { port } => {
            let keyset_data: Vec<u8> = port.to_le_bytes().to_vec();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: MCAST_SRC_MAC.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::AddAsicIdToPort { port, port_number } => {
            let keyset_data: Vec<u8> = port.to_le_bytes().to_vec();
            let parameter_data = vec![port_number];

            send(
                ManagementRequest::TableAdd(TableAdd {
                    table: ASIC_ID_TO_PORT.into(),
                    action: "set_port_number".into(),
                    keyset_data,
                    parameter_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::RemoveAsicIdToPort { port } => {
            let keyset_data: Vec<u8> = port.to_le_bytes().to_vec();
            send(
                ManagementRequest::TableRemove(TableRemove {
                    table: ASIC_ID_TO_PORT.into(),
                    keyset_data,
                }),
                &cli,
            )
            .await;
        }

        Commands::LoadProgram { path } => {
            if cli.mode == Mode::Standalone {
                panic!("load program not supported in standalone mode");
            }
            load_program(&path).await.expect("load program");
        }

        Commands::Save { ref filename } => match cli.mode {
            Mode::Standalone => {
                let uds = bind_uds(&cli);
                let filename = filename.clone();
                let j = tokio::spawn(async move {
                    if let ManagementResponse::DumpResponse(ref tables) =
                        recv_uds(uds).await
                    {
                        save_tables(tables, &filename);
                    }
                });
                send(ManagementRequest::DumpRequest, &cli).await;
                j.await.unwrap();
            }
            Mode::Propolis => {
                let d = dump_tables_propolis();
                save_tables(&d, filename);
            }
        },

        Commands::Restore { ref filename } => {
            let data = std::fs::read(filename).unwrap();
            let tables: BTreeMap<String, Vec<TableEntry>> =
                serde_json::from_slice(&data).unwrap();
            for (name, entries) in &tables {
                for entry in entries {
                    send(
                        ManagementRequest::TableAdd(TableAdd {
                            table: name.clone(),
                            action: entry.action_id.clone(),
                            keyset_data: entry.keyset_data.clone(),
                            parameter_data: entry.parameter_data.clone(),
                        }),
                        &cli,
                    )
                    .await;
                }
            }
        }
    }
}

fn save_tables(table: &BTreeMap<String, Vec<TableEntry>>, filename: &str) {
    let j = serde_json::to_string_pretty(&table).unwrap();
    std::fs::write(filename, j.as_bytes()).unwrap();
}

/// Encode ports as a 128-bit (16-byte) little-endian bitmap, matching the
/// p4rs `load_le`/`replicate` interpretation where bit N (value 2^N)
/// corresponds to index N: an egress port for replication bitmaps, or a
/// logical port number (see `asic_id_to_port`) for decap bitmaps.
fn port_bitmap(ports: &[u16]) -> Vec<u8> {
    let mut bitmap: u128 = 0;
    for &port in ports {
        match 1u128.checked_shl(port.into()) {
            Some(bit) => bitmap |= bit,
            None => {
                println!("port {port} exceeds 128-bit bitmap width");
                std::process::exit(1);
            }
        }
    }
    bitmap.to_le_bytes().to_vec()
}

fn mcast_replication_param(
    external: &[u16],
    underlay: &[u16],
    rid: u16,
) -> Vec<u8> {
    let mut param = port_bitmap(external);
    param.extend_from_slice(&port_bitmap(underlay));
    param.extend_from_slice(&rid.to_le_bytes());
    param
}

fn mcast_decap_ports_param(
    ports: &[u16],
    vlan: Option<u16>,
) -> (Vec<u8>, &'static str) {
    let mut param = port_bitmap(ports);
    match vlan {
        Some(v) => {
            validate_vlan(v);
            param.extend_from_slice(&v.to_le_bytes());
            (param, "set_decap_ports_and_vlan")
        }
        None => (param, "set_decap_ports"),
    }
}

fn mcast_src_mac_param(mac: &MacAddr6) -> Vec<u8> {
    mac.as_bytes().iter().rev().copied().collect()
}

/// Reject VLAN IDs outside 1..=4094, matching oxnet's `NonZeroVlanId` range and
/// what dendrite's `common::network::validate_vlan` accepts. IEEE 802.1Q §9.6
/// reserves 4095, and 0 is the null VLAN ID, which never names a specific VLAN.
///
/// TODO: use oxnet's `NonZeroVlanId` once oxidecomputer/oxnet#85 lands.
fn validate_vlan(id: u16) {
    if !(1..=4094).contains(&id) {
        println!("invalid vlan id {id}, must be in 1..=4094");
        std::process::exit(1);
    }
}

/// Build a multicast source-filter key, with the source prefix in network order
/// (LPM match), its prefix length, and then the byte-reversed group address
/// (exact match).
///
/// Shared by the v4/v6 add and remove handlers.
fn mcast_source_filter_key(
    src: &[u8],
    src_prefix_len: u8,
    group: &[u8],
) -> Vec<u8> {
    let mut keyset = src.to_vec();
    keyset.push(src_prefix_len);
    keyset.extend(group.iter().rev());
    keyset
}

/// Build the `forward_to_sled(target, vni, mac)` action parameters for the
/// multicast NAT tables: the byte-reversed underlay target, the low 24 bits
/// of the vni, and the byte-reversed inner L2 destination MAC.
fn forward_to_sled_param(
    target: &Ipv6Addr,
    vni: u32,
    mac: &MacAddr6,
) -> Vec<u8> {
    let mut param: Vec<u8> = target.octets().into();
    param.reverse();
    param.extend_from_slice(&vni.to_le_bytes()[0..3]);
    param.extend(mac.as_bytes().iter().rev());
    param
}

fn dump_tables(table: &BTreeMap<String, Vec<TableEntry>>) {
    println!("local v6:");
    for e in table.get(LOCAL_V6).unwrap() {
        if let Some(a) = get_addr(&e.keyset_data, false) {
            println!("{a}")
        }
    }
    println!("local v4:");
    for e in table.get(LOCAL_V4).unwrap() {
        if let Some(a) = get_addr(&e.keyset_data, false) {
            println!("{a}")
        }
    }

    println!("router v6_idx:");
    for e in table.get(ROUTER_V6_IDX).unwrap() {
        let tgt = match get_addr_subnet(&e.keyset_data) {
            Some((a, m)) => format!("{a}/{m}"),
            None => "?".into(),
        };
        let idx = match get_idx_slots(&e.parameter_data) {
            Some((idx, _slots)) => format!("{idx}"),
            None => "?".into(),
        };
        println!("{tgt} -> {idx}");
    }
    println!("router v6_routes:");
    for e in table.get(ROUTER_V6_RT).unwrap() {
        let idx = match get_u16(&e.keyset_data) {
            Some(idx) => format!("{idx}"),
            None => "?".into(),
        };
        if e.action_id == "forward" {
            let gw = match get_port_addr(&e.parameter_data, false) {
                Some((a, p)) => format!("{a} ({p})"),
                None => "?".into(),
            };
            println!("{idx} -> {gw}");
        } else if e.action_id == "forward_vlan" {
            let gw = match get_port_addr_vlan(&e.parameter_data, false) {
                Some((a, p, v)) => format!("{a} ({p}) vid: {v}"),
                None => "?".into(),
            };
            println!("{idx} -> {gw}");
        } else {
            println!("unrecognized action: {}", e.action_id);
        }
    }

    println!("router v4_idx:");
    for e in table.get(ROUTER_V4_IDX).unwrap() {
        let tgt = match get_addr_subnet(&e.keyset_data) {
            Some((a, m)) => format!("{a}/{m}"),
            None => "?".into(),
        };
        let idx = match get_idx_slots(&e.parameter_data) {
            Some((idx, _slots)) => format!("{idx}"),
            None => "?".into(),
        };
        println!("{tgt} -> {idx}");
    }
    println!("router v4_routes:");
    for e in table.get(ROUTER_V4_RT).unwrap() {
        let idx = match get_u16(&e.keyset_data) {
            Some(idx) => format!("{idx}"),
            None => "?".into(),
        };
        if e.action_id == "forward" || e.action_id == "forward_v6" {
            let gw = match get_port_addr(&e.parameter_data, false) {
                Some((a, p)) => format!("{a} ({p})"),
                None => "?".into(),
            };
            println!("{idx} -> {gw}");
        } else if e.action_id == "forward_vlan"
            || e.action_id == "forward_vlan_v6"
        {
            let gw = match get_port_addr_vlan(&e.parameter_data, false) {
                Some((a, p, v)) => format!("{a} ({p}) vid: {v}"),
                None => "?".into(),
            };
            println!("{idx} -> {gw}");
        } else {
            println!("unrecognized action: {}", e.action_id);
        }
    }

    println!("resolver v4:");
    for e in table.get(RESOLVER_V4).unwrap() {
        let l3 = match get_addr(&e.keyset_data, false) {
            Some(a) => a.to_string(),
            None => "?".into(),
        };
        let l2 = match get_mac(&e.parameter_data) {
            Some(m) => format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[5], m[4], m[3], m[2], m[1], m[0],
            ),
            None => "?".into(),
        };
        println!("{l3} -> {l2}");
    }

    println!("resolver v6:");
    for e in table.get(RESOLVER_V6).unwrap() {
        let l3 = match get_addr(&e.keyset_data, false) {
            Some(a) => a.to_string(),
            None => "?".into(),
        };
        let l2 = match get_mac(&e.parameter_data) {
            Some(m) => format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[5], m[4], m[3], m[2], m[1], m[0],
            ),
            None => "?".into(),
        };
        println!("{l3} -> {l2}");
    }

    println!("nat v4:");
    for e in table.get(NAT_V4).unwrap() {
        let dst_nat_id = match get_addr_nat_id(&e.keyset_data) {
            Some((dst, nat_start, nat_end)) => {
                format!("{dst} {nat_start}/{nat_end}",)
            }
            None => "?".into(),
        };
        let target = match get_addr_vni_mac(&e.parameter_data) {
            Some((addr, vni, m)) => format!(
                "{} {}/{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                addr, vni, m[5], m[4], m[3], m[2], m[1], m[0],
            ),
            None => "?".into(),
        };
        println!("{dst_nat_id} -> {target}");
    }
    println!("nat_v6:");
    for e in table.get(NAT_V6).unwrap() {
        let dst_nat_id = match get_addr_nat_id(&e.keyset_data) {
            Some((dst, nat_start, nat_end)) => {
                format!("{dst} {nat_start}/{nat_end}",)
            }
            None => "?".into(),
        };
        let target = match get_addr_vni_mac(&e.parameter_data) {
            Some((addr, vni, m)) => format!(
                "{} {}/{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                addr, vni, m[5], m[4], m[3], m[2], m[1], m[0],
            ),
            None => "?".into(),
        };
        println!("{dst_nat_id} -> {target}");
    }
    println!("attached subnet v4:");
    for e in table.get(ATTACHED_SUBNET_V4).unwrap() {
        let subnet = match get_addr_subnet(&e.keyset_data) {
            Some((a, m)) => format!("{a}/{m}"),
            _ => continue,
        };
        let target = match get_addr_vni_mac(&e.parameter_data) {
            Some((addr, vni, m)) => format!(
                "{} {}/{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                addr, vni, m[5], m[4], m[3], m[2], m[1], m[0],
            ),
            None => "?".into(),
        };
        println!("{subnet} -> {target}");
    }
    println!("attached subnet v6:");
    for e in table.get(ATTACHED_SUBNET_V6).unwrap() {
        let subnet = match get_addr_subnet(&e.keyset_data) {
            Some((a, m)) => format!("{a}/{m}"),
            _ => continue,
        };
        let target = match get_addr_vni_mac(&e.parameter_data) {
            Some((addr, vni, m)) => format!(
                "{} {}/{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                addr, vni, m[5], m[4], m[3], m[2], m[1], m[0],
            ),
            None => "?".into(),
        };
        println!("{subnet} -> {target}");
    }
    println!("port_mac:");
    for e in table.get(MAC_REWRITE).unwrap() {
        let port = u16::from_le_bytes([e.keyset_data[0], e.keyset_data[1]]);

        let m = &e.parameter_data;
        let mac = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[5], m[4], m[3], m[2], m[1], m[0],
        );
        println!("{port}: {mac}");
    }

    println!("proxy arp:");
    for e in table.get(PROXY_ARP).unwrap() {
        let begin = Ipv4Addr::new(
            e.keyset_data[3],
            e.keyset_data[2],
            e.keyset_data[1],
            e.keyset_data[0],
        );
        let end = Ipv4Addr::new(
            e.keyset_data[7],
            e.keyset_data[6],
            e.keyset_data[5],
            e.keyset_data[4],
        );

        let m = &e.parameter_data;

        let mac = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[5], m[4], m[3], m[2], m[1], m[0],
        );
        println!("{begin}/{end}: {mac}");
    }

    println!("mcast replication v6:");
    for e in table.get(MCAST_REPLICATION_V6).unwrap() {
        let group = match get_addr(&e.keyset_data, false) {
            Some(a) => a.to_string(),
            None => "?".into(),
        };
        let params = &e.parameter_data;
        if params.len() == 34 {
            let external = bitmap_ports(&params[0..16]);
            let underlay = bitmap_ports(&params[16..32]);
            let rid = u16::from_le_bytes([params[32], params[33]]);
            println!(
                "{group} -> rid {rid} external {external:?} underlay {underlay:?}"
            );
        } else {
            println!("{group} -> {params:x?}");
        }
    }

    for (name, table_name) in
        [("v4", MCAST_SOURCE_FILTER_V4), ("v6", MCAST_SOURCE_FILTER_V6)]
    {
        println!("mcast source filter {name}:");
        for e in table.get(table_name).unwrap() {
            let keyset = &e.keyset_data;
            // src prefix is stored network-order, group exact is reversed.
            let (src, prefix, group) = match keyset.len() {
                9 => (
                    get_addr(&keyset[..4], true),
                    keyset[4],
                    get_addr(&keyset[5..9], false),
                ),
                33 => (
                    get_addr(&keyset[..16], true),
                    keyset[16],
                    get_addr(&keyset[17..33], false),
                ),
                _ => {
                    println!("? {keyset:x?}");
                    continue;
                }
            };
            let src = src.map(|a| a.to_string()).unwrap_or("?".into());
            let group = group.map(|a| a.to_string()).unwrap_or("?".into());
            println!("src {src}/{prefix} group {group}");
        }
    }

    for (name, nat_table) in [("v4", NAT_V4_MCAST), ("v6", NAT_V6_MCAST)] {
        println!("nat {name} mcast:");
        for e in table.get(nat_table).unwrap() {
            dump_nat_mcast_entry(e);
        }
    }

    println!("decap ports:");
    for e in table.get(DECAP_PORTS).unwrap() {
        let rid = get_u16(&e.keyset_data)
            .map(|r| r.to_string())
            .unwrap_or("?".into());
        let params = &e.parameter_data;
        let ports = bitmap_ports(&params[..16.min(params.len())]);
        if e.action_id == "set_decap_ports_and_vlan" && params.len() >= 18 {
            let vlan = u16::from_le_bytes([params[16], params[17]]);
            println!("rid {rid} -> ports {ports:?} vlan {vlan}");
        } else {
            println!("rid {rid} -> ports {ports:?}");
        }
    }

    println!("mcast src mac:");
    for e in table.get(MCAST_SRC_MAC).unwrap() {
        let port = get_u16(&e.keyset_data)
            .map(|p| p.to_string())
            .unwrap_or("?".into());
        // rewrite_src_mac stores the MAC byte-reversed.
        let mac = match get_mac(&e.parameter_data) {
            Some(m) => format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[5], m[4], m[3], m[2], m[1], m[0],
            ),
            None => "?".into(),
        };
        println!("{port}: {mac}");
    }

    println!("asic id to port:");
    for e in table.get(ASIC_ID_TO_PORT).unwrap() {
        let port = get_u16(&e.keyset_data)
            .map(|p| p.to_string())
            .unwrap_or("?".into());
        let port_number = e
            .parameter_data
            .first()
            .map(|p| p.to_string())
            .unwrap_or("?".into());
        println!("{port} -> {port_number}");
    }
}

/// Print one nat mcast entry.
fn dump_nat_mcast_entry(e: &TableEntry) {
    let dst = get_addr(&e.keyset_data, false)
        .map(|a| a.to_string())
        .unwrap_or("?".into());

    let target = match get_addr_vni_mac(&e.parameter_data) {
        Some((addr, vni, m)) => format!(
            "{} {}/{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            addr, vni, m[5], m[4], m[3], m[2], m[1], m[0],
        ),
        None => "?".into(),
    };

    println!("{dst} -> {target}");
}

/// Decode a 128-bit (16-byte) little-endian port bitmap back into the list of
/// set port numbers, acting as the inverse of `port_bitmap`.
fn bitmap_ports(data: &[u8]) -> Vec<u16> {
    let mut ports = Vec::new();
    for (byte_idx, &b) in data.iter().enumerate() {
        for bit in 0..8 {
            if b & (1 << bit) != 0 {
                ports.push((byte_idx * 8 + bit) as u16);
            }
        }
    }
    ports
}

// use this if you are unsure how to dump a new entry
#[allow(dead_code)]
fn dump_table_entry(e: &p4rs::TableEntry) {
    println!("{} {:#x?} {:#x?}", e.action_id, e.keyset_data, e.parameter_data);
}

fn get_addr(data: &[u8], rev: bool) -> Option<IpAddr> {
    match data.len() {
        4 => {
            let mut buf: [u8; 4] = data.try_into().unwrap();
            // data in buffer is backwards by default
            if !rev {
                buf.reverse();
            }
            Some(Ipv4Addr::from(buf).into())
        }
        16 => {
            let mut buf: [u8; 16] = data.try_into().unwrap();
            // data in buffer is backwards by default
            if !rev {
                buf.reverse();
            }
            Some(Ipv6Addr::from(buf).into())
        }
        _ => {
            println!("expected address, found: {data:x?}");
            None
        }
    }
}

/// Extract a u16 from the first two bytes of `data`.
///
/// This ignores trailing bytes, for this has to work on compound
/// keys, and on keys sent wider than the table key (e.g. dendrite's 8-byte
/// path_idx).
fn get_u16(data: &[u8]) -> Option<u16> {
    data.get(..2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
        .or_else(|| {
            println!("expected at least 2 bytes for u16, found: {data:x?}");
            None
        })
}

fn get_mac(data: &[u8]) -> Option<[u8; 6]> {
    match data.len() {
        6 => Some(data.try_into().unwrap()),
        _ => {
            println!("expected mac address, found: {data:x?}");
            None
        }
    }
}

fn get_idx_slots(data: &[u8]) -> Option<(u16, u8)> {
    match data.len() {
        3 => Some((
            u16::from_le_bytes([data[0], data[1]]),
            u8::from_le_bytes([data[2]]),
        )),
        _ => {
            println!("expected [index, slots], found: {data:x?}");
            None
        }
    }
}

fn get_addr_subnet(data: &[u8]) -> Option<(IpAddr, u8)> {
    match data.len() {
        5 => Some((get_addr(&data[..4], true)?, data[4])),
        17 => Some((get_addr(&data[..16], true)?, data[16])),
        _ => {
            println!("expected [address, subnet], found: {data:x?}");
            None
        }
    }
}

fn get_addr_vni_mac(data: &[u8]) -> Option<(IpAddr, u32, [u8; 6])> {
    match data.len() {
        13 => Some((
            get_addr(&data[..4], false)?,
            u32::from_le_bytes([data[4], data[5], data[6], 0]),
            data[7..13].try_into().ok()?,
        )),
        25 => Some((
            get_addr(&data[..16], false)?,
            u32::from_le_bytes([data[16], data[17], data[18], 0]),
            data[19..25].try_into().ok()?,
        )),
        _ => {
            println!("expected [address, vni, mac], found: {data:x?}");
            None
        }
    }
}

fn get_addr_nat_id(data: &[u8]) -> Option<(IpAddr, u16, u16)> {
    match data.len() {
        8 => Some((
            get_addr(&data[..4], false)?,
            u16::from_le_bytes([data[4], data[5]]),
            u16::from_le_bytes([data[6], data[7]]),
        )),
        20 => Some((
            get_addr(&data[..16], false)?,
            u16::from_le_bytes([data[16], data[17]]),
            u16::from_le_bytes([data[18], data[19]]),
        )),
        _ => {
            println!("expected [address, nat_id], found: {data:x?}");
            None
        }
    }
}

fn get_port_addr(data: &[u8], rev: bool) -> Option<(IpAddr, u16)> {
    match data.len() {
        6 => Some((
            get_addr(&data[2..], rev)?,
            u16::from_le_bytes([data[0], data[1]]),
        )),
        18 => Some((
            get_addr(&data[2..], rev)?,
            u16::from_le_bytes([data[0], data[1]]),
        )),
        _ => {
            println!("expected [port, address], found: {data:x?}");
            None
        }
    }
}

fn get_port_addr_vlan(data: &[u8], rev: bool) -> Option<(IpAddr, u16, u16)> {
    // The order of arguments is (port, nexthop, vlan_id), so the offset of
    // the vlan_id in the vector is determined by the size of the address.
    let vlan_offset = match data.len() {
        8 => 6,
        20 => 18,
        _ => {
            println!("expected [port, address, vlan], found: {data:x?}");
            return None;
        }
    };
    Some((
        get_addr(&data[2..vlan_offset], rev)?,
        u16::from_le_bytes([data[0], data[1]]),
        u16::from_le_bytes([data[vlan_offset], data[vlan_offset + 1]]),
    ))
}

async fn send(msg: ManagementRequest, cli: &Cli) {
    match cli.mode {
        Mode::Propolis => send_uart(msg),
        Mode::Standalone => send_uds(msg, cli).await,
    }
}

fn send_uart(msg: ManagementRequest) {
    let mut buf = Vec::new();
    buf.push(0b11100101);
    let mut js = serde_json::to_vec(&msg).unwrap();
    js.retain(|x| *x != b'\n');
    buf.extend_from_slice(&js);
    buf.push(b'\n');

    let mut f = OpenOptions::new().write(true).open("/dev/tty03").unwrap();

    f.write_all(&buf).unwrap();
    f.sync_all().unwrap();
}

async fn send_uds(msg: ManagementRequest, cli: &Cli) {
    let uds = UnixDatagram::unbound().unwrap();

    let buf = serde_json::to_vec(&msg).unwrap();
    match uds.send_to(&buf, &cli.server).await {
        Ok(_) => {}
        Err(e) => {
            let suggestion = match e.raw_os_error() {
                Some(libc::EEXIST) => {
                    "The provided server socket path does not exist. "
                }
                Some(libc::ENOTSOCK) => {
                    "The provided server socket path exists but is not a file. "
                }
                Some(libc::EDESTADDRREQ) => {
                    "The provided server socket path is a file but \
                    nothing is listening there. Is softnpu running? "
                }
                _ => {
                    // Other errors are fully unexpected. Nothing to offer.
                    ""
                }
            };
            // Suggestions must end with punctuation and a space, if present.
            panic!(
                "Failed to send management request to {}. \
                {}sendto failed with {:?}",
                cli.server, suggestion, e
            );
        }
    }
}

fn bind_uds(cli: &Cli) -> UnixDatagram {
    let _ = std::fs::remove_file(&cli.client);
    UnixDatagram::bind(&cli.client).unwrap()
}

async fn recv_uds(uds: UnixDatagram) -> ManagementResponse {
    let mut buf = vec![0u8; 10240];
    let n = uds.recv(&mut buf).await.unwrap();
    serde_json::from_slice(&buf[..n]).unwrap()
}

pub fn get_styles() -> clap::builder::Styles {
    clap::builder::Styles::styled()
        .header(anstyle::Style::new().bold().underline().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(245, 207, 101)),
        )))
        .literal(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(72, 213, 151)),
        )))
        .invalid(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(72, 213, 151)),
        )))
        .valid(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(72, 213, 151)),
        )))
        .usage(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(245, 207, 101)),
        )))
        .error(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(232, 104, 134)),
        )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr6 = MacAddr6::new(0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee);
    const MAC_U64: u64 = 0x02aa_bbcc_ddee;

    #[test]
    fn port_bitmap_matches_u128_le() {
        let ports = [0, 7, 8, 63, 64, 127];
        let expected = ports.iter().fold(0u128, |acc, &p| acc | (1 << p));
        assert_eq!(port_bitmap(&ports), expected.to_le_bytes());
        assert_eq!(bitmap_ports(&port_bitmap(&ports)), ports);
    }

    #[test]
    fn mcast_replication_param_matches_sidecar() {
        let external: u128 = (1 << 1) | (1 << 2);
        let underlay: u128 = (1 << 3) | (1 << 127);
        let rid: u16 = 0x1234;

        let mut expected = external.to_le_bytes().to_vec();
        expected.extend_from_slice(&underlay.to_le_bytes());
        expected.extend_from_slice(&rid.to_le_bytes());

        let param = mcast_replication_param(&[1, 2], &[3, 127], rid);
        assert_eq!(param.len(), 34);
        assert_eq!(param, expected);
    }

    #[test]
    fn mcast_decap_ports_param_matches_sidecar() {
        let chunks: [u32; 4] = [1 << 2, 1 << 1, 0, 1 << 31];
        let bitmap: Vec<u8> =
            chunks.iter().flat_map(|c| c.to_le_bytes()).collect();

        let (param, action) = mcast_decap_ports_param(&[2, 33, 127], None);
        assert_eq!(action, "set_decap_ports");
        assert_eq!(param, bitmap);

        let (param, action) = mcast_decap_ports_param(&[2, 33, 127], Some(300));
        assert_eq!(action, "set_decap_ports_and_vlan");
        assert_eq!(param.len(), 18);
        assert_eq!(param[..16], bitmap[..]);
        assert_eq!(param[16..], [0x2c, 0x01]);
    }

    #[test]
    fn mcast_src_mac_param_matches_sidecar() {
        assert_eq!(mcast_src_mac_param(&MAC), MAC_U64.to_le_bytes()[..6]);
    }

    #[test]
    fn forward_to_sled_param_matches_sidecar() {
        let target: Ipv6Addr = "fd00:1::1".parse().unwrap();
        let vni: u64 = 0x12_3456;

        let mut expected = u128::from(target).to_le_bytes().to_vec();
        expected.extend_from_slice(&vni.to_le_bytes()[..3]);
        expected.extend_from_slice(&MAC_U64.to_le_bytes()[..6]);

        let param = forward_to_sled_param(&target, vni as u32, &MAC);
        assert_eq!(param.len(), 25);
        assert_eq!(param, expected);
    }

    #[test]
    fn mcast_source_filter_key_matches_sidecar() {
        let src: Ipv4Addr = "10.1.0.0".parse().unwrap();
        let group: Ipv4Addr = "238.1.1.1".parse().unwrap();
        let mut expected = src.octets().to_vec();
        expected.push(16);
        expected.extend_from_slice(&u32::from(group).to_le_bytes());
        assert_eq!(
            mcast_source_filter_key(&src.octets(), 16, &group.octets()),
            expected
        );

        let src: Ipv6Addr = "fd00:2::".parse().unwrap();
        let group: Ipv6Addr = "ff0e::1".parse().unwrap();
        let mut expected = src.octets().to_vec();
        expected.push(64);
        expected.extend_from_slice(&u128::from(group).to_le_bytes());
        assert_eq!(
            mcast_source_filter_key(&src.octets(), 64, &group.octets()),
            expected
        );
    }
}
