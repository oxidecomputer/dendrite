// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

const bit<16> L2_ISOLATED_FLAG = 0x8000;

// TODO: these all need to be bigger. Early experimentation is showing that this
// is going to need to come either through ATCAM/ALPM or code restructuring.
const int IPV4_NAT_TABLE_SIZE           = 1024; // nat routing table
const int IPV6_NAT_TABLE_SIZE           = 1024; // nat routing table
const int IPV4_LPM_SIZE                 = 8192; // ipv4 forwarding table
const int IPV6_LPM_SIZE                 = 8192; // ipv6 forwarding table
const int IPV4_ARP_SIZE                 =  512; // arp cache
const int IPV6_NEIGHBOR_SIZE            =  512; // ipv6 neighbor cache
const int SWITCH_IPV4_ADDRS_SIZE        =  512; // ipv4 addrs assigned to our ports
const int SWITCH_IPV6_ADDRS_SIZE        =  512; // ipv6 addrs assigned to our ports

// ASM and SSM share the external group capacity in each IP address family.
const int IPV4_EXTERNAL_MULTICAST_GROUPS = 8192;
const int IPV6_EXTERNAL_MULTICAST_GROUPS = 4096;

// Each external group maps to a distinct IPv6 underlay address. Size
// replication and decap for the IPv4 and IPv6 external groups combined.
const int IPV6_UNDERLAY_MULTICAST_GROUPS =
    IPV4_EXTERNAL_MULTICAST_GROUPS + IPV6_EXTERNAL_MULTICAST_GROUPS;

// The IPv6 route table also needs a slot for each external IPv6 address.
const int IPV6_MULTICAST_ROUTE_TABLE_SIZE =
    IPV6_UNDERLAY_MULTICAST_GROUPS + IPV6_EXTERNAL_MULTICAST_GROUPS;

// Each multicast table must accept its declared number of entries.
// The capacity tests check the reported size and fill the tables.
// dpd returns HTTP 507 on new inserts once occupancy reaches the
// size reported by BF-RT.
//
// These exact-match SRAM tables use cuckoo hashing. p4c's default
// sizing heuristic uses four independent ways to fit about 90% of
// entries without moving others. An insert can fail with free slots
// available, and the SDE can reserve one or two slots for atomic
// updates.
//
// Use @ways and @pack to leave spare physical slots at the declared
// sizes. @ways sets the number of independent hash lookups (p4c
// ignores values > 8), and @pack controls the entries per wide table
// word. A way can span multiple 1024-word SRAM blocks.
//
// See:
// - https://github.com/p4lang/p4c/blob/a19f1c3d85a867a6288fd983f7bad505ac47d728/backends/tofino/bf-p4c/mau/resource_estimate.cpp#L534-L569
// - https://github.com/p4lang/p4c/blob/a19f1c3d85a867a6288fd983f7bad505ac47d728/backends/tofino/bf-p4c/mau/resource_estimate.h#L31
// - https://github.com/p4lang/p4c/blob/a19f1c3d85a867a6288fd983f7bad505ac47d728/backends/tofino/bf-p4c/common/pragma/pragmas.cpp#L821-L833
// - https://github.com/barefootnetworks/Open-Tofino/blob/5b6ef19873698fc7d9c49cb33fd54c5fca2ecadd/include/bf_rt/bf_rt_table.h#L606-L610

const int MCAST_SOURCE_FILTER_IPV4_SIZE = 4096; // source filter size for IPv4
const int MCAST_SOURCE_FILTER_IPV6_SIZE = 2048; // source filter size for IPv6
const int ATTACHED_SUBNETS_V4_SIZE      =  512; // external subnets mapped to instances
const int ATTACHED_SUBNETS_V6_SIZE      =  512; // external subnets mapped to instances

const bit<8> SC_FWD_FROM_USERSPACE  = 0x00;
const bit<8> SC_FWD_TO_USERSPACE    = 0x01;
const bit<8> SC_ICMP_NEEDED         = 0x02;
const bit<8> SC_ARP_NEEDED          = 0x03;
const bit<8> SC_NEIGHBOR_NEEDED     = 0x04;
const bit<8> SC_INVALID             = 0xff;

/* flags used for per-packet-type counters */
const bit<10> PKT_RESUBMIT  = 0x300;
const bit<10> PKT_ETHER     = 0x200;
const bit<10> PKT_LLDP      = 0x100;
const bit<10> PKT_VLAN      = 0x080;
const bit<10> PKT_SIDECAR   = 0x040;
const bit<10> PKT_ICMP      = 0x020;
const bit<10> PKT_IPV4      = 0x010;
const bit<10> PKT_IPV6      = 0x008;
const bit<10> PKT_UDP       = 0x004;
const bit<10> PKT_TCP       = 0x002;
const bit<10> PKT_ARP       = 0x001;

/* Indexes into the service_ctr table */
const bit<8> SVC_COUNTER_FW_TO_USER = 0;
const bit<8> SVC_COUNTER_FW_FROM_USER = 1;
const bit<8> SVC_COUNTER_V4_PING_REPLY = 2;
const bit<8> SVC_COUNTER_V6_PING_REPLY = 3;
const bit<8> SVC_COUNTER_BAD_PING = 4;
const bit<8> SVC_COUNTER_INBOUND_LL = 5;
const bit<8> SVC_COUNTER_PASS = 6;
const bit<32> SVC_COUNTER_MAX = 7;

/* Encapped Multicast Tags */
const bit<2> MULTICAST_TAG_EXTERNAL = 0;
const bit<2> MULTICAST_TAG_UNDERLAY = 1;
const bit<2> MULTICAST_TAG_UNDERLAY_EXTERNAL = 2;

const bit<16> IPV6_INTERFACE_LOCAL_16 = 0xff01;   // ff01::/16
const bit<16> IPV6_LINK_LOCAL_16 = 0xff02;        // ff02::/16

/* IPv6 Address Mask and Pattern Constants */
// Reserved underlay multicast subnet (ff04::/64). This /64 within admin-local
// scope is reserved for internal underlay multicast allocation. Customer
// external groups may use other admin-local /64s (e.g., ff04:0:0:1::/64).
const bit<128> IPV6_UNDERLAY_MASK = 0xffffffffffffffff0000000000000000;  // /64 prefix mask
const bit<128> IPV6_UNDERLAY_MULTICAST_PATTERN = 0xff040000000000000000000000000000;  // ff04::/64

/* Reasons a packet may be dropped by the p4 pipeline */
const bit<8> DROP_IPV4_SWITCH_ADDR_MISS         = 0x01;
const bit<8> DROP_IPV6_SWITCH_ADDR_MISS         = 0x02;
const bit<8> DROP_BAD_PING                      = 0x03;
const bit<8> DROP_NAT_HEADER_ERROR              = 0x04;
const bit<8> DROP_ARP_NULL                      = 0x05;
const bit<8> DROP_ARP_MISS                      = 0x06;
const bit<8> DROP_NDP_NULL                      = 0x07;
const bit<8> DROP_NDP_MISS                      = 0x08;
const bit<8> DROP_MULTICAST_TO_LOCAL_INTERFACE	= 0x09;
const bit<8> DROP_IPV4_CHECKSUM_ERR             = 0x0A;
// Native multicast packets with an IPv4 TTL of 0 are dropped in the parser
// without an ICMP error reply (see RFC 1812 §5.3.1)
//
// NOTE: unicast packets to a switch address are received at any TTL
// (see RFC 1812 §4.2.2.9)
const bit<8> DROP_IPV4_TTL_INVALID              = 0x0B;
// IPv4 unicast TTL of 0 or 1 on a forwarded path, which requests an ICMP Time
// Exceeded from the host, counted without a drop (see RFC 1812 §5.3.1)
const bit<8> DROP_IPV4_TTL_EXCEEDED             = 0x0C;
// Native non-link-local multicast packets with an IPv6 hop limit of 0 are
// dropped in the parser without an ICMPv6 error reply (see RFC 4443 §2.4(e.3))
// and ff01::/16 is dropped earlier as DROP_MULTICAST_TO_LOCAL_INTERFACE.
//
// NOTE: unicast packets to a switch address are received at any hop limit
// (see RFC 8200 §3)
const bit<8> DROP_IPV6_TTL_INVALID              = 0x0D;
// IPv6 unicast hop limit of 0 or 1 on a forwarded path, which requests an
// ICMPv6 Time Exceeded from the host, counted without a drop (see RFC 4443 §3.3)
const bit<8> DROP_IPV6_TTL_EXCEEDED             = 0x0E;
const bit<8> DROP_IPV4_UNROUTEABLE              = 0x0F;
const bit<8> DROP_IPV6_UNROUTEABLE              = 0x10;
const bit<8> DROP_NAT_INGRESS_MISS              = 0x11;
const bit<8> DROP_NAT_EGRESS_BLOCKED            = 0x12;
const bit<8> DROP_MULTICAST_NO_GROUP            = 0x13;
const bit<8> DROP_MULTICAST_INVALID_MAC         = 0x14;
const bit<8> DROP_MULTICAST_CPU_COPY            = 0x15;
const bit<8> DROP_MULTICAST_SOURCE_FILTERED     = 0x16;
const bit<8> DROP_MULTICAST_PATH_FILTERED       = 0x17;
const bit<8> DROP_GENEVE_OPTIONS_TOO_LONG       = 0x18;
const bit<8> DROP_GENEVE_OPTION_MALFORMED       = 0x19;
const bit<8> DROP_GENEVE_OPTION_UNKNOWN         = 0x1A;
const bit<8> DROP_SCTP                          = 0x1B;
// Multicast TTL expired, dropped without an ICMP(v6) Time Exceeded:
// TTL/hop limit of 1 in the parser, or inner TTL/hop limit of 0 or 1
// on the decapsulation path (see RFC 1812 §4.3.2.7, §5.3.1; RFC 4443 §2.4(e.3))
const bit<8> DROP_MULTICAST_TTL_EXCEEDED        = 0x1C;
const bit<8> DROP_IPV4_FRAGMENT                 = 0x1D;
// Packets encapped with a sidecar header, but not arriving on the service port
const bit<8> DROP_UNEXPECTED_SIDECAR_HDR        = 0x1E;
// MAX(DROP_xxx) + 1
const bit<32> DROP_REASON_MAX                   = 0x1F;
