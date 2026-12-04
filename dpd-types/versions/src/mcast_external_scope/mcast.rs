// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Multicast types added or changed in API version `MCAST_EXTERNAL_SCOPE`.
//!
//! This version validates external multicast requests during deserialization.
//!
//! [`ExternalMulticastIp`] wraps a customer-visible group address,
//! [`ExactSource`] (built on [`UnicastAddrV4`] and [`UnicastAddrV6`]) a source
//! address, and [`ExternalNatTarget`] the group's underlay target in the
//! `ff04::/64` subnet.
//!
//! Requests retain their flat wire structure.
//! [`MulticastGroupCreateExternalEntry`] uses [`is_ssm_address`] to label
//! each request as either any-source (ASM) or source-specific (SSM) multicast
//! from its group address.
//!
//! # Group addresses
//!
//! An address can be rejected for a variety of reasons: when it cannot name a
//! group, when a router must not or should not forward it, or when it lies in
//! Oxide's `ff04::/64` underlay subnet, which belongs to the internal multicast
//! API. Any other multicast address is accepted; e.g., an IANA allocation
//! window or a router's permission to drop based on IP address does not
//! invalidate an address at this layer.
//!
//! IPv6 flags sit above the scope nibble as `|X|R|P|T|` ([RFC 7371] §4.2.1):
//! T marks a transient address, P a prefix-based one, and R an embedded
//! rendezvous point (RP). X may be either value.
//!
//! | Address or condition | Outcome | Basis |
//! | --- | --- | --- |
//! | Not multicast | Reject | A group address must be multicast. |
//! | `224.0.0.0` | Reject | [RFC 1112] §4: never assigned to a group. |
//! | `224.0.0.1` through `224.0.0.255` | Reject | [RFC 5771] §4 (1). |
//! | `232.0.0.0` | Reject | [RFC 4607] §4.3: SSM null address. |
//! | `232.0.0.1` through `232.0.0.255` | Accept | [RFC 4607] §4.3 (2). |
//! | `232.0.0.0/8` | SSM | [RFC 4607] §1. |
//! | IPv6 scope `0` | Reject | [RFC 4291] §2.7: reserved. |
//! | IPv6 scopes `1` and `2` | Reject | [RFC 4291] §2.7 (3). |
//! | IPv6 scopes `3` through `f` | Accept | [RFC 4291] §2.7, [RFC 7346] (4). |
//! | `ff04::/64` | Reject | Oxide underlay subnet (5). |
//! | `ff0x::`, no flags, all-zero group ID | Reject | [RFC 4291] §2.7.1 (6). |
//! | Permanent addresses (T=0, P=R=0) | Accept | [RFC 4291] §2.7 (7). |
//! | P set without T | Reject | [RFC 7371] §4.1.1. |
//! | R set without both P and T | Reject | [RFC 3956] §3, [RFC 7371] §4.2.2. |
//! | R set with an invalid embedded RP | Reject | [RFC 3956] §4, §6.3 (8). |
//! | Prefix-based `ff2` and `rsvd` nibbles | Ignored | (9). |
//! | `ff3x:`, `ffbx:` (X set), zero prefix length | SSM | [RFC 4607] §1 (10). |
//! | `ff3x::4000:0` | Reject | [RFC 4607] §4.3: SSM null address. |
//! | Other SSM group IDs | Accept | [RFC 3307] §4 (11). |
//! | Network prefix of an SSM address | Not checked | (12). |
//!
//! 1. Control traffic not forwarded off link. The IANA registry, citing
//!    [RFC 1112], notes that routers should not forward it regardless of
//!    TTL. IPv4 has no scope field, making this the counterpart to IPv6
//!    link-local scope.
//! 2. Reserved for IANA allocation.
//! 3. Routers must not forward past interface-local or link-local scope.
//! 4. Scope `f` is treated as global when sent or received.
//! 5. The rest of `ff04::/16` is accepted.
//! 6. Never assigned.
//! 7. A registered meaning is independent of scope, such as `ff0e::101` or
//!    `ff05::fb`.
//! 8. A prefix length outside 1 through 64, a zero RP interface ID, or a
//!    derived RP in `::/16`, `fe80::/10`, or `ff00::/8`.
//! 9. [RFC 7371] §4.1.1; [RFC 3956] §3: sent as zero, ignored on receipt.
//! 10. With R=0, P=T=1, and a zero prefix length. [RFC 7371] §4.1.2;
//!     [RFC 3306] §6.
//! 11. Below `4000:0`, the IANA window `4000:1` through `7fff:ffff`, and the
//!     dynamic range from `8000:0`. [RFC 4607] §1 lets routers drop the
//!     invalid low range; [RFC 10028] §3 partitions the dynamic range.
//! 12. [RFC 3306] §6 governs the node forming the address.
//!
//! # Sources and requests
//!
//! - Sources are unicast. IPv4 sources exclude `0.0.0.0/8`, `127.0.0.0/8`,
//!   `169.254.0.0/16`, `240.0.0.0/4`, and `255.255.255.255`. IPv6 sources
//!   exclude `::`, `::1`, `fe80::/10`, and IPv4-mapped or IPv4-compatible
//!   addresses.
//! - A source's address family must match the group's.
//! - An SSM group requires at least one exact source and rejects `Any` because
//!   routers ignore an SSM request without a source ([RFC 4607] §2). An ASM
//!   group's filter accepts either exact sources or `Any`; on creation, an
//!   `Any` entry, an empty list, or no list maps to `Any`. An update that
//!   omits `sources` keeps the current filter.
//! - The NAT target's internal IP falls within `ff04::/64`, and its inner MAC
//!   is a multicast MAC.
//!
//! [`is_ssm_address`]: crate::latest::mcast::is_ssm_address
//! [RFC 1112]: https://www.rfc-editor.org/rfc/rfc1112.html
//! [RFC 3306]: https://www.rfc-editor.org/rfc/rfc3306.html
//! [RFC 3307]: https://www.rfc-editor.org/rfc/rfc3307.html
//! [RFC 3956]: https://www.rfc-editor.org/rfc/rfc3956.html
//! [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
//! [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
//! [RFC 5771]: https://www.rfc-editor.org/rfc/rfc5771.html
//! [RFC 7346]: https://www.rfc-editor.org/rfc/rfc7346.html
//! [RFC 7371]: https://www.rfc-editor.org/rfc/rfc7371.html
//! [RFC 10028]: https://www.rfc-editor.org/rfc/rfc10028.html

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use oxnet::Ipv6Net;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::impls::mcast::{IPV4_SSM_SUBNET, RequestSources, is_ssm_address};
use crate::v1;
use crate::v1::mcast::{
    ExternalForwarding, InternalForwarding, MulticastGroupId,
};
use crate::v1::network::MacAddr;
use crate::v8;
use crate::v8::mcast::UnderlayMulticastIpv6;
use crate::v14;
use crate::v14::mcast::{IpSrc, MulticastGroupUnderlayResponse};

use super::network::{NatTarget, Vni};

/// A validated IP address for a customer-visible overlay multicast group.
///
/// The overlay multicast group is the address guests can send to and join,
/// e.g. `233.252.0.1` or `ff0e::1`, and spans both address families. Its
/// rack-internal underlay mapping is validated separately via
/// `UnderlayMulticastIpv6`, with a 1:1 mapping between the two.
///
/// Encoded as an IP address string.
///
/// Requests are rejected if the address is not multicast, uses a reserved,
/// interface-local, or link-local IPv6 scope, falls within the IPv4 local
/// network control block (`224.0.0.0/24`) or the `ff04::/64` underlay subnet,
/// is a reserved base or SSM null address, or contains malformed prefix-based
/// or embedded-RP flags.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Deserialize,
    Serialize,
    JsonSchema,
)]
#[serde(try_from = "IpAddr", into = "IpAddr")]
pub struct ExternalMulticastIp(pub(crate) IpAddr);

/// An [`ExternalMulticastIp`] split by address family, for exhaustive
/// matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExternalMulticastIpFamily {
    V4(ExternalMulticastIpv4),
    V6(ExternalMulticastIpv6),
}

/// A validated IPv4 address for an external multicast group.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Deserialize,
    Serialize,
    JsonSchema,
)]
#[serde(try_from = "Ipv4Addr", into = "Ipv4Addr")]
pub struct ExternalMulticastIpv4(pub(crate) Ipv4Addr);

/// A validated IPv6 address for an external multicast group.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Deserialize,
    Serialize,
    JsonSchema,
)]
#[serde(try_from = "Ipv6Addr", into = "Ipv6Addr")]
pub struct ExternalMulticastIpv6(pub(crate) Ipv6Addr);

impl TryFrom<IpAddr> for ExternalMulticastIp {
    type Error = ExternalMulticastIpError;

    fn try_from(addr: IpAddr) -> Result<Self, Self::Error> {
        Self::new(addr)
    }
}

impl From<ExternalMulticastIp> for IpAddr {
    fn from(addr: ExternalMulticastIp) -> Self {
        addr.0
    }
}

impl TryFrom<Ipv4Addr> for ExternalMulticastIpv4 {
    type Error = ExternalMulticastIpError;

    fn try_from(addr: Ipv4Addr) -> Result<Self, Self::Error> {
        Self::new(addr)
    }
}

impl From<ExternalMulticastIpv4> for Ipv4Addr {
    fn from(addr: ExternalMulticastIpv4) -> Self {
        addr.0
    }
}

impl From<ExternalMulticastIpv4> for IpAddr {
    fn from(addr: ExternalMulticastIpv4) -> Self {
        IpAddr::V4(addr.0)
    }
}

impl From<ExternalMulticastIpv4> for ExternalMulticastIp {
    fn from(addr: ExternalMulticastIpv4) -> Self {
        Self::v4(addr)
    }
}

impl TryFrom<Ipv6Addr> for ExternalMulticastIpv6 {
    type Error = ExternalMulticastIpError;

    fn try_from(addr: Ipv6Addr) -> Result<Self, Self::Error> {
        Self::new(addr)
    }
}

impl From<ExternalMulticastIpv6> for Ipv6Addr {
    fn from(addr: ExternalMulticastIpv6) -> Self {
        addr.0
    }
}

impl From<ExternalMulticastIpv6> for IpAddr {
    fn from(addr: ExternalMulticastIpv6) -> Self {
        IpAddr::V6(addr.0)
    }
}

impl From<ExternalMulticastIpv6> for ExternalMulticastIp {
    fn from(addr: ExternalMulticastIpv6) -> Self {
        Self::v6(addr)
    }
}

/// Errors returned when parsing or validating an [`ExternalMulticastIp`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ExternalMulticastIpError {
    /// The address is not a multicast address.
    #[error("Address {0} is not a multicast address")]
    NotMulticast(IpAddr),

    /// The address is in the IPv4 Local Network Control Block
    /// (`224.0.0.0/24`), which routers should not forward off link
    /// (RFC 5771 §4).
    #[error(
        "Address {0} is in the link-local IPv4 multicast block 224.0.0.0/24, \
         which is not forwarded off-link (RFC 5771 §4)"
    )]
    LocalIpv4Scope(IpAddr),

    /// The IPv6 multicast scope value zero is reserved.
    #[error("Address {0} uses reserved IPv6 multicast scope 0")]
    ReservedIpv6Scope(IpAddr),

    /// The IPv6 multicast scope is interface-local or link-local, which a
    /// router must not forward beyond (RFC 4291 §2.7).
    #[error(
        "Address {0} has interface-local or link-local IPv6 multicast scope, \
         which routers must not forward beyond (RFC 4291 §2.7)"
    )]
    LocalIpv6Scope(IpAddr),

    /// The address is in the reserved `ff04::/64` underlay subnet for internal
    /// routing.
    #[error(
        "Address {0} is in the reserved underlay multicast subnet (ff04::/64, \
         within admin-local scope ff04::/16) and cannot be used as an \
         external group"
    )]
    ReservedUnderlaySubnet(IpAddr),

    /// The address is reserved and never assigned to any multicast group:
    /// `224.0.0.0` (RFC 1112 §4) or `ff0x::` (RFC 4291 §2.7.1).
    #[error(
        "Address {0} is reserved and never assigned to a multicast group \
         (RFC 1112 §4, RFC 4291 §2.7.1)"
    )]
    ReservedBaseAddress(IpAddr),

    /// The SSM null address, `232.0.0.0` or `ff3x::4000:0`, must not be used
    /// as a destination (RFC 4607 §4.3).
    #[error(
        "Address {0} is the reserved SSM null address (232.0.0.0 or \
         ff3x::4000:0) and must not be used as a destination (RFC 4607 §4.3)"
    )]
    ReservedSsmNull(IpAddr),

    /// The prefix-based P flag is set without the T flag (RFC 7371 §4.1.1,
    /// amending RFC 3306 §4).
    #[error(
        "Address {addr} sets the P flag, but RFC 7371 §4.1.1 requires the T \
         flag to be set as well"
    )]
    MalformedPrefixBased {
        /// The rejected group address.
        addr: IpAddr,
    },

    /// The embedded rendezvous point (RP) R flag is set with an invalid flag
    /// combination, prefix length, RP interface ID, or derived RP address.
    /// The failed rule is represented by [`InvalidEmbeddedRp`].
    #[error(
        "Address {addr} sets the R flag, but {reason} (RFC 3956, RFC 7371)"
    )]
    MalformedEmbeddedRp {
        /// The rejected group address.
        addr: IpAddr,
        /// The embedded-RP rule that failed.
        reason: InvalidEmbeddedRp,
    },

    /// The given string does not parse as an IP address.
    #[error("Invalid IP address '{0}': {1}")]
    InvalidIpAddress(String, std::net::AddrParseError),
}

/// Errors returned when validating an external multicast group creation
/// request.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MulticastGroupCreateExternalError {
    /// The group IP failed external multicast address validation, returning an
    /// [`ExternalMulticastIpError`].
    #[error(transparent)]
    InvalidGroupIp(#[from] ExternalMulticastIpError),

    /// An exact source address supplied in the request uses a different
    /// address family than the given group IP address.
    #[error(
        "Source IP {source_ip} does not match multicast group address family \
         ({group})"
    )]
    SourceFamilyMismatch {
        /// The rejected source address.
        source_ip: IpAddr,
        /// The group address whose family it must match.
        group: IpAddr,
    },

    /// An exact source address failed source validation, returning a
    /// [`MulticastSourceError`].
    #[error(transparent)]
    InvalidSource(#[from] MulticastSourceError),

    /// An SSM group requires at least one exact source.
    #[error(
        "Group IP {0} is a Source-Specific Multicast address and requires at \
         least one source to be defined"
    )]
    SsmRequiresSources(IpAddr),

    /// An SSM group cannot use `IpSrc::Any` (only ASM groups can).
    #[error(
        "Group IP {0} is a Source-Specific Multicast address and requires \
         specific sources (an any-source entry is not allowed)"
    )]
    SsmRejectsAnySource(IpAddr),

    /// The internal forwarding config is missing or invalid.
    #[error(transparent)]
    InvalidInternalForwarding(#[from] ExternalInternalForwardingError),

    /// The request's API version and version 15 disagree on whether the group
    /// address is SSM. Version 15 changed the IPv6 SSM rules.
    #[error(
        "The Source-Specific Multicast classification of group IP {0} \
         changed in API version 15.0.0. Use that version or later."
    )]
    SsmRangeMismatch(IpAddr),
}

const IPV6_SSM_RANGE_BEFORE_MCAST_EXTERNAL_SCOPE: Ipv6Net =
    Ipv6Net::new_unchecked(Ipv6Addr::new(0xff30, 0, 0, 0, 0, 0, 0, 0), 12);

// As of v14 (`OPENAPI_LINT`), `ff30::/12` is SSM. Reject the conversion if
// v15 (`MCAST_EXTERNAL_SCOPE`) disagrees on whether the group is SSM.
// v14 and earlier never shipped to customer racks, which means there was no
// existing caller for this narrowing to break.
pub fn ensure_ssm_range_matches(
    addr: IpAddr,
) -> Result<(), MulticastGroupCreateExternalError> {
    let was_ssm = match addr {
        IpAddr::V4(ipv4) => IPV4_SSM_SUBNET.contains(ipv4),
        IpAddr::V6(ipv6) => {
            IPV6_SSM_RANGE_BEFORE_MCAST_EXTERNAL_SCOPE.contains(ipv6)
        }
    };
    if was_ssm == is_ssm_address(addr) {
        Ok(())
    } else {
        Err(MulticastGroupCreateExternalError::SsmRangeMismatch(addr))
    }
}

/// The reason an address cannot serve as a multicast `(S,G)` source.
///
/// The rules are validated in variant order. An address that breaks more
/// than one rule only reports the first hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidMulticastSource {
    /// `0.0.0.0` or `::`.
    Unspecified,

    /// `127.0.0.0/8` or `::1`.
    Loopback,

    /// `255.255.255.255`, the limited broadcast address that [RFC 919] §7
    /// dictates must not be forwarded. IPv6 has no broadcast address, making
    /// this IPv4 only.
    ///
    /// [RFC 919]: https://www.rfc-editor.org/rfc/rfc919.html
    Broadcast,

    /// `169.254.0.0/16` ([RFC 3927]) or `fe80::/10` ([RFC 4291] §2.5.6).
    ///
    /// [RFC 3927]: https://www.rfc-editor.org/rfc/rfc3927.html
    /// [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
    LinkLocal,

    /// `0.0.0.0/8`. [RFC 1122] §3.2.1.3 permits it as a source before a
    /// host learns its own address, but reverse-path forwarding cannot
    /// resolve it to an incoming interface.
    ///
    /// [RFC 1122]: https://www.rfc-editor.org/rfc/rfc1122.html
    ThisNetwork,

    /// The class E block `240.0.0.0/4`, which the IANA special-purpose
    /// registry ([RFC 6890]) marks "Source: False".
    ///
    /// [RFC 6890]: https://www.rfc-editor.org/rfc/rfc6890.html
    Reserved,
}

/// The reason an IPv6 group address with the R flag set cannot embed a
/// rendezvous point (RP) address ([RFC 7371] §4.2.2, §4.2.3; [RFC 3956] §4,
/// §6.3, §10).
///
/// The rules are validated in variant order. An address that breaks more
/// than one rule only reports the first hit.
///
/// [RFC 3956]: https://www.rfc-editor.org/rfc/rfc3956.html
/// [RFC 7371]: https://www.rfc-editor.org/rfc/rfc7371.html
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidEmbeddedRp {
    /// The P flag is not set ([RFC 7371] §4.2.2, §4.2.3).
    RequiresPrefixBased,
    /// The T flag is not set ([RFC 7371] §4.2.2, §4.2.3).
    RequiresTransient,
    /// The prefix length is zero or greater than 64
    /// ([RFC 3956] §4).
    PrefixLengthOutOfRange(u8),
    /// The RP interface ID is zero ([RFC 3956] §6.3).
    ZeroInterfaceId,
    /// The derived RP address is in `::/16`, link-local, or
    /// multicast space ([RFC 3956] §4, §10).
    ///
    /// The address is built from the group's network prefix and RP interface
    /// ID.
    UnusableAddress(Ipv6Addr),
}

/// The IPv6 representation of an embedded IPv4 address.
///
/// Both forms encode the IPv4 address within the low 32 bits and differ only
/// in the 96-bit prefix ahead of those bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddedIpv4 {
    /// The `::ffff:0:0/96` form, which represents an IPv4 node's address
    /// to an IPv6 application ([RFC 4291] §2.5.5.2).
    ///
    /// [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
    Mapped,

    /// The `::/96` form, which [RFC 4291] §2.5.5.1 deprecates because the
    /// transition mechanisms that used it are obsolete.
    ///
    /// [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
    Compatible,
}

/// Errors raised while validating a multicast source address.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MulticastSourceError {
    /// A source address is a multicast address (not a unicast one).
    #[error(
        "Source IP {0} must be a unicast address (multicast addresses are not \
         allowed)"
    )]
    NotUnicast(IpAddr),

    /// An IPv4 source address is invalid if it is loopback, broadcast,
    /// unspecified, link-local, in the "this host on this network" block
    /// `0.0.0.0/8`, or in the class E block `240.0.0.0/4`.
    #[error("Source IP {addr} {reason}, which is not a valid source address")]
    InvalidIpv4 {
        /// The rejected source address.
        addr: Ipv4Addr,
        /// The source rule that failed.
        reason: InvalidMulticastSource,
    },

    /// An IPv6 source address is invalid if it is loopback, unspecified, or
    /// link-local.
    #[error("Source IP {addr} {reason}, which is not a valid source address")]
    InvalidIpv6 {
        /// The rejected source address.
        addr: Ipv6Addr,
        /// The source rule that failed.
        reason: InvalidMulticastSource,
    },

    /// An IPv6 source address is invalid if it uses an IPv4-mapped
    /// ([RFC 4291] §2.5.5.2) or IPv4-compatible ([RFC 4291] §2.5.5.1)
    /// representation. Either form converts to an IPv4 address and would
    /// bypass the IPv4 source checks.
    ///
    /// [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
    #[error(
        "Source IP {addr} embeds an IPv4 address, {form}, which is not a \
         valid IPv6 source address"
    )]
    Ipv4Embedded {
        /// The rejected source address.
        addr: Ipv6Addr,
        /// The embedded IPv4 form it uses.
        form: EmbeddedIpv4,
    },
}

/// Error returned when parsing an [`ExactSource`] from a string.
// Note: We separate this out from `MulticastSourceError`, which the source
// constructors (`ExactSource::new`, `UnicastAddrV4::new`, and
// `UnicastAddrV6::new`) return. A single error enum would place
// `InvalidIp` in their signatures, and their callers would have to handle a
// parse failure the constructors never produce.
//
// This follows `VniParseError`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MulticastSourceParseError {
    /// The string could not be parsed as an IP address.
    #[error("Invalid source IP address '{0}': {1}")]
    InvalidIp(String, std::net::AddrParseError),
    /// The parsed address cannot be a multicast source.
    #[error(transparent)]
    Value(#[from] MulticastSourceError),
}

/// A validated IPv4 unicast address for multicast source fields.
///
/// A source must be unicast and forwardable. IPv4 excludes loopback,
/// broadcast (RFC 919 §7), the unspecified address, link-local (RFC 3927),
/// `0.0.0.0/8` (RFC 1122 §3.2.1.3), and `240.0.0.0/4` (RFC 6890). Private
/// ranges (RFC 1918) are allowed because overlay guests can use them.
#[derive(
    Debug,
    Copy,
    Clone,
    Eq,
    PartialEq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(try_from = "Ipv4Addr", into = "Ipv4Addr")]
pub struct UnicastAddrV4(pub(crate) Ipv4Addr);

/// A validated IPv6 unicast address for multicast source fields.
///
/// A source must be unicast and forwardable. IPv6 excludes loopback, the
/// unspecified address, link-local (RFC 4291 §2.5.6), and the IPv4-mapped
/// (RFC 4291 §2.5.5.2) and IPv4-compatible (RFC 4291 §2.5.5.1) forms. ULA
/// (`fc00::/7`, RFC 4193) is allowed because overlay guests can use it.
#[derive(
    Debug,
    Copy,
    Clone,
    Eq,
    PartialEq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(try_from = "Ipv6Addr", into = "Ipv6Addr")]
pub struct UnicastAddrV6(pub(crate) Ipv6Addr);

impl TryFrom<Ipv4Addr> for UnicastAddrV4 {
    type Error = MulticastSourceError;

    fn try_from(addr: Ipv4Addr) -> Result<Self, Self::Error> {
        Self::new(addr)
    }
}

impl From<UnicastAddrV4> for Ipv4Addr {
    fn from(addr: UnicastAddrV4) -> Self {
        addr.0
    }
}

impl TryFrom<Ipv6Addr> for UnicastAddrV6 {
    type Error = MulticastSourceError;

    fn try_from(addr: Ipv6Addr) -> Result<Self, Self::Error> {
        Self::new(addr)
    }
}

impl From<UnicastAddrV6> for Ipv6Addr {
    fn from(addr: UnicastAddrV6) -> Self {
        addr.0
    }
}

/// A validated external SSM group address.
///
/// IPv4 SSM addresses must be within the `232.0.0.0/8` range, excluding the
/// reserved `232.0.0.0` null address.
///
/// IPv6 SSM addresses satisfy the SSM checks on [`ExternalMulticastIp`].
///
/// SSM channels are identified by an `(S,G)` pairing; an any-source (ASM)
/// filter is invalid for this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsmMulticastIp(pub(crate) ExternalMulticastIp);

/// A validated exact multicast source address.
///
/// Sources must be unicast and satisfy OPTE's source address rules.
/// Request validation checks that each exact source and its group have the
/// same address family.
///
/// IPv4 loopback, broadcast, unspecified, link-local, and "this host on this
/// network" (`0.0.0.0/8`, RFC 1122 §3.2.1.3) addresses are rejected as
/// sources, as is the class E block (`240.0.0.0/4`), which RFC 1112 §4
/// reserves and the IANA special-purpose registry (RFC 6890) marks as
/// "Source: False". A link-local source is not forwarded off-link
/// (RFC 3927 §2.7), and a router SHOULD NOT forward a source on network 0
/// (RFC 1812 §5.3.7); neither can match a source filter here. Shared address
/// space (`100.64.0.0/10`, RFC 6598) is permitted because it can source
/// traffic inside an operator network.
///
/// IPv6 loopback, unspecified, link-local, IPv4-mapped (RFC 4291 §2.5.5.2),
/// and IPv4-compatible (RFC 4291 §2.5.5.1) addresses are rejected as sources.
/// An IPv6 link-local source is not forwarded off-link either
/// (RFC 4291 §2.5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactSource(pub(crate) IpAddr);

/// A non-empty list of validated exact multicast source addresses
/// (sorted and deduplicated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonEmptyExactSources(pub(crate) Vec<ExactSource>);

/// Stored source filter for an external multicast group.
///
/// For an ASM group, an omitted or empty source list gives
/// [`SourceFilter::Any`]. A list containing [`SourceEntry::Any`] also gives
/// that filter if each exact source matches the group's address family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceFilter {
    /// Any source, maps to the `(*,G)` wildcard.
    Any,
    /// Exact sources only, the `(S,G)` list.
    Exact(NonEmptyExactSources),
}

/// A requested source entry, which is validated on its own address.
///
/// The incoming deserialized form is an [`IpSrc`].
///
/// The validations that depend on the group address, namely the
/// address-family match and the ASM/SSM source-list disambiguation, are
/// applied once the group IP is known.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(try_from = "IpSrc", into = "IpSrc")]
pub enum SourceEntry {
    /// Wildcard entry, which collapses an ASM filter to unrestricted.
    Any,
    /// A single source that passed unicast validation.
    Exact(ExactSource),
}

impl JsonSchema for SourceEntry {
    fn schema_name() -> String {
        IpSrc::schema_name()
    }

    fn is_referenceable() -> bool {
        IpSrc::is_referenceable()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        IpSrc::schema_id()
    }

    fn json_schema(
        generator: &mut schemars::r#gen::SchemaGenerator,
    ) -> schemars::schema::Schema {
        IpSrc::json_schema(generator)
    }
}

impl TryFrom<IpSrc> for SourceEntry {
    type Error = MulticastGroupCreateExternalError;

    fn try_from(source: IpSrc) -> Result<Self, Self::Error> {
        Ok(match source {
            IpSrc::Any => Self::Any,
            IpSrc::Exact(ip) => Self::Exact(ExactSource::new(ip)?),
        })
    }
}

impl From<SourceEntry> for IpSrc {
    fn from(entry: SourceEntry) -> Self {
        match entry {
            SourceEntry::Any => IpSrc::Any,
            SourceEntry::Exact(source) => IpSrc::Exact(source.ip()),
        }
    }
}

/// NAT target for an external multicast group.
///
/// The MAC must be a multicast MAC and the internal IP must lie within the
/// `ff04::/64` internal underlay block.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema,
)]
#[serde(try_from = "NatTarget", into = "NatTarget")]
pub struct ExternalNatTarget {
    pub(crate) internal_ip: UnderlayMulticastIpv6,
    inner_mac: MacAddr,
    vni: Vni,
}

/// Errors from constructing an [`ExternalNatTarget`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExternalNatTargetError {
    /// The inner MAC is not multicast.
    #[error("NAT target inner MAC address {0} is not a multicast MAC address")]
    InvalidInnerMac(MacAddr),
    /// The internal IP is outside `ff04::/64`.
    #[error(
        "NAT target internal IP address {0} is not in the reserved underlay \
         multicast subnet (ff04::/64)"
    )]
    InvalidInternalIp(Ipv6Addr),
}

/// Errors from converting the older optional forwarding shape.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExternalInternalForwardingError {
    /// The request omitted its NAT target.
    #[error("External multicast groups require a NAT target")]
    MissingNatTarget,
    /// The NAT target failed validation.
    #[error(transparent)]
    InvalidNatTarget(#[from] ExternalNatTargetError),
}

/// Internal forwarding for an external multicast group.
///
/// External groups always have a NAT target.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema,
)]
pub struct ExternalInternalForwarding {
    /// The group's underlay NAT target.
    pub nat_target: ExternalNatTarget,
}

impl TryFrom<NatTarget> for ExternalNatTarget {
    type Error = ExternalNatTargetError;

    fn try_from(target: NatTarget) -> Result<Self, Self::Error> {
        if !target.inner_mac.is_multicast() {
            return Err(ExternalNatTargetError::InvalidInnerMac(
                target.inner_mac,
            ));
        }

        let internal_ip = UnderlayMulticastIpv6::new(target.internal_ip)
            .map_err(|_| {
                ExternalNatTargetError::InvalidInternalIp(target.internal_ip)
            })?;

        Ok(Self { internal_ip, inner_mac: target.inner_mac, vni: target.vni })
    }
}

impl From<ExternalNatTarget> for NatTarget {
    fn from(target: ExternalNatTarget) -> Self {
        Self {
            internal_ip: target.internal_ip.into(),
            inner_mac: target.inner_mac,
            vni: target.vni,
        }
    }
}

impl TryFrom<InternalForwarding> for ExternalInternalForwarding {
    type Error = ExternalInternalForwardingError;

    fn try_from(forwarding: InternalForwarding) -> Result<Self, Self::Error> {
        let nat_target = forwarding
            .nat_target
            .ok_or(ExternalInternalForwardingError::MissingNatTarget)?;
        let nat_target = NatTarget::from(nat_target).try_into()?;
        Ok(Self { nat_target })
    }
}

impl From<ExternalInternalForwarding> for InternalForwarding {
    fn from(forwarding: ExternalInternalForwarding) -> Self {
        let nat_target = NatTarget::from(forwarding.nat_target);
        Self { nat_target: Some(nat_target.into()) }
    }
}

/// An external any-source (ASM) multicast group used at creation time.
///
/// ASM uses the host-group model described in [RFC 1112], with member
/// subscribers receiving traffic sent to this group from any permissible
/// source.
///
/// The requested source list may be absent, empty, exact-only, [`IpSrc::Any`],
/// or a mixture of `Any` and exact entries.
///
/// A source of `Any` subsumes all exact source entries (related to the
/// filter-mode merge rules of [RFC 3376] §3.2). Deserialization validates
/// all exact source entries first. A list with an `Any` entry, mixed lists
/// included, then becomes an unrestricted filter; an exact-only list remains
/// as given.
///
/// [RFC 1112]: https://www.rfc-editor.org/rfc/rfc1112.html
/// [RFC 3376]: https://www.rfc-editor.org/rfc/rfc3376.html
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsmMulticastGroupCreate {
    pub(crate) group_ip: ExternalMulticastIp,
    pub(crate) tag: Option<String>,
    pub(crate) internal_forwarding: ExternalInternalForwarding,
    pub(crate) external_forwarding: ExternalForwarding,
    pub(crate) sources: SourceFilter,
}

/// An external source-specific (SSM) multicast group used at creation time.
///
/// SSM uses the `(S,G)` channel model from [RFC 4607].
///
/// The source list must always contain at least one exact source;
/// `IpSrc::Any` cannot occur in this request type.
///
/// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsmMulticastGroupCreate {
    pub(crate) group_ip: SsmMulticastIp,
    pub(crate) tag: Option<String>,
    pub(crate) internal_forwarding: ExternalInternalForwarding,
    pub(crate) external_forwarding: ExternalForwarding,
    pub(crate) sources: NonEmptyExactSources,
}

/// A validated external multicast group creation entry.
///
/// Deserializing the flat request validates the group IP and source list
/// and picks the ASM (any-source) or SSM (source-specific) shape.
///
/// Serializing emits the canonical flat form. A request that mixed `Any`
/// (wildcard) with exact sources does not round-trip.
///
/// On decode, this checks the group address, each exact source, and
/// the address-family relationship. Source-list rules follow the appropriate
/// ASM or SSM split.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    try_from = "MulticastGroupCreateExternalEntryWire",
    into = "MulticastGroupCreateExternalEntryWire"
)]
pub enum MulticastGroupCreateExternalEntry {
    /// Any-source group; the source filter is canonicalized at parse.
    Asm(AsmMulticastGroupCreate),
    /// Source-specific group with at least one validated exact source.
    Ssm(SsmMulticastGroupCreate),
}

/// Request body for creating a customer-visible overlay multicast group.
///
/// The group IP address determines whether the group is ASM or SSM.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[schemars(rename = "MulticastGroupCreateExternalEntry")]
pub(crate) struct MulticastGroupCreateExternalEntryWire {
    /// The multicast address for the group.
    pub(crate) group_ip: ExternalMulticastIp,
    /// Tag for validating update/delete requests. If a tag is not provided,
    /// one is auto-generated as `{uuid}:{group_ip}`.
    pub(crate) tag: Option<String>,
    /// NAT target selecting the underlay group that replicates this group's
    /// traffic.
    ///
    /// It must reference an existing underlay group.
    pub(crate) internal_forwarding: ExternalInternalForwarding,
    /// Egress VLAN configuration for external forwarding.
    pub(crate) external_forwarding: ExternalForwarding,
    /// Optional source list.
    ///
    /// A source list can be absent from ASM group requests. If omitted,
    /// empty, or containing an `any` entry, then the group permits every
    /// source (i.e., a wildcard).
    ///
    /// SSM groups require at least one exact source in the list and
    /// reject `any` entries. Sources must match the group's address family.
    pub(crate) sources: Option<Vec<SourceEntry>>,
}

impl TryFrom<MulticastGroupCreateExternalEntryWire>
    for MulticastGroupCreateExternalEntry
{
    type Error = MulticastGroupCreateExternalError;

    fn try_from(
        entry: MulticastGroupCreateExternalEntryWire,
    ) -> Result<Self, Self::Error> {
        let classified =
            RequestSources::new(entry.group_ip, entry.sources.as_deref())?;

        Ok(match classified {
            RequestSources::Asm(sources) => {
                Self::Asm(AsmMulticastGroupCreate {
                    group_ip: entry.group_ip,
                    tag: entry.tag,
                    internal_forwarding: entry.internal_forwarding,
                    external_forwarding: entry.external_forwarding,
                    sources,
                })
            }
            RequestSources::Ssm { group_ip, sources } => {
                Self::Ssm(SsmMulticastGroupCreate {
                    group_ip,
                    tag: entry.tag,
                    internal_forwarding: entry.internal_forwarding,
                    external_forwarding: entry.external_forwarding,
                    sources,
                })
            }
        })
    }
}

impl From<MulticastGroupCreateExternalEntry>
    for MulticastGroupCreateExternalEntryWire
{
    fn from(entry: MulticastGroupCreateExternalEntry) -> Self {
        match entry {
            MulticastGroupCreateExternalEntry::Asm(group) => Self {
                group_ip: group.group_ip,
                tag: group.tag,
                internal_forwarding: group.internal_forwarding,
                external_forwarding: group.external_forwarding,
                sources: group.sources.to_entries(),
            },
            MulticastGroupCreateExternalEntry::Ssm(group) => Self {
                group_ip: group.group_ip.into(),
                tag: group.tag,
                internal_forwarding: group.internal_forwarding,
                external_forwarding: group.external_forwarding,
                sources: Some(
                    group
                        .sources
                        .into_vec()
                        .into_iter()
                        .map(SourceEntry::Exact)
                        .collect(),
                ),
            },
        }
    }
}

impl JsonSchema for MulticastGroupCreateExternalEntry {
    fn schema_name() -> String {
        MulticastGroupCreateExternalEntryWire::schema_name()
    }

    fn json_schema(
        generator: &mut schemars::r#gen::SchemaGenerator,
    ) -> schemars::schema::Schema {
        MulticastGroupCreateExternalEntryWire::json_schema(generator)
    }
}

impl TryFrom<v14::mcast::MulticastGroupCreateExternalEntry>
    for MulticastGroupCreateExternalEntry
{
    type Error = MulticastGroupCreateExternalError;

    fn try_from(
        entry: v14::mcast::MulticastGroupCreateExternalEntry,
    ) -> Result<Self, Self::Error> {
        ensure_ssm_range_matches(entry.group_ip)?;
        let group_ip = ExternalMulticastIp::new(entry.group_ip)?;
        // As of v14 (`OPENAPI_LINT`), dpd accepted sources that v15
        // (`MCAST_EXTERNAL_SCOPE`) rejects, e.g., `0.0.0.0/8` and
        // `240.0.0.0/4`. v14 and earlier never reached legit racks, which
        // means there was no existing caller for these checks to break.
        let sources = entry
            .sources
            .map(|sources| {
                sources.into_iter().map(SourceEntry::try_from).collect()
            })
            .transpose()?;

        Self::try_from(MulticastGroupCreateExternalEntryWire {
            group_ip,
            tag: entry.tag,
            internal_forwarding: entry.internal_forwarding.try_into()?,
            external_forwarding: entry.external_forwarding,
            sources,
        })
    }
}

/// Updated forwarding and source-filter settings for an external group.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct MulticastGroupUpdateExternalEntry {
    /// NAT target selecting the underlay group that replicates this group's
    /// traffic.
    pub internal_forwarding: ExternalInternalForwarding,
    /// Egress VLAN configuration for external forwarding.
    pub external_forwarding: ExternalForwarding,
    /// Replacement source list (validated against the same ruleset as
    /// creation).
    ///
    /// Omit or set to null to preserve the current source filter. An empty
    /// list permits any source for an ASM group and is rejected for an SSM
    /// group.
    pub sources: Option<Vec<SourceEntry>>,
}

impl TryFrom<v14::mcast::MulticastGroupUpdateExternalEntry>
    for MulticastGroupUpdateExternalEntry
{
    type Error = MulticastGroupCreateExternalError;

    fn try_from(
        entry: v14::mcast::MulticastGroupUpdateExternalEntry,
    ) -> Result<Self, Self::Error> {
        let sources = entry
            .sources
            .map(|sources| {
                sources.into_iter().map(SourceEntry::try_from).collect()
            })
            .transpose()?;

        Ok(Self {
            internal_forwarding: entry.internal_forwarding.try_into()?,
            external_forwarding: entry.external_forwarding,
            sources,
        })
    }
}

/// Used to identify an external multicast group by IP address.
#[derive(Deserialize, Serialize, JsonSchema)]
pub struct MulticastExternalGroupIpParam {
    /// External multicast group IP address.
    pub group_ip: ExternalMulticastIp,
}

impl TryFrom<v1::mcast::MulticastGroupIpParam>
    for MulticastExternalGroupIpParam
{
    type Error = ExternalMulticastIpError;

    fn try_from(
        param: v1::mcast::MulticastGroupIpParam,
    ) -> Result<Self, Self::Error> {
        Ok(Self { group_ip: ExternalMulticastIp::new(param.group_ip)? })
    }
}

/// Response structure for external multicast group operations.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct MulticastGroupExternalResponse {
    /// The validated multicast address of the group.
    pub group_ip: ExternalMulticastIp,
    /// ASIC replication group ID of the external/underlay pair, attributed
    /// to both groups.
    pub external_group_id: MulticastGroupId,
    /// Tag for validating update/delete requests. Always present and generated
    /// as `{uuid}:{group_ip}` if not provided at creation time.
    pub tag: String,
    /// NAT target for forwarding onto the underlay.
    pub internal_forwarding: ExternalInternalForwarding,
    /// Egress VLAN configuration for external forwarding.
    pub external_forwarding: ExternalForwarding,
    /// Source filter, or null when any source is permitted.
    pub sources: Option<Vec<IpSrc>>,
}

impl From<MulticastGroupExternalResponse>
    for v14::mcast::MulticastGroupExternalResponse
{
    fn from(resp: MulticastGroupExternalResponse) -> Self {
        Self {
            group_ip: resp.group_ip.into(),
            external_group_id: resp.external_group_id,
            tag: resp.tag,
            internal_forwarding: resp.internal_forwarding.into(),
            external_forwarding: resp.external_forwarding,
            sources: resp.sources,
        }
    }
}

/// Unified response type for operations that return mixed group types.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MulticastGroupResponse {
    /// An internal group on the underlay and its members, if it has any.
    Underlay(MulticastGroupUnderlayResponse),
    /// An external overlay group containing a NAT target and VLAN
    /// configuration, having no direct members.
    External(MulticastGroupExternalResponse),
}

impl From<MulticastGroupResponse> for v14::mcast::MulticastGroupResponse {
    fn from(resp: MulticastGroupResponse) -> Self {
        match resp {
            MulticastGroupResponse::Underlay(u) => Self::Underlay(u),
            MulticastGroupResponse::External(e) => Self::External(e.into()),
        }
    }
}

/// Tag for identifying and authorizing multicast group operations.
///
/// Tag format: 1 to 80 ASCII bytes containing alphanumeric characters,
/// hyphens, underscores, colons, or periods. Default format is
/// `{uuid}:{group_ip}`.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct MulticastTag(
    #[schemars(
        length(min = 1, max = 80),
        regex(pattern = r"^[a-zA-Z0-9_.:-]+$")
    )]
    pub(crate) String,
);

/// Path parameter for multicast tag-based operations.
#[derive(Deserialize, Serialize, JsonSchema)]
pub struct MulticastTagPath {
    // Older versions convert unchecked tags into this type, which makes the
    // field a `String`. Version 15 requests validate it on deserialization.
    #[serde(deserialize_with = "deserialize_multicast_tag")]
    #[schemars(with = "MulticastTag")]
    pub tag: String,
}

impl From<v8::mcast::MulticastTagPath> for MulticastTagPath {
    fn from(path: v8::mcast::MulticastTagPath) -> Self {
        Self { tag: path.tag.0 }
    }
}

/// Tag for multicast group validation.
///
/// All groups have tags (auto-generated at creation if not provided).
/// The provided tag must match the group's existing tag.
#[derive(Deserialize, Serialize, JsonSchema)]
pub struct MulticastGroupTagQuery {
    /// Tag that must match the group's existing tag.
    //
    // Older versions convert unchecked tags into this type, which makes the
    // field a `String`. Version 15 requests validate it on deserialization.
    #[serde(deserialize_with = "deserialize_multicast_tag")]
    #[schemars(with = "MulticastTag")]
    pub tag: String,
}

impl From<v8::mcast::MulticastGroupTagQuery> for MulticastGroupTagQuery {
    fn from(query: v8::mcast::MulticastGroupTagQuery) -> Self {
        Self { tag: query.tag.0 }
    }
}

fn deserialize_multicast_tag<'de, D>(
    deserializer: D,
) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    MulticastTag::deserialize(deserializer).map(Into::into)
}
