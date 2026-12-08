// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Unversioned constants and conversions for the multicast types re-exported
//! by [`crate::latest::mcast`].
//!
//! [`IPV4_SSM_SUBNET`], [`IPV6_SSM_SUBNETS`], and
//! [`IPV6_ADMIN_SCOPED_MULTICAST_PREFIX`] are unversioned because [RFC 4607]
//! and [RFC 4291] establish them for every API version.
//!
//! [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
//! [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use oxnet::{Ipv4Net, Ipv6Net};

use crate::latest::mcast::{
    AsmMulticastGroupCreate, EmbeddedIpv4, Error, ExactSource,
    ExternalForwarding, ExternalInternalForwarding, ExternalNatTarget,
    InvalidMulticastSource, IpSrc, MulticastGroupCreateExternalEntry,
    MulticastGroupCreateExternalError, MulticastGroupResponse,
    MulticastSourceError, MulticastSourceParseError, MulticastTag,
    NonEmptyExactSources, SourceEntry, SourceFilter, SsmMulticastGroupCreate,
    SsmMulticastIp, UnderlayMulticastIpv6, UnicastAddrV4, UnicastAddrV6,
};
use crate::v8;
use crate::v15::mcast::{
    ExternalMulticastIp, ExternalMulticastIpError, ExternalMulticastIpFamily,
    ExternalMulticastIpv4, ExternalMulticastIpv6, InvalidEmbeddedRp,
};

/// IPv4 Source-Specific Multicast (SSM) subnet (`232.0.0.0/8`) per
/// [RFC 4607] §1.
///
/// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
// TODO: move to oxnet with `IPV6_SSM_SUBNETS`, next to its multicast scope
// predicates, along with an RFC 4607 `is_ssm` predicate.
pub const IPV4_SSM_SUBNET: Ipv4Net =
    Ipv4Net::new_unchecked(Ipv4Addr::new(232, 0, 0, 0), 8);

const fn ipv6_ssm_subnet(scope: u16) -> Ipv6Net {
    Ipv6Net::new_unchecked(
        Ipv6Addr::new(0xff30 | scope, 0, 0, 0, 0, 0, 0, 0),
        32,
    )
}

/// IPv6 Source-Specific Multicast (SSM) subnets, one per scope field value.
///
/// [RFC 4607] §1 specifies "ff3x::/32 for each scope x", meaning one /32
/// block per scope (ff30::/32, ff31::/32, ..., ff3f::/32).
///
/// These blocks cannot be represented by a single CIDR: the scope nibble
/// precedes the 16 zero bits that complete each /32. In particular, ff3e:1::
/// is outside ff3e::/32, even though it is inside the broader ff30::/12
/// prefix.
///
/// These are the allocation blocks only. An address can be classified
/// via the [`is_ssm_address`] predicate, which also accepts the `ffbx`
/// (X flag set) form, a nonzero `ff2` nibble ([RFC 7371] §4.1.1), and a
/// nonzero `rsvd` nibble (the rendezvous point interface ID, or RIID, in
/// [RFC 3956] §3).
///
/// [RFC 3956]: https://www.rfc-editor.org/rfc/rfc3956.html
/// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
/// [RFC 7371]: https://www.rfc-editor.org/rfc/rfc7371.html
pub const IPV6_SSM_SUBNETS: [Ipv6Net; 16] = [
    ipv6_ssm_subnet(0x0),
    ipv6_ssm_subnet(0x1),
    ipv6_ssm_subnet(0x2),
    ipv6_ssm_subnet(0x3),
    ipv6_ssm_subnet(0x4),
    ipv6_ssm_subnet(0x5),
    ipv6_ssm_subnet(0x6),
    ipv6_ssm_subnet(0x7),
    ipv6_ssm_subnet(0x8),
    ipv6_ssm_subnet(0x9),
    ipv6_ssm_subnet(0xa),
    ipv6_ssm_subnet(0xb),
    ipv6_ssm_subnet(0xc),
    ipv6_ssm_subnet(0xd),
    ipv6_ssm_subnet(0xe),
    ipv6_ssm_subnet(0xf),
];

/// Admin-local IPv6 multicast prefix (ff04::/16) as a `u16`, used for address
/// construction of underlay multicast addresses.
///
/// See [RFC 4291] §2.7 and [RFC 7346] for the multicast address format and
/// associated scope definitions.
///
/// [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
/// [RFC 7346]: https://www.rfc-editor.org/rfc/rfc7346.html
pub const IPV6_ADMIN_SCOPED_MULTICAST_PREFIX: u16 = 0xff04;

/// Underlay multicast subnet (`ff04::/64`).
///
/// See [`UnderlayMulticastIpv6`] for its role.
pub const UNDERLAY_MULTICAST_SUBNET: Ipv6Net = Ipv6Net::new_unchecked(
    Ipv6Addr::new(IPV6_ADMIN_SCOPED_MULTICAST_PREFIX, 0, 0, 0, 0, 0, 0, 0),
    64,
);

/// Maximum length for multicast tags.
pub const MAX_TAG_LENGTH: usize = 80;

/// Error parsing a multicast tag from a string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MulticastTagParseError {
    #[error("tag cannot be empty")]
    Empty,
    #[error("tag cannot exceed {MAX_TAG_LENGTH} bytes")]
    TooLong,
    #[error(
        "tag must contain only ASCII alphanumeric characters, hyphens, \
         underscores, colons, or periods"
    )]
    InvalidCharacter,
}

const IPV4_RESERVED_BASE: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 0);
const IPV4_SSM_RESERVED_NULL: Ipv4Addr = Ipv4Addr::new(232, 0, 0, 0);
const IPV6_SSM_NULL_GROUP_ID: u32 = 0x4000_0000;
const IPV6_SCOPE_MASK: u16 = 0x000f;
const IPV6_SCOPE_RESERVED_ZERO: u16 = 0x0;
const IPV6_SCOPE_INTERFACE_LOCAL: u16 = 0x1;
const IPV6_SCOPE_LINK_LOCAL: u16 = 0x2;

// Flags field: the nibble above scope (RFC 4291 §2.7).
const IPV6_FLAGS_SHIFT: u16 = 4;
const IPV6_FLAGS_MASK: u16 = 0xf;
const IPV6_FLAG_TRANSIENT: u16 = 0x1;
const IPV6_FLAG_PREFIX_BASED: u16 = 0x2;
const IPV6_FLAG_EMBEDDED_RP: u16 = 0x4;

// RIID and prefix length in the second segment (RFC 3956 §3, RFC 3306 §4).
const IPV6_RIID_SHIFT: u16 = 8;
const IPV6_RIID_MASK: u16 = 0xf;
const IPV6_PREFIX_BASED_PLEN_MASK: u16 = 0xff;
const IPV6_PREFIX_BASED_MAX_PLEN: u16 = 64;

// SSM flag pattern: R=0, P=T=1 (RFC 7371 §4.1.2).
const IPV6_SSM_PREFIX: u16 = 0xff30;
const IPV6_SSM_PREFIX_MASK: u16 = 0xff70;

fn embedded_rendezvous_point_address(
    segs: [u16; 8],
    plen: u16,
    riid: u16,
) -> Ipv6Addr {
    let mut rp = [0u16; 8];
    for (index, segment) in segs[2..6].iter().enumerate() {
        let offset = (index as u16) * 16;
        rp[index] = if offset >= plen {
            0
        } else if offset + 16 > plen {
            segment & (!0u16 << (16 - (plen - offset)))
        } else {
            *segment
        };
    }
    rp[7] = riid;
    Ipv6Addr::from(rp)
}

fn is_usable_rendezvous_point_address(rp: Ipv6Addr) -> bool {
    let first = rp.segments()[0];
    first != 0 && first & 0xffc0 != 0xfe80 && first >> 8 != 0xff
}

/// Check the embedded rendezvous point (RP) fields of an address with the R,
/// P, and T flags set.
///
/// The prefix length must range from 1 through 64 ([RFC 3956] §4), the RP
/// interface ID must be nonzero ([RFC 3956] §6.3), and the derived RP address
/// must lie outside `::/16`, `fe80::/10`, and `ff00::/8` ([RFC 3956] §4).
///
/// # Errors
///
/// Returns the [`InvalidEmbeddedRp`] for the first rule the address fails
/// at.
///
/// [RFC 3956]: https://www.rfc-editor.org/rfc/rfc3956.html
fn validate_embedded_rendezvous_point(
    segs: [u16; 8],
    plen: u16,
) -> Result<(), InvalidEmbeddedRp> {
    if plen == 0 || plen > IPV6_PREFIX_BASED_MAX_PLEN {
        return Err(InvalidEmbeddedRp::PrefixLengthOutOfRange(plen as u8));
    }
    let riid = (segs[1] >> IPV6_RIID_SHIFT) & IPV6_RIID_MASK;
    if riid == 0 {
        return Err(InvalidEmbeddedRp::ZeroInterfaceId);
    }
    let rp = embedded_rendezvous_point_address(segs, plen, riid);
    is_usable_rendezvous_point_address(rp)
        .then_some(())
        .ok_or(InvalidEmbeddedRp::UnusableAddress(rp))
}

const fn ipv6_segments_are_ssm(segs: [u16; 8]) -> bool {
    segs[0] & IPV6_SSM_PREFIX_MASK == IPV6_SSM_PREFIX
        && segs[1] & IPV6_PREFIX_BASED_PLEN_MASK == 0
}

/// Reject an address that cannot identify an external multicast group.
///
/// This enforces the RFC constraints on the address, plus one Oxide allocation
/// rule: the underlay subnet `ff04::/64` belongs to the internal multicast API.
///
/// Delegates to [`validate_external_multicast_ipv4`] or
/// [`validate_external_multicast_ipv6`], which list each rule.
pub fn validate_external_multicast_ip(
    addr: IpAddr,
) -> Result<(), ExternalMulticastIpError> {
    match addr {
        IpAddr::V4(ipv4) => validate_external_multicast_ipv4(ipv4),
        IpAddr::V6(ipv6) => validate_external_multicast_ipv6(ipv6),
    }
}

/// Reject an IPv4 address that cannot identify an external multicast group.
///
/// # Errors
///
/// Returns [`ExternalMulticastIpError::NotMulticast`] outside `224.0.0.0/4`,
/// [`ExternalMulticastIpError::ReservedBaseAddress`] for `224.0.0.0`,
/// [`ExternalMulticastIpError::LocalIpv4Scope`] for the rest of
/// `224.0.0.0/24`, or [`ExternalMulticastIpError::ReservedSsmNull`] for
/// `232.0.0.0`.
pub fn validate_external_multicast_ipv4(
    ipv4: Ipv4Addr,
) -> Result<(), ExternalMulticastIpError> {
    let addr = IpAddr::V4(ipv4);
    if !ipv4.is_multicast() {
        return Err(ExternalMulticastIpError::NotMulticast(addr));
    }
    if ipv4 == IPV4_RESERVED_BASE {
        return Err(ExternalMulticastIpError::ReservedBaseAddress(addr));
    }
    if matches!(ipv4.octets(), [224, 0, 0, _]) {
        return Err(ExternalMulticastIpError::LocalIpv4Scope(addr));
    }
    if ipv4 == IPV4_SSM_RESERVED_NULL {
        return Err(ExternalMulticastIpError::ReservedSsmNull(addr));
    }
    Ok(())
}

/// Reject an IPv6 address that cannot identify an external multicast group.
///
/// # Errors
///
/// Returns the [`ExternalMulticastIpError`] for the first failed check.
/// Checks whether the address is multicast, then its scope, the `ff04::/64`
/// underlay subnet, the reserved base address, the P, T, and R flag rules,
/// and the SSM null address.
pub fn validate_external_multicast_ipv6(
    ipv6: Ipv6Addr,
) -> Result<(), ExternalMulticastIpError> {
    let addr = IpAddr::V6(ipv6);
    if !ipv6.is_multicast() {
        return Err(ExternalMulticastIpError::NotMulticast(addr));
    }

    // We classify on just the scope nibble. A /16 prefix comparison
    // encodes flags=0 and would accept, e.g., ff11::1 despite its
    // interface-local scope.
    let segs = ipv6.segments();
    match segs[0] & IPV6_SCOPE_MASK {
        IPV6_SCOPE_RESERVED_ZERO => {
            return Err(ExternalMulticastIpError::ReservedIpv6Scope(addr));
        }
        IPV6_SCOPE_INTERFACE_LOCAL | IPV6_SCOPE_LINK_LOCAL => {
            return Err(ExternalMulticastIpError::LocalIpv6Scope(addr));
        }
        _ => {}
    }

    if UNDERLAY_MULTICAST_SUBNET.contains(ipv6) {
        return Err(ExternalMulticastIpError::ReservedUnderlaySubnet(addr));
    }

    // With P set, the low octet of the 2nd segment is the prefix length.
    //
    // See RFC 3306 §4 and RFC 7371 §4.1.1.
    let flags = (segs[0] >> IPV6_FLAGS_SHIFT) & IPV6_FLAGS_MASK;
    let plen = segs[1] & IPV6_PREFIX_BASED_PLEN_MASK;

    if flags == 0 && segs[1..].iter().all(|seg| *seg == 0) {
        return Err(ExternalMulticastIpError::ReservedBaseAddress(addr));
    }

    // R requires P and T (RFC 3956 §3, RFC 7371 §4.2.2), and P requires T
    // (RFC 7371 §4.1.1).
    let flag = |bit| flags & bit != 0;
    let malformed =
        |reason| ExternalMulticastIpError::MalformedEmbeddedRp { addr, reason };
    match (
        flag(IPV6_FLAG_EMBEDDED_RP),
        flag(IPV6_FLAG_PREFIX_BASED),
        flag(IPV6_FLAG_TRANSIENT),
    ) {
        (true, false, _) => {
            return Err(malformed(InvalidEmbeddedRp::RequiresPrefixBased));
        }
        (true, true, false) => {
            return Err(malformed(InvalidEmbeddedRp::RequiresTransient));
        }
        (true, true, true) => {
            validate_embedded_rendezvous_point(segs, plen)
                .map_err(malformed)?;
        }
        (false, true, false) => {
            return Err(ExternalMulticastIpError::MalformedPrefixBased {
                addr,
            });
        }
        (false, _, _) => {}
    }

    // RFC 3306 §6 places the zero network prefix requirement on the node
    // that forms an address, and RFC 4607 §1 has the system treat all of
    // the ff3x::/32 block as SSM. The prefix matters only for the reserved
    // null address ff3x::4000:0 (RFC 4607 §4.3), the one SSM destination
    // rejected here. Group IDs below 0x4000_0000 are assigned with P=T=0
    // (RFC 3307 §4.1), making them invalid SSM addresses that a router may
    // drop (RFC 4607 §1).
    //
    // The range 0x4000_0001 through 0x7fff_ffff is reserved for IANA
    // allocation (RFC 3307 §4.2). The dynamic range starts at 0x8000_0000
    // (RFC 3307 §4.3). RFC 10028 §3 partitions the dynamic range and
    // assigns 0xf000_0000 through 0xfcff_ffff to host SSM allocation.
    if ipv6_segments_are_ssm(segs) {
        let within_prefix =
            segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
        let group_id = (u32::from(segs[6]) << 16) | u32::from(segs[7]);
        if within_prefix && group_id == IPV6_SSM_NULL_GROUP_ID {
            return Err(ExternalMulticastIpError::ReservedSsmNull(addr));
        }
    }

    Ok(())
}

/// Check whether an address is a source-specific multicast (SSM) address.
///
/// - IPv4 SSM uses `232.0.0.0/8` ([RFC 4607] §1).
/// - IPv6 SSM covers `ff3x::/32` and `ffbx::/32` (the latter with the X flag
///   set, [RFC 7371] §4.1.2), plus any address that differs from them only in
///   the ignored nibbles below, e.g., `ff3e:f000::4000:1`.
/// - Both IPv6 ranges require R=0, P=T=1 ([RFC 7371] §4.1.2) and a zero
///   prefix length ([RFC 3306] §6). The `ff2` nibble ([RFC 7371] §4.1.1)
///   and the `rsvd` nibble (RIID in [RFC 3956] §3) are ignored on receipt.
///
/// [RFC 3306]: https://www.rfc-editor.org/rfc/rfc3306.html
/// [RFC 3956]: https://www.rfc-editor.org/rfc/rfc3956.html
/// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
/// [RFC 7371]: https://www.rfc-editor.org/rfc/rfc7371.html
pub fn is_ssm_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ipv4) => IPV4_SSM_SUBNET.contains(ipv4),
        IpAddr::V6(ipv6) => ipv6_segments_are_ssm(ipv6.segments()),
    }
}

const IPV4_SOURCE_RESERVED_FIRST_OCTET: u8 = 240;

pub(crate) fn validate_unicast_source_ipv4(
    addr: Ipv4Addr,
) -> Result<(), MulticastSourceError> {
    if addr.is_multicast() {
        return Err(MulticastSourceError::NotUnicast(IpAddr::V4(addr)));
    }
    let reason = match addr.octets() {
        [0, 0, 0, 0] => InvalidMulticastSource::Unspecified,
        [127, ..] => InvalidMulticastSource::Loopback,
        [255, 255, 255, 255] => InvalidMulticastSource::Broadcast,
        [169, 254, ..] => InvalidMulticastSource::LinkLocal,
        [0, ..] => InvalidMulticastSource::ThisNetwork,
        [IPV4_SOURCE_RESERVED_FIRST_OCTET..=u8::MAX, ..] => {
            InvalidMulticastSource::Reserved
        }
        _ => return Ok(()),
    };
    Err(MulticastSourceError::InvalidIpv4 { addr, reason })
}

pub(crate) fn validate_unicast_source_ipv6(
    addr: Ipv6Addr,
) -> Result<(), MulticastSourceError> {
    if addr.is_multicast() {
        return Err(MulticastSourceError::NotUnicast(IpAddr::V6(addr)));
    }
    let embedded =
        |form| Err(MulticastSourceError::Ipv4Embedded { addr, form });
    let reason = match addr.segments() {
        [0, 0, 0, 0, 0, 0, 0, 0] => InvalidMulticastSource::Unspecified,
        [0, 0, 0, 0, 0, 0, 0, 1] => InvalidMulticastSource::Loopback,
        [0xfe80..=0xfebf, ..] => InvalidMulticastSource::LinkLocal,
        [0, 0, 0, 0, 0, 0xffff, ..] => {
            return embedded(EmbeddedIpv4::Mapped);
        }
        [0, 0, 0, 0, 0, 0, ..] => {
            return embedded(EmbeddedIpv4::Compatible);
        }
        _ => return Ok(()),
    };
    Err(MulticastSourceError::InvalidIpv6 { addr, reason })
}

/// A request's sources whether in ASM or SSM structure, driven by its
/// group address.
pub(crate) enum RequestSources {
    /// Source filter for an any-source multicast (ASM) group.
    ///
    /// An ASM group's destination address is outside the SSM ranges.
    /// Callers can use the `(*,G)` wildcard or supply exact sources to
    /// restrict which senders' traffic is forwarded for that group.
    Asm(SourceFilter),
    /// Source-specific group with the narrowed address and the sources
    /// required by [RFC 4607].
    ///
    /// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
    Ssm { group_ip: SsmMulticastIp, sources: NonEmptyExactSources },
}

impl RequestSources {
    /// Disambiguate a create request into its any-source (ASM) or
    /// source-specific (SSM) structure, validating each source against the
    /// group address.
    ///
    /// This rejects any source whose address family differs from the group's.
    /// An SSM group rejects an `Any` entry and requires at least one exact
    /// source, since routers must ignore a request for an SSM destination
    /// with no source ([RFC 4607] §2); an ASM group accepts either form.
    ///
    /// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
    pub(crate) fn new(
        group_ip: ExternalMulticastIp,
        sources: Option<&[SourceEntry]>,
    ) -> Result<Self, MulticastGroupCreateExternalError> {
        let group: IpAddr = group_ip.into();
        let sources = sources.unwrap_or_default().iter().copied().map(Ok);
        let (has_any, exact) = validate_source_entries(group, sources)?;

        match (SsmMulticastIp::new(group_ip), has_any) {
            (None, true) => Ok(Self::Asm(SourceFilter::Any)),
            (None, false) => Ok(Self::Asm(SourceFilter::from_exact(exact))),
            (Some(group_ip), _) => {
                let sources = require_exact_sources(group, has_any, exact)?;
                Ok(Self::Ssm { group_ip, sources })
            }
        }
    }
}

fn validate_source_entries(
    group: IpAddr,
    sources: impl IntoIterator<
        Item = Result<SourceEntry, MulticastGroupCreateExternalError>,
    >,
) -> Result<(bool, Vec<ExactSource>), MulticastGroupCreateExternalError> {
    let mut has_any = false;
    let mut exact = Vec::new();
    for source in sources {
        match source? {
            SourceEntry::Any => has_any = true,
            SourceEntry::Exact(source) => {
                if source.ip().is_ipv4() != group.is_ipv4() {
                    return Err(
                        MulticastGroupCreateExternalError::SourceFamilyMismatch {
                            source_ip: source.ip(),
                            group,
                        },
                    );
                }
                exact.push(source);
            }
        }
    }
    Ok((has_any, exact))
}

fn require_exact_sources(
    group: IpAddr,
    has_any: bool,
    exact: Vec<ExactSource>,
) -> Result<NonEmptyExactSources, MulticastGroupCreateExternalError> {
    if has_any {
        return Err(MulticastGroupCreateExternalError::SsmRejectsAnySource(
            group,
        ));
    }
    NonEmptyExactSources::new(exact)
        .ok_or(MulticastGroupCreateExternalError::SsmRequiresSources(group))
}

impl From<&MulticastGroupCreateExternalEntry> for SourceFilter {
    /// Build the stored filter from a validated create request.
    fn from(entry: &MulticastGroupCreateExternalEntry) -> Self {
        match entry {
            MulticastGroupCreateExternalEntry::Asm(group) => {
                group.sources.clone()
            }
            MulticastGroupCreateExternalEntry::Ssm(group) => {
                Self::Exact(group.sources.clone())
            }
        }
    }
}

impl SourceFilter {
    /// Borrow the exact sources or `None` if the filter is unrestricted.
    pub fn exact_sources(&self) -> Option<&[ExactSource]> {
        match self {
            Self::Any => None,
            Self::Exact(sources) => Some(sources.as_slice()),
        }
    }

    /// Validate and canonicalize source entries against the given
    /// `group_ip`.
    ///
    /// Each entry has previously been validated on its own address.
    /// This checks only the address-family (mis-)match and the ASM/SSM
    /// disambiguation.
    ///
    /// # Errors
    ///
    /// Returns an [`MulticastGroupCreateExternalError`] if a source and the
    /// group IP use different address families, or if an SSM group requests
    /// an `Any`, or if it does not supply an exact source at all.
    pub fn from_entries(
        group_ip: ExternalMulticastIp,
        sources: Option<&[SourceEntry]>,
    ) -> Result<Self, MulticastGroupCreateExternalError> {
        Ok(match RequestSources::new(group_ip, sources)? {
            RequestSources::Asm(sources) => sources,
            RequestSources::Ssm { sources, .. } => Self::Exact(sources),
        })
    }

    /// Build a filter from the exact source list, collapsing an empty list
    /// into `Any`.
    pub fn from_exact(sources: impl IntoIterator<Item = ExactSource>) -> Self {
        match NonEmptyExactSources::new(sources.into_iter().collect()) {
            Some(sources) => Self::Exact(sources),
            None => Self::Any,
        }
    }

    /// Iterate over source entries.
    pub fn iter(&self) -> impl Iterator<Item = IpSrc> + '_ {
        let (any, exact) = match self {
            Self::Any => (Some(IpSrc::Any), [].as_slice()),
            Self::Exact(sources) => (None, sources.as_slice()),
        };
        any.into_iter().chain(exact.iter().copied().map(IpSrc::from))
    }

    /// Project the filter back into its serialized form.
    ///
    /// [`SourceFilter::Any`] emits an absent list, not an explicit
    /// `[Any]` one.
    ///
    /// A request that mixes `Any` with exact sources does not round-trip.
    pub fn to_ip_sources(&self) -> Option<Vec<IpSrc>> {
        match self {
            Self::Any => None,
            Self::Exact(sources) => Some(
                sources.as_slice().iter().copied().map(IpSrc::from).collect(),
            ),
        }
    }

    /// Project the source filter into the request's entry shape.
    ///
    /// [`SourceFilter::Any`] emits an absent list and not an explicit
    /// [`SourceEntry::Any`] one, as with
    /// [`SourceFilter::to_ip_sources`].
    pub fn to_entries(&self) -> Option<Vec<SourceEntry>> {
        match self {
            Self::Any => None,
            Self::Exact(sources) => Some(
                sources
                    .as_slice()
                    .iter()
                    .copied()
                    .map(SourceEntry::Exact)
                    .collect(),
            ),
        }
    }
}

impl AsmMulticastGroupCreate {
    /// Return the multicast group address.
    pub fn group_ip(&self) -> ExternalMulticastIp {
        self.group_ip
    }

    /// Return the requested tag, if present.
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Return the internal forwarding configuration.
    pub fn internal_forwarding(&self) -> &ExternalInternalForwarding {
        &self.internal_forwarding
    }

    /// Return the external forwarding configuration.
    pub fn external_forwarding(&self) -> &ExternalForwarding {
        &self.external_forwarding
    }

    /// Return the source filter in its serialized form.
    pub fn sources(&self) -> Option<impl Iterator<Item = IpSrc> + '_> {
        self.sources
            .exact_sources()
            .map(|sources| sources.iter().copied().map(IpSrc::from))
    }

    /// Return whether the group accepts every source address.
    pub fn allows_any_source(&self) -> bool {
        matches!(self.sources, SourceFilter::Any)
    }
}

impl SsmMulticastGroupCreate {
    /// Return the SSM group address.
    pub fn group_ip(&self) -> SsmMulticastIp {
        self.group_ip
    }

    /// Return the requested tag, if present.
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Return the internal forwarding configuration.
    pub fn internal_forwarding(&self) -> &ExternalInternalForwarding {
        &self.internal_forwarding
    }

    /// Return the external forwarding configuration.
    pub fn external_forwarding(&self) -> &ExternalForwarding {
        &self.external_forwarding
    }

    /// Return the exact source addresses.
    pub fn sources(&self) -> &[ExactSource] {
        self.sources.as_slice()
    }
}

impl MulticastGroupCreateExternalEntry {
    /// Return the multicast group address.
    pub fn group_ip(&self) -> ExternalMulticastIp {
        match self {
            Self::Asm(group) => group.group_ip,
            Self::Ssm(group) => group.group_ip.into(),
        }
    }

    /// Return the requested tag, if present.
    pub fn tag(&self) -> Option<&str> {
        match self {
            Self::Asm(group) => group.tag(),
            Self::Ssm(group) => group.tag(),
        }
    }

    /// Return the internal forwarding configuration.
    pub fn internal_forwarding(&self) -> &ExternalInternalForwarding {
        match self {
            Self::Asm(group) => group.internal_forwarding(),
            Self::Ssm(group) => group.internal_forwarding(),
        }
    }

    /// Return the external forwarding configuration.
    pub fn external_forwarding(&self) -> &ExternalForwarding {
        match self {
            Self::Asm(group) => group.external_forwarding(),
            Self::Ssm(group) => group.external_forwarding(),
        }
    }

    /// Return the source filter in its serialized form.
    pub fn sources(&self) -> Option<impl Iterator<Item = IpSrc> + '_> {
        let sources = match self {
            Self::Asm(group) => group.sources.exact_sources()?,
            Self::Ssm(group) => group.sources(),
        };
        Some(sources.iter().copied().map(IpSrc::from))
    }
}

impl MulticastGroupResponse {
    /// Return the multicast group IP address.
    pub fn ip(&self) -> IpAddr {
        match self {
            Self::Underlay(resp) => resp.group_ip.into(),
            Self::External(resp) => resp.group_ip.into(),
        }
    }

    /// Return the tag.
    pub fn tag(&self) -> &str {
        match self {
            Self::Underlay(resp) => &resp.tag,
            Self::External(resp) => &resp.tag,
        }
    }
}

impl fmt::Display for IpSrc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpSrc::Exact(ip) => write!(f, "{ip}"),
            IpSrc::Any => write!(f, "any"),
        }
    }
}

impl UnderlayMulticastIpv6 {
    /// Create a new `UnderlayMulticastIpv6` if the address is within the
    /// underlay multicast subnet (`ff04::/64`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidUnderlayMulticastIp`] if `addr` is outside
    /// [`UNDERLAY_MULTICAST_SUBNET`].
    // TODO: make this a `const fn` once oxidecomputer/oxnet#109 makes
    // `Ipv6Net::contains` const.
    pub fn new(addr: Ipv6Addr) -> Result<Self, Error> {
        if !UNDERLAY_MULTICAST_SUBNET.contains(addr) {
            return Err(Error::InvalidUnderlayMulticastIp(addr));
        }
        Ok(Self(addr))
    }

    /// Return the inner IPv6 address.
    #[inline]
    pub const fn ip(&self) -> Ipv6Addr {
        self.0
    }
}

impl From<UnderlayMulticastIpv6> for IpAddr {
    fn from(addr: UnderlayMulticastIpv6) -> Self {
        IpAddr::V6(addr.0)
    }
}

impl fmt::Display for UnderlayMulticastIpv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for UnderlayMulticastIpv6 {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let addr: Ipv6Addr = s
            .parse()
            .map_err(|e| Error::InvalidIpv6Address(s.to_string(), e))?;
        Self::new(addr)
    }
}

impl FromStr for MulticastTag {
    type Err = MulticastTagParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(MulticastTagParseError::Empty);
        }
        if s.len() > MAX_TAG_LENGTH {
            return Err(MulticastTagParseError::TooLong);
        }
        if !s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')
        }) {
            return Err(MulticastTagParseError::InvalidCharacter);
        }
        Ok(MulticastTag(s.to_string()))
    }
}

impl AsRef<str> for MulticastTag {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<MulticastTag> for String {
    fn from(tag: MulticastTag) -> Self {
        tag.0
    }
}

impl TryFrom<String> for MulticastTag {
    type Error = MulticastTagParseError;

    fn try_from(tag: String) -> Result<Self, Self::Error> {
        tag.parse()
    }
}

impl From<String> for v8::mcast::MulticastTag {
    fn from(tag: String) -> Self {
        Self(tag)
    }
}

impl fmt::Display for MulticastTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<&str> for MulticastTag {
    type Error = MulticastTagParseError;

    fn try_from(tag: &str) -> Result<Self, Self::Error> {
        tag.parse()
    }
}

impl std::str::FromStr for ExternalMulticastIp {
    type Err = ExternalMulticastIpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let addr: IpAddr = s.parse().map_err(|e| {
            ExternalMulticastIpError::InvalidIpAddress(s.to_string(), e)
        })?;
        Self::new(addr)
    }
}

impl ExternalMulticastIp {
    /// Create a new `ExternalMulticastIp` if the address is valid for an
    /// external multicast group.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalMulticastIpError`] if `addr` cannot identify an
    /// external multicast group.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::IpAddr;
    /// use dpd_types_versions::latest::mcast::ExternalMulticastIp;
    ///
    /// let global: IpAddr = "ff0e::1".parse().unwrap();
    /// assert!(ExternalMulticastIp::new(global).is_ok());
    ///
    /// let underlay: IpAddr = "ff04::1".parse().unwrap();
    /// assert!(ExternalMulticastIp::new(underlay).is_err());
    /// ```
    pub fn new(addr: IpAddr) -> Result<Self, ExternalMulticastIpError> {
        match addr {
            IpAddr::V4(ipv4) => {
                ExternalMulticastIpv4::new(ipv4).map(Self::from)
            }
            IpAddr::V6(ipv6) => {
                ExternalMulticastIpv6::new(ipv6).map(Self::from)
            }
        }
    }

    /// Return the inner IP address.
    #[inline]
    pub const fn ip(&self) -> IpAddr {
        self.0
    }

    /// Widen a validated IPv4 group address.
    pub const fn v4(addr: ExternalMulticastIpv4) -> Self {
        Self(IpAddr::V4(addr.0))
    }

    /// Widen a validated IPv6 group address.
    pub const fn v6(addr: ExternalMulticastIpv6) -> Self {
        Self(IpAddr::V6(addr.0))
    }

    /// Return the address as its family's validated type.
    ///
    /// Both branch arms match on an address that's already passed
    /// [`Self::new`], avoiding re-validation.
    pub const fn family(&self) -> ExternalMulticastIpFamily {
        match self.0 {
            IpAddr::V4(addr) => {
                ExternalMulticastIpFamily::V4(ExternalMulticastIpv4(addr))
            }
            IpAddr::V6(addr) => {
                ExternalMulticastIpFamily::V6(ExternalMulticastIpv6(addr))
            }
        }
    }

    /// Check whether this address is a Source-Specific Multicast address.
    pub fn is_ssm(&self) -> bool {
        is_ssm_address(self.ip())
    }
}

impl fmt::Display for ExternalMulticastIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.ip().fmt(f)
    }
}

impl ExternalMulticastIpv4 {
    /// Create an `ExternalMulticastIpv4` if `addr` is valid for an external
    /// group.
    ///
    /// # Errors
    ///
    /// Returns the error from [`validate_external_multicast_ipv4`].
    pub fn new(addr: Ipv4Addr) -> Result<Self, ExternalMulticastIpError> {
        validate_external_multicast_ipv4(addr)?;
        Ok(Self(addr))
    }

    /// Return the inner IPv4 address.
    #[inline]
    pub const fn ip(&self) -> Ipv4Addr {
        self.0
    }

    /// Check whether this address is in `232.0.0.0/8` (SSM).
    pub fn is_ssm(&self) -> bool {
        is_ssm_address(IpAddr::V4(self.0))
    }
}

impl ExternalMulticastIpv6 {
    /// Create an `ExternalMulticastIpv6` if `addr` is valid for an external
    /// group.
    ///
    /// # Errors
    ///
    /// Returns the error from [`validate_external_multicast_ipv6`].
    pub fn new(addr: Ipv6Addr) -> Result<Self, ExternalMulticastIpError> {
        validate_external_multicast_ipv6(addr)?;
        Ok(Self(addr))
    }

    /// Return the inner IPv6 address.
    #[inline]
    pub const fn ip(&self) -> Ipv6Addr {
        self.0
    }

    /// Check whether this address is a Source-Specific Multicast address.
    pub fn is_ssm(&self) -> bool {
        is_ssm_address(IpAddr::V6(self.0))
    }
}

impl fmt::Display for ExternalMulticastIpv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for ExternalMulticastIpv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for InvalidMulticastSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unspecified => write!(f, "is the unspecified address"),
            Self::Loopback => write!(f, "is a loopback address"),
            Self::Broadcast => write!(f, "is the broadcast address"),
            Self::LinkLocal => write!(f, "is a link-local address"),
            Self::ThisNetwork => {
                write!(f, "is in 0.0.0.0/8 (this host on this network)")
            }
            Self::Reserved => {
                write!(f, "is in the reserved class E block (240.0.0.0/4)")
            }
        }
    }
}

impl std::error::Error for InvalidMulticastSource {}

impl fmt::Display for InvalidEmbeddedRp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequiresPrefixBased => write!(f, "the P flag is required"),
            Self::RequiresTransient => write!(f, "the T flag is required"),
            Self::PrefixLengthOutOfRange(plen) => write!(
                f,
                "the prefix length {plen} is outside the range 1 through 64"
            ),
            Self::ZeroInterfaceId => {
                write!(f, "the RP interface ID must be nonzero")
            }
            Self::UnusableAddress(rp) => write!(
                f,
                "the derived RP address {rp} is in ::/16, link-local, or \
                 multicast space"
            ),
        }
    }
}

impl std::error::Error for InvalidEmbeddedRp {}

impl fmt::Display for EmbeddedIpv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapped => {
                write!(f, "IPv4-mapped (::ffff:0:0/96, RFC 4291 §2.5.5.2)")
            }
            Self::Compatible => {
                write!(f, "IPv4-compatible (::/96, RFC 4291 §2.5.5.1)")
            }
        }
    }
}

impl UnicastAddrV4 {
    /// Create a validated IPv4 unicast address.
    ///
    /// # Errors
    ///
    /// - [`MulticastSourceError::NotUnicast`] for a multicast address.
    /// - [`MulticastSourceError::InvalidIpv4`] for the first
    ///   [`InvalidMulticastSource`] rule the address hits.
    pub fn new(addr: Ipv4Addr) -> Result<Self, MulticastSourceError> {
        validate_unicast_source_ipv4(addr)?;
        Ok(Self(addr))
    }

    /// Return the inner IPv4 address.
    #[inline]
    pub const fn ip(&self) -> Ipv4Addr {
        self.0
    }
}

impl UnicastAddrV6 {
    /// Create a validated IPv6 unicast address.
    ///
    /// # Errors
    ///
    /// - [`MulticastSourceError::NotUnicast`] for a multicast address.
    /// - [`MulticastSourceError::InvalidIpv6`] for the first
    ///   [`InvalidMulticastSource`] rule the address hits.
    /// - [`MulticastSourceError::Ipv4Embedded`] for an IPv4-mapped or
    ///   IPv4-compatible address.
    pub fn new(addr: Ipv6Addr) -> Result<Self, MulticastSourceError> {
        validate_unicast_source_ipv6(addr)?;
        Ok(Self(addr))
    }

    /// Return the inner IPv6 address.
    #[inline]
    pub const fn ip(&self) -> Ipv6Addr {
        self.0
    }
}

impl fmt::Display for UnicastAddrV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<UnicastAddrV4> for IpAddr {
    fn from(addr: UnicastAddrV4) -> Self {
        IpAddr::V4(addr.0)
    }
}

impl fmt::Display for UnicastAddrV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<UnicastAddrV6> for IpAddr {
    fn from(addr: UnicastAddrV6) -> Self {
        IpAddr::V6(addr.0)
    }
}

impl From<ExternalNatTarget> for UnderlayMulticastIpv6 {
    fn from(target: ExternalNatTarget) -> Self {
        target.internal_ip
    }
}

impl NonEmptyExactSources {
    /// Create a sorted, deduplicated list, while returning `None` for empty
    /// input(s).
    pub(crate) fn new(mut sources: Vec<ExactSource>) -> Option<Self> {
        sources.sort_unstable();
        sources.dedup();
        (!sources.is_empty()).then_some(Self(sources))
    }

    pub(crate) fn into_vec(self) -> Vec<ExactSource> {
        self.0
    }

    /// Return the sources as a slice representation.
    pub fn as_slice(&self) -> &[ExactSource] {
        &self.0
    }
}

impl SsmMulticastIp {
    /// Return the SSM form of an [`ExternalMulticastIp`] or `None` for ASM.
    pub fn new(addr: ExternalMulticastIp) -> Option<Self> {
        addr.is_ssm().then_some(Self(addr))
    }

    /// Return the underlying external multicast address.
    pub fn ip(&self) -> ExternalMulticastIp {
        self.0
    }
}

impl From<SsmMulticastIp> for ExternalMulticastIp {
    fn from(addr: SsmMulticastIp) -> Self {
        addr.0
    }
}

impl From<SsmMulticastIp> for IpAddr {
    fn from(addr: SsmMulticastIp) -> Self {
        addr.0.into()
    }
}

impl fmt::Display for SsmMulticastIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl ExactSource {
    /// Validate an exact multicast source address.
    ///
    /// # Errors
    ///
    /// - [`MulticastSourceError::NotUnicast`] for a multicast address.
    /// - [`MulticastSourceError::InvalidIpv4`] or
    ///   [`MulticastSourceError::InvalidIpv6`] for the first
    ///   [`InvalidMulticastSource`] rule the address hits.
    /// - [`MulticastSourceError::Ipv4Embedded`] for an IPv4-mapped or
    ///   IPv4-compatible IPv6 address.
    pub fn new(ip: IpAddr) -> Result<Self, MulticastSourceError> {
        let ip = match ip {
            IpAddr::V4(addr) => UnicastAddrV4::new(addr)?.into(),
            IpAddr::V6(addr) => UnicastAddrV6::new(addr)?.into(),
        };
        Ok(Self(ip))
    }

    /// Return the source address.
    pub fn ip(&self) -> IpAddr {
        self.0
    }
}

impl std::str::FromStr for ExactSource {
    type Err = MulticastSourceParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let addr: IpAddr = s.parse().map_err(|e| {
            MulticastSourceParseError::InvalidIp(s.to_string(), e)
        })?;
        Ok(Self::new(addr)?)
    }
}

impl From<ExactSource> for IpAddr {
    fn from(source: ExactSource) -> Self {
        source.0
    }
}

impl From<ExactSource> for IpSrc {
    fn from(source: ExactSource) -> Self {
        IpSrc::Exact(source.0)
    }
}

impl fmt::Display for ExactSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(any(test, feature = "testing"))]
mod arbitrary_impls {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::IPV6_ADMIN_SCOPED_MULTICAST_PREFIX;
    use crate::testing::{
        ipv4_asm_group_strategy, ipv4_ssm_group_strategy,
        ipv6_asm_group_strategy, ipv6_ssm_group_strategy,
    };
    use crate::v8::mcast::UnderlayMulticastIpv6;
    use crate::v15::mcast::{
        ExternalMulticastIpv4, ExternalMulticastIpv6, UnicastAddrV4,
        UnicastAddrV6,
    };

    impl Arbitrary for ExternalMulticastIpv4 {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
            prop_oneof![ipv4_asm_group_strategy(), ipv4_ssm_group_strategy()]
                .prop_map(|addr| {
                    ExternalMulticastIpv4::new(addr)
                        .expect("generated IPv4 group is valid")
                })
                .boxed()
        }
    }

    impl Arbitrary for ExternalMulticastIpv6 {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
            prop_oneof![ipv6_asm_group_strategy(), ipv6_ssm_group_strategy()]
                .prop_map(|addr| {
                    ExternalMulticastIpv6::new(addr)
                        .expect("generated IPv6 group is valid")
                })
                .boxed()
        }
    }

    /// Generate IPv4 unicast addresses that work as a multicast source.
    ///
    /// This avoids 0/8, 127/8, 169.254/16, and the multicast/reserved ranges
    /// (224/3 onward).
    impl Arbitrary for UnicastAddrV4 {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
            prop_oneof![
                0x0100_0000u32..=0x7eff_ffff,
                0x8000_0000u32..=0xa9fd_ffff,
                0xa9ff_0000u32..=0xdfff_ffff,
            ]
            .prop_map(|bits| {
                UnicastAddrV4::new(Ipv4Addr::from(bits))
                    .expect("generated IPv4 source is valid")
            })
            .boxed()
        }
    }

    /// Generate IPv6 unicast addresses that `UnicastAddrV6::new` accepts.
    impl Arbitrary for UnicastAddrV6 {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
            prop_oneof![
                (1u128 << 32)..(0xffffu128 << 32),
                (1u128 << 48)..(0xfe80u128 << 112),
                (0xfec0u128 << 112)..(0xff00u128 << 112),
            ]
            .prop_map(|bits| {
                UnicastAddrV6::new(Ipv6Addr::from(bits))
                    .expect("generated IPv6 source is valid")
            })
            .boxed()
        }
    }

    /// Generate underlay multicast addresses within the internal `ff04::/64`
    /// block.
    impl Arbitrary for UnderlayMulticastIpv6 {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
            any::<u64>()
                .prop_map(|bits| {
                    let addr = Ipv6Addr::from(
                        (u128::from(IPV6_ADMIN_SCOPED_MULTICAST_PREFIX) << 112)
                            | u128::from(bits),
                    );
                    UnderlayMulticastIpv6::new(addr)
                        .expect("generated underlay address is valid")
                })
                .boxed()
        }
    }
}

#[cfg(test)]
mod proptests;

#[cfg(test)]
mod tests {
    use super::*;

    use crate::latest::mcast::{
        EmbeddedIpv4, ExternalMulticastIpError, InvalidEmbeddedRp,
        InvalidMulticastSource, MAX_TAG_LENGTH, MulticastSourceError,
        MulticastTag, UnderlayMulticastIpv6,
    };
    use crate::v15;
    use crate::v15::mcast::MulticastGroupUpdateExternalEntry;
    use crate::v16::mcast::{
        MulticastGroupCreateExternalEntryWire, MulticastGroupExternalResponse,
    };

    #[test]
    fn tag_schema_bounds() {
        let schema =
            serde_json::to_value(schemars::schema_for!(MulticastTag)).unwrap();
        assert_eq!(schema["maxLength"].as_u64(), Some(MAX_TAG_LENGTH as u64));
        assert_eq!(schema["minLength"].as_u64(), Some(1));
        assert_eq!(schema["pattern"], "^[a-zA-Z0-9_.:-]+$");
    }

    #[test]
    fn tag_format() {
        let parse = |tag: &str| tag.parse::<MulticastTag>();

        // Valid tags
        assert!(parse("my-tag").is_ok());
        assert!(parse("nexus").is_ok());
        assert!(parse("a1b2c3").is_ok());
        assert!(parse("tag_with_underscore").is_ok());
        assert!(parse("tag.with.periods").is_ok());
        assert!(parse("tag:with:colons").is_ok());
        assert!(parse("mixed-tag_v1.0:test").is_ok());

        // Auto-generated tag format (uuid:ip)
        assert!(
            parse("550e8400-e29b-41d4-a716-446655440000:224.1.2.3").is_ok()
        );

        // Tag at exactly MAX_TAG_LENGTH characters is valid
        assert!(parse(&"a".repeat(MAX_TAG_LENGTH)).is_ok());

        // Empty tag rejected
        assert!(parse("").is_err());

        // Tag exceeding MAX_TAG_LENGTH characters rejected
        assert!(parse(&"a".repeat(MAX_TAG_LENGTH + 1)).is_err());

        // Invalid characters rejected
        assert!(parse("tag with spaces").is_err());
        assert!(parse("invalid/tag").is_err());
        assert!(parse("tag@with@at").is_err());
        assert!(parse("tag#with#hash").is_err());
    }

    #[test]
    fn accepts_ipv4_asm() {
        for addr in [
            "224.0.1.0",
            "224.0.1.255",
            "224.1.2.3",
            "239.255.255.250",
            "225.0.0.1",
            "231.255.255.255",
        ] {
            let parsed = addr.parse::<ExternalMulticastIp>().unwrap();
            assert_eq!(IpAddr::from(parsed), addr.parse::<IpAddr>().unwrap());
        }
    }

    #[test]
    fn accepts_ipv4_ssm() {
        for addr in ["232.0.0.1", "232.1.2.3", "232.255.255.255"] {
            assert!(
                addr.parse::<ExternalMulticastIp>().is_ok(),
                "{addr} should be accepted"
            );
        }
    }

    #[test]
    fn accepts_admin_local_ipv6_outside_underlay_subnet() {
        for addr in ["ff04:1::1", "ff04::1:0:0:0:1", "ff14::1"] {
            assert!(
                addr.parse::<ExternalMulticastIp>().is_ok(),
                "{addr} should be accepted"
            );
        }
    }

    #[test]
    fn rejects_non_multicast() {
        for addr in ["10.0.0.1", "192.168.1.1", "2001:db8::1", "::1"] {
            assert_eq!(
                addr.parse::<ExternalMulticastIp>(),
                Err(ExternalMulticastIpError::NotMulticast(
                    addr.parse::<IpAddr>().unwrap()
                )),
                "{addr} should be rejected as non-multicast"
            );
        }
    }

    #[test]
    fn accepts_forwardable_ipv6_scopes() {
        for addr in [
            "ff03::1",
            "ff05::1",
            "ff06::1",
            "ff07::1",
            "ff08::1",
            "ff09::1",
            "ff0d::1",
            "ff0e::1",
            "ff0f::1",
            "ff3e::4000:1",
        ] {
            assert!(
                addr.parse::<ExternalMulticastIp>().is_ok(),
                "{addr} should be accepted"
            );
        }

        for addr in ["ff01::1", "ff02::1", "ff11::1", "ff32::4000:1"] {
            assert_eq!(
                addr.parse::<ExternalMulticastIp>(),
                Err(ExternalMulticastIpError::LocalIpv6Scope(
                    addr.parse::<IpAddr>().unwrap()
                )),
                "{addr} should be rejected as an unforwardable scope"
            );
        }

        assert_eq!(
            "ff00::1".parse::<ExternalMulticastIp>(),
            Err(ExternalMulticastIpError::ReservedIpv6Scope(
                "ff00::1".parse::<IpAddr>().unwrap()
            )),
            "ff00::1 should be rejected as reserved scope 0"
        );
    }

    #[test]
    fn rejects_underlay_subnet() {
        for addr in ["ff04::1", "ff04::ffff:ffff:ffff:ffff"] {
            assert_eq!(
                addr.parse::<ExternalMulticastIp>(),
                Err(ExternalMulticastIpError::ReservedUnderlaySubnet(
                    addr.parse::<IpAddr>().unwrap()
                )),
                "{addr} should be rejected as underlay"
            );
        }
    }

    #[test]
    fn rejects_reserved_ssm_null() {
        assert_eq!(
            "232.0.0.0".parse::<ExternalMulticastIp>(),
            Err(ExternalMulticastIpError::ReservedSsmNull(
                "232.0.0.0".parse::<IpAddr>().unwrap()
            )),
            "232.0.0.0 should be rejected as reserved"
        );
        for addr in ["232.0.0.1", "232.0.0.255", "232.0.1.0"] {
            assert!(
                addr.parse::<ExternalMulticastIp>().is_ok(),
                "{addr} should be accepted"
            );
        }
    }

    #[test]
    fn rejects_malformed_embedded_rendezvous_point() {
        for (addr, expected) in [
            ("ff5e:140:2001:db8::1", InvalidEmbeddedRp::RequiresPrefixBased),
            ("ff6e:140:2001:db8::1", InvalidEmbeddedRp::RequiresTransient),
            (
                "ff7e:100:2001:db8::1",
                InvalidEmbeddedRp::PrefixLengthOutOfRange(0),
            ),
            (
                "ff7e:180:2001:db8::1",
                InvalidEmbeddedRp::PrefixLengthOutOfRange(128),
            ),
            ("ff7e:40:2001:db8::1", InvalidEmbeddedRp::ZeroInterfaceId),
            ("ff4e::1", InvalidEmbeddedRp::RequiresPrefixBased),
            (
                "ff7e:140::1",
                InvalidEmbeddedRp::UnusableAddress(Ipv6Addr::LOCALHOST),
            ),
            (
                "ff7e:140:fe80::1",
                InvalidEmbeddedRp::UnusableAddress("fe80::1".parse().unwrap()),
            ),
            (
                "ff7e:140:ff00::1",
                InvalidEmbeddedRp::UnusableAddress("ff00::1".parse().unwrap()),
            ),
            (
                "ff7e:104:fff::1",
                InvalidEmbeddedRp::UnusableAddress(Ipv6Addr::LOCALHOST),
            ),
            (
                "ff7e:108:ff12::1",
                InvalidEmbeddedRp::UnusableAddress("ff00::1".parse().unwrap()),
            ),
        ] {
            assert_eq!(
                addr.parse::<ExternalMulticastIp>(),
                Err(ExternalMulticastIpError::MalformedEmbeddedRp {
                    addr: addr.parse::<IpAddr>().unwrap(),
                    reason: expected,
                }),
                "{addr} should be rejected as {expected:?}"
            );
        }
    }

    #[test]
    fn accepts_embedded_rendezvous_point_as_asm() {
        for addr in [
            "ff7e:140:2001:db8::1",
            "ff7e:120:2001:db8::1",
            "ff7e:f140:2001:db8:beef:feed:0:1234",
            "ff7e:140:2001:db8:beef:feed:0:1234",
        ] {
            let parsed = addr
                .parse::<ExternalMulticastIp>()
                .unwrap_or_else(|e| panic!("{addr} should be accepted: {e}"));
            assert!(!parsed.is_ssm(), "{addr} should not be SSM");
        }
    }

    #[test]
    fn detects_ssm_addresses() {
        for addr in [
            "232.0.0.1",
            "232.255.255.255",
            "ff3e::4000:1",
            "ff35::4000:1",
            "ffbe::4000:1",
            "ff3e:f000::4000:1",
            "ff3e:100::4000:1",
        ] {
            assert!(
                addr.parse::<ExternalMulticastIp>().unwrap().is_ssm(),
                "{addr} should be SSM"
            );
        }
        for addr in [
            "224.1.2.3",
            "231.0.0.1",
            "233.0.0.0",
            "ff0e::1",
            "ff05::1",
            "ffbe:20::4000:1",
            "ff3e:20::4000:1",
        ] {
            assert!(
                !addr.parse::<ExternalMulticastIp>().unwrap().is_ssm(),
                "{addr} should not be SSM"
            );
        }
    }

    #[test]
    fn rejects_ipv6_ssm_null_address() {
        for addr in ["ff3e::4000:0", "ff3e:f000::4000:0"] {
            assert_eq!(
                addr.parse::<ExternalMulticastIp>(),
                Err(ExternalMulticastIpError::ReservedSsmNull(
                    addr.parse::<IpAddr>().unwrap()
                )),
                "{addr} should be rejected as the SSM null address"
            );
        }
    }

    #[test]
    fn accepts_valid_ipv6_ssm_group_ids() {
        for addr in [
            "ff3e::1",
            "ff3e::1234",
            "ff3e::3fff:ffff",
            "ff3e::4000:1",
            "ff3e::7fff:ffff",
            "ff3e::8000:0",
            "ff3e::ffff:ffff",
            "ff35::4000:1",
            "ff3e:0:1234::f000:1",
            "ff3e:f000:1234::1",
            "ff3e:0:1234::4000:0",
        ] {
            assert!(
                addr.parse::<ExternalMulticastIp>().is_ok(),
                "{addr} should be accepted"
            );
        }
    }

    #[test]
    fn accepts_rfc3306_unicast_prefix_ipv6_as_asm() {
        let parsed: ExternalMulticastIp = "ff3e:20:1234::1".parse().unwrap();
        assert!(!parsed.is_ssm());
    }

    fn internal_forwarding() -> ExternalInternalForwarding {
        serde_json::from_value(
            serde_json::json!({ "nat_target": nat_target_json() }),
        )
        .unwrap()
    }

    fn nat_target_json() -> serde_json::Value {
        serde_json::json!({
            "internal_ip": "ff04::1",
            "vni": 100,
        })
    }

    fn nat_target_with_inner_mac_json() -> serde_json::Value {
        serde_json::json!({
            "internal_ip": "ff04::1",
            "inner_mac": { "a": [1, 0, 94, 0, 0, 1] },
            "vni": 100,
        })
    }

    #[test]
    fn nat_target_validates_on_deserialize() {
        let forwarding =
            |nat_target| serde_json::json!({ "nat_target": nat_target });

        assert!(
            serde_json::from_value::<ExternalInternalForwarding>(forwarding(
                nat_target_json()
            ),)
            .is_ok()
        );
        assert!(
            serde_json::from_value::<ExternalInternalForwarding>(forwarding(
                serde_json::Value::Null
            ),)
            .is_err()
        );

        assert!(
            serde_json::from_value::<v15::mcast::ExternalInternalForwarding>(
                forwarding(nat_target_with_inner_mac_json())
            )
            .is_ok()
        );

        let mut unicast_mac = nat_target_with_inner_mac_json();
        unicast_mac["inner_mac"] =
            serde_json::json!({ "a": [0, 0, 94, 0, 0, 1] });
        assert!(
            serde_json::from_value::<v15::mcast::ExternalInternalForwarding>(
                forwarding(unicast_mac)
            )
            .is_err()
        );

        let mut outside_underlay = nat_target_json();
        outside_underlay["internal_ip"] = serde_json::json!("ff04:0:0:1::1");
        assert!(
            serde_json::from_value::<ExternalInternalForwarding>(forwarding(
                outside_underlay
            ),)
            .is_err()
        );
    }

    #[test]
    fn v15_to_v16_request_ignores_inner_mac() {
        let create_json = |nat_target| {
            serde_json::json!({
                "group_ip": "239.1.2.3",
                "tag": "test",
                "internal_forwarding": { "nat_target": nat_target },
                "external_forwarding": { "vlan_id": null },
                "sources": null,
            })
        };
        let v15_request: v15::mcast::MulticastGroupCreateExternalEntry =
            serde_json::from_value(create_json(
                nat_target_with_inner_mac_json(),
            ))
            .unwrap();
        let expected: MulticastGroupCreateExternalEntry =
            serde_json::from_value(create_json(nat_target_json())).unwrap();
        assert_eq!(
            serde_json::to_value(MulticastGroupCreateExternalEntry::from(
                v15_request
            ))
            .unwrap(),
            serde_json::to_value(expected).unwrap()
        );

        let mut unicast_mac = nat_target_with_inner_mac_json();
        unicast_mac["inner_mac"] =
            serde_json::json!({ "a": [0, 0, 94, 0, 0, 1] });
        assert!(
            serde_json::from_value::<
                v15::mcast::MulticastGroupCreateExternalEntry,
            >(create_json(unicast_mac))
            .is_err()
        );
    }

    #[test]
    fn v16_to_v15_response_derives_inner_mac_from_underlay() {
        let expected_mac = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
        for group_ip in ["239.1.2.3", "ff0e::1:2:3"] {
            let resp: MulticastGroupExternalResponse =
                serde_json::from_value(serde_json::json!({
                    "group_ip": group_ip,
                    "external_group_id": 1,
                    "tag": "test",
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": null },
                    "sources": null,
                }))
                .unwrap();
            let v15_response =
                v15::mcast::MulticastGroupExternalResponse::from(resp);
            let nat_target = v15::network::NatTarget::from(
                v15_response.internal_forwarding.nat_target,
            );
            assert_eq!(nat_target.inner_mac.a, expected_mac, "{group_ip}");
            assert_eq!(
                nat_target.internal_ip,
                "ff04::1".parse::<std::net::Ipv6Addr>().unwrap()
            );
        }
    }

    fn entry(
        group_ip: &str,
        sources: Option<Vec<IpSrc>>,
    ) -> Result<
        MulticastGroupCreateExternalEntry,
        MulticastGroupCreateExternalError,
    > {
        let sources = sources
            .map(|sources| {
                sources.into_iter().map(SourceEntry::try_from).collect()
            })
            .transpose()?;

        MulticastGroupCreateExternalEntry::try_from(
            MulticastGroupCreateExternalEntryWire {
                group_ip: group_ip.parse().unwrap(),
                tag: None,
                internal_forwarding: internal_forwarding(),
                external_forwarding: ExternalForwarding { vlan_id: None },
                sources,
            },
        )
    }

    fn exact(addr: &str) -> IpSrc {
        IpSrc::Exact(addr.parse().unwrap())
    }

    #[test]
    fn v14_to_v15_update_preserves_optional_sources() {
        let source = "192.0.2.1";
        let nat_target: crate::v1::network::NatTarget =
            serde_json::from_value(nat_target_with_inner_mac_json()).unwrap();
        for (sources, expected) in [
            (None, None),
            (Some(vec![]), Some(vec![])),
            (
                Some(vec![exact(source)]),
                Some(vec![SourceEntry::Exact(source.parse().unwrap())]),
            ),
        ] {
            let entry = crate::v14::mcast::MulticastGroupUpdateExternalEntry {
                internal_forwarding: crate::v1::mcast::InternalForwarding {
                    nat_target: Some(nat_target),
                },
                external_forwarding: ExternalForwarding { vlan_id: None },
                sources,
            };
            let converted =
                MulticastGroupUpdateExternalEntry::try_from(entry).unwrap();
            assert_eq!(converted.sources, expected);
        }
    }

    #[test]
    fn v14_to_v15_rejects_ssm_range_mismatch() {
        for group in ["ff3e:20::4000:1", "ffbe::4000:1"] {
            let group: IpAddr = group.parse().unwrap();
            assert_eq!(
                crate::v15::mcast::ensure_ssm_range_matches(group),
                Err(MulticastGroupCreateExternalError::SsmRangeMismatch(group)),
            );
        }
        for group in ["232.1.2.3", "ff3e::4000:1", "ff0e::1", "239.1.1.1"] {
            assert_eq!(
                crate::v15::mcast::ensure_ssm_range_matches(
                    group.parse().unwrap()
                ),
                Ok(()),
            );
        }
    }

    #[test]
    fn ssm_requires_sources() {
        for sources in [None, Some(vec![])] {
            for group in ["232.1.2.3", "ff3e::4000:1", "ff35::4000:1"] {
                assert_eq!(
                    entry(group, sources.clone()).err(),
                    Some(
                        MulticastGroupCreateExternalError::SsmRequiresSources(
                            group.parse::<IpAddr>().unwrap()
                        )
                    ),
                    "{group} with sources {sources:?} should be rejected"
                );
            }
        }
    }

    #[test]
    fn ssm_rejects_any_source() {
        for (group, source) in
            [("232.1.2.3", "10.1.1.1"), ("ff35::4000:1", "2001:db8::1")]
        {
            for sources in [vec![IpSrc::Any], vec![exact(source), IpSrc::Any]] {
                assert_eq!(
                    entry(group, Some(sources.clone())).err(),
                    Some(
                        MulticastGroupCreateExternalError::SsmRejectsAnySource(
                            group.parse::<IpAddr>().unwrap()
                        )
                    ),
                    "{group} with sources {sources:?} should be rejected"
                );
            }
        }
    }

    #[test]
    fn ssm_accepts_exact_sources() {
        let group = entry("232.1.2.3", Some(vec![exact("10.1.1.1")])).unwrap();
        let MulticastGroupCreateExternalEntry::Ssm(ssm) = group else {
            panic!("232.1.2.3 should classify as SSM");
        };
        assert_eq!(
            ssm.sources().iter().map(ExactSource::ip).collect::<Vec<_>>(),
            vec!["10.1.1.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            IpAddr::from(ssm.group_ip()),
            "232.1.2.3".parse::<IpAddr>().unwrap()
        );

        for group in ["ff3e::4000:1", "ff35::4000:1"] {
            assert!(matches!(
                entry(group, Some(vec![exact("2001:db8::1")])),
                Ok(MulticastGroupCreateExternalEntry::Ssm(_))
            ));
        }
    }

    #[test]
    fn asm_accepts_any_source_and_no_sources() {
        for sources in [
            None,
            Some(vec![]),
            Some(vec![IpSrc::Any]),
            Some(vec![exact("10.1.1.1"), IpSrc::Any]),
        ] {
            let group = entry("224.1.2.3", sources.clone()).unwrap();
            assert!(
                matches!(group, MulticastGroupCreateExternalEntry::Asm(_)),
                "224.1.2.3 with {sources:?} should classify as ASM"
            );
            assert!(group.sources().is_none());
        }

        assert!(matches!(
            entry("ff0e::1", Some(vec![IpSrc::Any])),
            Ok(MulticastGroupCreateExternalEntry::Asm(_))
        ));
    }

    #[test]
    fn rejects_source_family_mismatch() {
        for (group_ip, source) in [
            ("232.1.2.3", "2001:db8::1"),
            ("ff3e::4000:1", "10.1.1.1"),
            ("224.1.2.3", "2001:db8::1"),
            ("ff0e::1", "10.1.1.1"),
        ] {
            assert_eq!(
                entry(group_ip, Some(vec![exact(source)])).err(),
                Some(MulticastGroupCreateExternalError::SourceFamilyMismatch {
                    source_ip: source.parse::<IpAddr>().unwrap(),
                    group: group_ip.parse::<IpAddr>().unwrap(),
                }),
                "{source} for {group_ip} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_exact_sources() {
        assert_eq!(
            entry("224.1.2.3", Some(vec![exact("224.9.9.9")])).err(),
            Some(MulticastGroupCreateExternalError::InvalidSource(
                MulticastSourceError::NotUnicast(
                    "224.9.9.9".parse::<IpAddr>().unwrap()
                )
            ))
        );
        assert_eq!(
            entry("ff0e::1", Some(vec![exact("ff0e::2")])).err(),
            Some(MulticastGroupCreateExternalError::InvalidSource(
                MulticastSourceError::NotUnicast(
                    "ff0e::2".parse::<IpAddr>().unwrap()
                )
            ))
        );

        for (source, expected) in [
            ("127.0.0.1", InvalidMulticastSource::Loopback),
            ("255.255.255.255", InvalidMulticastSource::Broadcast),
            ("0.0.0.0", InvalidMulticastSource::Unspecified),
            ("0.1.2.3", InvalidMulticastSource::ThisNetwork),
            ("169.254.10.1", InvalidMulticastSource::LinkLocal),
            ("240.0.0.1", InvalidMulticastSource::Reserved),
            ("255.255.255.254", InvalidMulticastSource::Reserved),
        ] {
            assert_eq!(
                entry("232.1.2.3", Some(vec![exact(source)])).err(),
                Some(MulticastGroupCreateExternalError::InvalidSource(
                    MulticastSourceError::InvalidIpv4 {
                        addr: source.parse::<Ipv4Addr>().unwrap(),
                        reason: expected,
                    }
                )),
                "{source} should be rejected as {expected:?}"
            );
        }

        for (source, expected) in [
            ("::", InvalidMulticastSource::Unspecified),
            ("::1", InvalidMulticastSource::Loopback),
            ("fe80::1", InvalidMulticastSource::LinkLocal),
            ("febf:ffff::1", InvalidMulticastSource::LinkLocal),
        ] {
            assert_eq!(
                entry("ff0e::1", Some(vec![exact(source)])).err(),
                Some(MulticastGroupCreateExternalError::InvalidSource(
                    MulticastSourceError::InvalidIpv6 {
                        addr: source.parse::<Ipv6Addr>().unwrap(),
                        reason: expected,
                    }
                )),
                "{source} should be rejected as {expected:?}"
            );
        }

        for source in ["100.64.0.1", "223.255.255.255"] {
            assert!(
                entry("232.1.2.3", Some(vec![exact(source)])).is_ok(),
                "{source} should be accepted as a source"
            );
        }

        for (source, expected) in [
            ("::ffff:192.0.2.1", EmbeddedIpv4::Mapped),
            ("::192.0.2.1", EmbeddedIpv4::Compatible),
        ] {
            assert_eq!(
                entry("ff0e::1", Some(vec![exact(source)])).err(),
                Some(MulticastGroupCreateExternalError::InvalidSource(
                    MulticastSourceError::Ipv4Embedded {
                        addr: source.parse::<Ipv6Addr>().unwrap(),
                        form: expected,
                    }
                )),
                "{source} should be rejected as {expected:?}"
            );
        }
    }

    #[test]
    fn deserialize_enforces_joint_validation() {
        let body = |group_ip: &str, sources: serde_json::Value| {
            serde_json::json!({
                "group_ip": group_ip,
                "tag": null,
                "internal_forwarding": { "nat_target": nat_target_json() },
                "external_forwarding": { "vlan_id": null },
                "sources": sources,
            })
        };

        assert!(
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(body(
                "232.1.2.3",
                serde_json::Value::Null,
            ))
            .is_err()
        );

        assert!(matches!(
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(body(
                "232.1.2.3",
                serde_json::json!([{ "type": "exact", "value": "10.1.1.1" }]),
            ))
            .unwrap(),
            MulticastGroupCreateExternalEntry::Ssm(_)
        ));

        assert!(matches!(
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(body(
                "224.1.2.3",
                serde_json::Value::Null,
            ))
            .unwrap(),
            MulticastGroupCreateExternalEntry::Asm(_)
        ));
    }

    #[test]
    fn serde_round_trips_flat_request_form() {
        for (body, expected) in [
            (
                serde_json::json!({
                    "group_ip": "224.1.2.3",
                    "tag": "asm-tag",
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": 10 },
                    "sources": [{ "type": "any" }],
                }),
                serde_json::json!({
                    "group_ip": "224.1.2.3",
                    "tag": "asm-tag",
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": 10 },
                    "sources": null,
                }),
            ),
            (
                serde_json::json!({
                    "group_ip": "ff0e::1",
                    "tag": null,
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": null },
                    "sources": null,
                }),
                serde_json::json!({
                    "group_ip": "ff0e::1",
                    "tag": null,
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": null },
                    "sources": null,
                }),
            ),
            (
                serde_json::json!({
                    "group_ip": "232.1.2.3",
                    "tag": "ssm-tag",
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": null },
                    "sources": [
                        { "type": "exact", "value": "10.1.1.1" },
                        { "type": "exact", "value": "10.1.1.2" },
                    ],
                }),
                serde_json::json!({
                    "group_ip": "232.1.2.3",
                    "tag": "ssm-tag",
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": null },
                    "sources": [
                        { "type": "exact", "value": "10.1.1.1" },
                        { "type": "exact", "value": "10.1.1.2" },
                    ],
                }),
            ),
            (
                serde_json::json!({
                    "group_ip": "ff3e::4000:1",
                    "tag": null,
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": 4094 },
                    "sources": [{ "type": "exact", "value": "2001:db8::1" }],
                }),
                serde_json::json!({
                    "group_ip": "ff3e::4000:1",
                    "tag": null,
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": 4094 },
                    "sources": [{ "type": "exact", "value": "2001:db8::1" }],
                }),
            ),
        ] {
            let parsed = serde_json::from_value::<
                MulticastGroupCreateExternalEntry,
            >(body)
            .unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_malformed_rfc3306_prefix_based() {
        for addr in ["ff2e:20:2001:db8::1", "ff2e::1"] {
            assert_eq!(
                addr.parse::<ExternalMulticastIp>(),
                Err(ExternalMulticastIpError::MalformedPrefixBased {
                    addr: addr.parse::<IpAddr>().unwrap(),
                }),
                "{addr} should be rejected as malformed prefix-based"
            );
        }
    }

    #[test]
    fn accepts_prefix_based_ipv6_as_asm() {
        for addr in [
            "ff3e:40::1",
            "ff3e:80::1",
            "ff3e:f020::1",
            "ff3e:ff20::1",
            "ff3e:140:2001:db8::1",
            "ff3e:40:2001:db8::1",
            "ff7e:140:2001:db8:beef:feed:0:1234",
            "ff7e:f140:2001:db8:beef:feed:0:1234",
            "fffe:f40:2001:db8:beef:feed:0:1234",
        ] {
            assert!(
                matches!(
                    entry(addr, None),
                    Ok(MulticastGroupCreateExternalEntry::Asm(_))
                ),
                "{addr} should be accepted as ASM"
            );
        }
    }

    #[test]
    fn accepts_transient_flagged_ipv6_as_asm() {
        assert!(matches!(
            entry("ff1e::1", None),
            Ok(MulticastGroupCreateExternalEntry::Asm(_))
        ));
    }

    #[test]
    fn rejects_ipv4_local_network_control_block() {
        for host in 1..=u8::MAX {
            let addr = IpAddr::V4(Ipv4Addr::new(224, 0, 0, host));
            assert_eq!(
                ExternalMulticastIp::new(addr),
                Err(ExternalMulticastIpError::LocalIpv4Scope(addr)),
                "{addr} should be rejected as link-local multicast"
            );
        }

        assert!(
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(
                serde_json::json!({
                    "group_ip": "224.0.0.5",
                    "tag": null,
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": null },
                    "sources": null,
                }),
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_only_reserved_base_addresses() {
        for addr in ["224.0.0.0", "ff03::", "ff05::", "ff0e::", "ff0f::"] {
            assert_eq!(
                addr.parse::<ExternalMulticastIp>(),
                Err(ExternalMulticastIpError::ReservedBaseAddress(
                    addr.parse::<IpAddr>().unwrap()
                )),
                "{addr} should be rejected as a reserved base address"
            );
        }
        for addr in ["224.0.1.0", "ff05::1", "ff0e::1", "ff1e::"] {
            assert!(
                addr.parse::<ExternalMulticastIp>().is_ok(),
                "{addr} should be accepted"
            );
        }
    }

    #[test]
    fn source_validation_precedes_family_mismatch() {
        assert_eq!(
            entry("232.1.2.3", Some(vec![exact("::1")])).err(),
            Some(MulticastGroupCreateExternalError::InvalidSource(
                MulticastSourceError::InvalidIpv6 {
                    addr: Ipv6Addr::LOCALHOST,
                    reason: InvalidMulticastSource::Loopback,
                }
            ))
        );
    }

    #[test]
    fn deduplicates_exact_sources() {
        let asm_group = entry(
            "224.1.2.3",
            Some(vec![exact("10.1.1.1"), exact("10.1.1.1")]),
        )
        .unwrap();
        let MulticastGroupCreateExternalEntry::Asm(asm) = asm_group else {
            panic!("224.1.2.3 should classify as ASM");
        };
        assert_eq!(asm.sources.exact_sources().unwrap().len(), 1);

        let ssm_group = entry(
            "232.1.2.3",
            Some(vec![exact("10.1.1.1"), exact("10.1.1.1")]),
        )
        .unwrap();
        let MulticastGroupCreateExternalEntry::Ssm(ssm) = ssm_group else {
            panic!("232.1.2.3 should classify as SSM");
        };
        assert_eq!(ssm.sources().len(), 1);
    }

    #[test]
    fn mixed_any_and_exact_sources_serialize_to_null() {
        let parsed =
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(
                serde_json::json!({
                    "group_ip": "224.1.2.3",
                    "tag": null,
                    "internal_forwarding": { "nat_target": nat_target_json() },
                    "external_forwarding": { "vlan_id": null },
                    "sources": [
                        { "type": "any" },
                        { "type": "exact", "value": "1.2.3.4" },
                    ],
                }),
            )
            .unwrap();

        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::json!({
                "group_ip": "224.1.2.3",
                "tag": null,
                "internal_forwarding": { "nat_target": nat_target_json() },
                "external_forwarding": { "vlan_id": null },
                "sources": null,
            })
        );
    }

    #[test]
    fn underlay_multicast_ipv6_validates_subnet() {
        let parsed: UnderlayMulticastIpv6 = "ff04::1".parse().unwrap();
        assert_eq!(IpAddr::from(parsed), "ff04::1".parse::<IpAddr>().unwrap());

        for addr in ["ff04:0:0:1::1", "ff05::1", "2001:db8::1"] {
            assert!(
                matches!(
                    UnderlayMulticastIpv6::new(addr.parse().unwrap()),
                    Err(Error::InvalidUnderlayMulticastIp(_))
                ),
                "{addr} should be rejected as outside ff04::/64"
            );
        }
    }

    #[test]
    fn derives_embedded_rendezvous_point_address() {
        for (group, expected) in [
            ("ff7e:140:2001:db8:beef:feed::", "2001:db8:beef:feed::1"),
            ("ff7e:120:2001:db8::", "2001:db8::1"),
            ("ff7e:120:2001:db8:dead::", "2001:db8::1"),
            ("ff7e:130:2001:db8:beef::", "2001:db8:beef::1"),
            ("ff7e:128:2001:db8:beef::", "2001:db8:be00::1"),
        ] {
            let segs = group.parse::<Ipv6Addr>().unwrap().segments();
            let plen = segs[1] & IPV6_PREFIX_BASED_PLEN_MASK;
            let riid = (segs[1] >> IPV6_RIID_SHIFT) & IPV6_RIID_MASK;

            assert_eq!(
                embedded_rendezvous_point_address(segs, plen, riid),
                expected.parse::<Ipv6Addr>().unwrap(),
                "{group} should derive RP {expected}"
            );
        }
    }
}
