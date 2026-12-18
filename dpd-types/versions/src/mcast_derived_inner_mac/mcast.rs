// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Multicast types added or changed in API version `MCAST_DERIVED_INNER_MAC`.

use std::net::Ipv6Addr;

use oxnet::MulticastMac;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::impls::mcast::RequestSources;
use crate::v1::mcast::{ExternalForwarding, MulticastGroupId};
use crate::v1::network::MacAddr;
use crate::v8::mcast::UnderlayMulticastIpv6;
use crate::v14::mcast::{IpSrc, MulticastGroupUnderlayResponse};
use crate::v15;
use crate::v15::mcast::{
    ExternalMulticastIp, MulticastGroupCreateExternalError,
    NonEmptyExactSources, SourceEntry, SourceFilter, SsmMulticastIp,
};
use crate::v15::network::{NatTarget, Vni};

/// NAT target for an external multicast group.
///
/// For Geneve encapsulation, `internal_ip` is the outer IPv6 destination
/// and must be in `ff04::/64`. The switch derives the inner destination
/// MAC from the external group address.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema,
)]
pub struct ExternalNatTarget {
    pub internal_ip: UnderlayMulticastIpv6,
    pub vni: Vni,
}

impl From<v15::mcast::ExternalNatTarget> for ExternalNatTarget {
    fn from(target: v15::mcast::ExternalNatTarget) -> Self {
        let internal_ip = target.internal_ip;
        let NatTarget { vni, .. } = target.into();
        Self { internal_ip, vni }
    }
}

impl From<ExternalNatTarget> for v15::mcast::ExternalNatTarget {
    fn from(target: ExternalNatTarget) -> Self {
        let internal_ip = Ipv6Addr::from(target.internal_ip);
        let target = NatTarget {
            internal_ip,
            inner_mac: MacAddr::from(internal_ip.derive_multicast_mac()),
            vni: target.vni,
        };
        target
            .try_into()
            .expect("derived MAC is multicast and internal IP is in ff04::/64")
    }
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

impl From<v15::mcast::ExternalInternalForwarding>
    for ExternalInternalForwarding
{
    fn from(forwarding: v15::mcast::ExternalInternalForwarding) -> Self {
        Self { nat_target: forwarding.nat_target.into() }
    }
}

impl From<ExternalInternalForwarding>
    for v15::mcast::ExternalInternalForwarding
{
    fn from(forwarding: ExternalInternalForwarding) -> Self {
        Self { nat_target: forwarding.nat_target.into() }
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
    /// For ASM, omit the list, pass an empty list, or include `any` to
    /// permit any source. Exact entries are validated even when the list
    /// includes `any`.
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

impl From<v15::mcast::MulticastGroupCreateExternalEntry>
    for MulticastGroupCreateExternalEntry
{
    fn from(entry: v15::mcast::MulticastGroupCreateExternalEntry) -> Self {
        match entry {
            v15::mcast::MulticastGroupCreateExternalEntry::Asm(group) => {
                Self::Asm(AsmMulticastGroupCreate {
                    group_ip: group.group_ip,
                    tag: group.tag,
                    internal_forwarding: group.internal_forwarding.into(),
                    external_forwarding: group.external_forwarding,
                    sources: group.sources,
                })
            }
            v15::mcast::MulticastGroupCreateExternalEntry::Ssm(group) => {
                Self::Ssm(SsmMulticastGroupCreate {
                    group_ip: group.group_ip,
                    tag: group.tag,
                    internal_forwarding: group.internal_forwarding.into(),
                    external_forwarding: group.external_forwarding,
                    sources: group.sources,
                })
            }
        }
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
    // TODO: `None` here retains the current filter, but `None` in the response
    // equates to any source. Replace with `Option<SourceFilter>` (`Any` |
    // `Exact(..)`).
    pub sources: Option<Vec<SourceEntry>>,
}

impl From<v15::mcast::MulticastGroupUpdateExternalEntry>
    for MulticastGroupUpdateExternalEntry
{
    fn from(entry: v15::mcast::MulticastGroupUpdateExternalEntry) -> Self {
        Self {
            internal_forwarding: entry.internal_forwarding.into(),
            external_forwarding: entry.external_forwarding,
            sources: entry.sources,
        }
    }
}

/// Response structure for external multicast group operations.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct MulticastGroupExternalResponse {
    /// The validated multicast address of the group.
    pub group_ip: ExternalMulticastIp,
    /// ASIC replication group ID for external egress, shared with the
    /// underlay group referenced by the NAT target.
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
    for v15::mcast::MulticastGroupExternalResponse
{
    fn from(resp: MulticastGroupExternalResponse) -> Self {
        Self {
            group_ip: resp.group_ip,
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

impl From<MulticastGroupResponse> for v15::mcast::MulticastGroupResponse {
    fn from(resp: MulticastGroupResponse) -> Self {
        match resp {
            MulticastGroupResponse::Underlay(u) => Self::Underlay(u),
            MulticastGroupResponse::External(e) => Self::External(e.into()),
        }
    }
}
