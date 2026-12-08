// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Inspection, creation, and deletion of the multicast groups programmed on
//! the switch.
//!
//! Each `add` creates an external group and the associated underlay group it
//! maps to. For an existing pair, it updates the external group in place,
//! leaving the underlay as is.
//!
//! `add` and `del` read before write. `add` lists the groups before
//! writing commences. An existing external group must have the requested tag
//! and map to the requested underlay. If a different external group already
//! uses the underlay, `add` will return an error.
//!
//! Before reusing an underlay group, `add` fetches it and checks its tag and
//! members against the request. dpd reads members back from the ASIC when
//! available and returns a 503 while a repair of the group is pending. `add`
//! only sets underlay membership at creation time, since an update by IP and
//! tag could affect another external group that took the underlay after the
//! groups were listed.
//!
//! Before deleting a pair, `del` looks up the NAT target and checks the
//! tags of the groups it finds, then deletes the external group and its
//! underlay. Once the external group is gone, pass the underlay with `-i`.
//! Both commands are idempotent, and cleanup after a partial write is a
//! separate `del -i` command. If `add` fails to create the external group,
//! the error includes the cleanup command.
//!
//! Using a tag like `oxide-demo`:
//!
//! ```text
//! $ swadm multicast add 232.123.45.99 -i ff04::1 \
//!     --member rear0/0:underlay --member qsfp0/0:external \
//!     -m 33:33:00:00:00:01 -v 77 --vlan 10 -s 10.0.0.1 -s 10.0.0.2 \
//!     -t oxide-demo
//! $ swadm multicast add 224.0.1.50 -i ff04::2 \
//!     -m 33:33:00:00:00:02 -v 88 -t oxide-demo
//! ```
//!
//! ```text
//! $ swadm multicast list -t oxide-demo
//! Group IP       Kind      Ext Group ID  UL Group ID  Tag         Detail
//! 224.0.1.50     external  65532         -            oxide-demo  nat=ff04::2 mac=33:33:00:00:00:02 vni=88 vlan=- src=any
//! 232.123.45.99  external  65534         -            oxide-demo  nat=ff04::1 mac=33:33:00:00:00:01 vni=77 vlan=10 src=10.0.0.1,10.0.0.2
//! ff04::1        underlay  65534         65533        oxide-demo  rear0/0(underlay) qsfp0/0(external)
//! ff04::2        underlay  65532         65531        oxide-demo  -
//! ```
//!
//! ```text
//! $ swadm multicast get 232.123.45.99
//! Group IP:           232.123.45.99
//! Kind:               external
//! External group ID:  65534
//! Tag:                oxide-demo
//! NAT target:         ff04::1 (mac 33:33:00:00:00:01, vni 77)
//! VLAN:               10
//! Sources:            10.0.0.1,10.0.0.2
//! ```
//!
//! ```text
//! $ swadm multicast get ff04::1
//! Group IP:           ff04::1
//! Kind:               underlay
//! External group ID:  65534
//! Underlay group ID:  65533
//! Tag:                oxide-demo
//! Members:
//!   rear0/0(underlay)
//!   qsfp0/0(external)
//! ```
//!
//! ```text
//! $ swadm multicast del ff04::1 -t oxide-demo
//! Error: ff04::1 is an underlay group; delete the external group that maps to it
//! $ swadm multicast del 224.0.1.50 -t oxide-demo
//! $ swadm multicast del 232.123.45.99 -t oxide-demo
//! ```
//!
//! If deleting the external group succeeds but deleting its underlay fails,
//! re-run with the underlay:
//!
//! ```text
//! $ swadm multicast del 232.123.45.99 -i ff04::1 -t oxide-demo
//! ```

use std::collections::HashSet;
use std::fmt;
use std::io::{Write, stdout};
use std::net::IpAddr;
use std::str::FromStr;

use anyhow::Context;
use clap::{Args, Subcommand, ValueEnum};
use colored::Colorize;
use futures::stream::{StreamExt, TryStreamExt};
use tabwriter::TabWriter;

use common::network::{MacAddr, Vni};
use dpd_client::{Client, ClientInfo, types};
use dpd_types::mcast::{
    ExactSource, ExternalMulticastIp, ExternalMulticastIpError, MulticastTag,
    SourceEntry, SourceFilter, UnderlayMulticastIpv6,
};

use crate::LinkPath;
use crate::display::Joined;

/// Replication kind for a multicast group, matching the `Kind` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GroupKind {
    /// Groups with a NAT target and no direct members.
    External,
    /// Groups in the underlay subnet `ff04::/64` that replicate to member
    /// ports.
    Underlay,
}

impl GroupKind {
    fn of(group: &types::MulticastGroupResponse) -> Self {
        match group {
            types::MulticastGroupResponse::External { .. } => Self::External,
            types::MulticastGroupResponse::Underlay { .. } => Self::Underlay,
        }
    }
}

impl fmt::Display for GroupKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::External => "external",
            Self::Underlay => "underlay",
        })
    }
}

#[derive(Debug, Subcommand)]
/// Inspect, create, and delete the multicast groups programmed on the switch.
pub enum Multicast {
    /// List multicast groups, optionally filtered by tag.
    #[clap(visible_alias = "ls")]
    List {
        /// Limit the listing to groups with the given tag.
        #[clap(short = 't', long)]
        tag: Option<MulticastTag>,
        /// Limit the listing to external or underlay groups.
        #[clap(short = 'k', long = "kind")]
        kind: Option<GroupKind>,
    },
    /// Show the full configuration of a single multicast group.
    Get {
        /// Group IP address (IPv4, external IPv6, or underlay IPv6).
        group_ip: GroupAddr,
    },
    /// Create an external multicast group and the associated underlay group
    /// that it maps to (1:1), or update the external group.
    Add(AddArgs),
    /// Delete an external multicast group as well as the underlay group that
    /// it maps to, or just the unreferenced underlay group with
    /// --underlay-only.
    ///
    /// Groups that are already gone count as deleted. If the external group is
    /// already gone, pass its underlay with -i to delete the underlay.
    Del {
        /// External group address (IPv4, or IPv6 outside `ff04::/64`), or
        /// an underlay address with --underlay-only.
        group_ip: GroupAddr,
        /// The tag the groups were created with; defaults to the client tag
        /// (`cli`).
        #[clap(short = 't', long)]
        tag: Option<MulticastTag>,
        /// Delete only an unreferenced underlay group.
        #[clap(long, conflicts_with = "underlay")]
        underlay_only: bool,
        /// Underlay group of the pair. It must match the external group's NAT
        /// target and is required once the external group is gone.
        #[clap(short = 'i', long)]
        underlay: Option<UnderlayMulticastIpv6>,
    },
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// External group address (IPv4, or IPv6 outside `ff04::/64`).
    group_ip: ExternalMulticastIp,
    /// Underlay group address, within `ff04::/64`; the NAT target's internal
    /// address.
    // Matches `nat add -i` (internal address).
    #[clap(short = 'i', long)]
    underlay: UnderlayMulticastIpv6,
    /// Member described as `port/link:direction`, where direction is underlay
    /// or external.
    ///
    /// Use one `--member` option for each member. Omit this option to create
    /// an underlay with zero members (and zero replication destinations).
    /// When re-running `add` for an existing pair, pass the same members again.
    #[clap(long = "member")]
    members: Vec<MemberArg>,
    /// Inner MAC address for the NAT target.
    #[clap(short = 'm', long = "mac")]
    inner_mac: MacAddr,
    /// Geneve VNI for the NAT target.
    #[clap(short = 'v', long)]
    vni: Vni,
    /// VLAN ID to tag on decapsulated packet copies sent to external members.
    #[clap(long, value_parser = parse_vlan)]
    vlan: Option<u16>,
    /// Inner IP source address to match before replication.
    ///
    /// Repeat for each source. Each source must match the group's
    /// address family. SSM requires at least one source; omitting this option
    /// accepts any source for ASM.
    #[clap(short = 's', long = "source")]
    sources: Vec<ExactSource>,
    /// Tag for both groups, which must match the tag of any group that
    /// already exists; defaults to the client tag (`cli`).
    #[clap(short = 't', long)]
    tag: Option<MulticastTag>,
}

/// A multicast group address that is either an underlay (`ff04::/64`) or
/// external.
#[derive(Debug, Clone, Copy)]
pub enum GroupAddr {
    /// An external multicast group address.
    External(ExternalMulticastIp),
    /// An underlay group address within `ff04::/64`.
    Underlay(UnderlayMulticastIpv6),
}

/// Errors from parsing a [`GroupAddr`].
#[derive(Debug, thiserror::Error)]
pub enum GroupAddrParseError {
    /// The input is not an IP address.
    #[error(transparent)]
    InvalidIp(#[from] std::net::AddrParseError),
    /// The address is neither an underlay group nor a valid external group.
    #[error(
        "{0}; expected an external multicast group or an underlay group \
         within ff04::/64"
    )]
    InvalidGroup(#[from] ExternalMulticastIpError),
}

impl FromStr for GroupAddr {
    type Err = GroupAddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ip: IpAddr = s.parse()?;
        if let IpAddr::V6(v6) = ip
            && let Ok(underlay) = UnderlayMulticastIpv6::new(v6)
        {
            return Ok(Self::Underlay(underlay));
        }
        Ok(Self::External(ExternalMulticastIp::new(ip)?))
    }
}

impl From<GroupAddr> for IpAddr {
    fn from(addr: GroupAddr) -> Self {
        match addr {
            GroupAddr::External(ip) => ip.into(),
            GroupAddr::Underlay(ip) => ip.into(),
        }
    }
}

impl fmt::Display for GroupAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        IpAddr::from(*self).fmt(f)
    }
}

fn tag_or_client_default(
    client: &Client,
    tag: Option<MulticastTag>,
) -> anyhow::Result<MulticastTag> {
    match tag {
        Some(tag) => Ok(tag),
        None => {
            let tag = &client.inner().tag;
            tag.parse().with_context(|| format!("invalid client tag {tag}"))
        }
    }
}

/// The `swadm` invocation, with `--host` and `--port`, that reaches the same
/// dpd as `client` in printed recovery commands.
#[derive(Clone, Copy)]
struct Swadm<'a>(&'a Client);

/// Formats errors for a multicast pair, with a recovery command where one
/// applies.
struct PairHints<'a> {
    swadm: Swadm<'a>,
    group_ip: ExternalMulticastIp,
    underlay: UnderlayMulticastIpv6,
    tag: &'a MulticastTag,
}

impl PairHints<'_> {
    fn add_external_failed(&self, plan: AddPlan) -> String {
        let Self { swadm, group_ip, underlay, tag } = self;
        let failure = match plan {
            AddPlan::CreatePair => format!(
                "failed to create external multicast group {group_ip} after \
                 creating underlay group {underlay}"
            ),
            AddPlan::CreateExternal => format!(
                "failed to create external multicast group {group_ip}. \
                 Underlay group {underlay} already existed"
            ),
            AddPlan::UpdateExternal => {
                return format!(
                    "failed to update external multicast group {group_ip}"
                );
            }
        };
        format!(
            "{failure}. If dpd retained the external group or the underlay \
             is unreferenced, run `{swadm} multicast del {group_ip} -i \
             {underlay} --tag={tag}` to clean up"
        )
    }

    fn other_members(
        &self,
        existing: &[types::MulticastGroupMember],
    ) -> String {
        let Self { swadm, group_ip, underlay, tag } = self;
        let found = if existing.is_empty() {
            "no members".to_string()
        } else {
            format!("members {}", MembersSummary(existing))
        };
        format!(
            "underlay group {underlay} already exists with {found}; to \
             change its members, run `{swadm} multicast del {group_ip} -i \
             {underlay} --tag={tag}` and add the pair again"
        )
    }

    fn missing_underlay(&self) -> String {
        let Self { swadm, group_ip, underlay, tag } = self;
        format!(
            "external group {group_ip} targets underlay group {underlay}, \
             which is missing; to remove the external group, run `{swadm} \
             multicast del {group_ip} -i {underlay} --tag={tag}`"
        )
    }

    fn del_failed(&self, part: PairPart) -> String {
        let Self { swadm, group_ip, underlay, tag } = self;
        let what = match part {
            PairPart::External => {
                format!("external multicast group {group_ip}")
            }
            PairPart::Underlay => {
                format!("underlay multicast group {underlay}")
            }
        };
        format!(
            "failed to delete {what}. Re-run with `{swadm} multicast del \
             {group_ip} -i {underlay} --tag={tag}`"
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum PairPart {
    External,
    Underlay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddPlan {
    CreatePair,
    CreateExternal,
    UpdateExternal,
}

async fn plan_add(
    client: &Client,
    hints: &PairHints<'_>,
    members: &[types::MulticastGroupMember],
) -> anyhow::Result<AddPlan> {
    let &PairHints { group_ip, underlay, tag, .. } = hints;
    let mut plan = AddPlan::CreatePair;
    // Before any write, scan for this external group and any other external
    // group that targets the underlay. dpd would also reject the taken
    // underlay, but only at the external write, to which the error's recovery
    // hint would show the other pair's underlay.
    let mut groups = client.multicast_groups_list_stream(None);
    while let Some(group) =
        groups.try_next().await.context("failed to list multicast groups")?
    {
        match group {
            types::MulticastGroupResponse::Underlay {
                group_ip: ip, ..
            } => {
                if ip == underlay && plan == AddPlan::CreatePair {
                    plan = AddPlan::CreateExternal;
                }
            }
            types::MulticastGroupResponse::External {
                group_ip: ip,
                tag: group_tag,
                internal_forwarding,
                ..
            } => {
                let tgt = internal_forwarding.nat_target.internal_ip;
                if ip == group_ip {
                    anyhow::ensure!(
                        group_tag == tag.as_ref(),
                        "external multicast group {group_ip} has tag \
                         {group_tag}, not {tag}"
                    );
                    anyhow::ensure!(
                        tgt == underlay,
                        "external group {group_ip} targets underlay group \
                         {tgt}; delete it before pointing it at {underlay}"
                    );
                    plan = AddPlan::UpdateExternal;
                } else if tgt == underlay {
                    anyhow::bail!(
                        "underlay group {underlay} is the NAT target of \
                         external group {ip}"
                    );
                }
            }
        }
    }

    if plan == AddPlan::CreatePair {
        return Ok(plan);
    }

    let observed = match client.multicast_group_get(&underlay.into()).await {
        Ok(group) => group.into_inner(),
        Err(e) if is_not_found(&e) && plan == AddPlan::CreateExternal => {
            return Ok(AddPlan::CreatePair);
        }
        Err(e) if is_not_found(&e) => {
            return Err(e).context(hints.missing_underlay());
        }
        Err(e) => {
            return Err(e).with_context(|| {
                format!("failed to get multicast group {underlay}")
            });
        }
    };
    let types::MulticastGroupResponse::Underlay {
        tag: group_tag,
        members: existing,
        ..
    } = observed
    else {
        anyhow::bail!("multicast group {underlay} is not an underlay group");
    };
    anyhow::ensure!(
        group_tag == tag.as_ref(),
        "underlay multicast group {underlay} has tag {group_tag}, not {tag}"
    );
    anyhow::ensure!(
        existing.iter().collect::<HashSet<_>>()
            == members.iter().collect::<HashSet<_>>(),
        "{}",
        hints.other_members(&existing)
    );

    Ok(plan)
}

impl fmt::Display for Swadm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = reqwest::Url::parse(self.0.baseurl()).ok();
        match url
            .as_ref()
            .and_then(|u| Some((u.host_str()?, u.port_or_known_default()?)))
        {
            Some((host, port))
                if !(host == "localhost"
                    && port == dpd_client::default_port()) =>
            {
                let host = host.replace('\'', "'\\''");
                write!(f, "swadm --host='{host}' --port {port}")
            }
            _ => f.write_str("swadm"),
        }
    }
}

fn group_tag(group: &types::MulticastGroupResponse) -> &str {
    match group {
        types::MulticastGroupResponse::External { tag, .. }
        | types::MulticastGroupResponse::Underlay { tag, .. } => tag,
    }
}

fn group_ip(group: &types::MulticastGroupResponse) -> IpAddr {
    match group {
        types::MulticastGroupResponse::External { group_ip, .. } => {
            (*group_ip).into()
        }
        types::MulticastGroupResponse::Underlay { group_ip, .. } => {
            (*group_ip).into()
        }
    }
}

/// A group member parsed from `port/link:direction`.
#[derive(Debug, Clone)]
pub struct MemberArg {
    link: LinkPath,
    direction: types::Direction,
}

impl FromStr for MemberArg {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (link, direction) = s.split_once(':').with_context(|| {
            format!("expected port/link:direction, got {s}")
        })?;
        let direction = direction.parse::<types::Direction>().map_err(|_| {
            anyhow::anyhow!(
                "invalid direction {direction}: expected underlay or external"
            )
        })?;
        Ok(Self { link: link.parse()?, direction })
    }
}

fn parse_vlan(s: &str) -> anyhow::Result<u16> {
    let id = s.parse().with_context(|| format!("'{s}' is not a VLAN ID"))?;
    common::network::validate_vlan(id)?;
    Ok(id)
}

struct MemberLabel<'a>(&'a types::MulticastGroupMember);

impl fmt::Display for MemberLabel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = self.0;
        write!(
            f,
            "{}/{}({})",
            member.port_id, *member.link_id, member.direction
        )
    }
}

struct MembersSummary<'a>(&'a [types::MulticastGroupMember]);

impl fmt::Display for MembersSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("-");
        }
        Joined(self.0.iter().map(MemberLabel), " ").fmt(f)
    }
}

struct SourcesSummary<'a>(Option<&'a [types::IpSrc]>);

impl fmt::Display for SourcesSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(sources) if !sources.is_empty() => Joined(
                sources.iter().map(|source| match source {
                    types::IpSrc::Exact(ip) => ip.to_string(),
                    types::IpSrc::Any => "any".to_string(),
                }),
                ",",
            )
            .fmt(f),
            _ => f.write_str("any"),
        }
    }
}

struct ExternalSummary<'a> {
    internal_forwarding: &'a types::ExternalInternalForwarding,
    external_forwarding: &'a types::ExternalForwarding,
    sources: Option<&'a [types::IpSrc]>,
}

impl fmt::Display for ExternalSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nat_target = &self.internal_forwarding.nat_target;
        write!(
            f,
            "nat={} mac={} vni={}",
            nat_target.internal_ip,
            nat_target.inner_mac,
            nat_target.vni.as_u32(),
        )?;
        match self.external_forwarding.vlan_id {
            Some(v) => write!(f, " vlan={v}")?,
            None => f.write_str(" vlan=-")?,
        }
        write!(f, " src={}", SourcesSummary(self.sources))
    }
}

async fn multicast_list(
    client: &Client,
    tag: Option<MulticastTag>,
    kind: Option<GroupKind>,
) -> anyhow::Result<()> {
    // `.` and `..` tags are matched against the full group list.
    //
    // Note: both are valid tags, but URL parsing removes them as dot segments
    // from `/multicast/tags/{tag}`.
    let mut groups =
        match tag.as_ref().filter(|t| !matches!(t.as_ref(), "." | "..")) {
            Some(tag) => {
                client.multicast_groups_list_by_tag_stream(tag, None).boxed()
            }
            None => client.multicast_groups_list_stream(None).boxed(),
        };

    let mut tw = TabWriter::new(stdout());
    writeln!(
        &mut tw,
        "{}\t{}\t{}\t{}\t{}\t{}",
        "Group IP".underline(),
        "Kind".underline(),
        "Ext Group ID".underline(),
        "UL Group ID".underline(),
        "Tag".underline(),
        "Detail".underline(),
    )?;

    while let Some(group) =
        groups.try_next().await.context("failed to list multicast groups")?
    {
        if tag.as_ref().is_some_and(|t| group_tag(&group) != t.as_ref())
            || kind.is_some_and(|k| k != GroupKind::of(&group))
        {
            continue;
        }
        match &group {
            types::MulticastGroupResponse::Underlay {
                group_ip,
                external_group_id,
                underlay_group_id,
                tag,
                members,
            } => writeln!(
                &mut tw,
                "{}\t{}\t{}\t{}\t{}\t{}",
                group_ip,
                GroupKind::Underlay,
                external_group_id,
                underlay_group_id,
                tag,
                MembersSummary(members),
            )?,
            types::MulticastGroupResponse::External {
                group_ip,
                external_group_id,
                tag,
                internal_forwarding,
                external_forwarding,
                sources,
            } => writeln!(
                &mut tw,
                "{}\t{}\t{}\t-\t{}\t{}",
                group_ip,
                GroupKind::External,
                external_group_id,
                tag,
                ExternalSummary {
                    internal_forwarding,
                    external_forwarding,
                    sources: sources.as_deref(),
                },
            )?,
        }
    }

    tw.flush()?;
    Ok(())
}

async fn multicast_add(client: &Client, args: AddArgs) -> anyhow::Result<()> {
    let AddArgs {
        group_ip,
        underlay,
        members,
        inner_mac,
        vni,
        vlan,
        sources,
        tag,
    } = args;
    let tag = tag_or_client_default(client, tag)?;
    let source_entries =
        sources.into_iter().map(SourceEntry::Exact).collect::<Vec<_>>();
    let sources = SourceFilter::from_entries(group_ip, Some(&source_entries))?;
    let membership = members
        .into_iter()
        .map(|m| types::MulticastGroupMember {
            port_id: m.link.port_id,
            link_id: m.link.link_id,
            direction: m.direction,
        })
        .collect::<Vec<_>>();

    let hints =
        PairHints { swadm: Swadm(client), group_ip, underlay, tag: &tag };
    let plan = plan_add(client, &hints, &membership).await?;
    if plan == AddPlan::CreatePair {
        let entry = types::MulticastGroupCreateUnderlayEntry {
            group_ip: underlay,
            tag: Some(String::from(tag.clone())),
            members: membership,
        };
        client.multicast_group_create_underlay(&entry).await.with_context(
            || format!("failed to create underlay multicast group {underlay}"),
        )?;
    }

    let external = types::MulticastGroupUpdateExternalEntry {
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: types::ExternalNatTarget {
                internal_ip: underlay,
                inner_mac: inner_mac.into(),
                vni,
            },
        },
        external_forwarding: types::ExternalForwarding { vlan_id: vlan },
        sources: Some(match sources.exact_sources() {
            Some(sources) => sources
                .iter()
                .map(|source| types::IpSrc::Exact(source.ip()))
                .collect(),
            None => vec![types::IpSrc::Any],
        }),
    };
    upsert_external(client, group_ip, &tag, external, plan)
        .await
        .with_context(|| hints.add_external_failed(plan))
}

async fn upsert_external(
    client: &Client,
    group_ip: ExternalMulticastIp,
    tag: &MulticastTag,
    external: types::MulticastGroupUpdateExternalEntry,
    plan: AddPlan,
) -> Result<(), dpd_client::Error<types::Error>> {
    match plan {
        AddPlan::CreatePair | AddPlan::CreateExternal => {
            let entry = types::MulticastGroupCreateExternalEntry {
                group_ip,
                tag: Some(String::from(tag.clone())),
                internal_forwarding: external.internal_forwarding,
                external_forwarding: external.external_forwarding,
                sources: external.sources,
            };
            client.multicast_group_create_external(&entry).await
        }
        AddPlan::UpdateExternal => {
            client
                .multicast_group_update_external(&group_ip, tag, &external)
                .await
        }
    }
    .map(|_| ())
}

/// Delete a group.
///
/// Note: a 404 counts as deleted.
async fn delete_if_present(
    client: &Client,
    group_ip: IpAddr,
    tag: &MulticastTag,
) -> Result<(), dpd_client::Error<types::Error>> {
    match client.multicast_group_delete(&group_ip, tag).await {
        Err(e) if is_not_found(&e) => Ok(()),
        res => res.map(|_| ()),
    }
}

fn has_error_code(err: &dpd_client::Error<types::Error>, code: &str) -> bool {
    matches!(
        err,
        dpd_client::Error::ErrorResponse(response)
            if response.error_code.as_deref() == Some(code)
    )
}

fn is_not_found(err: &dpd_client::Error<types::Error>) -> bool {
    err.status() == Some(reqwest::StatusCode::NOT_FOUND)
}

fn underlay_for_delete(
    group_ip: ExternalMulticastIp,
    group: types::MulticastGroupResponse,
    tag: &MulticastTag,
) -> anyhow::Result<UnderlayMulticastIpv6> {
    match group {
        types::MulticastGroupResponse::External {
            internal_forwarding,
            tag: group_tag,
            ..
        } => {
            anyhow::ensure!(
                group_tag == tag.as_ref(),
                "external multicast group {group_ip} has tag {group_tag}, not \
                 {tag}"
            );

            Ok(internal_forwarding.nat_target.internal_ip)
        }
        types::MulticastGroupResponse::Underlay { .. } => {
            anyhow::bail!("multicast group {group_ip} is not an external group")
        }
    }
}

fn validate_underlay_for_delete(
    underlay: UnderlayMulticastIpv6,
    group: types::MulticastGroupResponse,
    tag: &MulticastTag,
) -> anyhow::Result<()> {
    let underlay_tag = match group {
        types::MulticastGroupResponse::Underlay { tag, .. } => tag,
        types::MulticastGroupResponse::External { .. } => {
            anyhow::bail!(
                "multicast group {underlay} is not an underlay group"
            );
        }
    };

    anyhow::ensure!(
        underlay_tag == tag.as_ref(),
        "underlay multicast group {underlay} has tag {underlay_tag}, not {tag}"
    );
    Ok(())
}

async fn multicast_del(
    client: &Client,
    addr: GroupAddr,
    tag: MulticastTag,
    underlay_only: bool,
    known_underlay: Option<UnderlayMulticastIpv6>,
) -> anyhow::Result<()> {
    let group_ip = match (addr, underlay_only) {
        (GroupAddr::Underlay(underlay), true) => {
            return delete_if_present(client, underlay.into(), &tag)
                .await
                .with_context(|| {
                    format!("failed to delete multicast group {underlay}")
                });
        }
        (GroupAddr::External(group_ip), true) => anyhow::bail!(
            "cannot use --underlay-only with external multicast group \
             {group_ip}"
        ),
        (GroupAddr::Underlay(underlay), false) => anyhow::bail!(
            "{underlay} is an underlay group; delete the external group that \
             maps to it"
        ),
        (GroupAddr::External(group_ip), false) => group_ip,
    };

    let (underlay, external_found) =
        match (find_group(client, group_ip.into()).await?, known_underlay) {
            (Some(external_group), known) => {
                let target =
                    underlay_for_delete(group_ip, external_group, &tag)?;
                if let Some(underlay) = known {
                    anyhow::ensure!(
                        underlay == target,
                        "external group {group_ip} targets underlay group \
                         {target}, not {underlay}"
                    );
                }
                (target, true)
            }
            (None, Some(underlay)) => (underlay, false),
            (None, None) => return Ok(()),
        };
    if let Some(group) = find_group(client, underlay.into()).await? {
        validate_underlay_for_delete(underlay, group, &tag)?;
    }

    let hints =
        PairHints { swadm: Swadm(client), group_ip, underlay, tag: &tag };
    if external_found {
        delete_if_present(client, group_ip.into(), &tag)
            .await
            .with_context(|| hints.del_failed(PairPart::External))?;
    }
    match delete_if_present(client, underlay.into(), &tag).await {
        Err(e)
            if has_error_code(
                &e,
                dpd_client::MCAST_GROUP_REFERENCED_ERROR_CODE,
            ) =>
        {
            Err(e).with_context(|| {
                format!(
                    "external multicast group {group_ip} is gone, but \
                     underlay multicast group {underlay} is the NAT target \
                     of another external group"
                )
            })
        }
        deleted => {
            deleted.with_context(|| hints.del_failed(PairPart::Underlay))
        }
    }
}

async fn find_group(
    client: &Client,
    group_ip: IpAddr,
) -> anyhow::Result<Option<types::MulticastGroupResponse>> {
    match lookup_group(client, group_ip).await {
        Ok(group) => Ok(Some(group)),
        Err(e)
            if e.downcast_ref::<dpd_client::Error<types::Error>>()
                .is_some_and(is_not_found) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

async fn lookup_group(
    client: &Client,
    group_ip: IpAddr,
) -> anyhow::Result<types::MulticastGroupResponse> {
    let err = match client.multicast_group_get(&group_ip).await {
        Ok(group) => return Ok(group.into_inner()),
        Err(err) => err,
    };

    if has_error_code(&err, dpd_client::MCAST_REPAIR_PENDING_ERROR_CODE) {
        let mut groups = client.multicast_groups_list_stream(None);
        while let Some(group) = groups.try_next().await.with_context(|| {
            format!("failed to list multicast groups to find {group_ip}")
        })? {
            let addr = self::group_ip(&group);

            if addr == group_ip {
                return Ok(group);
            }

            if addr > group_ip {
                break;
            }
        }
    }

    Err(err)
        .with_context(|| format!("failed to get multicast group {group_ip}"))
}

async fn multicast_get(
    client: &Client,
    group: GroupAddr,
) -> anyhow::Result<()> {
    let group_ip = IpAddr::from(group);
    let group = client
        .multicast_group_get(&group_ip)
        .await
        .with_context(|| format!("failed to get multicast group {group_ip}"))?
        .into_inner();

    let mut tw = TabWriter::new(stdout());
    match group {
        types::MulticastGroupResponse::Underlay {
            group_ip,
            external_group_id,
            underlay_group_id,
            tag,
            members,
        } => {
            writeln!(&mut tw, "Group IP:\t{group_ip}")?;
            writeln!(&mut tw, "Kind:\t{}", GroupKind::Underlay)?;
            writeln!(&mut tw, "External group ID:\t{external_group_id}")?;
            writeln!(&mut tw, "Underlay group ID:\t{underlay_group_id}")?;
            writeln!(&mut tw, "Tag:\t{tag}")?;
            writeln!(&mut tw, "Members:")?;
            if members.is_empty() {
                writeln!(&mut tw, "  (none)")?;
            }
            for member in &members {
                writeln!(&mut tw, "  {}", MemberLabel(member))?;
            }
        }
        types::MulticastGroupResponse::External {
            group_ip,
            external_group_id,
            tag,
            internal_forwarding,
            external_forwarding,
            sources,
        } => {
            writeln!(&mut tw, "Group IP:\t{group_ip}")?;
            writeln!(&mut tw, "Kind:\t{}", GroupKind::External)?;
            writeln!(&mut tw, "External group ID:\t{external_group_id}")?;
            writeln!(&mut tw, "Tag:\t{tag}")?;
            let nat_target = &internal_forwarding.nat_target;
            writeln!(
                &mut tw,
                "NAT target:\t{} (mac {}, vni {})",
                nat_target.internal_ip,
                nat_target.inner_mac,
                nat_target.vni.as_u32(),
            )?;
            match external_forwarding.vlan_id {
                Some(v) => writeln!(&mut tw, "VLAN:\t{v}")?,
                None => writeln!(&mut tw, "VLAN:\t(none)")?,
            }
            writeln!(
                &mut tw,
                "Sources:\t{}",
                SourcesSummary(sources.as_deref())
            )?;
        }
    }

    tw.flush()?;
    Ok(())
}

pub async fn multicast_cmd(
    client: &Client,
    cmd: Multicast,
) -> anyhow::Result<()> {
    match cmd {
        Multicast::List { tag, kind } => {
            multicast_list(client, tag, kind).await
        }
        Multicast::Get { group_ip } => multicast_get(client, group_ip).await,
        Multicast::Add(args) => multicast_add(client, args).await,
        Multicast::Del { group_ip, tag, underlay_only, underlay } => {
            let tag = tag_or_client_default(client, tag)?;
            multicast_del(client, group_ip, tag, underlay_only, underlay).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn external_group(
        tag: &str,
    ) -> anyhow::Result<types::MulticastGroupResponse> {
        Ok(types::MulticastGroupResponse::External {
            group_ip: "232.123.45.99".parse()?,
            external_group_id: 65534_u16,
            tag: tag.to_string(),
            internal_forwarding: types::ExternalInternalForwarding {
                nat_target: types::ExternalNatTarget {
                    internal_ip: "ff04::1".parse()?,
                    inner_mac: "11:22:33:44:55:66".parse::<MacAddr>()?.into(),
                    vni: Vni::new(77)?,
                },
            },
            external_forwarding: types::ExternalForwarding {
                vlan_id: Some(10),
            },
            sources: Some(vec![types::IpSrc::Exact("10.0.0.1".parse()?)]),
        })
    }

    fn underlay_group(
        tag: &str,
    ) -> anyhow::Result<types::MulticastGroupResponse> {
        Ok(types::MulticastGroupResponse::Underlay {
            group_ip: "ff04::1".parse()?,
            external_group_id: 65534_u16,
            underlay_group_id: 65533_u16,
            tag: tag.to_string(),
            members: vec![],
        })
    }

    #[test]
    fn group_addr_parses_underlay_and_external() -> anyhow::Result<()> {
        for addr in ["ff04::1", "ff04::ffff:1"] {
            assert!(matches!(addr.parse()?, GroupAddr::Underlay(_)), "{addr}");
        }

        for addr in ["232.123.45.99", "224.1.2.3", "ff0e::1", "ff04:0:0:1::1"] {
            assert!(matches!(addr.parse()?, GroupAddr::External(_)), "{addr}");
        }

        for addr in ["10.0.0.1", "ff02::1", "not-an-ip"] {
            addr.parse::<GroupAddr>()
                .expect_err("non-group addresses should be rejected");
        }
        Ok(())
    }

    #[tokio::test]
    async fn add_validates_sources_before_underlay() -> anyhow::Result<()> {
        use dpd_types::mcast::MulticastGroupCreateExternalError;

        let client = Client::new_with_client(
            "http://127.0.0.1:0",
            reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(1))
                .build()?,
            dpd_client::ClientState {
                tag: "test_tag".to_string(),
                log: slog::Logger::root(slog::Discard, slog::o!()),
            },
        );

        for (group, source) in [
            ("232.123.45.99", None),
            ("ff3e::8000:1234", None),
            ("224.1.2.3", Some("2001:db8::1")),
            ("ff0e::1", Some("10.0.0.1")),
            ("232.123.45.99", Some("2001:db8::1")),
            ("ff3e::8000:1234", Some("10.0.0.1")),
        ] {
            let group_ip: ExternalMulticastIp = group.parse()?;
            let source = source
                .map(|source| source.parse::<ExactSource>())
                .transpose()?;
            let expected = match source {
                Some(source) => {
                    MulticastGroupCreateExternalError::SourceFamilyMismatch {
                        source_ip: source.ip(),
                        group: group_ip.into(),
                    }
                }
                None => MulticastGroupCreateExternalError::SsmRequiresSources(
                    group_ip.into(),
                ),
            };
            let err = multicast_add(
                &client,
                AddArgs {
                    group_ip,
                    underlay: "ff04::1".parse()?,
                    members: vec![],
                    inner_mac: "11:22:33:44:55:66".parse()?,
                    vni: Vni::new(77)?,
                    vlan: None,
                    sources: source.into_iter().collect(),
                    tag: None,
                },
            )
            .await
            .expect_err("invalid sources should fail before creating a group");

            assert_eq!(
                err.downcast_ref::<MulticastGroupCreateExternalError>(),
                Some(&expected),
                "{group} with source {source:?}: {err:#}",
            );
        }
        Ok(())
    }

    #[test]
    fn delete_external_requires_matching_tag() -> anyhow::Result<()> {
        let group_ip = "232.123.45.99".parse()?;
        underlay_for_delete(
            group_ip,
            external_group("other_tag")?,
            &"test_tag".parse()?,
        )
        .expect_err("a mismatched external tag should prevent deletion");
        Ok(())
    }

    #[test]
    fn delete_external_rejects_underlay_response() -> anyhow::Result<()> {
        let group_ip = "232.123.45.99".parse()?;
        underlay_for_delete(
            group_ip,
            underlay_group("test_tag")?,
            &"test_tag".parse()?,
        )
        .expect_err("an external address resolving to an underlay group");
        Ok(())
    }

    #[test]
    fn delete_pair_validates_underlay() -> anyhow::Result<()> {
        let group_ip = "232.123.45.99".parse()?;
        let underlay: UnderlayMulticastIpv6 = "ff04::1".parse()?;
        let tag: MulticastTag = "test_tag".parse()?;
        assert_eq!(
            underlay_for_delete(group_ip, external_group("test_tag")?, &tag)?,
            underlay
        );
        validate_underlay_for_delete(
            underlay,
            underlay_group("test_tag")?,
            &tag,
        )?;

        validate_underlay_for_delete(
            underlay,
            underlay_group("other_tag")?,
            &tag,
        )
        .expect_err("a mismatched underlay tag should prevent deletion");

        validate_underlay_for_delete(
            underlay,
            external_group("test_tag")?,
            &tag,
        )
        .expect_err("pair deletion should require an underlay group");
        Ok(())
    }

    #[tokio::test]
    async fn del_missing_external_targets_underlay() -> anyhow::Result<()> {
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let client = Client::new_with_client(
            &format!("http://{}", listener.local_addr()?),
            reqwest::Client::builder().no_proxy().build()?,
            dpd_client::ClientState {
                tag: "cli".to_string(),
                log: slog::Logger::root(slog::Discard, slog::o!()),
            },
        );
        let body = r#"{"message":"group not found","request_id":"test"}"#;
        let not_found = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let serve = async {
            for request in [
                "GET /multicast/groups/232.123.45.99 HTTP/1.1",
                "GET /multicast/groups/ff04::1 HTTP/1.1",
                "DELETE /multicast/groups/ff04::1?tag=cli HTTP/1.1",
            ] {
                let (stream, _) = listener.accept().await?;
                let mut stream = BufReader::new(stream);
                let mut headers = (&mut stream).lines();
                let request_line = headers.next_line().await?;
                assert_eq!(request_line.as_deref(), Some(request));
                while let Some(header) = headers.next_line().await? {
                    if header.is_empty() {
                        break;
                    }
                }
                stream.get_mut().write_all(not_found.as_bytes()).await?;
            }
            Ok::<(), anyhow::Error>(())
        };
        let delete = multicast_del(
            &client,
            "232.123.45.99".parse()?,
            "cli".parse()?,
            false,
            Some("ff04::1".parse()?),
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::try_join!(serve, delete)
        })
        .await??;
        Ok(())
    }

    #[test]
    fn recovery_hints_output() -> anyhow::Result<()> {
        let tag: MulticastTag = "cli".parse()?;
        let default =
            format!("http://localhost:{}", dpd_client::default_port());
        let mut output = String::new();
        for url in [default.as_str(), "http://[::1]:12224"] {
            let client = Client::new(
                url,
                dpd_client::ClientState {
                    tag: "test_tag".to_string(),
                    log: slog::Logger::root(slog::Discard, slog::o!()),
                },
            )?;
            let hints = PairHints {
                swadm: Swadm(&client),
                group_ip: "232.123.45.99".parse()?,
                underlay: "ff04::1".parse()?,
                tag: &tag,
            };
            for hint in [
                hints.add_external_failed(AddPlan::CreatePair),
                hints.add_external_failed(AddPlan::CreateExternal),
                hints.add_external_failed(AddPlan::UpdateExternal),
                hints.other_members(&[]),
                hints.missing_underlay(),
                hints.del_failed(PairPart::External),
                hints.del_failed(PairPart::Underlay),
            ] {
                output.push_str(&hint);
                output.push('\n');
            }
        }
        expectorate::assert_contents(
            "tests/cli/expect/multicast_recovery_hints.txt",
            &output,
        );
        Ok(())
    }

    #[test]
    fn member_arg_parses_direction() -> anyhow::Result<()> {
        let member: MemberArg = "int0/0:external".parse()?;
        assert!(matches!(member.direction, types::Direction::External));
        let member: MemberArg = "int0/0:underlay".parse()?;
        assert!(matches!(member.direction, types::Direction::Underlay));
        Ok(())
    }

    #[test]
    fn member_arg_rejects_bad_input() {
        "int0/0".parse::<MemberArg>().expect_err("a member needs a direction");
        "int0/0:sideways"
            .parse::<MemberArg>()
            .expect_err("direction must be underlay or external");
    }

    mod proptests {
        use std::net::{Ipv4Addr, Ipv6Addr};

        use dpd_types_versions::latest::mcast::{UnicastAddrV4, UnicastAddrV6};
        use dpd_types_versions::testing::{
            ipv4_asm_group_strategy, ipv4_ssm_group_strategy,
            ipv6_asm_group_strategy, ipv6_ssm_group_strategy,
        };
        use proptest::prelude::*;

        use super::*;

        fn external_group_strategy() -> impl Strategy<Value = IpAddr> {
            prop_oneof![
                ipv4_asm_group_strategy().prop_map(IpAddr::V4),
                ipv4_ssm_group_strategy().prop_map(IpAddr::V4),
                ipv6_asm_group_strategy().prop_map(IpAddr::V6),
                ipv6_ssm_group_strategy().prop_map(IpAddr::V6),
            ]
        }

        fn unicast_source_strategy() -> impl Strategy<Value = IpAddr> {
            prop_oneof![
                any::<UnicastAddrV4>().prop_map(IpAddr::from),
                any::<UnicastAddrV6>().prop_map(IpAddr::from),
            ]
        }

        fn port_strategy() -> impl Strategy<Value = String> {
            prop_oneof![
                Just("int0".to_string()),
                (0u8..32).prop_map(|n| format!("rear{n}")),
                (0u8..32).prop_map(|n| format!("qsfp{n}")),
            ]
        }

        proptest! {
            #[test]
            fn group_addr_parses_external_groups(
                addr in external_group_strategy(),
            ) {
                let parsed: GroupAddr = addr.to_string().parse().unwrap();
                prop_assert!(matches!(parsed, GroupAddr::External(_)));
                prop_assert_eq!(IpAddr::from(parsed), addr);
                prop_assert_eq!(parsed.to_string(), addr.to_string());
            }

            #[test]
            fn group_addr_parses_underlay_groups(
                underlay in any::<UnderlayMulticastIpv6>(),
            ) {
                let addr = IpAddr::from(underlay);
                let parsed: GroupAddr = addr.to_string().parse().unwrap();
                prop_assert!(matches!(parsed, GroupAddr::Underlay(_)));
                prop_assert_eq!(IpAddr::from(parsed), addr);
                prop_assert_eq!(parsed.to_string(), addr.to_string());
            }

            #[test]
            fn group_addr_rejects_unicast(addr in unicast_source_strategy()) {
                prop_assert!(addr.to_string().parse::<GroupAddr>().is_err());
            }

            #[test]
            fn member_arg_parses(
                port in port_strategy(),
                link in 0u8..8,
                external in any::<bool>(),
            ) {
                let direction = if external { "external" } else { "underlay" };
                let member: MemberArg =
                    format!("{port}/{link}:{direction}").parse().unwrap();
                prop_assert_eq!(member.link.port_id.to_string(), port);
                prop_assert_eq!(*member.link.link_id, link);
                prop_assert_eq!(
                    member.direction.to_string(),
                    direction
                );
            }
        }

        #[test]
        fn group_addr_rejects_unspecified() {
            for addr in [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ] {
                addr.to_string()
                    .parse::<GroupAddr>()
                    .expect_err("unspecified addresses are not groups");
            }
        }
    }
}
