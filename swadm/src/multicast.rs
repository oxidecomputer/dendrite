// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Inspection, creation, and deletion of the multicast groups programmed on
//! the switch.
//!
//! Each `add` creates both an external group and its underlay group. By
//! default, both groups get a fresh `cli-{uuid}` pair tag. `del` resets a
//! generated pair tag, deleting all groups with that given tag, even when you
//! pass it with `--tag`. With a shared tag like `oxide-demo`, for example,
//! `del` checks both tags and deletes the external group before its associated
//! underlay.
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
//! retry the underlay deletion:
//!
//! ```text
//! $ swadm multicast del ff04::1 --underlay-only -t oxide-demo
//! ```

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
    /// that it maps to (1:1).
    Add(AddArgs),
    /// Delete an external multicast group as well as the underlay group that
    /// it maps to, or just the unreferenced underlay group with
    /// --underlay-only.
    Del {
        /// External group address (IPv4, or IPv6 outside `ff04::/64`), or
        /// an underlay address with --underlay-only.
        group_ip: GroupAddr,
        /// The tag the groups were created with; defaults to the group's tag
        /// when `add` generated it (`cli-{uuid}`).
        #[clap(short = 't', long)]
        tag: Option<MulticastTag>,
        /// Delete only an unreferenced underlay group.
        #[clap(long)]
        underlay_only: bool,
    },
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// External group address (IPv4, or IPv6 outside `ff04::/64`).
    group_ip: ExternalMulticastIp,
    /// Underlay group address, within the underlay subnet `ff04::/64`.
    #[clap(short = 'i', long)]
    underlay: UnderlayMulticastIpv6,
    /// Member described as `port/link:direction`, where direction is underlay
    /// or external.
    ///
    /// Repeat for each member. Omit it to create the underlay group with zero
    /// membership (dpd will not replicate anything for the pair).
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
    /// Tag to create both groups with; defaults to a new `cli-{uuid}` tag
    /// unique to this pair. Tags starting with `cli-` and tags in Omicron's
    /// `{uuid}:{multicast_ip}` format are rejected.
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

/// Prefix of the pair tag that `add` generates by default.
const PAIR_TAG_PREFIX: &str = "cli-";

fn new_pair_tag() -> MulticastTag {
    format!("{PAIR_TAG_PREFIX}{}", uuid::Uuid::new_v4())
        .parse()
        .expect("cli-{uuid} is a valid multicast tag")
}

fn is_pair_tag(tag: &str) -> bool {
    tag.strip_prefix(PAIR_TAG_PREFIX).is_some_and(|id| {
        uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id)
    })
}

/// If a `tag` has Omicron's `{uuid}:{multicast_ip}` format.
///
/// `add` reserves this format for Omicron because Nexus's multicast
/// reconciler uses it to find and remove orphaned multicast groups.
fn is_omicron_tag(tag: &str) -> bool {
    let Some((id, ip)) = tag.split_once(':') else {
        return false;
    };
    let (Ok(id), Ok(ip)) = (uuid::Uuid::parse_str(id), ip.parse::<IpAddr>())
    else {
        return false;
    };
    ip.is_multicast() && tag == format!("{id}:{ip}")
}

/// The tag to delete `group` with: `tag` if given or else the group's tag
/// when `add` generated it.
fn tag_for_delete(
    group: &types::MulticastGroupResponse,
    tag: Option<MulticastTag>,
) -> anyhow::Result<MulticastTag> {
    if let Some(tag) = tag {
        return Ok(tag);
    }
    let group_tag = group_tag(group);
    anyhow::ensure!(
        is_pair_tag(group_tag),
        "multicast group {} has tag {group_tag}, which swadm did not \
         generate; pass it with --tag",
        group_ip(group),
    );
    Ok(group_tag.parse()?)
}

/// Delete all groups with this `cli-{uuid}` pair tag, external groups first.
async fn reset_pair(
    client: &Client,
    tag: &MulticastTag,
    group_ip: ExternalMulticastIp,
) -> anyhow::Result<()> {
    client.multicast_reset_by_tag(tag).await.map(|_| ()).with_context(|| {
        pair_cleanup_hint(
            client,
            tag,
            group_ip,
            format_args!("failed to remove the groups with tag {tag}."),
        )
    })
}

const UNCONFIRMED_CREATE_MESSAGE: &str =
    "dpd may still complete the create request after cleanup.";

fn pair_cleanup_hint(
    client: &Client,
    tag: &MulticastTag,
    group_ip: ExternalMulticastIp,
    message: impl fmt::Display,
) -> String {
    let swadm = Swadm(client);
    format!(
        "{message} Check `{swadm} multicast list --tag={tag}`. If {group_ip} \
         is listed, retry with `{swadm} multicast del {group_ip} \
         --tag={tag}`. If only an underlay group remains, pass its address \
         to `{swadm} multicast del` with `--underlay-only --tag={tag}`"
    )
}

/// The `swadm` invocation, with `--host` and `--port`, that reaches the same
/// dpd as `client` in printed recovery commands.
struct Swadm<'a>(&'a Client);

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

fn parse_vlan(s: &str) -> Result<u16, String> {
    s.parse()
        .ok()
        .filter(|&id| common::network::validate_vlan(id).is_ok())
        .ok_or_else(|| format!("'{s}' is invalid; VLAN IDs are 1-4094"))
}

fn write_joined<T: fmt::Display>(
    f: &mut fmt::Formatter<'_>,
    sep: &str,
    items: impl IntoIterator<Item = T>,
) -> fmt::Result {
    items.into_iter().enumerate().try_for_each(|(i, item)| {
        if i > 0 {
            f.write_str(sep)?;
        }
        write!(f, "{item}")
    })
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
        write_joined(f, " ", self.0.iter().map(MemberLabel))
    }
}

struct SourcesSummary<'a>(Option<&'a [types::IpSrc]>);

impl fmt::Display for SourcesSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(sources) if !sources.is_empty() => write_joined(
                f,
                ",",
                sources.iter().map(|source| match source {
                    types::IpSrc::Exact(ip) => ip.to_string(),
                    types::IpSrc::Any => "any".to_string(),
                }),
            ),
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

/// Create both an underlay group and its associated external group with a
/// shared tag.
///
/// # Cleanup
///
/// By default, `add` assigns a fresh `cli-{uuid}` pair tag and resets that
/// tag if either create fails. A reset deletes all groups with the given tag.
/// dpd deletes external groups first, which means that a reset failing partway
/// could leave both groups or only the underlay intact. The cases below apply
/// to explicit tags.
///
/// If dpd reports a rollback failure on underlay creation, it kept the group
/// for repair, and `add` attempts to delete it. If there was no dpd response,
/// the underlay may have existed before this command, so `add` does not
/// delete it.
///
/// If external group creation fails, `add` attempts to delete the underlay
/// group. When dpd reports a rollback failure, it retained the external
/// group for repair and `add` attempts to delete that group first. Cleanup
/// stops if this deletion fails outright.
///
/// When the creation outcome is unknown, `add` doesn't affect the external
/// group at all. Another client may have created it with the same tag and NAT
/// target. dpd rejects the underlay DELETE while any external group
/// references it.
///
/// When cleanup fails, the command reports the creation and cleanup errors.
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
    if let Some(tag) = &tag {
        anyhow::ensure!(
            !tag.as_ref().starts_with(PAIR_TAG_PREFIX),
            "tags starting with {PAIR_TAG_PREFIX} are reserved for the tags \
             swadm generates; omit --tag to get one"
        );
        anyhow::ensure!(
            !is_omicron_tag(tag.as_ref()),
            "tag {tag} uses the format reserved for Omicron multicast groups"
        );
    }
    let generated = tag.is_none();
    let tag = tag.unwrap_or_else(new_pair_tag);
    let source_entries =
        sources.into_iter().map(SourceEntry::Exact).collect::<Vec<_>>();
    let sources = SourceFilter::from_entries(group_ip, Some(&source_entries))?;
    let underlay_entry = types::MulticastGroupCreateUnderlayEntry {
        group_ip: underlay,
        tag: Some(String::from(tag.clone())),
        members: members
            .into_iter()
            .map(|m| types::MulticastGroupMember {
                port_id: m.link.port_id,
                link_id: m.link.link_id,
                direction: m.direction,
            })
            .collect(),
    };

    let underlay_context =
        || format!("failed to create underlay multicast group {underlay}");

    if let Err(err) =
        client.multicast_group_create_underlay(&underlay_entry).await
    {
        let failure = CreationFailure::from(&err);
        let err = anyhow::Error::new(err);
        if generated {
            let cleanup = reset_pair(client, &tag, group_ip).await;
            let err = err.context(underlay_context());
            let err = if failure == CreationFailure::Unknown && cleanup.is_ok()
            {
                err.context(pair_cleanup_hint(
                    client,
                    &tag,
                    group_ip,
                    UNCONFIRMED_CREATE_MESSAGE,
                ))
            } else {
                err
            };
            return Err(with_cleanup_failure(err, cleanup));
        }
        return Err(match failure {
            CreationFailure::Retained => {
                let err = err.context(underlay_context());
                let cleanup = remove_underlay(client, underlay, &tag).await;
                with_cleanup_failure(err, cleanup)
            }
            CreationFailure::Unknown => {
                let swadm = Swadm(client);
                err.context(format!(
                    "{}. dpd may have created underlay group {underlay}, or it \
                 existed before this add. If it did not exist before and \
                 `{swadm} multicast list` shows it with tag {tag} and no \
                 external group with nat={underlay}, remove it with \
                 `{swadm} multicast del {underlay} --underlay-only \
                 --tag={tag}`",
                    underlay_context()
                ))
            }
            CreationFailure::NotRetained => err.context(underlay_context()),
        });
    }

    let external_entry = types::MulticastGroupCreateExternalEntry {
        group_ip,
        tag: Some(String::from(tag.clone())),
        internal_forwarding: types::ExternalInternalForwarding {
            nat_target: types::ExternalNatTarget {
                internal_ip: underlay,
                inner_mac: inner_mac.into(),
                vni,
            },
        },
        external_forwarding: types::ExternalForwarding { vlan_id: vlan },
        sources: sources.exact_sources().map(|sources| {
            sources
                .iter()
                .map(|source| types::IpSrc::Exact(source.ip()))
                .collect()
        }),
    };

    let created = client.multicast_group_create_external(&external_entry).await;

    if let Err(err) = created {
        let failure = CreationFailure::from(&err);
        let err = anyhow::Error::new(err);
        let rollback = if generated {
            reset_pair(client, &tag, group_ip).await
        } else {
            multicast_add_rollback(client, failure, group_ip, underlay, &tag)
                .await
        };
        let err = err.context(format!(
            "failed to create external multicast group {group_ip}"
        ));
        let err = if generated
            && failure == CreationFailure::Unknown
            && rollback.is_ok()
        {
            err.context(pair_cleanup_hint(
                client,
                &tag,
                group_ip,
                UNCONFIRMED_CREATE_MESSAGE,
            ))
        } else {
            err
        };
        return Err(with_cleanup_failure(err, rollback));
    }
    Ok(())
}

fn with_cleanup_failure(
    err: anyhow::Error,
    cleanup: anyhow::Result<()>,
) -> anyhow::Error {
    match cleanup {
        Ok(()) => err,
        Err(cleanup) => {
            anyhow::anyhow!("{err:#}\nCleanup also failed ({cleanup:#})")
        }
    }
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
        deleted => deleted.map(|_| ()),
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

/// Whether a failed creation left the group on the switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreationFailure {
    /// dpd rejected the request without keeping the group.
    NotRetained,
    /// After rollback failed, dpd retained the group and marked it for pending
    /// repair.
    Retained,
    /// No dpd error response arrived, so the group may or may not exist.
    Unknown,
}

impl From<&dpd_client::Error<types::Error>> for CreationFailure {
    fn from(err: &dpd_client::Error<types::Error>) -> Self {
        match err {
            _ if has_error_code(
                err,
                dpd_client::ROLLBACK_FAILURE_ERROR_CODE,
            ) =>
            {
                Self::Retained
            }
            dpd_client::Error::ErrorResponse(_)
            | dpd_client::Error::InvalidRequest(_) => Self::NotRetained,
            _ => Self::Unknown,
        }
    }
}

async fn multicast_add_rollback(
    client: &Client,
    failure: CreationFailure,
    group_ip: ExternalMulticastIp,
    underlay: UnderlayMulticastIpv6,
    tag: &MulticastTag,
) -> anyhow::Result<()> {
    let swadm = Swadm(client);
    if failure == CreationFailure::Retained {
        delete_if_present(client, group_ip.into(), tag).await.with_context(
            || {
                format!(
                    "could not confirm removal of external group {group_ip} \
                     (NAT target {underlay}). Check `{swadm} multicast list` \
                     before retrying cleanup"
                )
            },
        )?;
    }

    match delete_if_present(client, underlay.into(), tag).await {
        Err(e)
            if has_error_code(
                &e,
                dpd_client::MCAST_GROUP_REFERENCED_ERROR_CODE,
            ) =>
        {
            Err(e).with_context(|| {
                format!(
                    "cannot remove underlay group {underlay} while an \
                     external group references it. Check \
                     `{swadm} multicast list` for groups with nat={underlay} \
                     before retrying cleanup"
                )
            })
        }
        removed => removed.with_context(|| {
            format!(
                "could not confirm removal of underlay group {underlay}. \
                 If it still exists, retry with `{swadm} multicast del \
                 {underlay} --underlay-only --tag={tag}`"
            )
        }),
    }
}

async fn remove_underlay(
    client: &Client,
    underlay: UnderlayMulticastIpv6,
    tag: &MulticastTag,
) -> anyhow::Result<()> {
    let swadm = Swadm(client);
    delete_if_present(client, underlay.into(), tag).await.with_context(|| {
        format!(
            "could not confirm removal of underlay group {underlay}. If it \
             still exists, retry with `{swadm} multicast del {underlay} \
             --underlay-only --tag={tag}`"
        )
    })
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
                "tag mismatch for multicast group {group_ip}: given {tag}, \
                 group has {group_tag}"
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
        "tag mismatch for underlay multicast group {underlay}: given {tag}, \
         group has {underlay_tag}"
    );
    Ok(())
}

async fn multicast_del(
    client: &Client,
    addr: GroupAddr,
    tag: Option<MulticastTag>,
    underlay_only: bool,
) -> anyhow::Result<()> {
    let group_ip = match (addr, underlay_only) {
        (GroupAddr::Underlay(underlay), true) => {
            let tag = match tag {
                Some(tag) => tag,
                None => tag_for_delete(
                    &lookup_group_for_delete(client, underlay.into()).await?,
                    None,
                )?,
            };
            client
                .multicast_group_delete(&underlay.into(), &tag)
                .await
                .with_context(|| {
                    format!("failed to delete multicast group {underlay}")
                })?;
            return Ok(());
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

    let external_group =
        lookup_group_for_delete(client, group_ip.into()).await?;
    let tag = tag_for_delete(&external_group, tag)?;
    let underlay = underlay_for_delete(group_ip, external_group, &tag)?;

    let pair_tag = is_pair_tag(tag.as_ref());
    match lookup_group_for_delete(client, underlay.into()).await {
        Ok(group) => validate_underlay_for_delete(underlay, group, &tag)?,
        // If the current NAT target is missing, reset can still remove the
        // groups with the pair tag.
        Err(e)
            if pair_tag
                && e.downcast_ref::<dpd_client::Error<types::Error>>()
                    .is_some_and(is_not_found) => {}
        Err(e) => return Err(e),
    }
    if pair_tag {
        return reset_pair(client, &tag, group_ip).await;
    }

    let swadm = Swadm(client);
    client.multicast_group_delete(&group_ip.into(), &tag).await.with_context(
        || {
            format!(
                "failed to delete multicast group {group_ip} (NAT target \
                 {underlay}). If `{swadm} multicast list` no \
                 longer shows {group_ip}, finish with `{swadm} multicast del \
                 {underlay} --underlay-only --tag={tag}`"
            )
        },
    )?;

    client.multicast_group_delete(&underlay.into(), &tag).await.with_context(
        || {
            format!(
                "failed to delete underlay group {underlay}; retry with \
                 `{swadm} multicast del {underlay} --underlay-only \
                 --tag={tag}`"
            )
        },
    )?;
    Ok(())
}

async fn lookup_group_for_delete(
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
        Multicast::Del { group_ip, tag, underlay_only } => {
            multicast_del(client, group_ip, tag, underlay_only).await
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

    #[test]
    fn recovery_cmds_keep_the_endpoint_and_pair_tag() -> anyhow::Result<()> {
        let client = Client::new(
            "http://[::1]:12224",
            dpd_client::ClientState {
                tag: "test_tag".to_string(),
                log: slog::Logger::root(slog::Discard, slog::o!()),
            },
        )?;
        let swadm = Swadm(&client).to_string();
        assert_eq!(swadm, "swadm --host='[::1]' --port 12224");

        let tag = new_pair_tag();
        let group_ip = "232.123.45.99".parse()?;
        let hint = pair_cleanup_hint(
            &client,
            &tag,
            group_ip,
            UNCONFIRMED_CREATE_MESSAGE,
        );
        let delete = format!("{swadm} multicast del {group_ip} --tag={tag}");
        assert!(hint.contains(&delete), "{hint}");
        assert!(
            hint.contains(&format!("--underlay-only --tag={tag}")),
            "{hint}"
        );
        Ok(())
    }

    #[test]
    fn cleanup_failure_reports_creation_error_once() {
        let create =
            anyhow::anyhow!("create cause").context("failed to create group");
        let cleanup =
            anyhow::anyhow!("delete cause").context("failed to delete group");
        let err = with_cleanup_failure(create, Err(cleanup));
        let output = format!("{err:?}");
        assert!(
            output.starts_with(
                "failed to create group: create cause\n\
                 Cleanup also failed (failed to delete group: delete cause)"
            ),
            "{output}"
        );
        assert_eq!(output.matches("failed to create group").count(), 1);
    }

    #[test]
    fn pair_tags_are_recognized() {
        let tag = new_pair_tag();
        assert!(is_pair_tag(tag.as_ref()), "{tag}");
        assert_ne!(new_pair_tag(), tag);

        for tag in [
            "cli",
            "cli-",
            "cli-not-a-uuid",
            "oxide-demo",
            "3fa85f64-5717-4562-b3fc-2c963f66afa6:232.123.45.99",
        ] {
            assert!(!is_pair_tag(tag), "{tag}");
        }
    }

    #[test]
    fn omicron_tags_are_recognized() {
        let id = "3fa85f64-5717-4562-b3fc-2c963f66afa6";
        for ip in ["232.123.45.99", "ff0e::123", "ff02::1"] {
            let tag = format!("{id}:{ip}");
            assert!(is_omicron_tag(&tag), "{tag}");
        }
        for tag in [
            "oxide-demo".to_string(),
            format!("{id}:192.0.2.1"),
            format!("{id}:ff0e:0:0:0:0:0:0:123"),
            format!("{}:232.123.45.99", id.to_ascii_uppercase()),
        ] {
            assert!(!is_omicron_tag(&tag), "{tag}");
        }
    }

    #[test]
    fn delete_tag_requires_a_pair_tag() -> anyhow::Result<()> {
        let pair = new_pair_tag();
        assert_eq!(
            tag_for_delete(&external_group(pair.as_ref())?, None)?,
            pair
        );
        tag_for_delete(&external_group("cli")?, None)
            .expect_err("a shared tag must be passed with --tag");

        let given: MulticastTag = "cli".parse()?;
        assert_eq!(
            tag_for_delete(&external_group("cli")?, Some(given.clone()))?,
            given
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

    fn error_response(
        status: reqwest::StatusCode,
        error_code: Option<&str>,
    ) -> dpd_client::Error<types::Error> {
        dpd_client::Error::ErrorResponse(dpd_client::ResponseValue::new(
            types::Error {
                error_code: error_code.map(str::to_string),
                message: "test".to_string(),
                request_id: "test".to_string(),
            },
            status,
            reqwest::header::HeaderMap::new(),
        ))
    }

    #[test]
    fn external_create_failure_from_responses() {
        let rollback = error_response(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            Some(dpd_client::ROLLBACK_FAILURE_ERROR_CODE),
        );
        assert_eq!(CreationFailure::from(&rollback), CreationFailure::Retained);

        for err in [
            error_response(reqwest::StatusCode::CONFLICT, None),
            error_response(reqwest::StatusCode::BAD_REQUEST, None),
            error_response(
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                Some(dpd_client::MCAST_REPAIR_PENDING_ERROR_CODE),
            ),
            dpd_client::Error::InvalidRequest("unsent".to_string()),
        ] {
            assert_eq!(
                CreationFailure::from(&err),
                CreationFailure::NotRetained,
                "{err:?} must not trigger external group removal"
            );
        }

        assert_eq!(
            CreationFailure::from(&dpd_client::Error::Custom(
                "hook".to_string()
            )),
            CreationFailure::Unknown
        );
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
