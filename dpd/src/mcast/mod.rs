// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Multicast group management and configuration.
//!
//! This is the entrypoint for managing multicast groups, including creating,
//! modifying, and deleting groups.
//!
//! An external group has an ingress NAT entry keyed by just its destination
//! address; the group's optional VLAN only tags egress packet copies. On the
//! sidecar, the NAT target fields are the action parameters. Its `internal_ip`
//! identifies the underlay group, which owns the replication membership.
//!
//! Underlay groups exist in an `ff04::/64` internal block, within the
//! admin-local scope `ff04::/16` ([RFC 7346], [RFC 4291]). A copy to an
//! external member is decapsulated, and picks up a VLAN tag if one is set.
//! Underlay copies keep their Geneve encapsulation.
//!
//! Rack-originated traffic arrives already encapsulated to the underlay
//! address. No external NAT. The `mcast_tag` selects the external replication
//! group, the underlay replication group, or both. Packet copies for
//! `Direction::External` members are decapsulated before delivery.
//!
//! Scope is not carried through to encapsulation. External IPv6 group
//! validation admits every scope except reserved `0x0` and the
//! interface-local `0x1` and link-local `0x2` scopes that a router must not
//! forward past (RFC 4291 §2.7). Each group maps to an `ff04::` (scope-4)
//! underlay address. A scope check on the outer header sees admin-local scope
//! for scope-3, scope-5, and scope-8 external groups, while containment for the
//! NAT path comes from the group's member ports. Any ingress VLAN tag is
//! dropped at NAT ingress encapsulation, and the group's optional VLAN solely
//! tags the external egress packet copies.
//!
//! [RFC 4291]: https://www.rfc-editor.org/rfc/rfc4291.html
//! [RFC 7346]: https://www.rfc-editor.org/rfc/rfc7346.html

use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, Weak},
};

use aal::{AsicError, AsicId, AsicMulticastOps};
use common::network::NatTarget;
use dpd_types::mcast::{
    Direction, ExternalForwarding, ExternalInternalForwarding,
    ExternalMulticastIp, ExternalNatTarget, IpSrc,
    MulticastGroupExternalResponse, MulticastGroupId, MulticastGroupMember,
    MulticastGroupResponse, MulticastGroupUnderlayResponse, SourceFilter,
    UnderlayMulticastIpv6,
};
use nonempty::NonEmpty;
use slog::{debug, error, warn};

use crate::{
    Switch, table,
    table::mcast::{
        mcast_egress::{PortBitmap, decap_port_index},
        mcast_src_filter::Source,
    },
    types::{DpdError, DpdResult, after_unwind},
};

pub(crate) mod api;
mod repair;
mod rollback;

use repair::{
    recover_underlay_after_rollback, repair_external_for_underlay,
    try_underlay_repair,
};
use rollback::{
    DeleteStep, GroupDeleteRollbackContext, GroupUpdateRollbackContext,
};

/// The key identifier for a multicast group, built only from a validated
/// group address.
///
/// The group's "kind" lives in its [`GroupKind`] type (not in the key).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct GroupKey(IpAddr);

impl GroupKey {
    /// Key an external group by its address.
    fn external(ip: ExternalMulticastIp) -> Self {
        Self(ip.into())
    }

    /// Key an underlay group by its `ff04::/64` address.
    fn underlay(ip: UnderlayMulticastIpv6) -> Self {
        Self(IpAddr::V6(ip.into()))
    }

    /// Return the keyed address.
    fn ip(&self) -> IpAddr {
        self.0
    }
}

impl Borrow<IpAddr> for GroupKey {
    fn borrow(&self) -> &IpAddr {
        &self.0
    }
}

/// Inner ID holding a weak handle to the free pool it returns.
#[derive(Debug)]
struct PooledInnerId(MulticastGroupId, Weak<Mutex<Vec<MulticastGroupId>>>);

impl Drop for PooledInnerId {
    /// Only return to free pool if not taken and if the free pool still
    /// exists.
    fn drop(&mut self) {
        if self.0 != 0
            && let Some(free_ids) = self.1.upgrade()
            && let Ok(mut pool) = free_ids.lock()
        {
            pool.push(self.0);
        }
    }
}

/// Reference-counted ID wrapper for a multicast group ID during allocation.
/// Dropping it returns the ID to the free pool, making sure a failed creation
/// does not leak it.
#[derive(Clone, Debug)]
struct PooledGroupId(Arc<PooledInnerId>);

impl PooledGroupId {
    /// Get the underlying group ID value.
    fn id(&self) -> MulticastGroupId {
        self.0.0
    }
}

impl From<PooledInnerId> for PooledGroupId {
    fn from(value: PooledInnerId) -> Self {
        Self(value.into())
    }
}

/// Multicast replication configuration (underlay groups only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MulticastReplicationInfo {
    rid: u16,
    level1_excl_id: u16,
    level2_excl_id: u16,
}

impl MulticastReplicationInfo {
    /// Default level exclusion IDs to 0 for underlay groups
    /// since they can only be configured internally without API calls.
    fn new(rid: MulticastGroupId) -> Self {
        Self { rid, level1_excl_id: 0, level2_excl_id: 0 }
    }
}

/// Represents a multicast group configuration.
///
/// This structure is used to manage multicast groups, including their
/// replication information, forwarding settings, and associated members.
#[derive(Clone, Debug)]
pub(crate) struct MulticastGroup {
    external_pooled_id: PooledGroupId,
    underlay_pooled_id: PooledGroupId,
    /// Tag for validating update/delete requests. Always present and generated
    /// as `{uuid}:{group_ip}` if not provided at creation time.
    pub(crate) tag: String,
    kind: GroupKind,
}

/// The kind of a [`MulticastGroup`]: external or underlay.
///
/// An external group only contains ingress state, including where to NAT,
/// the egress VLAN, and the source filter. Its traffic is encapsulated
/// toward `nat_target`, an underlay group within `ff04::/64`, and that underlay
/// group performs the replication. Therefore, an external group has no
/// [`Replication`] of its own and shares its ASIC group IDs with the underlay
/// group it targets.
///
/// Code that reads or changes replication state (members, bitmaps, the
/// replication table) applies only to [`GroupKind::Underlay`].
#[derive(Clone, Debug)]
enum GroupKind {
    /// A customer-visible overlay multicast group.
    ///
    /// The ingress entry point that NATs inbound traffic to an underlay group.
    External(ExternalGroup),
    /// An underlay group in the internal `ff04::/64` block that drives
    /// replication to its members (subscribers).
    ///
    /// Packet copies to [`Direction::External`] members are decapsulated.
    /// Packet copies to [`Direction::Underlay`] members retain Geneve
    /// encapsulation. The packet's `mcast_tag` selects external replication,
    /// underlay replication, or both (bifurcated replication).
    Underlay(UnderlayGroup),
}

#[derive(Clone, Debug)]
struct ExternalGroup {
    group_ip: ExternalMulticastIp,
    nat_target: ExternalNatTarget,
    vlan_id: Option<u16>,
    sources: SourceFilter,
}

#[derive(Clone, Copy)]
struct External<'a> {
    group: &'a MulticastGroup,
    external: &'a ExternalGroup,
}

impl<'a> External<'a> {
    fn group_ip(self) -> ExternalMulticastIp {
        self.external.group_ip
    }

    fn nat_target(self) -> ExternalNatTarget {
        self.external.nat_target
    }

    fn vlan_id(self) -> Option<u16> {
        self.external.vlan_id
    }

    fn sources(self) -> &'a SourceFilter {
        &self.external.sources
    }
}

#[derive(Clone, Debug)]
struct UnderlayGroup {
    group_ip: UnderlayMulticastIpv6,
    replication: Replication,
}

#[derive(Clone, Copy)]
struct Underlay<'a> {
    group: &'a MulticastGroup,
    underlay: &'a UnderlayGroup,
}

impl<'a> Underlay<'a> {
    fn group_ip(self) -> UnderlayMulticastIpv6 {
        self.underlay.group_ip
    }

    fn replication(self) -> &'a Replication {
        &self.underlay.replication
    }

    fn members(self) -> impl Iterator<Item = &'a MulticastGroupMember> {
        self.underlay.replication.members()
    }

    fn external_group_id(self) -> MulticastGroupId {
        self.group.external_group_id()
    }

    fn underlay_group_id(self) -> MulticastGroupId {
        self.group.underlay_group_id()
    }

    fn group_id(self, direction: Direction) -> MulticastGroupId {
        self.group.group_id(direction)
    }

    fn with_underlay(self, underlay: UnderlayGroup) -> MulticastGroup {
        MulticastGroup {
            external_pooled_id: self.group.external_pooled_id.clone(),
            underlay_pooled_id: self.group.underlay_pooled_id.clone(),
            tag: self.group.tag.clone(),
            kind: GroupKind::Underlay(underlay),
        }
    }
}

/// The replication state of an underlay group.
///
/// An active group has members and owns both a replication entry and a
/// decap bitmap. The bitmap marks external members and is all zeros when
/// every member is underlay.
#[derive(Clone, Debug)]
enum Replication {
    /// No members.
    ///
    /// Groups are created memberless and filled in eventually on joins.
    Empty,
    /// Replicating to a non-empty member set.
    Active {
        info: MulticastReplicationInfo,
        members: NonEmpty<MulticastGroupMember>,
    },
}

impl Replication {
    fn new(
        info: MulticastReplicationInfo,
        members: impl IntoIterator<Item = MulticastGroupMember>,
    ) -> Self {
        // We store members in canonical (port, link, direction) order. Reading
        // back from the ASIC rebuilds membership with external members first.
        // Without sorting, the response order would depend on the backend and
        // on whether a read re-synced or not.
        let mut members = members.into_iter().collect::<Vec<_>>();
        members.sort_unstable_by_key(|member| {
            let direction = match member.direction {
                Direction::Underlay => 0,
                Direction::External => 1,
            };
            (member.port_id, member.link_id, direction)
        });
        members.dedup();
        match NonEmpty::from_vec(members) {
            Some(members) => Self::Active { info, members },
            None => Self::Empty,
        }
    }

    fn info(&self) -> Option<&MulticastReplicationInfo> {
        match self {
            Self::Empty => None,
            Self::Active { info, .. } => Some(info),
        }
    }

    fn members(&self) -> impl Iterator<Item = &MulticastGroupMember> {
        match self {
            Self::Empty => None,
            Self::Active { members, .. } => Some(members.iter()),
        }
        .into_iter()
        .flatten()
    }

    fn add_members(
        &mut self,
        default_info: MulticastReplicationInfo,
        added: &[MulticastGroupMember],
    ) {
        let info = self.info().cloned().unwrap_or(default_info);
        let members = self.members().chain(added).cloned().collect::<Vec<_>>();
        *self = Self::new(info, members);
    }
}

impl MulticastGroup {
    /// Return the group's address as read from its [`GroupKind`].
    fn ip(&self) -> IpAddr {
        match &self.kind {
            GroupKind::External(external) => external.group_ip.into(),
            GroupKind::Underlay(underlay) => underlay.group_ip.into(),
        }
    }

    fn nat_target(&self) -> Option<ExternalNatTarget> {
        match &self.kind {
            GroupKind::External(external) => Some(external.nat_target),
            GroupKind::Underlay(_) => None,
        }
    }

    fn vlan_id(&self) -> Option<u16> {
        match &self.kind {
            GroupKind::External(external) => external.vlan_id,
            GroupKind::Underlay(_) => None,
        }
    }

    fn replication(&self) -> Option<&Replication> {
        self.as_underlay().map(Underlay::replication)
    }

    fn as_external(&self) -> Option<External<'_>> {
        match &self.kind {
            GroupKind::External(external) => {
                Some(External { group: self, external })
            }
            GroupKind::Underlay(_) => None,
        }
    }

    fn as_underlay(&self) -> Option<Underlay<'_>> {
        match &self.kind {
            GroupKind::External(_) => None,
            GroupKind::Underlay(underlay) => {
                Some(Underlay { group: self, underlay })
            }
        }
    }

    fn members(&self) -> impl Iterator<Item = &MulticastGroupMember> {
        self.replication().into_iter().flat_map(Replication::members)
    }

    fn replication_info(&self) -> Option<&MulticastReplicationInfo> {
        self.replication().and_then(Replication::info)
    }

    fn external_group_id(&self) -> MulticastGroupId {
        self.external_pooled_id.id()
    }

    fn underlay_group_id(&self) -> MulticastGroupId {
        self.underlay_pooled_id.id()
    }

    /// ASIC group with members of `direction`.
    fn group_id(&self, direction: Direction) -> MulticastGroupId {
        match direction {
            Direction::External => self.external_group_id(),
            Direction::Underlay => self.underlay_group_id(),
        }
    }

    /// Return the external port bitmap covering both the group's current and
    /// requested external members, or `None` if the request adds no external
    /// ports.
    fn widened_external_bitmap(
        &self,
        new_members: &[MulticastGroupMember],
    ) -> Option<PortBitmap> {
        let current = create_port_bitmap(self.members(), Direction::External);
        let widened = create_port_bitmap(
            self.members().chain(new_members),
            Direction::External,
        );
        (widened != current).then_some(widened)
    }

    /// Validates that the request tag matches the existing group's tag.
    ///
    /// Tags are immutable after group creation. If dpd generates a tag for
    /// a replacement group at the same IP, requests matching the old tag fail.
    fn validate_tag(&self, request_tag: &str) -> DpdResult<()> {
        if request_tag != self.tag {
            return Err(DpdError::McastTagMismatch(
                "provided tag does not match the group's tag".to_string(),
            ));
        }
        Ok(())
    }
}

impl TryFrom<&MulticastGroup> for MulticastGroupUnderlayResponse {
    type Error = DpdError;

    /// Build the underlay response for an underlay group.
    ///
    /// # Errors
    ///
    /// Returns `DpdError::Other` if `group` is an external group.
    fn try_from(group: &MulticastGroup) -> DpdResult<Self> {
        match MulticastGroupResponse::from(group) {
            MulticastGroupResponse::Underlay(response) => Ok(response),
            MulticastGroupResponse::External(response) => {
                Err(DpdError::Other(format!(
                    "multicast group {} is not an underlay group",
                    response.group_ip
                )))
            }
        }
    }
}

impl From<External<'_>> for MulticastGroupExternalResponse {
    fn from(view: External<'_>) -> Self {
        Self {
            group_ip: view.group_ip(),
            external_group_id: view.group.external_group_id(),
            tag: view.group.tag.clone(),
            internal_forwarding: ExternalInternalForwarding {
                nat_target: view.nat_target(),
            },
            external_forwarding: ExternalForwarding { vlan_id: view.vlan_id() },
            sources: view.sources().to_ip_sources(),
        }
    }
}

impl From<Underlay<'_>> for MulticastGroupUnderlayResponse {
    fn from(view: Underlay<'_>) -> Self {
        Self {
            group_ip: view.group_ip(),
            external_group_id: view.external_group_id(),
            underlay_group_id: view.underlay_group_id(),
            tag: view.group.tag.clone(),
            members: view.members().cloned().collect(),
        }
    }
}

impl From<&MulticastGroup> for MulticastGroupResponse {
    /// Build the response variant matching the group's `GroupKind`.
    fn from(group: &MulticastGroup) -> Self {
        match &group.kind {
            GroupKind::External(external) => {
                Self::External(External { group, external }.into())
            }
            GroupKind::Underlay(underlay) => {
                Self::Underlay(Underlay { group, underlay }.into())
            }
        }
    }
}

#[derive(Debug, Default)]
struct PendingRepair {
    nat_repair_target: Option<UnderlayMulticastIpv6>,
    sources_to_clear: BTreeSet<IpSrc>,
}

/// Stores multicast group configurations.
#[derive(Debug)]
pub struct MulticastGroupData {
    /// Multicast group configurations keyed by group IP.
    groups: BTreeMap<GroupKey, MulticastGroup>,
    /// Groups whose ASIC state may need repair.
    ///
    /// An external group's entry includes the attempted underlay IP if the NAT
    /// entry may still be pointed there. We restore the original NAT target
    /// before clearing the VLAN on the attempted target.
    pending_repairs: BTreeMap<GroupKey, PendingRepair>,
    /// The stack of available group IDs for O(1) allocation.
    /// Pre-populated with all IDs from GENERATOR_START to u16::MAX-1.
    free_group_ids: Arc<Mutex<Vec<MulticastGroupId>>>,
    /// 1:1 mapping from admin-local group IP to the external group that uses it
    /// as a NAT target (admin_local_ip -> external_group_ip).
    nat_target_refs: BTreeMap<UnderlayMulticastIpv6, GroupKey>,
}

impl MulticastGroupData {
    /// The lowest group ID that could be available in the free pool; lower IDs
    /// remain reserved.
    const GENERATOR_START: u16 = 100;

    /// Creates a new instance of MulticastGroupData with pre-populated free
    /// group IDs.
    pub(crate) fn new() -> Self {
        // Pre-populate with all available IDs from GENERATOR_START to u16::MAX-1
        // Using a Vec as a stack for O(1) push/pop operations
        let free_group_ids = Arc::new(Mutex::new(
            (Self::GENERATOR_START..MulticastGroupId::MAX).collect(),
        ));

        Self {
            groups: BTreeMap::new(),
            pending_repairs: BTreeMap::new(),
            free_group_ids,
            nat_target_refs: BTreeMap::new(),
        }
    }

    /// Generates a unique multicast group ID with automatic cleanup on drop.
    ///
    /// O(1) allocation from pre-populated free list. Never allocates.
    ///
    /// IDs below GENERATOR_START (100) to avoid conflicts with reserved ranges.
    ///
    /// Returns a `PooledGroupId` that will automatically return the ID to
    /// the free pool when dropped.
    fn generate_group_id(&mut self) -> DpdResult<PooledGroupId> {
        let mut pool = self.free_group_ids.lock().unwrap();
        let id = pool.pop().ok_or_else(|| {
            DpdError::ResourceExhausted(
                "no free multicast group IDs available \
                 (exhausted range 100-65534)"
                    .to_string(),
            )
        })?;

        Ok(PooledInnerId(id, Arc::downgrade(&self.free_group_ids)).into())
    }

    /// Add 1:1 forwarding reference from admin-local IP to external group's IP.
    fn add_forwarding_refs(
        &mut self,
        external_group_key: GroupKey,
        admin_scoped_ip: UnderlayMulticastIpv6,
    ) {
        self.nat_target_refs.insert(admin_scoped_ip, external_group_key);
    }

    /// Remove 1:1 forwarding reference.
    fn rm_forwarding_refs(&mut self, admin_scoped_ip: UnderlayMulticastIpv6) {
        self.nat_target_refs.remove(&admin_scoped_ip);
    }

    fn mark_pending(&mut self, keys: impl IntoIterator<Item = GroupKey>) {
        for key in keys {
            // Preserve any repair already pending for this group, with its
            // `nat_repair_target` and `sources_to_clear`.
            self.pending_repairs.entry(key).or_default();
        }
    }

    /// Get the VLAN ID for an underlay multicast group by looking up
    /// the referencing external group (1:1 mapping).
    fn get_vlan_for_underlay_addr(
        &self,
        internal_ip: UnderlayMulticastIpv6,
    ) -> Option<u16> {
        self.nat_target_refs
            .get(&internal_ip)
            .and_then(|external_key| self.groups.get(external_key))
            .and_then(|group| group.vlan_id())
    }

    fn ensure_group_missing(&self, group_key: GroupKey) -> DpdResult<()> {
        if self.groups.contains_key(&group_key) {
            return Err(DpdError::Exists(format!(
                "multicast group for IP {} already exists",
                group_key.ip(),
            )));
        }
        Ok(())
    }

    fn get_nat_target_group(
        &self,
        group_addr: IpAddr,
        nat_target: ExternalNatTarget,
    ) -> DpdResult<&MulticastGroup> {
        let internal_ip: UnderlayMulticastIpv6 = nat_target.into();
        if let Some(existing_ref) = self.nat_target_refs.get(&internal_ip)
            && existing_ref.ip() != group_addr
        {
            return Err(DpdError::Invalid(format!(
                "underlay group {internal_ip} is already referenced by \
                 external group {}",
                existing_ref.ip(),
            )));
        }

        let Some(underlay_group) = self.groups.get(&IpAddr::from(internal_ip))
        else {
            return Err(DpdError::MissingNatTarget(format!(
                "underlay group {internal_ip} referenced by external group \
                 {group_addr} is absent from the switch",
            )));
        };

        let GroupKind::Underlay(_) = &underlay_group.kind else {
            return Err(DpdError::Other(format!(
                "multicast group for IP {internal_ip} is not an underlay group",
            )));
        };
        Ok(underlay_group)
    }
}

impl Default for MulticastGroupData {
    fn default() -> Self {
        Self::new()
    }
}

fn delete_underlay_group(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    underlay_ip: UnderlayMulticastIpv6,
) -> DpdResult<()> {
    repair_external_for_underlay(s, mcast, underlay_ip)?;
    let key = GroupKey::underlay(underlay_ip);
    let group = mcast.groups[&key].clone();
    let Some(underlay) = group.as_underlay() else {
        return Err(DpdError::Other(format!(
            "multicast group {underlay_ip} is not an underlay group"
        )));
    };
    debug!(s.log, "deleting multicast group for IP {underlay_ip}");

    if let Err((e, failed_at)) = delete_group_from_asic(s, &group, None) {
        let err =
            GroupDeleteRollbackContext::new(s, &group).rollback(e, failed_at);
        let replication = underlay.replication().clone();
        return Err(recover_underlay_after_rollback(
            s,
            mcast,
            underlay_ip,
            group,
            replication,
            err,
        ));
    }
    mcast.pending_repairs.remove(&key);
    mcast.groups.remove(&key);
    Ok(())
}

fn delete_external_group(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    group: External<'_>,
) -> DpdResult<()> {
    let external_ip = group.group_ip();
    let underlay_ip: UnderlayMulticastIpv6 = group.nat_target().into();
    let external_key = GroupKey::external(external_ip);
    let underlay_key = GroupKey::underlay(underlay_ip);
    let pending = mcast.pending_repairs.get(&external_key);
    debug!(s.log, "deleting multicast group for IP {external_ip}");

    if let Err((e, failed_at)) = delete_group_from_asic(s, group.group, pending)
    {
        if pending.is_some() {
            let failed_after_nat = failed_at > DeleteStep::Nat;
            warn!(
                s.log,
                "failed to delete multicast group pending repair";
                "group_ip" => %external_ip,
                "failed_after_nat" => failed_after_nat,
                "error" => ?e,
            );
            if failed_after_nat
                && let Some(repair) =
                    mcast.pending_repairs.get_mut(&external_key)
            {
                repair.nat_repair_target = None;
            }
            return Err(e);
        }
        let err = GroupDeleteRollbackContext::new(s, group.group)
            .rollback(e, failed_at);
        if matches!(err, DpdError::Unwind { .. }) {
            mcast.mark_pending([external_key, underlay_key]);
        }
        return Err(err);
    }

    let pending = mcast.pending_repairs.remove(&external_key);
    mcast.rm_forwarding_refs(underlay_ip);
    if pending.is_some() && mcast.groups.contains_key(&underlay_key) {
        if group.vlan_id().is_some() {
            mcast.mark_pending([underlay_key]);
        }
        try_underlay_repair(s, mcast, underlay_ip);
    } else if group.vlan_id().is_some()
        && let Some(underlay_group) = mcast.groups.get(&underlay_key)
        && let Err(e) = ensure_bitmap_vlan(s, underlay_group, None)
    {
        warn!(
            s.log,
            "failed to clear multicast bitmap VLAN after delete";
            "underlay_group" => %underlay_ip,
            "error" => ?e,
        );
        mcast.mark_pending([underlay_key]);
    }

    mcast.groups.remove(&external_key);
    if let Some(target) = pending.and_then(|repair| repair.nat_repair_target) {
        try_underlay_repair(s, mcast, target);
    }
    Ok(())
}

fn reprogram_underlay_entries<'a>(
    s: &Switch,
    group: Underlay<'a>,
    vlan_id: Option<u16>,
    previous_members: impl IntoIterator<Item = &'a MulticastGroupMember>,
) -> DpdResult<()> {
    match group.replication() {
        Replication::Active { info, .. } => {
            let union_bitmap = create_port_bitmap(
                group.members().chain(previous_members),
                Direction::External,
            );
            table::mcast::mcast_egress::set_bitmap_entry(
                s,
                group.external_group_id(),
                &union_bitmap,
                vlan_id,
            )?;
            set_replication_entry(s, group, info)?;
            let current_bitmap =
                create_port_bitmap(group.members(), Direction::External);
            if current_bitmap != union_bitmap {
                table::mcast::mcast_egress::set_bitmap_entry(
                    s,
                    group.external_group_id(),
                    &current_bitmap,
                    vlan_id,
                )?;
            }
        }
        Replication::Empty => cleanup_empty_group_replication(s, group)?,
    }

    table::mcast::mcast_route::set_ipv6_entry(s, group.group_ip().into(), None)
}

fn resync_members_from_asic(
    s: &Switch,
    group_entry: Underlay<'_>,
) -> Option<UnderlayGroup> {
    let group_ip = group_entry.group_ip();
    let info = group_entry.replication().info().cloned().unwrap_or_else(|| {
        MulticastReplicationInfo::new(group_entry.external_group_id())
    });

    let mut members = Vec::new();
    for direction in [Direction::External, Direction::Underlay] {
        let group_id = group_entry.group_id(direction);
        match s.asic_hdl.mc_destroy_detached(group_id) {
            Ok(())
            | Err(AsicError::Missing(_) | AsicError::OperationUnsupported) => {}
            Err(e) => warn!(
                s.log,
                "failed to retry detached multicast nodes";
                "group_ip" => %group_ip,
                "group_id" => group_id,
                "error" => ?e,
            ),
        }
        let asic_ids = match s.asic_hdl.mc_port_list(group_id) {
            Ok(asic_ids) => asic_ids,
            Err(AsicError::Missing(_)) => Vec::new(),
            Err(AsicError::OperationUnsupported) => {
                return Some(group_entry.underlay.clone());
            }
            Err(e) => {
                error!(
                    s.log,
                    "failed to read multicast group members";
                    "group_ip" => %group_ip,
                    "group_id" => group_id,
                    "error" => ?e,
                );
                return None;
            }
        };

        for asic_id in asic_ids {
            // Connector/channel mappings survive link deletion.
            match s.asic_id_to_port_link(asic_id) {
                Ok((port_id, link_id)) => {
                    members.push(MulticastGroupMember {
                        port_id,
                        link_id,
                        direction,
                    });
                }
                Err(e) => {
                    error!(
                        s.log,
                        "failed to resolve multicast group member";
                        "group_ip" => %group_ip,
                        "group_id" => group_id,
                        "asic_id" => asic_id,
                        "error" => ?e,
                    );
                    return None;
                }
            }
        }
    }

    Some(UnderlayGroup {
        group_ip,
        replication: Replication::new(info, members),
    })
}

/// Reset all multicast groups (and associated routes).
pub(crate) fn reset(s: &Switch) -> DpdResult<()> {
    let mut mcast = s.mcast.lock().unwrap();

    let keys = mcast.groups.keys().copied().collect::<Vec<_>>();
    mcast.mark_pending(keys);

    // Destroy ASIC groups
    let group_ids = s.asic_hdl.mc_domains();
    for group_id in group_ids {
        if let Err(e) = s.asic_hdl.mc_group_destroy(group_id) {
            error!(
                s.log,
                "failed to delete multicast group with ID {group_id}: {e:?}"
            );
            return Err(e.into());
        }
    }

    // Reset all table entries
    table::mcast::mcast_replication::reset_ipv6(s)?;
    table::mcast::mcast_src_filter::reset_ipv4(s)?;
    table::mcast::mcast_src_filter::reset_ipv6(s)?;
    table::mcast::mcast_nat::reset_ipv4(s)?;
    table::mcast::mcast_nat::reset_ipv6(s)?;
    table::mcast::mcast_route::reset_ipv4(s)?;
    table::mcast::mcast_route::reset_ipv6(s)?;
    table::mcast::mcast_egress::reset_bitmap_table(s)?;

    // Clear data structures
    mcast.groups.clear();
    mcast.pending_repairs.clear();
    mcast.nat_target_refs.clear();

    Ok(())
}

/// Performs VLAN propagation for external groups.
fn do_vlan_propagation(
    s: &Switch,
    group_ip: IpAddr,
    vlan_id: Option<u16>,
    underlay_group: &MulticastGroup,
) -> DpdResult<()> {
    let internal_ip = underlay_group.ip();
    debug!(
        s.log,
        "external group with VLAN references underlay group, propagating VLAN";
        "external_group" => %group_ip,
        "vlan" => ?vlan_id,
        "underlay_group" => %internal_ip,
    );

    ensure_bitmap_vlan(s, underlay_group, vlan_id).map_err(|e| {
        DpdError::McastGroupFailure(format!(
            "failed to update external bitmap: vlan={vlan_id:?}, \
             underlay_group={internal_ip}, error={e:?}",
        ))
    })
}

/// Update the VLAN on an active underlay group's bitmap entry, failing if the
/// entry is missing.
///
/// Rollback calls this method first when restoring a VLAN, and then re-adds the
/// entry itself if it is missing.
fn update_bitmap_vlan(
    s: &Switch,
    group: &MulticastGroup,
    vlan_id: Option<u16>,
) -> DpdResult<()> {
    if group.replication_info().is_none() {
        return Ok(());
    }

    let port_bitmap = create_port_bitmap(group.members(), Direction::External);
    table::mcast::mcast_egress::update_bitmap_entry(
        s,
        group.external_group_id(),
        &port_bitmap,
        vlan_id,
    )
}

/// Set the VLAN on an active underlay group's bitmap entry, re-adding the
/// entry if it is missing.
///
/// The bitmap comes from the group's external members and `vlan_id`.
/// If it is missing, [`reprogram_underlay_entries`] restores it before the
/// replication entry and route.
fn ensure_bitmap_vlan(
    s: &Switch,
    group: &MulticastGroup,
    vlan_id: Option<u16>,
) -> DpdResult<()> {
    let Some(underlay) = group.as_underlay() else {
        return Ok(());
    };
    let Replication::Active { .. } = underlay.replication() else {
        return Ok(());
    };

    match update_bitmap_vlan(s, group, vlan_id) {
        Err(DpdError::Switch(AsicError::Missing(detail))) => warn!(
            s.log,
            "re-adding missing multicast bitmap entry";
            "group_ip" => %group.ip(),
            "detail" => detail,
        ),
        res => return res,
    }

    reprogram_underlay_entries(s, underlay, vlan_id, std::iter::empty())
}

/// Apply an operation, `op`, to every source, moving past failures.
///
/// # Errors
///
/// Returns each failing source paired with its error (in iteration order).
fn apply_each(
    sources: impl Iterator<Item = IpSrc>,
    mut op: impl FnMut(IpSrc) -> DpdResult<()>,
) -> Result<(), NonEmpty<(IpSrc, DpdError)>> {
    match NonEmpty::collect(
        sources
            .filter_map(|source| op(source.clone()).err().map(|e| (source, e))),
    ) {
        Some(failures) => Err(failures),
        None => Ok(()),
    }
}

fn source_difference(
    sources: impl IntoIterator<Item = IpSrc>,
    keep: &SourceFilter,
) -> BTreeSet<IpSrc> {
    let keep: BTreeSet<_> = keep.iter().collect();
    sources.into_iter().filter(|source| !keep.contains(source)).collect()
}

#[derive(Clone, Copy)]
enum SourceFilterKey {
    V4 { group: Ipv4Addr, source: Source<Ipv4Addr> },
    V6 { group: Ipv6Addr, source: Source<Ipv6Addr> },
}

impl SourceFilterKey {
    /// Pair a group address with a source as a source-filter table key.
    ///
    /// `IpSrc::Any` maps to the group's any-source entry; an exact source
    /// maps to an `(S,G)` entry.
    ///
    /// # Errors
    ///
    /// Returns [`DpdError::Invalid`] if an exact source's address family
    /// differs from `group_ip`'s.
    fn new(group_ip: IpAddr, source: IpSrc) -> DpdResult<Self> {
        match (group_ip, source) {
            (IpAddr::V4(group), IpSrc::Any) => {
                Ok(Self::V4 { group, source: Source::Any })
            }
            (IpAddr::V4(group), IpSrc::Exact(IpAddr::V4(addr))) => {
                Ok(Self::V4 { group, source: Source::Exact(addr) })
            }
            (IpAddr::V6(group), IpSrc::Any) => {
                Ok(Self::V6 { group, source: Source::Any })
            }
            (IpAddr::V6(group), IpSrc::Exact(IpAddr::V6(addr))) => {
                Ok(Self::V6 { group, source: Source::Exact(addr) })
            }
            (_, IpSrc::Exact(source)) => Err(DpdError::Invalid(format!(
                "source {source} does not match multicast group address \
                 family ({group_ip})"
            ))),
        }
    }

    /// Set this key's entry in the source-filter table.
    fn set(self, s: &Switch) -> DpdResult<()> {
        match self {
            Self::V4 { group, source } => {
                table::mcast::mcast_src_filter::set_ipv4_entry(s, source, group)
            }
            Self::V6 { group, source } => {
                table::mcast::mcast_src_filter::set_ipv6_entry(s, source, group)
            }
        }
    }

    /// Clear this key's entry from the source-filter table.
    fn clear(self, s: &Switch) -> DpdResult<()> {
        match self {
            Self::V4 { group, source } => {
                table::mcast::mcast_src_filter::clear_ipv4_entry(
                    s, source, group,
                )
            }
            Self::V6 { group, source } => {
                table::mcast::mcast_src_filter::clear_ipv6_entry(
                    s, source, group,
                )
            }
        }
    }
}

fn set_source_filter(
    s: &Switch,
    group_ip: IpAddr,
    source: IpSrc,
) -> DpdResult<()> {
    SourceFilterKey::new(group_ip, source).and_then(|key| key.set(s))
}

fn clear_source_filter(
    s: &Switch,
    group_ip: IpAddr,
    source: IpSrc,
) -> DpdResult<()> {
    SourceFilterKey::new(group_ip, source).and_then(|key| key.clear(s))
}

/// Remove ASIC source-filter entries for `group_ip` whose source is not
/// included in `sources`.
///
/// When the backend can't list entries, clear only the sources in
/// `old_sources` that are not held within `sources`.
fn remove_unwanted_source_filters(
    s: &Switch,
    group_ip: IpAddr,
    old_sources: &SourceFilter,
    sources: &SourceFilter,
) -> DpdResult<()> {
    let mut ipv4_sources = BTreeSet::new();
    let mut ipv6_sources = BTreeSet::new();
    for source in sources.iter() {
        match SourceFilterKey::new(group_ip, source)? {
            SourceFilterKey::V4 { source, .. } => {
                ipv4_sources.insert(source);
            }
            SourceFilterKey::V6 { source, .. } => {
                ipv6_sources.insert(source);
            }
        }
    }

    let outcome = match group_ip {
        IpAddr::V4(group) => {
            table::mcast::mcast_src_filter::retain_ipv4_sources(
                s,
                group,
                &ipv4_sources,
            )
        }
        IpAddr::V6(group) => {
            table::mcast::mcast_src_filter::retain_ipv6_sources(
                s,
                group,
                &ipv6_sources,
            )
        }
    };
    match outcome {
        Err(DpdError::Switch(AsicError::OperationUnsupported)) => apply_each(
            source_difference(old_sources.iter(), sources).into_iter(),
            |source| clear_source_filter(s, group_ip, source),
        )
        .map_err(|failures| failures.head.1),
        res => res,
    }
}

/// Set every ASIC source-filter entry in `sources`.
fn set_source_filters(
    s: &Switch,
    group_ip: IpAddr,
    sources: &SourceFilter,
) -> DpdResult<()> {
    let keys = sources
        .iter()
        .map(|source| SourceFilterKey::new(group_ip, source))
        .collect::<DpdResult<Vec<_>>>()?;

    keys.into_iter().try_for_each(|key| key.set(s))
}

/// Clear leftover entries on the switch for `group_ip` before programming
/// an external group.
///
/// We remove source-filter entries when the backend supports listing them,
/// clearing any NAT and route entries by group address.
///
/// On SoftNPU, dpd skips source-filter cleanup because it clears the tables
/// with `TableClear` at startup. If creation rollback encounters a failure,
/// dpd retains the group and its source keys for repair, rejecting other
/// creation attempts at that address. A filter added outside of dpd
/// (after startup) can remain active when the group is created and continue
/// to admit packets that the new filter would drop.
fn clear_external_entries(s: &Switch, group_ip: IpAddr) -> DpdResult<()> {
    let sources_cleared = match group_ip {
        IpAddr::V4(ipv4) => {
            table::mcast::mcast_src_filter::clear_ipv4_group_entries(s, ipv4)
        }
        IpAddr::V6(ipv6) => {
            table::mcast::mcast_src_filter::clear_ipv6_group_entries(s, ipv6)
        }
    };
    match sources_cleared {
        Ok(()) => {}
        Err(DpdError::Switch(AsicError::OperationUnsupported)) => debug!(
            s.log,
            "source filter listing unsupported, skipping stale source \
             filter clear";
            "group_ip" => %group_ip,
        ),
        Err(e) => return Err(e),
    }

    match group_ip {
        IpAddr::V4(ipv4) => {
            table::mcast::mcast_nat::clear_ipv4_entry(s, ipv4)?;
            table::mcast::mcast_route::clear_ipv4_entry(s, ipv4)
        }
        IpAddr::V6(ipv6) => {
            table::mcast::mcast_nat::clear_ipv6_entry(s, ipv6)?;
            table::mcast::mcast_route::clear_ipv6_entry(s, ipv6)
        }
    }
}

/// Configures external tables for an external multicast group.
fn configure_external_tables(
    s: &Switch,
    group_ip: IpAddr,
    nat_target: NatTarget,
    vlan_id: Option<u16>,
    sources: &SourceFilter,
) -> DpdResult<()> {
    // Add source filter entries if needed
    set_source_filters(s, group_ip, sources)?;

    // Add NAT entry
    match group_ip {
        IpAddr::V4(ipv4) => {
            table::mcast::mcast_nat::set_ipv4_entry(s, ipv4, nat_target)?;
        }
        IpAddr::V6(ipv6) => {
            table::mcast::mcast_nat::set_ipv6_entry(s, ipv6, nat_target)?;
        }
    }

    // Add routing entry
    set_external_route(s, group_ip, vlan_id)
}

fn delete_multicast_groups(
    s: &Switch,
    group_ip: IpAddr,
    external_id: MulticastGroupId,
    underlay_id: MulticastGroupId,
) -> DpdResult<()> {
    let mut first_err = None;

    if let Err(e) = mc_group_clear(s, external_id) {
        warn!(
            s.log,
            "failed to delete external multicast group";
            "group_ip" => %group_ip,
            "group_id" => external_id,
            "error" => ?e,
        );
        first_err.get_or_insert(e);
    }

    if let Err(e) = mc_group_clear(s, underlay_id) {
        warn!(
            s.log,
            "failed to delete underlay multicast group";
            "group_ip" => %group_ip,
            "group_id" => underlay_id,
            "error" => ?e,
        );
        first_err.get_or_insert(e);
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn create_asic_group(
    s: &Switch,
    group_id: MulticastGroupId,
    group_ip: IpAddr,
) -> DpdResult<()> {
    let log_failure = |e: AsicError| {
        error!(
            s.log,
            "failed to create multicast group";
            "group_ip" => %group_ip,
            "group_id" => group_id,
            "error" => ?e,
        );
        DpdError::from(e)
    };

    match s.asic_hdl.mc_group_create(group_id) {
        Err(AsicError::Exists(detail)) => {
            warn!(
                s.log,
                "recreating recycled multicast group";
                "group_ip" => %group_ip,
                "group_id" => group_id,
                "detail" => detail,
            );

            mc_group_clear(s, group_id)?;

            s.asic_hdl.mc_group_create(group_id).map_err(log_failure)
        }
        res => res.map_err(log_failure),
    }
}

pub(super) fn mc_group_set(
    s: &Switch,
    group_id: MulticastGroupId,
) -> DpdResult<()> {
    match s.asic_hdl.mc_group_create(group_id) {
        Ok(()) | Err(AsicError::Exists(_)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn mc_group_clear(
    s: &Switch,
    group_id: MulticastGroupId,
) -> DpdResult<()> {
    match s.asic_hdl.mc_group_destroy(group_id) {
        Ok(()) | Err(AsicError::Missing(_)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn mc_port_set(
    s: &Switch,
    group_id: MulticastGroupId,
    asic_id: AsicId,
    repl: &MulticastReplicationInfo,
) -> DpdResult<()> {
    match s.asic_hdl.mc_port_add(
        group_id,
        asic_id,
        repl.rid,
        repl.level1_excl_id,
    ) {
        Ok(()) | Err(AsicError::Exists(_)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn mc_port_clear(
    s: &Switch,
    group_id: MulticastGroupId,
    asic_id: AsicId,
) -> DpdResult<()> {
    match s.asic_hdl.mc_port_remove(group_id, asic_id) {
        Ok(()) | Err(AsicError::Missing(_)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn add_ports_to_groups(
    s: &Switch,
    group_ip: IpAddr,
    members: &[MulticastGroupMember],
    external_group_id: MulticastGroupId,
    underlay_group_id: MulticastGroupId,
    repl: &MulticastReplicationInfo,
) -> DpdResult<()> {
    for member in members {
        let group_id = match member.direction {
            Direction::External => external_group_id,
            Direction::Underlay => underlay_group_id,
        };

        let asic_id = s.port_link_to_asic_id(member.port_id, member.link_id)?;

        s.asic_hdl
            .mc_port_add(group_id, asic_id, repl.rid, repl.level1_excl_id)
            .map_err(|e| {
                error!(
                    s.log,
                    "failed to add port to multicast group";
                    "group_ip" => %group_ip,
                    "port" => %member.port_id,
                    "error" => ?e,
                );
                DpdError::from(e)
            })?;
    }

    Ok(())
}

fn process_membership_changes(
    s: &Switch,
    new_members: &[MulticastGroupMember],
    group_entry: &MulticastGroup,
    repl: &MulticastReplicationInfo,
    added_members: &mut Vec<MulticastGroupMember>,
    removed_members: &mut Vec<MulticastGroupMember>,
) -> DpdResult<()> {
    let group_ip = group_entry.ip();

    let prev_members = group_entry.members().collect::<HashSet<_>>();
    let new_members_set = new_members.iter().collect::<HashSet<_>>();

    // Remove members from ASIC
    let mut seen = HashSet::new();
    for member in group_entry
        .members()
        .filter(|m| !new_members_set.contains(m) && seen.insert(*m))
    {
        let group_id = group_entry.group_id(member.direction);

        let asic_id = s.port_link_to_asic_id(member.port_id, member.link_id)?;

        removed_members.push(member.clone());

        match s.asic_hdl.mc_port_remove(group_id, asic_id) {
            Ok(()) => {}
            Err(AsicError::Missing(detail)) => debug!(
                s.log,
                "port already absent from multicast group";
                "group_ip" => %group_ip,
                "port" => %member.port_id,
                "detail" => detail,
            ),
            Err(e) => {
                error!(
                    s.log,
                    "failed to remove port from multicast group";
                    "group_ip" => %group_ip,
                    "port" => %member.port_id,
                    "error" => ?e,
                );
                return Err(e.into());
            }
        }
    }

    // Add all members to the ASIC with those already present being ignored
    let mut seen = HashSet::new();
    for member in new_members.iter().filter(|m| seen.insert(*m)) {
        let group_id = group_entry.group_id(member.direction);

        let asic_id = s.port_link_to_asic_id(member.port_id, member.link_id)?;

        if !prev_members.contains(member) {
            added_members.push(member.clone());
        }

        match s.asic_hdl.mc_port_add(
            group_id,
            asic_id,
            repl.rid,
            repl.level1_excl_id,
        ) {
            Ok(()) => {}
            Err(AsicError::Exists(detail)) => debug!(
                s.log,
                "port already present in multicast group";
                "group_ip" => %group_ip,
                "port" => %member.port_id,
                "detail" => detail,
            ),
            Err(e) => {
                error!(
                    s.log,
                    "failed to add port to multicast group";
                    "group_ip" => %group_ip,
                    "port" => %member.port_id,
                    "error" => ?e,
                );
                return Err(e.into());
            }
        }
    }

    Ok(())
}

fn remove_unwanted_group_members(
    s: &Switch,
    group_entry: &MulticastGroup,
    members: &[MulticastGroupMember],
) -> DpdResult<()> {
    let group_ip = group_entry.ip();
    for direction in [Direction::External, Direction::Underlay] {
        let group_id = group_entry.group_id(direction);
        let wanted = members
            .iter()
            .filter(|member| member.direction == direction)
            .map(|member| {
                s.port_link_to_asic_id(member.port_id, member.link_id)
            })
            .collect::<DpdResult<BTreeSet<_>>>()?;

        let present = match s.asic_hdl.mc_port_list(group_id) {
            Ok(ports) => ports,
            Err(AsicError::Missing(detail)) => {
                debug!(
                    s.log,
                    "multicast group absent while removing unwanted ports";
                    "group_ip" => %group_ip,
                    "group_id" => group_id,
                    "detail" => detail,
                );
                continue;
            }
            Err(AsicError::OperationUnsupported) => {
                debug!(
                    s.log,
                    "multicast group readback unsupported, skipping \
                     unwanted port removal";
                    "group_ip" => %group_ip,
                    "group_id" => group_id,
                );
                continue;
            }
            Err(e) => return Err(e.into()),
        };

        for asic_id in present.into_iter().filter(|port| !wanted.contains(port))
        {
            warn!(
                s.log,
                "removing unwanted port from multicast group";
                "group_ip" => %group_ip,
                "group_id" => group_id,
                "asic_id" => asic_id,
            );

            match s.asic_hdl.mc_port_remove(group_id, asic_id) {
                Ok(()) | Err(AsicError::Missing(_)) => {}
                Err(e) => {
                    error!(
                        s.log,
                        "failed to remove unwanted port from multicast group";
                        "group_ip" => %group_ip,
                        "group_id" => group_id,
                        "asic_id" => asic_id,
                        "error" => ?e,
                    );
                    return Err(e.into());
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn configure_underlay_tables(
    s: &Switch,
    group_ip: UnderlayMulticastIpv6,
    external_group_id: MulticastGroupId,
    underlay_group_id: MulticastGroupId,
    repl: Option<&MulticastReplicationInfo>,
    added_members: &[MulticastGroupMember],
    vlan_id: Option<u16>, // VLAN ID from referencing external group
) -> DpdResult<()> {
    let ipv6 = Ipv6Addr::from(group_ip);

    if let Some(repl) = repl {
        // Add a bitmap entry for overlay members only
        // (the decap decision is only needed for overlay traffic)
        let external_port_bitmap =
            create_port_bitmap(added_members, Direction::External);
        table::mcast::mcast_egress::set_bitmap_entry(
            s,
            external_group_id,
            &external_port_bitmap,
            vlan_id, // VLAN from referencing external group
        )?;
        table::mcast::mcast_replication::set_ipv6_entry(
            s,
            ipv6,
            underlay_group_id,
            external_group_id,
            repl.rid,
            repl.level1_excl_id,
            repl.level2_excl_id,
        )?;
    }

    table::mcast::mcast_route::set_ipv6_entry(s, ipv6, None)
}

fn set_replication_entry(
    s: &Switch,
    group_entry: Underlay<'_>,
    repl: &MulticastReplicationInfo,
) -> DpdResult<()> {
    let ipv6 = Ipv6Addr::from(group_entry.group_ip());

    table::mcast::mcast_replication::set_ipv6_entry(
        s,
        ipv6,
        group_entry.underlay_group_id(),
        group_entry.external_group_id(),
        repl.rid,
        repl.level1_excl_id,
        repl.level2_excl_id,
    )
}

/// A pending VLAN change to an underlay group's port bitmap.
struct BitmapVlanUpdate<'a> {
    group: &'a MulticastGroup,
    old_vlan_id: Option<u16>,
    new_vlan_id: Option<u16>,
}

fn set_external_route(
    s: &Switch,
    group_ip: IpAddr,
    vlan_id: Option<u16>,
) -> DpdResult<()> {
    // Route tables use simple dst_addr matching but select forward vs
    // forward_vlan action
    match group_ip {
        IpAddr::V4(ipv4) => {
            table::mcast::mcast_route::set_ipv4_entry(s, ipv4, vlan_id)
        }
        IpAddr::V6(ipv6) => {
            table::mcast::mcast_route::set_ipv6_entry(s, ipv6, vlan_id)
        }
    }
}

struct ExternalUpdateFailure {
    error: DpdError,
    repair: PendingRepair,
    underlay_repair_needed: bool,
}

fn update_external_tables(
    s: &Switch,
    group_entry: &MulticastGroup,
    (new_nat_target, new_vlan_id): (ExternalNatTarget, Option<u16>),
    old_sources: &SourceFilter,
    new_sources: &SourceFilter,
    target_bitmap: Option<&BitmapVlanUpdate<'_>>,
    stale_bitmap: Option<&MulticastGroup>,
) -> Result<(), ExternalUpdateFailure> {
    let group_ip = group_entry.ip();
    let mut attempted_bitmap = None;
    let mut attempted_stale = None;
    let mut original_nat = None;
    let mut attempted_sources = 0;

    let mut set_new_sources = || {
        new_sources.iter().try_for_each(|source| {
            attempted_sources += 1;
            set_source_filter(s, group_ip, source)
        })
    };
    let remove_unwanted = || {
        remove_unwanted_source_filters(s, group_ip, old_sources, new_sources)
    };
    // `?` exits only the closure. Rollback uses the writes recorded as
    // they were attempted.
    let mut switch_forwarding = || -> DpdResult<()> {
        set_external_route(s, group_ip, new_vlan_id)?;
        if let Some(update) = target_bitmap {
            attempted_bitmap = Some(update);
            ensure_bitmap_vlan(s, update.group, update.new_vlan_id)?;
        }

        // Update NAT target -> external groups always have NAT targets
        original_nat =
            group_entry.nat_target().filter(|old| *old != new_nat_target);
        update_nat_tables(s, group_ip, new_nat_target.into())?;

        if let Some(group) = stale_bitmap {
            attempted_stale = Some(group);
            ensure_bitmap_vlan(s, group, None)?;
        }
        Ok(())
    };

    // During a successful update, sources allowed by both filters remain
    // admissible. We stop admitting dropped sources before changing the
    // route, bitmap VLAN, and NAT target, and admit additional sources
    // after these updates complete.
    //
    // - for any -> exact: install the exact entries and remove the wildcard
    //   before updating forwarding.
    // - for exact -> any: update forwarding and install the wildcard, then
    //   prune the exact entries it subsumes.
    // - for exact -> exact: prune dropped sources and update forwarding, then
    //   install new sources.
    let res = match (old_sources, new_sources) {
        (SourceFilter::Any, SourceFilter::Exact(_)) => set_new_sources()
            .and_then(|()| remove_unwanted())
            .and_then(|()| switch_forwarding()),
        (SourceFilter::Exact(_), SourceFilter::Any) => switch_forwarding()
            .and_then(|()| set_new_sources())
            .and_then(|()| remove_unwanted()),
        (SourceFilter::Any, SourceFilter::Any)
        | (SourceFilter::Exact(_), SourceFilter::Exact(_)) => remove_unwanted()
            .and_then(|()| switch_forwarding())
            .and_then(|()| set_new_sources()),
    };

    let Err(e) = res else { return Ok(()) };
    let rollback_ctx =
        GroupUpdateRollbackContext::new(s, group_entry, new_vlan_id);
    let mut sources_to_clear = source_difference(
        new_sources.iter().take(attempted_sources),
        old_sources,
    );
    let restore_forwarding = || {
        let (restored, nat_repair_target) = rollback_ctx.restore_retarget(
            attempted_bitmap,
            original_nat,
            new_nat_target,
            attempted_stale,
        );
        let underlay_repair_needed =
            restored.is_err() || nat_repair_target.is_some();
        let restored =
            restored.and_then(|()| rollback_ctx.restore_fwding_tables());
        (restored, nat_repair_target, underlay_repair_needed)
    };
    // When source rollback fails with an unchanged NAT target, mark only
    // the external group for pending repair. Resyncing the underlay first
    // could restore the stored VLAN while added sources are still admitted.
    let defer_to_repair = |e: DpdError, unwind: DpdError| {
        let nat_repair_target = original_nat.map(|_| new_nat_target.into());
        (
            after_unwind(e, Err(unwind)),
            nat_repair_target,
            nat_repair_target.is_some(),
        )
    };

    // Roll back narrowing by restoring forwarding before reinstalling the
    // wildcard. To undo widening, reinstall the exact entries, then clear
    // the wildcard before restoring forwarding. If restoring an exact entry
    // fails, the wildcard remains installed, as the attempted filter admits
    // every source.
    //
    // For exact -> exact, clear the added entries, restore forwarding,
    // and then reinstall the dropped ones.
    //
    // OPTE applies each sled subscriber's source filter. Copies decapped
    // for external members rely on the switch's ingress source filter.
    // If a restore fails, defer dependent writes to repair. Otherwise,
    // traffic could reach the wrong NAT target or VLAN.
    //
    // See <https://github.com/oxidecomputer/opte/blob/b1fd305a4fdc6cb4a3131b162b2d2e1ed936bfe5/xde/src/xde.rs#L132-L137>.
    let (err, nat_repair_target, underlay_repair_needed) =
        match (old_sources, new_sources) {
            (SourceFilter::Any, SourceFilter::Exact(_)) => {
                let (restored, nat_repair_target, underlay_repair_needed) =
                    restore_forwarding();
                let res = restored.and_then(|()| {
                    rollback_ctx.restore_replaced_sources(
                        old_sources,
                        &mut sources_to_clear,
                    )
                });
                (
                    after_unwind(e, res),
                    nat_repair_target,
                    underlay_repair_needed,
                )
            }
            (SourceFilter::Exact(_), SourceFilter::Any) => {
                match rollback_ctx.restore_replaced_sources(
                    old_sources,
                    &mut sources_to_clear,
                ) {
                    Ok(()) => {
                        let (
                            restored,
                            nat_repair_target,
                            underlay_repair_needed,
                        ) = restore_forwarding();
                        (
                            after_unwind(e, restored),
                            nat_repair_target,
                            underlay_repair_needed,
                        )
                    }
                    Err(unwind) => defer_to_repair(e, unwind),
                }
            }
            (SourceFilter::Any, SourceFilter::Any)
            | (SourceFilter::Exact(_), SourceFilter::Exact(_)) => {
                match rollback_ctx.clear_added_source_filters(&sources_to_clear)
                {
                    Ok(()) => {
                        sources_to_clear.clear();
                        let (
                            restored,
                            nat_repair_target,
                            underlay_repair_needed,
                        ) = restore_forwarding();
                        let res = restored.and_then(|()| {
                            rollback_ctx.restore_replaced_sources(
                                old_sources,
                                &mut sources_to_clear,
                            )
                        });
                        (
                            after_unwind(e, res),
                            nat_repair_target,
                            underlay_repair_needed,
                        )
                    }
                    Err(unwind) => defer_to_repair(e, unwind),
                }
            }
        };
    Err(ExternalUpdateFailure {
        error: err,
        repair: PendingRepair { nat_repair_target, sources_to_clear },
        underlay_repair_needed,
    })
}

/// Delete bitmap entries for a group with replication checks.
fn delete_group_bitmap_entries(
    s: &Switch,
    group: &MulticastGroup,
) -> DpdResult<()> {
    // Underlay groups delete entries even when `Replication::Empty` because
    // a failed rollback can leave entries behind.
    //
    // Note: external groups share the underlay group's IDs, but never own
    // a bitmap entry.
    if group.replication().is_none() {
        return Ok(()); // External group
    }
    // Delete external bitmap entry only (underlay doesn't use decap bitmap)
    table::mcast::mcast_egress::clear_bitmap_entry(s, group.external_group_id())
}

fn set_group_bitmap_entries(
    s: &Switch,
    group: &MulticastGroup,
    vlan_id: Option<u16>,
) -> DpdResult<()> {
    if group.replication_info().is_none() {
        return Ok(());
    }
    let port_bitmap = create_port_bitmap(group.members(), Direction::External);
    table::mcast::mcast_egress::set_bitmap_entry(
        s,
        group.external_group_id(),
        &port_bitmap,
        vlan_id,
    )
}

/// Cleanup replication tables when transitioning group to empty membership.
///
/// Handles the complete cleanup process including bitmap and
/// replication entries.
fn cleanup_empty_group_replication(
    s: &Switch,
    group_entry: Underlay<'_>,
) -> DpdResult<()> {
    let group_ip = group_entry.group_ip();

    debug!(s.log, "cleaning up replication for empty group {group_ip}");

    delete_replication_entries(s, group_entry)?;
    delete_group_bitmap_entries(s, group_entry.group)
}

/// Delete replication table entries.
fn delete_replication_entries(
    s: &Switch,
    group: Underlay<'_>,
) -> DpdResult<()> {
    // As with the bitmap, underlay groups delete even when
    // `Replication::Empty`.
    table::mcast::mcast_replication::clear_ipv6_entry(
        s,
        Ipv6Addr::from(group.group_ip()),
    )
}

fn delete_group_from_asic(
    s: &Switch,
    group: &MulticastGroup,
    pending: Option<&PendingRepair>,
) -> Result<(), (DpdError, DeleteStep)> {
    let group_ip = group.ip();

    match &group.kind {
        GroupKind::External(ExternalGroup { sources, .. }) => {
            match group_ip {
                IpAddr::V4(ipv4) => {
                    table::mcast::mcast_nat::clear_ipv4_entry(s, ipv4)
                }
                IpAddr::V6(ipv6) => {
                    table::mcast::mcast_nat::clear_ipv6_entry(s, ipv6)
                }
            }
            .map_err(|e| (e, DeleteStep::Nat))?;

            // Read back the table in order to discover stale entries that
            // a failed update may have left around for this group. If the
            // backend cannot list its entries, clear the keys from the
            // stored filter and any pending repair.
            let readback_cleanup = match group_ip {
                IpAddr::V4(ipv4) => {
                    table::mcast::mcast_src_filter::clear_ipv4_group_entries(
                        s, ipv4,
                    )
                }
                IpAddr::V6(ipv6) => {
                    table::mcast::mcast_src_filter::clear_ipv6_group_entries(
                        s, ipv6,
                    )
                }
            };
            match readback_cleanup {
                Err(DpdError::Switch(AsicError::OperationUnsupported)) => {
                    let attempted_sources =
                        pending.into_iter().flat_map(|repair| {
                            repair.sources_to_clear.iter().cloned()
                        });
                    apply_each(sources.iter().chain(attempted_sources), |src| {
                        clear_source_filter(s, group_ip, src)
                    })
                    .map_err(|failures| failures.head.1)
                }
                res => res,
            }
            .map_err(|e| (e, DeleteStep::SourceFilters))?;
        }
        GroupKind::Underlay(underlay) => {
            delete_replication_entries(s, Underlay { group, underlay })
                .map_err(|e| (e, DeleteStep::Replication))?;
            delete_group_bitmap_entries(s, group)
                .map_err(|e| (e, DeleteStep::Bitmap))?;
        }
    }

    match group_ip {
        IpAddr::V4(ipv4) => {
            table::mcast::mcast_route::clear_ipv4_entry(s, ipv4)
        }
        IpAddr::V6(ipv6) => {
            table::mcast::mcast_route::clear_ipv6_entry(s, ipv6)
        }
    }
    .map_err(|e| (e, DeleteStep::Route))?;

    // External groups share ASIC resources with their referenced underlay
    // groups.
    if matches!(group.kind, GroupKind::Underlay(_)) {
        delete_multicast_groups(
            s,
            group_ip,
            group.external_group_id(),
            group.underlay_group_id(),
        )
        .map_err(|e| (e, DeleteStep::Domains))?;
    }

    Ok(())
}

fn update_nat_tables(
    s: &Switch,
    group_ip: IpAddr,
    new_nat_target: NatTarget,
) -> DpdResult<()> {
    match group_ip {
        IpAddr::V4(ipv4) => {
            table::mcast::mcast_nat::set_ipv4_entry(s, ipv4, new_nat_target)
        }
        IpAddr::V6(ipv6) => {
            table::mcast::mcast_nat::set_ipv6_entry(s, ipv6, new_nat_target)
        }
    }
}

/// Create port bitmap from members filtered by direction.
fn create_port_bitmap<'a>(
    members: impl IntoIterator<Item = &'a MulticastGroupMember>,
    direction: Direction,
) -> PortBitmap {
    let mut port_bitmap = PortBitmap::new();
    for member in members {
        if member.direction == direction {
            port_bitmap.add_port(decap_port_index(member.port_id));
        }
    }
    port_bitmap
}

#[cfg(test)]
mod tests {
    use std::{ops::Bound, thread};

    use common::ports::{InternalPort, QsfpPort, RearPort};
    use dpd_types::link::LinkId;
    use dpd_types::mcast::{
        ExactSource, MAX_TAG_LENGTH, MulticastGroupCreateExternalEntry,
        MulticastGroupCreateExternalError, MulticastTag, SourceEntry,
    };

    use super::*;

    #[test]
    fn test_group_validate_tag_rejects_mismatch() {
        let pooled_id =
            || PooledGroupId::from(PooledInnerId(0, std::sync::Weak::new()));
        let group = MulticastGroup {
            external_pooled_id: pooled_id(),
            underlay_pooled_id: pooled_id(),
            tag: "owner-a".to_string(),
            kind: GroupKind::Underlay(UnderlayGroup {
                group_ip: "ff04::1".parse().unwrap(),
                replication: Replication::Empty,
            }),
        };

        // Existing tag matches request tag
        assert!(group.validate_tag("owner-a").is_ok());

        // Existing tag but request has different tag
        for tag in ["owner-b", "", "invalid/tag"] {
            assert!(
                matches!(
                    group.validate_tag(tag),
                    Err(DpdError::McastTagMismatch(_))
                ),
                "{tag:?}"
            );
        }
    }

    #[test]
    fn test_tag_format_error_maps_to_bad_request() {
        for tag in [
            String::new(),
            "a".repeat(MAX_TAG_LENGTH + 1),
            "tag with spaces".to_string(),
        ] {
            let err = tag.parse::<MulticastTag>().unwrap_err();
            let expected = err.to_string();
            let err = DpdError::from(err);
            assert!(
                matches!(&err, DpdError::Invalid(message) if message == &expected)
            );
            let err = dropshot::HttpError::from(err);
            assert_eq!(err.status_code.as_u16(), 400);
            assert_eq!(err.external_message, expected);
        }
    }

    #[test]
    fn test_pooled_group_id_drop_returns_to_pool() {
        let free_ids = Arc::new(Mutex::new(vec![100, 102]));
        {
            let pooled_id = PooledGroupId::from(PooledInnerId(
                101,
                Arc::downgrade(&free_ids),
            ));
            assert_eq!(pooled_id.id(), 101);
        }

        // ID should be returned to pool
        assert_eq!(*free_ids.lock().unwrap(), vec![100, 102, 101]);
    }

    #[test]
    fn test_pooled_group_id_weak_reference_cleanup() {
        let free_ids = Arc::new(Mutex::new(vec![100, 101, 102]));
        let pooled_id = PooledInnerId(101, Arc::downgrade(&free_ids));

        // Drop the Arc, leaving only the weak reference
        drop(free_ids);

        // When `PooledInnerId` is dropped, it should handle the dead weak
        // reference gracefully
        drop(pooled_id); // Should not panic
    }

    #[test]
    fn test_multicast_group_data_generate_id_allocation() {
        let mut mcast_data = MulticastGroupData::new();

        // Generate first ID (Vec is used as stack, so pop() returns highest ID first)
        let pooled_id1 = mcast_data.generate_group_id().unwrap();
        assert_eq!(pooled_id1.id(), MulticastGroupId::MAX - 1); // Should be highest available ID

        // Generate second ID
        let pooled_id2 = mcast_data.generate_group_id().unwrap();
        assert_eq!(pooled_id2.id(), MulticastGroupId::MAX - 2);

        // Drop the second ID, it should return to pool
        drop(pooled_id2);

        // Generate third ID, should reuse the returned ID
        let pooled_id3 = mcast_data.generate_group_id().unwrap();
        assert_eq!(pooled_id3.id(), MulticastGroupId::MAX - 2); // Should reuse the returned ID
    }

    #[test]
    fn test_multicast_group_data_id_exhaustion() {
        let mut mcast_data = MulticastGroupData::new();

        // Exhaust the pool
        {
            let mut pool = mcast_data.free_group_ids.lock().unwrap();
            pool.clear();
        }

        // Should return error when no IDs available
        let res = mcast_data.generate_group_id();
        match res.unwrap_err() {
            DpdError::ResourceExhausted(msg) => {
                assert!(msg.contains("no free multicast group IDs available"));
            }
            _ => panic!("Expected ResourceExhausted error"),
        }
    }

    #[test]
    fn test_concurrent_allocation_and_deallocation() {
        let mcast_data = Arc::new(Mutex::new(MulticastGroupData::new()));
        let mut handles = Vec::new();

        // Spawn threads that allocate and immediately drop (deallocate)
        for _ in 0..5 {
            let mcast_data_clone = Arc::clone(&mcast_data);
            let handle = thread::spawn(move || {
                for _ in 0..10 {
                    let pooled_id = {
                        let mut data = mcast_data_clone.lock().unwrap();
                        data.generate_group_id().unwrap()
                    };
                    drop(pooled_id);
                }
            });
            handles.push(handle);
        }

        // Wait for all threads to complete
        for handle in handles {
            handle.join().unwrap();
        }

        // All threads have dropped their `PooledGroupId`s. The pool should
        // be full.
        let pool_size = {
            let data = mcast_data.lock().unwrap();

            data.free_group_ids.lock().unwrap().len()
        };

        let expected_size = (MulticastGroupId::MAX
            - MulticastGroupData::GENERATOR_START)
            as usize;
        assert_eq!(pool_size, expected_size);
    }

    #[test]
    fn test_id_range_boundaries() {
        let mcast_data = MulticastGroupData::new();

        // Check that initial pool contains correct range
        let pool = mcast_data.free_group_ids.lock().unwrap();
        let expected_size = (MulticastGroupId::MAX
            - MulticastGroupData::GENERATOR_START)
            as usize;
        assert_eq!(pool.len(), expected_size);

        // Check that minimum and maximum IDs are in range
        assert!(pool.contains(&MulticastGroupData::GENERATOR_START));
        assert!(pool.contains(&(MulticastGroupId::MAX - 1)));
        assert!(!pool.contains(&(MulticastGroupData::GENERATOR_START - 1)));
        assert!(!pool.contains(&MulticastGroupId::MAX));
    }

    #[test]
    fn test_paired_allocation_and_cleanup() {
        let mut mcast_data = MulticastGroupData::new();

        // Get initial pool size
        let initial_pool_size = {
            let pool = mcast_data.free_group_ids.lock().unwrap();
            pool.len()
        };

        // Allocate both group IDs as a pair (simulating our "always allocate both" architecture)
        let external_id;
        let underlay_id;
        {
            external_id = mcast_data.generate_group_id().unwrap();
            underlay_id = mcast_data.generate_group_id().unwrap();

            // Verify both IDs are different
            assert_ne!(external_id.id(), underlay_id.id());

            // Pool should have 2 fewer IDs
            let pool = mcast_data.free_group_ids.lock().unwrap();
            assert_eq!(pool.len(), initial_pool_size - 2);
        }

        // Drop both IDs simultaneously (simulating MulticastGroup being dropped)
        drop(external_id);
        drop(underlay_id);

        // Both IDs should be returned to pool automatically
        let final_pool_size = {
            let pool = mcast_data.free_group_ids.lock().unwrap();
            pool.len()
        };

        // Pool should be back to original size
        assert_eq!(final_pool_size, initial_pool_size);
    }

    #[test]
    fn test_create_port_bitmap_empty() {
        let members: Vec<MulticastGroupMember> = vec![];
        let bitmap = create_port_bitmap(&members, Direction::External);
        // Empty bitmap should have no ports
        assert!(!bitmap.contains_port(0));
        assert!(!bitmap.contains_port(1));
    }

    #[test]
    fn test_create_port_bitmap_filters_by_direction() {
        let members = vec![
            MulticastGroupMember {
                port_id: QsfpPort::new(0).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::External,
            },
            MulticastGroupMember {
                port_id: RearPort::new(0).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::Underlay,
            },
            MulticastGroupMember {
                port_id: RearPort::new(1).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::External,
            },
            MulticastGroupMember {
                port_id: InternalPort::new(0).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::Underlay,
            },
        ];

        let external_bitmap = create_port_bitmap(&members, Direction::External);
        assert_eq!(external_bitmap, PortBitmap::from([1, 2, 0, 0, 0, 0, 0, 0]));

        let underlay_bitmap = create_port_bitmap(&members, Direction::Underlay);
        assert_eq!(underlay_bitmap, PortBitmap::from([0, 1, 1, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn test_create_port_bitmap_all_same_direction() {
        let members = vec![
            MulticastGroupMember {
                port_id: QsfpPort::new(5).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::External,
            },
            MulticastGroupMember {
                port_id: QsfpPort::new(10).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::External,
            },
            MulticastGroupMember {
                port_id: QsfpPort::new(15).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::External,
            },
        ];

        let bitmap = create_port_bitmap(&members, Direction::External);
        assert!(bitmap.contains_port(5));
        assert!(bitmap.contains_port(10));
        assert!(bitmap.contains_port(15));
        assert!(!bitmap.contains_port(1)); // Not in members

        // Underlay bitmap should be empty
        let underlay_bitmap = create_port_bitmap(&members, Direction::Underlay);
        assert!(!underlay_bitmap.contains_port(5));
        assert!(!underlay_bitmap.contains_port(10));
        assert!(!underlay_bitmap.contains_port(15));
    }

    fn external_ip(addr: &str) -> ExternalMulticastIp {
        addr.parse().unwrap()
    }

    #[test]
    fn test_nat_target_group_must_exist() {
        let mcast_data = MulticastGroupData::new();
        let nat_target = NatTarget {
            internal_ip: "ff04::1".parse().unwrap(),
            inner_mac: common::network::MacAddr::new(1, 0, 0x5e, 0, 0, 1),
            vni: common::network::Vni::new(1).unwrap(),
        };

        let err = mcast_data
            .get_nat_target_group(
                "239.1.1.1".parse().unwrap(),
                nat_target.try_into().unwrap(),
            )
            .unwrap_err();
        assert!(matches!(err, DpdError::MissingNatTarget(_)), "{err:?}");
    }

    fn source_entries(
        sources: Option<&[IpSrc]>,
    ) -> Result<Option<Vec<SourceEntry>>, MulticastGroupCreateExternalError>
    {
        sources
            .map(|sources| {
                sources.iter().cloned().map(SourceEntry::try_from).collect()
            })
            .transpose()
    }

    fn canonicalize_sources(
        group_ip: ExternalMulticastIp,
        sources: Option<Vec<IpSrc>>,
    ) -> Option<Vec<IpSrc>> {
        let entries = source_entries(sources.as_deref()).unwrap();

        SourceFilter::from_entries(group_ip, entries.as_deref())
            .unwrap()
            .to_ip_sources()
    }

    #[test]
    fn test_canonicalize_sources() {
        let asm_group = external_ip("224.1.2.3");

        // None stays None
        assert_eq!(canonicalize_sources(asm_group, None), None);

        // Empty vec normalizes to None
        assert_eq!(canonicalize_sources(asm_group, Some(vec![])), None);

        // Vec with only IpSrc::Any normalizes to None
        assert_eq!(
            canonicalize_sources(asm_group, Some(vec![IpSrc::Any])),
            None
        );

        // Vec with Any mixed with Exact normalizes to None (Any subsumes all)
        assert_eq!(
            canonicalize_sources(
                asm_group,
                Some(vec![
                    IpSrc::Exact(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
                    IpSrc::Any,
                ])
            ),
            None
        );

        // A vec with only Exact sources is deduplicated and sorted
        assert_eq!(
            canonicalize_sources(
                asm_group,
                Some(vec![
                    IpSrc::Exact(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
                    IpSrc::Exact(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                    IpSrc::Exact(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
                ])
            ),
            Some(vec![
                IpSrc::Exact(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                IpSrc::Exact(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            ])
        );

        // Single Exact source stays as-is
        let ipv6_group = external_ip("ff0e::1");
        assert_eq!(
            canonicalize_sources(
                ipv6_group,
                Some(vec![IpSrc::Exact(IpAddr::V6(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 1
                )))])
            ),
            Some(vec![IpSrc::Exact(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1
            )))])
        );
    }

    #[test]
    fn test_group_key_order_and_lookup() {
        let first_external = external_ip("224.1.2.3");
        let second_external = external_ip("239.255.255.250");
        let third_external = external_ip("ff0e::1");
        let underlay: UnderlayMulticastIpv6 = "ff04::1".parse().unwrap();

        let mut map: BTreeMap<GroupKey, u8> = BTreeMap::new();
        map.insert(GroupKey::external(third_external), 4);
        map.insert(GroupKey::external(second_external), 2);
        map.insert(GroupKey::underlay(underlay), 3);
        map.insert(GroupKey::external(first_external), 1);

        assert_eq!(map.get(&"224.1.2.3".parse::<IpAddr>().unwrap()), Some(&1));
        assert_eq!(
            map.get(&"239.255.255.250".parse::<IpAddr>().unwrap()),
            Some(&2)
        );
        assert_eq!(map.get(&"ff04::1".parse::<IpAddr>().unwrap()), Some(&3));
        assert_eq!(map.get(&"10.0.0.1".parse::<IpAddr>().unwrap()), None);

        let ipv6_only: Vec<IpAddr> = map
            .range((
                Bound::Included("ff00::".parse::<IpAddr>().unwrap()),
                Bound::Unbounded,
            ))
            .map(|(key, _)| key.ip())
            .collect();
        assert_eq!(
            ipv6_only,
            vec![
                "ff04::1".parse::<IpAddr>().unwrap(),
                "ff0e::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn test_source_filter_create_and_update_agree() {
        type SourceFilterCase =
            (&'static str, Option<Vec<IpSrc>>, Option<SourceFilter>);

        let exact_source = |addr: &str| addr.parse::<ExactSource>().unwrap();
        let exact = |addr: &str| IpSrc::Exact(addr.parse::<IpAddr>().unwrap());

        let cases: Vec<SourceFilterCase> = vec![
            // ASM: 1) absent, 2) empty, 3) just Any, and 4) mixed Any for
            // any source.
            ("224.1.2.3", None, Some(SourceFilter::Any)),
            ("224.1.2.3", Some(vec![]), Some(SourceFilter::Any)),
            ("224.1.2.3", Some(vec![IpSrc::Any]), Some(SourceFilter::Any)),
            (
                "224.1.2.3",
                Some(vec![IpSrc::Any, exact("10.1.1.1")]),
                Some(SourceFilter::Any),
            ),
            // ASM: exact sources are deduplicated and sorted.
            (
                "224.1.2.3",
                Some(vec![exact("10.1.1.2"), exact("10.1.1.1")]),
                Some(SourceFilter::from_exact([
                    exact_source("10.1.1.1"),
                    exact_source("10.1.1.2"),
                ])),
            ),
            // SSM: exact sources are required and preserved.
            (
                "232.1.2.3",
                Some(vec![exact("10.1.1.1")]),
                Some(SourceFilter::from_exact([exact_source("10.1.1.1")])),
            ),
            // SSM: 1) absent, 2) empty, 3) Any, and 4) mixed Any are rejected.
            ("232.1.2.3", None, None),
            ("232.1.2.3", Some(vec![]), None),
            ("232.1.2.3", Some(vec![IpSrc::Any]), None),
            ("232.1.2.3", Some(vec![IpSrc::Any, exact("10.1.1.1")]), None),
            ("ff0e::1", None, Some(SourceFilter::Any)),
            ("ff0e::1", Some(vec![]), Some(SourceFilter::Any)),
            ("ff0e::1", Some(vec![IpSrc::Any]), Some(SourceFilter::Any)),
            (
                "ff0e::1",
                Some(vec![IpSrc::Any, exact("2001:db8::1")]),
                Some(SourceFilter::Any),
            ),
            (
                "ff3e::4000:1",
                Some(vec![
                    exact("2001:db8::2"),
                    exact("2001:db8::1"),
                    exact("2001:db8::2"),
                ]),
                Some(SourceFilter::from_exact([
                    exact_source("2001:db8::1"),
                    exact_source("2001:db8::2"),
                ])),
            ),
            ("ff3e::4000:1", None, None),
            ("ff3e::4000:1", Some(vec![]), None),
            ("ff3e::4000:1", Some(vec![IpSrc::Any]), None),
            (
                "ff3e::4000:1",
                Some(vec![IpSrc::Any, exact("2001:db8::1")]),
                None,
            ),
            // Invalid source addresses and family mismatches are rejected.
            ("224.1.2.3", Some(vec![exact("2001:db8::1")]), None),
            ("ff0e::1", Some(vec![exact("10.1.1.1")]), None),
            ("232.1.2.3", Some(vec![exact("0.0.0.0")]), None),
            ("ff3e::4000:1", Some(vec![exact("fe80::1")]), None),
            ("224.1.2.3", Some(vec![IpSrc::Any, exact("224.9.9.9")]), None),
            ("224.1.2.3", Some(vec![IpSrc::Any, exact("2001:db8::1")]), None),
            (
                "ff0e::1",
                Some(vec![IpSrc::Any, exact("::ffff:192.0.2.1")]),
                None,
            ),
            ("ff0e::1", Some(vec![IpSrc::Any, exact("10.1.1.1")]), None),
        ];

        for (group_ip, sources, expected) in cases {
            let group = external_ip(group_ip);
            let body = serde_json::json!({
                "group_ip": group_ip,
                "tag": null,
                "internal_forwarding": {
                    "nat_target": {
                        "internal_ip": "ff04::1",
                        "inner_mac": { "a": [1, 0, 94, 0, 0, 1] },
                        "vni": 100,
                    }
                },
                "external_forwarding": { "vlan_id": null },
                "sources": serde_json::to_value(&sources).unwrap(),
            });

            let created = serde_json::from_value::<
                MulticastGroupCreateExternalEntry,
            >(body);
            let updated =
                source_entries(sources.as_deref()).and_then(|entries| {
                    SourceFilter::from_entries(group, entries.as_deref())
                });

            match expected {
                Some(expected) => {
                    let created = SourceFilter::from(&created.unwrap());
                    assert_eq!(
                        created, expected,
                        "create filter for {group_ip} with {sources:?}"
                    );
                    assert_eq!(
                        updated.unwrap(),
                        expected,
                        "update filter for {group_ip} with {sources:?}"
                    );
                }
                None => {
                    assert!(
                        created.is_err(),
                        "create should reject {group_ip} with {sources:?}"
                    );
                    assert!(
                        updated.is_err(),
                        "update should reject {group_ip} with {sources:?}"
                    );
                }
            }
        }
    }
}
