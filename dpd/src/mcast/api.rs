// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Oxide Computer Company

use std::{
    net::{IpAddr, Ipv6Addr},
    ops::Bound,
};

use aal::AsicMulticastOps;
use dpd_types::mcast::{
    Direction, ExternalMulticastIp, MulticastGroupCreateExternalEntry,
    MulticastGroupCreateUnderlayEntry, MulticastGroupExternalResponse,
    MulticastGroupResponse, MulticastGroupUnderlayResponse,
    MulticastGroupUpdateExternalEntry, MulticastGroupUpdateUnderlayEntry,
    MulticastTag, SourceFilter, UnderlayMulticastIpv6,
};
use slog::error;
use uuid::Uuid;

use super::{
    BitmapVlanUpdate, External, ExternalGroup, GroupKey, GroupKind,
    MulticastGroup, MulticastGroupData, MulticastReplicationInfo, Replication,
    Underlay, UnderlayGroup, add_ports_to_groups,
    cleanup_empty_group_replication, clear_external_entries,
    configure_external_tables, configure_underlay_tables, create_asic_group,
    create_port_bitmap, delete_external_group, delete_underlay_group,
    do_vlan_propagation, mc_group_set, process_membership_changes,
    remove_unwanted_group_members,
    repair::{
        recover_underlay_after_rollback, repair_external_for_underlay,
        repair_pending_external_group, repair_underlay,
    },
    resync_members_from_asic,
    rollback::{GroupCreateRollbackContext, GroupUpdateRollbackContext},
    set_replication_entry, update_external_tables,
};
use crate::{
    Switch, table,
    types::{DpdError, DpdResult, after_unwind},
};

/// Add an external multicast group to the switch: bind the address to its
/// NAT-target underlay group's ASIC groups and program the NAT and L3 route
/// entries.
///
/// If rollback fails, dpd retains the group and marks it for repair.
/// A repeat create for that group returns [`DpdError::Exists`].
pub(crate) fn add_group_external(
    s: &Switch,
    group_info: MulticastGroupCreateExternalEntry,
) -> DpdResult<MulticastGroupExternalResponse> {
    let group_ip = group_info.group_ip();
    let group_key = GroupKey::external(group_ip);
    let group_addr: IpAddr = group_ip.into();
    let sources = SourceFilter::from(&group_info);
    let nat_target = group_info.internal_forwarding().nat_target;
    let vlan_id = group_info.external_forwarding().vlan_id;

    // Acquire the lock to the multicast data structure at the start to ensure
    // deterministic operation order
    let mut mcast = s.mcast.lock().unwrap();

    mcast.ensure_group_missing(group_key)?;
    mcast.get_nat_target_group(group_addr, nat_target)?;
    if let Some(vlan_id) = vlan_id {
        common::network::validate_vlan(vlan_id)?;
    }

    let tag = match group_info.tag() {
        Some(t) => String::from(t.parse::<MulticastTag>()?),
        None => generate_default_tag(group_addr)?,
    };

    repair_underlay(s, &mut mcast, nat_target.into())?;
    let nat_target_group =
        mcast.get_nat_target_group(group_addr, nat_target)?;

    // Set IDs to match the underlay group from the NAT target
    let external_pooled_id = nat_target_group.external_pooled_id.clone();
    let underlay_pooled_id = nat_target_group.underlay_pooled_id.clone();

    let external_group = ExternalGroup {
        group_ip,
        nat_target,
        vlan_id,
        sources: sources.clone(),
    };
    let group = MulticastGroup {
        external_pooled_id,
        underlay_pooled_id,
        tag,
        kind: GroupKind::External(external_group.clone()),
    };
    let response: MulticastGroupExternalResponse =
        External { group: &group, external: &external_group }.into();

    let admin_local_ip: UnderlayMulticastIpv6 = nat_target.into();

    clear_external_entries(s, group_addr)?;

    // Create rollback context once for reuse throughout this function
    let rollback_ctx = GroupCreateRollbackContext::new_external(
        s,
        group_ip,
        group.external_group_id(),
        group.underlay_group_id(),
        &sources,
    );

    let configured =
        do_vlan_propagation(s, group_addr, vlan_id, nat_target_group)
            .and_then(|()| {
                configure_external_tables(
                    s,
                    group_addr,
                    nat_target.into(),
                    vlan_id,
                    &sources,
                )
            })
            .map_err(|e| {
                rollback_ctx.rollback_with_vlan_restore(e, nat_target_group)
            });

    if let Err(err) = configured {
        if matches!(err, DpdError::Unwind { .. }) {
            mcast.mark_pending([group_key, GroupKey::underlay(admin_local_ip)]);
            mcast.groups.insert(group_key, group);
            mcast.add_forwarding_refs(group_key, admin_local_ip);
        }
        return Err(err);
    }

    mcast.groups.insert(group_key, group);
    mcast.add_forwarding_refs(group_key, admin_local_ip);

    Ok(response)
}

/// Add an underlay multicast group to the switch, which creates the group on
/// the ASIC and associates it with a group IP address and updates associated
/// tables for multicast replication and L3 routing.
///
/// If rollback fails, dpd retains the group and marks it for repair.
/// A repeat create for that group returns [`DpdError::Exists`].
pub(crate) fn add_group_underlay(
    s: &Switch,
    group_info: MulticastGroupCreateUnderlayEntry,
) -> DpdResult<MulticastGroupUnderlayResponse> {
    let group_ip = group_info.group_ip;
    let group_key = GroupKey::underlay(group_ip);

    // Acquire the lock to the multicast data structure at the start to ensure
    // deterministic operation order
    let mut mcast = s.mcast.lock().unwrap();

    mcast.ensure_group_missing(group_key)?;

    let ipv6 = Ipv6Addr::from(group_ip);
    table::mcast::mcast_replication::clear_ipv6_entry(s, ipv6)?;
    table::mcast::mcast_route::clear_ipv6_entry(s, ipv6)?;

    let tag = match &group_info.tag {
        Some(t) => String::from(t.parse::<MulticastTag>()?),
        None => generate_default_tag(group_ip.into())?,
    };
    // Always allocate both group IDs to avoid allocation interleaving during
    // member addition
    let external_pooled_id = mcast.generate_group_id()?;
    let underlay_pooled_id = mcast.generate_group_id()?;

    // Create rollback context for cleanup if operations fail
    let rollback_ctx = GroupCreateRollbackContext::new_underlay(
        s,
        group_ip,
        external_pooled_id.id(),
        underlay_pooled_id.id(),
    );

    // Get VLAN ID from referencing external groups
    let vlan_id = mcast.get_vlan_for_underlay_addr(group_ip);
    let external_group_id = external_pooled_id.id();
    let underlay_group_id = underlay_pooled_id.id();

    // Only configure replication if there are members
    let repl = (!group_info.members.is_empty())
        .then(|| MulticastReplicationInfo::new(external_group_id));

    // Remove any stale decap bitmap data for external multicast groups
    // before (re-)using the recycled external ID.
    //
    // A failed rollback can leave ASIC entries behind. A restart can also
    // repopulate the free pool while the ASIC retains its entries.
    //
    // `tbl_decap_ports` is keyed only by `egress_rid`, letting a group
    // without a bitmap of its own inherit a stale entry.
    //
    // `?` exits only the closure. Rollback handles the error below.
    let configured = (|| {
        table::mcast::mcast_egress::clear_bitmap_entry(s, external_group_id)?;
        create_asic_group(s, external_group_id, group_ip.into())?;
        create_asic_group(s, underlay_group_id, group_ip.into())?;
        if let Some(info) = repl.as_ref() {
            add_ports_to_groups(
                s,
                group_ip.into(),
                &group_info.members,
                external_group_id,
                underlay_group_id,
                info,
            )?;
        }
        configure_underlay_tables(
            s,
            group_ip,
            external_group_id,
            underlay_group_id,
            repl.as_ref(),
            &group_info.members,
            vlan_id,
        )
    })();

    let underlay_group = UnderlayGroup {
        group_ip,
        replication: match repl {
            Some(info) => Replication::new(info, group_info.members),
            None => Replication::Empty,
        },
    };
    let group = MulticastGroup {
        external_pooled_id,
        underlay_pooled_id,
        tag,
        kind: GroupKind::Underlay(underlay_group.clone()),
    };

    if let Err(e) = configured {
        let err = rollback_ctx.rollback(e);
        if matches!(err, DpdError::Unwind { .. }) {
            mcast.mark_pending([group_key]);
            mcast.groups.insert(group_key, group);
        }
        return Err(err);
    }

    let response: MulticastGroupUnderlayResponse =
        Underlay { group: &group, underlay: &underlay_group }.into();
    mcast.pending_repairs.remove(&group_key);
    mcast.groups.insert(group_key, group);
    Ok(response)
}

/// Delete a multicast group from the switch, including all associated tables
/// and port mappings.
///
/// # Arguments
///
/// * `s` - Switch instance containing the multicast state.
/// * `group_ip` - IP address of the multicast group to delete.
/// * `tag` - Tag for validation. Must match the group's existing tag.
///
/// # Errors
///
/// Returns an error if:
/// - The group does not exist ([`DpdError::Missing`]).
/// - The provided tag does not match the group's existing tag.
/// - An external group still uses the underlay group as its NAT target.
pub(crate) fn del_group(
    s: &Switch,
    group_ip: IpAddr,
    tag: &str,
) -> DpdResult<()> {
    let mut mcast = s.mcast.lock().unwrap();
    delete_group_by_ip(s, &mut mcast, group_ip, tag)
}

fn delete_group_by_ip(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    group_ip: IpAddr,
    tag: &str,
) -> DpdResult<()> {
    let group = mcast.groups.get(&group_ip).ok_or_else(|| {
        DpdError::Missing(format!(
            "Multicast group for IP {group_ip} not found"
        ))
    })?;

    // Check if this is an underlay group referenced by an external group.
    if let GroupKind::Underlay(UnderlayGroup { group_ip, .. }) = &group.kind
        && let Some(external_ip) = mcast.nat_target_refs.get(group_ip)
    {
        return Err(DpdError::McastGroupReferenced(format!(
            "cannot delete underlay group {group_ip}: still referenced \
             by external group {} via NAT target",
            external_ip.ip(),
        )));
    }

    group.validate_tag(tag)?;

    let orig = group.clone();
    match &orig.kind {
        GroupKind::Underlay(UnderlayGroup { group_ip, .. }) => {
            delete_underlay_group(s, mcast, *group_ip)
        }
        GroupKind::External(external) => {
            delete_external_group(s, mcast, External { group: &orig, external })
        }
    }
}

/// Get an underlay multicast group configuration by admin-local IPv6 address.
pub(crate) fn get_group_underlay(
    s: &Switch,
    admin_local: UnderlayMulticastIpv6,
) -> DpdResult<MulticastGroupUnderlayResponse> {
    let mut mcast = s.mcast.lock().unwrap();
    let group_ip = IpAddr::V6(admin_local.into());
    MulticastGroupUnderlayResponse::try_from(&observed_group(
        s, &mut mcast, group_ip,
    )?)
}

/// Get a multicast group configuration.
pub(crate) fn get_group(
    s: &Switch,
    group_ip: IpAddr,
) -> DpdResult<MulticastGroupResponse> {
    let mut mcast = s.mcast.lock().unwrap();
    Ok((&observed_group(s, &mut mcast, group_ip)?).into())
}

/// Get a multicast group's stored tag without reading or repairing its ASIC
/// state.
pub(crate) fn group_tag(s: &Switch, group_ip: IpAddr) -> DpdResult<String> {
    let mcast = s.mcast.lock().unwrap();
    mcast.groups.get(&group_ip).map(|group| group.tag.clone()).ok_or_else(
        || {
            DpdError::Missing(format!(
                "multicast group for IP {group_ip} not found"
            ))
        },
    )
}

/// Read a multicast group's configuration and attempt pending repairs.
///
/// Use the stored configuration for an external group. For an underlay
/// group with a pending repair, return the repaired configuration.
/// Otherwise report membership read back from the SDE's multicast state. Use
/// stored membership if readback is unsupported or fails.
///
/// # Errors
///
/// Returns [`DpdError::Missing`] if the group is missing or
/// [`DpdError::McastRepairPending`] if a repair attempt fails.
fn observed_group(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    group_ip: IpAddr,
) -> DpdResult<MulticastGroup> {
    let orig = mcast.groups.get(&group_ip).cloned().ok_or_else(|| {
        DpdError::Missing(format!(
            "multicast group for IP {group_ip} not found"
        ))
    })?;
    let underlay = match &orig.kind {
        GroupKind::External(external) => {
            repair_pending_external_group(
                s,
                mcast,
                External { group: &orig, external },
            )?;
            return Ok(orig);
        }
        GroupKind::Underlay(underlay) => Underlay { group: &orig, underlay },
    };
    let underlay_ip = underlay.group_ip();

    let domains_present = [Direction::External, Direction::Underlay]
        .into_iter()
        .all(|direction| {
            s.asic_hdl.mc_group_exists(underlay.group_id(direction))
        });
    if !domains_present {
        mcast.mark_pending([GroupKey::underlay(underlay_ip)]);
    }

    if !mcast.pending_repairs.contains_key(&group_ip) {
        let observed = resync_members_from_asic(s, underlay)
            .map(|observed| underlay.with_underlay(observed));
        return Ok(observed.unwrap_or(orig));
    }

    repair_underlay(s, mcast, underlay_ip)?;
    Ok(mcast.groups[&group_ip].clone())
}

/// Update an external group's forwarding, VLAN, and sources under its tag.
pub(crate) fn modify_group_external(
    s: &Switch,
    group_ip: ExternalMulticastIp,
    tag: &str,
    new_group_info: MulticastGroupUpdateExternalEntry,
) -> DpdResult<MulticastGroupExternalResponse> {
    let group_key = GroupKey::external(group_ip);
    let group_addr: IpAddr = group_ip.into();
    let mut mcast = s.mcast.lock().unwrap();

    // Check existence and validate tag before making any changes
    let group_entry =
        mcast.groups.get(&group_key).cloned().ok_or_else(|| {
            DpdError::Missing(format!(
                "Multicast group for IP {group_addr} not found"
            ))
        })?;
    group_entry.validate_tag(tag)?;

    let Some(orig) = group_entry.as_external() else {
        return Err(DpdError::Other(format!(
            "multicast group {group_addr} is not an external group"
        )));
    };
    let &ExternalGroup {
        sources: ref old_sources,
        nat_target: old_nat_target,
        vlan_id: old_vlan_id,
        ..
    } = orig.external;

    let new_sources = match new_group_info.sources.as_deref() {
        Some(sources) => SourceFilter::from_entries(group_ip, Some(sources))
            .map_err(|e| DpdError::Invalid(e.to_string()))?,
        None => old_sources.clone(),
    };

    let nat_target = new_group_info.internal_forwarding.nat_target;
    // The request replaces the VLAN. `None` clears it.
    let new_vlan_id = new_group_info.external_forwarding.vlan_id;
    mcast.get_nat_target_group(group_addr, nat_target)?;
    if let Some(vlan_id) = new_vlan_id {
        common::network::validate_vlan(vlan_id)?;
    }

    repair_pending_external_group(s, &mut mcast, orig)?;
    repair_underlay(s, &mut mcast, nat_target.into())?;
    let new_underlay_group =
        mcast.get_nat_target_group(group_addr, nat_target)?;

    let old_underlay_ip: UnderlayMulticastIpv6 = old_nat_target.into();
    let new_underlay_ip: UnderlayMulticastIpv6 = nat_target.into();

    let target_changed = old_underlay_ip != new_underlay_ip;
    let old_underlay_group =
        mcast.groups.get(&IpAddr::V6(old_underlay_ip.into()));

    let target_bitmap =
        (target_changed || old_vlan_id != new_vlan_id).then(|| {
            BitmapVlanUpdate {
                group: new_underlay_group,
                old_vlan_id: mcast.get_vlan_for_underlay_addr(new_underlay_ip),
                new_vlan_id,
            }
        });
    let stale_bitmap =
        old_underlay_group.filter(|_| target_changed && old_vlan_id.is_some());

    if let Err(failure) = update_external_tables(
        s,
        &group_entry,
        (nat_target, new_vlan_id),
        old_sources,
        &new_sources,
        target_bitmap.as_ref(),
        stale_bitmap,
    ) {
        if failure.underlay_repair_needed {
            mcast.mark_pending([
                GroupKey::underlay(old_underlay_ip),
                GroupKey::underlay(new_underlay_ip),
            ]);
        }
        if matches!(failure.error, DpdError::Unwind { .. }) {
            mcast.pending_repairs.insert(group_key, failure.repair);
        }
        return Err(failure.error);
    }

    let external_group = ExternalGroup {
        group_ip,
        nat_target,
        vlan_id: new_vlan_id,
        sources: new_sources,
    };
    let updated_group = MulticastGroup {
        external_pooled_id: new_underlay_group.external_pooled_id.clone(),
        underlay_pooled_id: new_underlay_group.underlay_pooled_id.clone(),
        kind: GroupKind::External(external_group.clone()),
        ..group_entry
    };

    // Update NAT target references if NAT target changed
    if target_changed {
        mcast.rm_forwarding_refs(old_underlay_ip);
        mcast.add_forwarding_refs(group_key, new_underlay_ip);
    }

    let response: MulticastGroupExternalResponse =
        External { group: &updated_group, external: &external_group }.into();
    mcast.groups.insert(group_key, updated_group);
    Ok(response)
}

/// The step at which an underlay membership update failed, which helps decide
/// how the update should be rolled back.
#[derive(Clone, Copy, Debug)]
enum UpdateStep {
    /// Adding or removing requested members.
    Members,
    /// Removing installed members that the request does not include.
    UnwantedMembers,
    /// Writing the bitmap, replication, or empty-group cleanup entries.
    Tables,
}

/// Update an underlay group's members under its tag.
///
/// If rollback fails with no external group referencing the group, recovery
/// can remove it. The control plane recreates it with its RPW.
pub(crate) fn modify_group_underlay(
    s: &Switch,
    group_ip: UnderlayMulticastIpv6,
    tag: &str,
    new_group_info: MulticastGroupUpdateUnderlayEntry,
) -> DpdResult<MulticastGroupUnderlayResponse> {
    let mut mcast = s.mcast.lock().unwrap();

    let group_key = GroupKey::underlay(group_ip);

    // Check existence and validate tag before making any changes
    let Some(existing_group) = mcast.groups.get(&group_key) else {
        return Err(DpdError::Missing(format!(
            "Multicast group for IP {group_ip} not found"
        )));
    };

    existing_group.validate_tag(tag)?;

    let members = new_group_info.members;
    if members.is_empty() {
        repair_external_for_underlay(s, &mut mcast, group_ip)?;
        if mcast.pending_repairs.contains_key(&group_key) {
            let group = &mcast.groups[&group_key];
            table::mcast::mcast_route::set_ipv6_entry(
                s,
                group_ip.into(),
                None,
            )?;
            for direction in [Direction::External, Direction::Underlay] {
                let group_id = group.group_id(direction);
                if !s.asic_hdl.mc_group_exists(group_id) {
                    mc_group_set(s, group_id)?;
                }
            }
        }
    } else {
        repair_underlay(s, &mut mcast, group_ip)?;
    }
    let external_group_vlan_id = mcast.get_vlan_for_underlay_addr(group_ip);
    let orig = mcast.groups[&group_key].clone();
    let Some(underlay) = orig.as_underlay() else {
        return Err(DpdError::Other(format!(
            "multicast group {group_ip} is not an underlay group"
        )));
    };

    let info = orig.replication_info().cloned().unwrap_or_else(|| {
        MulticastReplicationInfo::new(orig.external_group_id())
    });

    let widened = (!members.is_empty())
        .then(|| orig.widened_external_bitmap(&members))
        .flatten();
    let orig_bitmap = create_port_bitmap(orig.members(), Direction::External);
    let union_bitmap = widened.as_ref().unwrap_or(&orig_bitmap);
    let requested_bitmap = create_port_bitmap(&members, Direction::External);
    let set_bitmap = |bitmap: &table::mcast::mcast_egress::PortBitmap| {
        table::mcast::mcast_egress::set_bitmap_entry(
            s,
            orig.external_group_id(),
            bitmap,
            external_group_vlan_id,
        )
        .map_err(|e| (UpdateStep::Tables, e))
    };

    let mut added_members = Vec::new();
    let mut removed_members = Vec::new();
    // `?` exits only the closure. Rollback uses the failed step and the
    // port changes recorded so far.
    let programmed = (|| {
        if !members.is_empty() && widened.is_some() {
            set_bitmap(union_bitmap)?;
        }

        // First, remove ports from ASIC groups before cleaning up
        // replication table entries, otherwise stale ports cause
        // subsequent re-adds to fail with "already contains port".
        process_membership_changes(
            s,
            &members,
            &orig,
            &info,
            &mut added_members,
            &mut removed_members,
        )
        .map_err(|e| (UpdateStep::Members, e))?;
        remove_unwanted_group_members(s, &orig, &members)
            .map_err(|e| (UpdateStep::UnwantedMembers, e))?;

        if members.is_empty() {
            return cleanup_empty_group_replication(s, underlay)
                .map_err(|e| (UpdateStep::Tables, e));
        }

        // Ensure the bitmap exists before the replication entry. The VLAN
        // comes from the referencing external group. The bitmap covers
        // overlay members only because decapsulation applies only to overlay
        // traffic.
        if widened.is_none() {
            set_bitmap(union_bitmap)?;
        }

        // Write the replication entry on every update with members.
        // This restores an entry lost during a partial delete.
        //
        // If the replication write fails, rollback tries to remove a newly
        // added bitmap. If that cleanup also fails, a bitmap can remain
        // without a replication entry that uses it.
        set_replication_entry(s, underlay, &info)
            .map_err(|e| (UpdateStep::Tables, e))?;
        if &requested_bitmap != union_bitmap {
            set_bitmap(&requested_bitmap)?;
        }
        Ok(())
    })();

    if let Err((step, e)) = programmed {
        let (restore_tables, mark_for_repair) = match step {
            UpdateStep::Members => (widened.is_some(), false),
            // Readback can find ports outside the recorded membership
            // changes. If this step fails, mark the group for repair even
            // when rollback of the recorded changes succeeds.
            UpdateStep::UnwantedMembers => (widened.is_some(), true),
            UpdateStep::Tables => (true, false),
        };
        let rollback_ctx =
            GroupUpdateRollbackContext::new(s, &orig, external_group_vlan_id);
        let err = if restore_tables {
            rollback_ctx.rollback_underlay_and_restore(
                e,
                &info,
                &added_members,
                &removed_members,
            )
        } else {
            after_unwind(
                e,
                rollback_ctx.rollback_underlay_update(
                    &added_members,
                    &removed_members,
                    &info,
                ),
            )
        };
        if mark_for_repair {
            mcast.mark_pending([group_key]);
        }
        let mut replication = underlay.replication().clone();
        replication.add_members(info, &members);
        return Err(recover_underlay_after_rollback(
            s,
            &mut mcast,
            group_ip,
            orig,
            replication,
            err,
        ));
    }

    let underlay_group = UnderlayGroup {
        group_ip,
        replication: Replication::new(info, members),
    };
    let group = MulticastGroup {
        kind: GroupKind::Underlay(underlay_group.clone()),
        ..orig
    };
    let response: MulticastGroupUnderlayResponse =
        Underlay { group: &group, underlay: &underlay_group }.into();
    mcast.groups.insert(group_key, group);
    mcast.pending_repairs.remove(&group_key);
    Ok(response)
}

/// List all multicast groups over a range.
pub(crate) fn get_range(
    s: &Switch,
    last: Option<IpAddr>,
    limit: usize,
    tag: Option<&str>,
) -> DpdResult<Vec<MulticastGroupResponse>> {
    let mut mcast = s.mcast.lock().unwrap();

    let lower_bound = match last {
        None => Bound::Unbounded,
        Some(last_ip) => Bound::Excluded(last_ip),
    };

    let group_ips = mcast
        .groups
        .range((lower_bound, Bound::Unbounded))
        .filter(|&(_key, group)| {
            // Filter by tag if specified
            tag.is_none_or(|tag_filter| group.tag == tag_filter)
        })
        .map(|(key, _group)| key.ip())
        .take(limit)
        .collect::<Vec<_>>();

    group_ips
        .into_iter()
        .map(|group_ip| match observed_group(s, &mut mcast, group_ip) {
            Err(DpdError::McastRepairPending(_)) => {
                Ok((&mcast.groups[&group_ip]).into())
            }
            res => res.map(|group| (&group).into()),
        })
        .collect()
}

/// Reset all multicast groups (and associated routes) for a given tag.
pub(crate) fn reset_tag(s: &Switch, tag: &str) -> DpdResult<()> {
    let mut mcast = s.mcast.lock().unwrap();
    let (external_groups, underlay_groups) = mcast
        .groups
        .iter()
        .filter_map(|(key, group)| {
            (group.tag == tag).then_some((
                key.ip(),
                matches!(group.kind, GroupKind::External(_)),
            ))
        })
        .partition::<Vec<_>, _>(|(_, is_external)| *is_external);

    // Delete external groups first since they reference underlay groups
    // via NAT targets. Pass the tag for validation.
    for (group_ip, _) in external_groups.into_iter().chain(underlay_groups) {
        if let Err(e) = delete_group_by_ip(s, &mut mcast, group_ip, tag) {
            error!(
                s.log,
                "failed to delete multicast group for IP {group_ip}: {e:?}"
            );
            return Err(e);
        }
    }

    Ok(())
}

/// Generate a default tag for a multicast group if none is provided.
///
/// Update and delete ops require a matching tag, leading creation to return
/// the generated value to the caller. The format is `{uuid}:{group_ip}`, as in
/// Omicron. A fresh UUID prevents requests with the old tag from matching a
/// replacement group at the same IP.
fn generate_default_tag(group_ip: IpAddr) -> DpdResult<String> {
    let tag = format!("{}:{group_ip}", Uuid::new_v4());
    Ok(String::from(tag.parse::<MulticastTag>()?))
}
