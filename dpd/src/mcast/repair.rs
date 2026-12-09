// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Oxide Computer Company

//! Repair of multicast group state after ASIC programming failures.
//!
//! Underlay (group) repair reads membership back from the SDE's multicast
//! state before rebuilding forwarding entries. External (group) repair
//! reprograms the stored configuration.
//!
//! Later requests can trigger a retry for groups in `pending_repairs`.

use std::net::IpAddr;

use aal::AsicMulticastOps;
use dpd_types::mcast::{Direction, IpSrc, UnderlayMulticastIpv6};
use slog::{error, warn};

use super::{
    External, GroupKey, GroupKind, MulticastGroup, MulticastGroupData,
    Replication, SourceFilter, Underlay, UnderlayGroup, apply_each,
    clear_source_filter, delete_group_from_asic, ensure_bitmap_vlan,
    mc_group_set, remove_unwanted_source_filters, reprogram_underlay_entries,
    resync_members_from_asic, set_external_route, set_source_filters,
    update_nat_tables,
};
use crate::{
    Switch,
    types::{DpdError, DpdResult},
};

/// Attempt a pending underlay repair and log any failure.
pub(super) fn try_underlay_repair(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    underlay_ip: UnderlayMulticastIpv6,
) {
    if let Err(e) = repair_pending_underlay_group(s, mcast, underlay_ip) {
        warn!(
            s.log,
            "multicast underlay repair deferred";
            "underlay_group" => %underlay_ip,
            "error" => ?e,
        );
    }
}

/// Repair an external group whose NAT entry may still point at this underlay
/// after a failed change of NAT target, or a pending external group that
/// references this underlay.
///
/// An underlay update rewrites the decap bitmap with the external group's
/// stored VLAN. Repair the external group before writing the bitmap.
/// Otherwise, traffic newly admitted by the failed update could be
/// forwarded on the stored VLAN.
pub(super) fn repair_external_for_underlay(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    underlay_ip: UnderlayMulticastIpv6,
) -> DpdResult<()> {
    let external_ip = mcast
        .pending_repairs
        .iter()
        .find_map(|(key, repair)| {
            (repair.nat_repair_target == Some(underlay_ip)).then_some(key.ip())
        })
        .or_else(|| {
            mcast
                .nat_target_refs
                .get(&underlay_ip)
                .filter(|key| mcast.pending_repairs.contains_key(*key))
                .map(|key| key.ip())
        });
    let Some(external_ip) = external_ip else {
        return Ok(());
    };
    let Some(orig) = mcast.groups.get(&external_ip).cloned() else {
        return Ok(());
    };
    let Some(group) = orig.as_external() else {
        return Err(DpdError::Other(format!(
            "multicast group {external_ip} is not an external group"
        )));
    };
    repair_pending_external_group(s, mcast, group)
}

fn repair_pending_underlay_group(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    underlay_ip: UnderlayMulticastIpv6,
) -> DpdResult<()> {
    let key = GroupKey::underlay(underlay_ip);
    if !mcast.pending_repairs.contains_key(&key) {
        return Ok(());
    }

    let group = mcast.groups.get(&key).ok_or_else(|| {
        DpdError::Missing(format!(
            "multicast group for IP {underlay_ip} not found"
        ))
    })?;
    let Some(group) = group.as_underlay() else {
        return Err(DpdError::Other(format!(
            "multicast group {underlay_ip} is not an underlay group"
        )));
    };
    let vlan_id = mcast.get_vlan_for_underlay_addr(underlay_ip);
    let observed =
        resync_underlay_group(s, group, vlan_id).ok_or_else(|| {
            DpdError::McastRepairPending(format!(
                "multicast group {underlay_ip} state is uncertain; retry the \
             request"
            ))
        })?;

    mcast.groups.insert(key, observed);
    mcast.pending_repairs.remove(&key);
    Ok(())
}

/// Repair pending ASIC entries for an external group from its stored
/// configuration.
pub(super) fn repair_pending_external_group(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    group: External<'_>,
) -> DpdResult<()> {
    let group_ip: IpAddr = group.group_ip().into();
    let Some(repair) = mcast.pending_repairs.get(&group_ip) else {
        return Ok(());
    };
    let nat_repair_target = repair.nat_repair_target;
    let wildcard_cleanup_pending =
        repair.sources_to_clear.contains(&IpSrc::Any);
    let nat_target = group.nat_target();
    let vlan_id = group.vlan_id();
    let sources = group.sources();

    let clear_unwanted_sources =
        |mcast: &mut MulticastGroupData| -> DpdResult<()> {
            if let Some(repair) = mcast.pending_repairs.get_mut(&group_ip) {
                apply_each(repair.sources_to_clear.iter().cloned(), |source| {
                    clear_source_filter(s, group_ip, source)
                })
                .map_err(|failures| failures.head.1)?;
                repair.sources_to_clear.clear();
            }
            remove_unwanted_source_filters(s, group_ip, sources, sources)
        };
    let repair_route = |mcast: &mut MulticastGroupData| -> DpdResult<()> {
        repair_pending_underlay_group(s, mcast, nat_target.into())?;
        let underlay = mcast.get_nat_target_group(group_ip, nat_target)?;
        ensure_bitmap_vlan(s, underlay, vlan_id)?;
        set_external_route(s, group_ip, vlan_id)
    };
    let restore_nat_and_sources = || -> DpdResult<()> {
        if nat_repair_target.is_some() {
            // The attempted NAT target may still receive traffic. Restore
            // the original target before reinstalling the external group's
            // original source filters.
            update_nat_tables(s, group_ip, nat_target.into())?;
            set_source_filters(s, group_ip, sources)
        } else {
            // Restore the source filters before writing a NAT entry that
            // may resume forwarding.
            set_source_filters(s, group_ip, sources)?;
            update_nat_tables(s, group_ip, nat_target.into())
        }
    };

    let repaired = match sources {
        SourceFilter::Any => repair_route(mcast)
            .and_then(|()| update_nat_tables(s, group_ip, nat_target.into()))
            .and_then(|()| set_source_filters(s, group_ip, sources))
            .and_then(|()| clear_unwanted_sources(mcast)),
        SourceFilter::Exact(_) if wildcard_cleanup_pending => {
            set_source_filters(s, group_ip, sources)
                .and_then(|()| clear_unwanted_sources(mcast))
                .and_then(|()| repair_route(mcast))
                .and_then(|()| restore_nat_and_sources())
        }
        SourceFilter::Exact(_) => clear_unwanted_sources(mcast)
            .and_then(|()| repair_route(mcast))
            .and_then(|()| restore_nat_and_sources()),
    };

    if let Err(e) = repaired {
        error!(
            s.log,
            "failed to repair multicast group";
            "group_ip" => %group_ip,
            "error" => ?e,
        );
        return Err(DpdError::McastRepairPending(format!(
            "multicast group {group_ip} state is uncertain; retry the request"
        )));
    }

    mcast.pending_repairs.remove(&group_ip);
    if let Some(target) = nat_repair_target {
        try_underlay_repair(s, mcast, target);
    }
    Ok(())
}

/// Repair any pending change of NAT target for this underlay, then repair
/// the underlay group.
pub(super) fn repair_underlay(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    underlay_ip: UnderlayMulticastIpv6,
) -> DpdResult<()> {
    repair_external_for_underlay(s, mcast, underlay_ip)?;
    repair_pending_underlay_group(s, mcast, underlay_ip)
}

/// Recover an underlay group if the rollback also failed.
///
/// If resync fails, keep the group pending repair while an external group
/// references it. An unreferenced group can be removed if its ASIC cleanup
/// succeeds.
pub(super) fn recover_underlay_after_rollback(
    s: &Switch,
    mcast: &mut MulticastGroupData,
    group_ip: UnderlayMulticastIpv6,
    base: MulticastGroup,
    replication: Replication,
    err: DpdError,
) -> DpdError {
    if !matches!(err, DpdError::Unwind { .. }) {
        return err;
    }

    let group_key = GroupKey::underlay(group_ip);
    let underlay = UnderlayGroup { group_ip, replication };
    let group_entry =
        MulticastGroup { kind: GroupKind::Underlay(underlay.clone()), ..base };

    mcast.mark_pending([group_key]);
    let vlan_id = mcast.get_vlan_for_underlay_addr(group_ip);
    let resynced = resync_underlay_group(
        s,
        Underlay { group: &group_entry, underlay: &underlay },
        vlan_id,
    );
    if let Some(resynced) = resynced {
        mcast.groups.insert(group_key, resynced);
        mcast.pending_repairs.remove(&group_key);
        return err;
    }

    if let Some(external_key) = mcast.nat_target_refs.get(&group_ip).copied() {
        warn!(
            s.log,
            "retaining multicast group after failed resync because an \
             external group references it";
            "group_ip" => %group_ip,
            "external_group_ip" => %external_key.ip(),
        );
        mcast.groups.insert(group_key, group_entry);
        return err;
    }

    match delete_group_from_asic(s, &group_entry, None) {
        Ok(()) => {
            warn!(
                s.log,
                "cleared multicast group after failed resync; the control \
                 plane will recreate it";
                "group_ip" => %group_ip,
            );
            mcast.groups.remove(&group_key);
            mcast.pending_repairs.remove(&group_key);
        }
        Err((e, _)) => {
            error!(
                s.log,
                "failed to clear multicast group after failed resync; \
                 retaining the member union";
                "group_ip" => %group_ip,
                "error" => ?e,
            );
            mcast.groups.insert(group_key, group_entry);
        }
    }
    err
}

fn resync_underlay_group(
    s: &Switch,
    group_entry: Underlay<'_>,
    vlan_id: Option<u16>,
) -> Option<MulticastGroup> {
    let resynced = resync_members_from_asic(s, group_entry)?;
    let resynced_entry =
        Underlay { group: group_entry.group, underlay: &resynced };
    for direction in [Direction::External, Direction::Underlay] {
        let group_id = resynced_entry.group_id(direction);
        if !s.asic_hdl.mc_group_exists(group_id)
            && let Err(e) = mc_group_set(s, group_id)
        {
            error!(
                s.log,
                "failed to restore multicast group during recovery";
                "group_ip" => %group_entry.group_ip(),
                "group_id" => group_id,
                "error" => ?e,
            );
            return None;
        }
    }

    let reprogrammed = reprogram_underlay_entries(
        s,
        resynced_entry,
        vlan_id,
        group_entry.members(),
    );
    match reprogrammed {
        Ok(()) => Some(group_entry.with_underlay(resynced)),
        Err(e) => {
            error!(
                s.log,
                "failed to reprogram multicast forwarding entries during \
                 recovery";
                "group_ip" => %group_entry.group_ip(),
                "error" => ?e,
            );
            None
        }
    }
}
