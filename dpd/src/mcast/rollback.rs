// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Rollback contexts for multicast group operations.
//!
//! This module provides consistent rollback handling for multicast group
//! creation and update operations. It includes context helpers that capture
//! rollback parameters once and provide reusable error handling throughout
//! multi-step operations.

use std::{collections::BTreeSet, fmt, net::IpAddr};

use aal::{AsicError, AsicMulticastOps};
use slog::{debug, error, warn};

use super::{
    BitmapVlanUpdate, Direction, ExternalMulticastIp, ExternalNatTarget,
    GroupKind, IpSrc, MulticastGroup, MulticastGroupId, MulticastGroupMember,
    MulticastReplicationInfo, Replication, SourceFilter, Underlay,
    UnderlayGroup, UnderlayMulticastIpv6, clear_source_filter,
    create_port_bitmap, mc_group_clear, mc_group_set, mc_port_clear,
    mc_port_set, set_group_bitmap_entries, set_replication_entry,
    set_source_filter, update_nat_tables,
};
use crate::{
    Switch, table,
    types::{DpdError, DpdResult, after_unwind},
};

const ROLLBACK_FAILURE_MSG: &str = "failed operation during rollback";

/// Drain the iterator and return the first error, if any.
///
/// Advance the iterator after an error. An iterator built with `map` runs
/// each undo step as its result is requested.
// `try_fold` would skip remaining undo steps after the first error.
#[allow(clippy::manual_try_fold)]
pub(super) fn drain_results(
    steps: impl IntoIterator<Item = DpdResult<()>>,
) -> DpdResult<()> {
    steps.into_iter().fold(Ok(()), |outcome, step| outcome.and(step))
}

/// Remove each filter entry, reporting failures without aborting early.
fn remove_source_filters<E>(
    sources: &SourceFilter,
    mut remove: impl FnMut(IpSrc) -> Result<(), E>,
) -> Vec<(IpSrc, E)> {
    sources
        .iter()
        .filter_map(|source| remove(source.clone()).err().map(|e| (source, e)))
        .collect()
}

/// Set the group's egress bitmap VLAN to `target_vlan_id`.
/// Rewrite an external group's route first when the VLAN changes.
fn restore_vlan_tables(
    s: &Switch,
    group: &MulticastGroup,
    current_vlan_id: Option<u16>,
    target_vlan_id: Option<u16>,
) -> DpdResult<()> {
    let route_changed = current_vlan_id != target_vlan_id
        && matches!(group.kind, GroupKind::External(_));
    let route = match group.ip() {
        IpAddr::V4(ipv4) if route_changed => {
            table::mcast::mcast_route::set_ipv4_entry(s, ipv4, target_vlan_id)
        }
        IpAddr::V6(ipv6) if route_changed => {
            table::mcast::mcast_route::set_ipv6_entry(s, ipv6, target_vlan_id)
        }
        IpAddr::V4(_) | IpAddr::V6(_) => Ok(()),
    };
    match group.ip() {
        IpAddr::V4(_) => route,
        IpAddr::V6(_) => route
            .and_then(|()| set_group_bitmap_entries(s, group, target_vlan_id)),
    }
}

/// Trait providing shared rollback functionality for multicast group operations.
///
/// This trait encapsulates common rollback operations that are needed by both
/// group creation and update contexts.
trait RollbackOps {
    fn switch(&self) -> &Switch;
    fn group_ip(&self) -> IpAddr;
    fn external_group_id(&self) -> MulticastGroupId;
    fn underlay_group_id(&self) -> MulticastGroupId;

    /// ASIC group with members of `direction`.
    fn group_id(&self, direction: Direction) -> MulticastGroupId {
        match direction {
            Direction::External => self.external_group_id(),
            Direction::Underlay => self.underlay_group_id(),
        }
    }

    /// Undo port changes in reverse: first remove `added_ports`, then re-add
    /// `removed_ports`. Every port is attempted; the first error is returned.
    fn undo_port_changes(
        &self,
        added_ports: &[MulticastGroupMember],
        removed_ports: &[MulticastGroupMember],
        repl: &MulticastReplicationInfo,
    ) -> DpdResult<()> {
        let switch = self.switch();
        let mut first_err = None;

        // Remove added ports
        for member in added_ports.iter().rev() {
            let group_id = self.group_id(member.direction);

            match switch.port_link_to_asic_id(member.port_id, member.link_id) {
                Ok(asic_id) => {
                    if let Err(e) = mc_port_clear(switch, group_id, asic_id) {
                        error!(
                            switch.log,
                            "failed to remove port during rollback";
                            "port" => %member.port_id,
                            "asic_id" => asic_id,
                            "group_id" => group_id,
                            "error" => ?e,
                        );

                        first_err.get_or_insert(e);
                    }
                }
                Err(e) => {
                    error!(
                        switch.log,
                        "failed to resolve port link during rollback";
                        "port" => %member.port_id,
                        "link" => %member.link_id,
                        "error" => ?e,
                    );

                    first_err.get_or_insert(e);
                }
            }
        }

        // Re-add removed ports
        for member in removed_ports.iter().rev() {
            let group_id = self.group_id(member.direction);

            match switch.port_link_to_asic_id(member.port_id, member.link_id) {
                Ok(asic_id) => {
                    if let Err(e) = mc_port_set(switch, group_id, asic_id, repl)
                    {
                        error!(
                            switch.log,
                            "failed to add port during rollback";
                            "port" => %member.port_id,
                            "asic_id" => asic_id,
                            "group_id" => group_id,
                            "error" => ?e,
                        );

                        first_err.get_or_insert(e);
                    }
                }
                Err(e) => {
                    error!(
                        switch.log,
                        "failed to resolve port link during rollback";
                        "port" => %member.port_id,
                        "link" => %member.link_id,
                        "error" => ?e,
                    );

                    first_err.get_or_insert(e);
                }
            }
        }

        // Return the first error encountered, if any
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn remove_source_filters(&self, sources: &SourceFilter) -> DpdResult<()> {
        drain_results(
            remove_source_filters(sources, |source| {
                clear_source_filter(self.switch(), self.group_ip(), source)
            })
            .into_iter()
            .map(|(source, err)| {
                self.log_rollback_error(
                    "delete source filter entry",
                    &format!(
                        "for source {source:?} and group {}",
                        self.group_ip()
                    ),
                    Err::<(), _>(err),
                )
            }),
        )
    }

    fn restore_source_filters(&self, sources: &SourceFilter) -> DpdResult<()> {
        drain_results(sources.iter().map(|source| {
            self.log_rollback_error(
                "restore source filter entry",
                &format!("for source {source:?} and group {}", self.group_ip()),
                set_source_filter(self.switch(), self.group_ip(), source),
            )
        }))
    }

    /// Log a rollback failure and report it to the caller.
    fn log_rollback_error<T, E>(
        &self,
        operation: &str,
        context: &str,
        result: Result<T, E>,
    ) -> DpdResult<()>
    where
        E: fmt::Debug + Into<DpdError>,
    {
        match result {
            Ok(_) => Ok(()),
            Err(e) => {
                error!(
                    self.switch().log,
                    "{ROLLBACK_FAILURE_MSG}";
                    "operation" => operation,
                    "context" => context,
                    "error" => ?e,
                );

                Err(e.into())
            }
        }
    }

    /// Restore a group's bitmap VLAN to `vlan_id`, the value in place before
    /// the failed operation.
    ///
    /// A missing entry is logged and re-added from the group's membership.
    /// Failures, including a failed re-add, are logged and returned.
    fn restore_bitmap_vlan(
        &self,
        group: &MulticastGroup,
        vlan_id: Option<u16>,
    ) -> DpdResult<()> {
        let restored = match super::update_bitmap_vlan(
            self.switch(),
            group,
            vlan_id,
        ) {
            Err(DpdError::Switch(AsicError::Missing(detail))) => {
                warn!(
                    self.switch().log,
                    "re-adding missing multicast bitmap entry during rollback";
                    "group" => group.external_group_id(),
                    "detail" => detail,
                );
                set_group_bitmap_entries(self.switch(), group, vlan_id)
            }
            res => res,
        };

        self.log_rollback_error(
            "restore multicast bitmap VLAN",
            &format!("for group {}", group.external_group_id()),
            restored,
        )
    }
}

/// Rollback context for multicast group creation operations.
pub(crate) struct GroupCreateRollbackContext<'a> {
    switch: &'a Switch,
    group_ip: IpAddr,
    external_id: MulticastGroupId,
    underlay_id: MulticastGroupId,
    kind: CreateRollbackKind<'a>,
}

/// Group kind disambiguation for a creation request rollback, determining
/// which state to undo.
///
/// Both rollback kinds delete the group's multicast route entry.
#[derive(Clone, Copy)]
enum CreateRollbackKind<'a> {
    /// External creation: remove source filters and the NAT entry. The ASIC
    /// groups remain after rollback because they belong to the underlay group
    /// this external group targets.
    External { sources: &'a SourceFilter },
    /// Underlay creation: destroy the ASIC groups and, for IPv6, the egress
    /// bitmap and replication entries. No source filters or NAT entries were
    /// installed.
    Underlay,
}

impl RollbackOps for GroupCreateRollbackContext<'_> {
    fn switch(&self) -> &Switch {
        self.switch
    }

    fn group_ip(&self) -> IpAddr {
        self.group_ip
    }

    fn external_group_id(&self) -> MulticastGroupId {
        self.external_id
    }

    fn underlay_group_id(&self) -> MulticastGroupId {
        self.underlay_id
    }
}

impl<'a> GroupCreateRollbackContext<'a> {
    /// Create rollback context for external group operations.
    pub(crate) fn new_external(
        switch: &'a Switch,
        group_ip: ExternalMulticastIp,
        external_id: MulticastGroupId,
        underlay_id: MulticastGroupId,
        sources: &'a SourceFilter,
    ) -> Self {
        Self {
            switch,
            group_ip: group_ip.into(),
            external_id,
            underlay_id,
            kind: CreateRollbackKind::External { sources },
        }
    }

    /// Create rollback context for underlay group operations.
    pub(crate) fn new_underlay(
        switch: &'a Switch,
        group_ip: UnderlayMulticastIpv6,
        external_id: MulticastGroupId,
        underlay_id: MulticastGroupId,
    ) -> Self {
        Self {
            switch,
            group_ip: group_ip.into(),
            external_id,
            underlay_id,
            kind: CreateRollbackKind::Underlay,
        }
    }

    /// Roll back the failed creation sequence, then restore a referenced
    /// underlay group's bitmap VLAN once the external group's NAT entry is
    /// removed.
    pub(crate) fn rollback_with_vlan_restore(
        &self,
        err: DpdError,
        underlay_group: &MulticastGroup,
    ) -> DpdError {
        // Keep the underlay's VLAN until cleanup succeeds. If the NAT
        // entry remains, the underlay can still convey the external
        // group's traffic.
        let restored =
            drain_results([self.remove_tables(), self.remove_groups()])
                .and_then(|()| self.restore_bitmap_vlan(underlay_group, None));
        after_unwind(err, restored)
    }

    /// Perform rollback and return error.
    pub(crate) fn rollback(&self, err: DpdError) -> DpdError {
        after_unwind(
            err,
            drain_results([self.remove_tables(), self.remove_groups()]),
        )
    }

    /// Remove multicast groups from ASIC.
    fn remove_groups(&self) -> DpdResult<()> {
        // External groups don't destroy ASIC groups (they're shared with
        // underlay group).
        if !matches!(self.kind, CreateRollbackKind::Underlay) {
            return Ok(());
        }

        drain_results([
            self.log_rollback_error(
                "remove external multicast group",
                &format!(
                    "for IP {} with ID {}",
                    self.group_ip, self.external_id
                ),
                mc_group_clear(self.switch, self.external_id),
            ),
            self.log_rollback_error(
                "remove underlay multicast group",
                &format!(
                    "for IP {} with ID {}",
                    self.group_ip, self.underlay_id
                ),
                mc_group_clear(self.switch, self.underlay_id),
            ),
        ])
    }

    /// Remove table entries.
    fn remove_tables(&self) -> DpdResult<()> {
        drain_results([
            self.remove_underlay_entries(),
            // Source filters only exist for external groups (which have
            // NAT targets). Underlay groups don't have source filtering.
            self.remove_external_entries(),
            self.remove_route_entry(),
        ])
    }

    fn remove_underlay_entries(&self) -> DpdResult<()> {
        let (CreateRollbackKind::Underlay, IpAddr::V6(ipv6)) =
            (self.kind, self.group_ip)
        else {
            return Ok(());
        };

        self.log_rollback_error(
            "delete IPv6 replication entry",
            &format!("for group {ipv6}"),
            table::mcast::mcast_replication::clear_ipv6_entry(
                self.switch,
                ipv6,
            ),
        )
        // Retain the bitmap while a replication entry may still use it.
        .and_then(|()| {
            self.log_rollback_error(
                "delete IPv6 egress bitmap entry",
                &format!("for external group {}", self.external_id),
                table::mcast::mcast_egress::clear_bitmap_entry(
                    self.switch,
                    self.external_id,
                ),
            )
        })
    }

    fn remove_external_entries(&self) -> DpdResult<()> {
        let CreateRollbackKind::External { sources } = self.kind else {
            return Ok(());
        };

        let filters_removed = self.remove_source_filters(sources);
        let nat_removed = match self.group_ip {
            IpAddr::V4(ipv4) => self.log_rollback_error(
                "delete IPv4 NAT entry",
                &format!("for group {ipv4}"),
                table::mcast::mcast_nat::clear_ipv4_entry(self.switch, ipv4),
            ),
            IpAddr::V6(ipv6) => self.log_rollback_error(
                "delete IPv6 NAT entry",
                &format!("for group {ipv6}"),
                table::mcast::mcast_nat::clear_ipv6_entry(self.switch, ipv6),
            ),
        };

        filters_removed.and(nat_removed)
    }

    fn remove_route_entry(&self) -> DpdResult<()> {
        match self.group_ip {
            IpAddr::V4(ipv4) => self.log_rollback_error(
                "delete IPv4 route entry",
                &format!("for group {ipv4}"),
                table::mcast::mcast_route::clear_ipv4_entry(self.switch, ipv4),
            ),
            IpAddr::V6(ipv6) => self.log_rollback_error(
                "delete IPv6 route entry",
                &format!("for group {ipv6}"),
                table::mcast::mcast_route::clear_ipv6_entry(self.switch, ipv6),
            ),
        }
    }
}

/// Rollback context for multicast group update operations.
pub(crate) struct GroupUpdateRollbackContext<'a> {
    switch: &'a Switch,
    original_group: &'a MulticastGroup,
    table_vlan_id: Option<u16>,
}

impl RollbackOps for GroupUpdateRollbackContext<'_> {
    fn switch(&self) -> &Switch {
        self.switch
    }

    fn group_ip(&self) -> IpAddr {
        self.original_group.ip()
    }

    fn external_group_id(&self) -> MulticastGroupId {
        self.original_group.external_group_id()
    }

    fn underlay_group_id(&self) -> MulticastGroupId {
        self.original_group.underlay_group_id()
    }
}

impl<'a> GroupUpdateRollbackContext<'a> {
    pub(crate) fn rollback_underlay_update(
        &self,
        added_ports: &[MulticastGroupMember],
        removed_ports: &[MulticastGroupMember],
        repl: &MulticastReplicationInfo,
    ) -> DpdResult<()> {
        // Underlay group -> perform actual port rollback
        debug!(
            self.switch.log,
            "rolling back multicast group update";
            "group" => %self.group_ip(),
            "added_ports" => added_ports.len(),
            "removed_ports" => removed_ports.len(),
        );

        self.log_rollback_error(
            "port changes",
            &format!("for group {}", self.group_ip()),
            self.undo_port_changes(added_ports, removed_ports, repl),
        )
    }

    /// Create the rollback context for an update on the `original_group`.
    ///
    /// `table_vlan_id` is the attempted VLAN for an external update, or the
    /// VLAN propagated from the referencing external group for an underlay
    /// update.
    ///
    /// On rollback, we restore the external group's original VLAN and leave
    /// the underlay group's one in place.
    pub(crate) fn new(
        switch: &'a Switch,
        original_group: &'a MulticastGroup,
        table_vlan_id: Option<u16>,
    ) -> Self {
        Self { switch, original_group, table_vlan_id }
    }

    fn restore_union_bitmap(
        &self,
        added_ports: &[MulticastGroupMember],
    ) -> DpdResult<()> {
        let bitmap = create_port_bitmap(
            self.original_group.members().chain(added_ports),
            Direction::External,
        );
        self.log_rollback_error(
            "restore decap bitmap",
            &format!("for group {}", self.group_ip()),
            table::mcast::mcast_egress::set_bitmap_entry(
                self.switch,
                self.external_group_id(),
                &bitmap,
                self.table_vlan_id,
            ),
        )
    }

    fn restore_replication(&self) -> DpdResult<()> {
        let Some(group) = self.original_group.as_underlay() else {
            return Ok(());
        };
        let Replication::Active { info: repl, .. } = group.replication() else {
            return Ok(());
        };

        self.log_rollback_error(
            "restore replication settings",
            &format!("for group {}", group.group_ip()),
            set_replication_entry(self.switch, group, repl),
        )
    }

    fn remove_added_bitmap(&self) -> DpdResult<()> {
        let Some(group) = self.original_group.as_underlay() else {
            return Ok(());
        };
        let Replication::Empty = group.replication() else {
            return Ok(());
        };

        self.log_rollback_error(
            "delete newly added multicast bitmap",
            &format!("for group {}", self.group_ip()),
            super::cleanup_empty_group_replication(self.switch, group),
        )
    }

    pub(super) fn restore_fwding_tables(&self) -> DpdResult<()> {
        let restore_vlan_id = match &self.original_group.kind {
            GroupKind::External(external) => external.vlan_id,
            GroupKind::Underlay(_) => self.table_vlan_id,
        };

        self.log_rollback_error(
            "restore VLAN settings",
            &format!("for group {}", self.group_ip()),
            restore_vlan_tables(
                self.switch,
                self.original_group,
                self.table_vlan_id,
                restore_vlan_id,
            ),
        )
    }

    pub(super) fn clear_added_source_filters(
        &self,
        sources: &BTreeSet<IpSrc>,
    ) -> DpdResult<()> {
        drain_results(sources.iter().cloned().map(|source| {
            self.log_rollback_error(
                "delete source filter entry",
                &format!("for source {source:?} and group {}", self.group_ip()),
                clear_source_filter(self.switch, self.group_ip(), source),
            )
        }))
    }

    pub(super) fn restore_replaced_sources(
        &self,
        old_sources: &SourceFilter,
        sources_to_clear: &mut BTreeSet<IpSrc>,
    ) -> DpdResult<()> {
        let res = self
            .restore_source_filters(old_sources)
            .and_then(|()| self.clear_added_source_filters(sources_to_clear));
        if res.is_ok() {
            sources_to_clear.clear();
        }
        res
    }

    /// Restore the NAT target and bitmap VLANs after a failed update.
    ///
    /// Returns the attempted underlay IP for
    /// [`MulticastGroupData::pending_repairs`] if restoring the incumbent
    /// target's bitmap or NAT entry fails.
    ///
    /// [`MulticastGroupData::pending_repairs`]: super::MulticastGroupData::pending_repairs
    pub(super) fn restore_retarget(
        &self,
        target_bitmap: Option<&BitmapVlanUpdate<'_>>,
        original_nat: Option<ExternalNatTarget>,
        attempted_nat: ExternalNatTarget,
        stale_bitmap: Option<&MulticastGroup>,
    ) -> (DpdResult<()>, Option<UnderlayMulticastIpv6>) {
        // `?` exits only the closure, which keeps the NAT result separate from
        // the bitmap restore below.
        let nat_restored = (|| {
            let Some(nat_target) = original_nat else { return Ok(()) };
            if let Some(group) = stale_bitmap {
                // Restore the original target's VLAN before pointing NAT
                // back to it.
                self.restore_bitmap_vlan(group, self.original_group.vlan_id())?;
            }
            let group_ip = self.group_ip();
            self.log_rollback_error(
                "restore NAT target",
                &format!("for group {group_ip}"),
                update_nat_tables(self.switch, group_ip, nat_target.into()),
            )
        })();

        let nat_repair_target =
            nat_restored.is_err().then(|| attempted_nat.into());
        // After a retarget, keep the attempted target's VLAN until NAT
        // points back at the original target.
        let restored = nat_restored.and_then(|()| {
            if let Some(update) = target_bitmap {
                self.restore_bitmap_vlan(update.group, update.old_vlan_id)?;
            }
            Ok(())
        });
        (restored, nat_repair_target)
    }

    /// Undo an underlay group's port changes, restore its tables, and report
    /// the result with the failure that originally triggered the rollback.
    pub(crate) fn rollback_underlay_and_restore(
        &self,
        err: DpdError,
        repl: &MulticastReplicationInfo,
        added_ports: &[MulticastGroupMember],
        removed_ports: &[MulticastGroupMember],
    ) -> DpdError {
        let active = self.original_group.replication_info().is_some();
        if active
            && let Err(bitmap_err) = self.restore_union_bitmap(added_ports)
        {
            // Re-adding an external port here could forward an
            // encapsulated copy to that port without its decap bit.
            let ports = self.rollback_underlay_update(added_ports, &[], repl);
            return after_unwind(after_unwind(err, Err(bitmap_err)), ports);
        }

        let ports =
            self.rollback_underlay_update(added_ports, removed_ports, repl);
        let tables = if active {
            self.restore_replication().and_then(|()| {
                if ports.is_ok()
                    && added_ports
                        .iter()
                        .any(|m| m.direction == Direction::External)
                {
                    self.restore_fwding_tables()
                } else {
                    Ok(())
                }
            })
        } else {
            drain_results([
                self.remove_added_bitmap(),
                self.restore_fwding_tables(),
            ])
        };
        after_unwind(after_unwind(err, ports), tables)
    }
}

/// Steps in deletion order.
///
/// Rollback may need to restore the failed step. The SDE can remove a
/// table entry before returning a write error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DeleteStep {
    /// The external group's NAT ingress entry.
    Nat,
    /// The external group's source filter entries. Removal is per entry and
    /// can stop partway, which is why rollback restores every source.
    SourceFilters,
    /// The underlay group's replication entry.
    Replication,
    /// The underlay group's egress decap bitmap entry.
    Bitmap,
    /// The group's multicast route entry.
    Route,
    /// The underlay group's external and underlay ASIC domains.
    Domains,
}

/// Rollback context for multicast group delete operations.
pub(crate) struct GroupDeleteRollbackContext<'a> {
    switch: &'a Switch,
    group: &'a MulticastGroup,
}

impl RollbackOps for GroupDeleteRollbackContext<'_> {
    fn switch(&self) -> &Switch {
        self.switch
    }

    fn group_ip(&self) -> IpAddr {
        self.group.ip()
    }

    fn external_group_id(&self) -> MulticastGroupId {
        self.group.external_group_id()
    }

    fn underlay_group_id(&self) -> MulticastGroupId {
        self.group.underlay_group_id()
    }
}

impl<'a> GroupDeleteRollbackContext<'a> {
    /// Create rollback context for deleting `group`.
    pub(crate) fn new(switch: &'a Switch, group: &'a MulticastGroup) -> Self {
        Self { switch, group }
    }

    pub(crate) fn rollback(
        &self,
        err: DpdError,
        failed_at: DeleteStep,
    ) -> DpdError {
        after_unwind(err, self.restore_tables(failed_at))
    }

    fn restore_tables(&self, failed_at: DeleteStep) -> DpdResult<()> {
        match &self.group.kind {
            // Stop at the first failed restore, keeping NAT from coming back
            // without its source filters and the route without NAT.
            GroupKind::External(external) => match failed_at {
                DeleteStep::Nat => self.restore_nat(external.nat_target),
                DeleteStep::SourceFilters => self
                    .restore_source_filters(&external.sources)
                    .and_then(|()| self.restore_nat(external.nat_target)),
                DeleteStep::Route => self
                    .restore_source_filters(&external.sources)
                    .and_then(|()| self.restore_nat(external.nat_target))
                    .and_then(|()| self.restore_route(external.vlan_id)),
                step @ (DeleteStep::Replication
                | DeleteStep::Bitmap
                | DeleteStep::Domains) => Err(self.inapplicable_step(step)),
            },
            GroupKind::Underlay(
                underlay @ UnderlayGroup {
                    replication: Replication::Active { info, .. },
                    ..
                },
            ) => {
                let group = Underlay { group: self.group, underlay };
                let restore_bitmap_and_repl = || {
                    self.restore_bitmap()
                        .and_then(|()| self.restore_replication(group, info))
                };
                match failed_at {
                    DeleteStep::Replication | DeleteStep::Bitmap => {
                        restore_bitmap_and_repl()
                    }
                    DeleteStep::Route => drain_results([
                        restore_bitmap_and_repl(),
                        self.restore_route(None),
                    ]),
                    DeleteStep::Domains => drain_results([
                        self.restore_domains(),
                        restore_bitmap_and_repl(),
                        self.restore_route(None),
                    ]),
                    step @ (DeleteStep::Nat | DeleteStep::SourceFilters) => {
                        Err(self.inapplicable_step(step))
                    }
                }
            }
            GroupKind::Underlay(_) => match failed_at {
                DeleteStep::Replication | DeleteStep::Bitmap => Ok(()),
                DeleteStep::Route => self.restore_route(None),
                DeleteStep::Domains => drain_results([
                    self.restore_domains(),
                    self.restore_route(None),
                ]),
                step @ (DeleteStep::Nat | DeleteStep::SourceFilters) => {
                    Err(self.inapplicable_step(step))
                }
            },
        }
    }

    /// Report a delete step that doesn't apply to the group's kind, e.g. a
    /// NAT step for an underlay group. Reaching this "step" means that the
    /// soft state is wrong.
    ///
    /// Returns a 500 rather than panicking because panic at this spot would
    /// poison the multicast lock.
    fn inapplicable_step(&self, step: DeleteStep) -> DpdError {
        DpdError::Other(format!(
            "delete step {step:?} does not apply to multicast group {}",
            self.group_ip()
        ))
    }

    fn restore_domains(&self) -> DpdResult<()> {
        drain_results(
            [Direction::External, Direction::Underlay]
                .into_iter()
                .map(|direction| self.restore_domain(direction)),
        )
    }

    fn restore_domain(&self, direction: Direction) -> DpdResult<()> {
        let group_id = self.group_id(direction);

        if !self.switch.asic_hdl.mc_group_exists(group_id) {
            self.log_rollback_error(
                "restore multicast group",
                &format!("for IP {} with ID {group_id}", self.group_ip()),
                mc_group_set(self.switch, group_id),
            )?;
        }

        let Some(Replication::Active { info, members }) =
            self.group.replication()
        else {
            return Ok(());
        };

        drain_results(
            members.iter().filter(|member| member.direction == direction).map(
                |member| {
                    let added = self
                        .switch
                        .port_link_to_asic_id(member.port_id, member.link_id)
                        .and_then(|asic_id| {
                            mc_port_set(self.switch, group_id, asic_id, info)
                        });

                    self.log_rollback_error(
                        "restore multicast group member",
                        &format!(
                            "for port {} link {} in group {} with ID \
                             {group_id}",
                            member.port_id,
                            member.link_id,
                            self.group_ip()
                        ),
                        added,
                    )
                },
            ),
        )
    }

    fn restore_nat(
        &self,
        nat_target: dpd_types::mcast::ExternalNatTarget,
    ) -> DpdResult<()> {
        self.log_rollback_error(
            "restore NAT entry",
            &format!("for group {}", self.group_ip()),
            super::update_nat_tables(
                self.switch,
                self.group_ip(),
                nat_target.into(),
            ),
        )
    }

    fn restore_route(&self, vlan_id: Option<u16>) -> DpdResult<()> {
        let result = match self.group_ip() {
            IpAddr::V4(ipv4) => table::mcast::mcast_route::set_ipv4_entry(
                self.switch,
                ipv4,
                vlan_id,
            ),
            IpAddr::V6(ipv6) => table::mcast::mcast_route::set_ipv6_entry(
                self.switch,
                ipv6,
                vlan_id,
            ),
        };

        self.log_rollback_error(
            "restore route entry",
            &format!("for group {}", self.group_ip()),
            result,
        )
    }

    fn restore_bitmap(&self) -> DpdResult<()> {
        self.log_rollback_error(
            "restore multicast bitmap entry",
            &format!("for group {}", self.group.external_group_id()),
            set_group_bitmap_entries(self.switch, self.group, None),
        )
    }

    fn restore_replication(
        &self,
        group: Underlay<'_>,
        info: &MulticastReplicationInfo,
    ) -> DpdResult<()> {
        self.log_rollback_error(
            "restore replication entry",
            &format!("for group {}", self.group_ip()),
            set_replication_entry(self.switch, group, info),
        )
    }
}

#[cfg(test)]
mod tests {
    use dpd_types::mcast::ExactSource;

    use super::*;

    #[test]
    fn test_source_filter_rollback_reports_all_failures() {
        let sources = SourceFilter::from_exact(
            ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
                .map(|address| address.parse::<ExactSource>().unwrap()),
        );
        let expected: Vec<_> = sources.iter().collect();

        let mut attempted = Vec::new();
        let errs = remove_source_filters(&sources, |source| {
            let index = attempted.len();
            attempted.push(source);
            if index == 1 { Ok(()) } else { Err(index) }
        });

        // The first and third removals fail, but every source
        // should still be attempted.
        assert_eq!(attempted, expected);

        // These errors should follow in source order.
        assert_eq!(
            errs,
            vec![(expected[0].clone(), 0), (expected[2].clone(), 2)]
        );
    }

    #[test]
    fn test_source_filter_rollback_attempts_any_just_once() {
        for removal_fails in [false, true] {
            let mut attempted = Vec::new();
            let errs = remove_source_filters(&SourceFilter::Any, |source| {
                attempted.push(source);
                if removal_fails { Err("delete failed") } else { Ok(()) }
            });

            assert_eq!(attempted, vec![IpSrc::Any]);
            if removal_fails {
                assert_eq!(errs, vec![(IpSrc::Any, "delete failed")]);
            } else {
                assert!(errs.is_empty());
            }
        }
    }
}

/// Rollback tests driven by the `chaos` ASIC backend, which fails table and
/// ASIC operations at configured probabilities.
#[cfg(all(test, feature = "chaos"))]
mod chaos_tests {
    use std::{
        collections::BTreeMap,
        convert::Infallible,
        sync::{Arc, Mutex},
    };

    use aal::AsicId;
    use asic::chaos::{CallRange, McOp, TableOp};
    use common::{
        network::{MacAddr, NatTarget, Vni, multicast_mac_addr},
        ports::RearPort,
        table::TableType,
    };
    use dpd_types::link::LinkId;
    use dpd_types::mcast::{
        ExactSource, MulticastGroupCreateExternalEntry,
        MulticastGroupCreateUnderlayEntry, MulticastGroupUpdateExternalEntry,
        MulticastGroupUpdateUnderlayEntry, SourceEntry,
    };
    use slog::{Drain, KV};

    use super::*;
    use crate::{
        Switch,
        config::Config,
        mcast::{
            api::{
                add_group_external, add_group_underlay, del_group, get_group,
                get_group_underlay, get_range, group_tag,
                modify_group_external, modify_group_underlay, reset_tag,
            },
            *,
        },
        table::mcast::{mcast_nat, mcast_src_filter},
        types::DpdError,
    };

    /// Captures the fields of each [`ROLLBACK_FAILURE_MSG`] record.
    #[derive(Clone, Default)]
    struct RollbackLog {
        entries: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    }

    struct LogFields(BTreeMap<String, String>);

    impl slog::Serializer for LogFields {
        fn emit_arguments(
            &mut self,
            key: slog::Key,
            value: &std::fmt::Arguments<'_>,
        ) -> slog::Result {
            self.0.insert(key.to_string(), value.to_string());
            Ok(())
        }
    }

    impl Drain for RollbackLog {
        type Ok = ();
        type Err = Infallible;

        fn log(
            &self,
            record: &slog::Record<'_>,
            _values: &slog::OwnedKVList,
        ) -> Result<(), Infallible> {
            if record.msg().to_string() == ROLLBACK_FAILURE_MSG {
                let mut fields = LogFields(BTreeMap::new());
                record.kv().serialize(record, &mut fields).unwrap();
                self.entries.lock().unwrap().push(fields.0);
            }
            Ok(())
        }
    }

    /// Build a switch whose logger feeds `RollbackLog`, registered with the
    /// tables that the multicast paths use.
    fn chaos_switch(config: Config) -> (Switch, RollbackLog) {
        let logs = RollbackLog::default();
        let log = slog::Logger::root(logs.clone().fuse(), slog::o!());
        let mut switch = Switch::new(log, "sidecar", config).unwrap();
        for table in [
            TableType::McastIpv6,
            TableType::RouteIpv4Mcast,
            TableType::McastIpv4SrcFilter,
            TableType::McastIpv4AnySource,
            TableType::NatIngressIpv4Mcast,
            TableType::RouteIpv6Mcast,
            TableType::McastEgressDecapPorts,
            TableType::McastIpv6SrcFilter,
            TableType::McastIpv6AnySource,
            TableType::NatIngressIpv6Mcast,
        ] {
            switch.table_add(table).unwrap();
        }

        (switch, logs)
    }

    /// Install the underlay fixture at `ff04::123` in the reserved `ff04::/64`
    /// block.
    fn install_underlay_group(
        switch: &Switch,
    ) -> (UnderlayMulticastIpv6, GroupKey) {
        install_underlay_group_at(switch, "ff04::123".parse().unwrap())
    }

    /// Install an underlay group directly into the tables and the group map,
    /// without an external group mapping.
    fn install_underlay_group_at(
        switch: &Switch,
        underlay_ip: UnderlayMulticastIpv6,
    ) -> (UnderlayMulticastIpv6, GroupKey) {
        let underlay_key = GroupKey::underlay(underlay_ip);
        let (external_pooled_id, underlay_pooled_id) = {
            let mut groups = switch.mcast.lock().unwrap();
            (
                groups.generate_group_id().unwrap(),
                groups.generate_group_id().unwrap(),
            )
        };
        let repl = MulticastReplicationInfo::new(external_pooled_id.id());
        let members = vec![
            MulticastGroupMember {
                port_id: RearPort::new(0).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::External,
            },
            MulticastGroupMember {
                port_id: RearPort::new(1).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::Underlay,
            },
        ];

        configure_underlay_tables(
            switch,
            underlay_ip,
            external_pooled_id.id(),
            underlay_pooled_id.id(),
            Some(&repl),
            &members,
            None,
        )
        .unwrap();

        create_asic_groups(
            switch,
            underlay_ip,
            external_pooled_id.id(),
            underlay_pooled_id.id(),
        );
        add_ports_to_groups(
            switch,
            underlay_ip.into(),
            &members,
            external_pooled_id.id(),
            underlay_pooled_id.id(),
            &repl,
        )
        .unwrap();

        let underlay = MulticastGroup {
            external_pooled_id,
            underlay_pooled_id,
            tag: "underlay-rollback-test".to_string(),
            kind: GroupKind::Underlay(UnderlayGroup {
                group_ip: underlay_ip,
                replication: Replication::new(repl, members),
            }),
        };
        switch.mcast.lock().unwrap().groups.insert(underlay_key, underlay);

        (underlay_ip, underlay_key)
    }

    /// Install a memberless underlay group at `ff04::123`: a route entry and
    /// the stored group, with no bitmap or replication entry.
    fn install_empty_underlay_group(
        switch: &Switch,
    ) -> (UnderlayMulticastIpv6, GroupKey) {
        let underlay_ip: UnderlayMulticastIpv6 = "ff04::123".parse().unwrap();
        let underlay_key = GroupKey::underlay(underlay_ip);
        let (external_pooled_id, underlay_pooled_id) = {
            let mut groups = switch.mcast.lock().unwrap();
            (
                groups.generate_group_id().unwrap(),
                groups.generate_group_id().unwrap(),
            )
        };

        configure_underlay_tables(
            switch,
            underlay_ip,
            external_pooled_id.id(),
            underlay_pooled_id.id(),
            None,
            &[],
            None,
        )
        .unwrap();
        create_asic_groups(
            switch,
            underlay_ip,
            external_pooled_id.id(),
            underlay_pooled_id.id(),
        );

        let underlay = MulticastGroup {
            external_pooled_id,
            underlay_pooled_id,
            tag: "underlay-empty-test".to_string(),
            kind: GroupKind::Underlay(UnderlayGroup {
                group_ip: underlay_ip,
                replication: Replication::Empty,
            }),
        };
        switch.mcast.lock().unwrap().groups.insert(underlay_key, underlay);

        (underlay_ip, underlay_key)
    }

    fn create_asic_groups(
        switch: &Switch,
        underlay_ip: UnderlayMulticastIpv6,
        external_group_id: MulticastGroupId,
        underlay_group_id: MulticastGroupId,
    ) {
        for group_id in [external_group_id, underlay_group_id] {
            create_asic_group(switch, group_id, underlay_ip.into()).unwrap();
        }
    }

    /// Return occupancy, inserts, deletes, and updates (in that order).
    fn table_usage(switch: &Switch, table: TableType) -> (u32, u64, u64, u64) {
        let table = switch.table_get(table).unwrap();
        (
            table.usage.occupancy,
            table.usage.inserts,
            table.usage.deletes,
            table.usage.updates,
        )
    }

    fn bitmap_entry(
        switch: &Switch,
        external_group_id: MulticastGroupId,
    ) -> Option<(table::mcast::mcast_egress::PortBitmap, Option<u16>)> {
        let dump = table::mcast::mcast_egress::bitmap_table_dump(switch, false)
            .unwrap();

        let group_id = external_group_id.to_string();
        let entry = dump.entries.into_iter().find(|entry| {
            entry.keys.get("mcast_external_grp") == Some(&group_id)
        })?;

        let mut ports = [0u32; 8];
        for (index, word) in ports.iter_mut().enumerate() {
            *word =
                entry.action_args[&format!("ports_{index}")].parse().unwrap();
        }

        let vlan_id = entry
            .action_args
            .get("vlan_id")
            .map(|vlan_id| vlan_id.parse().unwrap());
        Some((ports.into(), vlan_id))
    }

    fn route_action(
        switch: &Switch,
        group_ip: IpAddr,
    ) -> Option<(String, Option<String>)> {
        let dump = match group_ip {
            IpAddr::V4(_) => {
                table::mcast::mcast_route::ipv4_table_dump(switch, false)
            }
            IpAddr::V6(_) => {
                table::mcast::mcast_route::ipv6_table_dump(switch, false)
            }
        }
        .unwrap();

        let address = group_ip.to_string();
        dump.entries
            .into_iter()
            .find(|entry| entry.keys.get("dst_addr") == Some(&address))
            .map(|entry| {
                (entry.action, entry.action_args.get("vlan_id").cloned())
            })
    }

    fn nat_target_addr(switch: &Switch, group_ip: IpAddr) -> Option<String> {
        let dump = match group_ip {
            IpAddr::V4(_) => {
                table::mcast::mcast_nat::ipv4_table_dump(switch, false)
            }
            IpAddr::V6(_) => {
                table::mcast::mcast_nat::ipv6_table_dump(switch, false)
            }
        }
        .unwrap();

        let address = group_ip.to_string();
        dump.entries
            .into_iter()
            .find(|entry| entry.keys.get("dst_addr") == Some(&address))
            .and_then(|entry| entry.action_args.get("target").cloned())
    }

    fn source_filter_prefixes(
        switch: &Switch,
        group_ip: IpAddr,
    ) -> BTreeSet<String> {
        let (exact, any, width, wildcard) = match group_ip {
            IpAddr::V4(_) => (
                mcast_src_filter::ipv4_table_dump(switch, false).unwrap(),
                mcast_src_filter::any_ipv4_table_dump(switch, false).unwrap(),
                32,
                "0.0.0.0/0",
            ),
            IpAddr::V6(_) => (
                mcast_src_filter::ipv6_table_dump(switch, false).unwrap(),
                mcast_src_filter::any_ipv6_table_dump(switch, false).unwrap(),
                128,
                "::/0",
            ),
        };
        let address = group_ip.to_string();
        let mut prefixes: BTreeSet<_> = exact
            .entries
            .into_iter()
            .filter(|entry| entry.keys.get("dst_addr") == Some(&address))
            .map(|entry| format!("{}/{width}", entry.keys["src_addr"]))
            .collect();
        if any
            .entries
            .iter()
            .any(|entry| entry.keys.get("dst_addr") == Some(&address))
        {
            prefixes.insert(wildcard.to_string());
        }
        prefixes
    }

    fn external_tables(group_ip: IpAddr) -> (TableType, TableType, TableType) {
        match group_ip {
            IpAddr::V4(_) => (
                TableType::RouteIpv4Mcast,
                TableType::McastIpv4SrcFilter,
                TableType::NatIngressIpv4Mcast,
            ),
            IpAddr::V6(_) => (
                TableType::RouteIpv6Mcast,
                TableType::McastIpv6SrcFilter,
                TableType::NatIngressIpv6Mcast,
            ),
        }
    }

    fn any_source_table(group_ip: IpAddr) -> TableType {
        match group_ip {
            IpAddr::V4(_) => TableType::McastIpv4AnySource,
            IpAddr::V6(_) => TableType::McastIpv6AnySource,
        }
    }

    fn external_nat_target(
        group_ip: IpAddr,
        underlay_ip: UnderlayMulticastIpv6,
    ) -> NatTarget {
        let inner_mac = match group_ip {
            IpAddr::V4(ip) => {
                let octets = ip.octets();
                MacAddr::new(
                    0x01,
                    0x00,
                    0x5e,
                    octets[1] & 0x7f,
                    octets[2],
                    octets[3],
                )
            }
            IpAddr::V6(ip) => multicast_mac_addr(ip),
        };
        NatTarget {
            internal_ip: underlay_ip.into(),
            inner_mac,
            vni: Vni::new(100).unwrap(),
        }
    }

    fn external_entry(
        group_ip: IpAddr,
        tag: &str,
        nat_target: NatTarget,
        vlan_id: Option<u16>,
        sources: serde_json::Value,
    ) -> MulticastGroupCreateExternalEntry {
        serde_json::from_value(serde_json::json!({
            "group_ip": group_ip,
            "tag": tag,
            "internal_forwarding": { "nat_target": nat_target },
            "external_forwarding": { "vlan_id": vlan_id },
            "sources": sources,
        }))
        .unwrap()
    }

    /// Fail external group creation for `external_ip` on a full route table and
    /// assert that the mapped underlay group remains.
    ///
    /// When `source_removal_fails` is true, each of the three filter deletions
    /// fails and is logged separately. When false, all three succeed.
    ///
    /// The failed route insertion leaves no entry to delete. Cleanup logs the
    /// missing entry at debug level, without a `ROLLBACK_FAILURE_MSG` record.
    fn external_create_failure(
        external_ip: IpAddr,
        source_removal_fails: bool,
    ) {
        let (route_table, source_table, nat_table) =
            external_tables(external_ip);
        let mut config = Config::default();

        if source_removal_fails {
            config.asic_config.table_entry_del.values.insert(source_table, 1.0);
        }

        config.asic_config.mc_config.mc_group_destroy =
            asic::chaos::Chaos::new(1.0);
        config.asic_config.mc_config.mc_port_remove =
            asic::chaos::Chaos::new(1.0);

        let (switch, logs) = chaos_switch(config);
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);

        let (before_group, before_repl) = {
            let groups = switch.mcast.lock().unwrap();
            let underlay = groups.groups.get(&underlay_key).unwrap();
            (
                serde_json::to_value(
                    MulticastGroupUnderlayResponse::try_from(underlay).unwrap(),
                )
                .unwrap(),
                underlay.replication_info().cloned(),
            )
        };

        let before_tables: BTreeMap<_, _> =
            [TableType::McastIpv6, TableType::RouteIpv6Mcast, route_table]
                .into_iter()
                .map(|table| (table, table_usage(&switch, table)))
                .collect();
        let bitmap_group_id = switch.mcast.lock().unwrap().groups
            [&underlay_key]
            .external_group_id();
        let before_bitmap = bitmap_entry(&switch, bitmap_group_id);

        {
            let mut route = switch.table_get(route_table).unwrap();
            route.usage.size = route.usage.occupancy;
        }

        let source_ips = if external_ip.is_ipv4() {
            ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
        } else {
            ["2001:db8::1", "2001:db8::2", "2001:db8::3"]
        };

        let nat_target = external_nat_target(external_ip, underlay_ip);
        let sources = source_ips
            .map(|ip| serde_json::json!({ "type": "exact", "value": ip }));
        let entry = external_entry(
            external_ip,
            "external-rollback-test",
            nat_target,
            None,
            serde_json::json!(sources),
        );

        let err = add_group_external(&switch, entry).unwrap_err();
        assert_eq!(
            matches!(err, DpdError::Unwind { .. }),
            source_removal_fails,
            "unexpected rollback failure reporting: {err:?}"
        );

        let init: &DpdError = match &err {
            DpdError::Unwind { initial: init, .. } => init,
            err => err,
        };
        assert!(
            matches!(
                init,
                DpdError::TableFull(table)
                    if *table == route_table.to_string()
            ),
            "creation error was replaced: {err:?}"
        );

        for (table, before) in before_tables {
            assert_eq!(table_usage(&switch, table), before, "{table}");
        }
        assert_eq!(bitmap_entry(&switch, bitmap_group_id), before_bitmap);

        let groups = switch.mcast.lock().unwrap();
        assert_eq!(groups.groups.len(), 1 + usize::from(source_removal_fails));
        assert_eq!(
            groups.groups.contains_key(&external_ip),
            source_removal_fails
        );
        assert_eq!(groups.nat_target_refs.is_empty(), !source_removal_fails);
        assert_eq!(
            groups.pending_repairs.contains_key(&external_ip),
            source_removal_fails
        );

        let underlay = groups.groups.get(&underlay_key).unwrap();
        assert_eq!(
            serde_json::to_value(
                MulticastGroupUnderlayResponse::try_from(underlay).unwrap()
            )
            .unwrap(),
            before_group
        );
        assert_eq!(underlay.replication_info().cloned(), before_repl);
        assert_eq!(table_usage(&switch, nat_table), (0, 1, 1, 0));
        let remaining = if source_removal_fails { 3 } else { 0 };
        assert_eq!(
            table_usage(&switch, source_table),
            (remaining, 3, u64::from(3 - remaining), 0)
        );

        let errs = logs.entries.lock().unwrap();
        assert_eq!(errs.len(), remaining as usize, "{errs:?}");
        for (err, source) in errs.iter().zip(source_ips) {
            assert_eq!(err["operation"], "delete source filter entry");
            assert!(err["context"].contains(source));
            assert!(err["error"].contains("table_entry_del"));
        }
    }

    #[test]
    fn test_external_create_failure_preserves_underlay() {
        for group_ip in ["232.1.2.3", "ff3e::4000:1"] {
            external_create_failure(group_ip.parse().unwrap(), false);
        }
    }

    #[test]
    fn test_external_create_failure_with_cleanup_errors() {
        for group_ip in ["232.1.2.3", "ff3e::4000:1"] {
            external_create_failure(group_ip.parse().unwrap(), true);
        }
    }

    #[test]
    fn test_external_vlan_prop_failure_reports_restore_failure() {
        let mut config = Config::default();
        config
            .asic_config
            .table_entry_update
            .values
            .insert(TableType::McastEgressDecapPorts, 1.0);

        let (switch, logs) = chaos_switch(config);
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);

        let before_underlay = {
            let groups = switch.mcast.lock().unwrap();
            serde_json::to_value(
                MulticastGroupUnderlayResponse::try_from(
                    &groups.groups[&underlay_key],
                )
                .unwrap(),
            )
            .unwrap()
        };

        let external_ip: IpAddr = "239.10.10.10".parse().unwrap();
        let (route_table, source_table, nat_table) =
            external_tables(external_ip);
        let before_decap =
            table_usage(&switch, TableType::McastEgressDecapPorts);

        let nat_target = external_nat_target(external_ip, underlay_ip);
        let entry = external_entry(
            external_ip,
            "external-vlan-propagation-test",
            nat_target,
            Some(10),
            serde_json::json!([{ "type": "exact", "value": "192.0.2.1" }]),
        );

        let err = add_group_external(&switch, entry).unwrap_err();
        assert!(
            matches!(
                err,
                DpdError::Unwind { initial: ref init, .. }
                    if matches!(**init, DpdError::McastGroupFailure(_))
            ),
            "creation error was replaced: {err:?}"
        );

        assert_eq!(table_usage(&switch, route_table), (0, 0, 0, 0));
        assert_eq!(table_usage(&switch, source_table), (0, 0, 0, 0));
        assert_eq!(table_usage(&switch, nat_table), (0, 0, 0, 0));
        assert_eq!(
            table_usage(&switch, TableType::McastEgressDecapPorts),
            before_decap
        );

        {
            let errs = logs.entries.lock().unwrap();
            assert_eq!(errs.len(), 1, "{errs:?}");
            assert_eq!(errs[0]["operation"], "restore multicast bitmap VLAN");
            assert!(errs[0]["error"].contains("table_entry_update"));
        }
        let groups = switch.mcast.lock().unwrap();
        assert_eq!(groups.groups.len(), 2);
        assert!(groups.groups.contains_key(&external_ip));
        assert!(!groups.nat_target_refs.is_empty());
        assert!(groups.pending_repairs.contains_key(&external_ip));
        assert!(groups.pending_repairs.contains_key(&underlay_key));
        assert_eq!(
            serde_json::to_value(
                MulticastGroupUnderlayResponse::try_from(
                    &groups.groups[&underlay_key]
                )
                .unwrap(),
            )
            .unwrap(),
            before_underlay
        );
    }

    /// Check rollback for VLAN changes and NAT retargets on `external_ip`.
    ///
    /// When `target_changed` is set, we retarget and keep the VLAN. The
    /// other case changes the VLAN. Both cases narrow the any-source filter to
    /// one exact source.
    ///
    /// The NAT write uses the same destination key in both cases. Inject a
    /// failure on that write unless `fail_old_bitmap` is set. That case
    /// fails the old bitmap write after NAT switches to the new target.
    fn external_update_failure(
        external_ip: IpAddr,
        target_changed: bool,
        fail_old_bitmap: bool,
    ) {
        let (route_table, source_table, nat_table) =
            external_tables(external_ip);
        let (switch, logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (target_ip, target_key) = if target_changed {
            let (ip, key) = install_underlay_group_at(
                &switch,
                "ff04::124".parse().unwrap(),
            );
            (ip, Some(key))
        } else {
            (underlay_ip, None)
        };
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "external-update-test";

        let entry = external_entry(
            external_ip,
            tag,
            nat_target,
            Some(10),
            serde_json::Value::Null,
        );

        let og = add_group_external(&switch, entry).unwrap();
        let before_route = table_usage(&switch, route_table);
        let before_bitmap =
            table_usage(&switch, TableType::McastEgressDecapPorts);
        let before_nat = forwarding_table_snapshot(&switch, nat_table);
        let before_filters = forwarding_table_snapshot(&switch, source_table);
        if fail_old_bitmap {
            switch.asic_hdl.inject_table_faults(
                TableType::McastEgressDecapPorts,
                TableOp::EntryUpdate,
                CallRange::nth(2),
            );
        } else {
            switch.asic_hdl.inject_table_faults(
                nat_table,
                TableOp::EntryUpdate,
                CallRange::nth(1),
            );
        }
        let before_route_action = route_action(&switch, external_ip);
        let bitmap_group_ids: Vec<MulticastGroupId> = {
            let groups = switch.mcast.lock().unwrap();
            [Some(underlay_key), target_key]
                .into_iter()
                .flatten()
                .map(|key| groups.groups[&key].external_group_id())
                .collect()
        };

        let before_bitmap_entries: Vec<_> = bitmap_group_ids
            .iter()
            .map(|group_id| bitmap_entry(&switch, *group_id))
            .collect();
        let before_target = target_key.map(|key| {
            let groups = switch.mcast.lock().unwrap();
            serde_json::to_value(
                MulticastGroupUnderlayResponse::try_from(&groups.groups[&key])
                    .unwrap(),
            )
            .unwrap()
        });

        let new_source = SourceEntry::Exact(
            if external_ip.is_ipv4() { "192.0.2.1" } else { "2001:db8::1" }
                .parse()
                .unwrap(),
        );

        let err = modify_group_external(
            &switch,
            ExternalMulticastIp::new(external_ip).unwrap(),
            tag,
            MulticastGroupUpdateExternalEntry {
                internal_forwarding: ExternalInternalForwarding {
                    nat_target: NatTarget {
                        internal_ip: target_ip.into(),
                        ..nat_target
                    }
                    .try_into()
                    .unwrap(),
                },
                external_forwarding: ExternalForwarding {
                    vlan_id: Some(if target_changed { 10 } else { 20 }),
                },
                sources: Some(vec![new_source]),
            },
        )
        .unwrap_err();

        assert!(
            matches!(err, DpdError::Switch(_)),
            "update error was replaced or unwound: {err:?}"
        );
        assert_eq!(
            table_usage(&switch, nat_table),
            (1, 1, 0, u64::from(fail_old_bitmap) + u64::from(target_changed),),
        );
        assert_eq!(forwarding_table_snapshot(&switch, nat_table), before_nat);

        let after_route = table_usage(&switch, route_table);
        assert_eq!(
            (after_route.0, after_route.1, after_route.2),
            (before_route.0, before_route.1, before_route.2),
            "route entries were added or removed"
        );
        assert_eq!(
            route_action(&switch, external_ip),
            before_route_action,
            "route action was not restored"
        );

        let after_bitmap =
            table_usage(&switch, TableType::McastEgressDecapPorts);
        assert_eq!(
            (after_bitmap.0, after_bitmap.1, after_bitmap.2),
            (before_bitmap.0, before_bitmap.1, before_bitmap.2),
            "bitmap entries were added or removed"
        );
        assert_eq!(
            bitmap_group_ids
                .iter()
                .map(|group_id| bitmap_entry(&switch, *group_id))
                .collect::<Vec<_>>(),
            before_bitmap_entries,
            "bitmap entries were not restored"
        );

        assert_eq!(
            forwarding_table_snapshot(&switch, source_table),
            before_filters,
            "source filter entries were not restored"
        );

        let groups = switch.mcast.lock().unwrap();
        let group_ip = ExternalMulticastIp::new(external_ip).unwrap();
        let group_key = GroupKey::external(group_ip);

        assert_eq!(groups.nat_target_refs.len(), 1);
        assert_eq!(groups.nat_target_refs.get(&underlay_ip), Some(&group_key));

        let group = &groups.groups[&group_key];
        assert_eq!(
            serde_json::to_value(MulticastGroupExternalResponse::from(
                group.as_external().unwrap()
            ))
            .unwrap(),
            serde_json::to_value(og).unwrap()
        );
        assert_eq!(
            group.underlay_group_id(),
            groups.groups[&underlay_key].underlay_group_id()
        );

        if let (Some(key), Some(before)) = (target_key, before_target.as_ref())
        {
            assert_eq!(
                serde_json::to_value(
                    MulticastGroupUnderlayResponse::try_from(
                        &groups.groups[&key]
                    )
                    .unwrap()
                )
                .unwrap(),
                *before,
                "retarget destination group changed"
            );
        }
        let any_prefix =
            if external_ip.is_ipv4() { "0.0.0.0/0" } else { "::/0" };
        assert_eq!(
            source_filter_prefixes(&switch, external_ip),
            BTreeSet::from([any_prefix.to_string()])
        );
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_external_narrowing_installs_exact_first() {
        for (group_ip, source_ip) in
            [("224.1.2.3", "192.0.2.1"), ("ff0e::1", "2001:db8::1")]
        {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let wildcard_table = any_source_table(external_ip);
            let requested_sources =
                exact_source_entries(&[source_ip.parse().unwrap()]);
            let fault =
                (wildcard_table, TableOp::EntryDel, CallRange::starting_at(1));
            for (retarget, vlan_id) in [(false, 10), (false, 20), (true, 10)] {
                let context = format!(
                    "{external_ip}: retarget={retarget} vlan={vlan_id}"
                );
                let (switch, underlay_keys, before_tables, before_usage, err) =
                    fail_filter_update(
                        external_ip,
                        &serde_json::Value::Null,
                        &requested_sources,
                        retarget,
                        vlan_id,
                        &[fault],
                    );
                assert!(
                    matches!(
                        err,
                        DpdError::Switch(AsicError::Synthetic(ref op))
                            if *op == TableOp::EntryDel.to_string()
                    ),
                    "{context}: {err:?}"
                );
                let (occupancy, inserts, deletes, updates) = before_usage;
                assert_eq!(
                    table_usage(&switch, source_table),
                    (occupancy, inserts + 1, deletes + 1, updates),
                    "{context}"
                );
                let after_rollback_tables =
                    external_table_state(&switch, external_ip, &underlay_keys);
                assert_eq!(after_rollback_tables, before_tables, "{context}");
            }
        }
    }

    #[test]
    fn test_external_failed_unwind_repairs_on_read() {
        for (group_ip, source_ip) in
            [("224.1.2.3", "192.0.2.1"), ("ff0e::1", "2001:db8::1")]
        {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, _, nat_table) = external_tables(external_ip);
            let wildcard_table = any_source_table(external_ip);
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, underlay_key) = install_underlay_group(&switch);
            let (target_ip, target_key) = install_underlay_group_at(
                &switch,
                "ff04::124".parse().unwrap(),
            );
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let tag = "external-repair-test";
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    nat_target,
                    Some(10),
                    serde_json::Value::Null,
                ),
            )
            .unwrap();
            let stored =
                serde_json::to_value(get_group(&switch, external_ip).unwrap())
                    .unwrap();
            let stored_sources = source_filter_prefixes(&switch, external_ip);
            let stored_route = route_action(&switch, external_ip);

            switch.asic_hdl.inject_table_faults(
                wildcard_table,
                TableOp::EntryAdd,
                CallRange::starting_at(1),
            );
            switch.asic_hdl.inject_table_faults(
                nat_table,
                TableOp::EntryUpdate,
                CallRange::nth(1),
            );
            let update = || MulticastGroupUpdateExternalEntry {
                internal_forwarding: ExternalInternalForwarding {
                    nat_target: NatTarget {
                        internal_ip: target_ip.into(),
                        ..nat_target
                    }
                    .try_into()
                    .unwrap(),
                },
                external_forwarding: ExternalForwarding { vlan_id: Some(20) },
                sources: Some(vec![SourceEntry::Exact(
                    ExactSource::new(source_ip.parse().unwrap()).unwrap(),
                )]),
            };
            let group = ExternalMulticastIp::new(external_ip).unwrap();

            let err = modify_group_external(&switch, group, tag, update())
                .unwrap_err();
            assert!(matches!(err, DpdError::Unwind { .. }), "{err:?}");
            assert_ne!(
                source_filter_prefixes(&switch, external_ip),
                stored_sources
            );
            {
                let mcast = switch.mcast.lock().unwrap();
                let repair = &mcast.pending_repairs[&external_ip];
                assert_eq!(repair.nat_repair_target, None);
                assert!(!mcast.pending_repairs.contains_key(&underlay_key));
                assert!(!mcast.pending_repairs.contains_key(&target_key));
            }

            let res = get_group(&switch, external_ip);
            assert!(
                matches!(res, Err(DpdError::McastRepairPending(_))),
                "{res:?}"
            );
            let res = modify_group_external(&switch, group, tag, update());
            assert!(
                matches!(res, Err(DpdError::McastRepairPending(_))),
                "{res:?}"
            );
            let listed = get_range(&switch, None, 1, Some(tag)).unwrap();
            assert_eq!(serde_json::to_value(&listed[0]).unwrap(), stored);

            switch
                .asic_hdl
                .clear_table_faults(wildcard_table, TableOp::EntryAdd);
            let repaired = get_range(&switch, None, 3, None)
                .unwrap()
                .into_iter()
                .find(|group| group.ip() == external_ip)
                .unwrap();
            assert_eq!(serde_json::to_value(repaired).unwrap(), stored);
            assert_eq!(
                source_filter_prefixes(&switch, external_ip),
                stored_sources
            );
            assert_eq!(route_action(&switch, external_ip), stored_route);
            assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
        }
    }

    #[derive(Debug, PartialEq)]
    struct ExternalTableState {
        sources: BTreeSet<String>,
        route: Option<(String, Option<String>)>,
        nat: serde_json::Value,
        bitmaps:
            Vec<Option<(table::mcast::mcast_egress::PortBitmap, Option<u16>)>>,
    }

    fn external_table_state(
        switch: &Switch,
        external_ip: IpAddr,
        underlay_keys: &[GroupKey],
    ) -> ExternalTableState {
        let (_, _, nat_table) = external_tables(external_ip);
        let group_ids: Vec<MulticastGroupId> = {
            let mcast = switch.mcast.lock().unwrap();
            underlay_keys
                .iter()
                .map(|key| mcast.groups[key].external_group_id())
                .collect()
        };
        ExternalTableState {
            sources: source_filter_prefixes(switch, external_ip),
            route: route_action(switch, external_ip),
            nat: forwarding_table_snapshot(switch, nat_table),
            bitmaps: group_ids
                .into_iter()
                .map(|group_id| bitmap_entry(switch, group_id))
                .collect(),
        }
    }

    type FailedFilterUpdate = (
        Switch,
        [GroupKey; 2],
        ExternalTableState,
        (u32, u64, u64, u64),
        DpdError,
    );

    fn fail_filter_update(
        external_ip: IpAddr,
        init_sources: &serde_json::Value,
        requested_sources: &[SourceEntry],
        retarget: bool,
        vlan_id: u16,
        faults: &[(TableType, TableOp, CallRange)],
    ) -> FailedFilterUpdate {
        fail_filter_update_at_capacity(
            external_ip,
            init_sources,
            requested_sources,
            retarget,
            vlan_id,
            faults,
            None,
        )
    }

    fn fail_filter_update_at_capacity(
        external_ip: IpAddr,
        init_sources: &serde_json::Value,
        requested_sources: &[SourceEntry],
        retarget: bool,
        vlan_id: u16,
        faults: &[(TableType, TableOp, CallRange)],
        free_slots: Option<(TableType, u32)>,
    ) -> FailedFilterUpdate {
        let (switch, _logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (target_ip, target_key) =
            install_underlay_group_at(&switch, "ff04::124".parse().unwrap());
        let underlay_keys = [underlay_key, target_key];
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "external-filter-update-test";
        add_group_external(
            &switch,
            external_entry(
                external_ip,
                tag,
                nat_target,
                Some(10),
                init_sources.clone(),
            ),
        )
        .unwrap();

        let before_tables =
            external_table_state(&switch, external_ip, &underlay_keys);
        let (_, source_table, _) = external_tables(external_ip);
        let before_source_usage = table_usage(&switch, source_table);

        if let Some((table_type, free)) = free_slots {
            let mut table = switch.table_get(table_type).unwrap();
            table.usage.size = table.usage.occupancy + free;
        }
        for &(table, op, range) in faults {
            switch.asic_hdl.inject_table_faults(table, op, range);
        }
        let internal_ip = if retarget { target_ip } else { underlay_ip };
        let err = modify_group_external(
            &switch,
            ExternalMulticastIp::new(external_ip).unwrap(),
            tag,
            MulticastGroupUpdateExternalEntry {
                internal_forwarding: ExternalInternalForwarding {
                    nat_target: NatTarget {
                        internal_ip: internal_ip.into(),
                        ..nat_target
                    }
                    .try_into()
                    .unwrap(),
                },
                external_forwarding: ExternalForwarding {
                    vlan_id: Some(vlan_id),
                },
                sources: Some(requested_sources.to_vec()),
            },
        )
        .unwrap_err();
        (switch, underlay_keys, before_tables, before_source_usage, err)
    }

    fn exact_sources_json(source_ips: &[IpAddr]) -> serde_json::Value {
        source_ips
            .iter()
            .map(|ip| serde_json::json!({ "type": "exact", "value": ip }))
            .collect()
    }

    fn exact_source_entries(source_ips: &[IpAddr]) -> Vec<SourceEntry> {
        source_ips
            .iter()
            .map(|ip| SourceEntry::Exact(ExactSource::new(*ip).unwrap()))
            .collect()
    }

    #[test]
    fn test_external_filter_rollback_restores_tables() {
        for (group_ip, source_ips) in [
            ("224.1.2.3", ["192.0.2.1", "192.0.2.2", "192.0.2.3"]),
            ("ff0e::1", ["2001:db8::1", "2001:db8::2", "2001:db8::3"]),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, nat_table) = external_tables(external_ip);
            let [first, second, third]: [IpAddr; 3] =
                source_ips.map(|ip| ip.parse().unwrap());
            let nat_fault =
                (nat_table, TableOp::EntryUpdate, CallRange::nth(1));
            let source_only = [(false, 10)];
            let forwarding_cases = [(false, 10), (false, 20), (true, 10)];
            let filter_changes = [
                (
                    "narrowing",
                    serde_json::Value::Null,
                    exact_source_entries(&[first]),
                    nat_fault,
                    &source_only[..],
                ),
                (
                    "widening",
                    exact_sources_json(&[first, second]),
                    vec![SourceEntry::Any],
                    (source_table, TableOp::EntryDel, CallRange::nth(1)),
                    &forwarding_cases[..],
                ),
                (
                    "exact",
                    exact_sources_json(&[first, second]),
                    exact_source_entries(&[second, third]),
                    nat_fault,
                    &forwarding_cases[..],
                ),
            ];

            for (change, init_sources, requested_sources, fault, cases) in
                &filter_changes
            {
                for &(retarget, vlan_id) in *cases {
                    let context = format!(
                        "{external_ip} {change}: retarget={retarget} \
                         vlan={vlan_id}"
                    );
                    let (switch, underlay_keys, before_tables, _, err) =
                        fail_filter_update(
                            external_ip,
                            init_sources,
                            requested_sources,
                            retarget,
                            vlan_id,
                            &[*fault],
                        );
                    assert!(
                        matches!(
                            err,
                            DpdError::Switch(AsicError::Synthetic(_))
                        ),
                        "{context}: {err:?}"
                    );
                    let after_rollback_tables = external_table_state(
                        &switch,
                        external_ip,
                        &underlay_keys,
                    );
                    assert_eq!(
                        after_rollback_tables, before_tables,
                        "{context}"
                    );
                    assert!(
                        switch.mcast.lock().unwrap().pending_repairs.is_empty(),
                        "{context}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_external_filter_update_at_capacity_rolls_back() {
        for (group_ip, source_ips) in [
            ("224.1.2.3", ["192.0.2.1", "192.0.2.2"]),
            ("ff0e::1", ["2001:db8::1", "2001:db8::2"]),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let wildcard_table = any_source_table(external_ip);
            let [first, second]: [IpAddr; 2] =
                source_ips.map(|ip| ip.parse().unwrap());
            let filter_changes = [
                (
                    "narrowing",
                    serde_json::Value::Null,
                    exact_source_entries(&[first, second]),
                    (source_table, 1),
                    (1, 1),
                ),
                (
                    "widening",
                    exact_sources_json(&[first, second]),
                    vec![SourceEntry::Any],
                    (wildcard_table, 0),
                    (0, 0),
                ),
            ];

            for (
                change,
                init_sources,
                requested_sources,
                free_slots,
                (expected_inserts, expected_deletes),
            ) in &filter_changes
            {
                for (retarget, vlan_id) in
                    [(false, 10), (false, 20), (true, 10)]
                {
                    let context = format!(
                        "{external_ip} {change}: retarget={retarget} \
                         vlan={vlan_id}"
                    );
                    let (
                        switch,
                        underlay_keys,
                        before_tables,
                        before_usage,
                        err,
                    ) = fail_filter_update_at_capacity(
                        external_ip,
                        init_sources,
                        requested_sources,
                        retarget,
                        vlan_id,
                        &[],
                        Some(*free_slots),
                    );
                    assert!(
                        matches!(err, DpdError::TableFull(_)),
                        "{context}: {err:?}"
                    );
                    assert_eq!(
                        external_table_state(
                            &switch,
                            external_ip,
                            &underlay_keys
                        ),
                        before_tables,
                        "{context}"
                    );
                    let (occupancy, inserts, deletes, _) = before_usage;
                    let (after_occupancy, after_inserts, after_deletes, _) =
                        table_usage(&switch, source_table);
                    assert_eq!(
                        (after_occupancy, after_inserts, after_deletes),
                        (
                            occupancy,
                            inserts + expected_inserts,
                            deletes + expected_deletes
                        ),
                        "{context}"
                    );
                    let (full_table, _) = *free_slots;
                    assert_eq!(
                        switch.table_get(full_table).unwrap().usage.exhaustion,
                        1,
                        "{context}"
                    );
                    assert!(
                        switch.mcast.lock().unwrap().pending_repairs.is_empty(),
                        "{context}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_external_rollback_restricts_sources_until_repair() {
        for (group_ip, source_ips, prefix_len, wildcard) in [
            (
                "224.1.2.3",
                ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
                32,
                "0.0.0.0/0",
            ),
            (
                "ff0e::1",
                ["2001:db8::1", "2001:db8::2", "2001:db8::3"],
                128,
                "::/0",
            ),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let wildcard_table = any_source_table(external_ip);
            let [first, second, third]: [IpAddr; 3] =
                source_ips.map(|ip| ip.parse().unwrap());
            let prefixes = |source_ips: &[IpAddr]| -> BTreeSet<String> {
                source_ips
                    .iter()
                    .map(|ip| format!("{ip}/{prefix_len}"))
                    .collect()
            };
            let old_target = Some("ff04::123".to_string());
            let new_target = Some("ff04::124".to_string());
            let filter_changes = [
                (
                    "narrowing",
                    serde_json::Value::Null,
                    exact_source_entries(&[first]),
                    prefixes(&[first]),
                    vec![(
                        TableType::McastEgressDecapPorts,
                        TableOp::EntryUpdate,
                        CallRange::starting_at(2),
                    )],
                    &new_target,
                ),
                (
                    "widening",
                    exact_sources_json(&[first, second]),
                    vec![SourceEntry::Any],
                    BTreeSet::from([wildcard.to_string()]),
                    vec![
                        (source_table, TableOp::EntryDel, CallRange::nth(1)),
                        (
                            wildcard_table,
                            TableOp::EntryDel,
                            CallRange::starting_at(1),
                        ),
                    ],
                    &new_target,
                ),
                (
                    "exact",
                    exact_sources_json(&[first, second]),
                    exact_source_entries(&[second, third]),
                    prefixes(&[second, third]),
                    vec![(
                        source_table,
                        TableOp::EntryAdd,
                        CallRange::starting_at(1),
                    )],
                    &old_target,
                ),
            ];

            for (
                change,
                init_sources,
                requested_sources,
                requested_prefixes,
                faults,
                expected_target,
            ) in &filter_changes
            {
                let context = format!("{external_ip} {change}");
                let (switch, underlay_keys, before_tables, _, err) =
                    fail_filter_update(
                        external_ip,
                        init_sources,
                        requested_sources,
                        true,
                        10,
                        faults,
                    );
                assert!(
                    matches!(err, DpdError::Unwind { .. }),
                    "{context}: {err:?}"
                );
                assert!(
                    switch
                        .mcast
                        .lock()
                        .unwrap()
                        .pending_repairs
                        .contains_key(&external_ip),
                    "{context}"
                );

                let after_rollback_target =
                    nat_target_addr(&switch, external_ip);
                assert_eq!(
                    &after_rollback_target, *expected_target,
                    "{context}"
                );
                let allowed_sources = if after_rollback_target == old_target {
                    &before_tables.sources
                } else {
                    requested_prefixes
                };
                let after_rollback_sources =
                    source_filter_prefixes(&switch, external_ip);
                assert!(
                    after_rollback_sources.iter().all(|prefix| {
                        allowed_sources.contains(prefix)
                            || allowed_sources.contains(wildcard)
                    }),
                    "{context}: installed sources {after_rollback_sources:?}, \
                     allowed sources {allowed_sources:?} for NAT target \
                     {after_rollback_target:?}"
                );

                for &(table, op, _) in faults {
                    switch.asic_hdl.clear_table_faults(table, op);
                }
                get_range(&switch, None, 10, None).unwrap();
                let after_repair_tables =
                    external_table_state(&switch, external_ip, &underlay_keys);
                assert_eq!(after_repair_tables, before_tables, "{context}");
                assert!(
                    switch.mcast.lock().unwrap().pending_repairs.is_empty(),
                    "{context}"
                );
            }
        }
    }

    #[test]
    fn test_widening_repair_restores_exact_first() {
        for (group_ip, source_ips, prefix_len, wildcard) in [
            ("224.1.2.3", ["192.0.2.1", "192.0.2.2"], 32, "0.0.0.0/0"),
            ("ff0e::1", ["2001:db8::1", "2001:db8::2"], 128, "::/0"),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let wildcard_table = any_source_table(external_ip);
            let [first, second]: [IpAddr; 2] =
                source_ips.map(|ip| ip.parse().unwrap());
            let exact_prefixes: BTreeSet<String> = [first, second]
                .iter()
                .map(|ip| format!("{ip}/{prefix_len}"))
                .collect();
            let faults = [
                (source_table, TableOp::EntryDel, CallRange::nth(2)),
                (source_table, TableOp::EntryAdd, CallRange::starting_at(1)),
            ];

            let (switch, underlay_keys, before_tables, _, err) =
                fail_filter_update(
                    external_ip,
                    &exact_sources_json(&[first, second]),
                    &[SourceEntry::Any],
                    true,
                    20,
                    &faults,
                );
            assert!(
                matches!(err, DpdError::Unwind { .. }),
                "{external_ip}: {err:?}"
            );
            {
                let mcast = switch.mcast.lock().unwrap();
                let repair = &mcast.pending_repairs[&external_ip];
                assert!(
                    repair.sources_to_clear.contains(&IpSrc::Any),
                    "{external_ip}"
                );
            }
            let after_rollback_sources =
                source_filter_prefixes(&switch, external_ip);
            assert!(
                after_rollback_sources.contains(wildcard),
                "{external_ip}: {after_rollback_sources:?}"
            );
            assert_eq!(
                after_rollback_sources
                    .iter()
                    .filter(|prefix| exact_prefixes.contains(*prefix))
                    .count(),
                1,
                "{external_ip}: {after_rollback_sources:?}"
            );
            assert_eq!(
                after_rollback_sources.len(),
                2,
                "{external_ip}: {after_rollback_sources:?}"
            );

            for &(table, op, _) in &faults {
                switch.asic_hdl.clear_table_faults(table, op);
            }
            switch.asic_hdl.inject_table_faults(
                wildcard_table,
                TableOp::EntryDel,
                CallRange::starting_at(1),
            );
            let res = get_group(&switch, external_ip);
            assert!(
                matches!(res, Err(DpdError::McastRepairPending(_))),
                "{external_ip}: {res:?}"
            );
            let after_failed_repair_sources =
                source_filter_prefixes(&switch, external_ip);
            let mut expected_sources = exact_prefixes.clone();
            expected_sources.insert(wildcard.to_string());
            assert_eq!(
                after_failed_repair_sources, expected_sources,
                "{external_ip}"
            );
            assert!(
                switch.mcast.lock().unwrap().pending_repairs[&external_ip]
                    .sources_to_clear
                    .contains(&IpSrc::Any),
                "{external_ip}"
            );

            switch
                .asic_hdl
                .clear_table_faults(wildcard_table, TableOp::EntryDel);
            get_range(&switch, None, 10, None).unwrap();
            let after_repair_tables =
                external_table_state(&switch, external_ip, &underlay_keys);
            assert_eq!(after_repair_tables, before_tables, "{external_ip}");
            assert_eq!(after_repair_tables.sources, exact_prefixes);
            assert!(
                switch.mcast.lock().unwrap().pending_repairs.is_empty(),
                "{external_ip}"
            );
        }
    }

    #[test]
    fn test_vlan_only_rollback_blocks_underlay_updates() {
        for (group_ip, source_ips, prefix_len) in [
            ("224.1.2.3", ["192.0.2.1", "192.0.2.2", "192.0.2.3"], 32),
            ("ff0e::1", ["2001:db8::1", "2001:db8::2", "2001:db8::3"], 128),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let [first, second, third]: [IpAddr; 3] =
                source_ips.map(|ip| ip.parse().unwrap());
            let (switch, underlay_keys, before_tables, _, err) =
                fail_filter_update(
                    external_ip,
                    &exact_sources_json(&[first]),
                    &exact_source_entries(&[first, second, third]),
                    false,
                    20,
                    &[
                        (source_table, TableOp::EntryAdd, CallRange::nth(2)),
                        (
                            source_table,
                            TableOp::EntryDel,
                            CallRange::starting_at(1),
                        ),
                    ],
                );
            assert!(
                matches!(err, DpdError::Unwind { .. }),
                "{external_ip}: {err:?}"
            );
            {
                let mcast = switch.mcast.lock().unwrap();
                let repair = &mcast.pending_repairs[&external_ip];
                assert_eq!(repair.nat_repair_target, None, "{external_ip}");
            }
            switch.asic_hdl.clear_table_faults(source_table, TableOp::EntryAdd);

            let underlay_members =
                |switch: &Switch| -> Vec<MulticastGroupMember> {
                    switch.mcast.lock().unwrap().groups[&underlay_keys[0]]
                        .members()
                        .cloned()
                        .collect()
                };
            let stored_members = underlay_members(&switch);
            let pending_tables =
                external_table_state(&switch, external_ip, &underlay_keys);
            let pending_sources: BTreeSet<String> = [first, second]
                .iter()
                .map(|ip| format!("{ip}/{prefix_len}"))
                .collect();
            assert_eq!(
                pending_tables.sources, pending_sources,
                "{external_ip}"
            );
            assert_eq!(pending_tables.nat, before_tables.nat, "{external_ip}");
            let route_vlan = pending_tables
                .route
                .as_ref()
                .and_then(|(_, vlan_id)| vlan_id.as_deref())
                .map(|vlan_id| vlan_id.parse::<u16>().unwrap());
            assert_eq!(route_vlan, Some(20), "{external_ip}");
            let bitmap_vlan =
                pending_tables.bitmaps[0].as_ref().map(|(_, vlan_id)| *vlan_id);
            assert_eq!(bitmap_vlan, Some(Some(20)), "{external_ip}");

            for requested_members in [stored_members.clone(), Vec::new()] {
                let context = format!(
                    "{external_ip}: members={}",
                    requested_members.len()
                );
                let res = modify_group_underlay(
                    &switch,
                    "ff04::123".parse().unwrap(),
                    "underlay-rollback-test",
                    MulticastGroupUpdateUnderlayEntry {
                        members: requested_members,
                    },
                );
                assert!(
                    matches!(res, Err(DpdError::McastRepairPending(_))),
                    "{context}: {res:?}"
                );
                let tables =
                    external_table_state(&switch, external_ip, &underlay_keys);
                assert_eq!(tables, pending_tables, "{context}");
                assert!(
                    switch
                        .mcast
                        .lock()
                        .unwrap()
                        .pending_repairs
                        .contains_key(&external_ip),
                    "{context}"
                );
                assert_eq!(
                    underlay_members(&switch),
                    stored_members,
                    "{context}"
                );
            }

            switch.asic_hdl.clear_table_faults(source_table, TableOp::EntryDel);
            modify_group_underlay(
                &switch,
                "ff04::123".parse().unwrap(),
                "underlay-rollback-test",
                MulticastGroupUpdateUnderlayEntry { members: stored_members },
            )
            .unwrap();
            assert_eq!(
                external_table_state(&switch, external_ip, &underlay_keys),
                before_tables,
                "{external_ip}"
            );
            assert!(
                switch.mcast.lock().unwrap().pending_repairs.is_empty(),
                "{external_ip}"
            );
        }
    }

    #[test]
    fn test_external_delete_removes_untracked_source_filters() {
        for (group_ip, source_ip, stray_ip) in [
            ("224.1.2.3", "192.0.2.1", "192.0.2.2"),
            ("ff0e::1", "2001:db8::1", "2001:db8::2"),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let tag = "external-delete-filters-test";
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    external_nat_target(external_ip, underlay_ip),
                    None,
                    serde_json::json!([
                        { "type": "exact", "value": source_ip }
                    ]),
                ),
            )
            .unwrap();
            set_source_filter(
                &switch,
                external_ip,
                IpSrc::Exact(stray_ip.parse().unwrap()),
            )
            .unwrap();
            assert_eq!(source_filter_prefixes(&switch, external_ip).len(), 2);

            del_group(&switch, external_ip, tag).unwrap();
            assert!(source_filter_prefixes(&switch, external_ip).is_empty());
        }
    }

    #[test]
    fn test_external_cleanup_without_listing() {
        for (group_ip, source_ip, del) in [
            ("224.1.2.3", "192.0.2.1", false),
            ("ff0e::1", "2001:db8::1", false),
            ("224.1.2.3", "192.0.2.1", true),
            ("ff0e::1", "2001:db8::1", true),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let wildcard_table = any_source_table(external_ip);
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let tag = "external-unlisted-cleanup-test";
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    nat_target,
                    None,
                    serde_json::json!([
                        { "type": "exact", "value": source_ip }
                    ]),
                ),
            )
            .unwrap();
            let stored =
                serde_json::to_value(get_group(&switch, external_ip).unwrap())
                    .unwrap();
            let stored_sources = source_filter_prefixes(&switch, external_ip);
            set_source_filter(&switch, external_ip, IpSrc::Any).unwrap();

            switch.asic_hdl.inject_table_faults_with(
                source_table,
                TableOp::EntryList,
                CallRange::starting_at(1),
                |_| AsicError::OperationUnsupported,
            );
            switch.asic_hdl.inject_table_faults(
                source_table,
                TableOp::EntryDel,
                CallRange::starting_at(1),
            );
            switch.asic_hdl.inject_table_faults(
                wildcard_table,
                TableOp::EntryDel,
                CallRange::starting_at(1),
            );
            switch.asic_hdl.inject_table_faults(
                wildcard_table,
                TableOp::EntryUpdate,
                CallRange::nth(1),
            );
            let err = modify_group_external(
                &switch,
                ExternalMulticastIp::new(external_ip).unwrap(),
                tag,
                MulticastGroupUpdateExternalEntry {
                    internal_forwarding: ExternalInternalForwarding {
                        nat_target: nat_target.try_into().unwrap(),
                    },
                    external_forwarding: ExternalForwarding { vlan_id: None },
                    sources: Some(vec![SourceEntry::Any]),
                },
            )
            .unwrap_err();
            assert!(matches!(err, DpdError::Unwind { .. }), "{err:?}");
            assert_eq!(table_usage(&switch, source_table).0, 1);
            assert_eq!(table_usage(&switch, wildcard_table).0, 1);

            let res = if del {
                del_group(&switch, external_ip, tag)
            } else {
                get_group(&switch, external_ip).map(|_| ())
            };
            assert!(
                matches!(
                    (del, &res),
                    (true, Err(DpdError::Switch(AsicError::Synthetic(_))))
                        | (false, Err(DpdError::McastRepairPending(_)))
                ),
                "{res:?}"
            );
            assert_eq!(
                nat_target_addr(&switch, external_ip),
                (!del).then(|| Ipv6Addr::from(underlay_ip).to_string()),
            );
            assert_eq!(table_usage(&switch, source_table).0, 1);
            assert_eq!(table_usage(&switch, wildcard_table).0, 1);
            {
                let mcast = switch.mcast.lock().unwrap();
                assert_eq!(
                    mcast
                        .pending_repairs
                        .get(&external_ip)
                        .map(|repair| repair.sources_to_clear.clone()),
                    Some(BTreeSet::from([IpSrc::Any])),
                );
                assert_eq!(
                    serde_json::to_value(MulticastGroupResponse::from(
                        &mcast.groups[&external_ip]
                    ))
                    .unwrap(),
                    stored,
                );
                assert_eq!(
                    mcast.nat_target_refs.get(&underlay_ip).map(GroupKey::ip),
                    Some(external_ip)
                );
            }

            switch.asic_hdl.clear_table_faults(source_table, TableOp::EntryDel);
            switch
                .asic_hdl
                .clear_table_faults(wildcard_table, TableOp::EntryDel);
            if del {
                del_group(&switch, external_ip, tag).unwrap();
                assert_eq!(table_usage(&switch, source_table).0, 0);
                assert!(route_action(&switch, external_ip).is_none());
                assert!(nat_target_addr(&switch, external_ip).is_none());
                let mcast = switch.mcast.lock().unwrap();
                assert!(!mcast.groups.contains_key(&external_ip));
                assert!(!mcast.nat_target_refs.contains_key(&underlay_ip));
            } else {
                assert_eq!(
                    serde_json::to_value(
                        get_group(&switch, external_ip).unwrap()
                    )
                    .unwrap(),
                    stored,
                );
                assert_eq!(table_usage(&switch, source_table).0, 1);
            }
            assert!(
                !switch
                    .mcast
                    .lock()
                    .unwrap()
                    .pending_repairs
                    .contains_key(&external_ip)
            );

            switch
                .asic_hdl
                .clear_table_faults(source_table, TableOp::EntryList);
            assert_eq!(
                source_filter_prefixes(&switch, external_ip),
                if del { Default::default() } else { stored_sources }
            );
        }
    }

    #[test]
    fn test_external_create_without_listing() {
        for (group_ip, source_ip, stray_ip) in [
            ("224.1.2.3", "192.0.2.1", "192.0.2.3"),
            ("ff0e::1", "2001:db8::1", "2001:db8::3"),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (route_table, source_table, nat_table) =
                external_tables(external_ip);
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let (stale_ip, _) = install_underlay_group_at(
                &switch,
                "ff04::124".parse().unwrap(),
            );
            let stale_target = external_nat_target(external_ip, stale_ip);
            match external_ip {
                IpAddr::V4(group) => {
                    table::mcast::mcast_nat::set_ipv4_entry(
                        &switch,
                        group,
                        stale_target,
                    )
                    .unwrap();
                    table::mcast::mcast_route::set_ipv4_entry(
                        &switch,
                        group,
                        Some(10),
                    )
                    .unwrap();
                }
                IpAddr::V6(group) => {
                    table::mcast::mcast_nat::set_ipv6_entry(
                        &switch,
                        group,
                        stale_target,
                    )
                    .unwrap();
                    table::mcast::mcast_route::set_ipv6_entry(
                        &switch,
                        group,
                        Some(10),
                    )
                    .unwrap();
                }
            }
            set_source_filter(
                &switch,
                external_ip,
                IpSrc::Exact(stray_ip.parse().unwrap()),
            )
            .unwrap();

            let before = [route_table, nat_table]
                .map(|table| table_usage(&switch, table));
            switch.asic_hdl.inject_table_faults_with(
                source_table,
                TableOp::EntryList,
                CallRange::starting_at(1),
                |_| AsicError::OperationUnsupported,
            );

            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    "external-create-unlisted-test",
                    external_nat_target(external_ip, underlay_ip),
                    None,
                    serde_json::json!([
                        { "type": "exact", "value": source_ip }
                    ]),
                ),
            )
            .unwrap();
            switch
                .asic_hdl
                .clear_table_faults(source_table, TableOp::EntryList);

            let prefix_len = if external_ip.is_ipv4() { 32 } else { 128 };
            assert_eq!(
                source_filter_prefixes(&switch, external_ip),
                BTreeSet::from([
                    format!("{source_ip}/{prefix_len}"),
                    format!("{stray_ip}/{prefix_len}"),
                ])
            );

            let tables = [route_table, nat_table];
            for (table, before) in tables.into_iter().zip(before) {
                assert_eq!(
                    table_usage(&switch, table),
                    (before.0, before.1 + 1, before.2 + 1, before.3),
                    "{table}"
                );
            }
            assert_eq!(
                nat_target_addr(&switch, external_ip),
                Some(Ipv6Addr::from(underlay_ip).to_string()),
            );
            assert_eq!(
                route_action(&switch, external_ip),
                Some(("forward".to_string(), None))
            );
            let mcast = switch.mcast.lock().unwrap();
            assert!(mcast.groups.contains_key(&external_ip));
            assert!(mcast.pending_repairs.is_empty());
        }
    }

    #[test]
    fn test_external_create_listing_failure() {
        for (group_ip, source_ip, stray_ip) in [
            ("224.1.2.3", "192.0.2.1", "192.0.2.3"),
            ("ff0e::1", "2001:db8::1", "2001:db8::3"),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            set_source_filter(
                &switch,
                external_ip,
                IpSrc::Exact(stray_ip.parse().unwrap()),
            )
            .unwrap();
            switch.asic_hdl.inject_table_faults(
                source_table,
                TableOp::EntryList,
                CallRange::starting_at(1),
            );

            let res = add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    "external-create-list-failure-test",
                    external_nat_target(external_ip, underlay_ip),
                    None,
                    serde_json::json!([
                        { "type": "exact", "value": source_ip }
                    ]),
                ),
            );
            assert!(
                matches!(res, Err(DpdError::Switch(AsicError::Synthetic(_)))),
                "{res:?}"
            );
            switch
                .asic_hdl
                .clear_table_faults(source_table, TableOp::EntryList);

            let prefix_len = if external_ip.is_ipv4() { 32 } else { 128 };
            assert_eq!(
                source_filter_prefixes(&switch, external_ip),
                BTreeSet::from([format!("{stray_ip}/{prefix_len}")])
            );
            assert!(nat_target_addr(&switch, external_ip).is_none());
            assert!(route_action(&switch, external_ip).is_none());
            let mcast = switch.mcast.lock().unwrap();
            assert!(!mcast.groups.contains_key(&external_ip));
            assert!(mcast.pending_repairs.is_empty());
        }
    }

    #[test]
    fn test_delete_unlisted_source_filters() {
        for (group_ip, first_source, second_source, stray_ip) in [
            ("224.1.2.3", "192.0.2.1", "192.0.2.2", "192.0.2.3"),
            ("ff0e::1", "2001:db8::1", "2001:db8::2", "2001:db8::3"),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, source_table, _) = external_tables(external_ip);
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let tag = "external-delete-unlisted-test";
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    external_nat_target(external_ip, underlay_ip),
                    None,
                    serde_json::json!([
                        { "type": "exact", "value": first_source },
                        { "type": "exact", "value": second_source },
                    ]),
                ),
            )
            .unwrap();
            set_source_filter(
                &switch,
                external_ip,
                IpSrc::Exact(stray_ip.parse().unwrap()),
            )
            .unwrap();
            assert_eq!(source_filter_prefixes(&switch, external_ip).len(), 3);

            switch.asic_hdl.inject_table_faults_with(
                source_table,
                TableOp::EntryList,
                CallRange::starting_at(1),
                |_| AsicError::OperationUnsupported,
            );
            del_group(&switch, external_ip, tag).unwrap();
            switch
                .asic_hdl
                .clear_table_faults(source_table, TableOp::EntryList);

            let prefix_len = if external_ip.is_ipv4() { 32 } else { 128 };
            assert_eq!(
                source_filter_prefixes(&switch, external_ip),
                BTreeSet::from([format!("{stray_ip}/{prefix_len}")])
            );
        }
    }

    #[test]
    fn test_external_delete_vlan_cleanup_failure_marks_group() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, underlay_key) = install_underlay_group(&switch);
            let tag = "external-delete-vlan-test";
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    external_nat_target(external_ip, underlay_ip),
                    Some(10),
                    serde_json::Value::Null,
                ),
            )
            .unwrap();
            let external_group_id = switch.mcast.lock().unwrap().groups
                [&underlay_key]
                .external_group_id();

            switch.asic_hdl.inject_table_faults(
                TableType::McastEgressDecapPorts,
                TableOp::EntryUpdate,
                CallRange::starting_at(1),
            );
            del_group(&switch, external_ip, tag).unwrap();
            assert!(source_filter_prefixes(&switch, external_ip).is_empty());
            assert!(route_action(&switch, external_ip).is_none());
            assert_eq!(
                bitmap_entry(&switch, external_group_id).map(|(_, vlan)| vlan),
                Some(Some(10)),
            );
            {
                let mcast = switch.mcast.lock().unwrap();
                assert!(!mcast.groups.contains_key(&external_ip));
                assert!(!mcast.pending_repairs.contains_key(&external_ip));
                assert!(mcast.pending_repairs.contains_key(&underlay_key));
            }

            switch.asic_hdl.clear_table_faults(
                TableType::McastEgressDecapPorts,
                TableOp::EntryUpdate,
            );
            get_group(&switch, underlay_key.ip()).unwrap();
            assert_eq!(
                bitmap_entry(&switch, external_group_id).map(|(_, vlan)| vlan),
                Some(None),
            );
            assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
        }
    }

    #[test]
    fn test_underlay_create_unwind_failure() {
        let members = membership_members();
        let (switch, _logs) = chaos_switch(Config::default());
        let create = || MulticastGroupCreateUnderlayEntry {
            group_ip: membership_group_ip(),
            tag: Some(MEMBERSHIP_TEST_TAG.to_string()),
            members: members[..2].to_vec(),
        };
        switch.asic_hdl.inject_table_faults(
            TableType::RouteIpv6Mcast,
            TableOp::EntryAdd,
            CallRange::nth(1),
        );
        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryDel,
            CallRange::nth(1),
        );

        let err = add_group_underlay(&switch, create()).unwrap_err();
        assert!(matches!(err, DpdError::Unwind { .. }), "{err:?}");
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 1);
        assert_eq!(table_usage(&switch, TableType::McastEgressDecapPorts).0, 1);

        let key = GroupKey::underlay(membership_group_ip());
        let retained = {
            let mcast = switch.mcast.lock().unwrap();
            assert!(mcast.pending_repairs.contains_key(&key));
            let group = &mcast.groups[&key];
            [group.external_group_id(), group.underlay_group_id()]
        };

        let err = add_group_underlay(&switch, create()).unwrap_err();
        assert!(matches!(err, DpdError::Exists(_)), "{err:?}");

        let other = add_group_underlay(
            &switch,
            MulticastGroupCreateUnderlayEntry {
                group_ip: "ff04::124".parse().unwrap(),
                tag: Some(MEMBERSHIP_TEST_TAG.to_string()),
                members: Vec::new(),
            },
        )
        .unwrap();
        assert!(!retained.contains(&other.external_group_id));
        assert!(!retained.contains(&other.underlay_group_id));

        switch.asic_hdl.inject_table_faults(
            TableType::RouteIpv6Mcast,
            TableOp::EntryAdd,
            CallRange::starting_at(1),
        );
        let err =
            get_group_underlay(&switch, membership_group_ip()).unwrap_err();
        assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
        {
            let mcast = switch.mcast.lock().unwrap();
            assert!(mcast.pending_repairs.contains_key(&key));
            let group = &mcast.groups[&key];
            assert_eq!(
                [group.external_group_id(), group.underlay_group_id()],
                retained,
            );
            assert_eq!(
                group.members().cloned().collect::<Vec<_>>(),
                members[..2],
            );
        }

        switch
            .asic_hdl
            .clear_table_faults(TableType::RouteIpv6Mcast, TableOp::EntryAdd);
        switch
            .asic_hdl
            .clear_table_faults(TableType::McastIpv6, TableOp::EntryDel);
        let response =
            get_group_underlay(&switch, membership_group_ip()).unwrap();
        assert_eq!(
            [response.external_group_id, response.underlay_group_id],
            retained,
        );
        assert!(response.members.is_empty());
        assert_eq!(
            asic_membership(&switch),
            [Vec::<AsicId>::new(), Vec::new()],
        );
        assert!(bitmap_entry(&switch, retained[0]).is_none());
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 0);
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
        assert!(route_action(&switch, key.ip()).is_some());

        del_group(&switch, key.ip(), MEMBERSHIP_TEST_TAG).unwrap();
        assert!(route_action(&switch, key.ip()).is_none());
        let mcast = switch.mcast.lock().unwrap();
        assert!(!mcast.groups.contains_key(&key));
        let free_group_ids = mcast.free_group_ids.lock().unwrap();
        for group_id in retained {
            assert!(!switch.asic_hdl.mc_group_exists(group_id));
            assert!(free_group_ids.contains(&group_id));
        }
    }

    #[test]
    fn test_repair_pending_group_allows_tag_read_and_delete() {
        let members = membership_members();
        let (switch, _logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &members[..2]);
        let key = GroupKey::underlay(membership_group_ip());
        switch.mcast.lock().unwrap().mark_pending([key]);
        switch
            .asic_hdl
            .inject_mc_faults(McOp::McPortList, CallRange::starting_at(1));

        let err =
            get_group_underlay(&switch, membership_group_ip()).unwrap_err();
        assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
        let http_err = dropshot::HttpError::from(err);
        assert_eq!(http_err.status_code.as_u16(), 503);
        assert_eq!(
            http_err.error_code.as_deref(),
            Some(common::MCAST_REPAIR_PENDING_ERROR_CODE)
        );
        assert_eq!(
            http_err
                .headers
                .as_ref()
                .and_then(|headers| headers.get("retry-after"))
                .and_then(|value| value.to_str().ok()),
            Some("10")
        );
        let tag = group_tag(&switch, key.ip()).unwrap();
        assert_eq!(tag, MEMBERSHIP_TEST_TAG);

        del_group(&switch, key.ip(), &tag).unwrap();
        let mcast = switch.mcast.lock().unwrap();
        assert!(!mcast.groups.contains_key(&key));
        assert!(mcast.pending_repairs.is_empty());
    }

    #[test]
    fn test_underlay_create_group_failure_keeps_group_ids() {
        let (switch, _logs) = chaos_switch(Config::default());
        switch
            .asic_hdl
            .inject_mc_faults(McOp::McGroupCreate, CallRange::nth(2));
        switch
            .asic_hdl
            .inject_mc_faults(McOp::McGroupDestroy, CallRange::nth(1));

        let err = add_group_underlay(
            &switch,
            MulticastGroupCreateUnderlayEntry {
                group_ip: membership_group_ip(),
                tag: Some(MEMBERSHIP_TEST_TAG.to_string()),
                members: Vec::new(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, DpdError::Unwind { .. }), "{err:?}");

        let key = GroupKey::underlay(membership_group_ip());
        let [external_id, underlay_id] = {
            let mcast = switch.mcast.lock().unwrap();
            assert!(mcast.pending_repairs.contains_key(&key));
            let group = &mcast.groups[&key];
            [group.external_group_id(), group.underlay_group_id()]
        };
        assert!(switch.asic_hdl.mc_group_exists(external_id));
        assert!(!switch.asic_hdl.mc_group_exists(underlay_id));

        switch.asic_hdl.clear_mc_faults(McOp::McGroupCreate);
        switch.asic_hdl.clear_mc_faults(McOp::McGroupDestroy);
        get_group_underlay(&switch, membership_group_ip()).unwrap();
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
        assert!(switch.asic_hdl.mc_group_exists(underlay_id));

        del_group(&switch, key.ip(), MEMBERSHIP_TEST_TAG).unwrap();
        assert!(!switch.asic_hdl.mc_group_exists(external_id));
        assert!(!switch.asic_hdl.mc_group_exists(underlay_id));
    }

    #[test]
    fn test_external_create_failed_unwind_keeps_target_reservation() {
        for (group_ip, other_ip) in
            [("224.1.2.3", "224.1.2.4"), ("ff0e::1", "ff0e::2")]
        {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let other_ip: IpAddr = other_ip.parse().unwrap();
            let (route_table, _, nat_table) = external_tables(external_ip);
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, underlay_key) = install_underlay_group(&switch);
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let tag = "external-create-reservation-test";
            let create = || {
                external_entry(
                    external_ip,
                    tag,
                    nat_target,
                    None,
                    serde_json::Value::Null,
                )
            };
            switch.asic_hdl.inject_table_faults(
                route_table,
                TableOp::EntryAdd,
                CallRange::nth(1),
            );
            switch.asic_hdl.inject_table_faults(
                nat_table,
                TableOp::EntryDel,
                CallRange::nth(1),
            );

            let err = add_group_external(&switch, create()).unwrap_err();
            assert!(matches!(err, DpdError::Unwind { .. }), "{err:?}");
            assert_eq!(table_usage(&switch, nat_table).0, 1);
            let retained = {
                let mcast = switch.mcast.lock().unwrap();
                assert!(mcast.pending_repairs.contains_key(&external_ip));
                assert!(mcast.pending_repairs.contains_key(&underlay_key));
                assert_eq!(
                    mcast.nat_target_refs.get(&underlay_ip).map(GroupKey::ip),
                    Some(external_ip),
                );
                serde_json::to_value(MulticastGroupExternalResponse::from(
                    mcast.groups[&external_ip].as_external().unwrap(),
                ))
                .unwrap()
            };

            let err = add_group_external(&switch, create()).unwrap_err();
            assert!(matches!(err, DpdError::Exists(_)), "{err:?}");

            assert!(
                add_group_external(
                    &switch,
                    external_entry(
                        other_ip,
                        tag,
                        external_nat_target(other_ip, underlay_ip),
                        None,
                        serde_json::Value::Null,
                    ),
                )
                .is_err()
            );
            let underlay_tag =
                underlay_tag_and_members(&switch, underlay_key).0;
            let err = del_group(&switch, underlay_key.ip(), &underlay_tag)
                .unwrap_err();
            assert!(
                matches!(err, DpdError::McastGroupReferenced(ref message)
                    if message.contains("still referenced")),
                "{err:?}"
            );

            switch.asic_hdl.inject_table_faults(
                route_table,
                TableOp::EntryAdd,
                CallRange::starting_at(1),
            );
            let err = get_group(&switch, external_ip).unwrap_err();
            assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
            {
                let mcast = switch.mcast.lock().unwrap();
                assert!(mcast.pending_repairs.contains_key(&external_ip));
                assert_eq!(
                    mcast.nat_target_refs.get(&underlay_ip).map(GroupKey::ip),
                    Some(external_ip),
                );
            }

            switch.asic_hdl.clear_table_faults(route_table, TableOp::EntryAdd);
            switch.asic_hdl.clear_table_faults(nat_table, TableOp::EntryDel);
            let MulticastGroupResponse::External(response) =
                get_group(&switch, external_ip).unwrap()
            else {
                panic!("expected an external response");
            };
            assert_eq!(serde_json::to_value(response).unwrap(), retained);
            assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
            assert_eq!(table_usage(&switch, nat_table).0, 1);
            assert_eq!(
                source_filter_prefixes(&switch, external_ip),
                BTreeSet::from([if external_ip.is_ipv4() {
                    "0.0.0.0/0".to_string()
                } else {
                    "::/0".to_string()
                }]),
            );
            assert_eq!(
                route_action(&switch, external_ip),
                Some(("forward".to_string(), None)),
            );

            del_group(&switch, external_ip, tag).unwrap();
            assert_eq!(table_usage(&switch, nat_table).0, 0);
            assert!(source_filter_prefixes(&switch, external_ip).is_empty());
            assert!(route_action(&switch, external_ip).is_none());
            let mcast = switch.mcast.lock().unwrap();
            assert!(!mcast.groups.contains_key(&external_ip));
            assert!(mcast.nat_target_refs.is_empty());
            assert!(mcast.pending_repairs.is_empty());
        }
    }

    #[test]
    fn test_external_create_vlan_unwind_failure() {
        let external_ip: IpAddr = "ff0e::1".parse().unwrap();
        let (switch, _logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (_, members) = underlay_tag_and_members(&switch, underlay_key);
        let external_id = switch.mcast.lock().unwrap().groups[&underlay_key]
            .external_group_id();
        table::mcast::mcast_egress::clear_bitmap_entry(&switch, external_id)
            .unwrap();
        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryUpdate,
            CallRange::nth(1),
        );
        switch.asic_hdl.inject_table_faults(
            TableType::McastEgressDecapPorts,
            TableOp::EntryUpdate,
            CallRange::nth(1),
        );

        let tag = "external-create-vlan-test";
        let err = add_group_external(
            &switch,
            external_entry(
                external_ip,
                tag,
                external_nat_target(external_ip, underlay_ip),
                Some(10),
                serde_json::Value::Null,
            ),
        )
        .unwrap_err();
        assert!(matches!(err, DpdError::Unwind { .. }), "{err:?}");
        let bitmap = create_port_bitmap(&members, Direction::External);
        assert_eq!(
            bitmap_entry(&switch, external_id),
            Some((bitmap.clone(), Some(10)))
        );
        {
            let mcast = switch.mcast.lock().unwrap();
            assert!(mcast.pending_repairs.contains_key(&underlay_key));
            assert!(mcast.pending_repairs.contains_key(&external_ip));
        }

        switch
            .asic_hdl
            .clear_table_faults(TableType::McastIpv6, TableOp::EntryUpdate);
        switch.asic_hdl.clear_table_faults(
            TableType::McastEgressDecapPorts,
            TableOp::EntryUpdate,
        );
        get_group(&switch, external_ip).unwrap();
        get_group(&switch, underlay_key.ip()).unwrap();
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 1);
        assert_eq!(
            bitmap_entry(&switch, external_id),
            Some((bitmap.clone(), Some(10)))
        );

        del_group(&switch, external_ip, tag).unwrap();
        assert_eq!(bitmap_entry(&switch, external_id), Some((bitmap, None)));
    }

    #[test]
    fn test_external_create_repairs_marked_target() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, underlay_key) = install_underlay_group(&switch);
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let tag = "external-create-repair-test";
            let create = || {
                external_entry(
                    external_ip,
                    tag,
                    nat_target,
                    None,
                    serde_json::Value::Null,
                )
            };

            table::mcast::mcast_route::clear_ipv6_entry(
                &switch,
                underlay_ip.into(),
            )
            .unwrap();
            switch.mcast.lock().unwrap().mark_pending([underlay_key]);
            switch
                .asic_hdl
                .inject_mc_faults(McOp::McPortList, CallRange::starting_at(1));

            let err = add_group_external(&switch, create()).unwrap_err();
            assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
            {
                let mcast = switch.mcast.lock().unwrap();
                assert!(mcast.pending_repairs.contains_key(&underlay_key));
                assert!(!mcast.groups.contains_key(&external_ip));
                assert!(!mcast.nat_target_refs.contains_key(&underlay_ip));
            }
            assert!(nat_target_addr(&switch, external_ip).is_none());
            assert!(route_action(&switch, external_ip).is_none());
            assert!(source_filter_prefixes(&switch, external_ip).is_empty());
            assert!(route_action(&switch, underlay_ip.into()).is_none());

            switch.asic_hdl.clear_mc_faults(McOp::McPortList);
            add_group_external(&switch, create()).unwrap();

            assert!(route_action(&switch, underlay_ip.into()).is_some());
            assert!(route_action(&switch, external_ip).is_some());
            assert_eq!(
                nat_target_addr(&switch, external_ip),
                Some(Ipv6Addr::from(underlay_ip).to_string()),
            );
            let mcast = switch.mcast.lock().unwrap();
            assert!(mcast.pending_repairs.is_empty());
            assert!(mcast.groups.contains_key(&external_ip));
            assert_eq!(
                mcast.nat_target_refs.get(&underlay_ip).map(GroupKey::ip),
                Some(external_ip),
            );
        }
    }

    #[test]
    fn test_external_retarget_repairs_marked_target() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let (target_ip, target_key) = install_underlay_group_at(
                &switch,
                "ff04::124".parse().unwrap(),
            );
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let tag = "external-retarget-repair-test";
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    nat_target,
                    None,
                    serde_json::Value::Null,
                ),
            )
            .unwrap();
            switch.mcast.lock().unwrap().mark_pending([target_key]);

            let retarget = || MulticastGroupUpdateExternalEntry {
                internal_forwarding: ExternalInternalForwarding {
                    nat_target: NatTarget {
                        internal_ip: target_ip.into(),
                        ..nat_target
                    }
                    .try_into()
                    .unwrap(),
                },
                external_forwarding: ExternalForwarding { vlan_id: None },
                sources: None,
            };
            let group = ExternalMulticastIp::new(external_ip).unwrap();

            switch
                .asic_hdl
                .inject_mc_faults(McOp::McPortList, CallRange::starting_at(1));
            let err = modify_group_external(&switch, group, tag, retarget())
                .unwrap_err();
            assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
            {
                let mcast = switch.mcast.lock().unwrap();
                assert!(mcast.pending_repairs.contains_key(&target_key));
                assert_eq!(
                    mcast.nat_target_refs.get(&underlay_ip).map(GroupKey::ip),
                    Some(external_ip),
                );
                assert!(!mcast.nat_target_refs.contains_key(&target_ip));
            }
            assert_eq!(
                nat_target_addr(&switch, external_ip),
                Some(Ipv6Addr::from(underlay_ip).to_string()),
            );

            switch.asic_hdl.clear_mc_faults(McOp::McPortList);
            modify_group_external(&switch, group, tag, retarget()).unwrap();
            assert_eq!(
                nat_target_addr(&switch, external_ip),
                Some(Ipv6Addr::from(target_ip).to_string()),
            );
            let mcast = switch.mcast.lock().unwrap();
            assert!(mcast.pending_repairs.is_empty());
            assert_eq!(
                mcast.nat_target_refs.get(&target_ip).map(GroupKey::ip),
                Some(external_ip),
            );
            assert!(!mcast.nat_target_refs.contains_key(&underlay_ip));
        }
    }

    #[test]
    fn test_external_update_nat_failure_restores_state() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            external_update_failure(group_ip.parse().unwrap(), false, false);
        }
    }

    #[test]
    fn test_external_retarget_failure_restores_bitmaps() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            let group_ip = group_ip.parse().unwrap();
            external_update_failure(group_ip, true, false);
            external_update_failure(group_ip, true, true);
        }
    }

    #[test]
    fn test_retarget_rollback_orders_source_filters_around_nat() {
        for (group_ip, sources, prefix_len) in [
            ("239.1.2.3", ["192.0.2.1", "192.0.2.2", "192.0.2.3"], 32),
            ("ff0e::1", ["2001:db8::1", "2001:db8::2", "2001:db8::3"], 128),
        ] {
            let external_ip = group_ip.parse().unwrap();
            let (_, source_table, nat_table) = external_tables(external_ip);
            let [original_source, added_source, failing_source] = sources;
            for fail_old_bitmap in [false, true] {
                let (switch, _) = chaos_switch(Config::default());
                let (underlay_ip, _) = install_underlay_group(&switch);
                let (target_ip, _) = install_underlay_group_at(
                    &switch,
                    "ff04::124".parse().unwrap(),
                );
                let nat_target = external_nat_target(external_ip, underlay_ip);
                let tag = "retarget-source-rollback-test";
                add_group_external(
                    &switch,
                    external_entry(
                        external_ip,
                        tag,
                        nat_target,
                        Some(10),
                        serde_json::json!([
                            { "type": "exact", "value": original_source }
                        ]),
                    ),
                )
                .unwrap();
                let original_sources =
                    source_filter_prefixes(&switch, external_ip);
                let original_target = nat_target_addr(&switch, external_ip);
                switch.asic_hdl.inject_table_faults(
                    source_table,
                    TableOp::EntryDel,
                    CallRange::starting_at(2),
                );
                let (requested_sources, installed_sources) = if fail_old_bitmap
                {
                    switch.asic_hdl.inject_table_faults(
                        TableType::McastEgressDecapPorts,
                        TableOp::EntryUpdate,
                        CallRange::starting_at(2),
                    );
                    (vec![SourceEntry::Any], original_sources.clone())
                } else {
                    switch.asic_hdl.inject_table_faults(
                        source_table,
                        TableOp::EntryAdd,
                        CallRange::nth(2),
                    );
                    let sources = [added_source, failing_source]
                        .map(|source| {
                            SourceEntry::Exact(source.parse().unwrap())
                        })
                        .to_vec();
                    let installed = format!("{added_source}/{prefix_len}");
                    (sources, BTreeSet::from([installed]))
                };

                let err = modify_group_external(
                    &switch,
                    ExternalMulticastIp::new(external_ip).unwrap(),
                    tag,
                    MulticastGroupUpdateExternalEntry {
                        internal_forwarding: ExternalInternalForwarding {
                            nat_target: NatTarget {
                                internal_ip: target_ip.into(),
                                ..nat_target
                            }
                            .try_into()
                            .unwrap(),
                        },
                        external_forwarding: ExternalForwarding {
                            vlan_id: Some(20),
                        },
                        sources: Some(requested_sources),
                    },
                )
                .unwrap_err();
                assert!(matches!(err, DpdError::Unwind { .. }), "{err:?}");
                let attempted_target =
                    Some(Ipv6Addr::from(target_ip).to_string());
                assert_eq!(
                    nat_target_addr(&switch, external_ip),
                    attempted_target,
                );
                assert_eq!(
                    source_filter_prefixes(&switch, external_ip),
                    installed_sources,
                );

                let err = get_group(&switch, external_ip).unwrap_err();
                assert!(
                    matches!(err, DpdError::McastRepairPending(_)),
                    "{err:?}"
                );
                assert_eq!(
                    nat_target_addr(&switch, external_ip),
                    attempted_target,
                );

                switch.asic_hdl.clear_table_faults(
                    TableType::McastEgressDecapPorts,
                    TableOp::EntryUpdate,
                );
                switch
                    .asic_hdl
                    .clear_table_faults(source_table, TableOp::EntryDel);
                switch.asic_hdl.inject_table_faults(
                    nat_table,
                    TableOp::EntryUpdate,
                    CallRange::nth(1),
                );
                let err = get_group(&switch, external_ip).unwrap_err();
                assert!(
                    matches!(err, DpdError::McastRepairPending(_)),
                    "{err:?}"
                );
                assert_eq!(
                    nat_target_addr(&switch, external_ip),
                    attempted_target,
                );
                let retained_sources = if fail_old_bitmap {
                    original_sources.clone()
                } else {
                    BTreeSet::new()
                };
                assert_eq!(
                    source_filter_prefixes(&switch, external_ip),
                    retained_sources,
                );

                get_group(&switch, external_ip).unwrap();
                assert_eq!(
                    nat_target_addr(&switch, external_ip),
                    original_target,
                );
                assert_eq!(
                    source_filter_prefixes(&switch, external_ip),
                    original_sources,
                );
                assert!(
                    switch.mcast.lock().unwrap().pending_repairs.is_empty()
                );
            }
        }
    }

    #[test]
    fn test_underlay_operations_repair_nat_first() {
        for external_ip in ["224.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = external_ip.parse().unwrap();
            let (_, _, nat_table) = external_tables(external_ip);
            let fixture = failed_retarget(
                external_ip,
                CallRange::nth(2),
                Some(CallRange::starting_at(2)),
            );
            let switch = &fixture.switch;
            let (_, unrelated_key) =
                install_underlay_group_at(switch, "ff04::125".parse().unwrap());

            let target_group_id = {
                let mut mcast = switch.mcast.lock().unwrap();
                mcast.mark_pending([unrelated_key]);
                mcast.groups[&fixture.target_key].external_group_id()
            };
            assert_eq!(
                nat_target_addr(switch, external_ip),
                Some(Ipv6Addr::from(fixture.target_ip).to_string()),
            );
            let attempted_bitmap = bitmap_entry(switch, target_group_id);
            assert_eq!(
                attempted_bitmap.as_ref().map(|(_, vlan)| *vlan),
                Some(Some(10)),
            );

            get_group(switch, unrelated_key.ip()).unwrap();

            let (target_tag, members) =
                underlay_tag_and_members(switch, fixture.target_key);
            let target_ports =
                switch.asic_hdl.mc_port_list(target_group_id).unwrap();
            let err = get_group(switch, fixture.target_key.ip()).unwrap_err();
            assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
            for members in [members, Vec::new()] {
                let err = modify_group_underlay(
                    switch,
                    fixture.target_ip,
                    &target_tag,
                    MulticastGroupUpdateUnderlayEntry { members },
                )
                .unwrap_err();
                assert!(
                    matches!(err, DpdError::McastRepairPending(_)),
                    "{err:?}"
                );
                assert_eq!(
                    switch.asic_hdl.mc_port_list(target_group_id).unwrap(),
                    target_ports
                );
            }
            let err = del_group(switch, fixture.target_key.ip(), &target_tag)
                .unwrap_err();
            assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
            assert_eq!(
                nat_target_addr(switch, external_ip),
                Some(Ipv6Addr::from(fixture.target_ip).to_string()),
            );
            assert_eq!(bitmap_entry(switch, target_group_id), attempted_bitmap);

            switch.asic_hdl.clear_table_faults(nat_table, TableOp::EntryUpdate);
            get_group(switch, fixture.target_key.ip()).unwrap();
            assert_eq!(
                forwarding_table_snapshot(switch, nat_table),
                fixture.before_nat,
                "NAT still points at the new target"
            );
            assert_eq!(
                fixture.bitmap_vlan(fixture.underlay_key),
                Some(Some(10)),
                "old target lost its VLAN"
            );
            assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(None));
            fixture.assert_settled();
        }
    }

    struct PendingRetarget {
        switch: Switch,
        external_ip: IpAddr,
        tag: &'static str,
        nat_target: NatTarget,
        underlay_ip: UnderlayMulticastIpv6,
        underlay_key: GroupKey,
        target_ip: UnderlayMulticastIpv6,
        target_key: GroupKey,
        before_nat: serde_json::Value,
    }

    impl PendingRetarget {
        fn retarget(
            &self,
            internal_ip: UnderlayMulticastIpv6,
            vlan_id: u16,
        ) -> DpdResult<MulticastGroupExternalResponse> {
            modify_group_external(
                &self.switch,
                ExternalMulticastIp::new(self.external_ip).unwrap(),
                self.tag,
                MulticastGroupUpdateExternalEntry {
                    internal_forwarding: ExternalInternalForwarding {
                        nat_target: NatTarget {
                            internal_ip: internal_ip.into(),
                            ..self.nat_target
                        }
                        .try_into()
                        .unwrap(),
                    },
                    external_forwarding: ExternalForwarding {
                        vlan_id: Some(vlan_id),
                    },
                    sources: None,
                },
            )
        }

        fn bitmap_vlan(&self, key: GroupKey) -> Option<Option<u16>> {
            let mcast = self.switch.mcast.lock().unwrap();
            let group_id = mcast.groups[&key].external_group_id();
            drop(mcast);
            bitmap_entry(&self.switch, group_id).map(|(_, vlan)| vlan)
        }

        fn assert_settled(&self) {
            let mcast = self.switch.mcast.lock().unwrap();
            assert!(
                mcast.pending_repairs.is_empty(),
                "{:?}",
                mcast.pending_repairs
            );
        }
    }

    fn failed_retarget(
        external_ip: IpAddr,
        decap_faults: CallRange,
        nat_faults: Option<CallRange>,
    ) -> PendingRetarget {
        let (_, _, nat_table) = external_tables(external_ip);
        let (switch, _logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (target_ip, target_key) =
            install_underlay_group_at(&switch, "ff04::124".parse().unwrap());
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "pending-retarget-test";

        add_group_external(
            &switch,
            external_entry(
                external_ip,
                tag,
                nat_target,
                Some(10),
                serde_json::Value::Null,
            ),
        )
        .unwrap();
        let before_nat = forwarding_table_snapshot(&switch, nat_table);

        switch.asic_hdl.inject_table_faults(
            TableType::McastEgressDecapPorts,
            TableOp::EntryUpdate,
            decap_faults,
        );
        if let Some(range) = nat_faults {
            switch.asic_hdl.inject_table_faults(
                nat_table,
                TableOp::EntryUpdate,
                range,
            );
        }

        let fixture = PendingRetarget {
            switch,
            external_ip,
            tag,
            nat_target,
            underlay_ip,
            underlay_key,
            target_ip,
            target_key,
            before_nat,
        };
        let err = fixture.retarget(target_ip, 10).unwrap_err();
        assert!(
            matches!(err, DpdError::Unwind { .. }),
            "expected a failed unwind: {err:?}"
        );
        let group_key =
            GroupKey::external(ExternalMulticastIp::new(external_ip).unwrap());
        let mcast = fixture.switch.mcast.lock().unwrap();
        assert_eq!(
            mcast.pending_repairs[&group_key].nat_repair_target,
            Some(target_ip),
        );
        drop(mcast);
        fixture
    }

    #[test]
    fn test_retarget_restore_stops_at_old_bitmap() {
        for external_ip in ["224.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = external_ip.parse().unwrap();
            let fixture =
                failed_retarget(external_ip, CallRange::starting_at(2), None);

            assert_eq!(
                nat_target_addr(&fixture.switch, external_ip),
                Some(Ipv6Addr::from(fixture.target_ip).to_string()),
                "NAT was reverted before the old bitmap was restored"
            );
            assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(Some(10)));

            fixture.switch.asic_hdl.clear_table_faults(
                TableType::McastEgressDecapPorts,
                TableOp::EntryUpdate,
            );
            get_group(&fixture.switch, fixture.target_key.ip()).unwrap();

            assert_eq!(
                nat_target_addr(&fixture.switch, external_ip),
                Some(Ipv6Addr::from(fixture.underlay_ip).to_string()),
            );
            assert_eq!(
                fixture.bitmap_vlan(fixture.underlay_key),
                Some(Some(10))
            );
            assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(None));
            fixture.assert_settled();
        }
    }

    #[test]
    fn test_external_operations_repair_pending_retarget() {
        for (external_ip, other_ip) in
            [("224.1.2.3", "224.1.2.4"), ("ff0e::1", "ff0e::2")]
        {
            let external_ip: IpAddr = external_ip.parse().unwrap();
            let other_ip: IpAddr = other_ip.parse().unwrap();
            let pending = || {
                failed_retarget(
                    external_ip,
                    CallRange::nth(2),
                    Some(CallRange::nth(2)),
                )
            };

            let fixture = failed_retarget(
                external_ip,
                CallRange::nth(2),
                Some(CallRange::starting_at(2)),
            );
            del_group(&fixture.switch, external_ip, fixture.tag).unwrap();
            assert_eq!(nat_target_addr(&fixture.switch, external_ip), None);
            assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(None));
            fixture.assert_settled();

            let fixture = pending();
            fixture.retarget(fixture.underlay_ip, 20).unwrap();
            assert_eq!(
                nat_target_addr(&fixture.switch, external_ip),
                Some(Ipv6Addr::from(fixture.underlay_ip).to_string()),
            );
            assert_eq!(
                fixture.bitmap_vlan(fixture.underlay_key),
                Some(Some(20))
            );
            assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(None));
            fixture.assert_settled();

            let fixture = pending();
            add_group_external(
                &fixture.switch,
                external_entry(
                    other_ip,
                    fixture.tag,
                    external_nat_target(other_ip, fixture.target_ip),
                    Some(30),
                    serde_json::Value::Null,
                ),
            )
            .unwrap();
            assert_eq!(
                nat_target_addr(&fixture.switch, external_ip),
                Some(Ipv6Addr::from(fixture.underlay_ip).to_string()),
            );
            assert_eq!(
                nat_target_addr(&fixture.switch, other_ip),
                Some(Ipv6Addr::from(fixture.target_ip).to_string()),
            );
            assert_eq!(
                fixture.bitmap_vlan(fixture.underlay_key),
                Some(Some(10))
            );
            assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(Some(30)));
            fixture.assert_settled();
        }
    }

    #[test]
    fn test_failed_retarget_delete_retry_keeps_nat_detached() {
        let external_ip = "239.1.2.3".parse().unwrap();
        let fixture = failed_retarget(
            external_ip,
            CallRange::nth(2),
            Some(CallRange::starting_at(2)),
        );
        let switch = &fixture.switch;
        let (route_table, _, _) = external_tables(external_ip);
        switch.asic_hdl.inject_table_faults(
            route_table,
            TableOp::EntryDel,
            CallRange::nth(1),
        );

        del_group(switch, external_ip, fixture.tag).unwrap_err();
        assert_eq!(nat_target_addr(switch, external_ip), None);
        assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(Some(10)));

        del_group(switch, external_ip, fixture.tag).unwrap();
        assert_eq!(nat_target_addr(switch, external_ip), None);
        get_group(switch, fixture.target_key.ip()).unwrap();
        assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(None));
        fixture.assert_settled();
    }

    #[test]
    fn test_failed_retarget_releases_repaired_external_group() {
        let external_ip = "239.1.2.3".parse().unwrap();
        let fixture = failed_retarget(
            external_ip,
            CallRange::nth(2),
            Some(CallRange::nth(2)),
        );
        let switch = &fixture.switch;
        switch.asic_hdl.inject_table_faults(
            TableType::McastEgressDecapPorts,
            TableOp::EntryUpdate,
            CallRange::starting_at(3),
        );

        get_group(switch, external_ip).unwrap();
        let (_, _, nat_table) = external_tables(external_ip);
        assert_eq!(
            forwarding_table_snapshot(switch, nat_table),
            fixture.before_nat,
        );
        assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(Some(10)));
        let err = get_group(switch, fixture.target_key.ip()).unwrap_err();
        assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");

        switch.asic_hdl.clear_table_faults(
            TableType::McastEgressDecapPorts,
            TableOp::EntryUpdate,
        );
        get_group(switch, fixture.target_key.ip()).unwrap();
        assert_eq!(fixture.bitmap_vlan(fixture.target_key), Some(None));
        fixture.assert_settled();
    }

    /// Delete the underlay bitmap entry behind an external group on
    /// `external_ip`, then check that updating the group succeeds and re-adds
    /// the entry.
    ///
    /// When `target_changed` is true, the NAT target moves to another underlay
    /// group and the old bitmap VLAN is cleared. Otherwise, the VLAN changes
    /// on the same underlay group.
    fn external_update_restores_missing_bitmap(
        external_ip: IpAddr,
        target_changed: bool,
    ) {
        let (switch, logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (target_ip, target_key) = if target_changed {
            install_underlay_group_at(&switch, "ff04::124".parse().unwrap())
        } else {
            (underlay_ip, underlay_key)
        };
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "external-restore-test";

        let entry =
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(
                serde_json::json!({
                    "group_ip": external_ip,
                    "tag": tag,
                    "internal_forwarding": { "nat_target": nat_target },
                    "external_forwarding": { "vlan_id": 10 },
                    "sources": null,
                }),
            )
            .unwrap();
        let og = add_group_external(&switch, entry).unwrap();

        table::mcast::mcast_egress::clear_bitmap_entry(
            &switch,
            og.external_group_id,
        )
        .unwrap();
        let before_bitmap =
            table_usage(&switch, TableType::McastEgressDecapPorts);

        modify_group_external(
            &switch,
            ExternalMulticastIp::new(external_ip).unwrap(),
            tag,
            MulticastGroupUpdateExternalEntry {
                internal_forwarding: ExternalInternalForwarding {
                    nat_target: NatTarget {
                        internal_ip: target_ip.into(),
                        ..nat_target
                    }
                    .try_into()
                    .unwrap(),
                },
                external_forwarding: ExternalForwarding {
                    vlan_id: Some(if target_changed { 10 } else { 20 }),
                },
                sources: None,
            },
        )
        .unwrap();

        let after_bitmap =
            table_usage(&switch, TableType::McastEgressDecapPorts);
        assert_eq!(after_bitmap.0, before_bitmap.0 + 1, "bitmap not re-added");
        assert_eq!(after_bitmap.1, before_bitmap.1 + 1);
        assert_eq!(
            table_usage(&switch, TableType::McastIpv6).0,
            if target_changed { 2 } else { 1 }
        );
        let bitmap_vlan = |key: GroupKey| {
            let external_id =
                switch.mcast.lock().unwrap().groups[&key].external_group_id();
            bitmap_entry(&switch, external_id).map(|(_, vlan_id)| vlan_id)
        };
        if target_changed {
            assert_eq!(bitmap_vlan(underlay_key), Some(None));
            assert_eq!(bitmap_vlan(target_key), Some(Some(10)));
        } else {
            assert_eq!(bitmap_vlan(underlay_key), Some(Some(20)));
        }
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_external_vlan_update_restores_missing_bitmap() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            external_update_restores_missing_bitmap(
                group_ip.parse().unwrap(),
                false,
            );
        }
    }

    #[test]
    fn test_external_retarget_restores_missing_bitmap() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            external_update_restores_missing_bitmap(
                group_ip.parse().unwrap(),
                true,
            );
        }
    }

    #[test]
    fn test_untagged_retarget_restores_only_new_bitmap() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (switch, _logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let (target_ip, target_key) = install_underlay_group_at(
                &switch,
                "ff04::124".parse().unwrap(),
            );
            let tag = "external-untagged-retarget-test";
            let original = add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    external_nat_target(external_ip, underlay_ip),
                    None,
                    serde_json::Value::Null,
                ),
            )
            .unwrap();

            let old_id = original.external_group_id;
            let target_id = switch.mcast.lock().unwrap().groups[&target_key]
                .external_group_id();
            let target_bitmap = bitmap_entry(&switch, target_id).unwrap();
            assert!(bitmap_entry(&switch, old_id).is_some(), "{group_ip}");
            for id in [old_id, target_id] {
                table::mcast::mcast_egress::clear_bitmap_entry(&switch, id)
                    .unwrap();
            }

            modify_group_external(
                &switch,
                ExternalMulticastIp::new(external_ip).unwrap(),
                tag,
                MulticastGroupUpdateExternalEntry {
                    internal_forwarding: ExternalInternalForwarding {
                        nat_target: external_nat_target(external_ip, target_ip)
                            .try_into()
                            .unwrap(),
                    },
                    external_forwarding: ExternalForwarding { vlan_id: None },
                    sources: None,
                },
            )
            .unwrap();

            assert_eq!(
                nat_target_addr(&switch, external_ip),
                Some(Ipv6Addr::from(target_ip).to_string()),
                "{group_ip}",
            );
            assert_eq!(
                bitmap_entry(&switch, target_id),
                Some(target_bitmap),
                "{group_ip}",
            );
            assert!(bitmap_entry(&switch, old_id).is_none(), "{group_ip}");
        }
    }

    #[test]
    fn test_external_update_failure_keeps_restored_bitmap() {
        for group_ip in ["224.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (_, _, nat_table) = external_tables(external_ip);
            let mut config = Config::default();
            config.asic_config.table_entry_update.values.insert(nat_table, 1.0);

            let (switch, logs) = chaos_switch(config);
            let (underlay_ip, _) = install_underlay_group(&switch);
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let tag = "external-restore-rollback-test";

            let entry = serde_json::from_value::<
                MulticastGroupCreateExternalEntry,
            >(serde_json::json!({
                "group_ip": external_ip,
                "tag": tag,
                "internal_forwarding": { "nat_target": nat_target },
                "external_forwarding": { "vlan_id": 10 },
                "sources": null,
            }))
            .unwrap();
            let og = add_group_external(&switch, entry).unwrap();
            table::mcast::mcast_egress::clear_bitmap_entry(
                &switch,
                og.external_group_id,
            )
            .unwrap();

            let err = modify_group_external(
                &switch,
                ExternalMulticastIp::new(external_ip).unwrap(),
                tag,
                MulticastGroupUpdateExternalEntry {
                    internal_forwarding: ExternalInternalForwarding {
                        nat_target: nat_target.try_into().unwrap(),
                    },
                    external_forwarding: ExternalForwarding {
                        vlan_id: Some(20),
                    },
                    sources: None,
                },
            )
            .unwrap_err();
            assert!(matches!(err, DpdError::Switch(_)), "{err:?}");

            let dump =
                table::mcast::mcast_egress::bitmap_table_dump(&switch, false)
                    .unwrap();
            assert_eq!(dump.entries.len(), 1, "re-added bitmap was removed");
            assert_eq!(
                dump.entries[0].action_args.get("vlan_id").map(String::as_str),
                Some("10")
            );
            assert!(logs.entries.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn test_external_create_tables_replace_existing_entries() {
        for external_ip in ["239.1.2.3", "ff0e::1"] {
            for full in [false, true] {
                let (switch, logs) = chaos_switch(Config::default());
                let external_ip: IpAddr = external_ip.parse().unwrap();
                let (route_table, _, nat_table) = external_tables(external_ip);
                let wildcard_table = any_source_table(external_ip);
                let old_target = external_nat_target(
                    external_ip,
                    "ff04::123".parse().unwrap(),
                );
                let entry = external_entry(
                    external_ip,
                    "external-create-set-test",
                    old_target,
                    Some(10),
                    serde_json::Value::Null,
                );
                let sources = SourceFilter::from(&entry);
                configure_external_tables(
                    &switch,
                    entry.group_ip().into(),
                    entry.internal_forwarding().nat_target.into(),
                    entry.external_forwarding().vlan_id,
                    &sources,
                )
                .unwrap();

                if full {
                    for table in [route_table, wildcard_table, nat_table] {
                        let mut table = switch.table_get(table).unwrap();
                        table.usage.size = table.usage.occupancy;
                    }
                }

                let new_target = external_nat_target(
                    external_ip,
                    "ff04::456".parse().unwrap(),
                );

                for vlan_id in [Some(20), None] {
                    let entry = external_entry(
                        external_ip,
                        "external-create-set-test",
                        new_target,
                        vlan_id,
                        serde_json::Value::Null,
                    );
                    configure_external_tables(
                        &switch,
                        entry.group_ip().into(),
                        entry.internal_forwarding().nat_target.into(),
                        entry.external_forwarding().vlan_id,
                        &sources,
                    )
                    .unwrap();

                    let expected_route = match vlan_id {
                        Some(vlan_id) => (
                            "forward_vlan".to_string(),
                            Some(vlan_id.to_string()),
                        ),
                        None => ("forward".to_string(), None),
                    };
                    assert_eq!(
                        route_action(&switch, external_ip),
                        Some(expected_route)
                    );
                    let nat = forwarding_table_snapshot(&switch, nat_table);
                    assert_eq!(
                        nat["entries"][0]["action_args"],
                        serde_json::json!({
                            "target": new_target.internal_ip.to_string(),
                            "inner_mac": new_target.inner_mac.to_string(),
                            "vni": new_target.vni.as_u32().to_string(),
                        })
                    );
                    for table in [route_table, wildcard_table, nat_table] {
                        assert_eq!(table_usage(&switch, table).0, 1, "{table}");
                    }
                }
                assert!(logs.entries.lock().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn test_external_create_clears_orphaned_entries() {
        for (group_ip, stale_source, source) in [
            ("224.1.2.3", "192.0.2.9", "192.0.2.1"),
            ("ff0e::1", "2001:db8::9", "2001:db8::1"),
        ] {
            let (switch, logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (route_table, source_table, nat_table) =
                external_tables(external_ip);
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let stale_source: IpAddr = stale_source.parse().unwrap();

            match (external_ip, stale_source) {
                (IpAddr::V4(group), IpAddr::V4(src)) => {
                    table::mcast::mcast_nat::set_ipv4_entry(
                        &switch, group, nat_target,
                    )
                    .unwrap();
                    mcast_src_filter::set_ipv4_entry(
                        &switch,
                        mcast_src_filter::Source::Exact(src),
                        group,
                    )
                    .unwrap();
                    table::mcast::mcast_route::set_ipv4_entry(
                        &switch,
                        group,
                        Some(10),
                    )
                    .unwrap();
                }
                (IpAddr::V6(group), IpAddr::V6(src)) => {
                    table::mcast::mcast_nat::set_ipv6_entry(
                        &switch, group, nat_target,
                    )
                    .unwrap();
                    mcast_src_filter::set_ipv6_entry(
                        &switch,
                        mcast_src_filter::Source::Exact(src),
                        group,
                    )
                    .unwrap();
                    table::mcast::mcast_route::set_ipv6_entry(
                        &switch,
                        group,
                        Some(10),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            let before: Vec<_> = [route_table, source_table, nat_table]
                .into_iter()
                .map(|table| table_usage(&switch, table))
                .collect();

            let entry = serde_json::from_value::<
                MulticastGroupCreateExternalEntry,
            >(serde_json::json!({
                "group_ip": external_ip,
                "tag": "external-orphan-test",
                "internal_forwarding": { "nat_target": nat_target },
                "external_forwarding": { "vlan_id": 20 },
                "sources": [{ "type": "exact", "value": source }],
            }))
            .unwrap();
            add_group_external(&switch, entry).unwrap();

            for (table, before) in
                [route_table, source_table, nat_table].into_iter().zip(before)
            {
                assert_eq!(
                    table_usage(&switch, table),
                    (before.0, before.1 + 1, before.2 + 1, before.3),
                    "{table}"
                );
            }
            let nat_dump = match external_ip {
                IpAddr::V4(_) => {
                    table::mcast::mcast_nat::ipv4_table_dump(&switch, false)
                }
                IpAddr::V6(_) => {
                    table::mcast::mcast_nat::ipv6_table_dump(&switch, false)
                }
            }
            .unwrap();
            assert_eq!(nat_dump.entries.len(), 1);
            assert_eq!(
                route_action(&switch, external_ip),
                Some(("forward_vlan".to_string(), Some("20".to_string())))
            );
            assert!(logs.entries.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn test_underlay_update_restores_missing_entries() {
        for membership_changed in [false, true] {
            for (repl_missing, bitmap_missing) in
                [(true, false), (false, true), (true, true)]
            {
                let context = format!(
                    "membership_changed={membership_changed}, \
                     repl_missing={repl_missing}, \
                     bitmap_missing={bitmap_missing}"
                );
                let (switch, logs) = chaos_switch(Config::default());
                let free_ids = {
                    let groups = switch.mcast.lock().unwrap();
                    groups.free_group_ids.lock().unwrap().len()
                };
                let (underlay_ip, underlay_key) =
                    install_underlay_group(&switch);
                let (tag, members) =
                    underlay_tag_and_members(&switch, underlay_key);
                let external_id = switch.mcast.lock().unwrap().groups
                    [&underlay_key]
                    .external_group_id();

                if repl_missing {
                    table::mcast::mcast_replication::clear_ipv6_entry(
                        &switch,
                        underlay_ip.into(),
                    )
                    .unwrap();
                }
                if bitmap_missing {
                    table::mcast::mcast_egress::clear_bitmap_entry(
                        &switch,
                        external_id,
                    )
                    .unwrap();
                }
                assert_eq!(
                    table_usage(&switch, TableType::McastIpv6).0,
                    u32::from(!repl_missing),
                    "{context}"
                );
                assert_eq!(
                    table_usage(&switch, TableType::McastEgressDecapPorts).0,
                    u32::from(!bitmap_missing),
                    "{context}"
                );

                let requested_members = if membership_changed {
                    let kept: Vec<_> = members
                        .iter()
                        .filter(|member| {
                            member.direction == Direction::Underlay
                        })
                        .cloned()
                        .collect();
                    kept
                } else {
                    members
                };
                let response = modify_group_underlay(
                    &switch,
                    underlay_ip,
                    &tag,
                    MulticastGroupUpdateUnderlayEntry {
                        members: requested_members.clone(),
                    },
                )
                .unwrap();
                assert_eq!(response.members, requested_members, "{context}");
                assert_eq!(
                    bitmap_entry(&switch, external_id),
                    Some((
                        create_port_bitmap(
                            &requested_members,
                            Direction::External,
                        ),
                        None,
                    )),
                    "{context}"
                );

                let groups = switch.mcast.lock().unwrap();
                assert!(groups.groups.contains_key(&underlay_key));
                assert_eq!(
                    groups.free_group_ids.lock().unwrap().len(),
                    free_ids - 2,
                    "{context}"
                );
                for table in [
                    TableType::McastIpv6,
                    TableType::RouteIpv6Mcast,
                    TableType::McastEgressDecapPorts,
                ] {
                    assert_eq!(
                        table_usage(&switch, table).0,
                        1,
                        "{context}: {table}"
                    );
                }
                assert!(logs.entries.lock().unwrap().is_empty());
            }
        }
    }

    fn external_update_after_underlay_abandoned(target_changed: bool) {
        let (switch, _logs) = chaos_switch(Config::default());
        let free_ids = {
            let groups = switch.mcast.lock().unwrap();
            groups.free_group_ids.lock().unwrap().len()
        };
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);

        let external_ip: IpAddr = "ff0e::1".parse().unwrap();
        let group_ip = ExternalMulticastIp::new(external_ip).unwrap();
        let external_key = GroupKey::external(group_ip);
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "external-abandon-test";
        let entry =
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(
                serde_json::json!({
                    "group_ip": external_ip,
                    "tag": tag,
                    "internal_forwarding": { "nat_target": nat_target },
                    "external_forwarding": { "vlan_id": null },
                    "sources": null,
                }),
            )
            .unwrap();
        add_group_external(&switch, entry).unwrap();

        let underlay =
            switch.mcast.lock().unwrap().groups.remove(&underlay_key).unwrap();
        let ipv6 = Ipv6Addr::from(underlay_ip);
        table::mcast::mcast_egress::clear_bitmap_entry(
            &switch,
            underlay.external_group_id(),
        )
        .unwrap();
        table::mcast::mcast_replication::clear_ipv6_entry(&switch, ipv6)
            .unwrap();
        table::mcast::mcast_route::clear_ipv6_entry(&switch, ipv6).unwrap();
        drop(underlay);

        let update = |internal_ip: UnderlayMulticastIpv6| {
            MulticastGroupUpdateExternalEntry {
                internal_forwarding: ExternalInternalForwarding {
                    nat_target: NatTarget {
                        internal_ip: internal_ip.into(),
                        ..nat_target
                    }
                    .try_into()
                    .unwrap(),
                },
                external_forwarding: ExternalForwarding { vlan_id: None },
                sources: None,
            }
        };

        let err =
            modify_group_external(&switch, group_ip, tag, update(underlay_ip))
                .unwrap_err();
        assert!(matches!(err, DpdError::MissingNatTarget(_)), "{err:?}");

        let (target_ip, target_key) = if target_changed {
            install_underlay_group_at(&switch, "ff04::124".parse().unwrap())
        } else {
            install_underlay_group_at(&switch, underlay_ip)
        };

        let response =
            modify_group_external(&switch, group_ip, tag, update(target_ip))
                .unwrap();
        let groups = switch.mcast.lock().unwrap();
        let target = &groups.groups[&target_key];
        assert_eq!(response.external_group_id, target.external_group_id());
        assert_eq!(
            groups.groups[&external_key].underlay_group_id(),
            target.underlay_group_id()
        );
        assert_eq!(groups.nat_target_refs.len(), 1);
        assert_eq!(groups.nat_target_refs.get(&target_ip), Some(&external_key));
        assert_eq!(groups.free_group_ids.lock().unwrap().len(), free_ids - 2);
    }

    /// Scenarios for which emptying an underlay group's membership fails in
    /// [`underlay_rollback_restores_propagated_vlan`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum VlanRestoreCase {
        /// Deleting the replication entry fails.
        ReplicationDelFails,
        /// The bitmap entry is missing before the update.
        BitmapMissing,
        /// The bitmap table has no room to re-add the entry.
        BitmapTableFull,
        /// Deleting the bitmap entry fails.
        BitmapDelFails,
    }

    /// Check the bitmap VLAN after a failed attempt to remove all underlay
    /// members. VLAN 10 comes from the referencing external group.
    ///
    /// `port_add_fails` prevents rollback from restoring removed members.
    fn underlay_rollback_restores_propagated_vlan(
        case: VlanRestoreCase,
        port_add_fails: bool,
    ) {
        let context = format!("{case:?}, port_add_fails: {port_add_fails}");
        let mut config = Config::default();
        if case != VlanRestoreCase::BitmapDelFails {
            config
                .asic_config
                .table_entry_del
                .values
                .insert(TableType::McastIpv6, 1.0);
        }
        let (switch, _logs) = chaos_switch(config);
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);

        let external_ip: IpAddr = "ff0e::1".parse().unwrap();
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let entry =
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(
                serde_json::json!({
                    "group_ip": external_ip,
                    "tag": "external-vlan-rollback-test",
                    "internal_forwarding": { "nat_target": nat_target },
                    "external_forwarding": { "vlan_id": 10 },
                    "sources": null,
                }),
            )
            .unwrap();
        add_group_external(&switch, entry).unwrap();

        let external_group_id = switch.mcast.lock().unwrap().groups
            [&underlay_key]
            .external_group_id();
        let (underlay_tag, members) =
            underlay_tag_and_members(&switch, underlay_key);
        let original_bitmap =
            (create_port_bitmap(&members, Direction::External), Some(10));
        assert_eq!(
            bitmap_entry(&switch, external_group_id),
            Some(original_bitmap.clone())
        );

        match case {
            VlanRestoreCase::ReplicationDelFails => {}
            VlanRestoreCase::BitmapMissing => {
                table::mcast::mcast_egress::clear_bitmap_entry(
                    &switch,
                    external_group_id,
                )
                .unwrap();
                assert!(bitmap_entry(&switch, external_group_id).is_none());
            }
            VlanRestoreCase::BitmapTableFull => {
                let mut bitmap =
                    switch.table_get(TableType::McastEgressDecapPorts).unwrap();
                bitmap.usage.size = bitmap.usage.occupancy;
            }
            VlanRestoreCase::BitmapDelFails => {
                switch.asic_hdl.inject_table_faults(
                    TableType::McastEgressDecapPorts,
                    TableOp::EntryDel,
                    CallRange::nth(1),
                );
            }
        }
        if port_add_fails {
            switch
                .asic_hdl
                .inject_mc_faults(McOp::McPortAdd, CallRange::starting_at(1));
        }

        let (occupancy, inserts, deletes, updates) =
            table_usage(&switch, TableType::McastEgressDecapPorts);

        let err = modify_group_underlay(
            &switch,
            underlay_ip,
            &underlay_tag,
            MulticastGroupUpdateUnderlayEntry { members: Vec::new() },
        )
        .unwrap_err();

        let init = match &err {
            DpdError::Unwind { initial: init, unwind } => {
                assert!(
                    port_add_fails
                        && unwind.len() == 1
                        && matches!(
                            &unwind.head,
                            DpdError::Switch(aal::AsicError::Synthetic(op))
                                if op == "mc_port_add"
                        ),
                    "{context}: {err:?}"
                );
                init.as_ref()
            }
            err => {
                assert!(!port_add_fails, "{context}: {err:?}");
                err
            }
        };
        assert!(
            matches!(
                init,
                DpdError::Switch(aal::AsicError::Synthetic(op))
                    if op == "table_entry_del"
            ),
            "{context}: {err:?}"
        );

        let resynced_empty =
            case == VlanRestoreCase::BitmapDelFails && port_add_fails;
        let expected_usage = match case {
            VlanRestoreCase::BitmapMissing => {
                (occupancy + 1, inserts + 1, deletes, updates)
            }
            _ if resynced_empty => {
                (occupancy - 1, inserts, deletes + 1, updates + 1)
            }
            _ => (occupancy, inserts, deletes, updates + 1),
        };
        assert_eq!(
            table_usage(&switch, TableType::McastEgressDecapPorts),
            expected_usage,
            "{context}"
        );

        let (expected_bitmap, expected_members, expected_repl) =
            if resynced_empty {
                (None, Vec::new(), 0)
            } else {
                (Some(original_bitmap), members, 1)
            };
        assert_eq!(
            bitmap_entry(&switch, external_group_id),
            expected_bitmap,
            "{context}"
        );
        assert_eq!(
            table_usage(&switch, TableType::McastIpv6).0,
            expected_repl,
            "{context}"
        );
        assert_eq!(
            underlay_tag_and_members(&switch, underlay_key).1,
            expected_members,
            "{context}"
        );
        let read = get_group_underlay(&switch, underlay_ip);
        if port_add_fails && !resynced_empty {
            assert!(
                matches!(read, Err(DpdError::McastRepairPending(_))),
                "{context}"
            );
        } else {
            assert_eq!(read.unwrap().members, expected_members, "{context}");
        }
    }

    #[test]
    fn test_underlay_rollback_restores_propagated_vlan() {
        for case in [
            VlanRestoreCase::ReplicationDelFails,
            VlanRestoreCase::BitmapMissing,
            VlanRestoreCase::BitmapTableFull,
            VlanRestoreCase::BitmapDelFails,
        ] {
            for port_add_fails in [false, true] {
                underlay_rollback_restores_propagated_vlan(
                    case,
                    port_add_fails,
                );
            }
        }
    }

    #[test]
    fn test_underlay_create_tables_replace_existing_entries() {
        for full in [false, true] {
            let (switch, logs) = chaos_switch(Config::default());
            let (underlay_ip, underlay_key) = install_underlay_group(&switch);
            let group =
                switch.mcast.lock().unwrap().groups[&underlay_key].clone();
            let external_id = group.external_group_id();
            let underlay_id = group.underlay_group_id();
            let members = vec![rear_member(2, Direction::External)];
            let info = MulticastReplicationInfo {
                rid: external_id,
                level1_excl_id: 7,
                level2_excl_id: 9,
            };
            let tables = [
                TableType::McastEgressDecapPorts,
                TableType::McastIpv6,
                TableType::RouteIpv6Mcast,
            ];
            if full {
                for table in tables {
                    let mut table = switch.table_get(table).unwrap();
                    table.usage.size = table.usage.occupancy;
                }
            }

            for vlan_id in [Some(20), None] {
                configure_underlay_tables(
                    &switch,
                    underlay_ip,
                    external_id,
                    underlay_id,
                    Some(&info),
                    &members,
                    vlan_id,
                )
                .unwrap();

                assert_eq!(
                    bitmap_entry(&switch, external_id),
                    Some((
                        create_port_bitmap(&members, Direction::External),
                        vlan_id,
                    ))
                );
                let repl =
                    forwarding_table_snapshot(&switch, TableType::McastIpv6);
                assert_eq!(
                    repl["entries"][0]["action_args"],
                    serde_json::json!({
                        "mcast_grp_a": external_id.to_string(),
                        "mcast_grp_b": underlay_id.to_string(),
                        "rid": info.rid.to_string(),
                        "level1_excl_id": info.level1_excl_id.to_string(),
                        "level2_excl_id": info.level2_excl_id.to_string(),
                    })
                );
                assert_eq!(
                    route_action(&switch, underlay_ip.into()),
                    Some(("forward".to_string(), None))
                );
                for table in tables {
                    assert_eq!(table_usage(&switch, table).0, 1, "{table}");
                }
            }
            assert!(logs.entries.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn test_underlay_first_members_overwrite_stale_bitmap() {
        let (switch, logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_empty_underlay_group(&switch);
        let group = switch.mcast.lock().unwrap().groups[&underlay_key].clone();

        table::mcast::mcast_egress::set_bitmap_entry(
            &switch,
            group.external_group_id(),
            &table::mcast::mcast_egress::PortBitmap::new(),
            Some(10),
        )
        .unwrap();

        {
            let mut bitmap =
                switch.table_get(TableType::McastEgressDecapPorts).unwrap();
            bitmap.usage.size = bitmap.usage.occupancy;
        }

        let [external_member, underlay_member, _] = membership_members();
        let members = vec![external_member, underlay_member];
        let response = modify_group_underlay(
            &switch,
            underlay_ip,
            &group.tag,
            MulticastGroupUpdateUnderlayEntry { members: members.clone() },
        )
        .unwrap();
        assert_eq!(response.members, members);

        assert_eq!(stored_membership(&switch), members);
        assert_eq!(
            asic_membership(&switch),
            expected_membership(&switch, &members)
        );
        assert_eq!(
            bitmap_entry(&switch, group.external_group_id()),
            Some((create_port_bitmap(&members, Direction::External), None))
        );
        assert_eq!(table_usage(&switch, TableType::McastEgressDecapPorts).0, 1);
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 1);
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_del_empty_underlay_clears_stale_entries() {
        let (switch, logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_empty_underlay_group(&switch);
        let group = switch.mcast.lock().unwrap().groups[&underlay_key].clone();
        let repl = MulticastReplicationInfo::new(group.external_group_id());

        table::mcast::mcast_egress::set_bitmap_entry(
            &switch,
            group.external_group_id(),
            &table::mcast::mcast_egress::PortBitmap::new(),
            None,
        )
        .unwrap();
        table::mcast::mcast_replication::set_ipv6_entry(
            &switch,
            underlay_ip.into(),
            group.underlay_group_id(),
            group.external_group_id(),
            repl.rid,
            repl.level1_excl_id,
            repl.level2_excl_id,
        )
        .unwrap();

        del_group(&switch, underlay_key.ip(), &group.tag).unwrap();

        for table in [
            TableType::McastIpv6,
            TableType::McastEgressDecapPorts,
            TableType::RouteIpv6Mcast,
        ] {
            assert_eq!(table_usage(&switch, table), (0, 1, 1, 0), "{table}");
        }
        assert!(switch.mcast.lock().unwrap().groups.is_empty());
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_underlay_create_clears_stale_entries() {
        let (switch, _logs) = chaos_switch(Config::default());
        let free_ids = {
            let groups = switch.mcast.lock().unwrap();
            groups.free_group_ids.lock().unwrap().len()
        };
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        drop(switch.mcast.lock().unwrap().groups.remove(&underlay_key));
        switch
            .asic_hdl
            .inject_mc_faults(McOp::McGroupCreate, CallRange::starting_at(1));

        let err = add_group_underlay(
            &switch,
            MulticastGroupCreateUnderlayEntry {
                group_ip: underlay_ip,
                tag: Some("underlay-stale-test".to_string()),
                members: Vec::new(),
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, DpdError::Switch(aal::AsicError::Synthetic(_))),
            "{err:?}"
        );

        for table in [TableType::McastIpv6, TableType::RouteIpv6Mcast] {
            assert_eq!(table_usage(&switch, table), (0, 1, 1, 0), "{table}");
        }
        let groups = switch.mcast.lock().unwrap();
        assert!(groups.groups.is_empty());
        assert_eq!(groups.free_group_ids.lock().unwrap().len(), free_ids);
    }

    #[test]
    fn test_underlay_create_replaces_recycled_asic_group() {
        let (switch, _logs) = chaos_switch(Config::default());
        let recycled_id = {
            let mut mcast = switch.mcast.lock().unwrap();
            mcast.generate_group_id().unwrap().id()
        };
        switch.asic_hdl.mc_group_create(recycled_id).unwrap();
        let member = rear_member(0, Direction::External);
        let asic_id = switch
            .port_link_to_asic_id(member.port_id, member.link_id)
            .unwrap();
        switch
            .asic_hdl
            .mc_port_add(recycled_id, asic_id, recycled_id, 0)
            .unwrap();

        create_membership_group(&switch, &[]);

        assert_eq!(
            membership_group_id(&switch, Direction::External),
            recycled_id
        );
        assert!(switch.asic_hdl.mc_port_list(recycled_id).unwrap().is_empty());
    }

    #[test]
    fn test_external_update_after_underlay_abandoned_recreate() {
        external_update_after_underlay_abandoned(false);
    }

    #[test]
    fn test_external_update_after_underlay_abandoned_retarget() {
        external_update_after_underlay_abandoned(true);
    }

    #[test]
    fn test_external_create_rejects_deleted_underlay() {
        let (switch, logs) = chaos_switch(Config::default());
        let free_ids = {
            let groups = switch.mcast.lock().unwrap();
            groups.free_group_ids.lock().unwrap().len()
        };
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (tag, _) = underlay_tag_and_members(&switch, underlay_key);
        del_group(&switch, underlay_key.ip(), &tag).unwrap();

        let tables = [
            TableType::McastIpv6,
            TableType::McastEgressDecapPorts,
            TableType::RouteIpv6Mcast,
            TableType::RouteIpv4Mcast,
            TableType::McastIpv4SrcFilter,
            TableType::McastIpv6SrcFilter,
            TableType::McastIpv4AnySource,
            TableType::McastIpv6AnySource,
            TableType::NatIngressIpv4Mcast,
            TableType::NatIngressIpv6Mcast,
        ];

        let before: BTreeMap<_, _> = tables
            .into_iter()
            .map(|table| (table, table_usage(&switch, table)))
            .collect();

        for external_ip in ["239.1.2.3", "ff0e::1"] {
            let external_ip: IpAddr = external_ip.parse().unwrap();
            let entry = external_entry(
                external_ip,
                "external-deleted-underlay-test",
                external_nat_target(external_ip, underlay_ip),
                Some(10),
                serde_json::Value::Null,
            );

            let err = add_group_external(&switch, entry).unwrap_err();
            assert!(matches!(err, DpdError::MissingNatTarget(_)), "{err:?}");
            let http_err = dropshot::HttpError::from(err);
            assert_eq!(http_err.status_code.as_u16(), 409);
            assert_eq!(
                http_err.error_code.as_deref(),
                Some(common::MISSING_NAT_TARGET_ERROR_CODE)
            );
        }

        for (table, usage) in before {
            assert_eq!(table_usage(&switch, table), usage, "{table}");
        }

        let groups = switch.mcast.lock().unwrap();
        assert!(groups.groups.is_empty());
        assert!(groups.nat_target_refs.is_empty());
        assert_eq!(groups.free_group_ids.lock().unwrap().len(), free_ids);
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_del_external_nat_failure_keeps_underlay_vlan() {
        let external_ip: IpAddr = "239.1.2.3".parse().unwrap();
        let (_, _, nat_table) = external_tables(external_ip);
        let wildcard_table = any_source_table(external_ip);
        let mut config = Config::default();
        config.asic_config.table_entry_del.values.insert(nat_table, 1.0);

        let (switch, logs) = chaos_switch(config);
        let (underlay_ip, _) = install_underlay_group(&switch);
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "external-del-nat-failure-test";

        let entry =
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(
                serde_json::json!({
                    "group_ip": external_ip,
                    "tag": tag,
                    "internal_forwarding": { "nat_target": nat_target },
                    "external_forwarding": { "vlan_id": 10 },
                    "sources": null,
                }),
            )
            .unwrap();
        add_group_external(&switch, entry).unwrap();

        let before_decap =
            table_usage(&switch, TableType::McastEgressDecapPorts);
        assert_eq!(before_decap, (1, 1, 0, 1));
        let before_filters = table_usage(&switch, wildcard_table);
        assert_eq!(before_filters.0, 1);

        let err = del_group(&switch, external_ip, tag).unwrap_err();
        assert!(matches!(err, DpdError::Switch(_)), "{err:?}");

        assert_eq!(
            table_usage(&switch, TableType::McastEgressDecapPorts),
            before_decap,
            "underlay VLAN was cleared"
        );
        assert_eq!(table_usage(&switch, nat_table), (1, 1, 0, 1));
        assert_eq!(
            table_usage(&switch, wildcard_table),
            before_filters,
            "source filters changed after the NAT delete failed"
        );

        let external_key =
            GroupKey::external(ExternalMulticastIp::new(external_ip).unwrap());
        let groups = switch.mcast.lock().unwrap();
        assert!(groups.groups.contains_key(&external_key));
        assert_eq!(
            groups.nat_target_refs.get(&underlay_ip),
            Some(&external_key)
        );
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_underlay_bitmap_failure_skips_repl_and_route() {
        let mut config = Config::default();
        config
            .asic_config
            .table_entry_add
            .values
            .insert(TableType::McastEgressDecapPorts, 1.0);

        let (switch, logs) = chaos_switch(config);
        let underlay_ip: UnderlayMulticastIpv6 = "ff04::123".parse().unwrap();
        let (external_pooled_id, underlay_pooled_id) = {
            let mut groups = switch.mcast.lock().unwrap();
            (
                groups.generate_group_id().unwrap(),
                groups.generate_group_id().unwrap(),
            )
        };
        let repl = MulticastReplicationInfo::new(external_pooled_id.id());
        let members = vec![MulticastGroupMember {
            port_id: RearPort::new(0).unwrap().into(),
            link_id: LinkId(0),
            direction: Direction::External,
        }];

        let before: Vec<_> = [
            TableType::McastEgressDecapPorts,
            TableType::McastIpv6,
            TableType::RouteIpv6Mcast,
        ]
        .into_iter()
        .map(|table| (table, table_usage(&switch, table)))
        .collect();

        let err = configure_underlay_tables(
            &switch,
            underlay_ip,
            external_pooled_id.id(),
            underlay_pooled_id.id(),
            Some(&repl),
            &members,
            Some(10),
        )
        .unwrap_err();
        assert!(matches!(err, DpdError::Switch(_)), "{err:?}");

        for (table, before) in before {
            assert_eq!(table_usage(&switch, table), before, "{table}");
        }
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_reset_tag_underlay_failure_after_externals() {
        let mut config = Config::default();
        config.asic_config.mc_config.mc_group_destroy =
            asic::chaos::Chaos::new(1.0);

        let (switch, logs) = chaos_switch(config);
        let tag = "reset-tag-failure-test";
        let underlay_ips: [UnderlayMulticastIpv6; 2] =
            ["ff04::123", "ff04::124"].map(|ip| ip.parse().unwrap());
        let external_ips: [IpAddr; 2] =
            ["239.1.2.3", "ff0e::1"].map(|ip| ip.parse().unwrap());
        let other_ip: UnderlayMulticastIpv6 = "ff04::125".parse().unwrap();

        for group_ip in underlay_ips.into_iter().chain([other_ip]) {
            let group_tag =
                if group_ip == other_ip { "reset-tag-other-test" } else { tag };
            add_group_underlay(
                &switch,
                MulticastGroupCreateUnderlayEntry {
                    group_ip,
                    tag: Some(group_tag.to_string()),
                    members: Vec::new(),
                },
            )
            .unwrap();
        }

        for (external_ip, underlay_ip) in
            external_ips.into_iter().zip(underlay_ips)
        {
            let nat_target = external_nat_target(external_ip, underlay_ip);
            let entry = serde_json::from_value::<
                MulticastGroupCreateExternalEntry,
            >(serde_json::json!({
                "group_ip": external_ip,
                "tag": tag,
                "internal_forwarding": { "nat_target": nat_target },
                "external_forwarding": { "vlan_id": null },
                "sources": null,
            }))
            .unwrap();
            add_group_external(&switch, entry).unwrap();
        }

        let err = reset_tag(&switch, tag).unwrap_err();
        assert!(matches!(err, DpdError::Switch(_)), "{err:?}");

        let groups = switch.mcast.lock().unwrap();
        for underlay_ip in underlay_ips {
            assert!(groups.groups.contains_key(&IpAddr::from(underlay_ip)));
        }
        assert!(groups.groups.contains_key(&IpAddr::from(other_ip)));
        assert_eq!(groups.groups.len(), 3);
        assert!(groups.nat_target_refs.is_empty());
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_del_underlay_bitmap_failure_restores_repl() {
        let mut config = Config::default();
        config
            .asic_config
            .table_entry_del
            .values
            .insert(TableType::McastEgressDecapPorts, 1.0);

        let (switch, logs) = chaos_switch(config);
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (tag, members) = underlay_tag_and_members(&switch, underlay_key);
        let before_repl = table_usage(&switch, TableType::McastIpv6);
        assert_eq!(before_repl.0, 1);

        let err = del_group(&switch, underlay_key.ip(), &tag).unwrap_err();
        assert!(matches!(err, DpdError::Switch(_)), "{err:?}");

        assert_eq!(
            table_usage(&switch, TableType::McastIpv6).0,
            before_repl.0,
            "replication entry was not restored"
        );
        assert!(
            switch.mcast.lock().unwrap().groups.contains_key(&underlay_key)
        );
        assert!(logs.entries.lock().unwrap().is_empty());

        let response = modify_group_underlay(
            &switch,
            underlay_ip,
            &tag,
            MulticastGroupUpdateUnderlayEntry { members: members.clone() },
        )
        .unwrap();
        assert_eq!(response.members, members);
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 1);
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_del_underlay_route_failure_rolls_back() {
        let mut config = Config::default();
        config
            .asic_config
            .table_entry_del
            .values
            .insert(TableType::RouteIpv6Mcast, 1.0);

        let (switch, logs) = chaos_switch(config);
        let (_, underlay_key) = install_underlay_group(&switch);
        let (tag, _) = underlay_tag_and_members(&switch, underlay_key);
        let external_id = switch.mcast.lock().unwrap().groups[&underlay_key]
            .external_group_id();
        let before_bitmap = bitmap_entry(&switch, external_id);
        let before_repl = table_usage(&switch, TableType::McastIpv6).0;
        let before_route = table_usage(&switch, TableType::RouteIpv6Mcast).0;
        assert!(before_bitmap.is_some());
        assert_eq!(before_repl, 1);

        let err = del_group(&switch, underlay_key.ip(), &tag).unwrap_err();
        assert!(matches!(err, DpdError::Switch(_)), "{err:?}");

        assert_eq!(bitmap_entry(&switch, external_id), before_bitmap);
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, before_repl);
        assert_eq!(
            table_usage(&switch, TableType::RouteIpv6Mcast).0,
            before_route
        );
        assert!(
            switch.mcast.lock().unwrap().groups.contains_key(&underlay_key)
        );
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_del_external_route_failure_rolls_back() {
        let external_ip: IpAddr = "239.1.2.3".parse().unwrap();
        let (route_table, source_table, nat_table) =
            external_tables(external_ip);
        let mut config = Config::default();
        config.asic_config.table_entry_del.values.insert(route_table, 1.0);

        let (switch, logs) = chaos_switch(config);
        let (underlay_ip, _) = install_underlay_group(&switch);
        let tag = "external-del-route-failure-test";
        add_group_external(
            &switch,
            external_entry(
                external_ip,
                tag,
                external_nat_target(external_ip, underlay_ip),
                Some(10),
                serde_json::json!([{ "type": "exact", "value": "192.0.2.1" }]),
            ),
        )
        .unwrap();
        let before_nat = forwarding_table_snapshot(&switch, nat_table);
        let before_filters = forwarding_table_snapshot(&switch, source_table);
        let before_route = route_action(&switch, external_ip);

        let err = del_group(&switch, external_ip, tag).unwrap_err();
        assert!(matches!(err, DpdError::Switch(_)), "{err:?}");

        assert_eq!(forwarding_table_snapshot(&switch, nat_table), before_nat);
        assert_eq!(
            forwarding_table_snapshot(&switch, source_table),
            before_filters
        );
        assert_eq!(route_action(&switch, external_ip), before_route);
        assert!(switch.mcast.lock().unwrap().groups.contains_key(&external_ip));
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    fn is_del_after_remove_error(err: &DpdError) -> bool {
        matches!(
            err,
            DpdError::Switch(aal::AsicError::Synthetic(op))
                if *op == TableOp::EntryDelAfterRemove.to_string()
        )
    }

    fn table_snapshots(
        switch: &Switch,
        tables: &[TableType],
    ) -> Vec<(TableType, u32, serde_json::Value)> {
        tables
            .iter()
            .map(|&table| {
                (
                    table,
                    table_usage(switch, table).0,
                    forwarding_table_snapshot(switch, table),
                )
            })
            .collect()
    }

    fn del_underlay_fails_after_remove(failed_table: TableType) {
        let tables = [
            TableType::McastIpv6,
            TableType::McastEgressDecapPorts,
            TableType::RouteIpv6Mcast,
        ];
        let (switch, logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (tag, members) = underlay_tag_and_members(&switch, underlay_key);
        let external_id = switch.mcast.lock().unwrap().groups[&underlay_key]
            .external_group_id();
        for table in tables {
            assert_eq!(table_usage(&switch, table).0, 1, "{table}");
        }
        {
            let mut table = switch.table_get(failed_table).unwrap();
            table.usage.size = table.usage.occupancy;
        }
        let before_tables = table_snapshots(&switch, &tables);
        let before_bitmap = bitmap_entry(&switch, external_id);
        let before_route = route_action(&switch, underlay_ip.into());
        assert!(before_bitmap.is_some());
        assert!(before_route.is_some());

        switch.asic_hdl.inject_table_faults(
            failed_table,
            TableOp::EntryDelAfterRemove,
            CallRange::nth(1),
        );

        let err = del_group(&switch, underlay_key.ip(), &tag).unwrap_err();
        assert!(is_del_after_remove_error(&err), "{err:?}");

        assert_eq!(
            table_snapshots(&switch, &tables),
            before_tables,
            "tables differ after a failed delete on {failed_table}"
        );
        assert_eq!(bitmap_entry(&switch, external_id), before_bitmap);
        assert_eq!(route_action(&switch, underlay_ip.into()), before_route);
        assert_eq!(underlay_tag_and_members(&switch, underlay_key).1, members);
        assert!(logs.entries.lock().unwrap().is_empty());

        let response = modify_group_underlay(
            &switch,
            underlay_ip,
            &tag,
            MulticastGroupUpdateUnderlayEntry { members: members.clone() },
        )
        .unwrap();
        assert_eq!(response.members, members);
        assert_eq!(table_snapshots(&switch, &tables), before_tables);
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_underlay_del_restores_removed_bitmap() {
        del_underlay_fails_after_remove(TableType::McastEgressDecapPorts);
    }

    #[test]
    fn test_underlay_del_restores_removed_route() {
        del_underlay_fails_after_remove(TableType::RouteIpv6Mcast);
    }

    fn del_external_fails_after_remove(
        failed_table: impl Fn(IpAddr) -> TableType,
    ) {
        for (group_ip, source) in
            [("239.1.2.3", "192.0.2.1"), ("ff0e::1", "2001:db8::1")]
        {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let (route_table, source_table, nat_table) =
                external_tables(external_ip);
            let failed_table = failed_table(external_ip);
            let tables = [
                nat_table,
                source_table,
                route_table,
                TableType::McastEgressDecapPorts,
            ];
            let (switch, logs) = chaos_switch(Config::default());
            let (underlay_ip, _) = install_underlay_group(&switch);
            let tag = "external-del-after-remove-test";
            let external_key = GroupKey::external(
                ExternalMulticastIp::new(external_ip).unwrap(),
            );
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    tag,
                    external_nat_target(external_ip, underlay_ip),
                    Some(10),
                    serde_json::json!([{ "type": "exact", "value": source }]),
                ),
            )
            .unwrap();
            for table in [nat_table, source_table] {
                assert_eq!(
                    table_usage(&switch, table).0,
                    1,
                    "{external_ip}: {table}"
                );
            }
            let before_tables = table_snapshots(&switch, &tables);
            let before_nat = nat_target_addr(&switch, external_ip);
            let before_filters = source_filter_prefixes(&switch, external_ip);
            let before_route = route_action(&switch, external_ip);
            assert!(before_nat.is_some(), "{external_ip}");
            assert_eq!(before_filters.len(), 1, "{external_ip}");
            assert!(before_route.is_some(), "{external_ip}");

            switch.asic_hdl.inject_table_faults(
                failed_table,
                TableOp::EntryDelAfterRemove,
                CallRange::nth(1),
            );

            let err = del_group(&switch, external_ip, tag).unwrap_err();
            assert!(is_del_after_remove_error(&err), "{external_ip}: {err:?}");

            assert_eq!(
                table_snapshots(&switch, &tables),
                before_tables,
                "{external_ip}: tables differ after a failed delete on \
                 {failed_table}"
            );
            assert_eq!(
                nat_target_addr(&switch, external_ip),
                before_nat,
                "{external_ip}"
            );
            assert_eq!(
                source_filter_prefixes(&switch, external_ip),
                before_filters,
                "{external_ip}"
            );
            assert_eq!(
                route_action(&switch, external_ip),
                before_route,
                "{external_ip}"
            );
            assert!(logs.entries.lock().unwrap().is_empty(), "{external_ip}");

            let groups = switch.mcast.lock().unwrap();
            assert!(groups.groups.contains_key(&external_key), "{external_ip}");
            assert_eq!(
                groups.nat_target_refs.get(&underlay_ip),
                Some(&external_key),
                "{external_ip}"
            );
        }
    }

    #[test]
    fn test_external_del_restores_removed_nat() {
        del_external_fails_after_remove(|group_ip| external_tables(group_ip).2);
    }

    #[test]
    fn test_external_del_restores_removed_route() {
        del_external_fails_after_remove(|group_ip| external_tables(group_ip).0);
    }

    #[test]
    fn test_del_external_restore_failure_reports_unwind() {
        let external_ip: IpAddr = "239.1.2.3".parse().unwrap();
        let (route_table, source_table, nat_table) =
            external_tables(external_ip);
        let (switch, logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "external-del-restore-failure-test";
        let group_ip = ExternalMulticastIp::new(external_ip).unwrap();
        let external_key = GroupKey::external(group_ip);
        add_group_external(
            &switch,
            external_entry(
                external_ip,
                tag,
                nat_target,
                None,
                serde_json::json!([{ "type": "exact", "value": "192.0.2.1" }]),
            ),
        )
        .unwrap();
        switch.asic_hdl.inject_table_faults(
            route_table,
            TableOp::EntryDel,
            CallRange::nth(1),
        );
        switch.asic_hdl.inject_table_faults(
            source_table,
            TableOp::EntryAdd,
            CallRange::starting_at(1),
        );
        let before_route = table_usage(&switch, route_table);

        let err = del_group(&switch, external_ip, tag).unwrap_err();
        assert!(
            matches!(
                err,
                DpdError::Unwind { initial: ref init, ref unwind }
                    if matches!(**init, DpdError::Switch(_))
                        && unwind.len() == 1
            ),
            "{err:?}"
        );

        let http_err = dropshot::HttpError::from(err);
        assert_eq!(http_err.status_code.as_u16(), 500);
        assert_eq!(
            http_err.error_code.as_deref(),
            Some(common::ROLLBACK_FAILURE_ERROR_CODE)
        );

        assert_eq!(table_usage(&switch, nat_table), (0, 1, 1, 0));
        assert_eq!(table_usage(&switch, route_table), before_route);
        assert_eq!(table_usage(&switch, source_table).0, 0);

        {
            let errs = logs.entries.lock().unwrap();
            assert_eq!(errs.len(), 1, "{errs:?}");
            assert_eq!(errs[0]["operation"], "restore source filter entry");
            assert!(errs[0]["context"].contains("192.0.2.1"));
            assert!(errs[0]["error"].contains("table_entry_add"));
        }

        let groups = switch.mcast.lock().unwrap();
        assert!(groups.groups.contains_key(&external_key));
        assert!(groups.pending_repairs.contains_key(&external_key));
        assert!(groups.pending_repairs.contains_key(&underlay_key));
        assert_eq!(
            groups.nat_target_refs.get(&underlay_ip),
            Some(&external_key)
        );
    }

    #[test]
    fn test_external_update_restores_missing_source_filters() {
        for (group_ip, source_ips) in [
            ("224.1.2.3", ["192.0.2.1", "192.0.2.2", "192.0.2.3"]),
            ("ff0e::1", ["2001:db8::1", "2001:db8::2", "2001:db8::3"]),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let [first, second, third]: [IpAddr; 3] =
                source_ips.map(|ip| ip.parse().unwrap());
            let prefix_len = if external_ip.is_ipv4() { 32 } else { 128 };
            for sources_changed in [false, true] {
                let context =
                    format!("{external_ip}: sources_changed={sources_changed}");
                let (switch, logs) = chaos_switch(Config::default());
                let (underlay_ip, _) = install_underlay_group(&switch);
                let (_, source_table, _) = external_tables(external_ip);
                let nat_target = external_nat_target(external_ip, underlay_ip);
                let tag = "external-restore-sources-test";
                let initial_sources = [first, second];
                let init_sources = initial_sources.map(
                    |ip| serde_json::json!({ "type": "exact", "value": ip }),
                );
                add_group_external(
                    &switch,
                    external_entry(
                        external_ip,
                        tag,
                        nat_target,
                        Some(10),
                        serde_json::json!(init_sources),
                    ),
                )
                .unwrap();
                assert_eq!(
                    source_filter_prefixes(&switch, external_ip),
                    BTreeSet::from(
                        initial_sources.map(|ip| format!("{ip}/{prefix_len}"))
                    ),
                    "{context}"
                );
                let missing = if sources_changed {
                    &initial_sources[1..]
                } else {
                    &initial_sources[..]
                };
                for source in missing {
                    clear_source_filter(
                        &switch,
                        external_ip,
                        IpSrc::Exact(*source),
                    )
                    .unwrap();
                }
                assert_eq!(
                    source_filter_prefixes(&switch, external_ip),
                    if sources_changed {
                        BTreeSet::from([format!("{first}/{prefix_len}")])
                    } else {
                        BTreeSet::new()
                    },
                    "{context}"
                );
                if sources_changed {
                    set_source_filter(&switch, external_ip, IpSrc::Any)
                        .unwrap();
                }

                let wanted = if sources_changed {
                    [second, third]
                } else {
                    initial_sources
                };
                let sources = wanted
                    .map(|ip| SourceEntry::Exact(ExactSource::new(ip).unwrap()))
                    .to_vec();
                modify_group_external(
                    &switch,
                    ExternalMulticastIp::new(external_ip).unwrap(),
                    tag,
                    MulticastGroupUpdateExternalEntry {
                        internal_forwarding: ExternalInternalForwarding {
                            nat_target: nat_target.try_into().unwrap(),
                        },
                        external_forwarding: ExternalForwarding {
                            vlan_id: Some(10),
                        },
                        sources: Some(sources),
                    },
                )
                .unwrap();

                assert_eq!(
                    table_usage(&switch, source_table).0,
                    2,
                    "{context}"
                );
                assert_eq!(
                    source_filter_prefixes(&switch, external_ip),
                    BTreeSet::from(
                        wanted.map(|ip| format!("{ip}/{prefix_len}"))
                    ),
                    "{context}"
                );
                assert!(logs.entries.lock().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn test_underlay_update_rollback_restores_missing_repl() {
        for port_remove_fails in [false, true] {
            let mut config = Config::default();
            if port_remove_fails {
                config.asic_config.mc_config.mc_port_remove =
                    asic::chaos::Chaos::new(1.0);
            }

            let (switch, logs) = chaos_switch(config);
            let (underlay_ip, underlay_key) = install_underlay_group(&switch);
            let (tag, members) =
                underlay_tag_and_members(&switch, underlay_key);
            switch.asic_hdl.inject_table_faults(
                TableType::McastEgressDecapPorts,
                TableOp::EntryUpdate,
                CallRange::nth(2),
            );
            switch.asic_hdl.inject_table_faults(
                TableType::McastIpv6,
                TableOp::EntryAdd,
                CallRange::nth(1),
            );

            table::mcast::mcast_replication::clear_ipv6_entry(
                &switch,
                underlay_ip.into(),
            )
            .unwrap();

            let before_repl = table_usage(&switch, TableType::McastIpv6);
            assert_eq!(before_repl.0, 0);

            let added_member = MulticastGroupMember {
                port_id: RearPort::new(2).unwrap().into(),
                link_id: LinkId(0),
                direction: Direction::External,
            };
            let mut new_members = members.clone();
            new_members.push(added_member.clone());

            let err = modify_group_underlay(
                &switch,
                underlay_ip,
                &tag,
                MulticastGroupUpdateUnderlayEntry { members: new_members },
            )
            .unwrap_err();

            assert!(
                matches!(
                    err,
                    DpdError::Unwind { initial: ref init, ref unwind }
                        if matches!(
                            init.as_ref(),
                            DpdError::Switch(
                                aal::AsicError::Synthetic(op)
                            ) if op == "table_entry_add"
                        ) && unwind.len() == 1 + usize::from(port_remove_fails)
                            && matches!(
                                &unwind.head,
                                DpdError::Switch(
                                    aal::AsicError::Synthetic(op)
                                ) if op == "table_entry_update"
                            )
                ),
                "{err:?}"
            );

            assert_eq!(
                table_usage(&switch, TableType::McastIpv6),
                (1, before_repl.1 + 1, before_repl.2, before_repl.3),
                "replication entry was not re-added by recovery"
            );

            let expected: &[(&str, &str)] = if port_remove_fails {
                &[
                    ("restore decap bitmap", "table_entry_update"),
                    ("port changes", "mc_port_remove"),
                ]
            } else {
                &[("restore decap bitmap", "table_entry_update")]
            };
            {
                let errs = logs.entries.lock().unwrap();
                assert_eq!(errs.len(), expected.len(), "{errs:?}");
                for (err, &(op, failed_call)) in errs.iter().zip(expected) {
                    assert_eq!(err["operation"], op);
                    assert!(err["error"].contains(failed_call));
                }
            }

            let expected_members = if port_remove_fails {
                vec![members[0].clone(), members[1].clone(), added_member]
            } else {
                members
            };
            assert_eq!(
                asic_membership(&switch),
                expected_membership(&switch, &expected_members)
            );
            let external_id = membership_group_id(&switch, Direction::External);
            assert_eq!(
                bitmap_entry(&switch, external_id),
                Some((
                    create_port_bitmap(&expected_members, Direction::External),
                    None,
                ))
            );
            let groups = switch.mcast.lock().unwrap();
            let group = &groups.groups[&underlay_key];
            assert_eq!(
                group.members().cloned().collect::<Vec<_>>(),
                expected_members
            );
        }
    }

    #[test]
    fn test_del_external_rollback_bitmap_restore_hits_full_table() {
        let external_ip: IpAddr = "239.1.2.3".parse().unwrap();
        let (route_table, _, nat_table) = external_tables(external_ip);
        let (switch, logs) = chaos_switch(Config::default());
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let nat_target = external_nat_target(external_ip, underlay_ip);
        let tag = "external-del-missing-bitmap-test";

        let entry =
            serde_json::from_value::<MulticastGroupCreateExternalEntry>(
                serde_json::json!({
                    "group_ip": external_ip,
                    "tag": tag,
                    "internal_forwarding": { "nat_target": nat_target },
                    "external_forwarding": { "vlan_id": 10 },
                    "sources": null,
                }),
            )
            .unwrap();
        add_group_external(&switch, entry).unwrap();

        let external_group_id = switch.mcast.lock().unwrap().groups
            [&underlay_key]
            .external_group_id();
        table::mcast::mcast_egress::clear_bitmap_entry(
            &switch,
            external_group_id,
        )
        .unwrap();

        {
            let mut decap =
                switch.table_get(TableType::McastEgressDecapPorts).unwrap();
            decap.usage.size = decap.usage.occupancy;
        }

        let before_decap =
            table_usage(&switch, TableType::McastEgressDecapPorts);
        assert_eq!(before_decap.0, 0);

        del_group(&switch, external_ip, tag).unwrap();

        assert_eq!(
            table_usage(&switch, TableType::McastEgressDecapPorts),
            before_decap
        );
        assert!(bitmap_entry(&switch, external_group_id).is_none());
        assert_eq!(table_usage(&switch, nat_table).0, 0);
        assert_eq!(table_usage(&switch, route_table).0, 0);
        assert!(route_action(&switch, external_ip).is_none());
        assert!(logs.entries.lock().unwrap().is_empty());

        let external_key =
            GroupKey::external(ExternalMulticastIp::new(external_ip).unwrap());
        let groups = switch.mcast.lock().unwrap();
        assert!(!groups.groups.contains_key(&external_key));
        assert!(groups.nat_target_refs.is_empty());
        assert!(groups.pending_repairs.contains_key(&underlay_key));
    }

    fn underlay_tag_and_members(
        switch: &Switch,
        underlay_key: GroupKey,
    ) -> (String, Vec<MulticastGroupMember>) {
        let groups = switch.mcast.lock().unwrap();
        let group = &groups.groups[&underlay_key];
        (group.tag.clone(), group.members().cloned().collect())
    }

    #[test]
    fn test_del_underlay_destroy_failure_keeps_group_usable() {
        let mut config = Config::default();
        config.asic_config.mc_config.mc_group_destroy =
            asic::chaos::Chaos::new(1.0);

        let (switch, logs) = chaos_switch(config);
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (tag, members) = underlay_tag_and_members(&switch, underlay_key);
        let tables = [
            TableType::McastIpv6,
            TableType::McastEgressDecapPorts,
            TableType::RouteIpv6Mcast,
        ];
        for table in tables {
            assert_eq!(table_usage(&switch, table).0, 1, "{table}");
        }

        let err = del_group(&switch, underlay_key.ip(), &tag).unwrap_err();
        assert!(
            matches!(
                err,
                DpdError::Switch(aal::AsicError::Synthetic(ref op))
                    if op == "mc_group_destroy"
            ),
            "{err:?}"
        );

        for table in tables {
            assert_eq!(table_usage(&switch, table).0, 1, "{table}");
        }
        assert_eq!(underlay_tag_and_members(&switch, underlay_key).1, members);
        assert!(logs.entries.lock().unwrap().is_empty());

        let response = modify_group_underlay(
            &switch,
            underlay_ip,
            &tag,
            MulticastGroupUpdateUnderlayEntry { members: members.clone() },
        )
        .unwrap();
        assert_eq!(response.members, members);
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_del_underlay_domain_restore_failure_reports_unwind() {
        for group_create_fails in [true, false] {
            let (op, failed_call, failed_op) = if group_create_fails {
                (
                    "restore multicast group",
                    "mc_group_create",
                    McOp::McGroupCreate,
                )
            } else {
                (
                    "restore multicast group member",
                    "mc_port_add",
                    McOp::McPortAdd,
                )
            };

            let (switch, logs) = chaos_switch(Config::default());
            let (_, underlay_key) = install_underlay_group(&switch);
            let (tag, members) =
                underlay_tag_and_members(&switch, underlay_key);
            switch
                .asic_hdl
                .inject_mc_faults(McOp::McGroupDestroy, CallRange::nth(2));
            switch.asic_hdl.inject_mc_faults(failed_op, CallRange::nth(1));

            let (external_id, underlay_id) = {
                let groups = switch.mcast.lock().unwrap();
                let group = &groups.groups[&underlay_key];
                (group.external_group_id(), group.underlay_group_id())
            };
            let underlay_ports =
                switch.asic_hdl.mc_port_list(underlay_id).unwrap();

            let err = del_group(&switch, underlay_key.ip(), &tag).unwrap_err();
            assert!(
                matches!(
                    err,
                    DpdError::Unwind { initial: ref init, ref unwind }
                        if is_synthetic(init, McOp::McGroupDestroy)
                            && unwind.len() == 1
                            && is_synthetic(&unwind.head, failed_op)
                ),
                "{err:?}"
            );

            assert!(
                switch.asic_hdl.mc_port_list(external_id).unwrap().is_empty()
            );
            assert_eq!(
                switch.asic_hdl.mc_port_list(underlay_id).unwrap(),
                underlay_ports
            );

            {
                let errs = logs.entries.lock().unwrap();
                assert_eq!(errs.len(), 1, "{errs:?}");
                assert_eq!(errs[0]["operation"], op);
                assert!(errs[0]["error"].contains(failed_call), "{errs:?}");
            }

            for table in [
                TableType::McastIpv6,
                TableType::McastEgressDecapPorts,
                TableType::RouteIpv6Mcast,
            ] {
                assert_eq!(table_usage(&switch, table).0, 1, "{table}");
            }

            let underlay_members = members
                .iter()
                .filter(|member| member.direction == Direction::Underlay)
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(
                underlay_tag_and_members(&switch, underlay_key).1,
                underlay_members
            );
            assert_eq!(
                bitmap_entry(&switch, external_id),
                Some((
                    create_port_bitmap(&underlay_members, Direction::External),
                    None
                ))
            );
        }
    }

    #[test]
    fn test_underlay_unchanged_update_restore_failure_keeps_members() {
        let mut config = Config::default();
        config.asic_config.mc_config.mc_port_remove =
            asic::chaos::Chaos::new(1.0);

        let (switch, logs) = chaos_switch(config);
        let (underlay_ip, underlay_key) = install_underlay_group(&switch);
        let (tag, members) = underlay_tag_and_members(&switch, underlay_key);
        switch
            .asic_hdl
            .inject_mc_faults(McOp::McPortAdd, CallRange::starting_at(1));
        let tables = [TableType::McastIpv6, TableType::McastEgressDecapPorts];
        let before = tables.map(|table| table_usage(&switch, table));

        let err = modify_group_underlay(
            &switch,
            underlay_ip,
            &tag,
            MulticastGroupUpdateUnderlayEntry { members: members.clone() },
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                DpdError::Switch(aal::AsicError::Synthetic(ref op))
                    if op == "mc_port_add"
            ),
            "{err:?}"
        );

        assert_eq!(underlay_tag_and_members(&switch, underlay_key).1, members);
        assert_eq!(tables.map(|table| table_usage(&switch, table)), before);
        assert!(logs.entries.lock().unwrap().is_empty());

        switch.asic_hdl.clear_mc_faults(McOp::McPortAdd);
        let response = modify_group_underlay(
            &switch,
            underlay_ip,
            &tag,
            MulticastGroupUpdateUnderlayEntry { members: members.clone() },
        )
        .unwrap();
        assert_eq!(response.members, members);
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_external_update_repairs_untracked_source_filters() {
        for (group_ip, other_ip, source_ip, stale_ip) in [
            ("224.1.2.3", "224.1.2.4", "192.0.2.1", "192.0.2.2"),
            ("ff0e::1", "ff0e::2", "2001:db8::1", "2001:db8::2"),
        ] {
            let external_ip: IpAddr = group_ip.parse().unwrap();
            let other_ip: IpAddr = other_ip.parse().unwrap();
            let stale_ip: IpAddr = stale_ip.parse().unwrap();
            let exact = SourceEntry::Exact(
                ExactSource::new(source_ip.parse().unwrap()).unwrap(),
            );
            for (source, cleanup_fails) in
                [(SourceEntry::Any, false), (exact, false), (exact, true)]
            {
                let (_, source_table, _) = external_tables(external_ip);
                let mut config = Config::default();
                if cleanup_fails {
                    config
                        .asic_config
                        .table_entry_del
                        .values
                        .insert(source_table, 1.0);
                }
                let (switch, logs) = chaos_switch(config);
                let (underlay_ip, _) = install_underlay_group(&switch);
                let nat_target = external_nat_target(external_ip, underlay_ip);
                let tag = "external-source-filter-repair-test";
                add_group_external(
                    &switch,
                    external_entry(
                        external_ip,
                        tag,
                        nat_target,
                        None,
                        serde_json::json!([source]),
                    ),
                )
                .unwrap();
                let wanted = source_filter_prefixes(&switch, external_ip);
                let stored = serde_json::to_value(
                    get_group(&switch, external_ip).unwrap(),
                )
                .unwrap();

                set_source_filter(&switch, external_ip, IpSrc::Any).unwrap();
                set_source_filter(&switch, external_ip, IpSrc::Exact(stale_ip))
                    .unwrap();
                set_source_filter(&switch, other_ip, IpSrc::Any).unwrap();
                let other_sources = source_filter_prefixes(&switch, other_ip);
                let installed = source_filter_prefixes(&switch, external_ip);
                assert_ne!(installed, wanted);
                {
                    let mut table = switch.table_get(source_table).unwrap();
                    table.usage.size = table.usage.occupancy;
                }

                let res = modify_group_external(
                    &switch,
                    ExternalMulticastIp::new(external_ip).unwrap(),
                    tag,
                    MulticastGroupUpdateExternalEntry {
                        internal_forwarding: ExternalInternalForwarding {
                            nat_target: nat_target.try_into().unwrap(),
                        },
                        external_forwarding: ExternalForwarding {
                            vlan_id: None,
                        },
                        sources: None,
                    },
                );
                let expected = if cleanup_fails {
                    let err = res.unwrap_err();
                    assert!(
                        matches!(
                            err,
                            DpdError::Switch(AsicError::Synthetic(ref op))
                                if op == "table_entry_del"
                        ),
                        "{err:?}"
                    );
                    &installed
                } else {
                    res.unwrap();
                    &wanted
                };
                assert_eq!(
                    &source_filter_prefixes(&switch, external_ip),
                    expected
                );
                assert_eq!(
                    source_filter_prefixes(&switch, other_ip),
                    other_sources
                );
                assert_eq!(
                    serde_json::to_value(
                        get_group(&switch, external_ip).unwrap()
                    )
                    .unwrap(),
                    stored
                );
                assert!(logs.entries.lock().unwrap().is_empty());
            }
        }
    }

    fn forwarding_table_snapshot(
        switch: &Switch,
        table_type: TableType,
    ) -> serde_json::Value {
        let mut dump =
            table::get_entries(switch, table_type.to_string(), false).unwrap();
        dump.entries.sort_by(|left, right| left.keys.cmp(&right.keys));
        serde_json::to_value(dump).unwrap()
    }

    #[test]
    fn test_put_restores_missing_external_nat_and_routes() {
        for external_ip in ["239.1.2.3", "ff0e::1"] {
            for vlan_id in [None, Some(10)] {
                for (remove_nat, remove_route) in
                    [(true, false), (false, true), (true, true)]
                {
                    let (switch, logs) = chaos_switch(Config::default());
                    let (underlay_ip, _) = install_underlay_group(&switch);
                    let external_ip: IpAddr = external_ip.parse().unwrap();
                    let (route_table, _, nat_table) =
                        external_tables(external_ip);
                    let nat_target =
                        external_nat_target(external_ip, underlay_ip);
                    let tag = "external-put-repair-test";
                    let entry = serde_json::from_value::<
                        MulticastGroupCreateExternalEntry,
                    >(serde_json::json!({
                        "group_ip": external_ip,
                        "tag": tag,
                        "internal_forwarding": { "nat_target": nat_target },
                        "external_forwarding": { "vlan_id": vlan_id },
                        "sources": null,
                    }))
                    .unwrap();
                    add_group_external(&switch, entry).unwrap();
                    let before_route =
                        forwarding_table_snapshot(&switch, route_table);
                    let before_nat =
                        forwarding_table_snapshot(&switch, nat_table);

                    match external_ip {
                        IpAddr::V4(ipv4) => {
                            if remove_nat {
                                mcast_nat::clear_ipv4_entry(&switch, ipv4)
                                    .unwrap();
                            }
                            if remove_route {
                                table::mcast::mcast_route::clear_ipv4_entry(
                                    &switch, ipv4,
                                )
                                .unwrap();
                            }
                        }
                        IpAddr::V6(ipv6) => {
                            if remove_nat {
                                mcast_nat::clear_ipv6_entry(&switch, ipv6)
                                    .unwrap();
                            }
                            if remove_route {
                                table::mcast::mcast_route::clear_ipv6_entry(
                                    &switch, ipv6,
                                )
                                .unwrap();
                            }
                        }
                    }

                    for _ in 0..2 {
                        modify_group_external(
                            &switch,
                            ExternalMulticastIp::new(external_ip).unwrap(),
                            tag,
                            MulticastGroupUpdateExternalEntry {
                                internal_forwarding:
                                    ExternalInternalForwarding {
                                        nat_target: nat_target
                                            .try_into()
                                            .unwrap(),
                                    },
                                external_forwarding: ExternalForwarding {
                                    vlan_id,
                                },
                                sources: None,
                            },
                        )
                        .unwrap();
                        assert_eq!(
                            forwarding_table_snapshot(&switch, route_table),
                            before_route,
                        );
                        assert_eq!(
                            forwarding_table_snapshot(&switch, nat_table),
                            before_nat,
                        );
                    }
                    assert!(logs.entries.lock().unwrap().is_empty());
                }
            }
        }
    }

    #[test]
    fn test_underlay_update_repairs_missing_route_when_marked() {
        for (was_active, want_active) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let (switch, logs) = chaos_switch(Config::default());
            let (underlay_ip, underlay_key) = if was_active {
                install_underlay_group(&switch)
            } else {
                install_empty_underlay_group(&switch)
            };
            let (tag, original_members) =
                underlay_tag_and_members(&switch, underlay_key);
            let members = if want_active {
                if was_active {
                    original_members
                } else {
                    vec![MulticastGroupMember {
                        port_id: RearPort::new(0).unwrap().into(),
                        link_id: LinkId(0),
                        direction: Direction::External,
                    }]
                }
            } else {
                Vec::new()
            };
            let before_route =
                forwarding_table_snapshot(&switch, TableType::RouteIpv6Mcast);
            table::mcast::mcast_route::clear_ipv6_entry(
                &switch,
                underlay_ip.into(),
            )
            .unwrap();
            assert_eq!(table_usage(&switch, TableType::RouteIpv6Mcast).0, 0);
            switch.mcast.lock().unwrap().mark_pending([underlay_key]);

            for _ in 0..2 {
                let response = modify_group_underlay(
                    &switch,
                    underlay_ip,
                    &tag,
                    MulticastGroupUpdateUnderlayEntry {
                        members: members.clone(),
                    },
                )
                .unwrap();
                assert_eq!(response.members, members);
                assert_eq!(
                    forwarding_table_snapshot(
                        &switch,
                        TableType::RouteIpv6Mcast,
                    ),
                    before_route,
                );
                for table_type in
                    [TableType::McastIpv6, TableType::McastEgressDecapPorts]
                {
                    assert_eq!(
                        table_usage(&switch, table_type).0,
                        u32::from(want_active),
                        "{table_type}",
                    );
                }
            }
            assert!(logs.entries.lock().unwrap().is_empty());
        }
    }

    const MEMBERSHIP_TEST_TAG: &str = "underlay-membership-test";

    fn membership_group_ip() -> UnderlayMulticastIpv6 {
        "ff04::123".parse().unwrap()
    }

    fn rear_member(port: u8, direction: Direction) -> MulticastGroupMember {
        MulticastGroupMember {
            port_id: RearPort::new(port).unwrap().into(),
            link_id: LinkId(0),
            direction,
        }
    }

    fn membership_members() -> [MulticastGroupMember; 3] {
        [
            rear_member(0, Direction::External),
            rear_member(1, Direction::Underlay),
            rear_member(2, Direction::External),
        ]
    }

    fn create_membership_group(
        switch: &Switch,
        members: &[MulticastGroupMember],
    ) {
        add_group_underlay(
            switch,
            MulticastGroupCreateUnderlayEntry {
                group_ip: membership_group_ip(),
                tag: Some(MEMBERSHIP_TEST_TAG.to_string()),
                members: members.to_vec(),
            },
        )
        .unwrap();
    }

    fn put_membership(
        switch: &Switch,
        members: &[MulticastGroupMember],
    ) -> DpdResult<MulticastGroupUnderlayResponse> {
        modify_group_underlay(
            switch,
            membership_group_ip(),
            MEMBERSHIP_TEST_TAG,
            MulticastGroupUpdateUnderlayEntry { members: members.to_vec() },
        )
    }

    fn stored_membership(switch: &Switch) -> Vec<MulticastGroupMember> {
        let mcast = switch.mcast.lock().unwrap();
        mcast.groups[&GroupKey::underlay(membership_group_ip())]
            .members()
            .cloned()
            .collect()
    }

    #[derive(Clone, Copy, Debug)]
    enum Reader {
        Underlay,
        Group,
        List,
    }

    const READERS: [Reader; 3] =
        [Reader::Underlay, Reader::Group, Reader::List];

    fn read_membership(
        switch: &Switch,
        reader: Reader,
    ) -> Vec<MulticastGroupMember> {
        let response = match reader {
            Reader::Underlay => {
                return get_group_underlay(switch, membership_group_ip())
                    .unwrap()
                    .members;
            }
            Reader::Group => {
                get_group(switch, membership_group_ip().into()).unwrap()
            }
            Reader::List => {
                get_range(switch, None, 1, Some(MEMBERSHIP_TEST_TAG))
                    .unwrap()
                    .pop()
                    .unwrap()
            }
        };
        let MulticastGroupResponse::Underlay(group) = response else {
            panic!("expected an underlay response");
        };
        group.members
    }

    fn read_memberships(switch: &Switch) -> [Vec<MulticastGroupMember>; 3] {
        READERS.map(|reader| read_membership(switch, reader))
    }

    fn assert_uncertain_reads(switch: &Switch) {
        for res in [
            get_group_underlay(switch, membership_group_ip()).map(|_| ()),
            get_group(switch, membership_group_ip().into()).map(|_| ()),
        ] {
            assert!(
                matches!(res, Err(DpdError::McastRepairPending(_))),
                "{res:?}"
            );
        }
        let MulticastGroupResponse::Underlay(listed) =
            get_range(switch, None, 1, Some(MEMBERSHIP_TEST_TAG))
                .unwrap()
                .pop()
                .unwrap()
        else {
            panic!("expected an underlay response");
        };
        assert_eq!(listed.members, stored_membership(switch));
    }

    #[test]
    fn test_failed_detached_retry_leaves_reads_unmodified() {
        let (switch, _logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &membership_members());
        let group_id = membership_group_id(&switch, Direction::External);
        for reader in READERS {
            let baseline = read_membership(&switch, reader);
            switch
                .asic_hdl
                .inject_mc_faults(McOp::McDestroyDetached, CallRange::nth(1));

            assert_eq!(
                read_membership(&switch, reader),
                baseline,
                "{reader:?}"
            );
            let retry = switch.asic_hdl.mc_destroy_detached(group_id);
            assert!(retry.is_ok(), "{reader:?} left cleanup fault: {retry:?}");
            assert!(
                switch.mcast.lock().unwrap().pending_repairs.is_empty(),
                "{reader:?}"
            );
        }
    }

    #[test]
    fn test_underlay_member_order_is_consistent() {
        let unsorted = [
            rear_member(2, Direction::Underlay),
            rear_member(0, Direction::External),
            rear_member(1, Direction::Underlay),
            rear_member(0, Direction::Underlay),
        ];
        let sorted = [
            rear_member(0, Direction::Underlay),
            rear_member(0, Direction::External),
            rear_member(1, Direction::Underlay),
            rear_member(2, Direction::Underlay),
        ];

        let mut with_dup = unsorted.to_vec();
        with_dup.push(unsorted[1].clone());

        for port_list_supported in [true, false] {
            let mut config = Config::default();
            if !port_list_supported {
                config
                    .asic_config
                    .mc_config
                    .unsupported
                    .insert(McOp::McPortList);
            }
            let (switch, _logs) = chaos_switch(config);

            let created = add_group_underlay(
                &switch,
                MulticastGroupCreateUnderlayEntry {
                    group_ip: membership_group_ip(),
                    tag: Some(MEMBERSHIP_TEST_TAG.to_string()),
                    members: unsorted.to_vec(),
                },
            )
            .unwrap();
            assert_eq!(
                created.members, sorted,
                "port_list_supported={port_list_supported}"
            );
            assert_consistent_membership(&switch, &sorted, port_list_supported);

            let updated = put_membership(&switch, &with_dup).unwrap();
            assert_eq!(
                updated.members, sorted,
                "port_list_supported={port_list_supported}"
            );
            assert_consistent_membership(&switch, &sorted, port_list_supported);
        }
    }

    fn assert_consistent_membership(
        switch: &Switch,
        expected: &[MulticastGroupMember],
        port_list_supported: bool,
    ) {
        assert_eq!(
            stored_membership(switch),
            expected,
            "port_list_supported={port_list_supported}"
        );
        for (reader, read) in READERS.into_iter().zip(read_memberships(switch))
        {
            assert_eq!(
                read, expected,
                "{reader:?} port_list_supported={port_list_supported}"
            );
        }
        if port_list_supported {
            assert_eq!(
                asic_membership(switch),
                expected_membership(switch, expected)
            );
        }
    }

    #[test]
    fn test_underlay_reads_repair_marked_group() {
        for reader in READERS {
            underlay_reads_repair_marked_group(reader);
        }
    }

    fn underlay_reads_repair_marked_group(reader: Reader) {
        let members = membership_members();
        let (switch, _logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &members[..2]);

        {
            let mut mcast = switch.mcast.lock().unwrap();
            let group = mcast
                .groups
                .get_mut(&GroupKey::underlay(membership_group_ip()))
                .unwrap();
            let external_id = group.external_group_id();
            let GroupKind::Underlay(UnderlayGroup { replication, .. }) =
                &mut group.kind
            else {
                panic!("expected an underlay group");
            };
            replication.add_members(
                MulticastReplicationInfo::new(external_id),
                &members,
            );
            mcast.mark_pending([GroupKey::underlay(membership_group_ip())]);
        }
        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryUpdate,
            CallRange::starting_at(1),
        );

        assert_uncertain_reads(&switch);
        assert_eq!(stored_membership(&switch), members);

        switch
            .asic_hdl
            .inject_mc_faults(McOp::McPortList, CallRange::starting_at(1));
        assert_uncertain_reads(&switch);
        assert_eq!(stored_membership(&switch), members);

        switch.asic_hdl.clear_mc_faults(McOp::McPortList);
        switch
            .asic_hdl
            .clear_table_faults(TableType::McastIpv6, TableOp::EntryUpdate);

        assert_eq!(
            read_membership(&switch, reader),
            members[..2],
            "{reader:?}"
        );
        assert_eq!(stored_membership(&switch), members[..2], "{reader:?}");
        assert!(
            switch.mcast.lock().unwrap().pending_repairs.is_empty(),
            "{reader:?}"
        );
        for read in read_memberships(&switch) {
            assert_eq!(read, members[..2]);
        }

        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryUpdate,
            CallRange::starting_at(1),
        );
        for read in read_memberships(&switch) {
            assert_eq!(read, members[..2]);
        }
        switch
            .asic_hdl
            .inject_mc_faults(McOp::McPortList, CallRange::starting_at(1));
        for read in read_memberships(&switch) {
            assert_eq!(read, members[..2]);
        }
        assert_eq!(stored_membership(&switch), members[..2]);

        switch.asic_hdl.clear_mc_faults(McOp::McPortList);
        switch
            .asic_hdl
            .clear_table_faults(TableType::McastIpv6, TableOp::EntryUpdate);
        put_membership(&switch, &members).unwrap();
        assert_eq!(
            asic_membership(&switch),
            expected_membership(&switch, &members),
        );
    }

    #[test]
    fn test_underlay_read_recreates_missing_groups() {
        let members = membership_members();
        let (switch, _logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &members);
        let group_ids = [Direction::External, Direction::Underlay]
            .map(|direction| membership_group_id(&switch, direction));
        for group_id in group_ids {
            switch.asic_hdl.mc_group_destroy(group_id).unwrap();
        }
        switch
            .mcast
            .lock()
            .unwrap()
            .mark_pending([GroupKey::underlay(membership_group_ip())]);

        get_group_underlay(&switch, membership_group_ip()).unwrap();
        for group_id in group_ids {
            assert!(switch.asic_hdl.mc_group_exists(group_id));
        }
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
    }

    #[test]
    fn test_underlay_read_retries_failed_group_recreation() {
        let members = membership_members();
        let (switch, _logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &members);
        let [external_id, underlay_id] =
            [Direction::External, Direction::Underlay]
                .map(|direction| membership_group_id(&switch, direction));
        for group_id in [external_id, underlay_id] {
            switch.asic_hdl.mc_group_destroy(group_id).unwrap();
        }
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());

        switch
            .asic_hdl
            .inject_mc_faults(McOp::McGroupCreate, CallRange::nth(2));
        let err =
            get_group_underlay(&switch, membership_group_ip()).unwrap_err();
        assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
        assert!(switch.asic_hdl.mc_group_exists(external_id));
        assert!(!switch.asic_hdl.mc_group_exists(underlay_id));
        assert_eq!(stored_membership(&switch), members);
        assert!(
            switch
                .mcast
                .lock()
                .unwrap()
                .pending_repairs
                .contains_key(&GroupKey::underlay(membership_group_ip()))
        );

        let response =
            get_group_underlay(&switch, membership_group_ip()).unwrap();
        assert!(response.members.is_empty(), "{:?}", response.members);
        for group_id in [external_id, underlay_id] {
            assert!(switch.asic_hdl.mc_group_exists(group_id));
        }
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
    }

    #[test]
    fn test_underlay_read_restores_tables() {
        for reader in READERS {
            underlay_read_restores_tables(reader);
        }
    }

    #[test]
    fn test_underlay_read_repair_keeps_decap_on_repl_err() {
        let [external, underlay, _] = membership_members();
        let members = [external.clone(), underlay.clone()];
        let (switch, _) = chaos_switch(Config::default());
        create_membership_group(&switch, &members);
        let external_id = membership_group_id(&switch, Direction::External);
        let port = switch
            .port_link_to_asic_id(external.port_id, external.link_id)
            .unwrap();
        switch.asic_hdl.mc_port_remove(external_id, port).unwrap();
        switch
            .mcast
            .lock()
            .unwrap()
            .mark_pending([GroupKey::underlay(membership_group_ip())]);
        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryUpdate,
            CallRange::nth(1),
        );

        let err =
            get_group_underlay(&switch, membership_group_ip()).unwrap_err();
        assert!(matches!(err, DpdError::McastRepairPending(_)), "{err:?}");
        assert_eq!(
            bitmap_entry(&switch, external_id),
            Some((create_port_bitmap(&members, Direction::External), None))
        );

        let repaired =
            get_group_underlay(&switch, membership_group_ip()).unwrap();
        assert_eq!(repaired.members, vec![underlay]);
        assert_eq!(
            bitmap_entry(&switch, external_id),
            Some((
                create_port_bitmap(&repaired.members, Direction::External),
                None,
            ))
        );
    }

    fn underlay_read_restores_tables(reader: Reader) {
        for (failed_table, port_list_supported) in [
            (TableType::McastIpv6, true),
            (TableType::McastEgressDecapPorts, true),
            (TableType::RouteIpv6Mcast, true),
            (TableType::McastIpv6, false),
            (TableType::McastEgressDecapPorts, false),
            (TableType::RouteIpv6Mcast, false),
        ] {
            let members = membership_members();
            let mut config = Config::default();
            if !port_list_supported {
                config
                    .asic_config
                    .mc_config
                    .unsupported
                    .insert(McOp::McPortList);
            }
            let (switch, _logs) = chaos_switch(config);
            create_membership_group(&switch, &members);
            let external_ip: IpAddr = "239.1.2.3".parse().unwrap();
            add_group_external(
                &switch,
                external_entry(
                    external_ip,
                    "external-read-repair-test",
                    external_nat_target(external_ip, membership_group_ip()),
                    Some(100),
                    serde_json::Value::Null,
                ),
            )
            .unwrap();
            let external_id = membership_group_id(&switch, Direction::External);
            match failed_table {
                TableType::McastIpv6 => {
                    table::mcast::mcast_replication::clear_ipv6_entry(
                        &switch,
                        membership_group_ip().into(),
                    )
                    .unwrap();
                }
                TableType::McastEgressDecapPorts => {
                    table::mcast::mcast_egress::clear_bitmap_entry(
                        &switch,
                        external_id,
                    )
                    .unwrap();
                }
                TableType::RouteIpv6Mcast => {
                    table::mcast::mcast_route::clear_ipv6_entry(
                        &switch,
                        membership_group_ip().into(),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            switch
                .mcast
                .lock()
                .unwrap()
                .mark_pending([GroupKey::underlay(membership_group_ip())]);
            switch.asic_hdl.inject_table_faults(
                failed_table,
                TableOp::EntryAdd,
                CallRange::starting_at(1),
            );

            assert_uncertain_reads(&switch);
            assert!(
                switch
                    .mcast
                    .lock()
                    .unwrap()
                    .pending_repairs
                    .contains_key(&GroupKey::underlay(membership_group_ip()))
            );
            if port_list_supported {
                assert_eq!(
                    asic_membership(&switch),
                    expected_membership(&switch, &members),
                );
            }

            switch.asic_hdl.clear_table_faults(failed_table, TableOp::EntryAdd);
            let context = format!(
                "{reader:?}, {failed_table}, port_list_supported={port_list_supported}"
            );
            let expected = members.iter().cloned().collect::<HashSet<_>>();
            assert_eq!(
                read_membership(&switch, reader)
                    .into_iter()
                    .collect::<HashSet<_>>(),
                expected,
                "{context}"
            );
            assert!(
                switch.mcast.lock().unwrap().pending_repairs.is_empty(),
                "{context}"
            );
            for read in read_memberships(&switch) {
                assert_eq!(read.into_iter().collect::<HashSet<_>>(), expected);
            }
            assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 1);
            assert_eq!(
                bitmap_entry(&switch, external_id),
                Some((
                    create_port_bitmap(&members, Direction::External),
                    Some(100),
                )),
            );
            assert!(
                route_action(&switch, membership_group_ip().into()).is_some()
            );

            let response =
                get_group_underlay(&switch, membership_group_ip()).unwrap();
            modify_group_underlay(
                &switch,
                membership_group_ip(),
                &response.tag,
                MulticastGroupUpdateUnderlayEntry { members: Vec::new() },
            )
            .unwrap();
            for read in read_memberships(&switch) {
                assert!(read.is_empty());
            }
            for table in
                [TableType::McastIpv6, TableType::McastEgressDecapPorts]
            {
                assert_eq!(table_usage(&switch, table).0, 0, "{table}");
            }
        }
    }

    fn membership_group_id(
        switch: &Switch,
        direction: Direction,
    ) -> MulticastGroupId {
        let groups = switch.mcast.lock().unwrap();
        groups.groups[&GroupKey::underlay(membership_group_ip())]
            .group_id(direction)
    }

    fn asic_membership(switch: &Switch) -> [Vec<AsicId>; 2] {
        [Direction::External, Direction::Underlay].map(|direction| {
            switch
                .asic_hdl
                .mc_port_list(membership_group_id(switch, direction))
                .unwrap()
        })
    }

    fn expected_membership(
        switch: &Switch,
        members: &[MulticastGroupMember],
    ) -> [Vec<AsicId>; 2] {
        [Direction::External, Direction::Underlay].map(|direction| {
            members
                .iter()
                .filter(|member| member.direction == direction)
                .map(|member| {
                    switch
                        .port_link_to_asic_id(member.port_id, member.link_id)
                        .unwrap()
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
    }

    #[test]
    fn test_underlay_update_recreates_missing_asic_groups() {
        let (switch, _logs) = chaos_switch(Config::default());
        let members = membership_members();
        create_membership_group(&switch, &members);

        for direction in [Direction::External, Direction::Underlay] {
            let group_id = membership_group_id(&switch, direction);
            switch.asic_hdl.mc_group_destroy(group_id).unwrap();
        }
        switch
            .mcast
            .lock()
            .unwrap()
            .mark_pending([GroupKey::underlay(membership_group_ip())]);

        put_membership(&switch, &members).unwrap();

        assert_eq!(
            asic_membership(&switch),
            expected_membership(&switch, &members)
        );
        assert_eq!(stored_membership(&switch), members.to_vec());
    }

    fn add_unwanted_member(switch: &Switch, member: &MulticastGroupMember) {
        let group_id = membership_group_id(switch, member.direction);
        let repl = MulticastReplicationInfo::new(membership_group_id(
            switch,
            Direction::External,
        ));
        let asic_id = switch
            .port_link_to_asic_id(member.port_id, member.link_id)
            .unwrap();
        switch
            .asic_hdl
            .mc_port_add(group_id, asic_id, repl.rid, repl.level1_excl_id)
            .unwrap();
    }

    fn is_synthetic(err: &DpdError, op: McOp) -> bool {
        matches!(
            err,
            DpdError::Switch(aal::AsicError::Synthetic(failed))
                if *failed == op.to_string()
        )
    }

    #[test]
    fn test_underlay_update_rollback_preserves_membership() {
        let [kept_member, added_member, failing_member] = membership_members();
        let init_members = [kept_member.clone()];
        let tgt_members = [kept_member.clone(), added_member, failing_member];

        for stray_member in [None, Some(rear_member(3, Direction::External))] {
            let context = format!("stray_member={stray_member:?}");
            let (switch, logs) = chaos_switch(Config::default());
            create_membership_group(&switch, &init_members);
            if let Some(member) = &stray_member {
                add_unwanted_member(&switch, member);
            }
            let mut installed_members = init_members.to_vec();
            installed_members.extend(stray_member);
            let domains = switch.asic_hdl.mc_domains();
            assert_eq!(
                asic_membership(&switch),
                expected_membership(&switch, &installed_members),
                "{context}"
            );

            let before_group = {
                let groups = switch.mcast.lock().unwrap();
                format!(
                    "{:?}",
                    groups.groups[&GroupKey::underlay(membership_group_ip())]
                )
            };

            let tables = [
                TableType::McastIpv6,
                TableType::McastEgressDecapPorts,
                TableType::RouteIpv6Mcast,
            ];

            let before =
                tables.map(|table| forwarding_table_snapshot(&switch, table));

            switch.asic_hdl.inject_mc_faults(
                McOp::McPortAdd,
                CallRange::nth(tgt_members.len() as u64),
            );
            let err = put_membership(&switch, &tgt_members).unwrap_err();
            assert!(is_synthetic(&err, McOp::McPortAdd), "{context}: {err:?}");

            assert_eq!(
                asic_membership(&switch),
                expected_membership(&switch, &installed_members),
                "{context}"
            );
            assert_eq!(switch.asic_hdl.mc_domains(), domains, "{context}");

            {
                let groups = switch.mcast.lock().unwrap();
                assert_eq!(
                    format!(
                        "{:?}",
                        groups.groups
                            [&GroupKey::underlay(membership_group_ip())]
                    ),
                    before_group,
                    "{context}"
                );
            }

            for (table, before) in tables.into_iter().zip(before) {
                assert_eq!(
                    forwarding_table_snapshot(&switch, table),
                    before,
                    "{context}: {table}"
                );
            }
            assert!(logs.entries.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn test_underlay_write_removes_member_left_by_failed_unwind() {
        let [kept_member, added_member, failing_member] = membership_members();
        let init_members = [kept_member.clone()];
        let tgt_members =
            [kept_member.clone(), added_member.clone(), failing_member];

        let (switch, logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &init_members);
        let domains = switch.asic_hdl.mc_domains();

        switch.asic_hdl.inject_mc_faults(
            McOp::McPortAdd,
            CallRange::nth(tgt_members.len() as u64),
        );
        switch.asic_hdl.inject_mc_faults(McOp::McPortRemove, CallRange::nth(2));
        let err = put_membership(&switch, &tgt_members).unwrap_err();
        let DpdError::Unwind { initial, unwind } = &err else {
            panic!("expected a failed unwind: {err:?}");
        };
        assert!(is_synthetic(initial, McOp::McPortAdd), "{err:?}");
        assert_eq!(unwind.len(), 1, "{err:?}");
        assert!(is_synthetic(&unwind.head, McOp::McPortRemove), "{err:?}");

        let asic_members = vec![kept_member.clone(), added_member];
        assert_eq!(stored_membership(&switch), asic_members);
        assert_eq!(
            asic_membership(&switch),
            expected_membership(&switch, &asic_members)
        );
        assert_eq!(switch.asic_hdl.mc_domains(), domains);

        {
            let errs = logs.entries.lock().unwrap();
            assert_eq!(errs.len(), 1, "{errs:?}");
            assert_eq!(errs[0]["operation"], "port changes");
            assert!(errs[0]["error"].contains("mc_port_remove"), "{errs:?}");
        }
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());

        let response =
            put_membership(&switch, std::slice::from_ref(&kept_member))
                .unwrap();
        assert_eq!(response.members, vec![kept_member.clone()]);
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());

        assert_eq!(
            asic_membership(&switch),
            expected_membership(&switch, std::slice::from_ref(&kept_member))
        );
        assert_eq!(stored_membership(&switch), vec![kept_member]);
        assert_eq!(switch.asic_hdl.mc_domains(), domains);
        assert_eq!(logs.entries.lock().unwrap().len(), 1);
    }

    fn assert_failed_resync_cleared_group(switch: &Switch) {
        assert!(
            matches!(
                get_group_underlay(switch, membership_group_ip()),
                Err(DpdError::Missing(_))
            ),
            "group was kept after a failed resync"
        );
        assert!(switch.asic_hdl.mc_domains().is_empty());
        for table_type in [
            TableType::McastIpv6,
            TableType::McastEgressDecapPorts,
            TableType::RouteIpv6Mcast,
        ] {
            assert_eq!(table_usage(switch, table_type).0, 0, "{table_type}");
        }
        assert!(
            route_action(switch, IpAddr::from(membership_group_ip())).is_none()
        );
    }

    fn assert_recreate_programs_exact_members(
        switch: &Switch,
        members: &[MulticastGroupMember],
    ) {
        create_membership_group(switch, members);

        assert_eq!(
            stored_membership(switch).into_iter().collect::<HashSet<_>>(),
            members.iter().cloned().collect::<HashSet<_>>()
        );
        assert_eq!(
            asic_membership(switch),
            expected_membership(switch, members)
        );
        assert_eq!(switch.asic_hdl.mc_domains().len(), 2);
        assert_eq!(
            bitmap_entry(
                switch,
                membership_group_id(switch, Direction::External)
            ),
            Some((create_port_bitmap(members, Direction::External), None))
        );
        for table_type in [TableType::McastIpv6, TableType::RouteIpv6Mcast] {
            assert_eq!(table_usage(switch, table_type).0, 1, "{table_type}");
        }
    }

    fn clear_membership_faults(switch: &Switch) {
        for op in [McOp::McPortAdd, McOp::McPortRemove, McOp::McPortList] {
            switch.asic_hdl.clear_mc_faults(op);
        }
    }

    #[test]
    fn test_underlay_unobservable_unwind_clears_group() {
        let [kept_member, added_member, failing_member] = membership_members();
        let init_members = [kept_member.clone()];
        let tgt_members = [kept_member, added_member, failing_member];

        for readback_fails in [false, true] {
            let context = if readback_fails { "readback" } else { "mapping" };
            let (switch, logs) = chaos_switch(Config::default());
            create_membership_group(&switch, &init_members);
            if readback_fails {
                switch
                    .asic_hdl
                    .inject_mc_faults(McOp::McPortList, CallRange::nth(1));
            } else {
                assert!(switch.asic_id_to_port_link(AsicId::MAX).is_err());
                let info = MulticastReplicationInfo::new(membership_group_id(
                    &switch,
                    Direction::External,
                ));
                switch
                    .asic_hdl
                    .mc_port_add(
                        membership_group_id(&switch, Direction::Underlay),
                        AsicId::MAX,
                        info.rid,
                        info.level1_excl_id,
                    )
                    .unwrap();
            }

            switch.asic_hdl.inject_mc_faults(
                McOp::McPortAdd,
                CallRange::nth(tgt_members.len() as u64),
            );
            switch
                .asic_hdl
                .inject_mc_faults(McOp::McPortRemove, CallRange::nth(2));
            let err = put_membership(&switch, &tgt_members).unwrap_err();
            let DpdError::Unwind { initial, unwind } = &err else {
                panic!("{context}: expected a failed unwind: {err:?}");
            };
            assert!(
                is_synthetic(initial, McOp::McPortAdd),
                "{context}: {err:?}"
            );
            assert_eq!(unwind.len(), 1, "{context}: {err:?}");
            assert!(
                is_synthetic(&unwind.head, McOp::McPortRemove),
                "{context}: {err:?}"
            );

            clear_membership_faults(&switch);
            assert_failed_resync_cleared_group(&switch);
            assert_eq!(logs.entries.lock().unwrap().len(), 1, "{context}");

            assert_recreate_programs_exact_members(&switch, &tgt_members);
            assert_eq!(logs.entries.lock().unwrap().len(), 1, "{context}");
        }
    }

    fn fail_unwind_to_empty_group(switch: &Switch) {
        switch.asic_hdl.inject_mc_faults(McOp::McPortList, CallRange::nth(1));
        switch.asic_hdl.inject_mc_faults(McOp::McPortAdd, CallRange::nth(1));
        let err = put_membership(switch, &[]).unwrap_err();
        let DpdError::Unwind { initial, unwind } = &err else {
            panic!("expected a failed unwind: {err:?}");
        };
        assert!(is_synthetic(initial, McOp::McPortList), "{err:?}");
        assert_eq!(unwind.len(), 1, "{err:?}");
        assert!(is_synthetic(&unwind.head, McOp::McPortAdd), "{err:?}");
        assert_eq!(asic_membership(switch), [Vec::<AsicId>::new(), Vec::new()]);
    }

    fn failed_unwind_leaves_empty_group() -> (Switch, RollbackLog) {
        let [kept_member, _, _] = membership_members();
        let (switch, logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &[kept_member]);

        fail_unwind_to_empty_group(&switch);
        assert!(stored_membership(&switch).is_empty());
        for table_type in
            [TableType::McastIpv6, TableType::McastEgressDecapPorts]
        {
            assert_eq!(table_usage(&switch, table_type).0, 0, "{table_type}");
        }
        assert_eq!(table_usage(&switch, TableType::RouteIpv6Mcast).0, 1);
        assert_eq!(logs.entries.lock().unwrap().len(), 1);
        (switch, logs)
    }

    #[test]
    fn test_underlay_empty_update_clears_tables_after_failed_unwind() {
        let (switch, logs) = failed_unwind_leaves_empty_group();
        let domains = switch.asic_hdl.mc_domains();
        let group = switch.mcast.lock().unwrap().groups
            [&GroupKey::underlay(membership_group_ip())]
            .clone();

        for _ in 0..2 {
            table::mcast::mcast_egress::set_bitmap_entry(
                &switch,
                group.external_group_id(),
                &table::mcast::mcast_egress::PortBitmap::new(),
                None,
            )
            .unwrap();
            set_replication_entry(
                &switch,
                group.as_underlay().unwrap(),
                &MulticastReplicationInfo::new(group.external_group_id()),
            )
            .unwrap();
            for table_type in
                [TableType::McastIpv6, TableType::McastEgressDecapPorts]
            {
                assert_eq!(table_usage(&switch, table_type).0, 1);
            }

            let response = put_membership(&switch, &[]).unwrap();
            assert!(response.members.is_empty());
            assert!(stored_membership(&switch).is_empty());
            assert_eq!(
                asic_membership(&switch),
                [Vec::<AsicId>::new(), Vec::new()]
            );
            assert_eq!(switch.asic_hdl.mc_domains(), domains);
            for table_type in
                [TableType::McastIpv6, TableType::McastEgressDecapPorts]
            {
                assert_eq!(
                    table_usage(&switch, table_type).0,
                    0,
                    "{table_type}"
                );
            }
            assert_eq!(table_usage(&switch, TableType::RouteIpv6Mcast).0, 1);
        }
        assert_eq!(logs.entries.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_underlay_empty_resync_cleanup_failure_keeps_old_entry() {
        let [kept_member, _, _] = membership_members();
        for failed_table in
            [TableType::McastIpv6, TableType::McastEgressDecapPorts]
        {
            let (switch, logs) = chaos_switch(Config::default());
            create_membership_group(
                &switch,
                std::slice::from_ref(&kept_member),
            );
            let domains = switch.asic_hdl.mc_domains();
            switch.asic_hdl.inject_table_faults(
                failed_table,
                TableOp::EntryDel,
                CallRange::starting_at(1),
            );

            fail_unwind_to_empty_group(&switch);
            assert_eq!(stored_membership(&switch), vec![kept_member.clone()]);
            assert_eq!(switch.asic_hdl.mc_domains(), domains);
            assert_eq!(
                table_usage(&switch, TableType::McastIpv6).0,
                u32::from(failed_table == TableType::McastIpv6)
            );
            assert_eq!(
                table_usage(&switch, TableType::McastEgressDecapPorts).0,
                1
            );
            assert_eq!(logs.entries.lock().unwrap().len(), 1);

            assert_uncertain_reads(&switch);
            assert_eq!(stored_membership(&switch), vec![kept_member.clone()]);

            switch.asic_hdl.clear_table_faults(failed_table, TableOp::EntryDel);
            for read in read_memberships(&switch) {
                assert!(read.is_empty());
            }
            assert!(stored_membership(&switch).is_empty());
            assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
            for table_type in
                [TableType::McastIpv6, TableType::McastEgressDecapPorts]
            {
                assert_eq!(
                    table_usage(&switch, table_type).0,
                    0,
                    "{table_type}"
                );
            }
            assert_eq!(logs.entries.lock().unwrap().len(), 1);
        }
    }

    fn external_member_put_with_failed_unwind(
        init_members: &[MulticastGroupMember],
        tgt_members: &[MulticastGroupMember],
        fail_repair_bitmap: bool,
        before_put: impl FnOnce(&Switch),
    ) -> (Switch, RollbackLog) {
        let (switch, logs) = chaos_switch(Config::default());
        create_membership_group(&switch, init_members);
        before_put(&switch);
        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryUpdate,
            CallRange::nth(1),
        );
        if fail_repair_bitmap {
            switch.asic_hdl.inject_table_faults(
                TableType::McastEgressDecapPorts,
                TableOp::EntryUpdate,
                CallRange::nth(3),
            );
        }
        let removals = init_members
            .iter()
            .filter(|member| !tgt_members.contains(member))
            .count() as u64;
        switch
            .asic_hdl
            .inject_mc_faults(McOp::McPortRemove, CallRange::nth(removals + 1));

        let err = put_membership(&switch, tgt_members).unwrap_err();
        let DpdError::Unwind { initial, unwind } = &err else {
            panic!("expected a failed unwind: {err:?}");
        };
        assert!(
            matches!(
                initial.as_ref(),
                DpdError::Switch(AsicError::Synthetic(op))
                    if op == "table_entry_update"
            ),
            "{err:?}"
        );
        assert!(is_synthetic(&unwind.head, McOp::McPortRemove), "{err:?}");

        (switch, logs)
    }

    fn extending_members()
    -> (Vec<MulticastGroupMember>, Vec<MulticastGroupMember>) {
        let [a, _, c] = membership_members();
        (vec![a.clone()], vec![a, c])
    }

    fn replacing_members()
    -> (Vec<MulticastGroupMember>, Vec<MulticastGroupMember>) {
        let [a, b, c] = membership_members();
        (vec![a, b.clone()], vec![b, c])
    }

    #[test]
    fn test_underlay_failed_unwind_reprograms_bitmap_from_asic_members() {
        let (init_members, tgt_members) = extending_members();
        let (switch, logs) = external_member_put_with_failed_unwind(
            &init_members,
            &tgt_members,
            false,
            |_| {},
        );
        let external_id = membership_group_id(&switch, Direction::External);

        let stored = stored_membership(&switch);
        assert_eq!(
            stored.iter().cloned().collect::<HashSet<_>>(),
            tgt_members.iter().cloned().collect::<HashSet<_>>()
        );
        assert_eq!(
            expected_membership(&switch, &stored),
            asic_membership(&switch)
        );
        assert_eq!(
            bitmap_entry(&switch, external_id),
            Some((create_port_bitmap(&stored, Direction::External), None))
        );
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 1);
        assert_eq!(table_usage(&switch, TableType::RouteIpv6Mcast).0, 1);
        assert_eq!(logs.entries.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_underlay_failed_unwind_reprogram_failure_clears_group() {
        let (init_members, tgt_members) = extending_members();
        let (switch, logs) = external_member_put_with_failed_unwind(
            &init_members,
            &tgt_members,
            true,
            |_| {},
        );

        assert_failed_resync_cleared_group(&switch);
        assert_eq!(logs.entries.lock().unwrap().len(), 1);

        assert_recreate_programs_exact_members(&switch, &tgt_members);
        assert_eq!(logs.entries.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_underlay_failed_unwind_referenced_group_stores_member_union() {
        let external_ip: IpAddr = "239.1.2.3".parse().unwrap();
        let (init_members, tgt_members) = replacing_members();
        let (switch, logs) = external_member_put_with_failed_unwind(
            &init_members,
            &tgt_members,
            true,
            |switch| {
                add_group_external(
                    switch,
                    external_entry(
                        external_ip,
                        "external-failed-resync-test",
                        external_nat_target(external_ip, membership_group_ip()),
                        None,
                        serde_json::Value::Null,
                    ),
                )
                .unwrap();
            },
        );

        let union = membership_members().to_vec();
        assert_eq!(stored_membership(&switch), union);
        assert_eq!(
            asic_membership(&switch),
            expected_membership(&switch, &union)
        );
        assert_eq!(switch.asic_hdl.mc_domains().len(), 2);
        assert!(route_action(&switch, membership_group_ip().into()).is_some());
        assert_eq!(logs.entries.lock().unwrap().len(), 1);

        get_group(&switch, external_ip).unwrap();
        assert!(route_action(&switch, external_ip).is_some());
        let groups = switch.mcast.lock().unwrap();
        assert_eq!(
            groups
                .nat_target_refs
                .get(&membership_group_ip())
                .map(|key| key.ip()),
            Some(external_ip)
        );
    }

    #[test]
    fn test_underlay_failed_unwind_teardown_failure_stores_member_union() {
        for group_destroy_fails in [true, false] {
            let (init_members, tgt_members) = replacing_members();
            let (switch, logs) = external_member_put_with_failed_unwind(
                &init_members,
                &tgt_members,
                true,
                |switch| {
                    if group_destroy_fails {
                        switch.asic_hdl.inject_mc_faults(
                            McOp::McGroupDestroy,
                            CallRange::nth(1),
                        );
                    } else {
                        switch.asic_hdl.inject_table_faults(
                            TableType::RouteIpv6Mcast,
                            TableOp::EntryDel,
                            CallRange::nth(1),
                        );
                    }
                },
            );

            switch.asic_hdl.clear_mc_faults(McOp::McGroupDestroy);
            switch.asic_hdl.clear_table_faults(
                TableType::RouteIpv6Mcast,
                TableOp::EntryDel,
            );

            assert_eq!(
                stored_membership(&switch),
                membership_members().to_vec()
            );
            assert_eq!(
                switch.asic_hdl.mc_domains().len(),
                if group_destroy_fails { 1 } else { 2 }
            );
            assert_eq!(
                table_usage(&switch, TableType::RouteIpv6Mcast).0,
                u32::from(!group_destroy_fails)
            );
            assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 0);
            assert_eq!(logs.entries.lock().unwrap().len(), 1);

            del_group(
                &switch,
                membership_group_ip().into(),
                MEMBERSHIP_TEST_TAG,
            )
            .unwrap();
            assert_failed_resync_cleared_group(&switch);
            assert_recreate_programs_exact_members(&switch, &tgt_members);
            assert_eq!(logs.entries.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn test_underlay_empty_unwind_repair() {
        let [kept_member, _, _] = membership_members();
        let tgt_members = [kept_member];

        for port_list_supported in [true, false] {
            let mut config = Config::default();
            if !port_list_supported {
                config
                    .asic_config
                    .mc_config
                    .unsupported
                    .insert(McOp::McPortList);
            }
            let (switch, logs) = chaos_switch(config);
            create_membership_group(&switch, &[]);
            let external_id = membership_group_id(&switch, Direction::External);
            assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 0);

            switch.asic_hdl.inject_table_faults(
                TableType::McastIpv6,
                TableOp::EntryAdd,
                CallRange::nth(1),
            );
            switch
                .asic_hdl
                .inject_mc_faults(McOp::McPortRemove, CallRange::nth(1));
            let err = put_membership(&switch, &tgt_members).unwrap_err();
            let DpdError::Unwind { initial, unwind } = &err else {
                panic!("expected a failed unwind: {err:?}");
            };
            assert!(
                matches!(
                    initial.as_ref(),
                    DpdError::Switch(AsicError::Synthetic(op))
                        if op == "table_entry_add"
                ),
                "{err:?}"
            );
            assert!(is_synthetic(&unwind.head, McOp::McPortRemove), "{err:?}");

            if port_list_supported {
                assert_eq!(
                    asic_membership(&switch),
                    expected_membership(&switch, &tgt_members),
                );
            } else {
                assert_eq!(
                    [Direction::External, Direction::Underlay].map(
                        |direction| switch
                            .asic_hdl
                            .mc_port_count(membership_group_id(
                                &switch, direction,
                            ))
                            .unwrap(),
                    ),
                    expected_membership(&switch, &tgt_members)
                        .map(|members| members.len()),
                );
            }
            assert_eq!(stored_membership(&switch), tgt_members.to_vec());
            assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
            assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 1);
            assert_eq!(
                bitmap_entry(&switch, external_id),
                Some((
                    create_port_bitmap(&tgt_members, Direction::External),
                    None,
                )),
            );
            assert_eq!(logs.entries.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn test_underlay_empty_update_removes_unwanted_members() {
        let [kept_member, added_member, failing_member] = membership_members();
        for init_members in [Vec::new(), vec![kept_member.clone()]] {
            let (switch, logs) = chaos_switch(Config::default());
            create_membership_group(&switch, &init_members);
            for unwanted_member in [&added_member, &failing_member] {
                add_unwanted_member(&switch, unwanted_member);
            }
            let domains = switch.asic_hdl.mc_domains();
            assert_ne!(
                asic_membership(&switch),
                expected_membership(&switch, &init_members)
            );

            let response = put_membership(&switch, &[]).unwrap();
            assert!(response.members.is_empty());

            assert_eq!(
                asic_membership(&switch),
                [Vec::<AsicId>::new(), Vec::new()]
            );
            assert!(stored_membership(&switch).is_empty());
            assert_eq!(switch.asic_hdl.mc_domains(), domains);
            for table_type in
                [TableType::McastIpv6, TableType::McastEgressDecapPorts]
            {
                assert_eq!(
                    table_usage(&switch, table_type).0,
                    0,
                    "{table_type}"
                );
            }
            assert!(logs.entries.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn test_underlay_update_fails_when_unwanted_member_remains() {
        let [kept_member, added_member, _] = membership_members();
        for members in [Vec::new(), vec![kept_member.clone()]] {
            let (switch, logs) = chaos_switch(Config::default());
            create_membership_group(&switch, &members);
            add_unwanted_member(&switch, &added_member);
            let mut with_unwanted_member = members.clone();
            with_unwanted_member.push(added_member.clone());

            switch
                .asic_hdl
                .inject_mc_faults(McOp::McPortRemove, CallRange::nth(1));
            let err = put_membership(&switch, &members).unwrap_err();
            assert!(is_synthetic(&err, McOp::McPortRemove), "{err:?}");

            assert_eq!(
                asic_membership(&switch),
                expected_membership(&switch, &with_unwanted_member)
            );
            assert_eq!(stored_membership(&switch), members);
            assert!(logs.entries.lock().unwrap().is_empty());
            assert!(
                switch
                    .mcast
                    .lock()
                    .unwrap()
                    .pending_repairs
                    .contains_key(&GroupKey::underlay(membership_group_ip()))
            );

            switch
                .asic_hdl
                .inject_mc_faults(McOp::McPortList, CallRange::starting_at(1));
            let read = get_group_underlay(&switch, membership_group_ip());
            assert!(
                matches!(read, Err(DpdError::McastRepairPending(_))),
                "{read:?}"
            );

            switch.asic_hdl.clear_mc_faults(McOp::McPortList);
            let read = get_group_underlay(&switch, membership_group_ip())
                .unwrap()
                .members
                .into_iter()
                .collect::<HashSet<_>>();
            assert_eq!(
                read,
                with_unwanted_member.iter().cloned().collect::<HashSet<_>>()
            );
            assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());

            put_membership(&switch, &members).unwrap();
            assert_eq!(
                asic_membership(&switch),
                expected_membership(&switch, &members)
            );
        }
    }

    #[test]
    fn test_pending_underlay_can_drain_without_replication_entry() {
        let (switch, _logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &membership_members());
        let group_ip = membership_group_ip();
        table::mcast::mcast_replication::clear_ipv6_entry(
            &switch,
            group_ip.into(),
        )
        .unwrap();
        switch
            .mcast
            .lock()
            .unwrap()
            .mark_pending([GroupKey::underlay(group_ip)]);
        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryAdd,
            CallRange::starting_at(1),
        );

        let response = put_membership(&switch, &[]).unwrap();
        assert!(response.members.is_empty());
        assert_eq!(
            asic_membership(&switch),
            [Vec::<AsicId>::new(), Vec::new()]
        );
        assert_eq!(table_usage(&switch, TableType::McastIpv6).0, 0);
        assert_eq!(table_usage(&switch, TableType::McastEgressDecapPorts).0, 0);
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());
    }

    #[test]
    fn test_underlay_unchanged_update_with_full_replication_table() {
        let [kept_member, added_member, _] = membership_members();
        let members = vec![kept_member, added_member];
        let (switch, logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &members);

        {
            let mut repl = switch.table_get(TableType::McastIpv6).unwrap();
            assert_eq!(repl.usage.occupancy, 1);
            repl.usage.size = repl.usage.occupancy;
        }
        switch.asic_hdl.inject_table_faults(
            TableType::McastIpv6,
            TableOp::EntryUpdate,
            CallRange::nth(1),
        );

        let err = put_membership(&switch, &members).unwrap_err();
        assert!(
            matches!(
                err,
                DpdError::Switch(AsicError::Synthetic(ref op))
                    if *op == TableOp::EntryUpdate.to_string()
            ),
            "{err:?}"
        );
        assert_eq!(stored_membership(&switch), members);
        assert!(switch.mcast.lock().unwrap().pending_repairs.is_empty());

        let before = table_usage(&switch, TableType::McastIpv6);
        let response = put_membership(&switch, &members).unwrap();
        assert_eq!(response.members, members);

        assert_eq!(
            table_usage(&switch, TableType::McastIpv6),
            (before.0, before.1, before.2, before.3 + 1)
        );
        assert_eq!(
            asic_membership(&switch),
            expected_membership(&switch, &members)
        );
        assert!(logs.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn test_underlay_update_rewrites_repl_before_narrowing_decap() {
        let [external, underlay, _] = membership_members();
        let members = [external, underlay.clone()];
        let (switch, logs) = chaos_switch(Config::default());
        create_membership_group(&switch, &members);
        let external_id = membership_group_id(&switch, Direction::External);
        let before_replication = table_usage(&switch, TableType::McastIpv6);
        switch.asic_hdl.inject_table_faults(
            TableType::McastEgressDecapPorts,
            TableOp::EntryUpdate,
            CallRange::nth(2),
        );

        let err = put_membership(&switch, &[underlay]).unwrap_err();
        assert!(matches!(err, DpdError::Switch(_)), "{err:?}");
        assert_eq!(
            table_usage(&switch, TableType::McastIpv6),
            (
                before_replication.0,
                before_replication.1,
                before_replication.2,
                before_replication.3 + 2,
            )
        );
        assert_eq!(stored_membership(&switch), members);
        assert_eq!(
            bitmap_entry(&switch, external_id),
            Some((create_port_bitmap(&members, Direction::External), None))
        );
        assert!(logs.entries.lock().unwrap().is_empty());
    }
}
