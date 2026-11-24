// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::convert::TryFrom;
use std::fmt;
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr};

use common::table;
use slog::debug;

use crate::Switch;
use crate::types::*;
use aal::ActionParse;
use aal::MatchParse;
use aal::TableOps;
use common::table::TableType;
use dpd_types::table as dpd_table;

pub mod arp_ipv4;
pub mod attached_subnet_v4;
pub mod attached_subnet_v6;
pub mod mac;
pub mod mcast;
pub mod nat;
pub mod neighbor_ipv6;
pub mod port_ip;
pub mod route_ipv4;
pub mod route_ipv6;
pub mod uplink;

/// Basic statistics about p4 table usage
#[derive(Clone, Debug, Default)]
pub struct TableUsage {
    /// Maximum number of entries in the table
    pub size: u32,
    /// Cached entry count used to check table capacity before an insert.
    pub occupancy: u32,
    /// Total number of entries inserted over time
    pub inserts: u64,
    /// Total number of entries deleted over time
    pub deletes: u64,
    /// Number of entries updated in place over time
    pub updates: u64,
    /// Number of inserts failed due to a collision
    pub collisions: u64,
    /// Number of updates failed due to a missing entry
    pub update_misses: u64,
    /// Number of deletes failed due to a missing entry
    pub delete_misses: u64,
    /// Number of inserts that failed due to space exhaustion
    pub exhaustion: u64,
}

impl TableUsage {
    /// Initialize a TableUsage structure with the provided size
    pub fn new(size: u32) -> TableUsage {
        TableUsage {
            size,
            occupancy: 0,
            inserts: 0,
            deletes: 0,
            updates: 0,
            collisions: 0,
            update_misses: 0,
            delete_misses: 0,
            exhaustion: 0,
        }
    }
}

/// A P4 table.
pub struct Table {
    /// Name of the table
    pub type_: TableType,
    /// Basic capacity and usage statistics
    pub usage: TableUsage,
    /// asic-specific data
    asic_data: asic::Table,
    /// Set if we fail to read the count after a delete or clear error. The
    /// next insert retries the read. If the table looks full and the read
    /// fails again, the insert reports `TableCountUnavailable`.
    occupancy_stale: bool,
}

impl Table {
    /// Allocate a new ASIC table with an empty usage structure
    pub fn new(hdl: &asic::Handle, type_: TableType) -> DpdResult<Self>
    where
        Self: Sized,
    {
        let asic_data = asic::Table::new(hdl, type_)?;
        let size = asic_data.size();
        Ok(Table {
            type_,
            usage: TableUsage::new(size as u32),
            asic_data,
            occupancy_stale: false,
        })
    }

    /// Returns the number of entries the table can hold
    pub fn size(&self) -> u32 {
        self.usage.size
    }

    /// Clear all entries from the table in a single operation
    pub fn clear(&mut self, hdl: &asic::Handle) -> DpdResult<()> {
        if let Err(e) = self.asic_data.clear(hdl) {
            let _ = self.refresh_occupancy(hdl);
            return Err(e.into());
        }
        self.usage.occupancy = 0;
        self.occupancy_stale = false;
        Ok(())
    }

    /// Refresh the cached count from the backend, if supported.
    ///
    /// dpd only decrements the count on a successful delete. If a delete
    /// from a full table frees a slot and returns an error, the stale count
    /// would block the rollback insert. A failed read marks the count
    /// stale for the next insert.
    fn refresh_occupancy(&mut self, hdl: &asic::Handle) -> aal::AsicResult<()> {
        match self.asic_data.occupancy(hdl) {
            Ok(count) => self.usage.occupancy = count,
            Err(aal::AsicError::OperationUnsupported) => (),
            Err(e) => {
                self.occupancy_stale = true;
                return Err(e);
            }
        }
        self.occupancy_stale = false;
        Ok(())
    }

    /// Add an entry to the table.  Attempting to add an entry that already
    /// exists will fail.
    pub fn entry_add<M, A>(
        &mut self,
        hdl: &asic::Handle,
        key: &M,
        data: &A,
    ) -> DpdResult<()>
    where
        M: MatchParse + Hash,
        A: ActionParse,
    {
        let refresh = if self.occupancy_stale {
            self.refresh_occupancy(hdl)
        } else {
            Ok(())
        };
        if self.usage.occupancy >= self.usage.size {
            refresh.map_err(|source| DpdError::TableCountUnavailable {
                table: self.type_.to_string(),
                source: Box::new(source),
            })?;
            self.usage.exhaustion += 1;
            Err(DpdError::TableFull(self.type_.to_string()))
        } else {
            self.asic_data
                .entry_add(hdl, key, data)
                .map_err(|e| {
                    if let aal::AsicError::Exists(_) = e {
                        self.usage.collisions += 1;
                    }
                    e.into()
                })
                .map(|_| {
                    self.usage.occupancy += 1;
                    self.usage.inserts += 1;
                })
        }
    }

    /// Update a single entry in the table.  Attempting to update an entry
    /// that doesn't exist will fail, rather than inserting a new entry.
    pub fn entry_update<M, A>(
        &mut self,
        hdl: &asic::Handle,
        key: &M,
        data: &A,
    ) -> DpdResult<()>
    where
        M: MatchParse + Hash,
        A: ActionParse,
    {
        self.asic_data
            .entry_update(hdl, key, data)
            .map_err(|e| {
                self.usage.update_misses += 1;
                e.into()
            })
            .map(|()| self.usage.updates += 1)
    }

    /// Remove a single entry from the table.
    pub fn entry_del<M>(&mut self, hdl: &asic::Handle, key: &M) -> DpdResult<()>
    where
        M: MatchParse + Hash,
    {
        match self.asic_data.entry_del(hdl, key) {
            Ok(()) => {
                self.usage.occupancy = self.usage.occupancy.saturating_sub(1);
                self.usage.deletes += 1;
                Ok(())
            }
            Err(e) => {
                self.usage.delete_misses += 1;
                if !matches!(e, aal::AsicError::Missing(_)) {
                    let _ = self.refresh_occupancy(hdl);
                }
                Err(e.into())
            }
        }
    }

    /// Ask the ASIC-level code to fetch the table contents from the ASIC's
    /// TCAM/SRAM, and parse it into (M, A) pairs.
    pub fn get_entries<M, A>(
        &self,
        hdl: &asic::Handle,
        from_hardware: bool,
    ) -> DpdResult<Vec<(M, A)>>
    where
        M: MatchParse,
        A: ActionParse,
    {
        self.asic_data
            .get_entries::<M, A>(hdl, from_hardware)
            .map_err(|e| e.into())
    }

    /// Ask the ASIC-level code to fetch the counter data from the ASIC's
    /// TCAM, and parse it into (M, A) pairs.
    pub fn get_counters<M>(
        &self,
        hdl: &asic::Handle,
        force_sync: bool,
    ) -> DpdResult<Vec<(M, aal::CounterData)>>
    where
        M: MatchParse,
    {
        self.asic_data.get_counters::<M>(hdl, force_sync).map_err(|e| e.into())
    }
}

/// Delete every entry in `table` whose key satisfies the `matches` check.
///
/// Collect the matching keys before clearing entries. The table lock is
/// released before the calls to `table_entry_clear`.
fn clear_entries_where<M, A>(
    s: &Switch,
    table: TableType,
    matches: impl Fn(&M) -> bool,
) -> DpdResult<()>
where
    M: MatchParse + Hash + fmt::Display,
    A: ActionParse,
{
    let keys: Vec<M> = s
        .table_get(table)?
        .get_entries::<M, A>(&s.asic_hdl, false)?
        .into_iter()
        .filter_map(|(key, _)| matches(&key).then_some(key))
        .collect();

    keys.iter().try_for_each(|key| {
        debug!(s.log, "clear {table} entry {key}");
        s.table_entry_clear(table, key)
    })
}

pub fn list(switch: &Switch) -> Vec<String> {
    switch.tables.keys().map(|t| t.to_string()).collect()
}

/// Given the name of a table, call into the table-specific code to get the
/// entries stored in the ASIC.
pub fn get_entries(
    switch: &Switch,
    name: String,
    from_hardware: bool,
) -> DpdResult<dpd_table::Table> {
    match TableType::try_from(name.as_str())? {
        TableType::RouteIdxIpv4 => {
            route_ipv4::index_dump(switch, from_hardware)
        }
        TableType::RouteFwdIpv4 => {
            route_ipv4::forward_dump(switch, from_hardware)
        }
        TableType::RouteIdxIpv6 => {
            route_ipv6::index_dump(switch, from_hardware)
        }
        TableType::RouteFwdIpv6 => {
            route_ipv6::forward_dump(switch, from_hardware)
        }
        TableType::NeighborIpv6 => {
            neighbor_ipv6::table_dump(switch, from_hardware)
        }
        TableType::ArpIpv4 => arp_ipv4::table_dump(switch, from_hardware),
        TableType::NatIngressIpv4 => {
            nat::table_dump::<Ipv4Addr>(switch, from_hardware)
        }
        TableType::NatIngressIpv6 => {
            nat::table_dump::<Ipv6Addr>(switch, from_hardware)
        }
        TableType::AttachedSubnetIpv4 => {
            attached_subnet_v4::table_dump(switch, from_hardware)
        }
        TableType::AttachedSubnetIpv6 => {
            attached_subnet_v6::table_dump(switch, from_hardware)
        }
        TableType::PortAddrIpv4 => {
            port_ip::ipv4_table_dump(switch, from_hardware)
        }
        TableType::PortAddrIpv6 => {
            port_ip::ipv6_table_dump(switch, from_hardware)
        }
        TableType::PortMacAddress => mac::table_dump(switch, from_hardware),
        TableType::UplinkEgress => {
            uplink::egress_table_dump(switch, from_hardware)
        }
        TableType::UplinkIngress => {
            uplink::ingress_table_dump(switch, from_hardware)
        }
        TableType::McastIpv6 => {
            mcast::mcast_replication::ipv6_table_dump(switch, from_hardware)
        }
        TableType::McastIpv4SrcFilter => {
            mcast::mcast_src_filter::ipv4_table_dump(switch, from_hardware)
        }
        TableType::McastIpv6SrcFilter => {
            mcast::mcast_src_filter::ipv6_table_dump(switch, from_hardware)
        }
        TableType::McastIpv4AnySource => {
            mcast::mcast_src_filter::any_ipv4_table_dump(switch, from_hardware)
        }
        TableType::McastIpv6AnySource => {
            mcast::mcast_src_filter::any_ipv6_table_dump(switch, from_hardware)
        }
        TableType::NatIngressIpv4Mcast => {
            mcast::mcast_nat::ipv4_table_dump(switch, from_hardware)
        }
        TableType::NatIngressIpv6Mcast => {
            mcast::mcast_nat::ipv6_table_dump(switch, from_hardware)
        }
        TableType::RouteIpv4Mcast => {
            mcast::mcast_route::ipv4_table_dump(switch, from_hardware)
        }
        TableType::RouteIpv6Mcast => {
            mcast::mcast_route::ipv6_table_dump(switch, from_hardware)
        }
        TableType::PortMacAddressMcast => {
            mac::mcast_table_dump(switch, from_hardware)
        }
        TableType::McastEgressDecapPorts => {
            mcast::mcast_egress::bitmap_table_dump(switch, from_hardware)
        }
        TableType::McastEgressPortMapping => {
            mcast::mcast_egress::port_mapping_table_dump(switch, from_hardware)
        }
        x => Err(DpdError::Other(format!(
            "table {x} has no associated table entries"
        ))),
    }
}

/// Given the name of a table, call into the table-specific code to get the
/// counter data stored in the ASIC.
pub fn get_counters(
    switch: &Switch,
    force_sync: bool,
    name: String,
) -> DpdResult<Vec<dpd_table::TableCounterEntry>> {
    match TableType::try_from(name.as_str())? {
        TableType::RouteIdxIpv4 => {
            route_ipv4::index_counter_fetch(switch, force_sync)
        }
        TableType::RouteFwdIpv4 => {
            route_ipv4::forward_counter_fetch(switch, force_sync)
        }
        TableType::RouteIdxIpv6 => {
            route_ipv6::index_counter_fetch(switch, force_sync)
        }
        TableType::RouteFwdIpv6 => {
            route_ipv6::forward_counter_fetch(switch, force_sync)
        }
        TableType::NeighborIpv6 => {
            neighbor_ipv6::counter_fetch(switch, force_sync)
        }
        TableType::ArpIpv4 => arp_ipv4::counter_fetch(switch, force_sync),
        TableType::PortMacAddress => mac::counter_fetch(switch, force_sync),
        TableType::NatIngressIpv4 => {
            nat::counter_fetch::<Ipv4Addr>(switch, force_sync)
        }
        TableType::NatIngressIpv6 => {
            nat::counter_fetch::<Ipv6Addr>(switch, force_sync)
        }
        TableType::PortAddrIpv4 => {
            port_ip::ipv4_counter_fetch(switch, force_sync)
        }
        TableType::PortAddrIpv6 => {
            port_ip::ipv6_counter_fetch(switch, force_sync)
        }
        TableType::AttachedSubnetIpv4 => {
            attached_subnet_v4::counter_fetch(switch, force_sync)
        }
        TableType::AttachedSubnetIpv6 => {
            attached_subnet_v6::counter_fetch(switch, force_sync)
        }
        TableType::UplinkEgress => {
            uplink::egress_counter_fetch(switch, force_sync)
        }
        TableType::UplinkIngress => {
            uplink::ingress_counter_fetch(switch, force_sync)
        }
        TableType::McastIpv6 => {
            mcast::mcast_replication::ipv6_counter_fetch(switch, force_sync)
        }
        TableType::McastIpv4SrcFilter => {
            mcast::mcast_src_filter::ipv4_counter_fetch(switch, force_sync)
        }
        TableType::McastIpv6SrcFilter => {
            mcast::mcast_src_filter::ipv6_counter_fetch(switch, force_sync)
        }
        TableType::McastIpv4AnySource => {
            mcast::mcast_src_filter::any_ipv4_counter_fetch(switch, force_sync)
        }
        TableType::McastIpv6AnySource => {
            mcast::mcast_src_filter::any_ipv6_counter_fetch(switch, force_sync)
        }
        TableType::NatIngressIpv4Mcast => {
            mcast::mcast_nat::ipv4_counter_fetch(switch, force_sync)
        }
        TableType::NatIngressIpv6Mcast => {
            mcast::mcast_nat::ipv6_counter_fetch(switch, force_sync)
        }
        TableType::RouteIpv4Mcast => {
            mcast::mcast_route::ipv4_counter_fetch(switch, force_sync)
        }
        TableType::RouteIpv6Mcast => {
            mcast::mcast_route::ipv6_counter_fetch(switch, force_sync)
        }
        TableType::McastEgressDecapPorts => {
            mcast::mcast_egress::bitmap_counter_fetch(switch, force_sync)
        }
        TableType::McastEgressPortMapping => {
            mcast::mcast_egress::port_mapping_counter_fetch(switch, force_sync)
        }
        TableType::PortMacAddressMcast => {
            mac::mcast_counter_fetch(switch, force_sync)
        }
        x => Err(DpdError::Other(format!(
            "table {x} has no associated counters"
        ))),
    }
}

pub fn init(switch: &mut Switch) -> anyhow::Result<()> {
    debug!(switch.log, "initializing tables");

    for table_type in table::get_table_types() {
        switch.table_add(table_type)?;
    }

    Ok(())
}

#[cfg(all(test, feature = "tofino_stub"))]
mod chaos_tests {
    use std::net::Ipv4Addr;

    use aal_macros::{ActionParse, MatchParse};
    use asic::tofino_stub::CallRange;
    use asic::tofino_stub::table::TableOp;
    use common::network::MacAddr;

    use super::*;
    use crate::config::Config;

    const TABLE: TableType = TableType::ArpIpv4;

    #[derive(MatchParse, Hash)]
    struct MatchKey {
        #[match_xlate(name = "nexthop_ipv4")]
        ip: Ipv4Addr,
    }

    #[derive(ActionParse)]
    enum Action {
        #[action_xlate(name = "rewrite")]
        Rewrite { dst_mac: MacAddr },
    }

    fn key(last_octet: u8) -> MatchKey {
        MatchKey { ip: Ipv4Addr::new(192, 0, 2, last_octet) }
    }

    fn rewrite(last_octet: u8) -> Action {
        Action::Rewrite { dst_mac: MacAddr::new(0x02, 0, 0, 0, 0, last_octet) }
    }

    fn table_switch() -> Switch {
        let log = slog::Logger::root(slog::Discard, slog::o!());
        let mut switch =
            Switch::new(log, "sidecar", Config::default()).unwrap();
        switch.table_add(TABLE).unwrap();
        switch
    }

    fn backend_count(switch: &Switch) -> usize {
        switch
            .table_get(TABLE)
            .unwrap()
            .get_entries::<MatchKey, Action>(&switch.asic_hdl, false)
            .unwrap()
            .len()
    }

    fn is_synthetic(err: &aal::AsicError, op: TableOp) -> bool {
        matches!(err, aal::AsicError::Synthetic(msg) if *msg == op.to_string())
    }

    fn is_count_unavailable(err: &DpdError) -> bool {
        matches!(
            err,
            DpdError::TableCountUnavailable { table, source }
                if *table == TABLE.to_string()
                    && is_synthetic(source, TableOp::Occupancy)
        )
    }

    fn full_table_with_stale_count() -> Switch {
        let switch = table_switch();
        for n in [1, 2] {
            switch.table_entry_set(TABLE, &key(n), &rewrite(n)).unwrap();
        }
        {
            let mut table = switch.table_get(TABLE).unwrap();
            assert_eq!(table.usage.occupancy, 2);
            table.usage.size = table.usage.occupancy;
        }

        switch.asic_hdl.inject_table_faults(
            TABLE,
            TableOp::EntryDelAfterRemove,
            CallRange::nth(1),
        );
        switch.asic_hdl.inject_table_faults(
            TABLE,
            TableOp::Occupancy,
            CallRange::starting_at(1),
        );

        let err = switch.table_entry_del(TABLE, &key(1)).unwrap_err();
        assert!(
            matches!(
                &err,
                DpdError::Switch(e)
                    if is_synthetic(e, TableOp::EntryDelAfterRemove)
            ),
            "{err:?}"
        );
        assert_eq!(backend_count(&switch), 1);

        let table = switch.table_get(TABLE).unwrap();
        assert!(table.occupancy_stale);
        assert_eq!(table.usage.occupancy, table.usage.size);
        drop(table);

        switch
    }

    #[test]
    fn test_stale_count_set_updates_existing_key() {
        let switch = full_table_with_stale_count();

        switch.table_entry_set(TABLE, &key(2), &rewrite(3)).unwrap();

        let table = switch.table_get(TABLE).unwrap();
        assert_eq!(table.usage.updates, 1);
        assert_eq!(table.usage.exhaustion, 0);
        assert!(table.occupancy_stale);
    }

    #[test]
    fn test_stale_count_missing_key_reports_count_error() {
        let switch = full_table_with_stale_count();

        let err =
            switch.table_entry_set(TABLE, &key(1), &rewrite(1)).unwrap_err();
        assert!(is_count_unavailable(&err), "{err:?}");

        let err =
            switch.table_entry_add(TABLE, &key(1), &rewrite(1)).unwrap_err();
        assert!(is_count_unavailable(&err), "{err:?}");

        let table = switch.table_get(TABLE).unwrap();
        assert_eq!(table.usage.exhaustion, 0);
        assert!(table.occupancy_stale);
        drop(table);
        assert_eq!(backend_count(&switch), 1);
    }

    #[test]
    fn test_stale_count_recovers_on_next_add() {
        let switch = full_table_with_stale_count();

        switch.asic_hdl.clear_table_faults(TABLE, TableOp::Occupancy);
        switch.table_entry_set(TABLE, &key(1), &rewrite(1)).unwrap();

        let table = switch.table_get(TABLE).unwrap();
        assert!(!table.occupancy_stale);
        assert_eq!(table.usage.occupancy, 2);
        assert_eq!(table.usage.inserts, 3);
        assert_eq!(table.usage.exhaustion, 0);
        drop(table);
        assert_eq!(backend_count(&switch), 2);
    }

    #[test]
    fn test_clear_error_refreshes_count() {
        let switch = table_switch();
        for n in [1, 2] {
            switch.table_entry_set(TABLE, &key(n), &rewrite(n)).unwrap();
        }
        assert_eq!(switch.table_get(TABLE).unwrap().usage.occupancy, 2);

        switch.asic_hdl.inject_table_faults(
            TABLE,
            TableOp::ClearAfterRemove,
            CallRange::nth(1),
        );

        let err = switch.table_clear(TABLE).unwrap_err();
        assert!(
            matches!(
                &err,
                DpdError::Switch(e)
                    if is_synthetic(e, TableOp::ClearAfterRemove)
            ),
            "{err:?}"
        );

        let occupancy = switch.table_get(TABLE).unwrap().usage.occupancy;
        assert_eq!(occupancy as usize, backend_count(&switch));
        assert_eq!(occupancy, 0);
        assert!(!switch.table_get(TABLE).unwrap().occupancy_stale);
    }
}
