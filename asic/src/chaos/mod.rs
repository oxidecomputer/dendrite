// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use rand::random;
use serde::{Deserialize, Serialize};
use slog::Logger;
use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map};
use std::fmt;
use std::sync::Mutex;
use std::sync::OnceLock;
use tokio::sync::mpsc;

use aal::AsicMulticastOps;
use aal::{
    AsicError, AsicId, AsicOps, AsicResult, Connector, PortHdl, PortUpdate,
    SidecarIdentifiers,
};
use common::ports::{PortFec, PortId, PortMedia, PortPrbsMode, PortSpeed};
use common::table::TableType;

use crate::Identifiers;
pub use crate::faux_fsm::FsmState;
pub use crate::faux_fsm::FsmType;
pub use crate::faux_fsm::PortFsmState;

mod fault;
pub mod table;

pub use fault::CallRange;
use fault::Fault;

const CPU_PORT: u16 = 47;

/// Chaos that happens according to a probability.
#[derive(Default, Debug, Serialize, Deserialize, Copy, Clone)]
pub struct Chaos {
    /// A probability between 0.0 and 1.0
    pub value: f64,
}

impl Chaos {
    /// Create a new chaos value.
    pub fn new(value: f64) -> Self {
        let mut c = Self::default();
        c.set(value);
        c
    }
    /// Set the chaos value. Panics if value is outside the range [0.0, 1.0].
    pub fn set(&mut self, value: f64) {
        if !(0.0..=1.0).contains(&value) {
            panic!("probability out of range");
        }
        self.value = value;
    }

    /// Get the underlying chaos value.
    pub fn get(&self) -> f64 {
        self.value
    }

    /// Return a chaos error according to the underlying probability value.
    pub fn unfurled(&self, log: &Logger, message: &str) -> AsicResult<()> {
        if self.value > random() {
            slog::error!(log, "chaos error: {message}");
            return Err(AsicError::Synthetic(message.into()));
        }
        Ok(())
    }
}

/// A form of chaos that applies to tables.
#[derive(Default, Debug, Serialize, Deserialize, Clone)]
pub struct TableChaos {
    /// Track a set of chaos probabilities keyed by strings.
    pub values: HashMap<TableType, f64>,
}

/// A convenience function for creating chaos tables.
#[macro_export]
macro_rules! table_chaos {
    ( $( ($entry:expr, $prob:expr) ),* ) => {
        TableChaos {
            values: HashMap::from([
                $( ($entry.into(), $prob) ),*
            ])
        }
    }
}

impl TableChaos {
    fn add_tables(&mut self, ids: Vec<TableType>, prob: f64) {
        for id in ids {
            self.values.insert(id, prob);
        }
    }

    /// Create a new chaos table with all known dendrite table identifiers,
    /// assigning each a uniform chaos value.
    pub fn uniform(v: f64) -> Self {
        let mut tc = TableChaos { values: HashMap::new() };

        tc.add_tables(
            vec![
                TableType::RouteIdxIpv4,
                TableType::RouteFwdIpv4,
                TableType::RouteIdxIpv6,
                TableType::RouteFwdIpv6,
                TableType::ArpIpv4,
                TableType::NeighborIpv6,
                TableType::PortMacAddress,
                TableType::PortAddrIpv4,
                TableType::PortAddrIpv6,
                TableType::NatIngressIpv4,
                TableType::NatIngressIpv6,
                TableType::UplinkIngress,
                TableType::UplinkEgress,
                TableType::AttachedSubnetIpv4,
                TableType::AttachedSubnetIpv6,
            ],
            v,
        );
        tc.add_tables(
            vec![
                TableType::RouteIpv4Mcast,
                TableType::RouteIpv6Mcast,
                TableType::McastIpv6,
                TableType::McastIpv4SrcFilter,
                TableType::McastIpv6SrcFilter,
                TableType::McastIpv4AnySource,
                TableType::McastIpv6AnySource,
                TableType::NatIngressIpv4Mcast,
                TableType::NatIngressIpv6Mcast,
                TableType::PortMacAddressMcast,
                TableType::McastEgressDecapPorts,
                TableType::McastEgressPortMapping,
            ],
            v,
        );
        tc
    }

    /// Return a chaos error according to the underlying probability value for
    /// the given table `id`.
    pub fn unfurled(
        &self,
        log: &Logger,
        id: TableType,
        message: &str,
    ) -> AsicResult<()> {
        if let Some(value) = self.values.get(&id)
            && *value > random()
        {
            slog::error!(log, "chaos table error: {message}");
            return Err(AsicError::Synthetic(message.into()));
        }
        Ok(())
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum McOp {
    McPortCount,
    McPortList,
    McPortAdd,
    McPortRemove,
    McGroupCreate,
    McGroupDestroy,
    McGroupsCount,
    McSetMaxNodes,
    McDestroyDetached,
}

impl fmt::Display for McOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::McPortCount => "mc_port_count",
            Self::McPortList => "mc_port_list",
            Self::McPortAdd => "mc_port_add",
            Self::McPortRemove => "mc_port_remove",
            Self::McGroupCreate => "mc_group_create",
            Self::McGroupDestroy => "mc_group_destroy",
            Self::McGroupsCount => "mc_groups_count",
            Self::McSetMaxNodes => "mc_set_max_nodes",
            Self::McDestroyDetached => "mc_destroy_detached",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TableOp {
    EntryAdd,
    EntryUpdate,
    EntryDel,
    EntryList,
    /// Remove the entry, then fail. The SDE can report an error for a delete
    /// that already took effect, and rollback has to restore that entry.
    EntryDelAfterRemove,
    /// Fail the entry-count read that dpd uses to resync its cached count.
    Occupancy,
    /// Clear the table, then fail, like `EntryDelAfterRemove` for clearings.
    ClearAfterRemove,
}

impl fmt::Display for TableOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EntryAdd => "table_entry_add",
            Self::EntryUpdate => "table_entry_update",
            Self::EntryDel => "table_entry_del",
            Self::EntryList => "table_entry_list",
            Self::EntryDelAfterRemove => "table_entry_del_after_remove",
            Self::Occupancy => "table_occupancy",
            Self::ClearAfterRemove => "table_clear_after_remove",
        })
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AsicMulticastConfig {
    pub mc_port_count: Chaos,
    pub mc_port_add: Chaos,
    pub mc_port_remove: Chaos,
    pub mc_group_create: Chaos,
    pub mc_group_destroy: Chaos,
    pub mc_groups_count: Chaos,
    pub mc_set_max_nodes: Chaos,
    #[serde(default)]
    pub mc_port_list: Chaos,
    #[serde(default)]
    pub mc_destroy_detached: Chaos,
    #[serde(default)]
    pub faults: BTreeMap<McOp, CallRange>,
    #[serde(default)]
    pub unsupported: BTreeSet<McOp>,
}

impl AsicMulticastConfig {
    fn chaos(&self, op: McOp) -> &Chaos {
        match op {
            McOp::McPortCount => &self.mc_port_count,
            McOp::McPortList => &self.mc_port_list,
            McOp::McPortAdd => &self.mc_port_add,
            McOp::McPortRemove => &self.mc_port_remove,
            McOp::McGroupCreate => &self.mc_group_create,
            McOp::McGroupDestroy => &self.mc_group_destroy,
            McOp::McGroupsCount => &self.mc_groups_count,
            McOp::McSetMaxNodes => &self.mc_set_max_nodes,
            McOp::McDestroyDetached => &self.mc_destroy_detached,
        }
    }
}

/// The chaos ASIC config contains chaos values for each ASIC operation.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AsicConfig {
    pub radix: usize,
    pub port_get_media: Chaos,
    pub port_get_link_up: Chaos,
    pub port_to_asic_id: Chaos,
    pub asic_id_to_port: Chaos,
    pub port_get_lane_cnt: Chaos,
    pub port_kr_get: Chaos,
    pub port_kr_set: Chaos,
    pub port_autoneg_get: Chaos,
    pub port_autoneg_set: Chaos,
    pub port_enable_get: Chaos,
    pub port_enable_set: Chaos,
    pub port_prbs_set: Chaos,
    pub port_prbs_get_err: Chaos,
    pub port_add: Chaos,
    pub port_delete: Chaos,
    pub register_port_update_handler: Chaos,
    pub connector_avail_channels: Chaos,
    pub get_sidecar_identifiers: Chaos,
    pub table_new: TableChaos,
    pub table_clear: TableChaos,
    pub table_default_set: TableChaos,
    pub table_entry_add: TableChaos,
    pub table_entry_update: TableChaos,
    pub table_entry_del: TableChaos,
    pub mc_config: AsicMulticastConfig,
}

impl AsicConfig {
    /// The uniform chaos config applies a uniform underlying probability to each
    /// chaos value.
    pub fn uniform(radix: usize, v: f64) -> Self {
        Self {
            radix,
            port_get_media: Chaos::new(v),
            port_get_link_up: Chaos::new(v),
            port_to_asic_id: Chaos::new(v),
            asic_id_to_port: Chaos::new(v),
            port_get_lane_cnt: Chaos::new(v),
            port_kr_get: Chaos::new(v),
            port_kr_set: Chaos::new(v),
            port_autoneg_get: Chaos::new(v),
            port_autoneg_set: Chaos::new(v),
            port_enable_get: Chaos::new(v),
            port_enable_set: Chaos::new(v),
            port_prbs_set: Chaos::new(v),
            port_prbs_get_err: Chaos::new(v),
            port_add: Chaos::new(v),
            port_delete: Chaos::new(v),
            register_port_update_handler: Chaos::new(v),
            connector_avail_channels: Chaos::new(v),
            get_sidecar_identifiers: Chaos::new(v),
            table_new: TableChaos::uniform(v),
            table_clear: TableChaos::uniform(v),
            table_default_set: TableChaos::uniform(v),
            table_entry_add: TableChaos::uniform(v),
            table_entry_update: TableChaos::uniform(v),
            table_entry_del: TableChaos::uniform(v),
            mc_config: AsicMulticastConfig {
                mc_port_count: Chaos::new(v),
                mc_port_add: Chaos::new(v),
                mc_port_remove: Chaos::new(v),
                mc_group_create: Chaos::new(v),
                mc_group_destroy: Chaos::new(v),
                mc_groups_count: Chaos::new(v),
                mc_set_max_nodes: Chaos::new(v),
                mc_port_list: Chaos::new(v),
                mc_destroy_detached: Chaos::new(v),
                faults: BTreeMap::new(),
                unsupported: BTreeSet::new(),
            },
        }
    }

    /// The uniform get chaos config applies a uniform underlying probability to
    /// each ASIC getter function. Setter functions are initialized with a
    /// default Chaos config that fails with probability zero.
    pub fn uniform_get(radix: usize, v: f64) -> Self {
        Self {
            radix,
            port_get_media: Chaos::new(v),
            port_get_link_up: Chaos::new(v),
            port_to_asic_id: Chaos::new(v),
            asic_id_to_port: Chaos::new(v),
            port_get_lane_cnt: Chaos::new(v),
            port_kr_get: Chaos::new(v),
            port_autoneg_get: Chaos::new(v),
            port_enable_get: Chaos::new(v),
            connector_avail_channels: Chaos::new(v),
            get_sidecar_identifiers: Chaos::new(v),
            mc_config: AsicMulticastConfig {
                mc_port_count: Chaos::new(v),
                mc_groups_count: Chaos::new(v),
                mc_port_list: Chaos::new(v),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// The uniform get chaos config applies a uniform underlying probability to
    /// each ASIC setter function. Getter functions are initialized with a
    /// default Chaos config that fails with probability zero.
    pub fn uniform_set(radix: usize, v: f64) -> Self {
        Self {
            radix,
            port_kr_set: Chaos::new(v),
            port_autoneg_set: Chaos::new(v),
            port_enable_set: Chaos::new(v),
            port_prbs_set: Chaos::new(v),
            port_prbs_get_err: Chaos::new(v),
            port_add: Chaos::new(v),
            port_delete: Chaos::new(v),
            // TODO this can cause dpd to fail to start
            //table_clear: TableChaos::uniform(v),
            table_default_set: TableChaos::uniform(v),
            table_entry_add: TableChaos::uniform(v),
            table_entry_update: TableChaos::uniform(v),
            table_entry_del: TableChaos::uniform(v),
            mc_config: AsicMulticastConfig {
                mc_port_add: Chaos::new(v),
                mc_port_remove: Chaos::new(v),
                mc_group_create: Chaos::new(v),
                mc_group_destroy: Chaos::new(v),
                mc_set_max_nodes: Chaos::new(v),
                mc_destroy_detached: Chaos::new(v),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

/// Stats object for the chaos ASIC.
#[derive(Clone, Copy, Debug, Default)]
pub struct AsicLinkStats {}

impl AsicLinkStats {
    /// Create new link stats to track the provided link.
    pub fn new(_: PortId, _: u8) -> Self {
        Self {}
    }

    /// Generate a vector of Oximeter Samples, capturing all our metrics
    pub fn get_samples(
        &self,
        _name: &impl oximeter::Target,
    ) -> AsicResult<Vec<oximeter::Sample>> {
        Ok(vec![])
    }

    /// Update statistics.
    pub fn update_stats(
        &mut self,
        _hdl: &Handle,
        _port: PortHdl,
        _fsm_stats: &crate::FsmStats,
    ) -> AsicResult<()> {
        Ok(())
    }

    /// Number of stats per link.
    pub fn stats_per_link() -> usize {
        0
    }
}

/// Chaos ports are simple, they just track whether or not they are enabled.
pub struct Port {
    pub enabled: bool,
}

/// A hanlde for a chaos asic.
pub struct Handle {
    ports: Mutex<HashMap<PortHdl, Port>>,
    mc_groups: Mutex<BTreeMap<u16, BTreeSet<AsicId>>>,
    mc_faults: Mutex<BTreeMap<McOp, Fault>>,
    table_faults: Mutex<BTreeMap<(TableType, TableOp), Fault>>,
    config: AsicConfig,
    log: Logger,
    updates: OnceLock<mpsc::UnboundedSender<PortUpdate>>,
}

impl Handle {
    /// Create a new chaos ASIC with the provided logger and config.
    pub fn new(log: &Logger, config: &AsicConfig) -> AsicResult<Self> {
        Ok(Handle {
            ports: Mutex::new(HashMap::new()),
            mc_groups: Mutex::new(BTreeMap::new()),
            mc_faults: Mutex::new(
                config
                    .mc_config
                    .faults
                    .iter()
                    .map(|(&op, &range)| (op, Fault::new(range)))
                    .collect(),
            ),
            table_faults: Mutex::new(BTreeMap::new()),
            config: config.clone(),
            log: log.clone(),
            updates: OnceLock::new(),
        })
    }
    /// Chaos ASICs always report as a model.
    pub fn is_model(&self) -> bool {
        true
    }

    /// Chaos ASIC finisher is a no-op.
    pub fn fini(&self) {}
}

/// A convenience macro for unfurling chaos. The $name should be a regular
/// `Chaos` member of [`AsicConfig`]. The `handle` is a [`Handle`] object.
macro_rules! unfurl {
    ($handle:ident, $name:ident) => {
        $handle.config.$name.unfurled(&$handle.log, stringify!($name))?
    };
}
pub(crate) use unfurl;

/// A convenience macro for unfurling tabular chaos. The $name should be a
/// `TableChaos` member of [`AsicConfig`]. The `handle` is a [`Handle`] object.
macro_rules! table_unfurl {
    ($handle:ident, $id: expr, $name:ident) => {
        $handle.config.$name.unfurled(&$handle.log, $id, stringify!($name))?
    };
}
pub(crate) use table_unfurl;

impl AsicMulticastOps for Handle {
    fn mc_domains(&self) -> Vec<u16> {
        self.mc_groups.lock().unwrap().keys().copied().collect()
    }

    fn mc_port_count(&self, group_id: u16) -> AsicResult<usize> {
        self.check_mc_fault(McOp::McPortCount)?;
        let groups = self.mc_groups.lock().unwrap();
        get_mc_group(&groups, group_id).map(BTreeSet::len)
    }

    fn mc_port_list(&self, group_id: u16) -> AsicResult<Vec<AsicId>> {
        self.check_mc_fault(McOp::McPortList)?;
        let groups = self.mc_groups.lock().unwrap();
        get_mc_group(&groups, group_id)
            .map(|ports| ports.iter().copied().collect())
    }

    fn mc_port_add(
        &self,
        group_id: u16,
        port: u16,
        _rid: u16,
        _level1_excl_id: u16,
    ) -> AsicResult<()> {
        self.check_mc_fault(McOp::McPortAdd)?;
        let mut groups = self.mc_groups.lock().unwrap();
        if get_mc_group_mut(&mut groups, group_id)?.insert(port) {
            Ok(())
        } else {
            Err(AsicError::Exists(format!(
                "port {port} already in multicast group {group_id}"
            )))
        }
    }

    fn mc_port_remove(&self, group_id: u16, port: u16) -> AsicResult<()> {
        self.check_mc_fault(McOp::McPortRemove)?;
        let mut groups = self.mc_groups.lock().unwrap();
        if get_mc_group_mut(&mut groups, group_id)?.remove(&port) {
            Ok(())
        } else {
            Err(AsicError::Missing(format!(
                "port {port} not in multicast group {group_id}"
            )))
        }
    }

    fn mc_group_create(&self, group_id: u16) -> AsicResult<()> {
        self.check_mc_fault(McOp::McGroupCreate)?;
        match self.mc_groups.lock().unwrap().entry(group_id) {
            btree_map::Entry::Vacant(entry) => {
                entry.insert(BTreeSet::new());
                Ok(())
            }
            btree_map::Entry::Occupied(_) => Err(AsicError::Exists(format!(
                "multicast group {group_id} already exists"
            ))),
        }
    }

    fn mc_group_destroy(&self, group_id: u16) -> AsicResult<()> {
        self.check_mc_fault(McOp::McGroupDestroy)?;
        match self.mc_groups.lock().unwrap().remove(&group_id) {
            Some(_) => Ok(()),
            None => Err(missing_mc_group(group_id)),
        }
    }

    fn mc_destroy_detached(&self, group_id: u16) -> AsicResult<()> {
        self.check_mc_fault(McOp::McDestroyDetached)?;
        let groups = self.mc_groups.lock().unwrap();
        get_mc_group(&groups, group_id).map(|_| ())
    }

    fn mc_groups_count(&self) -> AsicResult<usize> {
        self.check_mc_fault(McOp::McGroupsCount)?;
        Ok(self.mc_groups.lock().unwrap().len())
    }

    fn mc_set_max_nodes(
        &self,
        _max_nodes: u32,
        _max_link_aggregated_nodes: u32,
    ) -> AsicResult<()> {
        self.check_mc_fault(McOp::McSetMaxNodes)
    }
}

impl AsicOps for Handle {
    fn port_get_media(&self, port_hdl: PortHdl) -> AsicResult<PortMedia> {
        unfurl!(self, port_get_media);
        Ok(match port_hdl.connector {
            Connector::CPU => PortMedia::CPU,
            Connector::QSFP(_) => PortMedia::Copper,
        })
    }

    fn port_get_link_up(&self, _port_hdl: PortHdl) -> AsicResult<bool> {
        unfurl!(self, port_get_link_up);
        Ok(true)
    }

    fn port_to_asic_id(&self, port_hdl: PortHdl) -> AsicResult<AsicId> {
        unfurl!(self, port_to_asic_id);
        Ok(match port_hdl.connector {
            Connector::CPU => CPU_PORT,
            Connector::QSFP(n) => n as AsicId,
        })
    }

    fn asic_id_to_port(&self, asic_id: AsicId) -> AsicResult<PortHdl> {
        unfurl!(self, asic_id_to_port);
        Ok(match asic_id {
            CPU_PORT => PortHdl::new(Connector::CPU, 0),
            n => PortHdl::new(Connector::QSFP(n as u32), 0),
        })
    }

    fn port_get_lane_cnt(&self, _port_hdl: PortHdl) -> AsicResult<u8> {
        unfurl!(self, port_get_lane_cnt);
        Ok(1)
    }

    fn port_enable_get(&self, port_hdl: PortHdl) -> AsicResult<bool> {
        unfurl!(self, port_enable_get);
        let ports = self.ports.lock().unwrap();
        Ok(get_port(&ports, port_hdl)?.enabled)
    }

    fn port_enable_set(&self, port_hdl: PortHdl, val: bool) -> AsicResult<()> {
        unfurl!(self, port_enable_set);
        let mut ports = self.ports.lock().unwrap();
        get_port_mut(&mut ports, port_hdl)?.enabled = val;

        let Some(chan) = self.updates.get() else {
            return Ok(());
        };

        let asic_port_id = self.port_to_asic_id(port_hdl)?;
        let r1 = chan.send(PortUpdate::Enable { asic_port_id, enabled: val });
        let r2 = chan.send(PortUpdate::LinkUp { asic_port_id, linkup: val });

        if r1.is_err() || r2.is_err() {
            return Err(AsicError::Internal(
                "PortUpdate tx failed. That rx chan should never be dropped."
                    .to_string(),
            ));
        }

        Ok(())
    }

    fn port_kr_get(&self, _port_hdl: PortHdl) -> AsicResult<bool> {
        unfurl!(self, port_kr_get);
        Ok(false)
    }

    fn port_kr_set(&self, _port_hdl: PortHdl, _kr: bool) -> AsicResult<()> {
        unfurl!(self, port_kr_set);
        Ok(())
    }

    fn port_autoneg_get(&self, _port_hdl: PortHdl) -> AsicResult<bool> {
        unfurl!(self, port_autoneg_get);
        Ok(false)
    }

    fn port_autoneg_set(
        &self,
        _port_hdl: PortHdl,
        _an: bool,
    ) -> AsicResult<()> {
        unfurl!(self, port_autoneg_set);
        Ok(())
    }

    fn port_tx_eq_set(
        &self,
        _port_hdl: PortHdl,
        _settings: &common::ports::TxEq,
    ) -> AsicResult<()> {
        Ok(())
    }

    fn port_prbs_set(
        &self,
        _port_hdl: PortHdl,
        _mode: PortPrbsMode,
    ) -> AsicResult<()> {
        unfurl!(self, port_prbs_set);
        Ok(())
    }

    fn port_prbs_get_err(
        &self,
        _port_hdl: PortHdl,
        _ms: u32,
    ) -> AsicResult<Vec<u32>> {
        unfurl!(self, port_prbs_get_err);
        Ok(Vec::new())
    }

    fn port_add(
        &self,
        connector: Connector,
        _lane: Option<u8>,
        _speed: PortSpeed,
        _fec: PortFec,
    ) -> AsicResult<(PortHdl, AsicId)> {
        unfurl!(self, port_add);
        let mut ports = self.ports.lock().unwrap();
        // Each switch port / connector only supports a single channel, and so a
        // maximum of a single logical MAC. Convert the connector to a PortHdl,
        // and use it as before.
        let port_hdl = PortHdl::new(connector, 0);
        if ports.contains_key(&port_hdl) {
            return Err(AsicError::Exists(format!("port {port_hdl} exists")));
        }
        ports.insert(port_hdl, Port { enabled: true });
        self.port_to_asic_id(port_hdl).map(|id| (port_hdl, id))
    }

    fn port_delete(&self, port_hdl: PortHdl) -> AsicResult<()> {
        unfurl!(self, port_delete);
        let mut ports = self.ports.lock().unwrap();
        if !ports.contains_key(&port_hdl) {
            return Err(AsicError::Missing("no such port".to_string()));
        }
        ports.remove(&port_hdl);
        Ok(())
    }

    fn register_port_update_handler(
        &self,
        tx_channel: mpsc::UnboundedSender<PortUpdate>,
    ) -> AsicResult<()> {
        unfurl!(self, register_port_update_handler);
        if self.updates.set(tx_channel).is_err() {
            return Err(AsicError::Exists(
                "This port already has an update handler".to_string(),
            ));
        }
        Ok(())
    }

    fn get_connectors(&self) -> Vec<Connector> {
        let mut result = vec![Connector::CPU];
        for i in 1..self.config.radix + 1 {
            result.push(Connector::QSFP(i as u32));
        }
        result
    }

    fn connector_avail_channels(
        &self,
        _connector: Connector,
    ) -> AsicResult<Vec<u8>> {
        unfurl!(self, connector_avail_channels);
        Ok(vec![0])
    }

    fn get_sidecar_identifiers(&self) -> AsicResult<impl SidecarIdentifiers> {
        unfurl!(self, get_sidecar_identifiers);
        Ok(Identifiers {
            fuse: Some(crate::faux_fuse_data()),
            ..Default::default()
        })
    }
}

fn get_port(
    port_state: &HashMap<PortHdl, Port>,
    port_hdl: PortHdl,
) -> AsicResult<&Port> {
    match port_state.get(&port_hdl) {
        Some(p) => Ok(p),
        None => Err(AsicError::InvalidArg("no such port".to_string())),
    }
}

fn get_port_mut(
    port_state: &mut HashMap<PortHdl, Port>,
    port_hdl: PortHdl,
) -> AsicResult<&mut Port> {
    match port_state.get_mut(&port_hdl) {
        Some(p) => Ok(p),
        None => Err(AsicError::InvalidArg("no such port".to_string())),
    }
}

fn missing_mc_group(group_id: u16) -> AsicError {
    AsicError::Missing(format!("no such multicast group: {group_id}"))
}

fn get_mc_group(
    groups: &BTreeMap<u16, BTreeSet<AsicId>>,
    group_id: u16,
) -> AsicResult<&BTreeSet<AsicId>> {
    groups.get(&group_id).ok_or_else(|| missing_mc_group(group_id))
}

fn get_mc_group_mut(
    groups: &mut BTreeMap<u16, BTreeSet<AsicId>>,
    group_id: u16,
) -> AsicResult<&mut BTreeSet<AsicId>> {
    groups.get_mut(&group_id).ok_or_else(|| missing_mc_group(group_id))
}
