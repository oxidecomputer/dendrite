// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::OnceLock;

use common::table::TableType;
use slog::{info, o};
use tokio::sync::mpsc;

use crate::Identifiers;
use crate::tofino_common::*;
use crate::tofino_stub::mcast::McGroupData;
use crate::tofino_stub::mcast::McOp;
use crate::tofino_stub::table::TableOp;
use aal::AsicMulticastOps;
use aal::{
    AsicError, AsicOps, AsicResult, Connector, PortHdl, PortUpdate,
    SidecarIdentifiers,
};
use common::ports::{PortFec, PortId, PortMedia, PortPrbsMode, PortSpeed};

pub use crate::faux_fsm::FsmState;
pub use crate::faux_fsm::FsmType;
pub use crate::faux_fsm::PortFsmState;

pub mod chaos;
mod fault;
pub mod mcast;
pub mod ports;
pub mod table;

pub use chaos::AsicConfig;
pub use fault::CallRange;

use fault::Fault;

pub struct StubHandle {
    rt: BfRt,
    log: slog::Logger,
    phys_ports: Mutex<ports::PortData>,
    port_state: Mutex<BTreeMap<PortHdl, ports::StubPort>>,
    mc_data: Mutex<mcast::McGroupData>,
    update_tx: OnceLock<mpsc::UnboundedSender<PortUpdate>>,
    chaos_config: chaos::AsicConfig,
    table_faults: Mutex<BTreeMap<(TableType, TableOp), Fault>>,
    mc_faults: Mutex<BTreeMap<McOp, Fault>>,
}

impl StubHandle {
    pub fn new(
        log: &slog::Logger,
        chaos_config: &AsicConfig,
    ) -> AsicResult<Self> {
        let p4_dir = get_p4_dir()?;
        let rt = BfRt::init(&p4_dir)?;
        let phys_ports = Mutex::new(ports::init()?);
        let port_state = Mutex::new(BTreeMap::new());
        let log = log.new(o!());
        let mc_faults = Mutex::new(
            chaos_config
                .mc_config
                .faults
                .iter()
                .map(|(&op, &range)| (op, Fault::new(range)))
                .collect(),
        );

        Ok(StubHandle {
            rt,
            log,
            phys_ports,
            port_state,
            mc_data: Mutex::new(McGroupData::default()),
            table_faults: Mutex::new(BTreeMap::new()),
            mc_faults,
            chaos_config: chaos_config.clone(),
            update_tx: OnceLock::new(),
        })
    }

    pub fn is_model(&self) -> bool {
        true
    }

    pub fn fini(&self) {}
}

// Statistics collected for a single port for Oximeter
#[derive(Clone, Copy, Debug)]
pub struct AsicLinkStats {}

impl AsicLinkStats {
    pub fn new(_: PortId, _: u8) -> Self {
        Self {}
    }
}

// All stub ASICs will identify themselves with this static UUID.
const SIDECAR_UUID: &str = "4e5ce3a7-e6c3-6fa6-b03c-869c8fd595d0";

impl AsicLinkStats {
    // Generate a vector of Oximeter Samples, capturing all our metrics
    pub fn get_samples(
        &self,
        _name: &impl oximeter::Target,
    ) -> AsicResult<Vec<oximeter::Sample>> {
        Ok(vec![])
    }

    pub fn update_stats(
        &mut self,
        _hdl: &StubHandle,
        _port: PortHdl,
        _fsm_stats: &crate::FsmStats,
    ) -> AsicResult<()> {
        Ok(())
    }

    pub fn stats_per_link() -> usize {
        0
    }
}

impl AsicMulticastOps for StubHandle {
    fn mc_domains(&self) -> Vec<u16> {
        self.mc_data.lock().unwrap().domains()
    }

    fn mc_port_count(&self, group_id: u16) -> AsicResult<usize> {
        self.check_mc_fault(McOp::McPortCount)?;
        self.mc_data
            .lock()
            .unwrap()
            .domain_port_list(group_id)
            .map(|ports| ports.len())
    }

    fn mc_port_list(&self, group_id: u16) -> AsicResult<Vec<u16>> {
        self.check_mc_fault(McOp::McPortList)?;
        self.mc_data.lock().unwrap().domain_port_list(group_id)
    }

    fn mc_port_add(
        &self,
        group_id: u16,
        port: u16,
        rid: u16,
        level1_excl_id: u16,
    ) -> AsicResult<()> {
        info!(self.log, "adding port {port} to multicast group {group_id}");
        self.check_mc_fault(McOp::McPortAdd)?;
        self.mc_data.lock().unwrap().domain_port_add(
            group_id,
            port,
            rid,
            level1_excl_id,
        )
    }

    fn mc_port_remove(&self, group_id: u16, port: u16) -> AsicResult<()> {
        info!(self.log, "removing port {port} from multicast group {group_id}");
        self.check_mc_fault(McOp::McPortRemove)?;
        self.mc_data.lock().unwrap().domain_port_remove(group_id, port)
    }

    fn mc_group_create(&self, group_id: u16) -> AsicResult<()> {
        info!(self.log, "creating multicast group {group_id}");
        self.check_mc_fault(McOp::McGroupCreate)?;
        self.mc_data.lock().unwrap().domain_create(group_id)
    }

    fn mc_group_destroy(&self, group_id: u16) -> AsicResult<()> {
        info!(self.log, "destroying multicast group {group_id}");
        self.check_mc_fault(McOp::McGroupDestroy)?;
        self.mc_data.lock().unwrap().domain_destroy(group_id)
    }

    fn mc_destroy_detached(&self, group_id: u16) -> AsicResult<()> {
        self.check_mc_fault(McOp::McDestroyDetached)?;
        self.mc_data.lock().unwrap().domain_port_list(group_id).map(|_| ())
    }

    fn mc_groups_count(&self) -> AsicResult<usize> {
        info!(self.log, "number of multicast groups");
        self.check_mc_fault(McOp::McGroupsCount)?;
        Ok(self.mc_data.lock().unwrap().domains_count())
    }

    fn mc_set_max_nodes(
        &self,
        max_nodes: u32,
        max_link_aggregated_nodes: u32,
    ) -> AsicResult<()> {
        info!(
            self.log,
            "setting max nodes to {} and max link aggregated nodes to {}",
            max_nodes,
            max_link_aggregated_nodes
        );
        self.check_mc_fault(McOp::McSetMaxNodes)?;
        self.mc_data
            .lock()
            .unwrap()
            .set_max_nodes(max_nodes, max_link_aggregated_nodes)
    }
}

impl AsicOps for StubHandle {
    fn port_get_media(&self, port_hdl: PortHdl) -> AsicResult<PortMedia> {
        chaos::unfurl!(self, port_get_media);
        ports::get_media(self, port_hdl)
    }

    fn port_get_lane_cnt(&self, port_hdl: PortHdl) -> AsicResult<u8> {
        chaos::unfurl!(self, port_get_lane_cnt);
        ports::get_lane_cnt(self, port_hdl)
    }

    fn port_get_link_up(&self, port_hdl: PortHdl) -> AsicResult<bool> {
        chaos::unfurl!(self, port_get_link_up);
        ports::get_link_up(self, port_hdl)
    }

    fn port_to_asic_id(&self, port_hdl: PortHdl) -> AsicResult<u16> {
        chaos::unfurl!(self, port_to_asic_id);
        ports::to_asic_id(self, port_hdl)
    }

    fn asic_id_to_port(&self, asic_id: u16) -> AsicResult<PortHdl> {
        chaos::unfurl!(self, asic_id_to_port);
        ports::from_asic_id(self, asic_id)
    }

    fn port_enable_get(&self, port_hdl: PortHdl) -> AsicResult<bool> {
        chaos::unfurl!(self, port_enable_get);
        ports::get_enable(self, port_hdl)
    }

    fn port_enable_set(&self, port_hdl: PortHdl, val: bool) -> AsicResult<()> {
        chaos::unfurl!(self, port_enable_set);
        ports::set_enable(self, port_hdl, val)
    }

    fn port_kr_get(&self, port_hdl: PortHdl) -> AsicResult<bool> {
        chaos::unfurl!(self, port_kr_get);
        ports::get_kr_mode(self, port_hdl)
    }

    fn port_kr_set(&self, port_hdl: PortHdl, kr: bool) -> AsicResult<()> {
        info!(self.log, "setting kr on port {} to {}", port_hdl, kr);
        chaos::unfurl!(self, port_kr_set);
        ports::set_kr_mode(self, port_hdl, kr)
    }

    fn port_autoneg_get(&self, port_hdl: PortHdl) -> AsicResult<bool> {
        chaos::unfurl!(self, port_autoneg_get);
        ports::get_autoneg_mode(self, port_hdl)
    }

    fn port_autoneg_set(&self, port_hdl: PortHdl, an: bool) -> AsicResult<()> {
        info!(self.log, "setting autoneg on port {} to {}", port_hdl, an);
        chaos::unfurl!(self, port_autoneg_set);
        ports::set_autoneg_mode(self, port_hdl, an)
    }

    fn port_tx_eq_set(
        &self,
        port_hdl: PortHdl,
        settings: &common::ports::TxEq,
    ) -> AsicResult<()> {
        chaos::unfurl!(self, port_tx_eq_set);
        ports::set_tx_eq(self, port_hdl, *settings)
    }

    fn port_prbs_set(
        &self,
        _port_hdl: PortHdl,
        _mode: PortPrbsMode,
    ) -> AsicResult<()> {
        chaos::unfurl!(self, port_prbs_set);
        Err(AsicError::OperationUnsupported)
    }

    fn port_prbs_get_err(
        &self,
        _port_hdl: PortHdl,
        _ms: u32,
    ) -> AsicResult<Vec<u32>> {
        chaos::unfurl!(self, port_prbs_get_err);
        Err(AsicError::OperationUnsupported)
    }

    fn port_add(
        &self,
        connector: Connector,
        lane: Option<u8>,
        speed: PortSpeed,
        fec: PortFec,
    ) -> AsicResult<(PortHdl, u16)> {
        info!(self.log, "adding port in connector {:?}", connector);
        chaos::unfurl!(self, port_add);
        ports::add_port(self, connector, lane, speed, fec)
    }

    fn port_delete(&self, port_hdl: PortHdl) -> AsicResult<()> {
        info!(self.log, "deleting port {}", port_hdl);
        chaos::unfurl!(self, port_delete);
        ports::delete_port(self, port_hdl)
    }

    fn get_connectors(&self) -> Vec<Connector> {
        let phys_ports = self.phys_ports.lock().unwrap();
        phys_ports.connectors.keys().copied().collect()
    }

    fn connector_avail_channels(
        &self,
        connector: Connector,
    ) -> AsicResult<Vec<u8>> {
        chaos::unfurl!(self, connector_avail_channels);
        let phys_ports = self.phys_ports.lock().unwrap();
        match phys_ports.connectors.get(&connector) {
            Some(connector) => Ok(connector.get_available_channels()),
            None => Err(AsicError::InvalidArg("no such connector".to_string())),
        }
    }

    fn get_sidecar_identifiers(&self) -> AsicResult<impl SidecarIdentifiers> {
        chaos::unfurl!(self, get_sidecar_identifiers);
        Ok(Identifiers {
            id: uuid::Uuid::parse_str(SIDECAR_UUID).unwrap(),
            asic_backend: "tofino_stub".to_string(),
            fab: None,
            lot: None,
            lotnum: None,
            wafer: None,
            wafer_loc: None,
            fuse: Some(crate::faux_fuse_data()),
        })
    }

    fn register_port_update_handler(
        &self,
        tx_channel: mpsc::UnboundedSender<PortUpdate>,
    ) -> AsicResult<()> {
        chaos::unfurl!(self, register_port_update_handler);
        if self.update_tx.set(tx_channel).is_err() {
            return Err(AsicError::Exists(
                "This port already has an update handler".to_string(),
            ));
        }
        Ok(())
    }
}
