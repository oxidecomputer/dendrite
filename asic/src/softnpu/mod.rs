// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::collections::HashMap;
use std::sync::Mutex;

use slog::{Logger, debug, o};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::Identifiers;
pub use crate::faux_fsm::FsmState;
pub use crate::faux_fsm::FsmType;
pub use crate::faux_fsm::PortFsmState;

use aal::AsicMulticastOps;
use aal::{
    AsicError, AsicId, AsicOps, AsicResult, Connector, PortHdl, PortUpdate,
    SidecarIdentifiers,
};
use common::ports::{
    PortFec, PortId, PortMedia, PortPrbsMode, PortSpeed, TxEq,
};

use softnpu_lib::{ManagementRequest, ManagementResponse};

pub mod mcast;
pub mod mgmt;
pub mod table;

const CPU_PORT: u16 = 1000;

/// Asic configuration for a SoftNPU ASIC.
#[derive(Debug)]
pub struct AsicConfig {
    /// The type of managment interface to use for talking to the SoftNPU asic.
    pub softnpu_management: mgmt::SoftnpuManagement,

    /// Path to a Unix domain socket to use in conjunction with
    /// `SoftnpuManagement::UDS`.
    pub uds_path: Option<String>,

    /// The number of front ports.
    pub front_ports: u8,

    /// The number of rear ports.
    pub rear_ports: u8,
}

impl Default for AsicConfig {
    fn default() -> Self {
        Self {
            softnpu_management: mgmt::SoftnpuManagement::UART,
            uds_path: None,
            front_ports: 1,
            rear_ports: 1,
        }
    }
}

pub struct Port {
    pub enabled: bool,
    pub tx_eq: i32,
}

// Statistics collected for a single port for Oximeter
#[derive(Clone, Copy, Debug)]
pub struct AsicLinkStats {}

impl AsicLinkStats {
    pub fn new(_: PortId, _: u8) -> Self {
        Self {}
    }
}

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
        _hdl: &Handle,
        _port: PortHdl,
        _fsm_stats: &crate::FsmStats,
    ) -> AsicResult<()> {
        Ok(())
    }

    pub fn stats_per_link() -> usize {
        0
    }
}

pub struct Handle {
    log: Logger,
    ports: Mutex<HashMap<PortHdl, Port>>,
    pub mgmt_config: mgmt::ManagementConfig,
    update_tx: Mutex<Option<mpsc::UnboundedSender<PortUpdate>>>,
    mc_data: Mutex<mcast::McGroupData>,
}

impl Handle {
    pub fn new(log: &Logger, config: &AsicConfig) -> AsicResult<Self> {
        let log = log.new(o!());

        let mgmt_config = match config.softnpu_management {
            mgmt::SoftnpuManagement::UART => mgmt::ManagementConfig::UART,
            mgmt::SoftnpuManagement::UDS => match &config.uds_path {
                Some(s) => {
                    mgmt::ManagementConfig::UDS { socket_path: s.to_string() }
                }
                None => {
                    return Err(AsicError::InvalidArg(
                        "softnpu unix domain socket missing".to_string(),
                    ));
                }
            },
        };

        Ok(Self {
            log,
            ports: Mutex::new(HashMap::new()),
            mgmt_config,
            update_tx: Mutex::new(None),
            mc_data: Mutex::new(mcast::McGroupData::default()),
        })
    }

    pub fn port_tx_eq_get(&self, port_hdl: PortHdl) -> AsicResult<i32> {
        let ports = self.ports.lock().unwrap();
        Ok(get_port(&ports, port_hdl)?.tx_eq)
    }

    pub fn is_model(&self) -> bool {
        true
    }

    pub fn fini(&self) {}
}

impl AsicMulticastOps for Handle {
    fn mc_domains(&self) -> Vec<u16> {
        let mc_data = self.mc_data.lock().unwrap();
        mc_data.domains()
    }

    fn mc_port_count(&self, group_id: u16) -> AsicResult<usize> {
        let mc_data = self.mc_data.lock().unwrap();
        mc_data.domain_port_count(group_id)
    }

    fn mc_port_list(&self, group_id: u16) -> AsicResult<Vec<u16>> {
        self.mc_data.lock().unwrap().domain_port_list(group_id)
    }

    fn mc_destroy_detached(&self, _group_id: u16) -> AsicResult<()> {
        Ok(())
    }

    fn mc_port_add(
        &self,
        group_id: u16,
        port: u16,
        rid: u16,
        level1_excl_id: u16,
    ) -> AsicResult<()> {
        slog::debug!(
            self.log,
            "adding port to multicast group";
            "port" => port,
            "group_id" => group_id,
            "rid" => rid,
            "level1_excl_id" => level1_excl_id,
        );
        self.mc_data.lock().unwrap().domain_port_add(group_id, port)
    }

    fn mc_port_remove(&self, group_id: u16, port: u16) -> AsicResult<()> {
        slog::debug!(
            self.log,
            "removing port from multicast group";
            "port" => port,
            "group_id" => group_id,
        );
        self.mc_data.lock().unwrap().domain_port_remove(group_id, port)
    }

    fn mc_group_create(&self, group_id: u16) -> AsicResult<()> {
        slog::info!(self.log, "creating multicast group {group_id}");
        let mut mc_data = self.mc_data.lock().unwrap();
        mc_data.domain_create(group_id)
    }

    fn mc_group_destroy(&self, group_id: u16) -> AsicResult<()> {
        slog::info!(self.log, "destroying multicast group {group_id}");
        let mut mc_data = self.mc_data.lock().unwrap();
        mc_data.domain_destroy(group_id)
    }

    fn mc_groups_count(&self) -> AsicResult<usize> {
        let mc_data = self.mc_data.lock().unwrap();
        Ok(mc_data.domains_count())
    }

    fn mc_set_max_nodes(
        &self,
        max_nodes: u32,
        max_link_aggregated_nodes: u32,
    ) -> AsicResult<()> {
        slog::info!(
            self.log,
            "setting max nodes to {max_nodes}, \
             max link aggregated nodes to {max_link_aggregated_nodes}"
        );
        self.mc_data.lock().unwrap().set_max_nodes(max_nodes)
    }
}

impl AsicOps for Handle {
    fn port_get_media(&self, port_hdl: PortHdl) -> AsicResult<PortMedia> {
        Ok(match port_hdl.connector {
            Connector::CPU => PortMedia::CPU,
            Connector::QSFP(_) => PortMedia::Copper,
        })
    }

    fn port_get_link_up(&self, port_hdl: PortHdl) -> AsicResult<bool> {
        let ports = self.ports.lock().unwrap();
        Ok(get_port(&ports, port_hdl)?.enabled)
    }

    fn port_to_asic_id(&self, port_hdl: PortHdl) -> AsicResult<u16> {
        if port_hdl.channel != 0 {
            return Err(AsicError::InvalidArg(
                "softnpu only supports lane 0".into(),
            ));
        }
        Ok(match port_hdl.connector {
            Connector::CPU => CPU_PORT,
            Connector::QSFP(n) => n as u16,
        })
    }

    fn asic_id_to_port(&self, asic_id: AsicId) -> AsicResult<PortHdl> {
        let connector = match asic_id {
            CPU_PORT => Connector::CPU,
            n => Connector::QSFP(n as u32),
        };
        Ok(PortHdl::new(connector, 0))
    }

    fn port_get_lane_cnt(&self, _port_hdl: PortHdl) -> AsicResult<u8> {
        Ok(1)
    }

    fn port_enable_get(&self, port_hdl: PortHdl) -> AsicResult<bool> {
        let ports = self.ports.lock().unwrap();
        Ok(get_port(&ports, port_hdl)?.enabled)
    }

    fn port_enable_set(
        &self,
        port_hdl: PortHdl,
        enabled: bool,
    ) -> AsicResult<()> {
        {
            let mut ports = self.ports.lock().unwrap();
            get_port_mut(&mut ports, port_hdl)?.enabled = enabled;
        }

        // If dpd has registered a callback handler with us, send updates for
        // both enable and link states.
        let asic_port_id = self.port_to_asic_id(port_hdl)?;
        let tx = self.update_tx.lock().unwrap();
        if let Some(tx) = tx.as_ref() {
            // When a port is enabled in SoftNPU, it automatically comes online.
            // When switching between enabled and disabled, we send the main body
            // of dpd the PortUpdate events we would expect to see on real hardware.
            let present =
                PortUpdate::Presence { asic_port_id, presence: enabled };
            let ena = PortUpdate::Enable { asic_port_id, enabled };
            let fsm_state = match enabled {
                false => PortFsmState::Idle,
                true => PortFsmState::LinkUp,
            };
            let fsm = PortUpdate::FSM {
                asic_port_id,
                fsm: FsmType::Port.into(),
                state: fsm_state.into(),
            };
            let link = PortUpdate::LinkUp { asic_port_id, linkup: enabled };

            for event in &[present, ena, fsm, link] {
                if let Err(e) = tx.send(*event) {
                    slog::error!(
                        self.log,
                        "failed to send port update {event:?}: {e:?}"
                    );
                }
            }
        } else {
            debug!(self.log, "no PortUpdate handler registered");
        }
        Ok(())
    }

    fn port_kr_get(&self, _port_hdl: PortHdl) -> AsicResult<bool> {
        Ok(false)
    }

    fn port_kr_set(&self, _port_hdl: PortHdl, _kr: bool) -> AsicResult<()> {
        Ok(())
    }

    fn port_autoneg_get(&self, _port_hdl: PortHdl) -> AsicResult<bool> {
        Ok(false)
    }

    fn port_tx_eq_set(
        &self,
        port_hdl: PortHdl,
        tx_eq: &TxEq,
    ) -> AsicResult<()> {
        let mut ports = self.ports.lock().unwrap();
        get_port_mut(&mut ports, port_hdl)?.tx_eq = tx_eq.main.unwrap_or(0);
        Ok(())
    }

    fn port_autoneg_set(
        &self,
        _port_hdl: PortHdl,
        _an: bool,
    ) -> AsicResult<()> {
        Ok(())
    }

    fn port_prbs_set(
        &self,
        _port_hdl: PortHdl,
        _mode: PortPrbsMode,
    ) -> AsicResult<()> {
        Ok(())
    }

    fn port_prbs_get_err(
        &self,
        _port_hdl: PortHdl,
        _ms: u32,
    ) -> AsicResult<Vec<u32>> {
        Ok(Vec::new())
    }

    fn port_add(
        &self,
        connector: Connector,
        lane: Option<u8>,
        _speed: PortSpeed,
        _fec: PortFec,
    ) -> AsicResult<(PortHdl, u16)> {
        if let Some(link_id) = lane
            && link_id > 0
        {
            return Err(AsicError::InvalidArg(
                "softnpu only supports lane 0".into(),
            ));
        }
        let mut ports = self.ports.lock().unwrap();
        // Each switch port / connector only supports a single channel, and so a
        // maximum of a single logical MAC. Convert the connector to a PortHdl,
        // and use it as before.
        let port_hdl = PortHdl::new(connector, 0);
        if ports.contains_key(&port_hdl) {
            return Err(AsicError::Exists(format!("Port {port_hdl:?} exists")));
        }
        ports.insert(port_hdl, Port { enabled: true, tx_eq: 0 });
        self.port_to_asic_id(port_hdl).map(|id| (port_hdl, id))
    }

    fn port_delete(&self, port_hdl: PortHdl) -> AsicResult<()> {
        let mut ports = self.ports.lock().unwrap();
        if !ports.contains_key(&port_hdl) {
            return Err(AsicError::Missing(format!(
                "Port {port_hdl:?} does not exist"
            )));
        }
        ports.remove(&port_hdl);
        Ok(())
    }

    fn get_connectors(&self) -> Vec<Connector> {
        let response = crate::softnpu::mgmt::read(
            ManagementRequest::RadixRequest,
            &self.mgmt_config,
        );
        // NOTE: propolis responds over the UART in ASCII, due to a guest tty
        // without a raw mode.
        //
        // <https://github.com/oxidecomputer/propolis/blob/77848924fedc3e1439efb055f5459714c2bb322c/lib/propolis/src/hw/virtio/softnpu.rs#L778-L792>
        //
        // NOTE: standalone SoftNPU responds over UDS with a JSON
        // `ManagementResponse`.
        //
        // <https://github.com/oxidecomputer/softnpu/blob/618a149ff169ed8a9c1620a3b1a2410f5cf5d53b/lib/src/lib.rs#L82-L85>
        let radix: u16 = match &self.mgmt_config {
            mgmt::ManagementConfig::UART => response.trim().parse().unwrap(),
            mgmt::ManagementConfig::UDS { .. } => {
                match serde_json::from_str(response.trim()).unwrap() {
                    ManagementResponse::RadixResponse(radix) => radix,
                    other => panic!("unexpected radix response: {other:?}"),
                }
            }
        };

        let mut result = vec![Connector::CPU];
        for i in 1..radix + 1 {
            result.push(Connector::QSFP(i as u32));
        }
        result
    }

    fn connector_avail_channels(
        &self,
        _connector: Connector,
    ) -> AsicResult<Vec<u8>> {
        Ok(vec![0])
    }
    fn get_sidecar_identifiers(&self) -> AsicResult<impl SidecarIdentifiers> {
        Ok(Identifiers {
            id: Uuid::new_v4(),
            asic_backend: "softnpu".to_string(),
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
        let mut tx = self.update_tx.lock().unwrap();
        *tx = Some(tx_channel);
        Ok(())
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
