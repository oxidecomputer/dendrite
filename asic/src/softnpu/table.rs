// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::hash::Hash;

use slog::{error, trace};
use softnpu_lib::{ManagementRequest, TableAdd, TableClear, TableRemove};

use crate::softnpu::Handle;
use aal::{
    ActionParse, AsicError, AsicResult, CounterData, MatchEntryField,
    MatchEntryValue, MatchParse, TableOps, ValueTypes,
};
use common::network::Vni;
use common::table::TableType;

/// Represents a handle to a SoftNPU ASIC table.
///
/// The `type_` member identifies the table and `softnpu_table_name()`
/// maps it to the corresponding path in sidecar-lite.p4.
pub struct Table {
    type_: TableType,
    implemented: bool,
    size: usize,
}

impl Table {
    /// Return the sidecar-lite table name for this table, or `None` if the
    /// table is not implemented in the SoftNPU backend.
    pub fn softnpu_table_name(&self) -> Option<&'static str> {
        if self.implemented {
            match self.type_ {
                TableType::RouteFwdIpv4 => Some("ingress.router.v4_route.rtr"),
                TableType::RouteIdxIpv4 => Some("ingress.router.v4_idx.rtr"),
                TableType::RouteFwdIpv6 => Some("ingress.router.v6_route.rtr"),
                TableType::RouteIdxIpv6 => Some("ingress.router.v6_idx.rtr"),
                TableType::PortAddrIpv6 => Some("ingress.local.local_v6"),
                TableType::PortAddrIpv4 => Some("ingress.local.local_v4"),
                TableType::NatIngressIpv4 => Some("ingress.nat.nat_v4"),
                TableType::NatIngressIpv6 => Some("ingress.nat.nat_v6"),
                TableType::AttachedSubnetIpv4 => {
                    Some("ingress.attached.attached_subnet_v4")
                }
                TableType::AttachedSubnetIpv6 => {
                    Some("ingress.attached.attached_subnet_v6")
                }
                TableType::ArpIpv4 => Some("ingress.resolver.resolver_v4"),
                TableType::NeighborIpv6 => Some("ingress.resolver.resolver_v6"),
                TableType::PortMacAddress => Some("ingress.mac.mac_rewrite"),
                TableType::McastIpv6 => {
                    Some(crate::softnpu::mcast::MCAST_REPLICATION_V6_TABLE)
                }
                TableType::McastIpv4SrcFilter
                | TableType::McastIpv4AnySource => {
                    Some("ingress.mcast.mcast_source_filter_v4")
                }
                TableType::McastIpv6SrcFilter
                | TableType::McastIpv6AnySource => {
                    Some("ingress.mcast.mcast_source_filter_v6")
                }
                TableType::NatIngressIpv4Mcast => {
                    Some("ingress.nat.nat_v4_mcast")
                }
                TableType::NatIngressIpv6Mcast => {
                    Some("ingress.nat.nat_v6_mcast")
                }
                TableType::McastEgressDecapPorts => {
                    Some("egress.tbl_decap_ports")
                }
                TableType::PortMacAddressMcast => Some("egress.mcast_src_mac"),
                TableType::McastEgressPortMapping => {
                    Some("egress.asic_id_to_port")
                }
                _ => panic!(
                    "implemented table {} has no softnpu table",
                    self.type_
                ),
            }
        } else {
            None
        }
    }

    /// Translate a `configure_mcastv6` request into a sidecar-lite
    /// `set_port_bitmap` addition.
    ///
    /// dpd sends `(mcast_grp_a, mcast_grp_b, rid, level1_excl_id,
    /// level2_excl_id)`, while sidecar-lite expects
    /// `(external, underlay, rid)`, with the external and underlay bitmaps read
    /// from `McGroupData` membership for the `mcast_grp_a` and `mcast_grp_b`
    /// fields. The exclusion IDs are dropped, as sidecar-lite replicates by
    /// bitmap and contains no pruning that needs them.
    ///
    /// SoftNPU's bitmap is a write-time snapshot, holding group membership as
    /// of this write (the Sidecar's replication engine tracks membership live).
    /// dpd rewrites the entry after membership changes to refresh it.
    fn mcast_replication_add(
        &self,
        hdl: &Handle,
        table: String,
        keyset_data: Vec<u8>,
        action_data: &aal::ActionData,
    ) -> AsicResult<()> {
        let action = &action_data.action;
        let external_grp = arg_u16(action_data, action, "mcast_grp_a")?;
        let underlay_grp = arg_u16(action_data, action, "mcast_grp_b")?;
        let rid = arg_u16(action_data, action, "rid")?;

        let (external_bitmap, underlay_bitmap) = {
            let mc_data = hdl.mc_data.lock().unwrap();
            let bitmap = |group_id| {
                mc_data
                    .port_bitmap(group_id)
                    .map_err(|e| AsicError::Internal(format!("{action}: {e}")))
            };
            (bitmap(external_grp)?, bitmap(underlay_grp)?)
        };

        let parameter_data = [
            external_bitmap.to_le_bytes().as_slice(),
            underlay_bitmap.to_le_bytes().as_slice(),
            rid.to_le_bytes().as_slice(),
        ]
        .concat();

        slog::debug!(
            hdl.log,
            "mcast replication add: external_grp={external_grp} \
             underlay_grp={underlay_grp} external_bitmap={external_bitmap:#x} \
             underlay_bitmap={underlay_bitmap:#x} rid={rid}"
        );
        trace!(hdl.log, "table: {table}");
        trace!(hdl.log, "keyset_data:\n{keyset_data:#?}");
        trace!(hdl.log, "parameter_data:\n{parameter_data:#?}");

        add_entry(
            hdl,
            table,
            crate::softnpu::mcast::SET_PORT_BITMAP_ACTION.to_string(),
            keyset_data,
            parameter_data,
        )
    }
}

/// Send a `TableAdd` request for `table`, which replaces any entry already
/// under the key (oxidecomputer/p4#282), serving as both an add and an update.
fn add_entry(
    hdl: &Handle,
    table: String,
    action: String,
    keyset_data: Vec<u8>,
    parameter_data: Vec<u8>,
) -> AsicResult<()> {
    let add = ManagementRequest::TableAdd(TableAdd {
        table,
        action,
        keyset_data,
        parameter_data,
    });
    crate::softnpu::mgmt::write(add, &hdl.mgmt_config)
}

// dpd uses 4096 as the assumed capacity of each SoftNPU table.
//
// Note: the sidecar-lite P4 program declares no table size limits.
const TABLE_SIZE: usize = 4096;

impl TableOps<Handle> for Table {
    fn new(hdl: &Handle, type_: TableType) -> AsicResult<Table> {
        // Mapping sidecar.p4 table types onto simplified sidecar-lite.p4
        // equivalents.
        let implemented = match type_ {
            TableType::RouteIdxIpv4
            | TableType::RouteFwdIpv4
            | TableType::RouteIdxIpv6
            | TableType::RouteFwdIpv6
            | TableType::PortAddrIpv4
            | TableType::PortAddrIpv6
            | TableType::ArpIpv4
            | TableType::NeighborIpv6
            | TableType::PortMacAddress
            | TableType::NatIngressIpv4
            | TableType::NatIngressIpv6
            | TableType::AttachedSubnetIpv4
            | TableType::AttachedSubnetIpv6
            | TableType::McastIpv6
            | TableType::McastIpv4SrcFilter
            | TableType::McastIpv6SrcFilter
            | TableType::McastIpv4AnySource
            | TableType::McastIpv6AnySource
            | TableType::McastEgressDecapPorts
            | TableType::McastEgressPortMapping
            | TableType::PortMacAddressMcast
            | TableType::NatIngressIpv4Mcast
            | TableType::NatIngressIpv6Mcast => true,
            x => {
                error!(hdl.log, "table not handled: {x}");
                false
            }
        };

        let tbl = Table { type_, implemented, size: TABLE_SIZE };
        // The SoftNPU pipeline outlives the dpd process. Clear tables before
        // the control plane reapplies its configuration.
        //
        // We do not clear the ARP/NDP resolver tables to preserve static
        // `scadm` entries. Omicron's `cargo xtask virtual-hardware`
        // seeds the upstream gateway's ARP entry before dpd starts. These
        // tables don't record which writer (`scadm` or dpd) added an entry.
        // Resolver entries from previous dpd runs may stick around as well.
        if !matches!(type_, TableType::ArpIpv4 | TableType::NeighborIpv6) {
            tbl.clear(hdl)?;
        }
        Ok(tbl)
    }

    fn size(&self) -> usize {
        self.size
    }

    fn occupancy(&self, _hdl: &Handle) -> AsicResult<u32> {
        Err(AsicError::OperationUnsupported)
    }

    fn clear(&self, hdl: &Handle) -> AsicResult<()> {
        let Some(table) = self.softnpu_table_name() else {
            return Ok(());
        };
        let msg = ManagementRequest::TableClear(TableClear {
            table: table.to_string(),
        });
        crate::softnpu::mgmt::write(msg, &hdl.mgmt_config)
    }

    fn entry_add<M: MatchParse, A: ActionParse>(
        &self,
        hdl: &Handle,
        key: &M,
        data: &A,
    ) -> AsicResult<()> {
        let Some(table) = self.softnpu_table_name() else {
            return Ok(());
        };
        let table = table.to_string();
        let name = self.type_.to_string();
        let match_data = key.key_to_ir().unwrap();
        let action_data = data.action_to_ir().unwrap();
        let fields = match_data.fields;

        trace!(hdl.log, "entry_add called");
        trace!(hdl.log, "table: {name}");
        trace!(hdl.log, "match_data: {fields:#?}");
        trace!(hdl.log, "action_data:\n{action_data:#?}");

        let keyset_data = keyset_data(fields, self.type_);

        // Multicast replication entries get handled separately because
        // sidecar-lite's `set_port_bitmap` op requires the port bitmaps
        // for the group IDs that dpd sends in `configure_mcastv6`.
        if let (TableType::McastIpv6, "configure_mcastv6") =
            (self.type_, action_data.action.as_str())
        {
            return self.mcast_replication_add(
                hdl,
                table,
                keyset_data,
                &action_data,
            );
        }

        let (action, parameter_data) = match (
            self.type_,
            action_data.action.as_str(),
        ) {
            // TODO: implement mappings for natv6 actions
            (TableType::PortAddrIpv4, "claimv4") => ("local", Vec::new()),
            (TableType::PortAddrIpv6, "claimv6") => ("local", Vec::new()),
            (TableType::RouteIdxIpv4, "index") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit index
                            // 8 bit slot count
                            match arg.name.as_str() {
                                "idx" => {
                                    let v = *v as u16;
                                    params.extend_from_slice(&v.to_le_bytes());
                                }
                                "slots" => {
                                    let v = *v as u8;
                                    params.extend_from_slice(&v.to_le_bytes());
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::index {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            params.extend_from_slice(v.as_slice());
                        }
                    }
                }
                ("index", params)
            }
            (TableType::RouteFwdIpv4, "forward") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit port
                            // 32 bit nexthop
                            match arg.name.as_str() {
                                "port" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                "nexthop" => {
                                    params.extend_from_slice(
                                        &(*v as u32).to_le_bytes(),
                                    );
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::forward {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            params.extend_from_slice(v.as_slice());
                        }
                    }
                }
                ("forward", params)
            }
            (TableType::RouteFwdIpv4, "forward_v6") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit port
                            match arg.name.as_str() {
                                "port" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::forward {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            let mut buf = v.clone();
                            buf.reverse();
                            params.extend_from_slice(buf.as_slice());
                        }
                    }
                }
                ("forward_v6", params)
            }
            (TableType::RouteFwdIpv4, "forward_vlan") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit port
                            // 32 bit nexthop
                            // 12 bit vlan
                            match arg.name.as_str() {
                                "vlan_id" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                "port" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                "nexthop" => {
                                    params.extend_from_slice(
                                        &(*v as u32).to_le_bytes(),
                                    );
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::forward_vlan {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            params.extend_from_slice(v.as_slice());
                        }
                    }
                }
                ("forward_vlan", params)
            }
            (TableType::RouteFwdIpv4, "forward_vlan_v6") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit port
                            // 12 bit vlan
                            match arg.name.as_str() {
                                "vlan_id" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                "port" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::forward_vlan {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            let mut buf = v.clone();
                            buf.reverse();
                            params.extend_from_slice(buf.as_slice());
                        }
                    }
                }
                ("forward_vlan_v6", params)
            }
            (TableType::RouteIdxIpv6, "index") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit index
                            // 8 bit slot count
                            match arg.name.as_str() {
                                "idx" => {
                                    let v = *v as u16;
                                    params.extend_from_slice(&v.to_le_bytes());
                                }
                                "slots" => {
                                    let v = *v as u8;
                                    params.extend_from_slice(&v.to_le_bytes());
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::index {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            params.extend_from_slice(v.as_slice());
                        }
                    }
                }
                ("index", params)
            }
            (TableType::RouteFwdIpv6, "forward") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit port
                            match arg.name.as_str() {
                                "port" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::forward {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            let mut buf = v.clone();
                            buf.reverse();
                            params.extend_from_slice(buf.as_slice());
                        }
                    }
                }
                ("forward", params)
            }
            (TableType::RouteFwdIpv6, "forward_vlan") => {
                let mut params = Vec::new();
                for arg in action_data.args.iter() {
                    match &arg.value {
                        ValueTypes::U64(v) => {
                            // 16 bit port
                            // 12 bit vlan
                            match arg.name.as_str() {
                                "vlan_id" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                "port" => {
                                    params.extend_from_slice(
                                        &(*v as u16).to_le_bytes(),
                                    );
                                }
                                x => {
                                    error!(
                                        hdl.log,
                                        "unexpected parameter: {name}::forward_vlan {x}"
                                    )
                                }
                            }
                        }
                        ValueTypes::Ptr(v) => {
                            let mut buf = v.clone();
                            buf.reverse();
                            params.extend_from_slice(buf.as_slice());
                        }
                    }
                }
                ("forward_vlan", params)
            }
            (TableType::ArpIpv4, "rewrite")
            | (TableType::NeighborIpv6, "rewrite") => {
                ("rewrite_dst", mac_param(&action_data, &name, "dst_mac")?)
            }
            (TableType::PortMacAddress, "rewrite") => {
                ("rewrite", mac_param(&action_data, &name, "mac")?)
            }
            (TableType::NatIngressIpv4, "forward_ipv4_to")
            | (TableType::NatIngressIpv6, "forward_ipv6_to")
            | (TableType::AttachedSubnetIpv4, "forward_to_v4")
            | (TableType::AttachedSubnetIpv6, "forward_to_v6") => {
                forward_to_sled_params(&name, action_data)?
            }
            (
                TableType::NatIngressIpv4Mcast,
                action @ "mcast_forward_ipv4_to",
            )
            | (
                TableType::NatIngressIpv6Mcast,
                action @ "mcast_forward_ipv6_to",
            ) => (action, mcast_forwarding_params(&name, &action_data)?),
            // Multicast source filters: no action parameters.
            (TableType::McastIpv4SrcFilter, "allow_source_mcastv4")
            | (TableType::McastIpv6SrcFilter, "allow_source_mcastv6")
            | (TableType::McastIpv4AnySource, "allow_any_mcastv4")
            | (TableType::McastIpv6AnySource, "allow_any_mcastv6") => {
                ("allow_source", Vec::new())
            }
            // Multicast egress decap: see `pack_decap_bitmap`.
            (TableType::McastEgressDecapPorts, "set_decap_ports") => {
                ("set_decap_ports", pack_decap_bitmap(&action_data, &name)?)
            }
            (TableType::McastEgressDecapPorts, "set_decap_ports_and_vlan") => {
                let mut params = pack_decap_bitmap(&action_data, &name)?;
                let vlan_id = arg_vlan(&action_data, &name, "vlan_id")?;
                params.extend_from_slice(&vlan_id.to_le_bytes());
                ("set_decap_ports_and_vlan", params)
            }
            // Multicast egress MAC rewrite.
            (TableType::PortMacAddressMcast, "rewrite") => {
                ("rewrite_src_mac", mac_param(&action_data, &name, "mac")?)
            }
            (TableType::McastEgressPortMapping, "set_port_number") => {
                ("set_port_number", vec![port_number_param(&action_data)?])
            }
            // The sidecar-lite resolver tables use `drop` as their default
            // action.
            (TableType::ArpIpv4, "drop")
            | (TableType::NeighborIpv6, "drop") => ("drop", Vec::new()),
            // dpd adds dropv4/dropv6 for traffic to a switch address on the
            // wrong ingress port. Sidecar-lite's local_v4/local_v6 match
            // only the destination IP, so a claimed address is local on
            // every ingress port.
            (TableType::PortAddrIpv4, "dropv4")
            | (TableType::PortAddrIpv6, "dropv6") => {
                slog::debug!(
                    hdl.log,
                    "skipping unsupported port address drop";
                    "table" => %name,
                    "action" => %action_data.action,
                );
                return Ok(());
            }
            (_, x) => {
                error!(hdl.log, "action not handled: {name} {x}");
                return Err(AsicError::Internal(format!(
                    "{name}: action {x} not handled by the softnpu backend"
                )));
            }
        };
        let action = action.to_string();
        trace!(hdl.log, "sending request to softnpu");
        trace!(hdl.log, "table: {table}");
        trace!(hdl.log, "action: {action:#?}");
        trace!(hdl.log, "keyset_data:\n{keyset_data:#?}");
        trace!(hdl.log, "parameter_data:\n{parameter_data:#?}");

        add_entry(hdl, table, action, keyset_data, parameter_data)
    }

    // TODO: SoftNPU doesn't track installed keys, i.e., `entry_add` never
    // returns `Exists`, and `entry_update` and `entry_del` never return
    // `Missing`. This skews dpd's `TableUsage` counts for every type of
    // SoftNPU table (unicast included, since oxidecomputer/dendrite#175).
    fn entry_update<M: MatchParse + Hash, A: ActionParse>(
        &self,
        hdl: &Handle,
        key: &M,
        data: &A,
    ) -> AsicResult<()> {
        self.entry_add(hdl, key, data)
    }

    fn entry_del<M: MatchParse>(
        &self,
        hdl: &Handle,
        key: &M,
    ) -> AsicResult<()> {
        let Some(table) = self.softnpu_table_name() else {
            return Ok(());
        };
        let table = table.to_string();
        let name = self.type_.to_string();
        let match_data = key.key_to_ir().unwrap();
        let fields = match_data.fields;

        trace!(hdl.log, "entry_del called");
        trace!(hdl.log, "table: {name}");
        trace!(hdl.log, "match_data: {fields:#?}");

        let keyset_data = keyset_data(fields, self.type_);

        trace!(hdl.log, "sending request to softnpu");
        trace!(hdl.log, "table: {table}");
        trace!(hdl.log, "keyset_data:\n{keyset_data:#?}");

        let msg =
            ManagementRequest::TableRemove(TableRemove { keyset_data, table });

        crate::softnpu::mgmt::write(msg, &hdl.mgmt_config)
    }

    fn get_entries<M: MatchParse, A: ActionParse>(
        &self,
        _hdl: &Handle,
        _from_hardware: bool,
    ) -> AsicResult<Vec<(M, A)>> {
        Err(AsicError::OperationUnsupported)
    }

    fn get_counters<M: MatchParse>(
        &self,
        _hdl: &Handle,
        _force_sync: bool,
    ) -> AsicResult<Vec<(M, CounterData)>> {
        Err(AsicError::OperationUnsupported)
    }
}

const FORWARD_TO_SLED_ARGS: &[&str] = &["target", "vni", "inner_mac"];
const MCAST_FORWARD_ARGS: &[&str] = &["target", "vni"];

/// Extract the `forward_to_sled` action parameters shared by the unicast NAT
/// and attached-subnet actions.
///
/// Returns the sidecar-lite action name and serialized parameter bytes.
fn forward_to_sled_params(
    name: &str,
    action_data: aal::ActionData,
) -> AsicResult<(&'static str, Vec<u8>)> {
    check_action_args(name, &action_data, FORWARD_TO_SLED_ARGS)?;
    let mut params = target_vni_params(name, &action_data)?;
    let mac = arg_u64(&action_data, name, "inner_mac")?;
    params.extend_from_slice(&mac.to_le_bytes()[0..6]);
    Ok(("forward_to_sled", params))
}

fn mcast_forwarding_params(
    name: &str,
    action_data: &aal::ActionData,
) -> AsicResult<Vec<u8>> {
    check_action_args(name, action_data, MCAST_FORWARD_ARGS)?;
    target_vni_params(name, action_data)
}

fn check_action_args(
    name: &str,
    action_data: &aal::ActionData,
    allowed_args: &[&str],
) -> AsicResult<()> {
    if let Some(arg) = action_data
        .args
        .iter()
        .find(|arg| !allowed_args.contains(&arg.name.as_str()))
    {
        return Err(AsicError::Internal(format!(
            "{name}: unknown argument {}",
            arg.name
        )));
    }
    Ok(())
}

fn target_vni_params(
    name: &str,
    action_data: &aal::ActionData,
) -> AsicResult<Vec<u8>> {
    let target = arg_ptr(action_data, name, "target")?;
    let vni = arg_vni(action_data, name, "vni")?;

    let Some(start) = target.len().checked_sub(16) else {
        return Err(AsicError::Internal(format!(
            "{name}: target is {} bytes, expected at least 16",
            target.len()
        )));
    };

    let mut params = Vec::new();
    let mut target_bytes = target[start..].to_vec();
    target_bytes.reverse();
    params.extend_from_slice(&target_bytes);
    params.extend_from_slice(&vni.as_u32().to_le_bytes()[0..3]);
    Ok(params)
}

fn find_arg<'a>(
    action_data: &'a aal::ActionData,
    action: &str,
    arg_name: &str,
) -> AsicResult<&'a ValueTypes> {
    action_data
        .args
        .iter()
        .find(|arg| arg.name == arg_name)
        .map(|arg| &arg.value)
        .ok_or_else(|| {
            AsicError::Internal(format!(
                "{action}: missing argument {arg_name}"
            ))
        })
}

fn arg_u64(
    action_data: &aal::ActionData,
    action: &str,
    arg_name: &str,
) -> AsicResult<u64> {
    match find_arg(action_data, action, arg_name)? {
        ValueTypes::U64(v) => Ok(*v),
        ValueTypes::Ptr(_) => Err(AsicError::Internal(format!(
            "{action}: {arg_name} expects ValueType::U64"
        ))),
    }
}

fn arg_u16(
    action_data: &aal::ActionData,
    action: &str,
    arg_name: &str,
) -> AsicResult<u16> {
    let v = arg_u64(action_data, action, arg_name)?;
    u16::try_from(v).map_err(|_| {
        AsicError::Internal(format!("{action}: {arg_name} {v} exceeds u16"))
    })
}

fn arg_vlan(
    action_data: &aal::ActionData,
    action: &str,
    arg_name: &str,
) -> AsicResult<u16> {
    let v = arg_u16(action_data, action, arg_name)?;
    common::network::validate_vlan(v).map_err(|e| {
        AsicError::Internal(format!("{action}: {arg_name}: {e}"))
    })?;
    Ok(v)
}

fn arg_vni(
    action_data: &aal::ActionData,
    action: &str,
    arg_name: &str,
) -> AsicResult<Vni> {
    let v = arg_u64(action_data, action, arg_name)?;
    u32::try_from(v).ok().and_then(|v| Vni::new(v).ok()).ok_or_else(|| {
        AsicError::Internal(format!(
            "{action}: {arg_name} {v} exceeds the 24-bit VNI range"
        ))
    })
}

/// Serialize the MAC address argument `arg_name` as the 6-byte action
/// parameter sidecar-lite expects.
///
/// Only `arg_name` is serialized, while other action arguments are excluded
/// from the parameter bytes.
///
/// # Errors
///
/// Returns `Internal` if `arg_name` is missing or its `Ptr` value's
/// length is anything other than 6 bytes.
fn mac_param(
    action_data: &aal::ActionData,
    action: &str,
    arg_name: &str,
) -> AsicResult<Vec<u8>> {
    match find_arg(action_data, action, arg_name)? {
        ValueTypes::U64(v) => Ok(v.to_le_bytes()[0..6].to_vec()),
        ValueTypes::Ptr(v) if v.len() == 6 => Ok(v.clone()),
        ValueTypes::Ptr(v) => Err(AsicError::Internal(format!(
            "{action}: {arg_name} is {} bytes, expected 6",
            v.len()
        ))),
    }
}

fn arg_ptr<'a>(
    action_data: &'a aal::ActionData,
    action: &str,
    arg_name: &str,
) -> AsicResult<&'a [u8]> {
    match find_arg(action_data, action, arg_name)? {
        ValueTypes::Ptr(v) => Ok(v.as_slice()),
        ValueTypes::U64(_) => Err(AsicError::Internal(format!(
            "{action}: {arg_name} expects ValueType::Ptr"
        ))),
    }
}

/// Pack the low 4 chunks (ports 0-127) of dpd's 8x32-bit decap port
/// bitmap into the 16 bytes of sidecar-lite's `bit<128>` `decap_bitmap`
/// field (in little-endian).
///
/// NOTE: Emitting exactly 16 bytes places the following action parameter
/// (the `vlan_id`, when the decap action sets a VLAN) right at the offset
/// sidecar-lite reads it from.
///
/// # Errors
///
/// Returns `Internal` if a `ports_N` argument is missing, isn't a `U64`, or
/// exceeds `u32`, and returns `AsicUnsupported` if any of `ports_4` through
/// `ports_7` is nonzero (ports >= 128).
fn pack_decap_bitmap(
    action_data: &aal::ActionData,
    action: &str,
) -> AsicResult<Vec<u8>> {
    let mut params = Vec::with_capacity(16);
    for idx in 0..8 {
        let arg_name = format!("ports_{idx}");
        let v = arg_u64(action_data, action, &arg_name)?;
        let chunk = u32::try_from(v).map_err(|_| {
            AsicError::Internal(format!(
                "{action}: {arg_name} {v:#x} exceeds u32"
            ))
        })?;
        // sidecar-lite's `decap_bitmap` holds ports 0-127. A member in a high
        // chunk would be dropped from decap without signaling so; we reject it
        // here explicitly instead of narrowing the bitmap permissively.
        if idx < 4 {
            params.extend_from_slice(&chunk.to_le_bytes());
        } else if chunk != 0 {
            return Err(AsicError::AsicUnsupported(format!(
                "{action}: {arg_name} {chunk:#x} sets ports >= 128, which \
                 the softnpu backend does not support"
            )));
        }
    }
    Ok(params)
}

fn port_number_param(args: &aal::ActionData) -> AsicResult<u8> {
    args.args
        .iter()
        .find(|arg| arg.name == "port_number")
        .and_then(|arg| u8::try_from(&arg.value).ok())
        .ok_or_else(|| {
            AsicError::Internal(format!(
                "{}: missing or invalid port_number",
                args.action
            ))
        })
}

/// Extract keys from `match_data` and ensure that they are
/// in a data structure with the correct length.
fn keyset_data(match_data: Vec<MatchEntryField>, table: TableType) -> Vec<u8> {
    let mut keyset_data: Vec<u8> = Vec::new();
    for m in match_data {
        match m.value {
            // Exact match
            MatchEntryValue::Value(x) => {
                let mut data: Vec<u8> = Vec::new();
                match table {
                    TableType::ArpIpv4 => {
                        // "nexthop_ipv4" => bit<32>
                        serialize_value_type(&x, &mut data);
                        keyset_data.extend_from_slice(&data[..4]);
                    }
                    TableType::NeighborIpv6 => {
                        // "nexthop_ipv6" => bit<128>
                        let mut buf = Vec::new();
                        serialize_value_type(&x, &mut buf);
                        buf.reverse();
                        keyset_data.extend_from_slice(&buf);
                    }
                    TableType::PortMacAddress => {
                        serialize_value_type(&x, &mut data);
                        keyset_data.extend_from_slice(&data[..2]);
                    }
                    TableType::RouteIdxIpv4 => {
                        // "idx" => exact => bit<16>
                        serialize_value_type(&x, &mut data);
                        keyset_data.extend_from_slice(&data[..2]);
                    }
                    TableType::NatIngressIpv4 => {
                        // "dst_addr" => hdr.ipv4.dst: exact => bit<32>
                        serialize_value_type(&x, &mut data);
                        keyset_data.extend_from_slice(&data[..4]);
                    }
                    TableType::NatIngressIpv6 => {
                        // "dst_addr" => hdr.ipv6.dst: exact => bit<128>
                        let mut buf = Vec::new();
                        serialize_value_type(&x, &mut buf);
                        buf.reverse();
                        keyset_data.extend_from_slice(&buf);
                    }
                    TableType::PortAddrIpv6 => {
                        let mut buf = Vec::new();
                        serialize_value_type(&x, &mut buf);
                        buf.reverse();
                        keyset_data.extend_from_slice(&buf);
                    }
                    // Multicast replication: hdr.ipv6.dst => bit<128>
                    TableType::McastIpv6 => {
                        let mut buf = Vec::new();
                        serialize_value_type(&x, &mut buf);
                        buf.reverse();
                        keyset_data.extend_from_slice(&buf);
                    }
                    TableType::McastIpv4SrcFilter if m.name == "src_addr" => {
                        serialize_value_type_be(&x, &mut data);
                        keyset_data.extend_from_slice(&data[data.len() - 4..]);
                        keyset_data.push(32);
                    }
                    TableType::McastIpv6SrcFilter if m.name == "src_addr" => {
                        serialize_value_type_be(&x, &mut keyset_data);
                        keyset_data.push(128);
                    }
                    TableType::McastIpv4SrcFilter
                    | TableType::McastIpv4AnySource => {
                        if table == TableType::McastIpv4AnySource {
                            keyset_data.extend_from_slice(&[0; 5]);
                        }
                        serialize_value_type(&x, &mut data);
                        keyset_data.extend_from_slice(&data[..4]);
                    }
                    TableType::McastIpv6SrcFilter
                    | TableType::McastIpv6AnySource => {
                        if table == TableType::McastIpv6AnySource {
                            keyset_data.extend_from_slice(&[0; 17]);
                        }
                        let mut buf = Vec::new();
                        serialize_value_type(&x, &mut buf);
                        buf.reverse();
                        keyset_data.extend_from_slice(&buf);
                    }
                    // Multicast NAT: dst => bit<32> or bit<128>
                    TableType::NatIngressIpv4Mcast => {
                        serialize_value_type(&x, &mut data);
                        keyset_data.extend_from_slice(&data[..4]);
                    }
                    TableType::NatIngressIpv6Mcast => {
                        let mut buf = Vec::new();
                        serialize_value_type(&x, &mut buf);
                        buf.reverse();
                        keyset_data.extend_from_slice(&buf);
                    }
                    // Multicast egress tables: rid (decap ports) or port =>
                    // bit<16>
                    TableType::McastEgressDecapPorts
                    | TableType::McastEgressPortMapping
                    | TableType::PortMacAddressMcast => {
                        serialize_value_type(&x, &mut data);
                        keyset_data.extend_from_slice(&data[..2]);
                    }
                    _ => {
                        serialize_value_type(&x, &mut keyset_data);
                    }
                }
            }
            // Longest prefix
            MatchEntryValue::Lpm(x) => {
                let mut data: Vec<u8> = Vec::new();
                match table {
                    TableType::RouteIdxIpv4 | TableType::AttachedSubnetIpv4 => {
                        // prefix for longest prefix match operation
                        // "dst_addr" => hdr.ipv4.dst: lpm => bit<32>
                        serialize_value_type_be(&x.prefix, &mut data);
                        keyset_data.extend_from_slice(&data[data.len() - 4..]);
                        // prefix length for longest prefix match operation
                        keyset_data.push(x.len as u8);
                    }
                    _ => {
                        serialize_value_type_be(&x.prefix, &mut keyset_data);
                        keyset_data.push(x.len as u8);
                    }
                }
            }
            // Ranges (i.e. port ranges)
            MatchEntryValue::Range(x) => {
                match table {
                    TableType::NatIngressIpv4 | TableType::NatIngressIpv6 => {
                        // "l4_dst_port" => ingress.nat_id: range => bit<16>
                        let low = &x.low.to_le_bytes();
                        let high = &x.high.to_le_bytes();
                        keyset_data.extend_from_slice(&low[..2]);
                        keyset_data.extend_from_slice(&high[..2]);
                    }
                    _ => {
                        keyset_data.extend_from_slice(&x.low.to_le_bytes());
                        keyset_data.extend_from_slice(&x.high.to_le_bytes());
                    }
                }
            }
            // Masked (ternary match)
            MatchEntryValue::Mask(x) => {
                keyset_data.extend_from_slice(&x.val.to_le_bytes());
                keyset_data.extend_from_slice(&x.mask.to_le_bytes());
            }
        }
    }
    keyset_data
}

fn serialize_value_type(x: &ValueTypes, data: &mut Vec<u8>) {
    match x {
        ValueTypes::U64(v) => {
            data.extend_from_slice(&v.to_le_bytes());
        }
        ValueTypes::Ptr(v) => {
            data.extend_from_slice(v.as_slice());
        }
    }
}

fn serialize_value_type_be(x: &ValueTypes, data: &mut Vec<u8>) {
    match x {
        ValueTypes::U64(v) => {
            data.extend_from_slice(&v.to_be_bytes());
        }
        ValueTypes::Ptr(v) => {
            data.extend_from_slice(v.as_slice());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn port_mapping_serializes_for_sidecar_lite() {
        let fields = vec![MatchEntryField {
            name: "egress_port".to_string(),
            value: MatchEntryValue::Value(ValueTypes::U64(0x0102)),
        }];
        assert_eq!(
            keyset_data(fields, TableType::McastEgressPortMapping),
            vec![0x02, 0x01]
        );

        let action_data = aal::ActionData {
            action: "set_port_number".to_string(),
            args: vec![aal::ActionArg {
                name: "port_number".to_string(),
                value: ValueTypes::U64(17),
            }],
        };
        assert_eq!(port_number_param(&action_data).unwrap(), 17);

        let missing = aal::ActionData {
            action: "set_port_number".to_string(),
            args: Vec::new(),
        };
        assert!(matches!(
            port_number_param(&missing),
            Err(AsicError::Internal(_))
        ));
    }

    fn action(name: &str, args: Vec<(&str, ValueTypes)>) -> aal::ActionData {
        aal::ActionData {
            action: name.to_string(),
            args: args
                .into_iter()
                .map(|(name, value)| aal::ActionArg {
                    name: name.to_string(),
                    value,
                })
                .collect(),
        }
    }

    fn decap_action(chunks: [u64; 8]) -> aal::ActionData {
        let names = [
            "ports_0", "ports_1", "ports_2", "ports_3", "ports_4", "ports_5",
            "ports_6", "ports_7",
        ];
        action(
            "set_decap_ports",
            names
                .into_iter()
                .zip(chunks)
                .map(|(name, chunk)| (name, ValueTypes::U64(chunk)))
                .collect(),
        )
    }

    #[test]
    fn vlan_arg_rejects_out_of_range() {
        let vlan = |v| action("a", vec![("vlan_id", ValueTypes::U64(v))]);
        assert_eq!(arg_vlan(&vlan(1), "a", "vlan_id").unwrap(), 1);
        assert_eq!(arg_vlan(&vlan(4094), "a", "vlan_id").unwrap(), 4094);
        for v in [0, 4095, 0x1_0000] {
            assert!(
                matches!(
                    arg_vlan(&vlan(v), "a", "vlan_id"),
                    Err(AsicError::Internal(_))
                ),
                "{v}"
            );
        }
    }

    #[test]
    fn vni_arg_rejects_out_of_range() {
        let vni = |v| action("a", vec![("vni", ValueTypes::U64(v))]);
        assert_eq!(
            arg_vni(&vni(0xFF_FFFF), "a", "vni").unwrap().as_u32(),
            0xFF_FFFF
        );
        for v in [0x100_0000, u64::from(u32::MAX) + 1] {
            assert!(
                matches!(
                    arg_vni(&vni(v), "a", "vni"),
                    Err(AsicError::Internal(_))
                ),
                "{v:#x}"
            );
        }
    }

    #[test]
    fn decap_bitmap_serializes_for_sidecar_lite() {
        let params = pack_decap_bitmap(
            &decap_action([1, 0, 0, 0x8000_0000, 0, 0, 0, 0]),
            "set_decap_ports",
        )
        .unwrap();
        let mut expected = vec![0u8; 16];
        expected[0] = 0x01;
        expected[15] = 0x80;
        assert_eq!(params, expected);
    }

    #[test]
    fn decap_bitmap_rejects_unrepresentable_input() {
        assert!(matches!(
            pack_decap_bitmap(
                &decap_action([0, 0, 0, 0, 1, 0, 0, 0]),
                "set_decap_ports",
            ),
            Err(AsicError::AsicUnsupported(_))
        ));
        assert!(matches!(
            pack_decap_bitmap(
                &decap_action([1 << 32, 0, 0, 0, 0, 0, 0, 0]),
                "set_decap_ports",
            ),
            Err(AsicError::Internal(_))
        ));

        let mut missing = decap_action([0; 8]);
        missing.args.pop();
        assert!(matches!(
            pack_decap_bitmap(&missing, "set_decap_ports"),
            Err(AsicError::Internal(_))
        ));

        let mut wrong_type = decap_action([0; 8]);
        wrong_type.args[0].value = ValueTypes::Ptr(vec![0; 4]);
        assert!(matches!(
            pack_decap_bitmap(&wrong_type, "set_decap_ports"),
            Err(AsicError::Internal(_))
        ));
    }

    #[test]
    fn mac_param_serializes_for_sidecar_lite() {
        let mac = [0xa8, 0x40, 0x25, 0x00, 0x00, 0x01];
        let as_u64 =
            action("rewrite", vec![("mac", ValueTypes::U64(0xa840_2500_0001))]);
        let mut expected = mac.to_vec();
        expected.reverse();
        assert_eq!(mac_param(&as_u64, "rewrite", "mac").unwrap(), expected);

        let as_ptr =
            action("rewrite", vec![("mac", ValueTypes::Ptr(mac.to_vec()))]);
        assert_eq!(mac_param(&as_ptr, "rewrite", "mac").unwrap(), mac);

        let short = action(
            "rewrite",
            vec![("mac", ValueTypes::Ptr(mac[..5].to_vec()))],
        );
        assert!(matches!(
            mac_param(&short, "rewrite", "mac"),
            Err(AsicError::Internal(_))
        ));
        assert!(matches!(
            mac_param(&as_u64, "rewrite", "dst_mac"),
            Err(AsicError::Internal(_))
        ));
    }

    #[test]
    fn forward_to_sled_serializes_for_sidecar_lite() {
        let target: Ipv6Addr = "fd00:1122:3344:101::1".parse().unwrap();
        let data = action(
            "forward_ipv4_to",
            vec![
                ("target", ValueTypes::Ptr(target.octets().to_vec())),
                ("vni", ValueTypes::U64(0x0012_3456)),
                ("inner_mac", ValueTypes::U64(0xa840_2500_0001)),
            ],
        );
        let (name, params) =
            forward_to_sled_params("forward_ipv4_to", data).unwrap();
        assert_eq!(name, "forward_to_sled");

        let mut expected = target.octets().to_vec();
        expected.reverse();
        expected.extend_from_slice(&[0x56, 0x34, 0x12]);
        expected.extend_from_slice(&[0x01, 0x00, 0x00, 0x25, 0x40, 0xa8]);
        assert_eq!(params, expected);

        let unknown = action(
            "forward_ipv4_to",
            vec![
                ("target", ValueTypes::Ptr(target.octets().to_vec())),
                ("extra", ValueTypes::U64(0)),
            ],
        );
        assert!(matches!(
            forward_to_sled_params("forward_ipv4_to", unknown),
            Err(AsicError::Internal(_))
        ));
    }

    #[test]
    fn mcast_forward_serializes_for_sidecar_lite() {
        let target: Ipv6Addr = "ff04::1:2".parse().unwrap();
        for (action_name, inner_mac) in [
            ("mcast_forward_ipv4_to", 0x0100_5e01_0203),
            ("mcast_forward_ipv6_to", 0x3333_0001_0203),
        ] {
            let data = action(
                action_name,
                vec![
                    ("target", ValueTypes::Ptr(target.octets().to_vec())),
                    ("vni", ValueTypes::U64(0x0012_3456)),
                ],
            );
            let params = mcast_forwarding_params(action_name, &data).unwrap();

            let mut expected = target.octets().to_vec();
            expected.reverse();
            expected.extend_from_slice(&[0x56, 0x34, 0x12]);
            assert_eq!(params, expected, "{action_name}");

            let with_mac = action(
                action_name,
                vec![
                    ("target", ValueTypes::Ptr(target.octets().to_vec())),
                    ("vni", ValueTypes::U64(0x0012_3456)),
                    ("inner_mac", ValueTypes::U64(inner_mac)),
                ],
            );
            assert!(
                matches!(
                    mcast_forwarding_params(action_name, &with_mac),
                    Err(AsicError::Internal(_))
                ),
                "{action_name}"
            );
        }
    }

    #[test]
    fn mcast_nat_keys_serialize_for_sidecar_lite() {
        let v4 = vec![MatchEntryField {
            name: "dst_addr".to_string(),
            value: MatchEntryValue::Value(ValueTypes::U64(0xe000_0101)),
        }];
        assert_eq!(
            keyset_data(v4, TableType::NatIngressIpv4Mcast),
            vec![0x01, 0x01, 0x00, 0xe0]
        );

        let addr: Ipv6Addr = "ff0e::1:1010".parse().unwrap();
        let v6 = vec![MatchEntryField {
            name: "dst_addr".to_string(),
            value: MatchEntryValue::Value(ValueTypes::Ptr(
                addr.octets().to_vec(),
            )),
        }];
        let mut expected = addr.octets().to_vec();
        expected.reverse();
        assert_eq!(keyset_data(v6, TableType::NatIngressIpv6Mcast), expected);
    }

    #[test]
    fn mcast_source_keys_serialize_for_sidecar_lite() {
        let field = |name: &str, value| MatchEntryField {
            name: name.to_string(),
            value: MatchEntryValue::Value(value),
        };
        let v4_dst = || field("dst_addr", ValueTypes::U64(0xef01_0101));
        let v4_src = field("src_addr", ValueTypes::U64(0xc000_0201));
        assert_eq!(
            keyset_data(vec![v4_src, v4_dst()], TableType::McastIpv4SrcFilter),
            [192, 0, 2, 1, 32, 1, 1, 1, 239]
        );
        assert_eq!(
            keyset_data(vec![v4_dst()], TableType::McastIpv4AnySource),
            [0, 0, 0, 0, 0, 1, 1, 1, 239]
        );

        let dst: Ipv6Addr = "ff0e::1:1010".parse().unwrap();
        let src: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let v6_dst =
            || field("dst_addr", ValueTypes::Ptr(dst.octets().to_vec()));
        let v6_src = field("src_addr", ValueTypes::Ptr(src.octets().to_vec()));
        let reversed_dest = || dst.octets().into_iter().rev();
        let exact: Vec<_> = src
            .octets()
            .into_iter()
            .chain([128])
            .chain(reversed_dest())
            .collect();
        let wildcard: Vec<_> =
            [0; 17].into_iter().chain(reversed_dest()).collect();
        assert_eq!(
            keyset_data(vec![v6_src, v6_dst()], TableType::McastIpv6SrcFilter),
            exact
        );
        assert_eq!(
            keyset_data(vec![v6_dst()], TableType::McastIpv6AnySource),
            wildcard
        );
    }
}
