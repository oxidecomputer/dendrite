// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Multicast domains on the Tofino packet replication engine (PRE).
//!
//! The PRE replicates a packet along a replication tree, using the multicast
//! group ID the ingress pipeline selects in `mcast_grp_a` or `mcast_grp_b`.
//! A multicast group is a list of level 1 nodes (each with its own RID), and
//! each level 1 node fans out to level 2 nodes (ports or LAGs)
//! (TNA §5.7.3.1, §5.7.3.2). Egress sees a copy's RID as `egress_rid`. A
//! level 1 node can also carry a level 1 exclusion ID (L1 XID),
//! which prunes it from a replication.
//!
//! A domain here consists of one multicast group, created with a dpd group
//! ID as its MGID. An underlay group owns two IDs: its external group ID,
//! which the pipeline selects through `mcast_grp_a`, and its underlay group
//! ID, through `mcast_grp_b`. External groups reuse their underlay group's IDs
//! and map to no domains of their own.
//!
//! Each port that's added to a domain gets its own node, with the group's RID
//! and L1 XID, as well as a single-port port map, associated with the
//! domain's multicast group. Removing a port disassociates its node from the
//! group before attempting to destroy it. If destruction fails, the node
//! still occupies a PRE slot. The backend retains its handle in
//! `detached_nodes` for a later retry. If adding a port fails and its node
//! can't be destroyed either, the node stays with this port, and a later
//! removal attempt then retries destruction.
//!
//! See the [Tofino Native Architecture] and `tofino1_base.p4`'s
//! `ingress_intrinsic_metadata_for_tm_t` for these fields.
//!
//! [Tofino Native Architecture]: https://raw.githubusercontent.com/barefootnetworks/Open-Tofino/2c83863fd6665cf29dcc64381ee2c6ce8e4552d8/PUBLIC_Tofino-Native-Arch.pdf#page=27

use std::collections::HashMap;

use slog::{debug, error, info, warn};

use crate::tofino_asic::bf_wrapper::*;
use crate::tofino_asic::genpd::*;
use crate::tofino_asic::{BF_MC_LAG_ARRAY_SIZE, BF_MC_PORT_ARRAY_SIZE};
use crate::tofino_asic::{CheckError, Handle, sde_error};

use aal::{AsicError, AsicResult};

pub struct DomainState {
    id: u16,
    mgrp_hdl: bf_mc_mgrp_hdl_t,
    /// Node state keyed by port for `mgrp_hdl`. If both add and cleanup
    /// operations fail, we keep the handle around unless the SDE reports
    /// it missing.
    ///
    /// The SDE can clear the software association before the hardware
    /// write fails. Port removal uses the handle to retry the destroy.
    ports: HashMap<u16, MulticastState>,
    /// Node handles retained for `destroy_detached_nodes` after a failed
    /// destroy. Each was disassociated (`bf_mc_dissociate_node`) or never
    /// associated with the group initially.
    detached_nodes: Vec<bf_mc_node_hdl_t>,
}

/*
 * Tracks the port population of each multicast domain
 */
struct MulticastState {
    node_hdl: bf_mc_node_hdl_t,
    portmap: Vec<u8>,
    lagmap: Vec<u8>,
}

fn port_to_pipe(port: u16) -> u16 {
    ((port) >> 7) & 3
}
fn port_to_local_port(port: u16) -> u16 {
    port & 0x7F
}
fn port_to_bit(port: u16) -> u16 {
    72 * port_to_pipe(port) + port_to_local_port(port)
}

fn bit_set(bitmap: &mut [u8], port: u16) {
    let idx = port_to_bit(port) as usize;
    let byte = idx / 8;
    let bit = idx % 8;

    bitmap[byte] |= 1 << bit;
}

pub fn create_session() -> AsicResult<u32> {
    let mut mcast_hdl = 0u32;
    unsafe { bf_mc_create_session(&mut mcast_hdl) }
        .check_error("creating multicast session")?;
    Ok(mcast_hdl)
}

fn mgrp_create(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    domain: u16,
) -> AsicResult<u32> {
    let mut mgrp_hdl = 0u32;
    unsafe {
        bf_mc_mgrp_create(mcast_hdl, dev_id, domain, &mut mgrp_hdl)
            .check_error("creating multicast group")?;
    }
    Ok(mgrp_hdl)
}

fn mgrp_destroy(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    mgrp_hdl: bf_mc_mgrp_hdl_t,
) -> AsicResult<()> {
    unsafe {
        bf_mc_mgrp_destroy(mcast_hdl, dev_id, mgrp_hdl)
            .check_error("destroying multicast group")?;
    }
    Ok(())
}

fn mgrp_get_count(
    mcast_hdl: &Handle,
    dev_id: bf_dev_id_t,
    mut count: u32,
) -> AsicResult<usize> {
    unsafe {
        bf_mc_mgrp_get_count(mcast_hdl.bf_get().mcast_hdl, dev_id, &mut count)
            .check_error("getting total count of multicast groups")?;
    }

    Ok(count as usize)
}

fn associate_node(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    mgrp_hdl: bf_mc_mgrp_hdl_t,
    node_hdl: bf_mc_node_hdl_t,
    exclusion_id: u16,
) -> AsicResult<()> {
    unsafe {
        bf_mc_associate_node(
            mcast_hdl,
            dev_id,
            mgrp_hdl,
            node_hdl,
            exclusion_id != 0,
            exclusion_id,
        )
        .check_error("associating multicast node")?;
    }
    Ok(())
}

fn detach_node_from_group(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    mgrp_hdl: bf_mc_mgrp_hdl_t,
    node_hdl: bf_mc_node_hdl_t,
) -> AsicResult<()> {
    let res = unsafe {
        bf_mc_dissociate_node(mcast_hdl, dev_id, mgrp_hdl, node_hdl)
            .check_error("detaching multicast node from group")
    };

    // `Exists` means the SDE already cleared this node's group in its software
    // map from an earlier disassociation whose write list had failed.
    if let Err(AsicError::Exists(_)) = &res
        && retained_node_assoc(mcast_hdl, dev_id, mgrp_hdl, node_hdl)?
            == RetainedNode::Detached
    {
        return Ok(());
    }
    res
}

/// The SDE's view of a node handle the backend retains for a domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetainedNode {
    /// Associated with the domain's multicast group.
    Associated,
    /// Known to the SDE but associated to no group.
    Detached,
    /// No longer ours: the SDE does not know the handle, or the handle is
    /// associated with another group. The SDE reuses freed handle numbers,
    /// which means that a stale handle can name another domain's node.
    ///
    /// Callers forget the handle and never destroy or attach through it.
    Gone,
}

/// Query the SDE's view of a node handle retained for `mgrp_hdl`.
///
/// The pinned SDE answers an unknown handle with `BF_INVALID_ARG`: the same
/// status it returns for an invalid session or device, or a malformed handle.
/// If `bf_mc_mgrp_get_count` succeeds for the same session and device,
/// however, we treat the retained node handle as stale. A malformed handle
/// lands there too; every retained handle came from `node_create`, and the
/// callers only forget a stale handle, never act on it.
fn retained_node_assoc(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    mgrp_hdl: bf_mc_mgrp_hdl_t,
    node_hdl: bf_mc_node_hdl_t,
) -> AsicResult<RetainedNode> {
    let mut is_associated = false;
    let mut node_mgrp_hdl: bf_mc_mgrp_hdl_t = 0;
    let status = unsafe {
        bf_mc_node_get_association(
            mcast_hdl,
            dev_id,
            node_hdl,
            &mut is_associated,
            &mut node_mgrp_hdl,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    match status {
        BF_SUCCESS if !is_associated => Ok(RetainedNode::Detached),
        BF_SUCCESS if node_mgrp_hdl == mgrp_hdl => Ok(RetainedNode::Associated),
        BF_SUCCESS | BF_OBJECT_NOT_FOUND => Ok(RetainedNode::Gone),
        BF_INVALID_ARG => {
            let mut count = 0u32;
            unsafe { bf_mc_mgrp_get_count(mcast_hdl, dev_id, &mut count) }
                .check_error("checking multicast session")?;
            Ok(RetainedNode::Gone)
        }
        err => Err(sde_error("getting multicast node association", err)),
    }
}

fn node_create(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    repl_id: u16,
    portmap: &mut [u8],
    lagmap: &mut [u8],
) -> AsicResult<u32> {
    let mut node_hdl = 0u32;

    unsafe {
        bf_mc_node_create(
            mcast_hdl,
            dev_id,
            repl_id,
            portmap.as_mut_ptr(),
            lagmap.as_mut_ptr(),
            &mut node_hdl,
        )
        .check_error("creating multicast node")?;
    }
    Ok(node_hdl)
}

fn node_destroy(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    node_hdl: bf_mc_node_hdl_t,
) -> AsicResult<()> {
    unsafe {
        bf_mc_node_destroy(mcast_hdl, dev_id, node_hdl)
            .check_error("destroying multicast node")?;
    }
    Ok(())
}

/// Dissociate the `node_hdl` from `mgrp_hdl` and destroy it.
///
/// A dissociation error can leave the node attached or detached. The caller
/// retains its handle for retry or re-association.
///
/// Once the node is detached, a failed destroy on the underlying ASIC retains
/// the handle in `detached_nodes` and still returns a non-error result because
/// the SDE no longer counts the node as associated (see the NOTE on
/// `domain_ports`).
fn detach_node(
    log: &slog::Logger,
    bf: &BfCommon,
    mgrp_hdl: bf_mc_mgrp_hdl_t,
    node_hdl: bf_mc_node_hdl_t,
    detached_nodes: &mut Vec<bf_mc_node_hdl_t>,
) -> AsicResult<()> {
    match detach_node_from_group(bf.mcast_hdl, bf.dev_id, mgrp_hdl, node_hdl) {
        Ok(()) => {}
        Err(AsicError::Missing(_)) => {
            if retained_node_assoc(bf.mcast_hdl, bf.dev_id, mgrp_hdl, node_hdl)?
                == RetainedNode::Gone
            {
                return Ok(());
            }
        }
        Err(e) => {
            return match retained_node_assoc(
                bf.mcast_hdl,
                bf.dev_id,
                mgrp_hdl,
                node_hdl,
            ) {
                Ok(RetainedNode::Gone) => Ok(()),
                _ => Err(e),
            };
        }
    }

    match node_destroy(bf.mcast_hdl, bf.dev_id, node_hdl) {
        Ok(()) | Err(AsicError::Missing(_)) => {}
        Err(e) => {
            error!(
                log,
                "multicast node detached but not destroyed";
                "node_hdl" => format!("{node_hdl:#x}"),
                "error" => ?e,
            );
            detached_nodes.push(node_hdl);
        }
    }
    Ok(())
}

/// Retry destroying the handles in `detached_nodes` within the domain state,
/// keeping any that remain in a failing state, and returning the first failure.
fn destroy_detached_nodes(
    log: &slog::Logger,
    bf: &BfCommon,
    domain: &mut DomainState,
) -> Option<AsicError> {
    let mut first_error = None;
    for node_hdl in std::mem::take(&mut domain.detached_nodes) {
        if let Ok(RetainedNode::Gone) = retained_node_assoc(
            bf.mcast_hdl,
            bf.dev_id,
            domain.mgrp_hdl,
            node_hdl,
        ) {
            continue;
        }
        match node_destroy(bf.mcast_hdl, bf.dev_id, node_hdl) {
            Ok(()) | Err(AsicError::Missing(_)) => {}
            Err(e) => {
                error!(
                    log,
                    "failed to destroy detached multicast node";
                    "node_hdl" => format!("{node_hdl:#x}"),
                    "domain" => domain.id,
                    "error" => ?e,
                );
                first_error.get_or_insert(e);
                domain.detached_nodes.push(node_hdl);
            }
        }
    }
    first_error
}

fn set_max_node_threshold(
    mcast_hdl: bf_mc_session_hdl_t,
    dev_id: bf_dev_id_t,
    node_count: i32,
    node_port_lag_count: i32,
) -> AsicResult<()> {
    unsafe {
        bf_mc_set_max_node_threshold(
            mcast_hdl,
            dev_id,
            node_count,
            node_port_lag_count,
        )
        .check_error("setting max node threshold")?;
    }

    Ok(())
}

/// All multicast domains.
pub fn domains(hdl: &Handle) -> Vec<u16> {
    let mut list = Vec::new();
    let domains = hdl.domains.lock().unwrap();

    for domain in (*domains).keys() {
        list.push(*domain)
    }

    list.sort_unstable();
    list
}

// NOTE: `bf_mc_node_get_association` reads the SDE's software map. Associate
// and disassociate update that map before sending the write list, and a failed
// send leaves the map changed. After such a failure this list can disagree
// with what the hardware replicates, and dpd can't detect it.
fn domain_ports(hdl: &Handle, domain: &DomainState) -> AsicResult<Vec<u16>> {
    let mut list = Vec::new();
    let bf = hdl.bf_get();

    for (port, mc) in &domain.ports {
        if retained_node_assoc(
            bf.mcast_hdl,
            bf.dev_id,
            domain.mgrp_hdl,
            mc.node_hdl,
        )? == RetainedNode::Associated
        {
            list.push(*port);
        }
    }

    list.sort_unstable();
    Ok(list)
}

/// Get the number of ports in a multicast domain.
pub fn domain_port_count(hdl: &Handle, group_id: u16) -> AsicResult<usize> {
    domain_port_list(hdl, group_id).map(|ports| ports.len())
}

pub fn domain_port_list(hdl: &Handle, group_id: u16) -> AsicResult<Vec<u16>> {
    let domains = hdl.domains.lock().unwrap();
    match domains.get(&group_id) {
        Some(d) => domain_ports(hdl, d),
        None => Err(AsicError::Missing("no such domain".to_string())),
    }
}

/// Add a port to a multicast domain.
pub fn domain_add_port(
    hdl: &Handle,
    group_id: u16,
    port: u16,
    rid: u16,
    level_1_excl_id: u16,
) -> AsicResult<()> {
    debug!(hdl.log, "adding port {} to multicast domain {}", port, group_id);

    let mut domains = hdl.domains.lock().unwrap();
    let domain = match domains.get_mut(&group_id) {
        Some(d) => Ok(d),
        None => Err(AsicError::Missing("no such domain".to_string())),
    }?;

    let bf = hdl.bf_get();
    if let Some(node_hdl) = domain.ports.get(&port).map(|mc| mc.node_hdl) {
        match retained_node_assoc(
            bf.mcast_hdl,
            bf.dev_id,
            domain.mgrp_hdl,
            node_hdl,
        )? {
            RetainedNode::Associated => {
                return Err(AsicError::Exists(format!(
                    "port {port} already in multicast domain {group_id}"
                )));
            }
            RetainedNode::Detached => {
                return associate_node(
                    bf.mcast_hdl,
                    bf.dev_id,
                    domain.mgrp_hdl,
                    node_hdl,
                    level_1_excl_id,
                );
            }
            // The SDE may have reused this handle for another group.
            RetainedNode::Gone => {
                warn!(
                    hdl.log,
                    "dropping stale multicast node handle";
                    "node_hdl" => format!("{node_hdl:#x}"),
                    "domain" => group_id,
                    "port" => port,
                );
                domain.ports.remove(&port);
            }
        }
    }

    destroy_detached_nodes(&hdl.log, &bf, domain);

    // If we add LAG members (via lagmap) here, or ECMP nodes elsewhere, set
    // the corresponding PRE hash in configure_mcastv6 (see
    // dpd/p4/tofino_asic/sidecar.p4).
    let mut mc = MulticastState {
        node_hdl: 0,
        portmap: vec![0u8; BF_MC_PORT_ARRAY_SIZE],
        lagmap: vec![0u8; BF_MC_LAG_ARRAY_SIZE],
    };

    bit_set(&mut mc.portmap, port);
    mc.node_hdl = node_create(
        bf.mcast_hdl,
        bf.dev_id,
        rid,
        &mut mc.portmap,
        &mut mc.lagmap,
    )?;

    match associate_node(
        bf.mcast_hdl,
        bf.dev_id,
        domain.mgrp_hdl,
        mc.node_hdl,
        level_1_excl_id,
    ) {
        Ok(_) => {
            domain.ports.insert(port, mc);
            Ok(())
        }
        Err(e) => {
            match node_destroy(bf.mcast_hdl, bf.dev_id, mc.node_hdl) {
                Ok(()) | Err(AsicError::Missing(_)) => {}
                Err(x) => {
                    let node_hdl = mc.node_hdl;
                    let retained = match retained_node_assoc(
                        bf.mcast_hdl,
                        bf.dev_id,
                        domain.mgrp_hdl,
                        node_hdl,
                    ) {
                        Ok(RetainedNode::Gone) => "none",
                        assoc => {
                            domain.ports.insert(port, mc);
                            match assoc {
                                Ok(RetainedNode::Associated) => {
                                    "associated port"
                                }
                                Ok(RetainedNode::Detached) => {
                                    "unassociated port"
                                }
                                _ => "port, association unknown",
                            }
                        }
                    };
                    // TODO: count this path in a stat. It requires two SDE
                    // failures in a row, which makes a log line easy to miss.
                    error!(
                        hdl.log,
                        "post-failure multicast cleanup failed";
                        "node_hdl" => format!("{node_hdl:#x}"),
                        "domain" => group_id,
                        "port" => port,
                        "retained_as" => retained,
                        "error" => ?x,
                    );
                }
            }
            Err(e)
        }
    }
}

/// Remove a port from a multicast domain.
pub fn domain_remove_port(
    hdl: &Handle,
    group_id: u16,
    port: u16,
) -> AsicResult<()> {
    debug!(hdl.log, "removing {} from multicast domain {}", port, group_id);
    let mut domains = hdl.domains.lock().unwrap();
    let domain = match domains.get_mut(&group_id) {
        Some(d) => Ok(d),
        None => Err(AsicError::Missing("no such domain".to_string())),
    }?;

    let bf = hdl.bf_get();
    destroy_detached_nodes(&hdl.log, &bf, domain);

    let node_hdl = domain
        .ports
        .get(&port)
        .ok_or_else(|| AsicError::Missing("port not in domain".to_string()))?
        .node_hdl;

    detach_node(
        &hdl.log,
        &bf,
        domain.mgrp_hdl,
        node_hdl,
        &mut domain.detached_nodes,
    )?;

    domain.ports.remove(&port);
    Ok(())
}

/// Create a multicast domain.
pub fn domain_create(hdl: &Handle, group_id: u16) -> AsicResult<()> {
    info!(hdl.log, "creating multicast domain {}", group_id);
    let mut domains = hdl.domains.lock().unwrap();
    if domains.get(&group_id).is_some() {
        return Err(AsicError::Exists(format!(
            "multicast domain {group_id} already exists"
        )));
    };

    let bf = hdl.bf_get();

    let mgrp_hdl = mgrp_create(bf.mcast_hdl, bf.dev_id, group_id)?;
    domains.insert(
        group_id,
        DomainState {
            id: group_id,
            mgrp_hdl,
            ports: HashMap::new(),
            detached_nodes: Vec::new(),
        },
    );
    Ok(())
}

/// Destroy a multicast domain.
pub fn domain_destroy(hdl: &Handle, group_id: u16) -> AsicResult<()> {
    info!(hdl.log, "destroying multicast domain {}", group_id);
    let mut domains = hdl.domains.lock().unwrap();
    let domain = match domains.get_mut(&group_id) {
        Some(d) => Ok(d),
        None => Err(AsicError::Missing("no such domain".to_string())),
    }?;

    let bf = hdl.bf_get();

    let mgrp_hdl = domain.mgrp_hdl;
    let domain_id = domain.id;
    let mut first_err = None;
    domain.ports.retain(|port, mc| {
        if let Err(e) = detach_node(
            &hdl.log,
            &bf,
            mgrp_hdl,
            mc.node_hdl,
            &mut domain.detached_nodes,
        ) {
            error!(
                hdl.log,
                "cleaning up port {} for multicast domain {}: {:?}",
                port,
                domain_id,
                e
            );
            first_err.get_or_insert(e);
            true
        } else {
            false
        }
    });

    if let Some(e) = destroy_detached_nodes(&hdl.log, &bf, domain) {
        first_err.get_or_insert(e);
    }

    if let Some(e) = first_err {
        return Err(e);
    }

    match mgrp_destroy(bf.mcast_hdl, bf.dev_id, mgrp_hdl) {
        Ok(()) | Err(AsicError::Missing(_)) => {
            domains.remove(&group_id);
            Ok(())
        }
        Err(e) => {
            // Not a transient-error retry. The SDE removes the group from its
            // map before sending out the write list. If this send op fails, a
            // second destroy reports `Missing` and the stale domain entry can
            // be dropped.
            //
            // See `bf_mc_mgrp_destroy` in
            // https://github.com/p4lang/open-p4studio/blob/dd5906624cd588ab6a9b22149891fb317403461c/pkgsrc/bf-drivers/src/mc_mgr/mc_mgr_intf.c#L396-L441
            //
            // NOTE: if `mc_mgr_mgrp_destroy` fails inside the SDE, the MGID is
            // marked free but its record remains, with subsequent destroys or
            // creates of this ID failing. dpd can't repair this and it needs an
            // SDE fix or a restart.
            if matches!(
                mgrp_destroy(bf.mcast_hdl, bf.dev_id, mgrp_hdl),
                Ok(()) | Err(AsicError::Missing(_))
            ) {
                domains.remove(&group_id);
            }
            Err(e)
        }
    }
}

/// Retry destroying a domain's detached nodes.
///
/// If any destroy fails, return the first error and retain the failed
/// handles in the domain for retry.
pub fn domain_destroy_detached(hdl: &Handle, group_id: u16) -> AsicResult<()> {
    let mut domains = hdl.domains.lock().unwrap();
    let domain = domains
        .get_mut(&group_id)
        .ok_or_else(|| AsicError::Missing("no such domain".to_string()))?;

    if domain.detached_nodes.is_empty() {
        return Ok(());
    }

    let bf = hdl.bf_get();
    match destroy_detached_nodes(&hdl.log, &bf, domain) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Domain exists.
pub fn domain_exists(hdl: &Handle, group_id: u16) -> bool {
    let domains = hdl.domains.lock().unwrap();
    domains.contains_key(&group_id)
}

/// Get the total number of multicast domains.
pub fn domains_count(hdl: &Handle) -> AsicResult<usize> {
    let bf = hdl.bf_get();
    mgrp_get_count(hdl, bf.dev_id, 0)
}

/// Set the maximum number of multicast nodes.
pub fn set_max_nodes(
    hdl: &Handle,
    node_count: u32,
    node_port_lag_count: u32,
) -> AsicResult<()> {
    let bf = hdl.bf_get();
    set_max_node_threshold(
        bf.mcast_hdl,
        bf.dev_id,
        node_count as i32,
        node_port_lag_count as i32,
    )
}
