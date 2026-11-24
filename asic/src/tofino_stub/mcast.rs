// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::btree_map;

use aal::AsicId;
use serde::Deserialize;
use serde::Serialize;

use aal::AsicError;
use aal::AsicResult;

#[derive(Debug, Default)]
pub struct McGroupData {
    groups: BTreeMap<u16, BTreeSet<AsicId>>,
}

fn no_group(group_id: u16) -> AsicError {
    AsicError::Missing(format!("no such multicast group: {group_id}"))
}

impl McGroupData {
    /// Get the list of multicast domains.
    pub fn domains(&self) -> Vec<u16> {
        self.groups.keys().copied().collect()
    }

    pub fn domain_port_list(&self, group_id: u16) -> AsicResult<Vec<u16>> {
        let group =
            self.groups.get(&group_id).ok_or_else(|| no_group(group_id))?;
        let mut ports: Vec<u16> = group.iter().copied().collect();
        ports.sort_unstable();
        Ok(ports)
    }

    /// Add a port to a multicast domain.
    pub fn domain_port_add(
        &mut self,
        group_id: u16,
        port: u16,
        _rid: u16,
        _level1_excl_id: u16,
    ) -> AsicResult<()> {
        let group = match self.groups.get_mut(&group_id) {
            Some(g) => Ok(g),
            None => Err(no_group(group_id)),
        }?;

        match group.insert(port) {
            true => Ok(()),
            false => Err(AsicError::Exists(format!(
                "multicast group {group_id} already contains port {port}"
            ))),
        }
    }

    /// Remove a port from a multicast domain.
    pub fn domain_port_remove(
        &mut self,
        group_id: u16,
        port: u16,
    ) -> AsicResult<()> {
        let group = match self.groups.get_mut(&group_id) {
            Some(g) => Ok(g),
            None => Err(no_group(group_id)),
        }?;

        match group.remove(&port) {
            true => Ok(()),
            false => Err(AsicError::Missing(format!(
                "multicast group {group_id} doesn't contain port {port}"
            ))),
        }
    }

    /// Create a multicast domain.
    pub fn domain_create(&mut self, group_id: u16) -> AsicResult<()> {
        match self.groups.entry(group_id) {
            btree_map::Entry::Occupied(_) => Err(AsicError::Exists(format!(
                "multicast group {group_id} already exists"
            ))),
            btree_map::Entry::Vacant(slot) => {
                slot.insert(BTreeSet::new());
                Ok(())
            }
        }
    }

    /// Destroy a multicast domain.
    pub fn domain_destroy(&mut self, group_id: u16) -> AsicResult<()> {
        match self.groups.remove(&group_id) {
            Some(_) => Ok(()),
            None => Err(no_group(group_id)),
        }
    }

    /// Get the total number of multicast domains.
    pub fn domains_count(&self) -> usize {
        self.groups.len()
    }

    /// Set the maximum number of nodes in a multicast group.
    pub fn set_max_nodes(
        &mut self,
        max_nodes: u32,
        _max_link_aggregated_nodes: u32,
    ) -> AsicResult<()> {
        let total = self.domains_count();
        if total as u32 > max_nodes {
            return Err(AsicError::InvalidArg(format!(
                "number of multicast groups {total} exceeds max nodes {max_nodes}"
            )));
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

impl std::fmt::Display for McOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
