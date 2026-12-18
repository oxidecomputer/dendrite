// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::collections::HashMap;
use std::collections::HashSet;

use schemars::JsonSchema;
use serde::Deserialize;
use serde::Serialize;

use super::addr::RouterIfaceIpAddr;

/// The configuration that should be atomically applied to a switch port.
#[derive(Default, Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct PortSettings {
    /// The link settings to apply to the port on a per-link basis. Any links
    /// not in this map that are resident on the switch port will be removed.
    /// Any links that are in this map that are not resident on the switch port
    /// will be added. Any links that are resident on the switch port and in
    /// this map, and are different, will be modified. Links are indexed by
    /// spatial index within the port.
    pub links: HashMap<u8, LinkSettings>,
}

/// Defines the configuration and addresses that should be applied
/// to a a single link.
///
/// When used with a tag, only addresses belonging to the associated
/// tag are reconciled. Other tags' addresses on this link are untouched.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct LinkSettings {
    pub params: crate::v14::link::LinkCreate,
    pub addrs: HashSet<RouterIfaceIpAddr>,
}

impl From<crate::v14::port::LinkSettings> for LinkSettings {
    /// Conversion drops any addresses for which
    /// [`RouterIfaceIpAddr::try_new`] fails.
    fn from(value: crate::v14::port::LinkSettings) -> Self {
        Self {
            params: value.params,
            addrs: value
                .addrs
                .into_iter()
                .filter_map(|addr| RouterIfaceIpAddr::try_new(addr).ok())
                .collect(),
        }
    }
}

impl From<crate::v14::port::PortSettings> for PortSettings {
    fn from(value: crate::v14::port::PortSettings) -> Self {
        Self {
            links: value
                .links
                .into_iter()
                .map(|(k, v)| (k, v.into()))
                .collect(),
        }
    }
}

impl From<LinkSettings> for crate::v14::port::LinkSettings {
    fn from(value: LinkSettings) -> Self {
        Self {
            params: value.params,
            addrs: value.addrs.iter().map(RouterIfaceIpAddr::inner).collect(),
        }
    }
}

impl From<PortSettings> for crate::v14::port::PortSettings {
    fn from(value: PortSettings) -> Self {
        Self {
            links: value
                .links
                .into_iter()
                .map(|(k, v)| (k, v.into()))
                .collect(),
        }
    }
}
