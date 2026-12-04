// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! NAT types changed in API version `MCAST_EXTERNAL_SCOPE`.

use std::net::{Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::network::NatTarget;
use crate::v1;

/// Represents an IPv4 or IPv6 NAT reservation.
#[derive(Debug, Copy, Clone, Deserialize, JsonSchema, Serialize)]
#[schemars(rename = "IpNat{T}")]
pub struct IpNat<T> {
    pub external: T,
    pub low: u16,
    pub high: u16,
    pub target: NatTarget,
}

impl From<IpNat<Ipv6Addr>> for v1::nat::Ipv6Nat {
    fn from(nat: IpNat<Ipv6Addr>) -> Self {
        Self {
            external: nat.external,
            low: nat.low,
            high: nat.high,
            target: nat.target.into(),
        }
    }
}

impl From<IpNat<Ipv4Addr>> for v1::nat::Ipv4Nat {
    fn from(nat: IpNat<Ipv4Addr>) -> Self {
        Self {
            external: nat.external,
            low: nat.low,
            high: nat.high,
            target: nat.target.into(),
        }
    }
}
