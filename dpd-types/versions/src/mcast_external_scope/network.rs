// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Network types modified in API version `MCAST_EXTERNAL_SCOPE`.

use std::net::Ipv6Addr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::v1;
use crate::v1::network::MacAddr;
use crate::v3;

/// A validated Geneve Virtual Network Identifier.
///
/// A Geneve VNI is a 24-bit value used to identify virtual networks
/// encapsulated using the Generic Network Virtualization Encapsulation (Geneve)
/// protocol (RFC 8926). Any value above the 24-bit maximum of 16777215 is
/// rejected outright, whether it is built directly or parsed from a request.
// TODO: replace with a validated `Vni` newtype in oxnet, shared with
// `omicron_common::api::external::Vni` and `oxide_vpc::api::Vni`.
// This type checks only the 24-bit width. Reserved system and multicast VNI
// ranges are Omicron policy.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    JsonSchema,
    PartialEq,
    PartialOrd,
    Ord,
    Serialize,
)]
#[serde(try_from = "u32", into = "u32")]
pub struct Vni(#[schemars(range(max = 0xFF_FFFF))] pub(crate) u32);

/// Error raised while validating a [`Vni`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VniError {
    /// The value exceeds the 24-bit Geneve maximum.
    #[error(
        "VNI {value} exceeds the maximum 24-bit value {max}",
        max = Vni::MAX_VNI
    )]
    OutOfRange { value: u32 },
}

/// Error returned when parsing a [`Vni`] from a string.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VniParseError {
    /// The string could not be parsed as a `u32`.
    #[error("Invalid VNI '{0}': {1}")]
    InvalidInt(String, std::num::ParseIntError),
    /// The parsed integer was out of range.
    #[error(transparent)]
    Value(#[from] VniError),
}

impl TryFrom<u32> for Vni {
    type Error = VniError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Vni> for u32 {
    fn from(vni: Vni) -> Self {
        vni.0
    }
}

/// Represents an internal NAT target.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema, Serialize,
)]
pub struct NatTarget {
    pub internal_ip: Ipv6Addr,
    pub inner_mac: MacAddr,
    pub vni: Vni,
}

/** represents an internal target for either NAT or an external subnet mapping */
#[derive(
    Debug, Copy, Clone, Deserialize, Serialize, JsonSchema, Eq, PartialEq,
)]
pub struct InstanceTarget {
    pub internal_ip: Ipv6Addr,
    pub inner_mac: MacAddr,
    pub vni: Vni,
}

const _: () = assert!(Vni::MAX_VNI == v1::network::Vni::MAX_VNI);

impl From<v1::network::Vni> for Vni {
    fn from(vni: v1::network::Vni) -> Self {
        Self(vni.as_u32())
    }
}

impl From<Vni> for v1::network::Vni {
    fn from(vni: Vni) -> Self {
        Self::new(vni.as_u32()).expect("VNI ranges match across versions")
    }
}

impl From<v1::network::NatTarget> for NatTarget {
    fn from(target: v1::network::NatTarget) -> Self {
        Self {
            internal_ip: target.internal_ip,
            inner_mac: target.inner_mac,
            vni: target.vni.into(),
        }
    }
}

impl From<NatTarget> for v1::network::NatTarget {
    fn from(target: NatTarget) -> Self {
        Self {
            internal_ip: target.internal_ip,
            inner_mac: target.inner_mac,
            vni: target.vni.into(),
        }
    }
}

impl From<v3::network::InstanceTarget> for InstanceTarget {
    fn from(target: v3::network::InstanceTarget) -> Self {
        Self {
            internal_ip: target.internal_ip,
            inner_mac: target.inner_mac,
            vni: target.vni.into(),
        }
    }
}

impl From<InstanceTarget> for v3::network::InstanceTarget {
    fn from(target: InstanceTarget) -> Self {
        Self {
            internal_ip: target.internal_ip,
            inner_mac: target.inner_mac,
            vni: target.vni.into(),
        }
    }
}
