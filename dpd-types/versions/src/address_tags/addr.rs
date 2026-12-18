// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::net::AddrParseError;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use schemars::JsonSchema;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;

/// Enumerates why a conversion involving [`RouterIfaceIpAddr`]
/// may fail.
#[derive(Debug, Error)]
pub enum RouterIfaceIpAddrErr {
    /// This is a *host* loopback address, totally separate
    /// from a switch "loopback" address.
    #[error("Forbidden address type 'HostLoopback': {0}")]
    HostLoopback(IpAddr),

    #[error("Forbidden address type 'Unspecified': {0}")]
    Unspecified(IpAddr),

    #[error("Forbidden address type 'Multicast': {0}")]
    Multicast(IpAddr),

    #[error("Forbidden address type 'Link Local': {0}")]
    LinkLocal(IpAddr),

    #[error("Forbidden address type 'Broadcast': {0}")]
    Broadcast(IpAddr),

    #[error("Forbidden address type 'IPv4 mapped IPv6': {0}")]
    Ipv4MappedV6(IpAddr),

    #[error("IP address could not be parsed: {0}")]
    Parse(#[from] AddrParseError),
}

/// An IP address that may be registered on a switch interface
/// managed by DPD.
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
    JsonSchema,
)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RouterIfaceIpAddr {
    V4(RouterIfaceIpv4Addr),
    V6(RouterIfaceIpv6Addr),
}

/// An IPv4 address that may be registered on a switch interface
/// managed by DPD.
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
    JsonSchema,
)]
#[serde(try_from = "Ipv4Addr", into = "Ipv4Addr")]
pub struct RouterIfaceIpv4Addr(pub(crate) Ipv4Addr);

/// An IPv6 address that may be registered on a switch interface
/// managed by DPD.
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
    JsonSchema,
)]
#[serde(try_from = "Ipv6Addr", into = "Ipv6Addr")]
pub struct RouterIfaceIpv6Addr(pub(crate) Ipv6Addr);

/// A pagination token for listing tagged IPv4 and IPv6 addresses.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct IpToken<A> {
    pub ip: A,
    #[serde(default)]
    pub tag: String,
}

#[cfg(test)]
mod addr_tests {
    use serde_json::json;

    use crate::v16::addr::RouterIfaceIpAddr;

    /// [`RouterIfaceIpAddr`] deserialization must block disallowed addresses.
    #[test]
    fn deserialize() {
        let bad = json!({
            "type":"v4",
            "value":"127.0.0.1"
        });
        serde_json::from_str::<RouterIfaceIpAddr>(
            &serde_json::to_string(&bad).unwrap(),
        )
        .expect_err("Localhost not allowed");

        let good = json!({
            "type":"v4",
            "value":"1.2.3.4"
        });
        serde_json::from_str::<RouterIfaceIpAddr>(
            &serde_json::to_string(&good).unwrap(),
        )
        .expect("Routable addr is allowed");
    }
}
