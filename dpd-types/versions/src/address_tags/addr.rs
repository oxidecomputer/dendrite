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
use schemars::schema::SchemaObject;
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
)]
#[serde(try_from = "IpAddr", into = "IpAddr", rename_all = "snake_case")]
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

// By default, `RouterIfaceIpAddr` is serialized as an object of
// the form `{ tag: "v4/v6", addr }`.
//
// IPv4 and IPv6 addresses are distinguishable without an enum variant,
// and serializing/deserializing them as flat strings is smaller and
// more readable.
//
// schemars v0.8 doesn't respect serde's try_from/into, so the desired
// shape is described here manually.
//
// Consider removing this once dropshot/issues/1375 is resolved.
impl JsonSchema for RouterIfaceIpAddr {
    fn schema_name() -> String {
        stringify!(RouterIfaceIpAddr).to_string()
    }

    fn json_schema(
        generator: &mut schemars::r#gen::SchemaGenerator,
    ) -> schemars::schema::Schema {
        let mut obj = SchemaObject::from(IpAddr::json_schema(generator));
        obj.metadata().description = Some(
            "An IP address that may be registered on a switch interface managed by DPD.".to_string(),
        );
        obj.into()
    }
}

#[cfg(test)]
mod addr_tests {
    use std::str::FromStr;

    use crate::v16::addr::RouterIfaceIpAddr;

    /// [`RouterIfaceIpAddr`] deserialization must block disallowed addresses.
    #[test]
    fn deserialize_bad() {
        serde_json::from_str::<RouterIfaceIpAddr>(r#""127.0.0.1""#)
            .expect_err("Localhost not allowed");
    }

    #[test]
    fn deserialize_good() {
        serde_json::from_str::<RouterIfaceIpAddr>(r#""1.2.3.4""#)
            .expect("Routable addr is allowed");
    }

    #[test]
    fn serialize_round_trip() {
        let before = RouterIfaceIpAddr::from_str("fd00::1").unwrap();
        let after = serde_json::from_str(
            &serde_json::to_string(&before).expect("addr should serialize"),
        )
        .expect("addr should deserialize");
        assert_eq!(before, after);
    }
}
