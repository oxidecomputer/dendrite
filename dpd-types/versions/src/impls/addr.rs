// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::fmt::Display;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::str::FromStr;

use crate::latest::addr::RouterIfaceIpAddr;
use crate::latest::addr::RouterIfaceIpAddrErr;
use crate::v16::addr::RouterIfaceIpv4Addr;
use crate::v16::addr::RouterIfaceIpv6Addr;

impl RouterIfaceIpAddr {
    /// Constructs a new checked address or fails if `addr`
    /// is not a valid router address.
    pub const fn try_new(addr: IpAddr) -> Result<Self, RouterIfaceIpAddrErr> {
        // Gross because `?` is not yet const.
        // But const seems worthwhile on an exported type.
        match addr {
            IpAddr::V4(v4) => match RouterIfaceIpv4Addr::try_new(v4) {
                Ok(v4) => Ok(Self::V4(v4)),
                Err(e) => Err(e),
            },
            IpAddr::V6(v6) => match RouterIfaceIpv6Addr::try_new(v6) {
                Ok(v6) => Ok(Self::V6(v6)),
                Err(e) => Err(e),
            },
        }
    }

    /// Returns the checked IP address.
    pub const fn inner(&self) -> IpAddr {
        match self {
            Self::V4(v4) => IpAddr::V4(v4.inner()),
            Self::V6(v6) => IpAddr::V6(v6.inner()),
        }
    }
}

impl RouterIfaceIpv4Addr {
    /// Constructs a new checked address or fails if `addr`
    /// is not a valid IPv4 router address.
    pub const fn try_new(addr: Ipv4Addr) -> Result<Self, RouterIfaceIpAddrErr> {
        // Allow Class E (240.0.0.0/4) and Link Local (169.254.0.0/16).
        //
        // Some networks use these as standard routable unicast addresses,
        // which we need to support.

        let ip = IpAddr::V4(addr);
        let err = if addr.is_loopback() {
            RouterIfaceIpAddrErr::HostLoopback(ip)
        } else if addr.is_multicast() {
            RouterIfaceIpAddrErr::Multicast(ip)
        } else if addr.is_broadcast() {
            RouterIfaceIpAddrErr::Broadcast(ip)
        } else if addr.is_unspecified() {
            RouterIfaceIpAddrErr::Unspecified(ip)
        } else {
            return Ok(Self(addr));
        };

        Err(err)
    }

    /// Returns the checked IPv4 address.
    pub const fn inner(&self) -> Ipv4Addr {
        self.0
    }
}

impl RouterIfaceIpv6Addr {
    /// Constructs a new checked address or fails if `addr`
    /// is not a valid IPv6 router address.
    pub const fn try_new(addr: Ipv6Addr) -> Result<Self, RouterIfaceIpAddrErr> {
        // IPv6 link local addresses are intentionally excluded.
        // dpd manages them separately.

        let ip = IpAddr::V6(addr);
        let err = if addr.is_loopback() {
            RouterIfaceIpAddrErr::HostLoopback(ip)
        } else if addr.is_multicast() {
            RouterIfaceIpAddrErr::Multicast(ip)
        } else if addr.is_unspecified() {
            RouterIfaceIpAddrErr::Unspecified(ip)
        } else if addr.is_unicast_link_local() {
            RouterIfaceIpAddrErr::LinkLocal(ip)
        } else if addr.to_ipv4_mapped().is_some() {
            RouterIfaceIpAddrErr::Ipv4MappedV6(ip)
        } else {
            return Ok(Self(addr));
        };

        Err(err)
    }

    /// Returns the checked IPv6 address.
    pub const fn inner(&self) -> Ipv6Addr {
        self.0
    }
}

impl Display for RouterIfaceIpAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V4(v4) => v4.fmt(f),
            Self::V6(v6) => v6.fmt(f),
        }
    }
}

impl Display for RouterIfaceIpv4Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl Display for RouterIfaceIpv6Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for RouterIfaceIpAddr {
    type Err = RouterIfaceIpAddrErr;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s.parse()?)
    }
}

impl FromStr for RouterIfaceIpv4Addr {
    type Err = RouterIfaceIpAddrErr;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s.parse()?)
    }
}

impl FromStr for RouterIfaceIpv6Addr {
    type Err = RouterIfaceIpAddrErr;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s.parse()?)
    }
}

impl From<RouterIfaceIpAddr> for IpAddr {
    fn from(value: RouterIfaceIpAddr) -> Self {
        value.inner()
    }
}

impl From<RouterIfaceIpv4Addr> for IpAddr {
    fn from(value: RouterIfaceIpv4Addr) -> Self {
        value.inner().into()
    }
}

impl From<RouterIfaceIpv6Addr> for IpAddr {
    fn from(value: RouterIfaceIpv6Addr) -> Self {
        value.inner().into()
    }
}

impl From<RouterIfaceIpv4Addr> for Ipv4Addr {
    fn from(value: RouterIfaceIpv4Addr) -> Self {
        value.inner()
    }
}

impl From<RouterIfaceIpv6Addr> for Ipv6Addr {
    fn from(value: RouterIfaceIpv6Addr) -> Self {
        value.inner()
    }
}

impl From<RouterIfaceIpv4Addr> for RouterIfaceIpAddr {
    fn from(value: RouterIfaceIpv4Addr) -> Self {
        Self::V4(value)
    }
}

impl From<RouterIfaceIpv6Addr> for RouterIfaceIpAddr {
    fn from(value: RouterIfaceIpv6Addr) -> Self {
        Self::V6(value)
    }
}

impl TryFrom<IpAddr> for RouterIfaceIpAddr {
    type Error = RouterIfaceIpAddrErr;

    fn try_from(value: IpAddr) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<Ipv4Addr> for RouterIfaceIpv4Addr {
    type Error = RouterIfaceIpAddrErr;

    fn try_from(value: Ipv4Addr) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<Ipv6Addr> for RouterIfaceIpv6Addr {
    type Error = RouterIfaceIpAddrErr;

    fn try_from(value: Ipv6Addr) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}
