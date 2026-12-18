// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use dpd_types::addr::RouterIfaceIpAddr;
use dpd_types::addr::RouterIfaceIpv4Addr;
use dpd_types::addr::RouterIfaceIpv6Addr;

/// Conversion helpers for [`std::net::IpAddr`] power users.
pub trait IpAddrLike: Sized + Copy + Into<IpAddr> {
    /// Constructs self from an IP address.
    ///
    /// This must not map IPv4 addresses to v6.
    fn from_ip(addr: IpAddr) -> Option<Self>;

    /// Constructs an IP address from self.
    fn to_ip(self) -> IpAddr {
        self.into()
    }

    /// Returns an inner IPv4 address if one exists.
    fn v4(self) -> Option<Ipv4Addr> {
        match self.to_ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// Returns an inner IPv6 address if one exists.
    fn v6(self) -> Option<Ipv6Addr> {
        match self.to_ip() {
            IpAddr::V4(_) => None,
            IpAddr::V6(v6) => Some(v6),
        }
    }
}

impl IpAddrLike for Ipv4Addr {
    fn from_ip(addr: IpAddr) -> Option<Self> {
        match addr {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    }
}

impl IpAddrLike for Ipv6Addr {
    fn from_ip(addr: IpAddr) -> Option<Self> {
        match addr {
            IpAddr::V4(_) => None,
            IpAddr::V6(v6) => Some(v6),
        }
    }
}

impl IpAddrLike for IpAddr {
    fn from_ip(addr: IpAddr) -> Option<Self> {
        Some(addr)
    }
}

impl IpAddrLike for RouterIfaceIpAddr {
    fn from_ip(addr: IpAddr) -> Option<Self> {
        RouterIfaceIpAddr::try_new(addr).ok()
    }
}

impl IpAddrLike for RouterIfaceIpv4Addr {
    fn from_ip(addr: IpAddr) -> Option<Self> {
        RouterIfaceIpv4Addr::try_new(addr.v4()?).ok()
    }
}

impl IpAddrLike for RouterIfaceIpv6Addr {
    fn from_ip(addr: IpAddr) -> Option<Self> {
        RouterIfaceIpv6Addr::try_new(addr.v6()?).ok()
    }
}
