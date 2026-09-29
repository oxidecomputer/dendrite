// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Functional code for the latest versions of types.

mod addr;
mod attached_subnet;
mod link;
pub(crate) mod mcast;
mod misc;
mod nat;
pub(crate) mod network;
pub(crate) mod oxstats;
pub(crate) mod port;
mod port_map;
mod route;
mod serdes;
mod switch_identifiers;
pub(crate) mod table;
#[cfg(test)]
pub(crate) mod test_util;
mod transceivers;
