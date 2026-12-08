// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Version `MCAST_DERIVED_INNER_MAC` of the DPD API.
//!
//! Drops `inner_mac` from `ExternalNatTarget`. The switch derives the inner
//! destination MAC from the external group address.

pub mod mcast;
