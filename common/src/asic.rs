// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use clap::ValueEnum;
use serde::Deserialize;
use serde::Serialize;

/// Dendrite exposes low-level packet-switching functionality
/// to higher-level control plane daemons. Certain dendrite
/// services are generic over any opaque "asic" implementation,
/// which makes dendrite more portable and testable.
///
/// This lists all the asic backends that dendrite supports.
#[derive(
    Clone,
    Copy,
    Debug,
    ValueEnum,
    Serialize,
    Deserialize,
    PartialEq,
    Eq,
    Default,
)]
pub enum AsicTarget {
    /// A production build managing the Tofino asic.
    /// Runs a P4 program on sidecar.
    #[default]
    Tofino,

    /// The functional software-defined asic that's used
    /// in emulated end to end test environments.
    /// Runs a P4 program compiled by x4c.
    SoftNpu,

    /// Runs business logic and APIs without any underlying
    /// medium for handling packets.
    /// Supports an opt-in config for injecting asic failures.
    Stub,
}
