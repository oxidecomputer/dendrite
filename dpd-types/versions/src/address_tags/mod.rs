// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Version [`ADDRESS_TAGS`] of dpd's API.
//!
//! Changes include the following:
//!
//! - Require tags in port_settings_apply and get.
//! - Remove tag from port_settings_clear.
//! - Use optional tags in link and loopback address deletion.
//! - Remove link reset endpoints.
//! - Expose a newtype for port_settings_* addresses.

pub mod addr;
pub mod misc;
pub mod port;
