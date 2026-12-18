// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Versioned types for the DPD API.
//!
//! # Adding a new API version
//!
//! When adding a new API version N with added or changed types:
//!
//! 1. Create `<version_name>/mod.rs`, where `<version_name>` is the lowercase
//!    form of the new version's identifier, as defined in the API trait's
//!    `api_versions!` macro.
//!
//! 2. Add to the end of this list:
//!
//!    ```rust,ignore
//!    #[path = "<version_name>/mod.rs"]
//!    pub mod vN;
//!    ```
//!
//! 3. Add your types to the new module, mirroring the module structure from
//!    earlier versions.
//!
//! 4. Update `latest.rs` with new and updated types from the new version.
//!
//! For more information, see the [detailed guide] and [RFD 619].
//!
//! [detailed guide]: https://github.com/oxidecomputer/dropshot-api-manager/blob/main/guides/new-version.md
//! [RFD 619]: https://rfd.shared.oxide.computer/rfd/619

mod impls;
pub mod latest;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[path = "initial/mod.rs"]
pub mod v1;
#[path = "asic_details/mod.rs"]
pub mod v10;
#[path = "wallclock_history/mod.rs"]
pub mod v11;
#[path = "prbs_error_tracking/mod.rs"]
pub mod v12;
#[path = "allow_ddm_traffic/mod.rs"]
pub mod v13;
#[path = "openapi_lint/mod.rs"]
pub mod v14;
#[path = "mcast_external_scope/mod.rs"]
pub mod v15;
#[path = "mcast_derived_inner_mac/mod.rs"]
pub mod v16;
#[path = "attached_subnets/mod.rs"]
pub mod v3;
#[path = "v4_over_v6_routes/mod.rs"]
pub mod v4;
#[path = "consolidated_v4_routes/mod.rs"]
pub mod v6;
#[path = "mcast_source_filter_any/mod.rs"]
pub mod v7;
#[path = "mcast_strict_underlay/mod.rs"]
pub mod v8;
#[path = "snapshot/mod.rs"]
pub mod v9;
