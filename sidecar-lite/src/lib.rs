// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

#![allow(clippy::too_many_arguments)]
#![allow(clippy::redundant_closure_call)]
#![allow(unexpected_cfgs)]

#[cfg(test)]
mod test;

p4_macro::use_p4!(
    p4 = "dpd/p4/softnpu/sidecar-lite.p4",
    pipeline_name = "main"
);
