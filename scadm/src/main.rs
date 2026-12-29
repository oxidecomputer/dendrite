// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

#[cfg(target_os = "illumos")]
mod illumos;

#[cfg(target_os = "illumos")]
fn main() {
    illumos::main()
}

#[cfg(not(target_os = "illumos"))]
fn main() {
    eprintln!("scadm is only supported on illumos");
    std::process::exit(1);
}
