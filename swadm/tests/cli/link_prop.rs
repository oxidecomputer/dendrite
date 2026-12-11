// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Observes how swadm formats link property outputs.

use anyhow::Context;
use serial_test::serial;

use crate::among;
use crate::cmd;
use crate::common;

/// Compares swadm link ls parseable output.
#[test]
#[serial]
#[ignore]
fn ls_parseable() -> anyhow::Result<()> {
    // This is a suspicious configuration for "int0", but all we care about
    // in the test is consistency.
    common::reset_link("int0", "int0/0", "10g", "none")
        .context("Reset int0")?;

    // Reset all the rear links to ensure consistency regardless of test order.
    for idx in 0..=31 {
        let port = format!("rear{idx}");
        let link = format!("{port}/0");
        common::reset_100g_link(&port, &link)
            .with_context(|| format!("Failed to reset {link}"))?;
    }

    cmd::swadm("link ls -p -o path,media,prbs,speed,fec,autoneg,enabled,mac")?
        .retain_lines(&among!["int0", "rear"]?)
        .try_expectorate("link_prop_ls_parseable.txt")
}

#[test]
#[serial]
#[ignore]
fn get_prop() -> anyhow::Result<()> {
    let port = "rear0";
    let link = "rear0/0";

    common::reset_100g_link(port, link).context("failed to reset link")?;

    let get_prop = |property: &str| {
        cmd::swadm(format!("link get-prop {link} {property}"))?
            .try_expectorate(&format!("link_prop_get_{property}.txt"))
    };

    cmd::retry(|| get_prop("enabled"))?;
    for property in
        ["media", "prbs", "speed", "fec", "autoneg", "enabled", "mac"]
    {
        get_prop(property)?;
    }

    Ok(())
}
