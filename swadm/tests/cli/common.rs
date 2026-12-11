// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Common swadm commands used across various test modules.

use crate::cmd;
use anyhow::bail;

/// Calls `swadm link delete` and loops until seeing a 404.
///
/// Returns error if the link isn't removed before timeout.
pub fn delete_link(link: &str) -> anyhow::Result<()> {
    // This will fail if the link is already gone, which is fine.
    let _ = cmd::swadm(format!("link delete {link}"));

    cmd::retry(|| {
        let e = match cmd::swadm(format!("link get {link}")) {
            Ok(got) => bail!("Get cmd on deleted link should fail: {got:?}"),
            Err(e) => e,
        };

        cmd::Output::try_from(e)?
            // Remove headers with UUID and timestamp
            .trunc_at("headers:")
            .try_expectorate("delete_link_404.txt")
    })
}

/// Deletes the link if present and creates a new enabled link
/// with the given speed and FEC.
pub fn reset_link(
    port: &str,
    link: &str,
    speed: &str,
    fec: &str,
) -> anyhow::Result<()> {
    self::delete_link(link)?;

    cmd::swadm(format!("link create {port} -s {speed} --fec {fec}"))?;
    cmd::swadm(format!("link enable {link}"))?;

    cmd::retry(|| {
        cmd::swadm(format!("link get {link} -v"))?
            .retain_lines(&crate::among!["State", "Speed"]?)
            .try_expectorate(&format!("reset_{speed}_link.txt"))
    })
}

/// Deletes the link if present and creates a new 100G link in its place.
pub fn reset_100g_link(port: &str, link: &str) -> anyhow::Result<()> {
    self::reset_link(port, link, "100g", "rs")
}
