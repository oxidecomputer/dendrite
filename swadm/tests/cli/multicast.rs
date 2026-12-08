// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use anyhow::Context;
use serial_test::serial;

use crate::cmd;

const TEST_TAG: &str = "swadm_multicast_test";

const EXT_IPV4: Ipv4Addr = Ipv4Addr::new(232, 123, 45, 99);
const EXT_IPV4_ASM: Ipv4Addr = Ipv4Addr::new(224, 0, 1, 50);
const EXT_SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const EXT_SOURCE_2: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const EXT_IPV4_DEFAULT_TAG: Ipv4Addr = Ipv4Addr::new(224, 0, 1, 51);
const EXT_VLAN: u16 = 10;
const EXT_VNI: u32 = 77;

const UNDERLAY_IPV6: Ipv6Addr = Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0x5ad, 1);
const UNDERLAY_IPV6_EMPTY: Ipv6Addr =
    Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0x5ad, 2);
const UNDERLAY_IPV6_SPARE: Ipv6Addr =
    Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0x5ad, 3);
const UNDERLAY_IPV6_DEFAULT_TAG: Ipv6Addr =
    Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0x5ad, 4);
const UNDERLAY_IPV6_MIXED_TAG: Ipv6Addr =
    Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0x5ad, 5);

const OTHER_TAG: &str = "swadm_multicast_other";
const EXT_IPV4_MIXED_TAG: Ipv4Addr = Ipv4Addr::new(224, 0, 1, 52);

const MEMBER_LINK: &str = "int0/0";
const INNER_MAC: &str = "11:22:33:44:55:66";

/// Delete the test groups, then (re-)create the two external groups and their
/// underlay groups with `swadm multicast add`. The returned [`Cleanup`] guard
/// deletes them again.
///
/// Members here keep to a fixed link so that the rendered
/// `port/link(direction)` remains stable across runs. Each external group
/// targets its own underlay group because dpd enforces a 1:1 mapping between
/// an external group and its underlay NAT target.
fn create_groups() -> anyhow::Result<Cleanup> {
    let cleanup = reset()?;

    cmd::swadm(format!("link get {MEMBER_LINK}"))
        .with_context(|| format!("member link {MEMBER_LINK} is missing"))?;

    for args in add_args() {
        cmd::swadm(&args).with_context(|| format!("swadm {args}"))?;
    }

    Ok(cleanup)
}

/// Delete the test groups and return a guard that deletes them again.
fn reset() -> anyhow::Result<Cleanup> {
    delete_groups()?;
    Ok(Cleanup)
}

/// Deletes the test groups when a test returns early or panics.
///
/// [`Cleanup::finish`] runs the same deletion and reports its errors.
#[must_use]
struct Cleanup;

impl Cleanup {
    fn finish(self) -> anyhow::Result<()> {
        std::mem::forget(self);
        delete_groups()
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Err(e) = delete_groups() {
            eprintln!("failed to delete multicast test groups: {e:#}");
        }
    }
}

fn add_args() -> [String; 2] {
    [
        format!(
            "multicast add {EXT_IPV4} -i {UNDERLAY_IPV6} \
             --member {MEMBER_LINK}:underlay --member {MEMBER_LINK}:external \
             -m {INNER_MAC} -v {EXT_VNI} --vlan {EXT_VLAN} -s {EXT_SOURCE} \
             -s {EXT_SOURCE_2} -t {TEST_TAG}"
        ),
        format!(
            "multicast add {EXT_IPV4_ASM} --underlay {UNDERLAY_IPV6_EMPTY} \
             --mac {INNER_MAC} --vni {EXT_VNI} --tag {TEST_TAG}"
        ),
    ]
}

fn delete_groups() -> anyhow::Result<()> {
    let (rt, client) = test_dpd()?;
    rt.block_on(delete_mixed_tag_groups(&client))?;
    for group in [EXT_IPV4, EXT_IPV4_ASM] {
        cmd::swadm(format!("multicast del {group} -t {TEST_TAG}"))?;
    }
    cmd::swadm(format!("multicast del {EXT_IPV4_DEFAULT_TAG}"))?;
    cmd::swadm(format!(
        "multicast del {UNDERLAY_IPV6_DEFAULT_TAG} --underlay-only"
    ))?;
    for group in [UNDERLAY_IPV6, UNDERLAY_IPV6_EMPTY, UNDERLAY_IPV6_SPARE] {
        cmd::swadm(format!(
            "multicast del {group} --underlay-only -t {TEST_TAG}"
        ))?;
    }
    Ok(())
}

#[test]
#[serial]
#[ignore]
fn multicast_list() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    for (args, file) in [
        (format!("multicast list -t {TEST_TAG}"), "multicast_list.txt"),
        (
            format!("multicast list -t {TEST_TAG} --kind underlay"),
            "multicast_list_underlay.txt",
        ),
        (
            format!("multicast list -t {TEST_TAG} -k external"),
            "multicast_list_tag_external.txt",
        ),
        (
            "multicast ls -t no_such_tag".to_string(),
            "multicast_list_tag_none.txt",
        ),
    ] {
        cmd::swadm(args)?.mask(&*cmd::re::GROUP_ID).try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_get() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V4(EXT_IPV4_ASM), "multicast_get_external_asm.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
        (IpAddr::V6(UNDERLAY_IPV6_EMPTY), "multicast_get_underlay_empty.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_get_not_found() -> anyhow::Result<()> {
    let cleanup = reset()?;

    let err = cmd::swadm(format!("multicast get {EXT_IPV4}"))
        .expect_err("get on a missing group should fail");

    cmd::Output::try_from(err)?
        .trunc_at("headers:")
        .try_expectorate("multicast_get_not_found.txt")?;
    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_del_rejects_external_tag_mismatch() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let err = cmd::swadm(format!("multicast del {EXT_IPV4} -t other_tag"))
        .expect_err("a mismatched external tag should prevent deletion");
    cmd::Output::try_from(err)?
        .try_expectorate("multicast_del_external_tag_mismatch.txt")?;

    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_del_rejects_underlay_only_external() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let err = cmd::swadm(format!(
        "multicast del {EXT_IPV4} --underlay-only -t {TEST_TAG}"
    ))
    .expect_err("--underlay-only should reject external groups");
    cmd::Output::try_from(err)?
        .try_expectorate("multicast_del_underlay_only_external.txt")?;

    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_del_rejects_underlay() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let err =
        cmd::swadm(format!("multicast del {UNDERLAY_IPV6} -t {TEST_TAG}"))
            .expect_err("del on an underlay group should fail");
    cmd::Output::try_from(err)?
        .try_expectorate("multicast_del_underlay.txt")?;

    let err = cmd::swadm(format!(
        "multicast del {UNDERLAY_IPV6} --underlay-only -t {TEST_TAG}"
    ))
    .expect_err("a referenced underlay group should not be deleted");
    cmd::Output::try_from(err)?
        .trunc_at("headers:")
        .try_expectorate("multicast_del_underlay_referenced.txt")?;

    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_add_del_are_idempotent() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    cmd::swadm(format!(
        "multicast add {EXT_IPV4_ASM} --underlay {UNDERLAY_IPV6_EMPTY} \
         --mac {INNER_MAC} --vni {EXT_VNI} -s {EXT_SOURCE} --tag {TEST_TAG}"
    ))?;
    cmd::swadm(format!("multicast get {EXT_IPV4_ASM}"))?
        .mask(&*cmd::re::GROUP_ID)
        .try_expectorate("multicast_get_external_asm_source.txt")?;
    for args in add_args() {
        cmd::swadm(&args).with_context(|| format!("re-run swadm {args}"))?;
    }
    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V4(EXT_IPV4_ASM), "multicast_get_external_asm.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    for _ in 0..2 {
        cmd::swadm(format!("multicast del {EXT_IPV4} -t {TEST_TAG}"))?;
    }
    expect_not_found(IpAddr::V4(EXT_IPV4), "multicast_get_not_found.txt")?;
    expect_not_found(
        IpAddr::V6(UNDERLAY_IPV6),
        "multicast_get_not_found_underlay.txt",
    )?;
    cmd::swadm(format!(
        "multicast del {UNDERLAY_IPV6} --underlay-only -t {TEST_TAG}"
    ))?;

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_add_finishes_with_underlay() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let (rt, client) = test_dpd()?;
    let tag = TEST_TAG.parse()?;
    rt.block_on(client.multicast_group_delete(&IpAddr::V4(EXT_IPV4), &tag))?;

    let [args, _] = add_args();
    cmd::swadm(&args).context("re-run add with the underlay left behind")?;
    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_del_rejects_other_underlay() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let err = cmd::swadm(format!(
        "multicast del {EXT_IPV4} -i {UNDERLAY_IPV6_EMPTY} -t {TEST_TAG}"
    ))
    .expect_err("-i should match the external group's NAT target");
    cmd::Output::try_from(err)?
        .try_expectorate("multicast_del_other_underlay.txt")?;

    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
        (IpAddr::V6(UNDERLAY_IPV6_EMPTY), "multicast_get_underlay_empty.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_del_keeps_referenced_underlay() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let err = cmd::swadm(format!(
        "multicast del {EXT_IPV4_MIXED_TAG} -i {UNDERLAY_IPV6} -t {TEST_TAG}"
    ))
    .expect_err("dpd should refuse to delete a referenced underlay");
    cmd::Output::try_from(err)?
        .trunc_at("headers:")
        .try_expectorate("multicast_del_referenced_underlay.txt")?;

    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_add_rejects_taken_underlay() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let err = cmd::swadm(format!(
        "multicast add {EXT_IPV4_MIXED_TAG} --underlay {UNDERLAY_IPV6} \
         --mac {INNER_MAC} --vni {EXT_VNI} --tag {TEST_TAG}"
    ))
    .expect_err("another external group already targets the underlay");
    cmd::Output::try_from(err)?
        .try_expectorate("multicast_add_taken_underlay.txt")?;

    expect_not_found(
        IpAddr::V4(EXT_IPV4_MIXED_TAG),
        "multicast_get_not_found_mixed_tag.txt",
    )?;
    cmd::swadm(format!("multicast get {UNDERLAY_IPV6}"))?
        .mask(&*cmd::re::GROUP_ID)
        .try_expectorate("multicast_get_underlay.txt")?;

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_add_rejects_changed_pair() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    for (args, file) in [
        (
            format!(
                "multicast add {EXT_IPV4_ASM} --underlay {UNDERLAY_IPV6_SPARE} \
                 --mac {INNER_MAC} --vni {EXT_VNI} --tag {TEST_TAG}"
            ),
            "multicast_add_repoint.txt",
        ),
        (
            format!(
                "multicast add {EXT_IPV4_ASM} --underlay {UNDERLAY_IPV6_EMPTY} \
                 --mac {INNER_MAC} --vni {EXT_VNI} --tag other_tag"
            ),
            "multicast_add_external_tag_mismatch.txt",
        ),
    ] {
        let err = cmd::swadm(&args).expect_err("add should refuse the change");
        cmd::Output::try_from(err)?.try_expectorate(file)?;
    }

    expect_not_found(
        IpAddr::V6(UNDERLAY_IPV6_SPARE),
        "multicast_get_not_found_spare.txt",
    )?;
    cmd::swadm(format!("multicast get {EXT_IPV4_ASM}"))?
        .mask(&*cmd::re::GROUP_ID)
        .try_expectorate("multicast_get_external_asm.txt")?;

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_add_rejects_changed_members() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let err = cmd::swadm(format!(
        "multicast add {EXT_IPV4} -i {UNDERLAY_IPV6} -m {INNER_MAC} \
         -v {EXT_VNI} --vlan {EXT_VLAN} -s {EXT_SOURCE} -s {EXT_SOURCE_2} \
         -t {TEST_TAG}"
    ))
    .expect_err("add should not change the members of an existing underlay");

    cmd::Output::try_from(err)?
        .trunc_at("; to change its members")
        .try_expectorate("multicast_add_changed_members.txt")?;

    for (group, file) in [
        (IpAddr::V4(EXT_IPV4), "multicast_get_external.txt"),
        (IpAddr::V6(UNDERLAY_IPV6), "multicast_get_underlay.txt"),
    ] {
        cmd::swadm(format!("multicast get {group}"))?
            .mask(&*cmd::re::GROUP_ID)
            .try_expectorate(file)?;
    }

    cleanup.finish()
}

#[test]
#[serial]
#[ignore]
fn multicast_del_finishes_with_underlay() -> anyhow::Result<()> {
    let cleanup = create_groups()?;

    let (rt, client) = test_dpd()?;
    let tag = TEST_TAG.parse()?;
    rt.block_on(client.multicast_group_delete(&IpAddr::V4(EXT_IPV4), &tag))?;

    cmd::swadm(format!("multicast del {EXT_IPV4} -t {TEST_TAG}"))?;
    cmd::swadm(format!("multicast get {UNDERLAY_IPV6}"))
        .context("del without -i leaves the underlay in place")?;

    cmd::swadm(format!(
        "multicast del {EXT_IPV4} -i {UNDERLAY_IPV6} -t {TEST_TAG}"
    ))?;
    expect_not_found(
        IpAddr::V6(UNDERLAY_IPV6),
        "multicast_get_not_found_underlay.txt",
    )?;

    cleanup.finish()
}

#[test]
fn multicast_add_rejects_underlay_group() -> anyhow::Result<()> {
    let err = cmd::swadm(format!(
        "multicast add {UNDERLAY_IPV6} -i {UNDERLAY_IPV6_EMPTY} \
         -m {INNER_MAC} -v {EXT_VNI}"
    ))
    .expect_err("an underlay address is not a valid external group");
    cmd::Output::try_from(err)?
        .trunc_at("': ")
        .try_expectorate("multicast_add_underlay_group.txt")
}

#[test]
#[serial]
#[ignore]
fn multicast_add_del_default_tag() -> anyhow::Result<()> {
    let cleanup = reset()?;

    cmd::swadm(format!(
        "multicast add {EXT_IPV4_DEFAULT_TAG} -i {UNDERLAY_IPV6_DEFAULT_TAG} \
         -m {INNER_MAC} -v {EXT_VNI}"
    ))?;
    cmd::swadm(format!("multicast get {EXT_IPV4_DEFAULT_TAG}"))?
        .mask(&*cmd::re::GROUP_ID)
        .try_expectorate("multicast_get_default_tag.txt")?;

    cmd::swadm(format!("multicast del {EXT_IPV4_DEFAULT_TAG}"))?;
    for (group, file) in [
        (
            IpAddr::V4(EXT_IPV4_DEFAULT_TAG),
            "multicast_get_not_found_default_tag.txt",
        ),
        (
            IpAddr::V6(UNDERLAY_IPV6_DEFAULT_TAG),
            "multicast_get_not_found_default_tag_underlay.txt",
        ),
    ] {
        expect_not_found(group, file)?;
    }

    cleanup.finish()
}

fn expect_not_found(group: IpAddr, file: &str) -> anyhow::Result<()> {
    let err = cmd::swadm(format!("multicast get {group}"))
        .expect_err("group should be gone");
    cmd::Output::try_from(err)?.trunc_at("headers:").try_expectorate(file)
}

fn test_dpd() -> anyhow::Result<(tokio::runtime::Runtime, dpd_client::Client)> {
    let client = dpd_client::Client::new(
        &format!("http://{}", cmd::dpd_endpoint()?),
        dpd_client::ClientState {
            tag: OTHER_TAG.to_string(),
            log: slog::Logger::root(slog::Discard, slog::o!()),
        },
    )?;
    Ok((tokio::runtime::Runtime::new()?, client))
}

async fn create_mixed_tag_groups(
    client: &dpd_client::Client,
) -> anyhow::Result<()> {
    use dpd_client::types;
    use dpd_types::mcast::{ExternalMulticastIp, UnderlayMulticastIpv6};

    let underlay = UnderlayMulticastIpv6::new(UNDERLAY_IPV6_MIXED_TAG)?;
    client
        .multicast_group_create_underlay(
            &types::MulticastGroupCreateUnderlayEntry {
                group_ip: underlay,
                tag: Some(OTHER_TAG.to_string()),
                members: vec![],
            },
        )
        .await?;
    client
        .multicast_group_create_external(
            &types::MulticastGroupCreateExternalEntry {
                group_ip: ExternalMulticastIp::new(IpAddr::V4(
                    EXT_IPV4_MIXED_TAG,
                ))?,
                tag: Some(TEST_TAG.to_string()),
                internal_forwarding: types::ExternalInternalForwarding {
                    nat_target: types::ExternalNatTarget {
                        internal_ip: underlay,
                        inner_mac: INNER_MAC
                            .parse::<common::network::MacAddr>()?
                            .into(),
                        vni: common::network::Vni::new(EXT_VNI)?,
                    },
                },
                external_forwarding: types::ExternalForwarding {
                    vlan_id: None,
                },
                sources: None,
            },
        )
        .await?;
    Ok(())
}

async fn delete_mixed_tag_groups(
    client: &dpd_client::Client,
) -> anyhow::Result<()> {
    for (group, tag) in [
        (IpAddr::V4(EXT_IPV4_MIXED_TAG), TEST_TAG),
        (IpAddr::V6(UNDERLAY_IPV6_MIXED_TAG), OTHER_TAG),
    ] {
        match client.multicast_group_delete(&group, &tag.parse()?).await {
            Err(e) if e.status() != Some(reqwest::StatusCode::NOT_FOUND) => {
                return Err(e).with_context(|| format!("delete {group}"));
            }
            _ => {}
        }
    }
    Ok(())
}

#[test]
#[serial]
#[ignore]
fn multicast_del_rejects_underlay_tag_mismatch() -> anyhow::Result<()> {
    let cleanup = reset()?;
    let (rt, client) = test_dpd()?;
    rt.block_on(create_mixed_tag_groups(&client))?;

    let err =
        cmd::swadm(format!("multicast del {EXT_IPV4_MIXED_TAG} -t {TEST_TAG}"))
            .expect_err("an underlay tag mismatch should prevent deletion");
    cmd::Output::try_from(err)?
        .try_expectorate("multicast_del_underlay_tag_mismatch.txt")?;

    for group in
        [IpAddr::V4(EXT_IPV4_MIXED_TAG), IpAddr::V6(UNDERLAY_IPV6_MIXED_TAG)]
    {
        cmd::swadm(format!("multicast get {group}")).with_context(|| {
            format!("{group} should survive the rejected delete")
        })?;
    }

    cleanup.finish()
}
