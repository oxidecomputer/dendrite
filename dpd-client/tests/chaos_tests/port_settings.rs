// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use super::harness::{
    expect_chaos, expect_not_found, expect_random_chaos, init_harness,
};
use super::util::{AckCheck, link_list_ipv4, link_list_ipv6};
use crate::chaos_tests::harness;
use crate::chaos_tests::util::HttpResponseCheck;

use anyhow::Context;
use asic::table_chaos;
use asic::tofino_stub::AsicConfig;
use asic::tofino_stub::chaos::Chaos;
use asic::tofino_stub::chaos::TableChaos;
use common::addr::IpAddrLike;
use common::table::TableType;
use common::test_utils::IpRng;
use common::test_utils::fname;
use common::test_utils::fname_hash;
use common::test_utils::retry;
use common::test_utils::retry::ReturnCode;
use dpd_client::types::{
    Ipv4Entry, Ipv6Entry, LinkCreate, LinkId, LinkSettings, LinkState, PortFec,
    PortId, PortSettings, PortSpeed,
};
use dpd_client::{Client, ROLLBACK_FAILURE_ERROR_CODE};
use futures::{StreamExt, TryStreamExt};
use http::status::StatusCode;
use pretty_assertions::{Comparison, assert_eq};
use rand::{Rng, RngCore};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use tokio::time::Duration;

const TESTING_RADIX: usize = 33;
// For tests that may need to be retried multiple times before the server has
// reached a stable state, how frequently should they be retried and when should
// we give up?
const RETRY_INTERVAL: Duration = Duration::from_millis(200);
const RETRY_MAX: Duration = Duration::from_secs(90);

/// A `LinkCreate` config with common defaults.
const TEST_LINK_CONF: LinkCreate = LinkCreate {
    lane: None,
    autoneg: false,
    kr: false,
    speed: PortSpeed::Speed100G,
    fec: Some(PortFec::None),
    tx_eq: None,
    allow_ddm_traffic: false,
};

const TAG1: &str = "chaos1";
const TAG2: &str = "chaos2";
const LINK0: LinkId = LinkId(0);
static QSFP0: LazyLock<PortId> =
    LazyLock::new(|| "qsfp0".parse().expect("qsfp0 should be a valid port"));

// A simple test to ensure that we can observe chaos from these tests. Chaos
// ASIC errors come back with HTTP code 418 which makes them easily observable
// here.
#[tokio::test]
async fn test_basic_autoneg_chaos() -> anyhow::Result<()> {
    let config = AsicConfig {
        radix: TESTING_RADIX,
        port_to_asic_id: Chaos::new(1.0),
        ..Default::default()
    };

    let (_guard, client) = init_harness(fname!(), &config);

    let err = client
        .link_create(&QSFP0, &TEST_LINK_CONF)
        .await
        .expect_err("Expected error on create");

    expect_chaos!(err, port_to_asic_id);

    Ok(())
}

// A simple test that ensures an ASIC table failure when adding an address rolls
// back links that were created as a part of a port settings object.
#[tokio::test]
async fn test_port_settings_addr_fail_1() -> anyhow::Result<()> {
    // Define an ASIC config that results in tables failures 100% of the time
    // for the switch IPv4 address table.
    let config = AsicConfig {
        radix: TESTING_RADIX,
        table_entry_add: table_chaos!((TableType::PortAddrIpv4, 1.0)),
        ..Default::default()
    };

    let (_guard, client) = init_harness(fname!(), &config);

    let mut settings = PortSettings { links: HashMap::new() };

    settings.links.insert(
        "0".into(),
        LinkSettings {
            params: TEST_LINK_CONF,
            addrs: vec!["203.0.113.47".parse().unwrap()],
        },
    );

    let err = client
        .port_settings_apply(&QSFP0, "chaos", &settings)
        .await
        .expect_err("Expected error on port settings apply");

    expect_chaos!(err, table_entry_add);

    let err = link_list_ipv4(&client, "qsfp0", "0").await.unwrap_err();
    expect_not_found!(err);

    Ok(())
}

// Test a simple successful port settings transaction.
#[tokio::test]
async fn test_port_settings_addr_success_1() -> anyhow::Result<()> {
    let config = AsicConfig { radix: TESTING_RADIX, ..Default::default() };

    let (_guard, client) = init_harness(fname!(), &config);

    let mut settings = PortSettings { links: HashMap::new() };

    settings.links.insert(
        "0".into(),
        LinkSettings {
            params: LinkCreate { kr: true, ..TEST_LINK_CONF },
            addrs: vec!["203.0.113.47".parse().unwrap()],
        },
    );

    client.port_settings_apply(&QSFP0, "chaos", &settings).await?;

    let addrs = link_list_ipv4(&client, "qsfp0", "0").await.unwrap();

    assert_eq!(addrs.len(), 1);

    Ok(())
}

// Test multiple port settings transactions in sequence.
#[tokio::test]
async fn test_port_settings_addr_success_multi() -> anyhow::Result<()> {
    let config = AsicConfig { radix: TESTING_RADIX, ..Default::default() };
    let (_guard, client) = init_harness(fname!(), &config);

    // Start with a link that has one IPv4 address.

    let mut settings = PortSettings { links: HashMap::new() };
    settings.links.insert(
        "0".into(),
        LinkSettings {
            params: LinkCreate { kr: true, ..TEST_LINK_CONF },
            addrs: vec!["203.0.113.47".parse().unwrap()],
        },
    );

    client.port_settings_apply(&QSFP0, "chaos", &settings).await?;

    let addrs = link_list_ipv4(&client, "qsfp0", "0").await.unwrap();
    assert_eq!(addrs.len(), 1);

    // Update the link to have 2 IPv4 addresses and 4 IPv6 addresses.

    let mut settings = PortSettings { links: HashMap::new() };
    settings.links.insert(
        "0".into(),
        LinkSettings {
            params: LinkCreate { kr: true, ..TEST_LINK_CONF },
            addrs: vec![
                "203.0.113.46".parse().unwrap(),
                "203.0.113.48".parse().unwrap(),
                "fd00:1701::a".parse().unwrap(),
                "fd00:1701::b".parse().unwrap(),
                "fd00:1701::c".parse().unwrap(),
                "fd00:1701::d".parse().unwrap(),
            ],
        },
    );

    client.port_settings_apply(&QSFP0, "chaos", &settings).await?;

    let addrs = link_list_ipv4(&client, "qsfp0", "0").await.unwrap();
    assert_eq!(addrs.len(), 2);

    let addrs = link_list_ipv6(&client, "qsfp0", "0").await.unwrap();
    assert_eq!(addrs.len(), 4);

    // Reduce the addresses back down to 1 IPv4 and 1 IPv6. Add 1 IPv4 route and
    // two IPv6 routes.

    let mut settings = PortSettings { links: HashMap::new() };
    settings.links.insert(
        "0".into(),
        LinkSettings {
            params: LinkCreate { kr: true, ..TEST_LINK_CONF },
            addrs: vec![
                "203.0.113.47".parse().unwrap(),
                "fd00:1701::d".parse().unwrap(),
            ],
        },
    );

    client.port_settings_apply(&QSFP0, "chaos", &settings).await?;

    let addrs = link_list_ipv4(&client, "qsfp0", "0").await.unwrap();
    assert_eq!(addrs.len(), 1);

    let addrs = link_list_ipv6(&client, "qsfp0", "0").await.unwrap();
    assert_eq!(addrs.len(), 1);

    // Clear all settings

    client.port_settings_clear(&QSFP0).await?;

    // The addresses are all cleared synchronously, but the link deletion is
    // async.  We pause briefly to give it a chance to complete.  The subsequent
    // address list should either return an error (if the deletion finished) or
    // an empty list (if it didn't).
    retry::retry_op(RETRY_INTERVAL, RETRY_MAX, async || {
        match link_list_ipv4(&client, "qsfp0", "0").await {
            Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => Ok(()),
            Err(e) => Err(retry::ReturnCode::Fatal(e.to_string())),
            Ok(list) => match list.len() {
                0 => Err(retry::ReturnCode::Retry(
                    "link still not deleted".to_string(),
                )),
                x => Err(retry::ReturnCode::Retry(format!(
                    "{x} ipv4 addresses still present"
                ))),
            },
        }
    })
    .await
}

// Failure rate is chosen based on observation with the intent to
// produce a similar number of transaction failures and successes.
//
// If this gets too high, leftover addresses from rollback failures
// cause table capacity to fill up.
const OPERATION_FAILURE_RATE: f64 = 0.03;

/// A helper struct for counting the results of a port settings
/// transaction test.
#[derive(Default)]
struct TxnCounters {
    success: AtomicUsize,

    /// Failed because of a "chaos" asic error.
    fail_asic: AtomicUsize,

    /// Both the command and command rollback failed.
    fail_rollback: AtomicUsize,

    /// The table operation failed because it ran out of space.
    fail_capacity: AtomicUsize,
}

impl Display for TxnCounters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "SUCCESS: {}", self.success.load(Ordering::Relaxed))?;
        writeln!(f, "ASIC FAIL: {}", self.fail_asic.load(Ordering::Relaxed))?;
        writeln!(
            f,
            "CAPACITY FAIL: {}",
            self.fail_capacity.load(Ordering::Relaxed)
        )?;
        writeln!(
            f,
            "ROLLBACK FAIL: {}",
            self.fail_rollback.load(Ordering::Relaxed)
        )?;
        Ok(())
    }
}

impl TxnCounters {
    fn count_success(&self) {
        self.success.fetch_add(1, Ordering::Relaxed);
    }

    /// Panics if the error is not an expected txn test failure mode.
    fn count_failure(&self, e: &dpd_client::Error<dpd_client::types::Error>) {
        if is_rollback_error(e) {
            self.fail_rollback.fetch_add(1, Ordering::Relaxed);
        } else if e.status() == Some(StatusCode::INSUFFICIENT_STORAGE) {
            self.fail_capacity.fetch_add(1, Ordering::Relaxed);
        } else {
            expect_random_chaos!(e);
            self.fail_asic.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// This is a transaction sweep test. We create a test loop where each time
// through the loop we do the following.
//
//   1. Get the current port settings.
//   2. Create a random port settings object.
//   3. Apply the random port settings object.
//   4. Check to see if there was a failure applying the new port settings.
//     a) if there was a failure, verify nothing changed.
//     b) if there was no failure, verify the port settings are exactly what we
//        asked for
//
//  While this loop is running, ASIC operations are set to probabilistically
//  fail. This way we can ensure rollback is working correctly.
//
//  The errors returned from the API allow us to detect rollback failures. In
//  that case all bets are off and we will have inconsistent state, so there is
//  no meaningful consistency check to make. The important part in that case is
//  we know bad state exists. What to do about that is outside the context of
//  this test.
#[tokio::test]
async fn test_port_settings_txn_sweep() -> anyhow::Result<()> {
    let config = AsicConfig::uniform_set(TESTING_RADIX, OPERATION_FAILURE_RATE);
    let (_guard, client) = init_harness(fname!(), &config);

    let counters = TxnCounters::default();
    for _ in 0..1000 {
        let current = current_port_settings(&client, &QSFP0).await?;
        let target = random_port_settings();
        print!("current/target: {}", Comparison::new(&current, &target));

        let Err(e) = client.port_settings_apply(&QSFP0, "chaos", &target).await
        else {
            // While attempting to apply our requested config on the server
            // side, some operations will be async - as will cleanup after
            // any errors.  We retry the test operation for a few seconds
            // waiting for that to happen.
            retry::retry_op(RETRY_INTERVAL, RETRY_MAX, || async {
                let new = current_port_settings(&client, &QSFP0)
                    .await
                    .map_err(|e| ReturnCode::Fatal(e.to_string()))?;
                if new == target {
                    return Ok(());
                }
                Err(retry::ReturnCode::Retry(format!(
                    "
desired settings: {target:#?}
current settings: {new:#?}"
                )))
            })
            .await?;
            print!("operation succeeded, settings changed as expected");
            counters.count_success();
            continue;
        };

        counters.count_failure(&e);
        if self::is_rollback_error(&e) {
            continue;
        }

        let new = current_port_settings(&client, &QSFP0).await?;
        assert_eq!(new, current);
        print!("operation failed, settings remained as expected");
    }

    println!("\n{counters}");
    Ok(())
}

// This is a transaction sweep test that is more or less the same as the one
// above, except it runs the loop in parallel. Because of this we cannot
// meaningfully check current state after modifying.
// This test is useful to ensure that a concurrent barrage of transaction
// requests cannot corrupt link settings.
#[tokio::test]
async fn test_port_settings_txn_par_sweep() -> anyhow::Result<()> {
    let config = AsicConfig::uniform_set(TESTING_RADIX, OPERATION_FAILURE_RATE);
    let (_guard, client) = init_harness(fname!(), &config);

    let counters = Arc::new(TxnCounters::default());
    let mut joins = Vec::new();

    for _ in 0..100 {
        let counters = counters.clone();
        let client = client.clone();
        let j = tokio::spawn(async move {
            for _ in 0..10 {
                let target = random_port_settings();

                if let Err(e) =
                    client.port_settings_apply(&QSFP0, "chaos", &target).await
                {
                    counters.count_failure(&e);
                    continue;
                };
                counters.count_success();
            }
        });
        joins.push(j);
    }

    for j in joins {
        j.await.context("task failed")?;
    }

    // After all that, the link should still behave properly and accept new settings.
    let target = random_port_settings();
    retry::retry_op(Duration::ZERO, RETRY_MAX, async || {
        let Err(e) = client.port_settings_apply(&QSFP0, "chaos", &target).await
        else {
            return Ok(());
        };
        Err(ReturnCode::Retry(format!(
            "port_settings_apply failed: {e:?}. Target: {target:?}"
        )))
    })
    .await
    .context("final port_settings_apply")?;

    retry::retry_op(Duration::ZERO, RETRY_MAX, async || {
        let mut settings = match client.port_settings_get(&QSFP0, "chaos").await
        {
            Err(e) => {
                return Err(ReturnCode::Retry(format!(
                    "port_settings_get failed: {e:?}"
                )));
            }
            Ok(s) => s.into_inner(),
        };

        self::sort_addrs(&mut settings);
        if settings == target {
            return Ok(());
        }

        Err(retry::ReturnCode::Retry(format!(
            "
Mismatched settings in final check.
desired settings: {target:#?}
current settings: {settings:#?}"
        )))
    })
    .await
    .context("final_port_settings_get")?;

    println!("\n{counters}");
    Ok(())
}

fn is_rollback_error(e: &dpd_client::Error<dpd_client::types::Error>) -> bool {
    if e.status() != Some(StatusCode::INTERNAL_SERVER_ERROR) {
        return false;
    }
    if let dpd_client::Error::ErrorResponse(err) = e
        && err.error_code == Some(ROLLBACK_FAILURE_ERROR_CODE.into())
    {
        return true;
    }
    false
}

async fn current_port_settings(
    client: &Client,
    port: &PortId,
) -> Result<PortSettings, dpd_client::Error<dpd_client::types::Error>> {
    let mut settings =
        client.port_settings_get(port, "chaos").await?.into_inner();
    sort_addrs(&mut settings);
    Ok(settings)
}

fn sort_addrs(settings: &mut PortSettings) {
    for l in settings.links.values_mut() {
        l.addrs.sort();
    }
}

fn random_port_settings() -> PortSettings {
    let mut rng = rand::rng();
    let mut ip_rng = IpRng::new(rng.next_u64());

    if rng.random::<f64>() < 0.15 {
        return PortSettings { links: HashMap::new() };
    }

    // Create a link spec with random auto negotiation and kr settings.
    // NOTE: changing speed and FEC dynamically on links is not currently
    //       supported.

    let params = LinkCreate {
        lane: Some(LINK0),
        autoneg: rng.random(),
        kr: rng.random(),
        speed: PortSpeed::Speed100G,
        tx_eq: None,
        fec: Some(PortFec::None),
        allow_ddm_traffic: false,
    };
    let link_id = 0;

    // Create some random addresses.

    let mut addrs = Vec::new();
    for _ in 0..rng.random_range(0..15) {
        addrs.push(ip_rng.routable_ipv4().to_ip());
    }
    for _ in 0..rng.random_range(0..15) {
        addrs.push(ip_rng.routable_ipv6().to_ip());
    }
    // Because these routes are in a vector in the API we need to sort them for
    // comparison.
    addrs.sort();

    PortSettings {
        links: HashMap::from([(
            link_id.to_string(),
            LinkSettings { params, addrs },
        )]),
    }
}

/// A simplified version of txn_sweep that ensures `port_settings_*`
/// functions can succeed after partial failures.
#[tokio::test]
async fn settings_eventually_reconcile() -> anyhow::Result<()> {
    let config = AsicConfig::uniform_set(TESTING_RADIX, 0.4);
    let (_guard, client) = harness::init_harness(fname!(), &config);
    let mut rng = IpRng::new(fname_hash!());

    let settings = PortSettings {
        links: [(
            LINK0.to_string(),
            LinkSettings {
                params: TEST_LINK_CONF,
                addrs: vec![
                    rng.routable_ipv4().into(),
                    rng.routable_ipv6().into(),
                ],
            },
        )]
        .into_iter()
        .collect(),
    };

    let mut apply = 0;
    let mut clear = 0;
    let mut get = 0;

    let print_retries = |a, c, g| {
        println!(
            "
Reconciliation retries:
    - port_settings_apply: {a}
    - port_settings_clear: {c}
    - port_settings_get: {g}
"
        );
    };

    // Increase the odds of hitting failure by running
    // the sequence a few times.
    for _ in 0..3 {
        retry::retry_op(RETRY_INTERVAL, RETRY_MAX, async || {
            let Err(e) =
                client.port_settings_apply(&QSFP0, TAG1, &settings).await
            else {
                return Ok(());
            };
            apply += 1;
            Err(ReturnCode::Retry(e.to_string()))
        })
        .await
        .inspect_err(|_| print_retries(apply, clear, get))
        .context("Timeout in port_settings_apply")?;

        retry::retry_op(RETRY_INTERVAL, RETRY_MAX, async || {
            let Err(e) = client.port_settings_clear(&QSFP0).await else {
                return Ok(());
            };
            clear += 1;
            Err(ReturnCode::Retry(e.to_string()))
        })
        .await
        .inspect_err(|_| print_retries(apply, clear, get))
        .context("Timeout in port_settings_clear")?;

        retry::retry_op(RETRY_INTERVAL, RETRY_MAX, async || {
            let err = match client.port_settings_get(&QSFP0, TAG1).await {
                Ok(s) if s.links.is_empty() => return Ok(()),
                Ok(s) => Err(ReturnCode::Retry(format!(
                    "Link settings should be empty. Found {s:?}"
                ))),
                Err(e) => Err(ReturnCode::Retry(e.to_string())),
            };
            get += 1;
            err
        })
        .await
        .inspect_err(|_| print_retries(apply, clear, get))
        .context("Timeout in port_settings_get")?;
    }

    Ok(())
}

/// Verifies tagged port_settings_apply actions don't affect
/// resources from other tags.
#[tokio::test]
async fn settings_apply_respects_tags() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let mut rng = IpRng::new(fname_hash!());
    let link_id =
        client.link_create(&QSFP0, &TEST_LINK_CONF).await?.into_inner();

    let cxt = TestContext::new(&client, QSFP0.clone(), link_id);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    let tag2 = TestAddrs::new(&cxt, &mut rng, TAG2.to_string());

    tag1.create_addrs().await?;
    tag2.apply_addrs().await?;

    tag1.verify_addrs_exist(Verify::NonExhaustive).await?;
    tag2.verify_addrs_exist(Verify::NonExhaustive).await?;

    client
        .port_settings_apply(&QSFP0, TAG2, &TestAddrs::empty_settings(link_id))
        .await?;

    tag1.verify_addrs_exist(Verify::Exhaustive).await?;

    Ok(())
}

/// Verifies that tags correctly isolate address CRUD amid table
/// errors and rollback failures.
#[tokio::test]
async fn settings_rollback_respects_tags() -> anyhow::Result<()> {
    let table_fail = table_chaos![
        (TableType::PortAddrIpv4, 0.2),
        (TableType::PortAddrIpv6, 0.2)
    ];

    let (_guard, client) = harness::init_harness(
        fname!(),
        &AsicConfig {
            radix: TESTING_RADIX,
            table_entry_add: table_fail.clone(),
            table_entry_del: table_fail,
            ..Default::default()
        },
    );

    let mut rng = IpRng::new(fname_hash!());
    let link_id =
        client.link_create(&QSFP0, &TEST_LINK_CONF).await?.into_inner();

    let cxt = TestContext::new(&client, QSFP0.clone(), link_id);
    let mut tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    let mut tag2 = TestAddrs::new(&cxt, &mut rng, TAG2.to_string());

    let mut check1 = AddrCheck::default();
    let mut check2 = AddrCheck::default();

    let mut success1 = 0;
    let mut success2 = 0;
    let mut ct = 0;

    let status = tokio::time::timeout(Duration::from_secs(90), async {
        // Some attempts may fail, but we should expect to see at least
        // one success per tag. Otherwise we're probably encountering an
        // unexpected failure.
        while ct < 1000 || success1 == 0 || success2 == 0 {
            ct += 1;
            success1 +=
                check1.apply_and_check(&mut tag1, &mut rng).await? as usize;
            success2 +=
                check2.apply_and_check(&mut tag2, &mut rng).await? as usize;
        }
        Ok(()) as anyhow::Result<()>
    })
    .await;

    println!(
        "
Attempts: {ct:?}
Tag 1 successes: {success1:?}
Tag 2 successes: {success2:?}"
    );

    status??;
    Ok(())
}

/// Helper for validating link state through port_settings_apply
/// over time amid failures.
#[derive(Default)]
enum AddrCheck {
    /// We haven't yet successfully applied addresses.
    #[default]
    Empty,
    /// These are the most recent successfully-applied addresses.
    Current { v4: Ipv4Addr, v6: Ipv6Addr },
    /// The link returned a rollback error and is an unknown state.
    Inconsistent,
}

impl AddrCheck {
    /// Tries applying some addresses on a link.
    ///
    /// On success, ensures the addresses are present. Returns true.
    /// On failure, returns false. For any non-rollback failure, ensures
    /// the link was reset to a known-good state.
    async fn apply_and_check(
        &mut self,
        addrs: &mut TestAddrs<'_>,
        rng: &mut IpRng,
    ) -> anyhow::Result<bool> {
        if rand::rng().random_bool(0.75) {
            addrs.v4_entry.addr = rng.routable_ipv4();
        }

        if rand::rng().random_bool(0.75) {
            addrs.v6_entry.addr = rng.routable_ipv6();
        }

        match addrs.apply_addrs().await {
            Ok(()) => {
                addrs.verify_addrs_exist(Verify::NonExhaustive).await?;
                *self = Self::Current {
                    v4: addrs.v4_entry.addr,
                    v6: addrs.v6_entry.addr,
                };
                return Ok(true);
            }
            Err(e) if self::is_rollback_error(&e) => {
                *self = Self::Inconsistent;
                return Ok(false);
            }
            Err(_) => (),
        };

        // Handle non-rollback error.
        match self {
            Self::Current { v4, v6 } => {
                addrs.v4_entry.addr = *v4;
                addrs.v6_entry.addr = *v6;
                addrs.verify_addrs_exist(Verify::NonExhaustive).await?;
            }
            Self::Inconsistent => {
                // Can't assume anything until the next successful apply.
            }
            Self::Empty => {
                let link_is_empty = addrs
                    .cxt
                    .client
                    .port_settings_get(&addrs.cxt.port_id, &addrs.v4_entry.tag)
                    .await?
                    .into_inner()
                    .links
                    .get(&addrs.cxt.link_id.to_string())
                    .is_none_or(|link| link.addrs.is_empty());
                anyhow::ensure!(
                    link_is_empty,
                    "There should be no addrs for a port/link/tag in an empty state"
                );
            }
        };

        Ok(false)
    }
}

/// Verifies tagged address_*_create and delete don't affect
/// resources under different tags.
#[tokio::test]
async fn address_cmds_respect_tags() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    let tag2 = TestAddrs::new(&cxt, &mut rng, TAG2.to_string());

    tag2.apply_addrs().await?;
    tag1.apply_addrs().await?;

    let extra = Ipv4Entry { addr: tag2.v4_entry.addr, tag: TAG1.to_string() };
    client.link_ipv4_create(&QSFP0, &LINK0, &extra).await?;

    cxt.ensure_addrs([
        (tag1.tag(), tag1.v4_entry.addr.into()),
        (tag1.tag(), tag1.v6_entry.addr.into()),
        (tag1.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v6_entry.addr.into()),
    ])
    .await?;

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag1.v4_entry.addr, Some(TAG2))
        .await
        .expect_err("this v4 entry doesn't exist under tag2")
        .expect_status(StatusCode::NOT_FOUND);
    client
        .link_ipv6_delete(&QSFP0, &LINK0, &tag1.v6_entry.addr, Some(TAG2))
        .await
        .expect_err("this v6 entry doesn't exist under tag2")
        .expect_status(StatusCode::NOT_FOUND);

    cxt.ensure_addrs([
        (tag1.tag(), tag1.v4_entry.addr.into()),
        (tag1.tag(), tag1.v6_entry.addr.into()),
        (tag1.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v6_entry.addr.into()),
    ])
    .await?;

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag1.v4_entry.addr, Some(TAG1))
        .await?;
    client
        .link_ipv6_delete(&QSFP0, &LINK0, &tag1.v6_entry.addr, Some(TAG1))
        .await?;

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag1.v4_entry.addr, Some(TAG1))
        .await
        .expect_err("v4 address was deleted, should see 404")
        .expect_status(StatusCode::NOT_FOUND);
    client
        .link_ipv6_delete(&QSFP0, &LINK0, &tag1.v6_entry.addr, Some(TAG1))
        .await
        .expect_err("v6 address was deleted, should see 404")
        .expect_status(StatusCode::NOT_FOUND);

    cxt.ensure_addrs([
        (tag1.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v6_entry.addr.into()),
    ])
    .await?;

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag2.v4_entry.addr, Some(TAG2))
        .await?;

    cxt.ensure_addrs([
        (tag1.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v6_entry.addr.into()),
    ])
    .await?;

    tag2.apply_addrs().await?;
    cxt.ensure_addrs([
        (tag1.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v4_entry.addr.into()),
        (tag2.tag(), tag2.v6_entry.addr.into()),
    ])
    .await?;

    client.link_ipv4_delete(&QSFP0, &LINK0, &tag2.v4_entry.addr, None).await?;
    cxt.ensure_addrs([(tag2.tag(), tag2.v6_entry.addr.into())]).await?;

    Ok(())
}

/// Verifies tagged loopback address isolation against a sequence
/// of CRUD commands.
///
/// Return code for link and loopback CRUD is not obvious. Say a
/// caller tries creating or deleting an address that belongs to
/// another interface. That could reasonably be a 409, 404, or 200.
/// Since the target audience is reconcilers, this is the policy I
/// chose: "Return 200 unless some condition prevents the target
/// state from being reached".
///
/// Say, for example, `ifaceB` has an address `addr`. `delete(ifaceA, addr)`
/// returns 200 NoChange because the end state has `addr` not belonging
/// to `ifaceA`. But `create(ifaceA, addr)` returns 409 because addr already
/// belongs to ifaceB, and the end state of this address + ifaceA cannot
/// be attained.
///
/// As of writing, these semantics are only added to the loopback API. Link
/// is a larger project with its own surface area.
#[tokio::test]
async fn loopback_respects_tags() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.);
    let (_guard, client) =
        harness::init_harness("loopback_respects_tags", &no_failures);

    let mut rng = IpRng::new(fname_hash!());

    let loop4 = rng.unique_ipv4();
    let loop6 = rng.unique_ipv6();

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let mut link = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    link.apply_addrs().await?;

    client
        .loopback_ipv4_create(&Ipv4Entry { addr: loop4, tag: TAG1.to_string() })
        .await?
        .verify_updated("New v4")?;
    client
        .loopback_ipv6_create(&Ipv6Entry { addr: loop6, tag: TAG1.to_string() })
        .await?
        .verify_updated("New v6")?;

    client
        .loopback_ipv4_delete(&loop4, Some(TAG2))
        .await?
        .verify_no_change("v4 under this tag shouldn't exist")?;
    client
        .loopback_ipv6_delete(&loop6, Some(TAG2))
        .await?
        .verify_no_change("v6 under this tag doesn't exist")?;

    client
        .loopback_ipv4_create(&Ipv4Entry { addr: loop4, tag: TAG2.to_string() })
        .await?
        .verify_updated("New v4 tag")?;
    client
        .loopback_ipv6_create(&Ipv6Entry { addr: loop6, tag: TAG2.to_string() })
        .await?
        .verify_updated("New v6 tag")?;

    self::try_steal(&mut link, loop4.into(), TAG1.to_string())
        .await
        .expect_err("Link must not steal v4 loopback addr");
    self::try_steal(&mut link, loop6.into(), TAG1.to_string())
        .await
        .expect_err("Link must not steal v6 loopback addr");

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &loop4, None)
        .await
        .expect_err("Link must not delete v4 loopback addr")
        .expect_status(StatusCode::NOT_FOUND);
    client
        .link_ipv6_delete(&QSFP0, &LINK0, &loop6, None)
        .await
        .expect_err("Link must not delete v6 loopback addr")
        .expect_status(StatusCode::NOT_FOUND);

    link.verify_addrs_exist(Verify::Exhaustive).await?;

    client
        .loopback_ipv4_delete(&link.v4_entry.addr, None)
        .await?
        .verify_no_change("v4 addr doesn't exist on loopback")?;
    client
        .loopback_ipv6_delete(&link.v6_entry.addr, None)
        .await?
        .verify_no_change("v6 addr doesn't exist on loopback")?;

    cxt.ensure_loopbacks([
        (Cow::Borrowed(TAG1), loop4.to_ip()),
        (Cow::Borrowed(TAG2), loop4.to_ip()),
        (Cow::Borrowed(TAG1), loop6.to_ip()),
        (Cow::Borrowed(TAG2), loop6.to_ip()),
    ])
    .await?;

    let extra4 = rng.unique_ipv4();
    let extra6 = rng.unique_ipv6();

    client
        .loopback_ipv4_create(&Ipv4Entry {
            addr: extra4,
            tag: TAG2.to_string(),
        })
        .await?
        .verify_updated("Extra v4")?;
    client
        .loopback_ipv6_create(&Ipv6Entry {
            addr: extra6,
            tag: TAG2.to_string(),
        })
        .await?
        .verify_updated("Extra v6")?;

    client
        .loopback_ipv4_delete(&loop4, Some(TAG1))
        .await?
        .verify_updated("loop4 should be new")?;
    client
        .loopback_ipv6_delete(&loop6, Some(TAG1))
        .await?
        .verify_updated("loop6 should be new")?;

    client
        .loopback_ipv4_delete(&loop4, Some(TAG1))
        .await?
        .verify_no_change("v4 addr shouldn't exist")?;

    client
        .loopback_ipv6_delete(&loop6, Some(TAG1))
        .await?
        .verify_no_change("v6 addr shouldn't exist")?;

    cxt.ensure_loopbacks([
        (Cow::Borrowed(TAG2), loop4.to_ip()),
        (Cow::Borrowed(TAG2), extra4.to_ip()),
        (Cow::Borrowed(TAG2), loop6.to_ip()),
        (Cow::Borrowed(TAG2), extra6.to_ip()),
    ])
    .await?;

    client
        .loopback_ipv4_delete(&extra4, None)
        .await?
        .verify_updated("v4 delete should succeed")?;
    client
        .loopback_ipv6_delete(&extra6, None)
        .await?
        .verify_updated("v6 delete should succeed")?;

    cxt.ensure_loopbacks([
        (Cow::Borrowed(TAG2), loop4.to_ip()),
        (Cow::Borrowed(TAG2), loop6.to_ip()),
    ])
    .await?;

    Ok(())
}

/// Verifies port_settings_clear, which deletes the link
/// and all its config from the port regardless of tag.
///
/// Ignoring seems like the best option for now. There's not
/// an obvious alternative short of making tag ownership a
/// property of the link itself.
#[tokio::test]
async fn settings_clear_ignores_tags() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let mut rng = IpRng::new(fname_hash!());
    let link_id =
        client.link_create(&QSFP0, &TEST_LINK_CONF).await?.into_inner();

    let cxt = TestContext::new(&client, QSFP0.clone(), link_id);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    let tag2 = TestAddrs::new(&cxt, &mut rng, TAG2.to_string());

    tag1.create_addrs().await?;
    tag2.apply_addrs().await?;

    tag1.verify_addrs_exist(Verify::NonExhaustive).await?;
    tag2.verify_addrs_exist(Verify::NonExhaustive).await?;

    client.port_settings_clear(&cxt.port_id).await?;

    tag1.verify_addrs_exist(Verify::Exhaustive).await.expect_err(
        "Addresses do not exist because we cleared the port settings.",
    );
    tag2.verify_addrs_exist(Verify::NonExhaustive).await.expect_err(
        "Addresses do not exist because we cleared the port settings.",
    );

    Ok(())
}

/// Verifies that link address creation fails when that
/// address has already been registered on a different interface.
#[tokio::test]
async fn create_addr_rejects_theft() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);
    let mut rng = IpRng::new(fname_hash!());
    client
        .link_create(
            &QSFP0,
            &LinkCreate {
                lane: Some(LINK0),
                speed: PortSpeed::Speed25G,
                ..TEST_LINK_CONF
            },
        )
        .await?
        .into_inner();

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);

    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    let mut tag2 = TestAddrs::new(&cxt, &mut rng, TAG2.to_string());
    tag2.v4_entry.addr = tag1.v4_entry.addr;
    tag2.v6_entry.addr = tag1.v6_entry.addr;

    tag1.apply_addrs().await?;

    client
        .link_ipv4_create(&QSFP0, &LINK0, &tag1.v4_entry)
        .await
        .expect_err("Duplicate ipv4 registration fails")
        .expect_status(StatusCode::CONFLICT);

    client
        .link_ipv6_create(&QSFP0, &LINK0, &tag1.v6_entry)
        .await
        .expect_err("Duplicate ipv6 registration fails")
        .expect_status(StatusCode::CONFLICT);

    tag2.create_addrs().await?;
    tag1.apply_addrs().await?;

    let link3 = LinkId(3);
    client
        .link_create(
            &QSFP0,
            &LinkCreate { lane: Some(link3), ..TEST_LINK_CONF },
        )
        .await?;
    client
        .link_ipv4_create(&QSFP0, &link3, &tag1.v4_entry)
        .await
        .expect_err("v4 should fail because already registered on another link")
        .expect_status(StatusCode::CONFLICT);
    client
        .link_ipv6_create(&QSFP0, &link3, &tag1.v6_entry)
        .await
        .expect_err("v6 should fail because already registered on another link")
        .expect_status(StatusCode::CONFLICT);

    let cxt_port2 = TestContext::new(&client, "qsfp2".parse()?, LINK0);
    let tag1_port2 = TestAddrs {
        v4_entry: tag1.v4_entry.clone(),
        v6_entry: tag1.v6_entry.clone(),
        cxt: &cxt_port2,
    };
    tag1_port2
        .apply_addrs()
        .await
        .expect_err("Should fail because already registered on another port")
        .expect_status(StatusCode::CONFLICT);

    tag1.verify_addrs_exist(Verify::NonExhaustive).await?;
    tag2.verify_addrs_exist(Verify::NonExhaustive).await?;

    Ok(())
}

/// Verifies deletion fails when the address does not exist.
#[tokio::test]
async fn deleted_address_must_exist() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);
    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    tag1.apply_addrs().await?;

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &rng.unique_ipv4(), None)
        .await
        .expect_err("Deleting a non-existent IPv4 addr fails")
        .expect_status(StatusCode::NOT_FOUND);

    client
        .link_ipv6_delete(&QSFP0, &LINK0, &rng.unique_ipv6(), None)
        .await
        .expect_err("Deleting a non-existent IPv6 addr fails")
        .expect_status(StatusCode::NOT_FOUND);

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag1.v4_entry.addr, Some(TAG2))
        .await
        .expect_err("Must not delete an IPv4 address belonging to another tag")
        .expect_status(StatusCode::NOT_FOUND);
    client
        .link_ipv6_delete(&QSFP0, &LINK0, &tag1.v6_entry.addr, Some(TAG2))
        .await
        .expect_err("Must not delete an IPv6 address belonging to another tag")
        .expect_status(StatusCode::NOT_FOUND);
    tag1.verify_addrs_exist(Verify::NonExhaustive).await?;

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag1.v4_entry.addr, Some(TAG1))
        .await?;
    client
        .link_ipv6_delete(&QSFP0, &LINK0, &tag1.v6_entry.addr, Some(TAG1))
        .await?;
    tag1.verify_addrs_exist(Verify::NonExhaustive)
        .await
        .expect_err("Addresses were deleted");

    Ok(())
}

/// One tagged `port_settings_apply` can delete a link created
/// by another tag's `port_settings_apply`. This isn't functionality
/// we necessarily want, but we should also never exercise it in practice.
/// Since it's a subtle footgun, this test at least documents its existence
/// and observes if this ever changes.
#[tokio::test]
async fn apply_implicit_delete() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);
    let mut rng = IpRng::new(fname_hash!());

    let cxt1 = TestContext::new(&client, QSFP0.clone(), LinkId(1));
    let cxt2 = TestContext::new(&client, QSFP0.clone(), LinkId(2));

    let tag1 = TestAddrs::new(&cxt1, &mut rng, TAG1.to_string());
    let tag2 = TestAddrs::new(&cxt2, &mut rng, TAG2.to_string());

    tag1.apply_addrs().await?;
    tag1.verify_addrs_exist(Verify::Exhaustive).await?;

    tag2.apply_addrs().await?;

    tag1.verify_addrs_exist(Verify::NonExhaustive)
        .await
        .expect_err("Link 1 was deleted");
    tag2.verify_addrs_exist(Verify::Exhaustive).await?;

    Ok(())
}

/// Links use tags as a reference count for addresses. An address
/// may accumulate tags and should only be freed when the last
/// tag is released.
#[tokio::test]
async fn apply_allows_multiple_tags() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);
    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    let mut tag2 = TestAddrs::new(&cxt, &mut rng, TAG2.to_string());

    tag2.v4_entry.addr = tag1.v4_entry.addr;
    tag2.v6_entry.addr = tag1.v6_entry.addr;

    client.link_create(&QSFP0, &TEST_LINK_CONF).await?;
    tag2.create_addrs().await?;
    tag1.apply_addrs().await?;

    cxt.ensure_addrs([
        (tag1.tag(), tag1.ipv4()),
        (tag1.tag(), tag1.ipv6()),
        (tag2.tag(), tag1.ipv4()),
        (tag2.tag(), tag1.ipv6()),
    ])
    .await?;

    client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag1.v4_entry.addr, Some(TAG2))
        .await?;

    cxt.ensure_addrs([
        (tag1.tag(), tag1.ipv4()),
        (tag1.tag(), tag1.ipv6()),
        (tag2.tag(), tag1.ipv6()),
    ])
    .await?;

    tag2.apply_addrs().await?;
    cxt.ensure_addrs([
        (tag1.tag(), tag1.ipv4()),
        (tag1.tag(), tag1.ipv6()),
        (tag2.tag(), tag1.ipv4()),
        (tag2.tag(), tag1.ipv6()),
    ])
    .await?;

    cxt.client
        .port_settings_apply(&QSFP0, TAG1, &TestAddrs::empty_settings(LINK0))
        .await?;

    cxt.ensure_addrs([(tag2.tag(), tag1.ipv4()), (tag2.tag(), tag1.ipv6())])
        .await?;

    cxt.client
        .link_ipv4_delete(&QSFP0, &LINK0, &tag2.v4_entry.addr, Some(TAG2))
        .await?;
    cxt.client
        .link_ipv6_delete(&QSFP0, &LINK0, &tag2.v6_entry.addr, Some(TAG2))
        .await?;

    cxt.ensure_addrs([]).await?;

    Ok(())
}

/// A pathological sequence of table errors in dpd must
/// not poison future valid operations.
///
/// This test port_settings_applies two addresses. The IPv6
/// table op fails, and then the IPv4 table op in the rollback
/// fails. After that rollback failure, the problematic IPv4
/// entry still belongs to the link, so it can at least be
/// reused in the next port_settings_apply.
#[tokio::test]
async fn partial_failures_are_recoverable() -> anyhow::Result<()> {
    let conf = AsicConfig {
        radix: TESTING_RADIX,
        table_entry_add: table_chaos!((TableType::PortAddrIpv6, 1.0)),
        table_entry_del: table_chaos!((TableType::PortAddrIpv4, 1.0)),
        ..Default::default()
    };

    let (_guard, client) = harness::init_harness(fname!(), &conf);
    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let addrs = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    let apply_err = addrs
        .apply_addrs()
        .await
        .expect_err("Apply should fail because IPv6 table ops fail");
    assert!(
        self::is_rollback_error(&apply_err),
        "IPv4 addr couldn't be rolled back from table"
    );

    client
        .port_settings_clear(&QSFP0)
        .await
        .expect_err("Port couldn't be cleared because IPv4 addr is stuck");

    let mut v4_only = addrs.settings();
    for link in v4_only.links.values_mut() {
        link.addrs.retain(|a| a.is_ipv4());
    }

    client
        .port_settings_apply(&"qsfp1".parse()?, TAG2, &v4_only)
        .await
        .expect_err("Stuck entry cannot be stolen by another interface.")
        .expect_status(StatusCode::CONFLICT);

    for link in v4_only.links.values_mut() {
        link.addrs.push(rng.routable_ipv4().into());
    }

    client
        .port_settings_apply(&QSFP0, TAG1, &v4_only)
        .await
        .context("Apply should succeed because we can at least overwrite the IPv4 table entry")?;
    let mut applied =
        client.port_settings_get(&QSFP0, TAG1).await?.into_inner();

    self::sort_addrs(&mut v4_only);
    self::sort_addrs(&mut applied);

    assert_eq!(
        v4_only, applied,
        "Stuck IPv4 addr should still be usable in port_settings_apply"
    );

    Ok(())
}

/// A flaky table write must not poison link initialization.
#[tokio::test]
async fn link_init_recovers() -> anyhow::Result<()> {
    // As of writing, uplink config uses a two step table write.
    // DPD's reconciler should still recover if the first write
    // succeeds, the second fails, and rollback fails.
    // This will not fail deterministically if bugs are present,
    // but it should pass deterministically.
    let conf = AsicConfig {
        radix: TESTING_RADIX,
        table_entry_add: table_chaos![(TableType::UplinkEgress, 0.8)],
        table_entry_del: table_chaos![(TableType::UplinkIngress, 0.8)],
        ..Default::default()
    };

    let (_guard, client) = harness::init_harness(fname!(), &conf);
    let link_id =
        client.link_create(&QSFP0, &TEST_LINK_CONF).await?.into_inner();
    client.link_uplink_set(&QSFP0, &link_id, true).await?;

    retry::retry_op(RETRY_INTERVAL, RETRY_MAX, async || {
        // Calling every retry pokes the reconciler and speeds up the test.
        client
            .link_enabled_set(&QSFP0, &link_id, true)
            .await
            .map_err(|e| ReturnCode::Fatal(e.to_string()))?;
        let state = client
            .link_get(&QSFP0, &link_id)
            .await
            .map_err(|e| ReturnCode::Fatal(e.to_string()))?
            .into_inner()
            .link_state;
        match state {
            LinkState::Up => Ok(()),
            e @ (LinkState::Faulted(_) | LinkState::Down) => {
                Err(ReturnCode::Fatal(format!("Unexpected link state: {e:?}")))
            }
            s @ (LinkState::Unknown | LinkState::ConfigError(_)) => {
                Err(ReturnCode::Retry(format!(
                    "Waiting for LinkState::Up. Currently {s:?}"
                )))
            }
        }
    })
    .await?;

    Ok(())
}

/// One does not simply double-register a link address on loopback.
///
/// This tests the order where link registration wins.
#[tokio::test]
async fn link_addrs_are_isolated() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);
    let mut rng = IpRng::new(fname_hash!());

    let link_id =
        client.link_create(&QSFP0, &TEST_LINK_CONF).await?.into_inner();

    let cxt = TestContext::new(&client, QSFP0.clone(), link_id);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    tag1.create_addrs().await?;

    client
        .loopback_ipv4_create(&tag1.v4_entry)
        .await
        .expect_err("This link address IPv4 is already registered");

    client
        .loopback_ipv6_create(&tag1.v6_entry)
        .await
        .expect_err("This link address IPv6 is already registered");

    tag1.verify_addrs_exist(Verify::Exhaustive).await?;

    Ok(())
}

/// Reverse of [`link_addrs_are_isolated`]. Now loopback registration wins.
#[tokio::test]
async fn loopback_addrs_are_isolated() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);
    let mut rng = IpRng::new(fname_hash!());

    let link_id =
        client.link_create(&QSFP0, &TEST_LINK_CONF).await?.into_inner();

    let cxt = TestContext::new(&client, QSFP0.clone(), link_id);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    client.loopback_ipv4_create(&tag1.v4_entry).await?;
    client.loopback_ipv6_create(&tag1.v6_entry).await?;

    client
        .link_ipv4_create(&QSFP0, &link_id, &tag1.v4_entry)
        .await
        .expect_err("Address already exists on IPv4 loopback");
    client
        .link_ipv6_create(&QSFP0, &link_id, &tag1.v6_entry)
        .await
        .expect_err("Address already exists on IPv6 loopback");

    tag1.apply_addrs().await.expect_err("Addrs collide and cannot be created");

    let v4_list = client.loopback_ipv4_list().await?;
    assert_eq!(
        &v4_list.into_inner(),
        std::slice::from_ref(&tag1.v4_entry),
        "Loopback should have IPv4 addr"
    );

    let v6_list = client.loopback_ipv6_list().await?;
    assert_eq!(
        &v6_list.into_inner(),
        std::slice::from_ref(&tag1.v6_entry),
        "Loopback should have IPv6 addr"
    );

    Ok(())
}

/// DPD table state mirrors asic table state. DPD must not drop a
/// resource until it has been successfully cleared from the asic.
/// Doing otherwise would effectively leak asic table memory.
///
/// This test constructs an "asic" entry that deterministically cannot
/// be cleared, meaning that it should also be impossible to delete
/// from DPD.
#[tokio::test]
async fn deletion_doesnt_leak_table_entries() -> anyhow::Result<()> {
    let config = AsicConfig {
        radix: TESTING_RADIX,
        table_entry_del: table_chaos!((TableType::PortAddrIpv4, 1.0)),
        ..Default::default()
    };
    let (_guard, client) = harness::init_harness(fname!(), &config);
    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());
    tag1.apply_addrs().await?;

    let msg = "Link should not be dropped because that would orphan the stuck table entry";
    client.port_settings_clear(&QSFP0).await.expect_err(msg);
    client
        .port_settings_apply(&QSFP0, TAG1, &TestAddrs::empty_settings(LINK0))
        .await
        .expect_err("Addr cannot be implicitly deleted via apply");
    tag1.verify_addrs_exist(Verify::Exhaustive).await?;

    client.link_delete(&QSFP0, &LINK0).await.expect_err(msg);
    // link_delete makes no atomicity guarantees, so the IPv6 address
    // might be gone. But the link and stuck address should still exist.
    assert_eq!(
        &client.link_ipv4_list(&QSFP0, &LINK0, None, None).await?.items,
        std::slice::from_ref(&tag1.v4_entry)
    );

    Ok(())
}

/// Link deletion can succeed after prior failures.
#[tokio::test]
async fn deletion_prevails() -> anyhow::Result<()> {
    let config = AsicConfig {
        radix: TESTING_RADIX,
        table_entry_del: table_chaos![
            (TableType::PortAddrIpv4, 0.7),
            (TableType::PortAddrIpv6, 0.7)
        ],
        ..Default::default()
    };
    let (_guard, client) = harness::init_harness(fname!(), &config);
    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let tag1 = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    tag1.apply_addrs().await?;

    let mut retry_ct = 0;
    retry::retry_op(Duration::ZERO, RETRY_MAX, async || {
        let applied = client
            .port_settings_apply(
                &QSFP0,
                TAG1,
                &TestAddrs::empty_settings(LINK0),
            )
            .await;

        let Err(e) = applied else {
            return Ok(());
        };

        retry_ct += 1;
        Err(ReturnCode::Retry(e.to_string()))
    })
    .await
    .context("Timeout trying to successfully clear addresses")?;

    let cleared_addrs = client
        .port_settings_get(&QSFP0, TAG1)
        .await?
        .links
        .get(&LINK0.to_string())
        .expect("Link should exist")
        .addrs
        .is_empty();
    assert!(
        cleared_addrs,
        "port_settings_apply should only succeed once the addresses are removed"
    );

    println!("Retries: {retry_ct}");

    Ok(())
}

/// Given an IP + Tag belonging to another interface, this calls
/// port_settings_apply from the given conf and tries to steal
/// that address.
///
/// Returns the result of the apply command, which should probably
/// always be an error.
async fn try_steal(
    conf: &mut TestAddrs<'_>,
    steal_ip: IpAddr,
    current_tag: String,
) -> Result<(), dpd_client::Error<dpd_client::types::Error>> {
    match steal_ip {
        IpAddr::V4(v4) => {
            let entry = Ipv4Entry { addr: v4, tag: current_tag };
            let prev = std::mem::replace(&mut conf.v4_entry, entry);
            let status = conf.apply_addrs().await;
            conf.v4_entry = prev;
            status?;
        }
        IpAddr::V6(v6) => {
            let entry = Ipv6Entry { addr: v6, tag: current_tag };
            let prev = std::mem::replace(&mut conf.v6_entry, entry);
            let status = conf.apply_addrs().await;
            conf.v6_entry = prev;
            status?;
        }
    }

    Ok(())
}

/// An address is owned exclusively across the switch, and it must be
/// released to transfer owners.
///
/// Equivalently, a link/loopback address registration will never
/// succeed if that address is already owned by another
/// link/loopback source.
#[tokio::test]
async fn loopback_cannot_steal_addrs() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let port1: PortId = "qsfp0".parse()?;
    let port2: PortId = "qsfp1".parse()?;
    let mut rng = IpRng::new(fname_hash!());

    let cxt1 = TestContext::new(&client, port1.clone(), LINK0);
    let cxt2 = TestContext::new(&client, port2.clone(), LINK0);

    let p1 = TestAddrs::new(&cxt1, &mut rng, TAG1.to_string());
    let mut p2 = TestAddrs::new(&cxt2, &mut rng, TAG1.to_string());

    let loopback_v4 =
        Ipv4Entry { addr: rng.routable_ipv4(), tag: TAG1.to_string() };
    let loopback_v6 =
        Ipv6Entry { addr: rng.routable_ipv6(), tag: TAG1.to_string() };

    p1.apply_addrs().await?;
    p2.apply_addrs().await?;
    client.loopback_ipv4_create(&loopback_v4).await?;
    client.loopback_ipv6_create(&loopback_v6).await?;

    self::try_steal(&mut p2, p1.v4_entry.addr.into(), TAG1.to_string())
        .await
        .expect_err("v4 address is already registered under p1")
        .expect_status(StatusCode::CONFLICT);

    self::try_steal(&mut p2, p1.v6_entry.addr.into(), TAG1.to_string())
        .await
        .expect_err("v6 address is already registered under p1")
        .expect_status(StatusCode::CONFLICT);

    self::try_steal(&mut p2, loopback_v4.addr.into(), TAG1.to_string())
        .await
        .expect_err("v4 address is already registered under loopback")
        .expect_status(StatusCode::CONFLICT);

    self::try_steal(&mut p2, loopback_v6.addr.into(), TAG1.to_string())
        .await
        .expect_err("v6 address is already registered under loopback")
        .expect_status(StatusCode::CONFLICT);

    client
        .loopback_ipv4_create(&p1.v4_entry)
        .await
        .expect_err("v4 address is already registered under p1");
    client
        .loopback_ipv6_create(&p1.v6_entry)
        .await
        .expect_err("v6 address is already registered under p1");

    p1.verify_addrs_exist(Verify::Exhaustive).await?;
    p2.verify_addrs_exist(Verify::Exhaustive).await?;

    assert_eq!(
        &client.loopback_ipv4_list().await?.into_inner(),
        std::slice::from_ref(&loopback_v4)
    );

    assert_eq!(
        &client.loopback_ipv6_list().await?.into_inner(),
        std::slice::from_ref(&loopback_v6)
    );

    Ok(())
}

/// Verifies CRUD actions with multiple tags on a single address.
#[tokio::test]
async fn basic_multiple_tag_crud() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let mut rng = IpRng::new(fname_hash!());
    let v4 = rng.routable_ipv4();
    let v6 = rng.routable_ipv6();
    let tags: [Cow<'static, str>; 10] =
        std::array::from_fn(|idx| format!("chaos{idx}").into());

    let link_id = client.link_create(&QSFP0, &TEST_LINK_CONF).await?;
    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let mut registered = BTreeSet::new();

    for tag in tags {
        let v4_entry = Ipv4Entry { addr: v4, tag: tag.as_ref().to_string() };
        let v6_entry = Ipv6Entry { addr: v6, tag: tag.as_ref().to_string() };

        client.link_ipv4_create(&QSFP0, &link_id, &v4_entry).await?;
        client
            .link_ipv4_create(&QSFP0, &link_id, &v4_entry)
            .await
            .expect_err("duplicate v4 reg should fail")
            .expect_status(StatusCode::CONFLICT);

        client.link_ipv6_create(&QSFP0, &link_id, &v6_entry).await?;
        client
            .link_ipv6_create(&QSFP0, &link_id, &v6_entry)
            .await
            .expect_err("duplicate v6 reg should fail")
            .expect_status(StatusCode::CONFLICT);

        registered.insert((tag.clone(), v4.into()));
        registered.insert((tag, v6.into()));

        let fetched = cxt.fetch_all_addrs().await?;
        assert_eq!(
            registered, fetched,
            "fetched addrs should match what was registered"
        );

        // Verify pagination works identically.
        let one = NonZeroU32::new(1).unwrap();
        let mut fetched_stream: BTreeSet<(Cow<'static, str>, IpAddr)> = cxt
            .client
            .link_ipv4_list_stream(&cxt.port_id, &cxt.link_id, Some(one))
            .map_ok(|entry| (entry.tag.into(), entry.addr.into()))
            .try_collect()
            .await?;

        let mut v6s = cxt.client.link_ipv6_list_stream(
            &cxt.port_id,
            &cxt.link_id,
            Some(one),
        );
        while let Some(entry) = v6s.next().await {
            let entry = entry?;
            fetched_stream.insert((entry.tag.into(), entry.addr.into()));
        }
        assert_eq!(
            fetched, fetched_stream,
            "addr fetch must be identical with and without stream"
        );
    }

    Ok(())
}

/// Verifies that one link with one tag cannot register an
/// address belonging to another link with another tag.
#[tokio::test]
async fn links_cannot_steal_addrs_across_tags() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let port1: PortId = "qsfp0".parse()?;
    let port2: PortId = "qsfp1".parse()?;
    let mut rng = IpRng::new(fname_hash!());

    let cxt1 = TestContext::new(&client, port1, LINK0);
    let cxt2 = TestContext::new(&client, port2, LINK0);

    let p1 = TestAddrs::new(&cxt1, &mut rng, TAG1.to_string());
    let mut p2 = TestAddrs::new(&cxt2, &mut rng, TAG2.to_string());
    p2.v6_entry.addr = p1.v6_entry.addr;

    p1.apply_addrs().await?;
    p2.apply_addrs()
        .await
        .expect_err("v6 addr already belongs to p1")
        .expect_status(StatusCode::CONFLICT);

    Ok(())
}

/// Link state reports `ConfigErr` when an error is disrupting
/// link creation.
#[tokio::test]
async fn link_state_sanity_check_err() -> anyhow::Result<()> {
    let fail_enable = AsicConfig {
        radix: TESTING_RADIX,
        port_enable_set: Chaos::new(1.0),
        ..Default::default()
    };
    let (_guard, client) = harness::init_harness(fname!(), &fail_enable);

    self::link_state_sanity_check(&client, |state| match state {
        LinkState::ConfigError(_) => Ok(()),
        LinkState::Unknown => Err(retry::ReturnCode::Retry(
            "Link is in an Unknown state, watching for ConfigError".to_string(),
        )),
        other => Err(retry::ReturnCode::Fatal(format!(
            "Link is in an unexpected state: {other:?}"
        ))),
    })
    .await
}

/// Link reaches `LinkState::Up` under a good config with no failures.
#[tokio::test]
async fn link_state_sanity_check_ok() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    self::link_state_sanity_check(&client, |state| match state {
        LinkState::Up => Ok(()),
        LinkState::Unknown => Err(retry::ReturnCode::Retry(
            "Link is in an Unknown state, watching for Up".to_string(),
        )),
        other => Err(retry::ReturnCode::Fatal(format!(
            "Link is in an unexpected state: {other:?}"
        ))),
    })
    .await
}

/// Creates a link via `port_settings_apply`, enables it, and
/// calls `check_link` on the output of `link_get` until Ok or timeout.
async fn link_state_sanity_check(
    client: &Client,
    check_link: impl Fn(&LinkState) -> Result<(), retry::ReturnCode>,
) -> anyhow::Result<()> {
    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(client, QSFP0.clone(), LINK0);
    let cmd = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    cmd.apply_addrs().await?;

    retry::retry_op(RETRY_INTERVAL, RETRY_MAX, async || {
        // Setting enabled pokes the reconciler and makes link
        // state more interesting.
        client
            .link_enabled_set(&QSFP0, &LINK0, true)
            .await
            .map_err(|e| ReturnCode::Fatal(e.to_string()))?;
        let link = client
            .link_get(&QSFP0, &LINK0)
            .await
            .map_err(|e| ReturnCode::Fatal(e.to_string()))?
            .into_inner();
        check_link(&link.link_state)
    })
    .await?;

    Ok(())
}

#[tokio::test]
async fn link_local_crud() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let mut rng = IpRng::new(fname_hash!());

    let link_id = client.link_create(&QSFP0, &TEST_LINK_CONF).await?;
    let cxt = TestContext::new(&client, QSFP0.clone(), link_id.into_inner());
    let conf = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    let ll = rng.link_local_ipv6();
    let entry = Ipv6Entry { addr: ll.into(), tag: TAG1.to_string() };

    assert_eq!(client.tfport_data().await?[0].link_local, None);
    client
        .link_ipv6_create(&cxt.port_id, &cxt.link_id, &entry)
        .await
        .expect("New link local creation should succeed");
    assert_eq!(client.tfport_data().await?[0].link_local, Some(entry.addr));

    client
        .link_ipv6_create(
            &cxt.port_id,
            &cxt.link_id,
            &Ipv6Entry {
                addr: rng.link_local_ipv6().into(),
                tag: TAG1.to_string(),
            },
        )
        .await
        .expect_err("Should fail because link already has a link local")
        .expect_status(StatusCode::CONFLICT);

    conf.apply_addrs().await?;
    conf.verify_addrs_exist(Verify::NonExhaustive).await?;

    assert!(cxt.fetch_all_addrs().await?.contains(&(TAG1.into(), ll.into())));
    assert_eq!(client.tfport_data().await?[0].link_local, Some(entry.addr));

    client
        .link_ipv6_delete(&cxt.port_id, &cxt.link_id, &entry.addr, Some(TAG1))
        .await?;
    assert_eq!(client.tfport_data().await?[0].link_local, None);
    client
        .link_ipv6_delete(&cxt.port_id, &cxt.link_id, &entry.addr, Some(TAG1))
        .await
        .expect_err("Addr shouldn't exist")
        .expect_status(StatusCode::NOT_FOUND);

    Ok(())
}

/// The port settings API only accepts [`RouterIfaceIpAddr`] addresses.
/// Link locals are disallowed for two reasons:
///
/// 1. An interface may have at most one link local address. If a
///    reconciler tries applying settings to a link that already has
///    its link local address, settings apply will always fail due
///    to the exclusivity constraint. This is a subtle footgun it's
///    best to avoid.
/// 2. Our architecture has no need for it. tfportd sets the link local
///    address and can use the individual `create` endpoint. Whereas
///    sled-agent and friends may actually prefer to ignore link local
///    addresses.
#[tokio::test]
async fn port_settings_disallows_link_local() -> anyhow::Result<()> {
    let no_failures = AsicConfig::uniform_set(TESTING_RADIX, 0.0);
    let (_guard, client) = harness::init_harness(fname!(), &no_failures);

    let mut rng = IpRng::new(fname_hash!());

    let cxt = TestContext::new(&client, QSFP0.clone(), LINK0);
    let mut conf = TestAddrs::new(&cxt, &mut rng, TAG1.to_string());

    conf.apply_addrs().await?;

    let mut ll =
        Ipv6Entry { addr: rng.link_local_ipv6().into(), tag: TAG1.to_string() };
    std::mem::swap(&mut ll.addr, &mut conf.v6_entry.addr);
    conf.apply_addrs().await.expect_err("Cannot apply a link local address");
    std::mem::swap(&mut ll.addr, &mut conf.v6_entry.addr);

    assert_eq!(client.tfport_data().await?[0].link_local, None);

    client
        .link_ipv6_create(&cxt.port_id, &cxt.link_id, &ll)
        .await
        .expect("New link local creation should succeed");
    client
        .link_ipv6_create(&cxt.port_id, &cxt.link_id, &ll)
        .await
        .expect_err("Address should already exist");

    let mut link_addrs = client
        .port_settings_get(&cxt.port_id, TAG1)
        .await?
        .into_inner()
        .links
        .into_iter()
        .next()
        .expect("link1 should exist")
        .1
        .addrs;
    let expect_addrs: &mut [IpAddr] =
        &mut [conf.v4_entry.addr.into(), conf.v6_entry.addr.into()];
    link_addrs.sort();
    expect_addrs.sort();
    assert_eq!(&link_addrs, &expect_addrs);

    client
        .port_settings_apply(&QSFP0, TAG2, &TestAddrs::empty_settings(LINK0))
        .await?;
    assert_eq!(client.tfport_data().await?[0].link_local, Some(ll.addr));

    client.port_settings_clear(&cxt.port_id).await?;
    assert!(client.tfport_data().await?.is_empty());

    Ok(())
}

/// Contains info for test helpers.
struct TestContext<'a> {
    client: &'a Client,
    port_id: PortId,
    link_id: LinkId,
}

impl<'a> TestContext<'a> {
    /// Constructs a new context instance.
    fn new(client: &'a Client, port_id: PortId, link_id: LinkId) -> Self {
        Self { client, port_id, link_id }
    }

    /// Fetches all tagged addresses on this link and uses [`anyhow::ensure`]
    /// to verify that they equal what is expected.
    async fn ensure_addrs<'b>(
        &self,
        expected: impl IntoIterator<Item = (Cow<'b, str>, IpAddr)>,
    ) -> anyhow::Result<()> {
        let fetched = self.fetch_all_addrs().await?;
        let expected = expected.into_iter().collect();

        anyhow::ensure!(
            fetched == expected,
            "Link addresses do not match expectation:
fetched: {fetched:#?}
expected: {expected:#?}"
        );

        Ok(())
    }

    /// [`Self::ensure_addrs`] but for loopback addresses.
    async fn ensure_loopbacks<'b>(
        &self,
        expected: impl IntoIterator<Item = (Cow<'b, str>, IpAddr)>,
    ) -> anyhow::Result<()> {
        let fetched = self.fetch_loopbacks().await?;
        let expected = expected.into_iter().collect();

        anyhow::ensure!(
            fetched == expected,
            "Loopback addresses do not match expectation:
fetched: {fetched:#?}
expected: {expected:#?}"
        );

        Ok(())
    }

    /// Returns all addresses belonging to this link regardless of tag.
    async fn fetch_all_addrs(
        &self,
    ) -> anyhow::Result<BTreeSet<(Cow<'static, str>, IpAddr)>> {
        let mut fetched: BTreeSet<_> = self
            .client
            .link_ipv4_list(&self.port_id, &self.link_id, None, None)
            .await?
            .into_inner()
            .items
            .into_iter()
            .map(|entry| (entry.tag.into(), entry.addr.into()))
            .collect();
        fetched.extend(
            self.client
                .link_ipv6_list(&self.port_id, &self.link_id, None, None)
                .await?
                .into_inner()
                .items
                .into_iter()
                .map(|entry| (entry.tag.into(), entry.addr.into())),
        );

        Ok(fetched)
    }

    /// Returns the switch's loopback addresses as a [`BTreeSet`].
    async fn fetch_loopbacks(
        &self,
    ) -> anyhow::Result<BTreeSet<(Cow<'static, str>, IpAddr)>> {
        let mut fetched: BTreeSet<_> = self
            .client
            .loopback_ipv4_list()
            .await?
            .into_inner()
            .into_iter()
            .map(|entry| (Cow::Owned(entry.tag), entry.addr.to_ip()))
            .collect();
        fetched.extend(
            self.client
                .loopback_ipv6_list()
                .await?
                .into_inner()
                .into_iter()
                .map(|entry| (Cow::Owned(entry.tag), entry.addr.to_ip())),
        );

        Ok(fetched)
    }
}

/// This struct simplifies repetitive CRUD operations
/// on tagged links with random address registrations.
struct TestAddrs<'a> {
    v4_entry: Ipv4Entry,
    v6_entry: Ipv6Entry,
    cxt: &'a TestContext<'a>,
}

impl<'a> TestAddrs<'a> {
    /// Creates a new instance with a random IPv4 and IPv6 address
    /// for this port and link.
    fn new(cxt: &'a TestContext<'a>, rng: &mut IpRng, tag: String) -> Self {
        Self {
            v4_entry: Ipv4Entry { addr: rng.routable_ipv4(), tag: tag.clone() },
            v6_entry: Ipv6Entry { addr: rng.routable_ipv6(), tag },
            cxt,
        }
    }

    /// Retrieves a cow of self's tag.
    fn tag(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.v4_entry.tag)
    }

    /// Retrieves the IPv4 address of this instance as an [`IpAddr`].
    fn ipv4(&self) -> IpAddr {
        self.v4_entry.addr.into()
    }

    /// Retrieves the IPv6 address of this instance as an [`IpAddr`].
    fn ipv6(&self) -> IpAddr {
        self.v6_entry.addr.into()
    }

    /// Adds both tagged addresses to this link using dpd's `link_*_create` endpoints.
    async fn create_addrs(
        &self,
    ) -> Result<(), dpd_client::Error<dpd_client::types::Error>> {
        self.cxt
            .client
            .link_ipv4_create(
                &self.cxt.port_id,
                &self.cxt.link_id,
                &self.v4_entry,
            )
            .await?;
        self.cxt
            .client
            .link_ipv6_create(
                &self.cxt.port_id,
                &self.cxt.link_id,
                &self.v6_entry,
            )
            .await?;
        Ok(())
    }

    /// Adds both tagged addresses to this link using dpd's `port_settings_apply` endpoint.
    async fn apply_addrs(
        &self,
    ) -> Result<(), dpd_client::Error<dpd_client::types::Error>> {
        self.cxt
            .client
            .port_settings_apply(
                &self.cxt.port_id,
                &self.v4_entry.tag,
                &self.settings(),
            )
            .await?;

        Ok(())
    }

    /// Creates a [`PortSettings`] instance for these addresses.
    fn settings(&self) -> PortSettings {
        let mut conf = Self::empty_settings(self.cxt.link_id);
        let link = conf
            .links
            .get_mut(&self.cxt.link_id.to_string())
            .expect("Settings should contain this link");

        link.params.lane = Some(self.cxt.link_id);
        link.addrs.extend_from_slice(&[
            self.v4_entry.addr.into(),
            self.v6_entry.addr.into(),
        ]);

        conf
    }

    /// Creates a new [`PortSettings`] instance for this link
    /// with default config and no addrs.
    fn empty_settings(link_id: LinkId) -> PortSettings {
        PortSettings {
            links: HashMap::from([(
                link_id.to_string(),
                LinkSettings { params: TEST_LINK_CONF, addrs: Vec::new() },
            )]),
        }
    }

    /// Fetches this tag's addresses using `link_*_list` and `port_settings_get`.
    /// Returns Err if both addresses are not found.
    /// If `scope == Verify::Exhaustive`, returns Err if other addresses
    /// are found on the link besides those in `self`.
    async fn verify_addrs_exist(&self, scope: Verify) -> anyhow::Result<()> {
        let my_entries = [
            (self.v4_entry.tag.as_str().into(), self.v4_entry.addr.into()),
            (self.v6_entry.tag.as_str().into(), self.v6_entry.addr.into()),
        ];
        let my_addrs: &mut [IpAddr] =
            &mut [self.v4_entry.addr.into(), self.v6_entry.addr.into()];

        let mut psget_addrs = self
            .cxt
            .client
            .port_settings_get(&self.cxt.port_id, &self.v4_entry.tag)
            .await?
            .links
            .remove(&self.cxt.link_id.to_string())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "port {:?} is missing link {:?}",
                    self.cxt.port_id,
                    self.cxt.link_id
                )
            })?
            .addrs;

        if scope == Verify::Exhaustive {
            self.cxt.ensure_addrs(my_entries).await?;

            my_addrs.sort();
            psget_addrs.sort();
            anyhow::ensure!(
                psget_addrs == my_addrs,
                "port_settings_get differs from link_get:
expected: {my_addrs:?}
found: {psget_addrs:?}
"
            );

            return Ok(());
        }

        let all_addrs = self.cxt.fetch_all_addrs().await?;
        for pair in my_entries.iter() {
            anyhow::ensure!(
                all_addrs.contains(pair),
                "Link is missing {pair:?}"
            );
        }

        for addr in my_addrs {
            anyhow::ensure!(
                psget_addrs.contains(addr),
                "port_settings_get is missing an expected address: {addr:?}"
            );
        }

        Ok(())
    }
}

/// Informs the behavior of address registration verification.
#[derive(Debug, PartialEq, Eq)]
enum Verify {
    /// Expect that the target resources are the only of their
    /// kind on this link regardless of tag.
    Exhaustive,

    /// Expect that the target resources exist on the link, but
    /// resources from other tags may also exist.
    NonExhaustive,
}
