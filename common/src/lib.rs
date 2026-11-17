// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::collections::BTreeSet;
use std::convert::TryFrom;
use std::iter::FromIterator;
use std::sync::Once;
use std::time::Duration;
use std::time::Instant;

pub mod addr;
pub mod attached_subnet;
pub mod counters;
pub mod logging;
pub mod nat;
pub mod network;
pub mod ports;
pub mod table;

#[cfg(feature = "test-utils")]
pub mod test_utils;

pub mod illumos;
mod smf;

pub use smf::{SmfError, SmfResult, is_smf_active};

/// The default port on which the Dendrite API server listens.
pub const DEFAULT_DPD_PORT: u16 = 12224;

/// The `error_code` sent in an HTTP error response when a rollback failure
/// occurs.
pub const ROLLBACK_FAILURE_ERROR_CODE: &str = "rollback failure";

/// The `error_code` sent in an HTTP error response when an external multicast
/// group's NAT target (its underlay group) is absent from the switch.
pub const MISSING_NAT_TARGET_ERROR_CODE: &str = "missing nat target";

/// The `error_code` sent in an HTTP error response when a multicast group's
/// switch state is unconfirmed and its repair could not complete successfully.
pub const MCAST_REPAIR_PENDING_ERROR_CODE: &str = "multicast repair pending";

/// The `error_code` sent in an HTTP error response when a request's tag does
/// not match the multicast group's tag.
pub const MCAST_TAG_MISMATCH_ERROR_CODE: &str = "multicast tag mismatch";

/// The `error_code` sent in an HTTP error response when deleting an underlay
/// multicast group that an external group still references via its NAT target.
pub const MCAST_GROUP_REFERENCED_ERROR_CODE: &str =
    "multicast group referenced";

/// Given two arrays, return two vectors containing only the unique items from each array.
pub fn purge_common<T>(a: &[T], b: &[T]) -> (Vec<T>, Vec<T>)
where
    T: std::cmp::Ord + std::clone::Clone,
{
    let set_a = BTreeSet::from_iter(a.to_vec());
    let set_b = BTreeSet::from_iter(b.to_vec());
    let common: BTreeSet<T> = set_a.intersection(&set_b).cloned().collect();

    (
        a.iter().filter(|e| !common.contains(e)).cloned().collect(),
        b.iter().filter(|e| !common.contains(e)).cloned().collect(),
    )
}

#[test]
fn test_purge() {
    use std::net::Ipv4Addr;

    let a = vec!["a", "b", "c", "d"];
    let b = vec!["c", "d", "e", "f"];
    let (mut unique_a, mut unique_b) = purge_common(&a, &b);
    unique_a.sort();
    unique_b.sort();
    assert_eq!(unique_a, vec!["a", "b"]);
    assert_eq!(unique_b, vec!["e", "f"]);

    let a = vec![10, 9, 8, 7, 11, 12, 13];
    let b = vec![12, 9, 7, 4, 6];
    let (mut unique_a, mut unique_b) = purge_common(&a, &b);
    unique_a.sort();
    unique_b.sort();
    assert_eq!(unique_a, vec![8, 10, 11, 13]);
    assert_eq!(unique_b, vec![4, 6]);

    let a = vec!["one", "two", "three", "two", "four", "four"];
    let b = vec!["two", "two", "two", "five"];
    let (mut unique_a, mut unique_b) = purge_common(&a, &b);
    unique_a.sort();
    unique_b.sort();
    assert_eq!(unique_a, vec!["four", "four", "one", "three"]);
    assert_eq!(unique_b, vec!["five"]);

    let a = vec![
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 168, 1, 2),
        Ipv4Addr::new(192, 168, 1, 3),
        Ipv4Addr::new(192, 168, 1, 4),
    ];

    let b = vec![
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 168, 1, 2),
        Ipv4Addr::new(192, 168, 1, 3),
    ];
    let (mut unique_a, mut unique_b) = purge_common(&a, &b);
    unique_a.sort();
    unique_b.sort();
    assert_eq!(unique_a, vec![Ipv4Addr::new(192, 168, 1, 4)]);
    assert_eq!(unique_b, Vec::<Ipv4Addr>::new());
}

/// Return a random interval within a range
pub fn random_interval(min: Duration, max: Duration) -> Duration {
    assert!(min < max);

    use rand::distr::Distribution;
    let dist = rand::distr::Uniform::new(min, max).expect("satisfying the assert! above ensures that the constaints of Uniform::new() are also satisfied");
    dist.sample(&mut rand::rng())
}

static mut START_OF_DAY: Option<Instant> = None;
static INIT: Once = Once::new();

fn timestamp() -> Duration {
    unsafe {
        INIT.call_once(|| {
            START_OF_DAY = Some(Instant::now());
        });
        Instant::now().duration_since(START_OF_DAY.unwrap())
    }
}
/// Return a START_OF_DAY-relative timestamp in nanoseconds
pub fn timestamp_ns() -> i64 {
    i64::try_from(timestamp().as_nanos()).unwrap()
}

/// Return a START_OF_DAY-relative timestamp in milliseconds
pub fn timestamp_ms() -> i64 {
    i64::try_from(timestamp().as_millis()).unwrap()
}

/// Return a time-of-day timestamp in milliseconds
pub fn wallclock_ms() -> i64 {
    let now = chrono::Utc::now();
    now.timestamp_millis()
}
