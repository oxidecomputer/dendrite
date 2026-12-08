// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Table operations for multicast source filter entries: the any-source
//! table, keyed on the group, and the exact `(S,G)` table.

use std::{
    collections::BTreeSet,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use aal::{ActionParse, MatchParse};
use aal_macros::*;
use dpd_types::table;
use slog::debug;

use crate::{Switch, table::*};

/// The source of a source filter entry: any source for the group or just one
/// exact source address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Source<A> {
    Any,
    Exact(A),
}

#[derive(MatchParse, Hash)]
struct Ipv4SourceKey {
    src_addr: Ipv4Addr,
    dst_addr: Ipv4Addr,
}

impl Ipv4SourceKey {
    fn new(src_addr: Ipv4Addr, dst_addr: Ipv4Addr) -> Self {
        Self { src_addr, dst_addr }
    }
}

impl fmt::Display for Ipv4SourceKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} -> {}", self.src_addr, self.dst_addr)
    }
}

#[derive(MatchParse, Hash)]
struct Ipv6SourceKey {
    src_addr: Ipv6Addr,
    dst_addr: Ipv6Addr,
}

impl Ipv6SourceKey {
    fn new(src_addr: Ipv6Addr, dst_addr: Ipv6Addr) -> Self {
        Self { src_addr, dst_addr }
    }
}

impl fmt::Display for Ipv6SourceKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} -> {}", self.src_addr, self.dst_addr)
    }
}

#[derive(ActionParse, Debug)]
enum Ipv4Action {
    #[action_xlate(name = "allow_source_mcastv4")]
    AllowSrc,
}

#[derive(ActionParse, Debug)]
enum Ipv6Action {
    #[action_xlate(name = "allow_source_mcastv6")]
    AllowSrc,
}

#[derive(ActionParse)]
enum Ipv4AnyAction {
    #[action_xlate(name = "allow_any_mcastv4")]
    AllowAny,
}

#[derive(ActionParse)]
enum Ipv6AnyAction {
    #[action_xlate(name = "allow_any_mcastv6")]
    AllowAny,
}

/// Set an IPv4 multicast source filter entry for `dst_addr` in the
/// any-source table or the `(S,G)` table accordingly.
pub(crate) fn set_ipv4_entry(
    s: &Switch,
    source: Source<Ipv4Addr>,
    dst_addr: Ipv4Addr,
) -> DpdResult<()> {
    debug!(s.log, "set source filter entry {source:?} -> {dst_addr}");
    match source {
        Source::Any => s.table_entry_set(
            TableType::McastIpv4AnySource,
            &super::Ipv4MatchKey::new(dst_addr),
            &Ipv4AnyAction::AllowAny,
        ),
        Source::Exact(src_addr) => s.table_entry_set(
            TableType::McastIpv4SrcFilter,
            &Ipv4SourceKey::new(src_addr, dst_addr),
            &Ipv4Action::AllowSrc,
        ),
    }
}

/// Clear an IPv4 multicast source filter entry for `dst_addr`.
pub(crate) fn clear_ipv4_entry(
    s: &Switch,
    source: Source<Ipv4Addr>,
    dst_addr: Ipv4Addr,
) -> DpdResult<()> {
    debug!(s.log, "clear source filter entry {source:?} -> {dst_addr}");
    match source {
        Source::Any => clear_any_ipv4_entry(s, dst_addr),
        Source::Exact(src_addr) => s.table_entry_clear(
            TableType::McastIpv4SrcFilter,
            &Ipv4SourceKey::new(src_addr, dst_addr),
        ),
    }
}

fn clear_any_ipv4_entry(s: &Switch, dst_addr: Ipv4Addr) -> DpdResult<()> {
    s.table_entry_clear(
        TableType::McastIpv4AnySource,
        &super::Ipv4MatchKey::new(dst_addr),
    )
}

/// Delete every IPv4 multicast source filter entry for `dst_addr` whose
/// source is not in `sources`.
pub(crate) fn retain_ipv4_sources(
    s: &Switch,
    dst_addr: Ipv4Addr,
    sources: &BTreeSet<Source<Ipv4Addr>>,
) -> DpdResult<()> {
    clear_entries_where::<Ipv4SourceKey, Ipv4Action>(
        s,
        TableType::McastIpv4SrcFilter,
        |key| {
            key.dst_addr == dst_addr
                && !sources.contains(&Source::Exact(key.src_addr))
        },
    )?;
    if !sources.contains(&Source::Any) {
        clear_any_ipv4_entry(s, dst_addr)?;
    }
    Ok(())
}

/// Delete every IPv4 multicast source filter entry for `dst_addr`, no matter
/// its source.
pub(crate) fn clear_ipv4_group_entries(
    s: &Switch,
    dst_addr: Ipv4Addr,
) -> DpdResult<()> {
    retain_ipv4_sources(s, dst_addr, &BTreeSet::new())
}

/// Dump the IPv4 multicast `(S,G)` source filter table's contents.
pub(crate) fn ipv4_table_dump(
    s: &Switch,
    from_hardware: bool,
) -> DpdResult<table::Table> {
    s.table_dump::<Ipv4SourceKey, Ipv4Action>(
        TableType::McastIpv4SrcFilter,
        from_hardware,
    )
}

/// Fetch the IPv4 multicast `(S,G)` source filter table's counters.
pub(crate) fn ipv4_counter_fetch(
    s: &Switch,
    force_sync: bool,
) -> DpdResult<Vec<table::TableCounterEntry>> {
    s.counter_fetch::<Ipv4SourceKey>(force_sync, TableType::McastIpv4SrcFilter)
}

/// Reset the IPv4 multicast `(S,G)` and any-source tables.
pub(crate) fn reset_ipv4(s: &Switch) -> DpdResult<()> {
    s.table_clear(TableType::McastIpv4SrcFilter)?;
    s.table_clear(TableType::McastIpv4AnySource)
}

/// Dump the IPv4 multicast any-source table's contents.
pub(crate) fn any_ipv4_table_dump(
    s: &Switch,
    from_hardware: bool,
) -> DpdResult<table::Table> {
    s.table_dump::<super::Ipv4MatchKey, Ipv4AnyAction>(
        TableType::McastIpv4AnySource,
        from_hardware,
    )
}

/// Fetch the IPv4 multicast any-source table's counters.
pub(crate) fn any_ipv4_counter_fetch(
    s: &Switch,
    force_sync: bool,
) -> DpdResult<Vec<table::TableCounterEntry>> {
    s.counter_fetch::<super::Ipv4MatchKey>(
        force_sync,
        TableType::McastIpv4AnySource,
    )
}

/// Set an IPv6 multicast source filter entry for `dst_addr` in the
/// any-source table or the `(S,G)` table.
pub(crate) fn set_ipv6_entry(
    s: &Switch,
    source: Source<Ipv6Addr>,
    dst_addr: Ipv6Addr,
) -> DpdResult<()> {
    debug!(s.log, "set source filter entry {source:?} -> {dst_addr}");
    match source {
        Source::Any => s.table_entry_set(
            TableType::McastIpv6AnySource,
            &super::Ipv6MatchKey::new(dst_addr),
            &Ipv6AnyAction::AllowAny,
        ),
        Source::Exact(src_addr) => s.table_entry_set(
            TableType::McastIpv6SrcFilter,
            &Ipv6SourceKey::new(src_addr, dst_addr),
            &Ipv6Action::AllowSrc,
        ),
    }
}

/// Clear an IPv6 multicast source filter entry for `dst_addr`.
pub(crate) fn clear_ipv6_entry(
    s: &Switch,
    source: Source<Ipv6Addr>,
    dst_addr: Ipv6Addr,
) -> DpdResult<()> {
    debug!(s.log, "clear source filter entry {source:?} -> {dst_addr}");
    match source {
        Source::Any => clear_any_ipv6_entry(s, dst_addr),
        Source::Exact(src_addr) => s.table_entry_clear(
            TableType::McastIpv6SrcFilter,
            &Ipv6SourceKey::new(src_addr, dst_addr),
        ),
    }
}

fn clear_any_ipv6_entry(s: &Switch, dst_addr: Ipv6Addr) -> DpdResult<()> {
    s.table_entry_clear(
        TableType::McastIpv6AnySource,
        &super::Ipv6MatchKey::new(dst_addr),
    )
}

/// Delete every IPv6 multicast source filter entry for `dst_addr` whose
/// source is not in `sources`.
pub(crate) fn retain_ipv6_sources(
    s: &Switch,
    dst_addr: Ipv6Addr,
    sources: &BTreeSet<Source<Ipv6Addr>>,
) -> DpdResult<()> {
    clear_entries_where::<Ipv6SourceKey, Ipv6Action>(
        s,
        TableType::McastIpv6SrcFilter,
        |key| {
            key.dst_addr == dst_addr
                && !sources.contains(&Source::Exact(key.src_addr))
        },
    )?;
    if !sources.contains(&Source::Any) {
        clear_any_ipv6_entry(s, dst_addr)?;
    }
    Ok(())
}

/// Delete every IPv6 multicast source filter entry for `dst_addr`, no matter
/// its source.
pub(crate) fn clear_ipv6_group_entries(
    s: &Switch,
    dst_addr: Ipv6Addr,
) -> DpdResult<()> {
    retain_ipv6_sources(s, dst_addr, &BTreeSet::new())
}

/// Dump the IPv6 multicast `(S,G)` source filter table's contents.
pub(crate) fn ipv6_table_dump(
    s: &Switch,
    from_hardware: bool,
) -> DpdResult<table::Table> {
    s.table_dump::<Ipv6SourceKey, Ipv6Action>(
        TableType::McastIpv6SrcFilter,
        from_hardware,
    )
}

/// Fetch the IPv6 multicast `(S,G)` source filter table's counters.
pub(crate) fn ipv6_counter_fetch(
    s: &Switch,
    force_sync: bool,
) -> DpdResult<Vec<table::TableCounterEntry>> {
    s.counter_fetch::<Ipv6SourceKey>(force_sync, TableType::McastIpv6SrcFilter)
}

/// Reset the IPv6 multicast `(S,G)` and any-source tables.
pub(crate) fn reset_ipv6(s: &Switch) -> DpdResult<()> {
    s.table_clear(TableType::McastIpv6SrcFilter)?;
    s.table_clear(TableType::McastIpv6AnySource)
}

/// Dump the IPv6 multicast any-source table's contents.
pub(crate) fn any_ipv6_table_dump(
    s: &Switch,
    from_hardware: bool,
) -> DpdResult<table::Table> {
    s.table_dump::<super::Ipv6MatchKey, Ipv6AnyAction>(
        TableType::McastIpv6AnySource,
        from_hardware,
    )
}

/// Fetch the IPv6 multicast any-source table's counters.
pub(crate) fn any_ipv6_counter_fetch(
    s: &Switch,
    force_sync: bool,
) -> DpdResult<Vec<table::TableCounterEntry>> {
    s.counter_fetch::<super::Ipv6MatchKey>(
        force_sync,
        TableType::McastIpv6AnySource,
    )
}
