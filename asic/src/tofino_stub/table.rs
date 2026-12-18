// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

use std::collections::HashMap;
use std::collections::hash_map;
use std::sync::RwLock;

use aal::ActionData;
use aal::ActionParse;
use aal::AsicError;
use aal::AsicResult;
use aal::CounterData;
use aal::MatchData;
use aal::MatchParse;
use aal::TableOps;
use common::table::TableType;

use crate::tofino_common::TableInfo;
use crate::tofino_stub::StubHandle;
use crate::tofino_stub::chaos;

pub struct Table {
    table_type: TableType,
    size: usize,
    entries: RwLock<HashMap<MatchData, ActionData>>,
}

impl TableOps<StubHandle> for Table {
    fn new(
        hdl: &StubHandle,
        type_: common::table::TableType,
    ) -> AsicResult<Table> {
        chaos::table_unfurl!(hdl, type_, table_new);
        let info = TableInfo::new(&hdl.rt, type_)?;
        Ok(Table {
            entries: RwLock::new(HashMap::new()),
            table_type: type_,
            size: info.size,
        })
    }

    fn size(&self) -> usize {
        self.size
    }

    fn occupancy(&self, hdl: &StubHandle) -> AsicResult<u32> {
        hdl.check_table_fault(self.table_type, TableOp::Occupancy)?;
        self.entries.read().unwrap().len().try_into().map_err(|_| {
            AsicError::Internal("table occupancy exceeds u32::MAX".into())
        })
    }

    fn clear(&self, hdl: &StubHandle) -> AsicResult<()> {
        chaos::table_unfurl!(hdl, self.table_type, table_clear);
        self.entries.write().unwrap().clear();
        hdl.check_table_fault(self.table_type, TableOp::ClearAfterRemove)?;
        Ok(())
    }

    fn entry_add<M: MatchParse, A: ActionParse>(
        &self,
        hdl: &StubHandle,
        key: &M,
        data: &A,
    ) -> AsicResult<()> {
        match self.entries.write().unwrap().entry(key.key_to_ir()?) {
            hash_map::Entry::Occupied(_) => Err(AsicError::Exists(format!(
                "entry already in table {}",
                self.table_type
            ))),
            hash_map::Entry::Vacant(slot) => {
                hdl.check_table_fault(self.table_type, TableOp::EntryAdd)?;
                chaos::table_unfurl!(hdl, self.table_type, table_entry_add);
                slot.insert(data.action_to_ir()?);
                Ok(())
            }
        }
    }

    fn entry_update<M: MatchParse, A: ActionParse>(
        &self,
        hdl: &StubHandle,
        key: &M,
        data: &A,
    ) -> AsicResult<()> {
        match self.entries.write().unwrap().entry(key.key_to_ir()?) {
            hash_map::Entry::Occupied(mut slot) => {
                hdl.check_table_fault(self.table_type, TableOp::EntryUpdate)?;
                chaos::table_unfurl!(hdl, self.table_type, table_entry_update);
                slot.insert(data.action_to_ir()?);
                Ok(())
            }
            hash_map::Entry::Vacant(slot) => Err(AsicError::Missing(format!(
                "Key does not exist: {:?}",
                slot.key(),
            ))),
        }
    }

    fn entry_del<M: MatchParse>(
        &self,
        hdl: &StubHandle,
        key: &M,
    ) -> AsicResult<()> {
        match self.entries.write().unwrap().entry(key.key_to_ir()?) {
            hash_map::Entry::Occupied(slot) => {
                hdl.check_table_fault(self.table_type, TableOp::EntryDel)?;
                chaos::table_unfurl!(hdl, self.table_type, table_entry_del);
                slot.remove();
                hdl.check_table_fault(
                    self.table_type,
                    TableOp::EntryDelAfterRemove,
                )?;
                Ok(())
            }
            hash_map::Entry::Vacant(slot) => Err(AsicError::Missing(format!(
                "Key does not exist: {:?}",
                slot.key()
            ))),
        }
    }

    fn get_entries<M: MatchParse, A: ActionParse>(
        &self,
        hdl: &StubHandle,
        _from_hardware: bool,
    ) -> AsicResult<Vec<(M, A)>> {
        chaos::table_unfurl!(hdl, self.table_type, table_entry_get);
        hdl.check_table_fault(self.table_type, TableOp::EntryList)?;
        self.entries
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| Ok((M::ir_to_key(k)?, A::ir_to_action(v)?)))
            .collect()
    }

    fn get_counters<M: MatchParse>(
        &self,
        hdl: &StubHandle,
        _f: bool,
    ) -> AsicResult<Vec<(M, CounterData)>> {
        chaos::table_unfurl!(hdl, self.table_type, table_entry_get);
        let nothing = CounterData { pkts: Some(0), bytes: Some(0) };
        self.entries
            .read()
            .unwrap()
            .keys()
            .map(|k| Ok((M::ir_to_key(k)?, nothing)))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TableOp {
    EntryAdd,
    EntryUpdate,
    EntryDel,
    EntryList,
    /// Remove the entry, then fail. The SDE can report an error for a delete
    /// that already took effect, and rollback has to restore that entry.
    EntryDelAfterRemove,
    /// Fail the entry-count read that dpd uses to resync its cached count.
    Occupancy,
    /// Clear the table, then fail, like `EntryDelAfterRemove` for clearings.
    ClearAfterRemove,
}

impl std::fmt::Display for TableOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::EntryAdd => "table_entry_add",
            Self::EntryUpdate => "table_entry_update",
            Self::EntryDel => "table_entry_del",
            Self::EntryList => "table_entry_list",
            Self::EntryDelAfterRemove => "table_entry_del_after_remove",
            Self::Occupancy => "table_occupancy",
            Self::ClearAfterRemove => "table_clear_after_remove",
        })
    }
}
