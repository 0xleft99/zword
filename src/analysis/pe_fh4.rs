//! Re-read compressed C++ handler maps from pinned witnesses. An array of
//! continuations alone omits catches which never return to the owner.
use super::{ExceptionCleanupEvidence, MAX_CLEANUP_ROWS, pe_fh3::Read, pe_scope::decode};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, ops::Range};

/// One HandlerType4 predicate, in handler-map order. A descriptor is a
/// reference, not a decoded type or a runtime match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFh4Test {
    pub try_record: u64,
    pub try_states: Range<u32>,
    pub qualifiers: u32,
    pub type_descriptor: Option<u64>,
}

impl ExceptionCleanupEvidence {
    /// Return predicates aligned with the saved continuations, all or none.
    pub(crate) fn pe_fh4_tests(&self) -> Option<Vec<PeFh4Test>> {
        let table = self.pe_scope_table.as_ref()?;
        let fh = table.fh4.as_ref()?;
        if table.kind != "fh4"
            || !fh.unsupported.is_empty()
            || !table.fh3_unresolved_catches.is_empty()
            || !table.termination_callbacks.is_empty()
            || fh.catch_continuations.is_empty()
            || fh.catch_continuations.len() > MAX_CLEANUP_ROWS
            || fh.unwind_actions.len() > MAX_CLEANUP_ROWS
        {
            return None;
        }
        let (base, owner) = self.pe_owner()?;
        let read = Read::from(table)?;
        let (file, pointer) = read.bytes(table.language_data_address, 4)?;
        let info = u64::from(u32::from_le_bytes(pointer.try_into().ok()?));
        if file != table.language_data_file_offset
            || base.checked_add(info)? != fh.function_info_address
        {
            return None;
        }
        let mut code = BTreeSet::new();
        for h in &fh.catch_continuations {
            code.insert(h.catch_function_address);
            code.insert(h.continuation_address);
        }
        code.extend(fh.unwind_actions.iter().map(|a| a.callback_address));
        let parsed = crate::image::check_fh4_records(
            info,
            base,
            owner,
            |rva, len| read.bytes(base.checked_add(rva)?, len),
            |rva| base.checked_add(rva).is_some_and(|va| code.contains(&va)),
            true,
        )
        .ok()?;
        if !parsed.partial.is_empty()
            || parsed.catch_continuations.len() != fh.catch_continuations.len()
        {
            return None;
        }
        let mut tests = Vec::new();
        for (row, saved) in parsed
            .catch_continuations
            .iter()
            .zip(&fh.catch_continuations)
        {
            if row.catch_function != saved.catch_function_address
                || row.target != saved.continuation_address
                || row.protected_ranges != saved.protected_ranges
                || row.evidence.address != saved.record.address
                || row.evidence.file_offset != saved.record.file_offset
                || row.evidence.bytes != decode(&saved.record.bytes)?
            {
                return None;
            }
            // Require an explicit ellipsis flag for a missing descriptor.
            let type_descriptor = match (row.descriptor_rva, row.qualifiers & 0x40 != 0) {
                (Some(rva), false) if rva != 0 => Some(base.checked_add(rva)?),
                (None, true) => None,
                _ => return None,
            };
            tests.push(PeFh4Test {
                try_record: row.try_record,
                try_states: row.states.clone(),
                qualifiers: row.qualifiers,
                type_descriptor,
            });
        }
        Some(tests)
    }
}
