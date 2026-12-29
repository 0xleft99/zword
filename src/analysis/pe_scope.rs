//! Structured Win64 handler data from saved exception evidence.
use super::{ExceptionCleanupEvidence, MAX_CLEANUP_ROWS};
use serde::{Deserialize, Serialize};
use std::ops::Range;

/// The original C scope table, in row order, using image virtual addresses.
/// A row describes a candidate. Runtime filter decisions, abnormal termination
/// and the state restored at a continuation remain unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeCScopeEvidence {
    pub owner: Range<u64>,
    pub language_handler_address: u64,
    pub table_address: u64,
    pub rows: Vec<PeCScopeRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeCScopeRow {
    pub record_address: u64,
    pub file_offset: u64,
    pub protected: Range<u64>,
    pub action: PeCAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeCAction {
    Except {
        filter: PeCFilter,
        continuation: u64,
    },
    Finally {
        callback: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeCFilter {
    /// The constant EXCEPTION_EXECUTE_HANDLER, represented in the row by 1.
    ExecuteHandler,
    Function {
        address: u64,
    },
}

impl PeCScopeEvidence {
    /// Return all matching records, including nested ranges, in dispatch order.
    pub fn covering(&self, pc: u64) -> impl Iterator<Item = &PeCScopeRow> {
        self.rows
            .iter()
            .filter(move |row| self.owner.contains(&pc) && row.protected.contains(&pc))
    }
}

impl ExceptionCleanupEvidence {
    /// Decode C scope rows from this exact graph. Require a matching count,
    /// contiguous records and agreement with the recorded ranges and targets.
    /// Incomplete evidence is distinct from a verified empty table.
    pub fn pe_c_scope(&self) -> Option<PeCScopeEvidence> {
        let table = self.pe_scope_table.as_ref()?;
        if table.kind != "c_scope" || table.witnesses.len() > MAX_CLEANUP_ROWS {
            return None;
        }
        let (base, owner) = self.pe_owner()?;
        let mut counts = table.witnesses.iter().filter(|w| {
            w.address == table.language_data_address
                && w.file_offset == table.language_data_file_offset
                && w.bytes.len() == 8
        });
        let count = u32::from_le_bytes(decode(&counts.next()?.bytes)?.try_into().ok()?) as usize;
        if counts.next().is_some()
            || count > MAX_CLEANUP_ROWS
            || self
                .call_sites
                .len()
                .checked_add(table.termination_callbacks.len())?
                != count
        {
            return None;
        }
        let mut records = Vec::with_capacity(count);
        for r in &self.call_sites {
            if r.action.is_some() {
                return None;
            }
            records.push((
                r.file_offset,
                &r.bytes,
                r.protected_start..r.protected_end,
                r.landing_pad?,
                false,
            ));
        }
        for r in &table.termination_callbacks {
            records.push((
                r.file_offset,
                &r.bytes,
                r.protected_start..r.protected_end,
                r.callback_address,
                true,
            ));
        }
        records.sort_unstable_by_key(|r| r.0);
        let mut rows = Vec::with_capacity(count);
        for (idx, (file_offset, bytes, protected, dest, termination)) in
            records.into_iter().enumerate()
        {
            let offset = 4 + 16 * idx as u64;
            let record_address = table.language_data_address.checked_add(offset)?;
            record_address.checked_add(16)?;
            file_offset.checked_add(16)?;
            if table.language_data_file_offset.checked_add(offset)? != file_offset
                || bytes.len() != 32
            {
                return None;
            }
            let data = decode(bytes)?;
            let word = |at: usize| -> Option<u64> {
                Some(u64::from(u32::from_le_bytes(
                    data.get(at..at + 4)?.try_into().ok()?,
                )))
            };
            let filter = word(8)?;
            let jump = word(12)?;
            if protected.is_empty()
                || protected.start < owner.start
                || protected.end > owner.end
                || protected.start != base + word(0)?
                || protected.end != base + word(4)?
                || filter == 0
            {
                return None;
            }
            let action = if termination {
                if jump != 0 || filter == 1 || dest != base + filter {
                    return None;
                }
                PeCAction::Finally { callback: dest }
            } else {
                if jump == 0
                    || dest != base + jump
                    || !owner.contains(&dest)
                    || protected.contains(&dest)
                {
                    return None;
                }
                let filter = if filter == 1 {
                    PeCFilter::ExecuteHandler
                } else {
                    PeCFilter::Function {
                        address: base + filter,
                    }
                };
                PeCAction::Except {
                    filter,
                    continuation: dest,
                }
            };
            rows.push(PeCScopeRow {
                record_address,
                file_offset,
                protected,
                action,
            });
        }
        Some(PeCScopeEvidence {
            owner,
            language_handler_address: table.language_handler_address,
            table_address: table.language_data_address,
            rows,
        })
    }

    pub(crate) fn pe_owner(&self) -> Option<(u64, Range<u64>)> {
        if self.descriptor_bytes.len() != 24 {
            return None;
        }
        let descriptor = decode(&self.descriptor_bytes)?;
        let begin = u32::from_le_bytes(descriptor[0..4].try_into().ok()?);
        let end = u32::from_le_bytes(descriptor[4..8].try_into().ok()?);
        if begin >= end {
            return None;
        }
        let base = self.code_end.checked_sub(u64::from(end))?;
        base.checked_add(u32::MAX as u64)?;
        Some((base, base + u64::from(begin)..self.code_end))
    }
}

pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > 512 || !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| {
            let a = (b[0] as char).to_digit(16)?;
            let b = (b[1] as char).to_digit(16)?;
            Some((a * 16 + b) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{
        AnalysisStatus, ExceptionCallSite, PeExceptionScopeEvidence, PeExceptionScopeWitness,
        PeExceptionTermination,
    };
    const BASE: u64 = 0x1_8000_0000;

    fn words(data: &[u32]) -> String {
        data.iter()
            .flat_map(|v| v.to_le_bytes())
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn sample() -> ExceptionCleanupEvidence {
        let table = PeExceptionScopeEvidence {
            kind: "c_scope".into(),
            language_data_address: BASE + 0x2500,
            language_data_file_offset: 0x1900,
            language_handler_address: BASE + 0x3500,
            handler_slot_address: None,
            termination_callbacks: vec![PeExceptionTermination {
                protected_start: BASE + 0x1010,
                protected_end: BASE + 0x1020,
                callback_address: BASE + 0x3000,
                file_offset: 0x1914,
                bytes: words(&[0x1010, 0x1020, 0x3000, 0]),
            }],
            fh3_unresolved_catches: vec![],
            fh4: None,
            witnesses: vec![PeExceptionScopeWitness {
                address: BASE + 0x2500,
                file_offset: 0x1900,
                bytes: words(&[3]),
            }],
        };
        let handler = |at, filter, jump| ExceptionCallSite {
            protected_start: BASE + 0x1004,
            protected_end: BASE + 0x1030,
            landing_pad: Some(BASE + u64::from(jump)),
            action: None,
            file_offset: at,
            bytes: words(&[0x1004, 0x1030, filter, jump]),
        };
        ExceptionCleanupEvidence {
            ordinary_block_count: 1,
            code_end: BASE + 0x1100,
            descriptor_file_offset: 32,
            descriptor_bytes: words(&[0x1000, 0x1100, 0x24f4]),
            lsda_address: None,
            lsda_file_offset: None,
            macho_lsda_type_table: None,
            go_recovery: None,
            pe_scope_table: Some(table),
            call_sites: vec![handler(0x1904, 0x3800, 0x1040), handler(0x1924, 1, 0x1050)],
            status: AnalysisStatus::Partial,
            call_targets: vec![],
        }
    }

    #[test]
    fn nested_and_overlapping_records_remain_in_dispatch_order() {
        let evidence = sample();
        let table = evidence.pe_c_scope().unwrap();
        assert_eq!(table.owner, BASE + 0x1000..BASE + 0x1100);
        assert_eq!(table.rows[2].record_address, BASE + 0x2524);
        let active: Vec<_> = table.covering(BASE + 0x1010).map(|r| r.action).collect();
        assert_eq!(
            active,
            [
                PeCAction::Except {
                    filter: PeCFilter::Function {
                        address: BASE + 0x3800
                    },
                    continuation: BASE + 0x1040
                },
                PeCAction::Finally {
                    callback: BASE + 0x3000
                },
                PeCAction::Except {
                    filter: PeCFilter::ExecuteHandler,
                    continuation: BASE + 0x1050
                },
            ]
        );
        assert_eq!(table.covering(BASE + 0x1020).count(), 2);
        assert_eq!(table.covering(BASE + 0x1030).count(), 0);
        assert_eq!(table.covering(BASE + 0x1100).count(), 0);
        assert!(evidence.pe_fh3().is_none());
    }
    #[test]
    fn reject_missing_reordered_evidence_and_stale_targets() {
        for i in 0..10 {
            let mut data = sample();
            let c = data.pe_scope_table.as_mut().unwrap();
            match i {
                0 => c.witnesses.clear(),
                1 => c.witnesses[0].bytes = words(&[4]),
                2 => data.call_sites[0].file_offset = 0x1914,
                3 => data.call_sites[1].protected_end += 1,
                4 => data.call_sites[0].landing_pad = Some(BASE + 0x1080),
                5 => c.termination_callbacks[0].callback_address += 1,
                6 => c.witnesses.push(c.witnesses[0].clone()),
                7 => data.descriptor_bytes = words(&[0x1000, 0x1000, 0]),
                8 => data.call_sites[0].bytes = words(&[0x1004, 0x1030, 0, 0x1040]),
                _ => c.termination_callbacks[0].bytes = words(&[0x1010, 0x1020, 0x3000, 1]),
            }
            assert!(data.pe_c_scope().is_none(), "mutation {i}");
        }
        let mut empty = sample();
        empty.call_sites.clear();
        let c = empty.pe_scope_table.as_mut().unwrap();
        c.termination_callbacks.clear();
        c.witnesses[0].bytes = words(&[0]);
        assert!(empty.pe_c_scope().unwrap().rows.is_empty());
    }
}
