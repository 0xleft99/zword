//! Decode a verified FH3 record on demand from the byte witnesses already
//! kept with a graph. No disk lookups, symbols, external callbacks or new
//! control-flow edges. Historical graphs that did not capture the IP map
//! cannot answer a state-at-instruction query.

use super::{ExceptionCleanupEvidence, MAX_CLEANUP_ROWS, PeExceptionScopeEvidence};
use serde::Serialize;
use std::ops::Range;

use super::pe_scope::decode;

mod outcomes;
pub(super) use outcomes::attach;
pub use outcomes::{PeFh3CatchExit, PeFh3Outcome};

/// X64 C++ exception metadata associated with one PE runtime-function row.
/// All addresses are image virtual addresses. An entry with no cleanup
/// does not imply that the complete function is free of exceptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeFh3Evidence {
    pub owner: Range<u64>,
    pub language_handler_address: u64,
    pub function_info_address: u64,
    /// Indexed by state number. The sentinel -1 is represented by None.
    pub unwind_states: Vec<PeFh3State>,
    /// Sorted by instruction address. Includes entries for related funclets.
    pub ip_states: Vec<PeFh3IpState>,
    pub try_blocks: Vec<PeFh3TryBlock>,
    /// Only exits supported by the graph's original code witnesses.
    pub catch_exits: Vec<PeFh3CatchExit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeFh3State {
    pub record_address: u64,
    pub parent: Option<u32>,
    pub callback_address: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeFh3IpState {
    pub address: u64,
    pub state: Option<u32>,
}

/// State bounds are inclusive. A catch funclet is a separate routine.
/// Its address is not the address where execution resumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeFh3TryBlock {
    pub record_address: u64,
    pub low: u32,
    pub high: u32,
    pub catch_high: u32,
    pub catch_functions: Vec<u64>,
    /// One entry per catch function, in the same order as the handler
    /// array. Type references are recorded without reading process memory.
    pub handlers: Vec<PeFh3Handler>,
}

/// A single x64 HandlerType row. Offsets are signed displacements in
/// the exception handler's frame layout. A type RVA points to metadata,
/// not necessarily a readable or demangleable type name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeFh3Handler {
    pub record_address: u64,
    pub attributes: u32,
    pub type_descriptor_address: Option<u64>,
    pub catch_object_offset: i32,
    pub handler_address: u64,
    pub parent_frame_offset: i32,
}

/// The state and candidate handlers at one instruction, clipped to this
/// owner. The returned interval is half-open. No assumptions are made
/// about throw type, chosen handler or a resumed CPU state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeFh3Scope<'a> {
    pub interval: Range<u64>,
    pub state: Option<u32>,
    /// Callbacks on a full unwind, from the inner state outward.
    pub cleanup_callbacks: Vec<u64>,
    /// Try ranges containing this state, in metadata order. An active
    /// catch is outside the protected interval of its own try.
    pub protected_by: Vec<&'a PeFh3TryBlock>,
}

impl PeFh3Evidence {
    /// Addresses returned by separate catch routines inside this owner.
    /// The Windows dispatcher and its restored register state are not simulated.
    pub fn continuations(&self) -> impl Iterator<Item = u64> + '_ {
        self.catch_exits
            .iter()
            .filter_map(|exit| match exit.outcome {
                PeFh3Outcome::ReturnsAddress { address, .. }
                    if self.owner.contains(&address)
                        && exit.handler_address != self.owner.start =>
                {
                    Some(address)
                }
                _ => None,
            })
    }

    /// Cleanup callbacks for a full unwind from the table state at this
    /// instruction, in unwind order. None means there is no applicable
    /// row or some evidence is inconsistent. An empty vector means a known
    /// state with no cleanup callbacks on the way to the outermost state.
    /// A handler catching an exception earlier can shorten the chain.
    pub fn cleanup_chain(&self, ip: u64) -> Option<Vec<u64>> {
        let (_, state) = self.interval_at(ip)?;
        self.unwind(state)
    }

    /// Look up an instruction VA (not a saved return PC) in this runtime
    /// function. Unknown prologues and sibling funclets have no answer.
    /// A state of None in the returned scope is the known -1 state.
    pub fn scope_at(&self, ip: u64) -> Option<PeFh3Scope<'_>> {
        let (interval, state) = self.interval_at(ip)?;
        let cleanup_callbacks = self.unwind(state)?;
        let mut protected_by = Vec::new();
        if let Some(n) = state {
            for area in &self.try_blocks {
                if area.low > area.high
                    || area.high > area.catch_high
                    || area.catch_high as usize >= self.unwind_states.len()
                {
                    return None;
                }
                if (area.low..=area.high).contains(&n) {
                    protected_by.push(area);
                }
            }
        }
        Some(PeFh3Scope {
            interval,
            state,
            cleanup_callbacks,
            protected_by,
        })
    }

    fn interval_at(&self, ip: u64) -> Option<(Range<u64>, Option<u32>)> {
        if !self.owner.contains(&ip) {
            return None;
        }
        let index = self
            .ip_states
            .partition_point(|row| row.address <= ip)
            .checked_sub(1)?;
        let row = self.ip_states.get(index)?;
        // A previous row may describe a separate funclet sharing this map.
        // Do not carry its state into the owner's unknown prologue.
        if row.address < self.owner.start || row.address > ip {
            return None;
        }
        let end = self
            .ip_states
            .get(index + 1)
            .map_or(self.owner.end, |next| next.address.min(self.owner.end));
        (ip < end).then_some((row.address..end, row.state))
    }

    fn unwind(&self, mut at: Option<u32>) -> Option<Vec<u64>> {
        let mut result = Vec::new();
        while let Some(n) = at {
            let step = self.unwind_states.get(n as usize)?;
            if step.parent.is_some_and(|parent| parent >= n) {
                return None;
            }
            if let Some(cb) = step.callback_address {
                result.push(cb);
            }
            at = step.parent;
        }
        Some(result)
    }
}

struct Span {
    at: u64,
    file: u64,
    data: Vec<u8>,
}

pub(super) struct Read(Vec<Span>);

impl Read {
    pub(super) fn from(scope: &PeExceptionScopeEvidence) -> Option<Self> {
        if scope.witnesses.len() > MAX_CLEANUP_ROWS {
            return None;
        }
        let mut spans = Vec::new();
        for w in &scope.witnesses {
            if w.address == 0 {
                continue;
            } // an unmapped file witness
            let data = decode(&w.bytes)?;
            w.address.checked_add(data.len() as u64)?;
            w.file_offset.checked_add(data.len() as u64)?;
            spans.push(Span {
                at: w.address,
                file: w.file_offset,
                data,
            });
        }
        spans.sort_by_key(|w| w.at);
        // Merge contiguous reads and verify that overlapping witnesses
        // agree in both contents and backing offset.
        let mut merged = Vec::<Span>::new();
        for item in spans {
            if let Some(last) = merged.last_mut()
                && item.at <= last.at + last.data.len() as u64
            {
                let k = (item.at - last.at) as usize;
                if last.file + k as u64 == item.file {
                    let shared = (last.data.len() - k).min(item.data.len());
                    if last.data[k..k + shared] != item.data[..shared] {
                        return None;
                    }
                    last.data.extend_from_slice(&item.data[shared..]);
                    continue;
                }
                if k != last.data.len() {
                    return None;
                }
            }
            merged.push(item);
        }
        Some(Self(merged))
    }
    pub(super) fn bytes(&self, at: u64, len: u64) -> Option<(u64, &[u8])> {
        let i = self.0.partition_point(|w| w.at <= at).checked_sub(1)?;
        let w = self.0.get(i)?;
        let index = usize::try_from(at - w.at).ok()?;
        let end = index.checked_add(usize::try_from(len).ok()?)?;
        Some((w.file.checked_add(index as u64)?, w.data.get(index..end)?))
    }

    fn word(&self, at: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(at, 4)?.1.try_into().ok()?))
    }
}

fn state(n: u32, bound: u32) -> Option<Option<u32>> {
    if n == u32::MAX {
        Some(None)
    } else if n < bound {
        Some(Some(n))
    } else {
        None
    }
}

impl ExceptionCleanupEvidence {
    /// Recover FH3 states, catch routines and unwind actions from this exact
    /// saved graph. Unsupported or incomplete records return None. This
    /// checks the internal consistency of the saved data, not its origin.
    pub fn pe_fh3(&self) -> Option<PeFh3Evidence> {
        let scope = self.pe_scope_table.as_ref()?;
        if scope.kind != "fh3_catch" {
            return None;
        }
        let (base, owner) = self.pe_owner()?;
        let table = |rva: u32| (rva != 0 && rva.is_multiple_of(4)).then_some(base + u64::from(rva));
        let read = Read::from(scope)?;
        let info = table(read.word(scope.language_data_address)?)?;
        let get = |row: u64, offset| read.word(row.checked_add(offset)?);
        if get(info, 0)? != 0x1993_0522 {
            return None;
        }
        let n = get(info, 4)?;
        let tries = get(info, 12)?;
        let count = get(info, 20)?;
        if n > 1024 || tries > 32 || count > 2048 {
            return None;
        }
        let mut result = PeFh3Evidence {
            owner,
            language_handler_address: scope.language_handler_address,
            function_info_address: info,
            unwind_states: Vec::new(),
            ip_states: Vec::new(),
            try_blocks: Vec::new(),
            catch_exits: Vec::new(),
        };
        let mut callbacks = 0;
        if n > 0 {
            let unwind = table(get(info, 8)?)?;
            for i in 0..n {
                let at = unwind.checked_add(8 * u64::from(i))?;
                let parent = state(get(at, 0)?, i)?;
                let cb = get(at, 4)?;
                callbacks += usize::from(cb != 0);
                if callbacks > 120 {
                    return None;
                }
                result.unwind_states.push(PeFh3State {
                    record_address: at,
                    parent,
                    callback_address: (cb != 0).then_some(base + u64::from(cb)),
                });
            }
        }
        if count > 0 {
            let map = table(get(info, 24)?)?;
            for i in 0..count {
                let row = map.checked_add(8 * u64::from(i))?;
                let address = base + u64::from(get(row, 0)?);
                let state = state(get(row, 4)?, n)?;
                if result
                    .ip_states
                    .last()
                    .is_some_and(|p| address <= p.address)
                {
                    return None;
                }
                result.ip_states.push(PeFh3IpState { address, state });
            }
            if !result
                .ip_states
                .iter()
                .any(|p| result.owner.contains(&p.address))
            {
                return None;
            }
        }
        if tries > 0 {
            let map = table(get(info, 16)?)?;
            for i in 0..tries {
                let at = map.checked_add(20 * u64::from(i))?;
                let low = get(at, 0)?;
                let high = get(at, 4)?;
                let catch_high = get(at, 8)?;
                let num = get(at, 12)?;
                if low > high || high > catch_high || catch_high >= n || !(1..=32).contains(&num) {
                    return None;
                }
                callbacks += num as usize;
                if callbacks > 120 {
                    return None;
                }
                let first = table(get(at, 16)?)?;
                let mut catch_functions = Vec::new();
                let mut handlers = Vec::new();
                for j in 0..num {
                    let entry = first.checked_add(20 * u64::from(j))?;
                    let ty = get(entry, 4)?;
                    let rva = get(entry, 12)?;
                    if rva == 0 {
                        return None;
                    }
                    let handler_address = base + u64::from(rva);
                    catch_functions.push(handler_address);
                    handlers.push(PeFh3Handler {
                        record_address: entry,
                        attributes: get(entry, 0)?,
                        type_descriptor_address: (ty != 0).then_some(base + u64::from(ty)),
                        catch_object_offset: get(entry, 8)? as i32,
                        handler_address,
                        parent_frame_offset: get(entry, 16)? as i32,
                    });
                }
                result.try_blocks.push(PeFh3TryBlock {
                    record_address: at,
                    low,
                    high,
                    catch_high,
                    catch_functions,
                    handlers,
                });
            }
        }
        if !result.try_blocks.is_empty() {
            result.catch_exits = outcomes::read(scope, &result, base);
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{AnalysisStatus, PeExceptionScopeWitness};
    fn fixture() -> ExceptionCleanupEvidence {
        let hex = |words: &[u32]| {
            words
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let base = 0x1_8000_0000;
        let span = |rva: u64, words: &[u32]| PeExceptionScopeWitness {
            address: base + rva,
            file_offset: rva - 0x400,
            bytes: hex(words),
        };
        let scope = PeExceptionScopeEvidence {
            kind: "fh3_catch".into(),
            language_data_address: base + 0x200c,
            language_data_file_offset: 0x1c0c,
            language_handler_address: base + 0x5000,
            handler_slot_address: None,
            termination_callbacks: vec![],
            fh3_unresolved_catches: vec![base + 0x3010],
            fh4: None,
            witnesses: vec![
                span(0x200c, &[0x2100]),
                span(0x2100, &[0x1993_0522, 3, 0x2200, 1, 0x2300, 4, 0x2500]),
                span(0x2200, &[u32::MAX, 0x3020, 0, 0]),
                span(0x2210, &[1, 0x3030]),
                span(0x2300, &[0, 1, 2, 1, 0x2400]),
                span(0x2400, &[64, 0, 0, 0x3010, 32]),
                span(0x2500, &[0x1008, u32::MAX, 0x1010, 0, 0x1020, 1, 0x1030, 2]),
            ],
        };
        ExceptionCleanupEvidence {
            ordinary_block_count: 1,
            code_end: base + 0x1040,
            descriptor_file_offset: 32,
            descriptor_bytes: hex(&[0x1000, 0x1040, 0x2000]),
            lsda_address: None,
            lsda_file_offset: None,
            macho_lsda_type_table: None,
            go_recovery: None,
            pe_scope_table: Some(scope),
            call_sites: vec![],
            status: AnalysisStatus::Complete,
            call_targets: vec![],
        }
    }
    #[test]
    fn decode_split_unwind_maps_and_follow_only_known_states() {
        let data = fixture();
        let f = data.pe_fh3().unwrap();
        let base = 0x1_8000_0000;
        assert_eq!(f.owner, base + 0x1000..base + 0x1040);
        assert_eq!(f.try_blocks[0].catch_functions, [base + 0x3010]);
        assert_eq!(f.cleanup_chain(base + 0x1000), None);
        assert_eq!(f.cleanup_chain(base + 0x1008), Some(vec![]));
        assert_eq!(f.cleanup_chain(base + 0x1010), Some(vec![base + 0x3020]));
        assert_eq!(f.cleanup_chain(base + 0x1028), Some(vec![base + 0x3020]));
        assert_eq!(
            f.cleanup_chain(base + 0x103f),
            Some(vec![base + 0x3030, base + 0x3020])
        );
        assert_eq!(f.cleanup_chain(base + 0x1040), None);
        assert_eq!(f.cleanup_chain(base + 0x3010), None);
        let mut shared = f.clone();
        shared.ip_states.insert(
            0,
            PeFh3IpState {
                address: base + 0xff0,
                state: Some(2),
            },
        );
        assert_eq!(shared.cleanup_chain(base + 0x1001), None);
        assert_eq!(shared.cleanup_chain(base + 0x1008), Some(vec![]));
    }
    #[test]
    fn lookup_separates_protected_states_catches_and_unknown_ranges() {
        let base = 0x1_8000_0000;
        let mut data = fixture();
        let scope = data.pe_scope_table.as_mut().unwrap();
        // Typed catch, with negative object displacement and a parent frame.
        scope.witnesses[5].bytes = "0800000010320000e0ffffff1030000040000000".into();
        let mut f = data.pe_fh3().unwrap();
        let row = &f.try_blocks[0].handlers[0];
        assert_eq!((row.record_address, row.attributes), (base + 0x2400, 8));
        assert_eq!(row.type_descriptor_address, Some(base + 0x3210));
        assert_eq!(
            (row.catch_object_offset, row.parent_frame_offset),
            (-32, 64)
        );
        assert_eq!(row.handler_address, base + 0x3010);
        assert!(f.scope_at(base + 0x1007).is_none());
        let none = f.scope_at(base + 0x1008).unwrap();
        assert_eq!(none.state, None);
        assert!(none.cleanup_callbacks.is_empty() && none.protected_by.is_empty());
        let mut inner = f.try_blocks[0].clone();
        inner.low = 1;
        inner.record_address += 20;
        f.try_blocks.push(inner);
        f.ip_states.push(PeFh3IpState {
            address: base + 0x3010,
            state: Some(1),
        });
        assert_eq!(f.scope_at(base + 0x101f).unwrap().protected_by.len(), 1);
        for ip in [base + 0x1020, base + 0x1028, base + 0x102f] {
            let a = f.scope_at(ip).unwrap();
            assert_eq!(a.interval, base + 0x1020..base + 0x1030);
            assert_eq!(a.state, Some(1));
            assert_eq!(a.cleanup_callbacks, f.cleanup_chain(ip).unwrap());
            assert_eq!(a.protected_by, [&f.try_blocks[0], &f.try_blocks[1]]);
        }
        let handler = f.scope_at(base + 0x1030).unwrap();
        assert_eq!(handler.interval, base + 0x1030..base + 0x1040);
        assert!(handler.protected_by.is_empty());
        assert_eq!(handler.cleanup_callbacks, [base + 0x3030, base + 0x3020]);
        assert!(f.scope_at(base + 0x1040).is_none());
        assert!(f.scope_at(base + 0x3010).is_none());
        f.unwind_states[1].parent = Some(1);
        assert!(f.scope_at(base + 0x1028).is_none());
    }
    #[test]
    fn absent_or_conflicting_witnesses_do_not_guess_callbacks() {
        for index in 0..7 {
            let mut data = fixture();
            data.pe_scope_table
                .as_mut()
                .unwrap()
                .witnesses
                .remove(index);
            assert_eq!(data.pe_fh3(), None);
        }
        let mut data = fixture();
        let witnesses = &mut data.pe_scope_table.as_mut().unwrap().witnesses;
        let mut copy = witnesses[3].clone();
        copy.bytes.replace_range(0..2, "02");
        witnesses.push(copy);
        assert_eq!(data.pe_fh3(), None);
        let mut overflow = fixture();
        overflow.code_end = u64::MAX;
        assert_eq!(overflow.pe_fh3(), None);
    }

    #[test]
    fn an_unmapped_catch_needs_its_own_matching_runtime_and_unwind_rows() {
        let mut data = fixture();
        let base = 0x1_8000_0000;
        let w = |rva: u64, bytes: &[u8]| PeExceptionScopeWitness {
            address: base + rva,
            file_offset: rva - 0x400,
            bytes: crate::analysis::hex(bytes),
        };
        data.pe_scope_table.as_mut().unwrap().witnesses.extend([
            w(0x2600, &[0x10, 0x30, 0, 0, 0x19, 0x30, 0, 0, 0, 0x27, 0, 0]),
            w(0x2700, &[0x19, 0, 0, 0, 0, 0x50, 0, 0, 0, 0x21, 0, 0]),
            w(0x3010, &[0x48, 0x8d, 0x05, 9, 0xe0, 0xff, 0xff, 0xc3, 0xcc]),
            w(0x1020, &[0x31, 0xc0]),
        ]);
        let saved = data.pe_fh3().unwrap();
        assert_eq!(saved.continuations().collect::<Vec<_>>(), [base + 0x1020]);
        assert_eq!(saved.catch_exits[0].terminal_address, base + 0x3017);
        assert!(saved.scope_at(base + 0x3010).is_none());
        for index in 7..=10 {
            let mut broken = data.clone();
            broken
                .pe_scope_table
                .as_mut()
                .unwrap()
                .witnesses
                .remove(index);
            assert!(broken.pe_fh3().unwrap().catch_exits.is_empty());
        }
        for (id, index) in [
            (7, 0),
            (7, 4),
            (7, 8),
            (8, 0),
            (8, 1),
            (8, 2),
            (8, 4),
            (8, 8),
            (9, 8),
        ] {
            let mut broken = data.clone();
            let s = &mut broken.pe_scope_table.as_mut().unwrap().witnesses[id].bytes;
            s.replace_range(index * 2..index * 2 + 2, "ff");
            assert!(
                broken.pe_fh3().unwrap().catch_exits.is_empty(),
                "{id} {index}"
            );
        }
    }

    #[test]
    fn typed_catch_requires_both_code_witnesses_and_a_funclet_binding() {
        let mut data = fixture();
        let base = 0x1_8000_0000;
        let witness = |rva: u64, bytes: &[u8]| PeExceptionScopeWitness {
            address: base + rva,
            file_offset: rva - 0x400,
            bytes: crate::analysis::hex(bytes),
        };
        let code = witness(0x3010, &[0x48, 0x8d, 0x05, 9, 0xe0, 0xff, 0xff, 0xc3]);
        let instruction = witness(0x1020, &[0x31, 0xc0]);
        let scope = data.pe_scope_table.as_mut().unwrap();
        scope.witnesses.push(code);
        scope.witnesses.push(instruction);
        assert!(data.pe_fh3().unwrap().catch_exits.is_empty());
        let w = &mut data.pe_scope_table.as_mut().unwrap().witnesses;
        w[1].bytes.replace_range(40..48, "05000000");
        w.push(witness(0x2520, &[0x10, 0x30, 0, 0, 2, 0, 0, 0]));
        let saved = data.pe_fh3().unwrap();
        assert_eq!(saved.continuations().collect::<Vec<_>>(), [base + 0x1020]);
        assert_eq!(saved.catch_exits[0].handler_address, base + 0x3010);
        for index in [7, 8] {
            let mut missing = data.clone();
            missing
                .pe_scope_table
                .as_mut()
                .unwrap()
                .witnesses
                .remove(index);
            assert!(missing.pe_fh3().unwrap().catch_exits.is_empty());
        }
        let w = &mut data.pe_scope_table.as_mut().unwrap().witnesses;
        w[8].bytes.push_str("90");
        assert!(data.pe_fh3().unwrap().catch_exits.is_empty());
    }
}
