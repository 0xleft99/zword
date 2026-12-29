//! Data-flow evidence for address-taken string pointer slots.
//! A slot may contain a borrowed string and an optional length. An
//! argument equal to its address tells us what reaches the call boundary.
//! It does not tell us whether the callee consumes either field.

use super::StringArgument;
use crate::decompile::{
    calls::{CallTable, RecoveredCall},
    condense_alias::field_distance,
    hir::{Function, Op, Terminator, ValueId},
    literals::Constants,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_WRITES: usize = 8;
const MAX_ORIGINS: usize = 16;
const MAX_BACK: usize = 12;

/// A plain 64-bit store and its exact source instruction set. Both SSA
/// IDs refer to this function, not a virtual address.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringWrite {
    pub store: ValueId,
    pub address: ValueId,
    pub instructions: Vec<u64>,
}

/// The address of the pointer field may itself be passed to a call.
/// A length is attached only for a proved adjacent store used by the
/// displayed slice. The original word is in StringEvidence::slice.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringStore {
    pub pointer: StringWrite,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<StringWrite>,
    /// The visible argument equals the address of this pointer field,
    /// and both reported stores still reach the pre-call memory state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passed_by_address: Vec<StringArgument>,
    pub arguments_truncated: bool,
}

pub(super) type Stores = BTreeMap<ValueId, (Vec<StringStore>, bool)>;

fn write(f: &Function, id: ValueId) -> Option<StringWrite> {
    let value = f.values.get(id as usize)?;
    let Op::Store { addr, v, .. } = value.op else {
        return None;
    };
    if f.value(addr).bits != 64 || f.value(v).bits != 64 || f.memory_order(id).is_some() {
        return None;
    }
    let origins = f.origins.members(value.origin);
    if origins.is_empty() || origins.len() > MAX_ORIGINS {
        return None;
    }
    let instructions = origins
        .iter()
        .map(|&i| f.insns.get(i as usize).map(|r| r.address))
        .collect::<Option<Vec<_>>>()?;
    Some(StringWrite {
        store: id,
        address: addr,
        instructions,
    })
}

// Start from the call's memory input. Every intervening byte must be
// accounted for. The most recent write touching either field wins, even
// when it is only one byte. A phi, an earlier call, a fence, an unknown
// alias or an out-of-range distance ends the search.
fn reaching(
    f: &Function,
    constants: &Constants,
    addr: ValueId,
    mut mem: ValueId,
    budget: &mut usize,
) -> Option<(ValueId, ValueId)> {
    let mut pointer = None;
    let mut length = None;
    for _ in 0..MAX_BACK {
        *budget = budget.checked_sub(1)?;
        let Op::Store {
            addr: at,
            mem_in,
            v,
        } = f.values.get(mem as usize)?.op
        else {
            return None;
        };
        if f.memory_order(mem).is_some() {
            return None;
        }
        let d = field_distance(f, addr, at)?;
        let bits = f.value(v).bits;
        if bits == 0 || !bits.is_multiple_of(8) {
            return None;
        }
        let end = d.checked_add(i32::from(bits / 8))?;
        if pointer.is_none() && d < 8 && end > 0 {
            if d != 0 || bits != 64 {
                return None;
            }
            let expected = *constants.string_stores.get(&mem)?;
            pointer = Some((v, mem, expected));
        }
        if length.is_none() && d < 16 && end > 8 {
            // A matching store ID also guarantees exact offset and width.
            length = Some(mem);
        }
        if let Some((value, store, expected)) = pointer {
            if expected.is_none() || expected == length {
                return Some((value, store));
            }
            if length.is_some() {
                return None;
            }
        }
        mem = mem_in;
    }
    None
}

pub(super) fn collect(f: &Function, calls: &CallTable) -> Stores {
    let constants = &calls.constants;
    let mut stores = Stores::new();
    if constants.string_stores.is_empty() {
        return stores;
    }
    // Stable order, independent of hashing and of observation order.
    let mut ids = constants.string_stores.keys().copied().collect::<Vec<_>>();
    ids.sort_unstable();
    for id in ids {
        let Op::Store { v, .. } = f.value(id).op else {
            continue;
        };
        let (rows, truncated) = stores.entry(v).or_default();
        if rows.len() == MAX_WRITES {
            *truncated = true;
            continue;
        }
        let Some(pointer) = write(f, id) else {
            *truncated = true;
            continue;
        };
        let length = match constants.string_stores[&id] {
            Some(other) => {
                let Some(row) = write(f, other) else {
                    *truncated = true;
                    continue;
                };
                Some(row)
            }
            None => None,
        };
        rows.push(StringStore {
            pointer,
            length,
            passed_by_address: Vec::new(),
            arguments_truncated: false,
        });
    }
    let mut budget = f.values.len().saturating_mul(8).clamp(128, 65536);
    let mut scan = |call: &RecoveredCall, mem: ValueId| {
        let Some(insn) = f.insns.get(call.instruction as usize) else {
            return;
        };
        for (i, arg) in call.displayed_arguments().iter().enumerate() {
            if budget == 0 {
                break;
            }
            if arg.unknown || arg.float.is_some() || f.value(arg.value).bits != 64 {
                continue;
            }
            let Some((literal, id)) = reaching(f, constants, arg.value, mem, &mut budget) else {
                continue;
            };
            let Some(row) = stores
                .get_mut(&literal)
                .and_then(|(rows, _)| rows.iter_mut().find(|r| r.pointer.store == id))
            else {
                continue;
            };
            if row.passed_by_address.len() == super::MAX_CALLS {
                row.arguments_truncated = true;
                continue;
            }
            row.passed_by_address.push(StringArgument {
                call: insn.address,
                target: call.target,
                position: i as u32,
                confidence: arg.confidence,
            });
        }
    };
    for (i, block) in f.blocks.iter().enumerate() {
        for &id in &block.body {
            if let Op::Call(site) = &f.value(id).op
                && let Some(call) = calls.of_value(id)
            {
                scan(call, site.mem);
            }
        }
        if let Terminator::TailCall { site, .. } = &block.term
            && let Some(call) = calls.of_block(i as u32)
        {
            scan(call, site.mem);
        }
    }
    if budget == 0 {
        for (rows, _) in stores.values_mut() {
            for row in rows {
                row.arguments_truncated = true;
            }
        }
    }
    stores
}
