//! Structural evidence for a catch's exit, derived from a separate runtime
//! row sharing its owner's FuncInfo. Store original bytes, never an invented
//! ordinary successor. The MSVC runtime's interpretation of RAX is inferred.

use super::{PeExceptionScopeEvidence, PeFh3Evidence, decode};
use crate::analysis::{
    ExceptionCleanupEvidence, FunctionGraph, MAX_CLEANUP_ROWS, PeExceptionScopeWitness, hex,
};
use crate::image::{Image, PeOwnerEvidence, PeUnwindRule};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, Register};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// An observed, straight-line catch exit, conditional on its calls returning.
/// The runtime may itself transfer control or unwind the frame further.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFh3CatchExit {
    pub handler_address: u64,
    pub terminal_address: u64,
    pub outcome: PeFh3Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeFh3Outcome {
    /// A RIP-relative LEA sets RAX in a checked epilogue. Address is an
    /// instruction boundary inside the associated parent. No exceptional
    /// entry state or ordinary edge is inferred from this value.
    ReturnsAddress { definition: u64, address: u64 },
    /// There is no normal return through this body. The trap is conditional
    /// on earlier calls returning normally, not proof of what they throw.
    Trap,
}

const RULE: PeUnwindRule = PeUnwindRule::ANY_SIZE;
const MAX_CODE: usize = 256;
const MAX_EXITS: usize = 16;

fn exit(handler_address: u64, code: &[u8]) -> Option<PeFh3CatchExit> {
    if code.is_empty() || code.len() > MAX_CODE {
        return None;
    }
    let last = handler_address.checked_add(code.len() as u64)?;
    let mut found = None;
    for i in Decoder::with_ip(64, code, handler_address, DecoderOptions::NONE) {
        if i.is_invalid() {
            return None;
        }
        let done = |outcome| {
            let padded = i.mnemonic() == Mnemonic::Ret
                && i.next_ip().checked_add(1) == Some(last)
                && code.last() == Some(&0xcc);
            (i.next_ip() == last || padded).then_some(PeFh3CatchExit {
                handler_address,
                terminal_address: i.ip(),
                outcome,
            })
        };
        if matches!(i.mnemonic(), Mnemonic::Int3 | Mnemonic::Ud2) {
            return done(PeFh3Outcome::Trap);
        }
        if i.mnemonic() == Mnemonic::Ret && i.op_count() == 0 {
            return done(found?);
        }
        if !matches!(
            i.flow_control(),
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
        ) {
            return None;
        }
        match i.mnemonic() {
            Mnemonic::Lea
                if i.op0_register() == Register::RAX
                    && i.memory_base() == Register::RIP
                    && !i.has_segment_prefix() =>
            {
                found = Some(PeFh3Outcome::ReturnsAddress {
                    definition: i.ip(),
                    address: i.ip_rel_memory_address(),
                });
            }
            Mnemonic::Add
                if i.op0_register() == Register::RSP
                    && matches!(
                        i.op1_kind(),
                        iced_x86::OpKind::Immediate8to64 | iced_x86::OpKind::Immediate32to64
                    ) => {}
            Mnemonic::Pop
                if matches!(
                    i.op0_register(),
                    Register::RBX
                        | Register::RBP
                        | Register::RSI
                        | Register::RDI
                        | Register::R12
                        | Register::R13
                        | Register::R14
                        | Register::R15
                ) => {}
            Mnemonic::Nop => {}
            _ => found = None,
        }
    }
    None
}

fn relevant(fh: &PeFh3Evidence) -> BTreeSet<u64> {
    let mut entries = fh
        .try_blocks
        .iter()
        .flat_map(|t| t.catch_functions.iter().copied())
        .collect::<BTreeSet<_>>();
    // Catch funclets share the owner's map. Their siblings are not
    // catch handlers of the funclet being analyzed.
    if entries.contains(&fh.owner.start) {
        entries.retain(|&e| e == fh.owner.start);
    } else if fh
        .unwind_states
        .iter()
        .any(|s| s.callback_address == Some(fh.owner.start))
    {
        entries.clear();
    }
    entries
}

fn instruction(address: u64, code: &[u8]) -> bool {
    let i = Decoder::with_ip(64, code, address, DecoderOptions::NONE).decode();
    !i.is_invalid() && i.len() == code.len()
}

// A HandlerType entry can refer to a child with no IP-to-state entry.
// In that case require the child's original .pdata and .xdata as well.
// Use the same validation while capturing and replaying the proof.
fn peer_limit(
    base: u64,
    fh: &PeFh3Evidence,
    handler: u64,
    proof: &[PeExceptionScopeWitness],
) -> Option<u64> {
    let [descriptor, info] = proof else {
        return None;
    };
    let row = decode(&descriptor.bytes)?;
    let data = decode(&info.bytes)?;
    let address = |bytes: &[u8], at| {
        let rva = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?);
        base.checked_add(u64::from(rva))
    };
    if row.len() != 12
        || address(&row, 0)? != handler
        || address(&row, 8)? != info.address
        || !info.address.is_multiple_of(4)
        || data.first() != Some(&0x19)
    {
        return None;
    }
    let end = address(&row, 4)?;
    let len = end.checked_sub(handler)?;
    let offset = 4 + 4 * usize::from(*data.get(2)?).div_ceil(2);
    if !(1..=MAX_CODE as u64).contains(&len)
        || u64::from(data[1]) > len
        || data.len() != offset + 8
        || address(&data, offset)? != fh.language_handler_address
        || address(&data, offset + 4)? != fh.function_info_address
        || (handler < fh.owner.end && end > fh.owner.start)
    {
        return None;
    }
    Some(end)
}

/// Re-read only exact, full witnesses. In particular, never turn a LEA
/// without a corresponding destination witness into a continuation.
pub(super) fn read(
    scope: &PeExceptionScopeEvidence,
    fh: &PeFh3Evidence,
    base: u64,
) -> Vec<PeFh3CatchExit> {
    let mut out = Vec::new();
    for h in relevant(fh).into_iter().take(MAX_EXITS) {
        let Some((position, w)) = scope
            .witnesses
            .iter()
            .enumerate()
            .find(|(_, w)| w.address == h)
        else {
            continue;
        };
        let Some(code) = decode(&w.bytes) else {
            continue;
        };
        if !fh.ip_states.iter().any(|p| p.address == h) {
            let Some(prior) = position.checked_sub(2) else {
                continue;
            };
            let Some(end) = peer_limit(base, fh, h, &scope.witnesses[prior..position]) else {
                continue;
            };
            if h.checked_add(code.len() as u64) != Some(end) {
                continue;
            }
        }
        let Some(item) = exit(h, &code) else { continue };
        if let PeFh3Outcome::ReturnsAddress { address, .. } = item.outcome
            && ((fh.owner.start != h && !fh.owner.contains(&address))
                || !scope.witnesses.iter().any(|w| {
                    w.address == address
                        && decode(&w.bytes).is_some_and(|bytes| instruction(address, &bytes))
                }))
        {
            continue;
        }
        out.push(item);
    }
    out
}

/// Verify that a different runtime row really participates in this
/// FuncInfo. An in-range address and a C++-looking epilogue alone do
/// not establish the association.
fn peer_end(image: &Image, start: u64, fh: &PeFh3Evidence) -> Option<u64> {
    if start == fh.owner.start {
        return Some(fh.owner.end);
    }
    let PeOwnerEvidence::Table { table, .. } =
        image.pe_x64_scopes_with_local_fh3(start, false).ok()?
    else {
        return None;
    };
    // The owner reader moves the FuncInfo witnesses into the outer
    // table. Bind by address, never by position in that merged list.
    let peer = table.fh3.as_deref()?;
    (table.language_handler == fh.language_handler_address
        && !peer.continuations_decoded
        && table.witnesses.iter().any(|w| {
            w.address == fh.function_info_address
                && w.bytes.len() == 28
                && w.bytes.starts_with(&0x1993_0522u32.to_le_bytes())
        })
        && table.code_end > start)
        .then_some(table.code_end)
}

fn original(image: &Image, address: u64, len: usize) -> Option<PeExceptionScopeWitness> {
    if !(1..=MAX_CODE).contains(&len)
        || !image.is_executable_address(address)
        || !image.is_executable_address(address.checked_add(len as u64 - 1)?)
    {
        return None;
    }
    let (file_offset, b) = image.read_static_dispatch_table(address, len).ok()?;
    Some(PeExceptionScopeWitness {
        address,
        file_offset,
        bytes: hex(&b),
    })
}

fn target(
    image: &Image,
    graph: &FunctionGraph,
    fh: &PeFh3Evidence,
    address: u64,
    handler: u64,
) -> Option<PeExceptionScopeWitness> {
    let parent = image.pe_x64_handler_owner(address, RULE)?;
    if parent == handler
        || (handler != fh.owner.start && parent != fh.owner.start)
        || fh
            .try_blocks
            .iter()
            .any(|t| t.catch_functions.contains(&parent))
        || fh
            .unwind_states
            .iter()
            .any(|s| s.callback_address == Some(parent))
    {
        return None;
    }
    let end = peer_end(image, parent, fh)?;
    if !(parent..end).contains(&address) {
        return None;
    }
    if parent == graph.entry {
        for i in graph.blocks.iter().flat_map(|b| &b.instructions) {
            if i.address == address {
                let row = original(image, address, i.size as usize)?;
                return (decode(&row.bytes)?.as_slice() == i.bytes.as_slice()).then_some(row);
            }
            if i.address < address && i.address.checked_add(u64::from(i.size))? > address {
                return None;
            }
        }
    }
    // A continuation may have no incoming ordinary edge. Check that the
    // candidate is exactly on a boundary from the runtime-function start,
    // rejecting data/decoding holes or a long unanchored scan.
    let count = usize::try_from(address.checked_sub(parent)?).ok()?;
    if count > crate::image::MAX_STATIC_TABLE_BYTES - 15 {
        return None;
    }
    let n = (count + 15).min(usize::try_from(end - parent).ok()?);
    let (offset, bytes) = image.read_static_dispatch_table(parent, n).ok()?;
    for i in Decoder::with_ip(64, &bytes, parent, DecoderOptions::NONE) {
        if i.is_invalid() || i.ip() > address {
            return None;
        }
        if i.ip() == address {
            return Some(PeExceptionScopeWitness {
                address,
                file_offset: offset.checked_add(count as u64)?,
                bytes: hex(bytes.get(count..count + i.len())?),
            });
        }
    }
    None
}

fn capture(
    image: &Image,
    graph: &FunctionGraph,
    fh: &PeFh3Evidence,
    handler: u64,
) -> Option<Vec<PeExceptionScopeWitness>> {
    if image.pe_x64_handler_owner(handler, RULE)? != handler {
        return None;
    }
    let mut rows = Vec::new();
    let end = if fh.ip_states.iter().any(|p| p.address == handler) {
        peer_end(image, handler, fh)?
    } else {
        let (base, pair) = image.pe_x64_fh3_peer(handler)?;
        rows.extend(pair.map(|w| PeExceptionScopeWitness {
            address: w.address,
            file_offset: w.file_offset,
            bytes: hex(&w.bytes),
        }));
        peer_limit(base, fh, handler, &rows)?
    };
    if handler != fh.owner.start && handler < fh.owner.end && end > fh.owner.start {
        return None;
    }
    let code = original(
        image,
        handler,
        usize::try_from(end.checked_sub(handler)?).ok()?,
    )?;
    let item = exit(handler, &decode(&code.bytes)?)?;
    let destination = match item.outcome {
        PeFh3Outcome::Trap => None,
        PeFh3Outcome::ReturnsAddress { address, .. } => {
            Some(target(image, graph, fh, address, handler)?)
        }
    };
    rows.push(code);
    rows.extend(destination);
    Some(rows)
}

pub(in crate::analysis) fn attach(
    image: &Image,
    graph: &FunctionGraph,
    evidence: &mut ExceptionCleanupEvidence,
) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    if !evidence
        .pe_scope_table
        .as_ref()
        .is_some_and(|s| !s.fh3_unresolved_catches.is_empty())
    {
        return found;
    }
    let Some(fh) = evidence.pe_fh3() else {
        return found;
    };
    let Some(scope) = &mut evidence.pe_scope_table else {
        return found;
    };
    let before = scope.witnesses.len();
    for handler in relevant(&fh).into_iter().take(MAX_EXITS) {
        let Some(rows) = capture(image, graph, &fh, handler) else {
            continue;
        };
        if scope.witnesses.len() + rows.len() > MAX_CLEANUP_ROWS {
            break;
        }
        scope.witnesses.extend(rows);
    }
    // Never select an exceptional entry that replay cannot rederive.
    if let Some(saved) = evidence.pe_fh3() {
        found.extend(saved.continuations());
    } else if let Some(scope) = &mut evidence.pe_scope_table {
        scope.witnesses.truncate(before);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    const START: u64 = 0x18000_2000;
    const CODE: &[u8] = &[
        0x48, 0x8d, 0x05, 0x19, 0xf0, 0xff, 0xff, // lea rax,[rip-0xfe7]
        0x48, 0x83, 0xc4, 0x28, 0x5d, 0xc3,
    ];

    #[test]
    fn the_epilogue_must_keep_the_complete_address_to_the_last_instruction() {
        let item = exit(START, CODE).unwrap();
        assert_eq!(item.terminal_address, START + 12);
        assert_eq!(
            item.outcome,
            PeFh3Outcome::ReturnsAddress {
                definition: START,
                address: START - 0xfe0
            }
        );
        for extra in [
            &[0x31, 0xc0][..],   // xor eax,eax
            &[0xb4, 0x21],       // mov ah,33
            &[0x58],             // pop rax
            &[0x75, 2],          // jne past the add
            &[0xe8, 0, 0, 0, 0], // nested call destroys RAX
            &[0xc3],             // early exit
        ] {
            let bytes = [&CODE[..7], extra, &CODE[7..]].concat();
            assert!(exit(START, &bytes).is_none(), "{extra:x?}");
        }
        assert!(exit(START, &CODE[1..]).is_none()); // lea eax truncates the address
        assert!(exit(START, &CODE[..12]).is_none());
        assert!(exit(START, &[0x0f, 0x0b, 0xc3]).is_none());
    }

    #[test]
    fn only_a_final_unreachable_padding_byte_can_follow_the_return() {
        let mut bytes = CODE.to_vec();
        bytes.push(0xcc);
        assert_eq!(exit(START, &bytes), exit(START, CODE));
        for tail in [0, 0x90, 0xc3] {
            *bytes.last_mut().unwrap() = tail;
            assert!(exit(START, &bytes).is_none());
        }
        bytes.push(0xcc);
        assert!(exit(START, &bytes).is_none());
    }

    #[test]
    fn terminal_traps_disclose_no_normal_successor() {
        for trap in [&[0xcc][..], &[0x0f, 0x0b]] {
            let body = [&[0xe8, 0, 0, 0, 0][..], trap].concat();
            assert_eq!(exit(START, &body).unwrap().outcome, PeFh3Outcome::Trap);
            assert!(exit(START, &[&[0x74, 5][..], &body].concat()).is_none());
        }
    }
}
