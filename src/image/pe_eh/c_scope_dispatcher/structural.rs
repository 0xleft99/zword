//! A structural test for a local, statically linked C scope dispatcher.
//!
//! Starting from the four Win64 handler arguments, follow both branches of
//! the exception-flags test. Check the two count-controlled scans, half-open
//! ranges, filter result, the six RtlUnwindEx arguments and the termination
//! callback. Joins retain only facts true on every incoming edge. Advancing a
//! cursor invalidates values derived from that row. A missing fact at a
//! required use, an unknown instruction or an exhausted budget rejects the
//! routine. The scope data for each owner is checked separately in kinds.
//!
//! This identifies a convention, not the behavior of callees. In particular
//! the optional C++ notification and the callbacks are never executed.
use super::super::{ScopeEvidence, handler_scan};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, VecDeque};

mod frame;
use Fact::*;
use frame::{Fact, Frame, Test};

pub(in crate::image::pe_eh) const PROVENANCE: &str = "local Win64 C dispatcher identified by scope-table data flow, filter and termination paths, and named RtlUnwindEx arguments. Assumes conforming CRT helpers and callbacks. Scope data checked per owner";

const MAX_BYTES: u64 = 1536;
const MAX_VISITS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pass {
    Dispatch,
    Unwind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Entry,
    Guard(Pass),
    Begin(Pass),
    End(Pass),
    Jump,
    Handler,
    Filter,
    Negative,
    Reject,
    Accepted,
    Advance(Pass),
    UnwindFlags,
    OtherRows,
    TerminationTest,
    SameTarget,
    TargetFlags,
    Finally,
    Updated,
    Return(u32),
}

fn require(check: bool) -> Option<()> {
    check.then_some(())
}

// Each pair is (taken, fallthrough). The index, row fields and count must
// all come from the original dispatcher context on the corresponding path.
fn branch(stage: Stage, test: Test, branch: Mnemonic) -> Option<(Stage, Stage)> {
    use self::Test::{Compare, Mask};
    use Mnemonic::{Jae, Jb, Je, Jle, Jne, Js};
    use Pass::*;
    use Stage::*;
    let done = Return(1);
    let skip = Advance(Dispatch);
    let next = Advance(Unwind);
    let (yes, no) = match (stage, test, branch) {
        (Entry, Mask(Flags, Number(0x66)), Jne) => (Guard(Unwind), Guard(Dispatch)),
        (Guard(p), Compare(Cursor, Count), Jb) => (Begin(p), done),
        (Begin(p), Compare(PcRva, Row(4)), Jb) => (Advance(p), End(p)),
        (End(p), Compare(PcRva, Row(8)), Jae) => (
            Advance(p),
            match p {
                Dispatch => Jump,
                Unwind => UnwindFlags,
            },
        ),
        (Jump, Compare(Row(16), Number(0)), Je) => (skip, Handler),
        (Handler, Compare(Row(12), Number(1)), Je) => (Accepted, Filter),
        (Negative, Mask(FilterResult, FilterResult), Js) => (Return(0), Reject),
        (Reject, Mask(FilterResult, FilterResult), Jle) => (skip, Accepted),
        // Optional pre-unwind notification. All paths still have to
        // establish the same RtlUnwindEx arguments after any helper calls.
        (Accepted, Compare(ExceptionCode, Number(_)), Jne)
        | (Accepted, Compare(Global(_), Number(0)), Je)
        | (Accepted, Mask(HelperResult, HelperResult), Je) => (Accepted, Accepted),
        (UnwindFlags, Mask(Flags, Number(0x20)), Je) => (TerminationTest, OtherRows),
        (OtherRows, Mask(Count, Count), Je)
        | (OtherRows, Compare(TargetRva, PeerRow(4)), Jb)
        | (OtherRows, Compare(TargetRva, PeerRow(8)), Jae)
        | (OtherRows, Compare(PeerRow(16), Row(16)), Jne)
        | (OtherRows, Compare(PeerRow(12), Row(12)), Je)
        | (OtherRows, Compare(Peer, Count), Jb) => (OtherRows, OtherRows),
        (OtherRows, Compare(Peer, Count), Jne) => (done, TerminationTest),
        (TerminationTest, Compare(Row(16), Number(0)), Je) => (Finally, SameTarget),
        (SameTarget, Compare(TargetRva, Row(16)), Jne) => (next, TargetFlags),
        (TargetFlags, Mask(Flags, Number(0x20)), Jne) => (done, next),
        _ => return None,
    };
    Some((yes, no))
}

fn call(i: &Instruction, stage: Stage, frame: &mut Frame, slot: u64) -> Option<Stage> {
    use Register::{R8, R9, RCX, RDX};
    use Stage::*;
    let sp = frame.sp()?;
    require(sp <= -32 && sp.rem_euclid(16) == 8)?;
    let (a, b) = (frame.get(RCX), frame.get(RDX));
    let is_slot = i.op0_kind() == OpKind::Memory && i.memory_base() == Register::RIP;
    let is_direct = i.op0_kind() == OpKind::NearBranch64;
    let next = match stage {
        Entry if is_direct && a == Context => Entry,
        Filter if i.op0_kind() == OpKind::Register && frame.get(i.op0_register()) == HandlerVa => {
            let Stack(pos) = a else { return None };
            require(
                b == Establisher
                    && pos >= sp + 32
                    && frame.at(pos) == Exception
                    && frame.at(pos + 8) == Context,
            )?;
            Negative
        }
        Accepted if is_slot && i.ip_rel_memory_address() == slot => {
            require(
                sp <= -48
                    && a == Establisher
                    && b == JumpVa
                    && frame.get(R8) == Exception
                    && frame.get(R9) == ExceptionCode
                    && frame.at(sp + 32) == SavedContext
                    && frame.at(sp + 40) == History,
            )?;
            Advance(Pass::Dispatch)
        }
        Accepted if is_direct || (is_slot && a == Exception && b == Number(1)) => Accepted,
        Advance(Pass::Dispatch) if is_direct => stage,
        Updated
            if i.op0_kind() == OpKind::Register
                && frame.get(i.op0_register()) == HandlerVa
                && matches!(a, LowOne | Number(1))
                && b == Establisher =>
        {
            Advance(Pass::Unwind)
        }
        _ => return None,
    };
    frame.after_call(stage == Filter, sp);
    Some(next)
}

fn verify(rva: u64, bytes: &[u8], slot: u64) -> Option<()> {
    let instructions: BTreeMap<_, _> = Decoder::with_ip(64, bytes, rva, DecoderOptions::NONE)
        .into_iter()
        .map(|i| (i.ip(), i))
        .collect();
    require(instructions.len() <= 320)?;
    let mut states = BTreeMap::<(u64, Option<u32>), (Stage, Frame)>::new();
    let mut pending = VecDeque::from([(rva, Stage::Entry, Frame::entry())]);
    let mut visits = 0;
    let mut returns = [false; 2];
    let mut sites = [None; 3];
    while let Some((ip, mut stage, mut frame)) = pending.pop_front() {
        visits += 1;
        require(visits <= MAX_VISITS)?;
        // Only the shared epilogue may see two different stages.
        let key = (
            ip,
            if let Stage::Return(n) = stage {
                Some(n)
            } else {
                None
            },
        );
        if let Some((old_stage, old)) = states.get_mut(&key) {
            require(*old_stage == stage)?;
            if !old.join(&frame)? {
                continue;
            }
            frame = old.clone();
        } else {
            states.insert(key, (stage, frame.clone()));
        }
        let i = instructions.get(&ip)?;
        require(
            !i.has_segment_prefix()
                && !i.has_lock_prefix()
                && !i.has_rep_prefix()
                && !i.has_repne_prefix()
                && !i.is_invalid(),
        )?;
        match i.flow_control() {
            FlowControl::Next => frame.step(i, &mut stage)?,
            FlowControl::Call | FlowControl::IndirectCall => {
                let next = call(i, stage, &mut frame, slot)?;
                let which = match (stage, next) {
                    (Stage::Filter, _) => Some(0),
                    (Stage::Accepted, Stage::Advance(_)) => Some(1),
                    (Stage::Updated, _) => Some(2),
                    _ => None,
                };
                if let Some(n) = which {
                    require(sites[n].replace(ip).is_none_or(|seen| seen == ip))?;
                }
                stage = next;
            }
            FlowControl::UnconditionalBranch => {
                pending.push_back((i.near_branch_target(), stage, frame));
                continue;
            }
            FlowControl::ConditionalBranch => {
                let (taken, fallthrough) = branch(stage, frame.test?, i.mnemonic())?;
                pending.push_back((i.near_branch_target(), taken, frame.clone()));
                stage = fallthrough;
            }
            FlowControl::Return => {
                let Stage::Return(number) = stage else {
                    return None;
                };
                frame.returning(number)?;
                returns[number as usize] = true;
                continue;
            }
            _ => return None,
        }
        pending.push_back((i.next_ip(), stage, frame));
    }
    require(
        returns == [true, true]
            && sites.iter().all(Option::is_some)
            && instructions
                .keys()
                .all(|&ip| states.range((ip, None)..=(ip, Some(1))).next().is_some()),
    )
}

pub(in crate::image::pe_eh) fn prove<'a>(
    rva: u64,
    base: u64,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'a [u8])> + Copy,
    owner_size: impl Fn(u64) -> Option<u64>,
    named_unwind_slot: impl Fn(u64) -> Option<ScopeEvidence>,
    local_slot: impl Fn(u64) -> bool,
) -> Option<Vec<ScopeEvidence>> {
    let size = owner_size(rva)?;
    let end = rva.checked_add(size)?;
    let scan = handler_scan::scan(rva, Some(end), MAX_BYTES, read_code).ok()?;
    require(
        scan.returns
            && !scan.fast_fails
            && scan.computed_calls == 2
            && scan.pointer_writes == [(72, 4)]
            && scan.image_writes.is_empty()
            && scan.direct.iter().all(|&(to, tail)| {
                !tail && !(rva..end).contains(&to) && read_code(to, 1).is_some()
            }),
    )?;
    let mut unwind = None;
    for (slot, tail) in scan.slots {
        require(!tail)?;
        if let Some(evidence) = named_unwind_slot(slot) {
            require(
                unwind.is_none()
                    && evidence.address == base.checked_add(slot)?
                    && evidence.bytes.len() == 8,
            )?;
            unwind = Some((slot, evidence));
        } else {
            require(local_slot(slot))?;
        }
    }
    let (slot, evidence) = unwind?;
    let (offset, code) = read_code(rva, size)?;
    require(code.len() as u64 == size)?;
    verify(rva, code, slot)?;
    let mut witnesses = Vec::new();
    for (index, bytes) in code.chunks(256).enumerate() {
        let delta = (index as u64) * 256;
        witnesses.push(ScopeEvidence {
            address: base.checked_add(rva)?.checked_add(delta)?,
            file_offset: offset.checked_add(delta)?,
            bytes: bytes.to_vec(),
        });
    }
    witnesses.push(evidence);
    Some(witnesses)
}
