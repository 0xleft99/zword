//! A vector loop may run zero times. The unmodified entry V0 can then
//! reach the return without a single instruction reading it. An actual
//! vector result could have identical code. Describe both exit values and
//! expose the convention assumption separately from instruction coverage.
use super::super::{
    hir::LoopV0,
    library_types::{OwnResult, own_symbol_result},
    return_uses::float_results::Shown,
    xmm_results::{ENTRY, Hidden},
};
use super::{
    Callee, CalleeSource, Effect, FloatConvention, Function, FunctionIr, IrValue, IssueKind,
    Location, Returns, Terminator, last_address, registers, step,
};
use crate::ir::Aarch64IntrinsicOp;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const INPUT: u8 = 1;
const OTHER: u8 = 2;
const LOW: u8 = 4;
const FULL: u8 = 8;
const STORED: u8 = 16;
const LOADED: u8 = 32;
const OPERAND: u8 = 64;

// A D store covers every result bit only if the packed operation cleared
// the upper half. A scalar result, even a 64-bit one, is not evidence.
fn produced(effect: &Effect, root: &str) -> Option<u8> {
    let (slice, bits) = match effect {
        Effect::Write {
            destination: Location::Register { slice },
            value:
                IrValue::Aarch64Intrinsic {
                    op: Aarch64IntrinsicOp::IntegerLanes { operation },
                    ..
                },
            ..
        } => (slice, u16::from(operation.packed_width()?)),
        Effect::Aarch64VectorFloat {
            op,
            bits,
            lane_bits,
            operands,
            destination,
        } if op.valid_operands(*bits, *lane_bits, operands, destination) && bits > lane_bits => {
            (destination, *bits)
        }
        _ => return None,
    };
    if slice.root != root || slice.bits != 128 || slice.low_bit != 0 {
        return None;
    }
    match bits {
        64 => Some(LOW),
        128 => Some(FULL),
        _ => None,
    }
}

fn store(effect: &Effect, root: &str) -> Option<u8> {
    let (address, bits, values) = match effect {
        Effect::Write {
            destination: Location::Memory { address, bits },
            value,
            ..
        } => (address, *bits, [Some(value), None]),
        Effect::StorePair {
            address,
            element_bits,
            first,
            second,
        } => (address, *element_bits, [Some(first), Some(second.as_ref())]),
        _ => return None,
    };
    if !ordinary_base(address)
        || !values
            .into_iter()
            .flatten()
            .any(|value| reads(value, root, bits))
    {
        return None;
    }
    match bits {
        128 => Some(LOW | FULL),
        64 => Some(LOW),
        _ => None,
    }
}

fn ordinary_base(address: &crate::ir::EffectiveAddress) -> bool {
    address
        .base
        .as_ref()
        .is_some_and(|base| base.root.starts_with('x') && base.root != "x29")
}

fn reads(value: &IrValue, root: &str, bits: u16) -> bool {
    let IrValue::Read { location } = value else {
        return false;
    };
    matches!(location.as_ref(),Location::Register{slice} if slice.root==root && slice.low_bit==0 && u16::from(slice.bits)==bits)
}

fn loaded(effect: &Effect) -> bool {
    let Effect::Write {
        destination: Location::Register { slice },
        value: IrValue::Read { location },
        ..
    } = effect
    else {
        return false;
    };
    slice.root == "v0"
        && slice.bits == 128
        && slice.low_bit == 0
        && matches!(location.as_ref(),Location::Memory{bits:128,address} if ordinary_base(address))
}

// The last access can also be a load consumed by a packed operation
// on another destination. Require the very next instruction to write
// that entire result to the loop output, with no intervening branch.
fn feeds_store(current: &super::InstructionIr, next: Option<&super::InstructionIr>) -> bool {
    let Some(next) = next else { return false };
    current.effects.iter().any(|effect| {
        let slice = match effect {
            Effect::Write {
                destination: Location::Register { slice },
                value: IrValue::Aarch64Intrinsic { operands, .. },
                ..
            } if operands.iter().any(|v| reads(v, "v0", 128)) => slice,
            Effect::Aarch64VectorFloat {
                operands,
                destination,
                ..
            } if operands
                .iter()
                .any(|v| v.root == "v0" && v.low_bit == 0 && v.bits == 128) =>
            {
                destination
            }
            _ => return false,
        };
        let root = slice.root.as_str();
        root != "v0"
            && root.starts_with('v')
            && produced(effect, root).is_some_and(|width| {
                next.effects
                    .iter()
                    .filter_map(|e| store(e, root))
                    .any(|covered| covered & width != 0)
            })
    })
}

// Basic blocks can end at an instruction boundary imposed by the graph
// builder. A loop unrolled by the compiler will often span such a boundary.
// Two iterative DFS passes identify exactly the blocks on a cycle, even for
// irreducible graphs. No recursion proportional to the input.
fn cycles(ir: &FunctionIr, index: &BTreeMap<u64, usize>) -> Option<Vec<bool>> {
    let n = ir.blocks.len();
    let mut predecessors = vec![Vec::new(); n];
    let mut seen = vec![false; n];
    let mut order = Vec::with_capacity(n);
    for start in 0..n {
        if std::mem::replace(&mut seen[start], true) {
            continue;
        }
        let mut work = vec![(start, 0)];
        while let Some((i, pos)) = work.pop() {
            let Some(to) = ir.blocks[i].successors.get(pos) else {
                order.push(i);
                continue;
            };
            let next = *index.get(to)?;
            predecessors[next].push(i);
            work.push((i, pos + 1));
            if !std::mem::replace(&mut seen[next], true) {
                work.push((next, 0))
            }
        }
    }
    let mut cyclic = vec![false; n];
    let mut component = Vec::new();
    for start in order.into_iter().rev() {
        if !std::mem::replace(&mut seen[start], false) {
            continue;
        }
        component.clear();
        component.push(start);
        let mut pos = 0;
        while let Some(&i) = component.get(pos) {
            pos += 1;
            for &prev in &predecessors[i] {
                if std::mem::replace(&mut seen[prev], false) {
                    component.push(prev)
                }
            }
        }
        if component.len() > 1 || predecessors[start].contains(&start) {
            for &i in &component {
                cyclic[i] = true
            }
        }
    }
    Some(cyclic)
}

// Each state is the union over all incoming paths. On a new predecessor
// reprocess the block even if its first visit found a clean loop exit.
// Each of the seven bits can enter a block at most once.
fn exit_values(ir: &FunctionIr, exits: &BTreeSet<u64>) -> Option<LoopV0> {
    let index: BTreeMap<_, _> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let cyclic = cycles(ir, &index)?;
    let convention = FloatConvention::Aapcs64;
    let registers = registers(convention)?;
    let mut entering = vec![0u8; ir.blocks.len()];
    let entry = *index.get(&ir.entry)?;
    let mut queue = VecDeque::from([entry]);
    entering[entry] = INPUT;
    let mut seen = BTreeSet::new();
    let mut returned = 0u8;
    while let Some(i) = queue.pop_front() {
        let block = &ir.blocks[i];
        let mut state = entering[i];
        for (pos, instruction) in block.instructions.iter().enumerate() {
            let s = step(instruction, ir.schema_version, convention, registers);
            if s.call
                || s.open
                || (s.reads_first && state & INPUT != 0)
                || instruction
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::BoundedOpaque { .. }))
            {
                return None;
            }
            if s.writes_first {
                state = instruction
                    .effects
                    .iter()
                    .find_map(|e| produced(e, "v0"))
                    .unwrap_or_else(|| {
                        if instruction.effects.iter().any(loaded) {
                            LOADED
                        } else {
                            OTHER
                        }
                    });
            } else if s.reads_first {
                let covered = instruction
                    .effects
                    .iter()
                    .find_map(|e| store(e, "v0"))
                    .unwrap_or(0);
                state = if !cyclic[i] {
                    OTHER
                } else if state & !covered == 0 {
                    STORED
                } else if state == LOADED
                    && feeds_store(instruction, block.instructions.get(pos + 1))
                {
                    OPERAND
                } else {
                    OTHER
                };
            }
        }
        if block.successors.is_empty() {
            let last = block.instructions.last()?;
            if !exits.contains(&last.address)
                || state & !(INPUT | STORED | OPERAND) != 0
                || !last.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Return { .. } | Effect::RegisterReturn { .. }
                    )
                })
            {
                return None;
            }
            seen.insert(last.address);
            returned |= state;
        }
        for to in &block.successors {
            let next = *index.get(to)?;
            if entering[next] & state != state {
                entering[next] |= state;
                queue.push_back(next);
            }
        }
    }
    if &seen != exits || returned & INPUT == 0 {
        return None;
    }
    match returned & !INPUT {
        STORED => Some(LoopV0::Stored),
        OPERAND => Some(LoopV0::Operand),
        both if both == STORED | OPERAND => Some(LoopV0::Both),
        _ => None,
    }
}

pub(in crate::decompile) fn account_for(
    function: &mut Function,
    ir: &FunctionIr,
    found: &Returns,
    kept: &[Hidden],
    callees: &dyn CalleeSource,
) {
    if !function.has_issue(IssueKind::FloatReturnNotRendered)
        || ir.status != crate::analysis::AnalysisStatus::Complete
        || ir.opaque_count != 0
        || ir.partial_count != 0
        || function.omitted_issues != 0
        || function.packed_v0_return
        || function.float_tail.is_some()
        || !function.float_tails.is_empty()
        || function.result_of_pointer.is_some()
        || function.float_result_left.is_some()
        || function.float_result_jump.is_some()
        || function.float_result_calls.is_some()
        || function.result_read.is_some()
        || function.result_declared
        || found.holds_none()
        || !found.alone.is_empty()
        || !found.open.is_empty()
        || !found.used.is_empty()
        || !found.second.is_empty()
        || found.integer_beside
        || function.issues.iter().any(|issue| {
            issue.kind != IssueKind::FloatReturnNotRendered || issue.address != Some(ir.entry)
        })
    {
        return;
    }
    let mut exits = BTreeSet::new();
    for block in &function.blocks {
        match &block.term {
            Terminator::TailCall { .. } => return,
            Terminator::Return { values, .. } => {
                if super::super::emit::returned_at(function, values).is_some() {
                    return;
                }
                let Some(at) = last_address(function, block) else {
                    return;
                };
                exits.insert(at);
            }
            _ => {}
        }
    }
    if kept.is_empty()
        || kept.iter().any(|h| {
            h.kind != IssueKind::FloatReturnNotRendered
                || h.register != 0
                || h.definition != ir.entry
                || h.origins != ENTRY
                || h.read
                || !exits.contains(&h.site)
        })
    {
        return;
    }
    let Some(role) = exit_values(ir, &exits) else {
        return;
    };
    if callees.prototype(&Callee::Address(ir.entry)).is_some()
        || matches!(
            own_symbol_result(callees, "elf", true, ir.entry),
            Some(OwnResult::Integer | OwnResult::Other)
        )
        || callees.result_read(ir.entry).is_some()
        || callees.float_result(ir.entry, Shown::Integer).is_some()
    {
        return;
    }
    function.aapcs64_loop_v0 = Some(role);
    function
        .issues
        .retain(|issue| issue.kind != IssueKind::FloatReturnNotRendered);
}
