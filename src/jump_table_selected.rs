//! A sparse selector is a finite union of small full-register values.
//! Trace only the operands required for a single indexed load. The
//! reaching definitions must cover every predecessor, including edges
//! discovered after visiting the proposed cases. No flag is assumed.

use super::{Setup, decode_any, writes_any};
use crate::{
    analysis::{Block, FunctionGraph, InstructionRecord, MAX_SELECTION_ATTEMPTS},
    jump_table::{SelectorProof, decode, general::register_is_high_byte},
};
use iced_x86::{
    Code, ConditionCode, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind,
    Register,
};
use std::collections::{HashMap, HashSet};

const MAX_DEPTH: usize = 12;
const WINDOW: usize = 64;

pub(super) struct Selection {
    pub(super) values: Vec<u32>,
    pub(super) definitions: Vec<u64>,
}

impl Selection {
    pub(super) fn extent(&self) -> Option<usize> {
        Some(*self.values.last()? as usize + 1)
    }

    pub(super) fn contains(&self, index: usize) -> bool {
        self.values.binary_search(&(index as u32)).is_ok()
    }

    pub(super) fn proof(self) -> SelectorProof {
        SelectorProof::ConditionalSelection {
            values: self.values,
            definition_addresses: self.definitions,
        }
    }
}

struct Inputs<'g> {
    incoming: HashMap<u64, Vec<&'g Block>>,
    calls: HashSet<u64>,
}

impl<'g> Inputs<'g> {
    fn new(graph: &'g FunctionGraph) -> Self {
        let mut incoming = HashMap::<_, Vec<_>>::new();
        for block in &graph.blocks {
            for &start in &block.successors {
                if start != graph.entry {
                    incoming.entry(start).or_default().push(block);
                }
            }
        }
        Self {
            incoming,
            calls: graph.call_targets.iter().copied().collect(),
        }
    }
}

pub(in crate::jump_table) struct Prover<'g> {
    graph: &'g FunctionGraph,
    inputs: Option<Inputs<'g>>,
    attempts: usize,
}

impl<'g> Prover<'g> {
    pub(in crate::jump_table) fn new(graph: &'g FunctionGraph) -> Self {
        Self {
            graph,
            inputs: None,
            attempts: MAX_SELECTION_ATTEMPTS,
        }
    }

    pub(in crate::jump_table) fn check(
        &mut self,
        block: &Block,
        jump: &InstructionRecord,
        evidence: &crate::jump_table::JumpTableEvidence,
    ) -> bool {
        let mut info = InstructionInfoFactory::new();
        let Some(setup) = super::decode_setup(block, &mut info, true) else {
            return false;
        };
        jump.address == setup.jump.ip()
            && evidence.encoding == "x86_64_rip_relative_i32"
            && evidence.selector == format!("{:?}", setup.selector).to_ascii_lowercase()
            && setup.table == Some(evidence.table_address)
            && evidence.target_base.is_none()
            && self.prove(block, &setup, &mut info).map(Selection::proof) == evidence.selector_proof
    }

    pub(super) fn prove(
        &mut self,
        block: &Block,
        setup: &Setup,
        info: &mut InstructionInfoFactory,
    ) -> Option<Selection> {
        // Admit the local LEA, MOVSXD, ADD, JMP form. The older masked
        // reader can also take its base from the function's register
        // facts, sometimes under a calling convention assumption.
        let [prefix @ .., lea, load, add, jump] = block.instructions.as_slice() else {
            return None;
        };
        let table = setup.table?;
        let address = decode(lea)?;
        if setup.load_at != prefix.len() + 1
            || address.code() != Code::Lea_r64_m
            || address.op0_register() != setup.base
            || address.memory_base() != Register::RIP
            || address.memory_displacement64() != table
            || setup.selector == Register::RSP
        {
            return None;
        }
        self.attempts = self.attempts.checked_sub(1)?;
        let inputs = self.inputs.get_or_insert_with(|| Inputs::new(self.graph));
        for (record, next) in [(lea, load), (load, add), (add, jump)] {
            straight(record, next.address)?;
            if inputs.calls.contains(&next.address) {
                return None;
            }
        }
        if inputs.calls.contains(&lea.address) {
            return None;
        }
        let mut trace = Trace {
            info,
            left: WINDOW,
            definitions: Vec::new(),
        };
        let bits = trace.resolve(
            inputs,
            block.start,
            prefix,
            lea.address,
            setup.selector,
            MAX_DEPTH,
        )?;
        if bits.count_ones() < 2 {
            return None;
        }
        let mut definitions = trace.definitions;
        definitions.sort_unstable();
        definitions.dedup();
        // The last definition also anchors the protected range. Require
        // a local definition, even if it is only a zero-extending copy.
        if *definitions.last()? < block.start || *definitions.last()? >= lea.address {
            return None;
        }
        let values = (0..64).filter(|i| bits & (1u64 << i) != 0).collect();
        Some(Selection {
            values,
            definitions,
        })
    }
}

fn straight(record: &InstructionRecord, next: u64) -> Option<Instruction> {
    let instruction = decode_any(record)?;
    (instruction.flow_control() == FlowControl::Next
        && instruction.next_ip() == next
        && record.successors.as_slice() == [next])
    .then_some(instruction)
}

/// A bit at i means that i is possible. Never round up to a dense set,
/// truncate a large choice or mistake an empty set for a proof.
struct Trace<'a> {
    info: &'a mut InstructionInfoFactory,
    left: usize,
    definitions: Vec<u64>,
}

impl Trace<'_> {
    fn resolve(
        &mut self,
        inputs: &Inputs<'_>,
        start: u64,
        before: &[InstructionRecord],
        mut next: u64,
        target: Register,
        depth: usize,
    ) -> Option<u64> {
        let depth = depth.checked_sub(1)?;
        if !target.is_gpr64() || target == Register::RSP {
            return None;
        }
        for (i, record) in before.iter().enumerate().rev() {
            self.left = self.left.checked_sub(1)?;
            let op = straight(record, next)?;
            next = op.ip();
            if inputs.calls.contains(&next) {
                return None;
            }
            if !writes_any(self.info, &op, &[target]) {
                continue;
            }
            // Reject implicit clobbers, exchanges and partial writes,
            // except for the checked low-byte SETcc below.
            let dest = op.op0_register();
            if op.op0_kind() != OpKind::Register || dest.full_register() != target {
                return None;
            }
            let mut prior = |r| self.resolve(inputs, start, &before[..i], next, r, depth);
            let condition = op.condition_code() != ConditionCode::None;
            let values = if dest.is_gpr8()
                && !register_is_high_byte(dest)
                && condition
                && op.op_count() == 1
            {
                // SETcc changes only the low byte. All full-register
                // values that survive this proof are less than 64.
                prior(target)?;
                3
            } else if dest.is_gpr32() || dest.is_gpr64() {
                let source = op.op1_register();
                match op.mnemonic() {
                    Mnemonic::Xor | Mnemonic::Sub
                        if op.op1_kind() == OpKind::Register && source == dest =>
                    {
                        1
                    }
                    Mnemonic::Mov => match op.op1_kind() {
                        OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                            1u64.checked_shl(u32::try_from(op.immediate(1)).ok()?)?
                        }
                        OpKind::Register => prior(source.full_register())?,
                        _ => return None,
                    },
                    Mnemonic::Lea => {
                        let base = op.memory_base();
                        if !base.is_gpr64() || op.memory_index() != base {
                            return None;
                        }
                        let scale = 1 + op.memory_index_scale();
                        let offset = u32::try_from(op.memory_displacement64()).ok()?;
                        let mut input = prior(base)?;
                        let mut result = 0;
                        while input != 0 {
                            let value = input.trailing_zeros() * scale;
                            result |= 1u64.checked_shl(value.checked_add(offset)?)?;
                            input &= input - 1;
                        }
                        result
                    }
                    // CMOVcc. Both old and new destinations must be
                    // bounded independently, whatever flags reach it.
                    _ if condition && op.op_count() == 2 && op.op1_kind() == OpKind::Register => {
                        prior(target)? | prior(source.full_register())?
                    }
                    _ => return None,
                }
            } else {
                return None;
            };
            self.definitions.push(next);
            return Some(values);
        }
        if next != start || inputs.calls.contains(&start) {
            return None;
        }
        let mut values = 0;
        for block in inputs.incoming.get(&start)? {
            self.left = self.left.checked_sub(1)?;
            let (last, body) = block.instructions.split_last()?;
            let op = decode_any(last)?;
            if !last.successors.contains(&start) {
                return None;
            }
            let (prefix, end) = if op.flow_control() == FlowControl::Next {
                (block.instructions.as_slice(), start)
            } else if (op.is_jcc_short_or_near() || op.is_jmp_short_or_near())
                && (op.near_branch_target() == start
                    || (op.is_jcc_short_or_near() && op.next_ip() == start))
                && !inputs.calls.contains(&last.address)
            {
                (body, last.address)
            } else {
                return None;
            };
            values |= self.resolve(inputs, block.start, prefix, end, target, depth)?;
        }
        (values != 0).then_some(values)
    }
}
