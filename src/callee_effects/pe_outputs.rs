//! Post-call values on PE x64. The platform ABI does not promise a second
//! integer result. For direct calls the caller may nevertheless observe a
//! volatile register a non-leaf explicitly defines. Only a read before its
//! next overwrite can name the value (decompile::call_results).
//!
//! Run after the ordinary bounded traversal, lifting and SSA checks. Look
//! through every return, merge and conditional move. A surviving input,
//! a partial write, a possible stack restore, an unresolved exit, a cycle,
//! an unknown from a nested call or an exhausted budget blocks the proof.
//! The contents of a loaded scalar are symbolic, as with a leaf summary.
use super::stack_based;
use crate::decompile::hir::{
    ArgLoc, Function, IntrinsicDef, Op, RetLoc, Target, Terminator, ValueId, VarId,
};
use crate::ir::{BinaryOp, CallConvention, Effect};
use crate::ssa::Variable;

// Two equal reads of the same subregister are distinct Extract nodes
// before simplification. An integer XOR of those bits clears all of them,
// even if a previous call supplied no information about the register.
fn same_bits(f: &Function, a: ValueId, b: ValueId) -> bool {
    a == b
        || (f.value(a).bits == f.value(b).bits
            && matches!((&f.value(a).op,&f.value(b).op),
        (Op::Extract{lo:l,v:x},Op::Extract{lo:r,v:y}) if l==r && x==y))
}

/// A load from the current frame normally blocks an output proof. There
/// is one exception here: a local initialized to zero, then supplied in
/// RCX to one call whose outgoing memory is precisely the state of this
/// load. That word cannot be a save and restore of the caller's register.
/// No assertion is made about whether the call actually filled it.
fn initialized_local(f: &Function, id: ValueId, mem: ValueId, addr: ValueId) -> Option<()> {
    use crate::decompile::stack_arguments::deep_stack_offset;
    let Op::CallResult {
        loc: RetLoc::Memory(_),
        call,
    } = f.value(mem).op
    else {
        return None;
    };
    let Op::Call(site) = &f.value(call).op else {
        return None;
    };
    if site.convention != Some(CallConvention::MicrosoftX64) {
        return None;
    }
    let Op::Store { addr: base, v, .. } = f.value(site.mem).op else {
        return None;
    };
    let zero = match f.value(v).op {
        Op::Const(c) => c.get() == 0,
        Op::Bin(BinaryOp::Xor, a, b) => same_bits(f, a, b),
        _ => false,
    };
    let width = f.value(v).bits;
    let bits = f.value(id).bits;
    if !zero || !matches!(width, 32 | 64 | 128) || !matches!(bits, 32 | 64) {
        return None;
    }
    let arg = |root: &str| {
        site.args.iter().find_map(|arg| {
            let ArgLoc::Register(var) = arg.loc;
            (arg.written && f.var_is(var, root)).then_some((var, arg.value))
        })
    };
    let (sp, stack) = arg("rsp")?;
    let offset = |value| deep_stack_offset(f, value, sp);
    let frame = offset(stack)?;
    let low = offset(base)?;
    let high = low.checked_add(i64::from(width / 8))?;
    let pos = offset(addr)?;
    let end = pos.checked_add(i64::from(bits / 8))?;
    // The initialized bytes must be inside the allocated frame, above
    // the 32-byte shadow space and wholly below the saved return address.
    (frame >= -65536
        && frame.checked_add(32)? <= low
        && high <= 0
        && offset(arg("rcx")?.1)? == low
        && low <= pos
        && end <= high)
        .then_some(())
}

fn arithmetic_inputs(f: &Function, of: ValueId, index: u8) -> Option<&[ValueId]> {
    let Op::Intrinsic { name, args } = &f.value(of).op else {
        return None;
    };
    let IntrinsicDef::Effect {
        effect,
        reads,
        writes,
        side_effect: false,
    } = f.intrinsics.get(*name as usize)?
    else {
        return None;
    };
    let var = *writes.get(usize::from(index))?;
    // These instructions also write flags, which need separate rules
    // for undefined values. Follow only their two integer results.
    if !(f.var_is(var, "rax") || f.var_is(var, "rdx"))
        || args.len() != reads.len()
        || !matches!(
            &**effect,
            Effect::X86Divide { bits: 32 | 64, .. } | Effect::X86WideMultiply { bits: 32 | 64, .. }
        )
        || !reads
            .iter()
            .all(|&r| matches!(f.vars[usize::from(r)].variable, Variable::Register { .. }))
    {
        return None;
    }
    Some(args)
}

pub(super) fn outputs(
    function: &Function,
    candidates: &[&str],
    kept: &[&str],
    nested: &[(u64, Vec<String>)],
) -> Vec<String> {
    let mut returns = Vec::new();
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. } => returns.push(values),
            Terminator::Jump(_)
            | Terminator::Branch { .. }
            | Terminator::Switch { .. }
            | Terminator::NoReturn => {}
            _ => return Vec::new(),
        }
    }
    if returns.is_empty() {
        return Vec::new();
    }
    let mut forwarded = Vec::new();
    if !nested.is_empty() {
        for value in &function.values {
            if let Op::Call(site) = &value.op
                && site.convention == Some(CallConvention::MicrosoftX64)
                && let Target::Direct { address } = site.target
                && let [ix] = function.origins.members(value.origin)
                && let Some((_, roots)) = nested.iter().find(|(t, _)| *t == address)
            {
                forwarded.push((*ix, roots.as_slice()));
            }
        }
    }
    let mut budget = 8192usize;
    let mut written = Vec::new();
    for (index, info) in function.vars.iter().enumerate() {
        let Variable::Register { root } = &info.variable else {
            continue;
        };
        if info.bits != 64 || !candidates.contains(&root.as_str()) || kept.contains(&root.as_str())
        {
            continue;
        }
        let Ok(var) = VarId::try_from(index) else {
            break;
        };
        let mut proof = Proof {
            function,
            var,
            forwarded: &forwarded,
            known: vec![0; function.values.len()],
            budget: &mut budget,
        };
        if returns.iter().all(|values| {
            let mut seen = false;
            for &(loc, id) in values.iter() {
                if loc.var() == var {
                    if seen || function.value(id).bits != 64 || !proof.defined(id, true, 0) {
                        return false;
                    }
                    seen = true;
                }
            }
            seen
        }) {
            written.push(root.clone());
        }
        if budget == 0 {
            break;
        }
    }
    written
}

struct Proof<'a> {
    function: &'a Function,
    var: VarId,
    forwarded: &'a [(crate::decompile::origin::InsnIx, &'a [String])],
    known: Vec<u8>,
    budget: &'a mut usize,
}
impl Proof<'_> {
    // "result" follows an entire incoming result, not the operands of a
    // new computation. A phi with the old register on one arm cannot be
    // promoted just because a different arm supplied a new value.
    fn defined(&mut self, id: ValueId, result: bool, depth: u8) -> bool {
        if depth == 64 || *self.budget == 0 {
            return false;
        }
        *self.budget -= 1;
        // An operand and an entire result have different acceptance
        // rules. Record both separately, marking a cycle as unproved.
        let shift = if result { 2 } else { 0 };
        match (self.known[id as usize] >> shift) & 3 {
            1 => return false,
            3 => return true,
            _ => {}
        }
        self.known[id as usize] |= 1 << shift;
        let proved = self.step(id, result, depth);
        if proved {
            self.known[id as usize] |= 2 << shift;
        }
        proved
    }
    fn step(&mut self, id: ValueId, result: bool, depth: u8) -> bool {
        let f = self.function;
        let next = depth + 1;
        match &f.value(id).op {
            Op::Const(_) => true,
            Op::LiveIn(r) => {
                (!result || *r != self.var)
                    && matches!(&f.vars[usize::from(*r)].variable,Variable::Register{root} if root!="rsp")
            }
            Op::Phi { inputs, .. } => {
                !inputs.is_empty() && inputs.iter().all(|&(_, v)| self.defined(v, result, next))
            }
            Op::Select { c, t, f } => {
                self.defined(*c, false, next)
                    && self.defined(*t, result, next)
                    && self.defined(*f, result, next)
            }
            Op::Load { addr, mem } => {
                if stack_based(f, *addr) {
                    initialized_local(f, id, *mem, *addr).is_some()
                } else {
                    self.defined(*addr, false, next)
                }
            }
            Op::Unknown { var, cause } => {
                // A merged Unknown can have several causes. A definition
                // from only the earliest call says nothing about the others.
                let info = &f.vars[usize::from(*var)];
                let value = f.value(id);
                value.bits == 64
                    && info.bits == value.bits
                    && info.class == value.class
                    && f.origins.members(value.origin) == [*cause]
                    && matches!(&info.variable,Variable::Register{root}
                        if self.forwarded.iter().any(|(i,regs)|i==cause && regs.contains(root)))
            }
            Op::Result { of, index } => arithmetic_inputs(f, *of, *index)
                .is_some_and(|inputs| inputs.iter().all(|&v| self.defined(v, false, next))),
            Op::Insert { into, v, .. } => {
                !result && self.defined(*into, false, next) && self.defined(*v, false, next)
            }
            Op::Bin(BinaryOp::Xor, a, b) if same_bits(f, *a, *b) => true,
            // A call may supply RAX for an address or an expression,
            // but its unspecified volatile registers are never evidence.
            Op::CallResult {
                loc: RetLoc::Integer(r),
                ..
            } => !result && f.var_is(*r, "rax"),
            Op::Bin(_, a, b) | Op::Cmp { a, b, .. } => {
                self.defined(*a, false, next) && self.defined(*b, false, next)
            }
            Op::Ext { v, .. } | Op::Extract { v, .. } | Op::Not(v) | Op::Neg(v) => {
                self.defined(*v, false, next)
            }
            Op::Cond { flags, .. } | Op::FlagBit { flags, .. } => {
                !result && self.defined(*flags, false, next)
            }
            Op::Flags {
                a, b, prev: None, ..
            } => !result && self.defined(*a, false, next) && self.defined(*b, false, next),
            _ => false,
        }
    }
}

/// An unresolved call describes an unknown callee, but on *normal return*
/// its only local successor is still the following instruction. Recheck
/// the entire ordinary control flow. The old graph, including its Partial
/// status and all its diagnostics, remains intact. Never apply this test
/// to preservation, to a tail transfer or to stack output inference.
pub(super) fn closed_after_calls(graph: &crate::analysis::FunctionGraph) -> bool {
    closed(graph, false)
}

/// A direct call followed by a trap warrants another look under the
/// existing PE no-return analysis. Neither INT3 nor UD2 alone suffices.
pub(super) fn needs_no_return_proof(graph: &crate::analysis::FunctionGraph) -> bool {
    graph.status==crate::analysis::AnalysisStatus::Partial
        && graph.instruction_count < graph.limits.max_instructions
        && graph.blocks.len() < graph.limits.max_blocks
        && graph.blocks.iter().any(|b| b.instructions.last().is_some_and(|i|i.flow=="return"))
        && graph.blocks.iter().any(|b| matches!(b.instructions.as_slice(), [..,call,trap]
            if call.flow=="call" && trap.flow=="trap" && matches!(trap.bytes.as_slice(),[0xcc]|[0x0f,0x0b])))
}

/// An internally rebuilt graph can additionally carry proved no-return
/// calls. Accept only cleanup-only FH3 metadata, with no catch region,
/// detached block or exception entry into ordinary code.
pub(super) fn refined_normal_exits(graph: &crate::analysis::FunctionGraph) -> bool {
    closed(graph, true)
}

fn closed(graph: &crate::analysis::FunctionGraph, refined: bool) -> bool {
    use crate::analysis::{AnalysisStatus, HANDLER_PROVENANCE_PREFIX, NORETURN_WARNING_PREFIX};
    if graph.format != "pe"
        || graph.architecture != "x86_64"
        || !(graph.status == AnalysisStatus::Partial
            || refined && graph.status == AnalysisStatus::Complete)
        || graph.warnings.is_empty()
        || graph.exception_cleanup.as_ref().is_some_and(|cleanup| {
            !refined
                || !cleanup.blocks.is_empty()
                || cleanup.evidence.ordinary_block_count != graph.blocks.len()
                || !cleanup.evidence.call_sites.is_empty()
                || cleanup.evidence.status != AnalysisStatus::Complete
                || cleanup.evidence.pe_fh3().is_none_or(|fh| {
                    !fh.try_blocks.is_empty()
                        || !fh.catch_exits.is_empty()
                        || fh.owner.start != graph.entry
                })
        })
        || graph.instruction_count >= graph.limits.max_instructions
        || graph.blocks.len() >= graph.limits.max_blocks
    {
        return false;
    }
    let contains = |a| graph.blocks.binary_search_by_key(&a, |b| b.start).is_ok();
    if !contains(graph.entry) {
        return false;
    }
    let mut calls = std::collections::BTreeSet::new();
    let mut ends = std::collections::BTreeSet::new();
    let mut returns = 0;
    let mut count = 0;
    let mut end = None;
    for block in &graph.blocks {
        if block.instructions.is_empty() || end.is_some_and(|e| block.start < e) {
            return false;
        }
        let mut cursor = block.start;
        for (i, insn) in block.instructions.iter().enumerate() {
            if cursor != insn.address || !(1..=15).contains(&insn.size) || insn.jump_table.is_some()
            {
                return false;
            }
            let Some(next) = cursor.checked_add(u64::from(insn.size)) else {
                return false;
            };
            count += 1;
            cursor = next;
            let succ = insn.successors.as_slice();
            let last = i + 1 == block.instructions.len();
            let valid = match insn.flow.as_str() {
                "call" if refined && last && succ.is_empty() => ends.insert(insn.address),
                "next" | "call" => succ == [next],
                "indirect_call" => {
                    calls.insert(insn.address);
                    succ == [next]
                }
                "branch" => last && succ.len() == 1,
                "conditional_branch" => {
                    last && succ.len() == 2 && succ.contains(&next) && succ[0] != succ[1]
                }
                "return" => {
                    returns += 1;
                    last && succ.is_empty()
                }
                _ => false,
            };
            if !valid
                || (last
                    && (succ.len() != block.successors.len()
                        || !succ
                            .iter()
                            .all(|&s| contains(s) && block.successors.contains(&s))))
            {
                return false;
            }
        }
        end = Some(cursor);
    }
    if count != graph.instruction_count || returns == 0 || (refined && ends.is_empty()) {
        return false;
    }
    for warning in &graph.warnings {
        if refined
            && graph.exception_cleanup.is_some()
            && warning.starts_with(HANDLER_PROVENANCE_PREFIX)
        {
            continue;
        }
        if refined
            && let Some(hex) = warning
                .strip_prefix(NORETURN_WARNING_PREFIX)
                .and_then(|s| s.strip_prefix("call at 0x"))
                .and_then(|s| s.split_once(" to 0x"))
                .map(|(s, _)| s)
        {
            if !u64::from_str_radix(hex, 16).is_ok_and(|address| ends.remove(&address)) {
                return false;
            }
            continue;
        }
        let Some(hex) = warning.strip_prefix("unresolved indirect call at 0x") else {
            return false;
        };
        let Ok(address) = u64::from_str_radix(hex, 16) else {
            return false;
        };
        if !calls.remove(&address) {
            return false;
        }
    }
    calls.is_empty() && ends.is_empty()
}
