//! Bounded backwards slices over scalar and memory SSA. These describe
//! possible values on the lifted paths under ordinary sequential memory.
//! Never rewrite the access, infer a prototype, or create a graph edge.
mod alias;
mod dispatch;
pub use dispatch::PointerDispatch;
#[cfg(test)]
mod tests;

use super::{Provenance, SourceLine};
use crate::decompile::{
    calls::CallTable,
    condense_alias::Aliasing,
    hir::{BlockId, Function, Op, Pred, Target, Terminator, ValueId},
};
use crate::ir::BinaryOp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ROOTS: usize = 64;
const MAX_STEPS: usize = 48;
const MAX_PATHS: usize = 8;
const MAX_DEPTH: usize = 16;
const MAX_NOTES: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueFlow {
    pub value: ValueId,
    pub bits: u16,
    pub paths: Vec<FlowPath>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowPath {
    pub guards: Vec<FlowGuard>,
    /// From the consumer back to the producer. No store means the read
    /// could not be attributed to one complete write on this path.
    pub reads: Vec<MemoryStep>,
    pub outcome: FlowOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowGuard {
    Condition {
        value: ValueId,
        expression: String,
        taken: bool,
    },
    Edge {
        from: u64,
        to: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStep {
    pub load: ValueId,
    pub instruction: u64,
    pub address: String,
    pub bits: u16,
    pub disjoint_stores: Vec<u64>,
    /// Subset proven disjoint using private Win64 frame storage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_frame_skips: Vec<u64>,
    pub store: Option<u64>,
    pub stored_value: Option<ValueId>,
    /// For a strict subrange, byte index into the wider little-endian
    /// store. The complete stored value must not become a pointer copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_byte_offset: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowOutcome {
    Constant {
        value: u64,
    },
    /// A symbolic input or computation, not a concrete pointer.
    Symbolic {
        value: ValueId,
        expression: String,
    },
    /// An earlier call supplied the scalar. Its returned bits are dynamic.
    CallResult {
        instruction: u64,
        target: Option<u64>,
        register: String,
    },
    Open {
        reason: FlowStop,
        instruction: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowStop {
    IncomingMemory,
    MayAlias,
    Overlap,
    Call,
    Ordered,
    Unknown,
    Loop,
    Limit,
}

impl ValueFlow {
    /// Every explored alternative is numeric and no branch was cut off.
    /// Does not prove reachability, executable memory or a unique callee.
    pub fn all_constant(&self) -> bool {
        !self.truncated
            && !self.paths.is_empty()
            && self
                .paths
                .iter()
                .all(|p| matches!(p.outcome, FlowOutcome::Constant { .. }))
    }
}

// Render only selected integer operators and register names. No imported
// strings, source snippets or unbounded expression expansion in notes.
pub(super) fn expression(f: &Function, root: ValueId) -> String {
    fn render(f: &Function, id: ValueId, fuel: &mut u8) -> String {
        let var = || format!("ssa_{id}");
        if *fuel == 0 {
            return var();
        }
        *fuel -= 1;
        let v = f.value(id);
        let mut sub = |id| render(f, id, fuel);
        match v.op {
            Op::LiveIn(r) => {
                let name = f.var_name(r);
                if name.len() <= 16 && name.bytes().all(|c| c.is_ascii_alphanumeric()) {
                    format!("entry.{name}")
                } else {
                    var()
                }
            }
            Op::Const(n) => format!("0x{:x}", n.get()),
            Op::Extract { lo: 0, v: x } => format!("low{}({})", v.bits, sub(x)),
            Op::Ext { signed, v: x } => {
                let ext = if signed { "sext" } else { "zext" };
                format!("{ext}{}({})", v.bits, sub(x))
            }
            Op::Load { addr, .. } => format!("load{}({})", v.bits, sub(addr)),
            Op::Select { c, t, f } => format!("({} ? {} : {})", sub(c), sub(t), sub(f)),
            Op::Bin(op, x, y) => {
                let sign = match op {
                    BinaryOp::Add => "+",
                    BinaryOp::Subtract => "-",
                    BinaryOp::Multiply => "*",
                    BinaryOp::ShiftLeft => "<<",
                    BinaryOp::And => "&",
                    _ => return var(),
                };
                format!("({} {sign} {})", sub(x), sub(y))
            }
            Op::Cmp { pred, a, b } => {
                let sign = match pred {
                    Pred::Eq => "==",
                    Pred::Ne => "!=",
                    Pred::Ult => "<u",
                    Pred::Ule => "<=u",
                    Pred::Ugt => ">u",
                    Pred::Uge => ">=u",
                    Pred::Slt => "<s",
                    Pred::Sle => "<=s",
                    Pred::Sgt => ">s",
                    Pred::Sge => ">=s",
                };
                format!("{} {sign} {}", sub(a), sub(b))
            }
            _ => var(),
        }
    }
    render(f, root, &mut 12)
}

struct Context<'a> {
    f: &'a Function,
    aliases: Aliasing,
    frame_proofs: bool,
    revision7: bool,
    unpublished: BTreeSet<ValueId>,
    copies: BTreeMap<ValueId, ValueId>,
    joins: BTreeMap<ValueId, BlockId>,
}

impl Context<'_> {
    /// A direct branch edge or the single incoming branch of a simple
    /// diamond arm. Keep the identified edge even without a predicate.
    fn condition(&self, pred: BlockId, join: BlockId) -> Option<FlowGuard> {
        let from = &self.f.blocks[pred as usize];
        let (branch, dest) = match (&from.term, from.preds.as_slice()) {
            (Terminator::Branch { .. }, _) => (from, join),
            (Terminator::Jump(to), [parent]) if *to == join && *parent < pred => {
                (&self.f.blocks[*parent as usize], pred)
            }
            _ => return None,
        };
        let Terminator::Branch { cond, then_, else_ } = branch.term else {
            return None;
        };
        if then_ == else_ || (then_ != dest && else_ != dest) {
            return None;
        }
        Some(FlowGuard::Condition {
            value: cond,
            expression: expression(self.f, cond),
            taken: then_ == dest,
        })
    }

    fn instruction(&self, id: ValueId) -> Option<u64> {
        let origin = self.f.value(id).origin;
        let [ix] = self.f.origins.members(origin) else {
            return None;
        };
        (!self.f.origins.truncated(origin)).then(|| self.f.insns[*ix as usize].address)
    }

    fn ordered(&self, id: ValueId) -> bool {
        self.aliases.is_rmw(id) || self.f.memory_order(id).is_some() || self.f.device_memory
    }

    fn trace(&self, value: ValueId) -> ValueFlow {
        let run = |frame_proofs| {
            let mut walk = Walk {
                frame_proofs,
                used_frame: false,
                cx: self,
                budget: MAX_STEPS,
                active: Vec::new(),
                output: ValueFlow {
                    value,
                    bits: self.f.value(value).bits,
                    paths: Vec::new(),
                    truncated: false,
                },
            };
            walk.visit(value, None, Trail::default());
            (walk.output, walk.used_frame)
        };
        let (flow, expanded) = run(self.frame_proofs);
        // A longer search on an early arm must not starve a later arm.
        // Retry once with the conservative alias barrier and the same bounds.
        if expanded && flow.truncated {
            run(false).0
        } else {
            flow
        }
    }
}

#[derive(Default, Clone)]
struct Trail {
    guards: Vec<FlowGuard>,
    reads: Vec<MemoryStep>,
}

fn decision(guards: &[FlowGuard], condition: ValueId) -> Option<bool> {
    guards.iter().find_map(|guard| match guard {
        FlowGuard::Condition { value, taken, .. } if *value == condition => Some(*taken),
        _ => None,
    })
}

struct Walk<'a> {
    cx: &'a Context<'a>,
    budget: usize,
    frame_proofs: bool,
    used_frame: bool,
    active: Vec<ValueId>,
    output: ValueFlow,
}

impl Walk<'_> {
    fn finish(&mut self, trail: Trail, outcome: FlowOutcome) {
        if self.output.paths.len() == MAX_PATHS {
            self.output.truncated = true;
            return;
        }
        self.output.paths.push(FlowPath {
            guards: trail.guards,
            reads: trail.reads,
            outcome,
        });
    }

    fn stop(&mut self, trail: Trail, id: ValueId, reason: FlowStop) {
        let instruction = self.cx.instruction(id);
        self.finish(
            trail,
            FlowOutcome::Open {
                reason,
                instruction,
            },
        );
    }

    // A memory visit carries the particular load being explained. A store
    // can only feed it when all bytes match and no nearer write may touch it.
    fn visit(&mut self, id: ValueId, load: Option<ValueId>, trail: Trail) {
        if self.output.paths.len() == MAX_PATHS
            || self.budget == 0
            || self.active.len() == MAX_DEPTH
        {
            self.output.truncated = true;
            self.stop(trail, id, FlowStop::Limit);
            return;
        }
        self.budget -= 1;
        if self.active.contains(&id) {
            self.stop(trail, id, FlowStop::Loop);
            return;
        }
        self.active.push(id);
        self.next(id, load, trail);
        self.active.pop();
    }

    fn next(&mut self, id: ValueId, load: Option<ValueId>, mut trail: Trail) {
        let cx = self.cx;
        let f = cx.f;
        let value = f.value(id);
        match &value.op {
            Op::Phi { inputs, .. } if !inputs.is_empty() => {
                let Some(&join) = cx.joins.get(&id) else {
                    return self.stop(trail, id, FlowStop::Unknown);
                };
                let dest = &f.blocks[join as usize];
                if inputs.len() != dest.preds.len() {
                    return self.stop(trail, id, FlowStop::Unknown);
                }
                for &(pred, input) in inputs.iter().take(MAX_PATHS) {
                    if self.budget == 0 || self.output.paths.len() >= MAX_PATHS {
                        self.output.truncated = true;
                        break;
                    }
                    let mut arm = trail.clone();
                    arm.guards.push(FlowGuard::Edge {
                        from: f.blocks[pred as usize].start,
                        to: dest.start,
                    });
                    // Blocks are in reverse postorder. Never equate an
                    // address from one loop iteration to the next.
                    if pred >= join {
                        self.stop(arm, id, FlowStop::Loop);
                    } else {
                        arm.guards.extend(cx.condition(pred, join));
                        self.visit(input, load, arm);
                    }
                }
                self.output.truncated |= inputs.len() > MAX_PATHS;
            }
            Op::Store { mem_in, v, addr } if load.is_some() => {
                let read = load.unwrap();
                let Some(at) = cx.instruction(id) else {
                    return self.stop(trail, id, FlowStop::Unknown);
                };
                if cx.ordered(id) {
                    return self.stop(trail, id, FlowStop::Ordered);
                }
                let step = trail
                    .reads
                    .last_mut()
                    .expect("memory walk starts at a load");
                match alias::compare(cx, read, id, &trail.guards) {
                    alias::Relation::Split(c) => {
                        // Retry this same store under each choice of slot.
                        // Charge both branches, even if they prove no alias.
                        for taken in [true, false] {
                            if self.budget == 0
                                || self.output.paths.len() == MAX_PATHS
                                || trail.guards.len() >= MAX_PATHS
                            {
                                self.output.truncated = true;
                                self.stop(trail, id, FlowStop::Limit);
                                break;
                            }
                            self.budget -= 1;
                            let mut branch = trail.clone();
                            branch.guards.push(FlowGuard::Condition {
                                value: c,
                                expression: expression(f, c),
                                taken,
                            });
                            self.next(id, load, branch);
                        }
                    }
                    alias::Relation::Disjoint => {
                        step.disjoint_stores.push(at);
                        self.visit(*mem_in, load, trail);
                    }
                    alias::Relation::Same => {
                        step.store = Some(at);
                        step.stored_value = Some(*v);
                        self.visit(*v, None, trail);
                    }
                    alias::Relation::Contained(offset) => {
                        let src = f.value(*v);
                        if src.tainted || matches!(src.op, Op::Unknown { .. }) {
                            return self.stop(trail, id, FlowStop::Unknown);
                        }
                        step.store = Some(at);
                        step.stored_value = Some(*v);
                        step.store_byte_offset = Some(offset);
                        let shift = offset * 8;
                        let mask = u64::MAX >> (64 - step.bits);
                        let outcome = match src.op {
                            Op::Const(n) => FlowOutcome::Constant {
                                value: ((n.get() >> shift) as u64) & mask,
                            },
                            _ => FlowOutcome::Symbolic {
                                value: read,
                                expression: format!(
                                    "(({} >> {shift}) & 0x{mask:x})",
                                    expression(f, *v)
                                ),
                            },
                        };
                        self.finish(trail, outcome);
                    }
                    alias::Relation::Overlap => self.stop(trail, id, FlowStop::Overlap),
                    alias::Relation::MayAlias
                        if self.frame_proofs
                            && !f.value(*addr).tainted
                            && (((cx.aliases.private_stack_access(f, id)
                                || cx.aliases.private_stack_access(f, read))
                                && cx.aliases.store_misses_load(f, id, read))
                                || cx.aliases.entry_frame_misses(f, id, read, &cx.unpublished)) =>
                    {
                        step.disjoint_stores.push(at);
                        self.used_frame = true;
                        step.private_frame_skips.push(at);
                        self.visit(*mem_in, load, trail);
                    }
                    alias::Relation::MayAlias => self.stop(trail, id, FlowStop::MayAlias),
                }
            }
            Op::LiveIn(_) if load.is_some() => self.stop(trail, id, FlowStop::IncomingMemory),
            Op::CallResult { call, .. } if load.is_some() => {
                self.stop(trail, *call, FlowStop::Call)
            }
            _ if load.is_some() => {
                let reason = if f.fence(id).is_some() {
                    FlowStop::Ordered
                } else {
                    FlowStop::Unknown
                };
                self.stop(trail, id, reason);
            }
            Op::Select { c, t, f: other } => {
                if let Some(taken) = decision(&trail.guards, *c) {
                    return self.visit(if taken { *t } else { *other }, None, trail);
                }
                for (taken, arm) in [(true, t), (false, other)] {
                    let mut path = trail.clone();
                    path.guards.push(FlowGuard::Condition {
                        value: *c,
                        expression: expression(f, *c),
                        taken,
                    });
                    self.visit(*arm, None, path);
                }
            }
            Op::Load { mem, addr } => {
                let Some(at) = cx.instruction(id) else {
                    return self.stop(trail, id, FlowStop::Unknown);
                };
                trail.reads.push(MemoryStep {
                    load: id,
                    instruction: at,
                    bits: value.bits,
                    address: expression(f, *addr),
                    disjoint_stores: Vec::new(),
                    private_frame_skips: Vec::new(),
                    store: None,
                    stored_value: None,
                    store_byte_offset: None,
                });
                if cx.ordered(id) {
                    self.stop(trail, id, FlowStop::Ordered);
                } else if f.value(*addr).tainted {
                    self.stop(trail, id, FlowStop::Unknown);
                } else {
                    self.visit(*mem, Some(id), trail);
                }
            }
            Op::Unknown { .. } => self.stop(trail, id, FlowStop::Unknown),
            _ if value.tainted => self.stop(trail, id, FlowStop::Unknown),
            Op::CallResult { call, loc } => {
                let (Op::Call(site), Some(instruction)) =
                    (&f.value(*call).op, cx.instruction(*call))
                else {
                    return self.stop(trail, id, FlowStop::Unknown);
                };
                let target = match site.target {
                    Target::Direct { address } => Some(address),
                    Target::Indirect { .. } => None,
                };
                self.finish(
                    trail,
                    FlowOutcome::CallResult {
                        instruction,
                        target,
                        register: f.var_name(loc.var()),
                    },
                );
            }
            Op::Const(n) if value.bits <= 64 => self.finish(
                trail,
                FlowOutcome::Constant {
                    value: n.get() as u64,
                },
            ),
            _ => self.finish(
                trail,
                FlowOutcome::Symbolic {
                    value: id,
                    expression: expression(f, id),
                },
            ),
        }
    }
}

impl Provenance {
    pub(in crate::decompile) fn record_flows(
        &mut self,
        f: &Function,
        table: &CallTable,
        revision6: bool,
        image: Option<&dyn crate::decompile::calls::CalleeSource>,
    ) {
        let mut loads = Vec::new();
        let mut targets = Vec::new();
        let mut candidate = |index: Option<usize>, target: &Target| {
            if let (Some(i), Target::Indirect { value }) = (index, target)
                && targets.len() < MAX_ROOTS
                && self.calls[i].target.is_none()
                && self.calls[i].import_slot.is_none()
                && f.value(*value).bits == 64
            {
                targets.push((i, *value));
            }
        };
        for (bid, block) in f.blocks.iter().enumerate() {
            for &id in &block.body {
                match &f.value(id).op {
                    Op::Call(site) => candidate(table.place_of_value(id), &site.target),
                    Op::Load { mem, .. }
                        if loads.len() < MAX_ROOTS
                            && matches!(f.value(*mem).op, Op::Store { .. } | Op::Phi { .. }) =>
                    {
                        loads.push(id)
                    }
                    _ => {}
                }
            }
            if let Terminator::TailCall { site, .. } = &block.term {
                candidate(table.place_of_block(bid as BlockId), &site.target);
            }
        }
        if loads.is_empty() && targets.is_empty() {
            return;
        }
        let aliases = Aliasing::for_profile(
            f,
            revision6.then_some(crate::ir::CallConvention::MicrosoftX64),
            true,
        );
        let mut cx = Context {
            f,
            copies: BTreeMap::new(),
            frame_proofs: revision6,
            revision7: image.is_some(),
            unpublished: if image.is_some() {
                aliases.unpublished_loads(f)
            } else {
                BTreeSet::new()
            },
            aliases,
            joins: f
                .blocks
                .iter()
                .enumerate()
                .flat_map(|(bid, b)| b.phis.iter().map(move |&id| (id, bid as BlockId)))
                .collect(),
        };
        // In block order, record unconditional pointer copies only. The
        // substitution is the SSA value captured at the load, never a new
        // read of a cell that could have changed since then.
        for id in loads {
            let flow = cx.trace(id);
            if flow.bits == 64
                && !flow.truncated
                && let [path] = flow.paths.as_slice()
                && path.guards.is_empty()
                && let [read] = path.reads.as_slice()
                && read.store_byte_offset.is_none()
                && let Some(source) = read.stored_value
                && !f.value(source).tainted
            {
                cx.copies.insert(id, source);
            }
            if flow.paths.iter().any(|p| {
                p.reads
                    .iter()
                    .any(|r| r.store.is_some() || !r.private_frame_skips.is_empty())
                    || matches!(
                        p.outcome,
                        FlowOutcome::Open {
                            reason: FlowStop::MayAlias | FlowStop::Overlap | FlowStop::Ordered,
                            ..
                        }
                    )
            }) {
                self.memory.push(flow);
            }
        }
        for (i, value) in targets {
            self.calls[i].indirect = Some(Box::new(cx.trace(value)));
            // Follow the actual SSA load address, never parse rendered expressions.
            if let Some(source) = image
                && !cx.ordered(value)
                && let Op::Load { addr, .. } = f.value(value).op
                && f.value(addr).bits == 64
                && !f.value(addr).tainted
                && let Op::Const(n) = f.value(addr).op
                && let Some(load) = cx.instruction(value)
                && let slot = n.get() as u64
                && slot != 0
                && slot.is_multiple_of(8)
            {
                let image_target = source.pe_code_pointer(slot).filter(|&ip| ip != 0);
                self.calls[i].fixed_slot = Some(Box::new(super::FixedSlot {
                    slot,
                    load,
                    image_target,
                    depends_on_unknown: f.value(value).tainted,
                }));
            }
            if revision6 {
                self.calls[i].dispatch = cx.dispatch(value, &table.calls[i]).map(Box::new);
            }
        }
    }

    pub(in crate::decompile) fn flow_notes(&self, lines: &[SourceLine]) -> Vec<String> {
        if self.memory.is_empty()
            && self
                .calls
                .iter()
                .all(|c| c.indirect.is_none() && c.xmm_forward.is_none() && c.throw_info.is_none())
        {
            return Vec::new();
        }
        let shown: BTreeSet<_> = lines
            .iter()
            .flat_map(|l| &l.call_sites)
            .map(|s| (s.source.address, s.tail))
            .collect();
        let mut notes = Vec::new();
        let mut covered = BTreeSet::new();
        for row in &self.calls {
            if !shown.contains(&(row.address, row.tail)) {
                continue;
            }
            if let Some(info) = &row.throw_info {
                if notes.len() == MAX_NOTES {
                    break;
                }
                let names = info
                    .catchable
                    .iter()
                    .map(|t| t.name.qualified.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                notes.push(format!("// Throw site 0x{:x}, ThrowInfo 0x{:x} lists catchable types in order: {names}. No handler selected.",row.address,info.address));
            }
            if let Some(x) = &row.xmm_forward {
                if notes.len() == MAX_NOTES {
                    break;
                }
                let use_note = x.shown_input_bits.map_or_else(
                    || "Argument use is unverified.".to_owned(),
                    |bits| format!("The call shows a {bits}-bit input."),
                );
                notes.push(format!(
                    "// At call 0x{:x}, xmm{} holds {} bits copied at 0x{:x} from xmm0 after call 0x{:x}. {use_note}",
                    row.address, x.destination, x.bits, x.copy, x.producer
                ));
            }
            let Some(flow) = &row.indirect else { continue };
            // A lone input or the result of a preceding call already has
            // a name in the pseudocode. Keep the machine link in the API.
            if !flow.truncated
                && let [path] = flow.paths.as_slice()
                && path.guards.is_empty()
                && path.reads.is_empty()
                && matches!(
                    path.outcome,
                    FlowOutcome::CallResult { .. } | FlowOutcome::Symbolic { .. }
                )
            {
                continue;
            }
            if notes.len() == MAX_NOTES {
                break;
            }
            covered.insert(flow.value);
            let file = row.fixed_slot.as_ref().and_then(|p| Some(format!(
                " file slot 0x{:x} contains code address 0x{:x} before loader or runtime writes (load 0x{:x}, execution unverified),",
                p.slot,p.image_target?,p.load))).unwrap_or_default();
            notes.push(format!(
                "// Indirect call 0x{:x},{file}{} possible pointer values under sequential memory: {}.",
                row.address,
                row.dispatch
                    .as_ref()
                    .map(|d| d.describe())
                    .unwrap_or_default(),
                flow.describe()
            ));
        }
        for flow in &self.memory {
            if covered.contains(&flow.value) || notes.len() == MAX_NOTES {
                continue;
            }
            let Some(read) = flow.paths.first().and_then(|p| p.reads.first()) else {
                continue;
            };
            // Keep speculative clobbers available structurally. Only a
            // positive store witness or a precise overlap earns a note.
            if !flow.paths.iter().any(|p| {
                p.reads.iter().any(|r| r.store.is_some())
                    || matches!(
                        p.outcome,
                        FlowOutcome::Open {
                            reason: FlowStop::Overlap,
                            ..
                        }
                    )
            }) {
                continue;
            }
            notes.push(format!(
                "// Load{} at 0x{:x} under sequential memory: {}.",
                flow.bits,
                read.instruction,
                flow.describe()
            ));
        }
        notes
    }
}

impl ValueFlow {
    fn describe(&self) -> String {
        let mut parts = Vec::new();
        for path in self.paths.iter().take(4) {
            let mut part = match &path.outcome {
                FlowOutcome::Constant { value } => format!("0x{value:x}"),
                FlowOutcome::Symbolic { expression, .. } => format!("{expression} (runtime value)"),
                FlowOutcome::CallResult { instruction, .. } => {
                    format!("result of call 0x{instruction:x}")
                }
                FlowOutcome::Open {
                    reason,
                    instruction,
                } => {
                    let why = match reason {
                        FlowStop::IncomingMemory => "incoming memory",
                        FlowStop::MayAlias => "possible alias",
                        FlowStop::Overlap => "overlapping write",
                        FlowStop::Call => "intervening call",
                        FlowStop::Ordered => "ordered access",
                        FlowStop::Unknown => "missing evidence",
                        FlowStop::Loop => "loop",
                        FlowStop::Limit => "analysis limit",
                    };
                    let at = instruction
                        .map(|ip| format!(" at 0x{ip:x}"))
                        .unwrap_or_default();
                    format!("unresolved ({why}{at})")
                }
            };
            for guard in &path.guards {
                match guard {
                    FlowGuard::Condition {
                        expression, taken, ..
                    } => part.push_str(&format!(" when ({expression}) is {taken}")),
                    FlowGuard::Edge { from, to } => {
                        part.push_str(&format!(" on edge 0x{from:x} -> 0x{to:x}"))
                    }
                }
            }
            for read in &path.reads {
                part.push_str(&format!(" via load{}({})", read.bits, read.address));
                if let Some(at) = read.store {
                    part.push_str(&format!(" from store 0x{at:x}"));
                    if let Some(offset) = read.store_byte_offset {
                        part.push_str(&format!(" at byte +{offset} (little endian)"));
                    }
                }
            }
            if part.len() > 480 {
                part.truncate(470);
                part.push_str(" [details omitted]");
            }
            parts.push(part);
        }
        if self.paths.len() > 4 || self.truncated {
            parts.push("more paths omitted".to_owned());
        }
        parts.join(", ")
    }
}
