//! Local facts come only from the simplified SSA, emitted calls and provenance.
use super::*;
use crate::{
    decompile::{
        calls::{CallTable, RecoveredCall},
        hir::{BlockId, Function, Op, Pred, RetLoc, Terminator, ValueId},
        pipeline::Output,
        provenance::{InputSource, StoredCall},
    },
    ir::{BinaryOp, CallConvention},
    ssa::Variable,
};
use std::{cell::Cell, collections::BTreeMap};

const MAX_ARGS: usize = 16;
const MAX_DEPTH: usize = 48;

pub(super) struct Extract<'a> {
    pub f: &'a Function,
    pub table: &'a CallTable,
    records: BTreeMap<u64, &'a StoredCall>,
    pub limited: Cell<bool>,
}

impl Routine {
    /// Must be called before the pipeline releases the simplified body.
    /// No fallback to parsing text when structured evidence is missing.
    pub fn from_output(out: &Output) -> Option<Self> {
        let f = out.ssa.hir()?;
        let table = &out.emitted.as_deref()?.calls;
        let doc = out.provenance.as_deref()?;
        if f.entry != out.decompilation.entry || f.blocks.is_empty() {
            return None;
        }
        let x = Extract {
            f,
            table,
            records: doc.calls.iter().map(|c| (c.address, c)).collect(),
            limited: Cell::new(false),
        };
        let mut routine = Self {
            entry: f.entry,
            status: out.decompilation.status,
            calls: vec![],
            writes: vec![],
            lifetimes: vec![],
            requests: vec![],
            limited: false,
        };
        let mut ends = Vec::with_capacity(f.blocks.len());
        for (i, block) in f.blocks.iter().enumerate() {
            let guards = x.guards(i as u32);
            for &id in &block.body {
                match &f.value(id).op {
                    Op::Call(raw) => {
                        if let Some(c) = table.of_value(id) {
                            x.call(&mut routine, block.start, &guards, c, raw.mem);
                        }
                    }
                    Op::Store { addr, v, .. } => {
                        if let (Some(site), Some(field), Some(value)) =
                            (x.origin(id), x.field(*addr, f.value(*v).bits), x.number(*v))
                        {
                            routine.writes.push(Write {
                                site,
                                block: block.start,
                                field,
                                value,
                                guards: guards.clone(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            if let Terminator::TailCall { site, .. } = &block.term
                && let Some(c) = table.of_block(i as u32)
            {
                x.call(&mut routine, block.start, &guards, c, site.mem);
            }
            ends.push(routine.calls.len());
        }
        routine.lifetimes = qt::lifetimes(
            &routine,
            f.blocks.iter().map(|b| b.preds.as_slice()),
            &ends,
            &x.limited,
        );
        routine.limited = x.limited.get();
        Some(routine)
    }
}

impl Extract<'_> {
    pub fn origin(&self, id: ValueId) -> Option<u64> {
        let [ix] = self.f.origins.members(self.f.value(id).origin) else {
            return None;
        };
        Some(self.f.insns.get(*ix as usize)?.address)
    }

    pub fn number(&self, id: ValueId) -> Option<u64> {
        let value = self.f.value(id);
        match value.op {
            Op::Const(n) if !value.tainted && value.bits <= 64 => n.get().try_into().ok(),
            _ => None,
        }
    }

    fn result_site(&self, id: ValueId) -> Option<u64> {
        let Op::CallResult {
            call,
            loc: RetLoc::Integer(_),
        } = self.f.value(id).op
        else {
            return None;
        };
        let c = self.table.of_value(call)?;
        (c.result == Some(id)).then(|| self.f.insns[c.instruction as usize].address)
    }

    /// Only full-width, affine aliases. Keep a memory read's own SSA ID.
    /// No peeling through truncations, joins, or an unknown index.
    pub fn place(&self, mut id: ValueId) -> Option<Place> {
        let mut offset = 0_i64;
        for _ in 0..MAX_DEPTH {
            let val = self.f.value(id);
            if val.tainted {
                return None;
            }
            let root = match val.op {
                Op::Const(_) => Root::Literal(self.number(id)?),
                _ if val.bits != 64 => return None,
                Op::LiveIn(i) => {
                    let Variable::Register { root } = &self.f.vars[i as usize].variable else {
                        return None;
                    };
                    match root.as_str() {
                        "rsp" | "sp" => Root::Stack,
                        _ => Root::Input(root.clone()),
                    }
                }
                Op::CallResult { .. } => Root::Result(self.result_site(id)?),
                Op::Load { .. } => Root::Read(id),
                Op::Bin(op @ (BinaryOp::Add | BinaryOp::Subtract), a, b) => {
                    let (next, delta) = match self.number(b) {
                        Some(n) => (a, n as i64),
                        None if op == BinaryOp::Add => (b, self.number(a)? as i64),
                        _ => return None,
                    };
                    offset = if op == BinaryOp::Add {
                        offset.checked_add(delta)?
                    } else {
                        offset.checked_sub(delta)?
                    };
                    id = next;
                    continue;
                }
                _ => return None,
            };
            return Some(Place { root, offset });
        }
        self.limited.set(true);
        None
    }

    // Collapse one full-width spill/reload only with a precise stack
    // address, no intervening call and no intervening may-alias store.
    fn alias(&self, id: ValueId) -> Option<Place> {
        let original = self.place(id)?;
        if let Root::Read(read) = original.root
            && let Op::Load { mem, addr } = self.f.value(read).op
            && let Some(p) = self.place(addr)
            && p.root == Root::Stack
            && let Some(word) = self.stored_word(mem, &p, true)
            && !matches!(word.value.root, Root::Literal(_))
        {
            return word.value.plus(original.offset);
        }
        Some(original)
    }

    fn field(&self, addr: ValueId, bits: u16) -> Option<Field> {
        if !matches!(bits, 8 | 16 | 32 | 64) {
            return None;
        }
        let place = self.alias(addr)?;
        matches!(place.root, Root::Input(_) | Root::Result(_)).then_some(Field { place, bits })
    }

    fn predicate(&self, cond: ValueId, taken: bool, branch: u64) -> Option<Guard> {
        let test = self.f.value(cond);
        if test.tainted {
            return None;
        }
        let Op::Cmp {
            pred: pred @ (Pred::Eq | Pred::Ne),
            a,
            b,
        } = test.op
        else {
            return None;
        };
        let (id, value) = match self.number(b) {
            Some(n) => (a, n),
            None => (b, self.number(a)?),
        };
        let v = self.f.value(id);
        let subject = match v.op {
            Op::Load { addr, .. } => Subject::Field(self.field(addr, v.bits)?),
            Op::Extract { lo: 0, v: inner } => Subject::Result {
                site: self.result_site(inner)?,
                low_bits: v.bits,
            },
            _ => Subject::Result {
                site: self.result_site(id)?,
                low_bits: v.bits,
            },
        };
        Some(Guard {
            branch,
            subject,
            equal: (pred == Pred::Eq) == taken,
            value,
        })
    }

    /// A branch dominating a join is insufficient. A *unique incoming edge*
    /// from the branch to a dominator of the effect is a witness.
    fn guards(&self, mut node: BlockId) -> Vec<Guard> {
        let mut guards = Vec::new();
        for _ in 0..MAX_DEPTH {
            if node == 0 {
                return guards;
            }
            let child = &self.f.blocks[node as usize];
            let parent = &self.f.blocks[child.idom as usize];
            if child.preds == [child.idom]
                && let Terminator::Branch { cond, then_, else_ } = parent.term
                && then_ != else_
                && (node == then_ || node == else_)
                && parent.insn_count != 0
                && let Some(end) = self
                    .f
                    .insns
                    .get((parent.first_insn + parent.insn_count - 1) as usize)
                && let Some(guard) = self.predicate(cond, then_ == node, end.address)
            {
                guards.push(guard);
            }
            node = child.idom;
        }
        if node != 0 {
            self.limited.set(true);
        }
        guards
    }

    fn call(&self, r: &mut Routine, block: u64, guards: &[Guard], c: &RecoveredCall, mem: ValueId) {
        let address = self.f.insns[c.instruction as usize].address;
        let record = self.records.get(&address);
        let mut arguments = Vec::new();
        if let Some(inputs) = record.and_then(|c| c.inputs.as_ref()) {
            if inputs.positions.len() > MAX_ARGS {
                self.limited.set(true);
            }
            for p in inputs.positions.iter().take(MAX_ARGS) {
                let source = if p.depends_on_unknown
                    || p.callee_read == Some(false)
                    || matches!(p.source, InputSource::Unknown)
                {
                    None
                } else {
                    self.alias(p.value)
                };
                arguments.push(Argument {
                    position: p.position,
                    register: p.register.clone(),
                    confidence: p.confidence,
                    source,
                });
            }
        }
        let site = Site {
            address,
            block,
            kind: c.kind,
            target: c.target,
            name: c.name.clone(),
            library: record.and_then(|c| c.library.clone()),
            tail: c.tail,
            arguments,
            guards: guards.to_vec(),
        };
        if c.convention == Some(CallConvention::MicrosoftX64)
            && let Some(request) = self.event(&site, c, mem)
        {
            r.requests.push(request);
        }
        r.calls.push(site);
    }
}
