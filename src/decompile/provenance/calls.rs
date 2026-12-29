//! Keep the recovered argument list and its evidence together. Argument
//! positions are never reconstructed by splitting the rendered C expression.
use super::{Provenance, StoredCall};
use crate::decompile::{
    CallSiteEvidence, SourceLine,
    calls::{ArgPlace, CallTable, RecoveredArg},
    confidence::Confidence,
    hir::{Function, Op, RetLoc, Target, ValueId},
    library_types::LibraryTypes,
    pipeline::GraphSideInfo,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_INPUTS: usize = 2048;
const MAX_VALUES: usize = 32;
const MAX_ORIGINS: usize = 8;
const MAX_PRODUCERS: usize = 8;

/// A call occurrence in the text. An identical occurrence in another
/// routine has its own SSA namespace, even at the same machine address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallUse {
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routine: Option<u64>,
    pub site: CallSiteEvidence,
    pub details: Option<StoredCall>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallInputs {
    /// In display order. Absence of an unplaced register does not prove
    /// that the source signature is known.
    pub positions: Vec<CallInput>,
    pub incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unplaced_register: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownLow {
    pub value: ValueId,
    pub bits: u16,
    pub expression: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallInput {
    pub position: usize,
    pub value: ValueId,
    /// Width of the SSA operand, before display casts.
    pub bits: u16,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_offset: Option<u32>,
    /// Absent without a closed integer register summary. False means the
    /// compiled body does not consume this input, even if the source signature did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callee_read: Option<bool>,
    pub source: InputSource,
    pub depends_on_unknown: bool,
    /// Low bits established independently of the unknown upper register.
    /// This does not assert the width that the callee consumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_low: Option<Box<KnownLow>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub copied_by_callee: bool,
    pub instructions: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub producers: Vec<CallProducer>,
    /// Load IDs that also have a memory witness in this routine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<ValueId>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputSource {
    Constant { hex: String },
    Entry { register: String },
    CallResult,
    Merge,
    Load,
    Expression,
    Unknown,
}

/// A previous call whose register result feeds this operand. Multiple
/// rows can be alternatives at a join or operands of one computation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallProducer {
    pub call: u64,
    pub target: Option<u64>,
    pub register: String,
}

impl CallInput {
    fn collect(
        f: &Function,
        position: usize,
        a: &RecoveredArg,
        reads: Option<u8>,
        memory: &[super::ValueFlow],
    ) -> Self {
        let (register, stack_offset) = match a.place {
            ArgPlace::Register(var) => (Some(f.var_name(var)), None),
            ArgPlace::Stack { offset } => (None, Some(offset)),
        };
        let callee_read = register
            .as_deref()
            .filter(|r| matches!(*r, "rcx" | "rdx" | "r8" | "r9"))
            .and_then(|root| reads.map(|m| crate::decompile::pe_calls::reads(m, root)));
        let v = f.value(a.value);
        let source = match &v.op {
            _ if a.unknown => InputSource::Unknown,
            Op::Unknown { .. } => InputSource::Unknown,
            Op::Const(n) => InputSource::Constant {
                hex: format!("0x{:x}", n.get()),
            },
            Op::LiveIn(r) => InputSource::Entry {
                register: f.var_name(*r),
            },
            Op::CallResult { .. } => InputSource::CallResult,
            Op::Phi { .. } | Op::Select { .. } => InputSource::Merge,
            Op::Load { .. } => InputSource::Load,
            _ => InputSource::Expression,
        };
        let mut input = Self {
            position,
            value: a.value,
            bits: v.bits,
            confidence: a.confidence,
            register,
            stack_offset,
            callee_read,
            source,
            known_low: None,
            copied_by_callee: false,
            depends_on_unknown: v.tainted || a.unknown || matches!(v.op, Op::Unknown { .. }),
            instructions: Vec::new(),
            producers: Vec::new(),
            reads: Vec::new(),
            truncated: false,
        };
        if !a.unknown {
            input.trace(f, memory);
        }
        input
    }

    // Follow scalar operands through slices, expressions and joins. Stop
    // at loads and call results. Following memory SSA or a callee's inputs
    // would falsely credit unrelated earlier calls with producing this value.
    fn trace(&mut self, f: &Function, memory: &[super::ValueFlow]) {
        let mut values: smallvec::SmallVec<[ValueId; 8]> = smallvec::smallvec![self.value];
        let mut next = 0;
        while let Some(&id) = values.get(next) {
            next += 1;
            let v = f.value(id);
            // A phi's origin is the block anchor. It need not produce any operand.
            let origins = if matches!(v.op, Op::Phi { .. }) {
                &[][..]
            } else {
                self.truncated |= f.origins.truncated(v.origin);
                f.origins.members(v.origin)
            };
            for &ix in origins {
                let at = f.insns[ix as usize].address;
                if self.instructions.contains(&at) {
                    continue;
                }
                if self.instructions.len() == MAX_ORIGINS {
                    self.truncated = true;
                    break;
                }
                self.instructions.push(at);
            }
            match &v.op {
                Op::CallResult { call, loc } => {
                    if matches!(loc, RetLoc::Memory(_)) {
                        continue;
                    }
                    let producer = f.value(*call);
                    let (Op::Call(site), [ix]) = (&producer.op, f.origins.members(producer.origin))
                    else {
                        self.truncated = true;
                        continue;
                    };
                    if self.producers.len() == MAX_PRODUCERS || f.origins.truncated(producer.origin)
                    {
                        self.truncated = true;
                        continue;
                    }
                    self.producers.push(CallProducer {
                        call: f.insns[*ix as usize].address,
                        target: match site.target {
                            Target::Direct { address } => Some(address),
                            Target::Indirect { .. } => None,
                        },
                        register: f.var_name(loc.var()),
                    });
                }
                Op::Load { .. } => {
                    if memory.iter().any(|m| m.value == id) {
                        self.reads.push(id);
                    }
                }
                Op::Store { .. } | Op::Call(_) => {}
                Op::Phi { inputs, .. } if inputs.len() > MAX_VALUES => self.truncated = true,
                Op::Intrinsic { args, .. } if args.len() > MAX_VALUES => self.truncated = true,
                op => op.for_each_operand(|operand| {
                    if !values.contains(&operand) {
                        if values.len() == MAX_VALUES {
                            self.truncated = true;
                        } else {
                            values.push(operand);
                        }
                    }
                }),
            }
        }
    }
}

impl Provenance {
    pub(in crate::decompile) fn record_inputs(
        &mut self,
        f: &Function,
        table: &CallTable,
        side: Option<&GraphSideInfo>,
        revision7: bool,
    ) {
        let mut remaining = MAX_INPUTS;
        for (row, call) in self.calls.iter_mut().zip(&table.calls) {
            let Some(left) = remaining.checked_sub(call.args.len().max(1)) else {
                break;
            };
            remaining = left;
            let reads = side
                .and_then(|s| s.float_sites.pe_reads.get(&row.address))
                .copied();
            row.inputs = Some(CallInputs {
                positions: call
                    .args
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        let mut input = CallInput::collect(f, i, a, reads, &self.memory);
                        if revision7 && !a.unknown {
                            if input.depends_on_unknown
                                && a.float.is_none()
                                && matches!(
                                    input.register.as_deref(),
                                    Some("rcx" | "rdx" | "r8" | "r9")
                                )
                                && let Op::Insert { lo: 0, v, .. } = f.value(a.value).op
                                && !f.value(v).tainted
                                && !matches!(f.value(v).op, Op::Unknown { .. })
                                && matches!(f.value(v).bits, 8 | 16 | 32)
                                && f.value(v).bits < input.bits
                            {
                                input.known_low = Some(Box::new(KnownLow {
                                    value: v,
                                    bits: f.value(v).bits,
                                    expression: super::flow::expression(f, v),
                                }));
                            }
                            input.copied_by_callee = i < 4
                                && a.float.is_some()
                                && side
                                    .and_then(|s| s.float_sites.pe_saved_vectors.get(&row.address))
                                    .is_some_and(|mask| mask & (1 << i) != 0)
                                && input.register.as_deref()
                                    == Some(["xmm0", "xmm1", "xmm2", "xmm3"][i]);
                        }
                        input
                    })
                    .collect(),
                incomplete: call.incomplete_arguments,
                unplaced_register: call.register_unmet.map(str::to_owned),
            });
        }
    }
}

impl CallUse {
    pub(crate) fn from_lines(
        offset: usize,
        lines: &[SourceLine],
        types: Option<&LibraryTypes>,
        doc: Option<&Provenance>,
    ) -> Vec<Self> {
        if !lines.iter().any(|line| !line.call_sites.is_empty()) {
            return Vec::new();
        }
        let mut requested = BTreeMap::new();
        let mut out = Vec::new();
        for (i, line) in lines
            .iter()
            .enumerate()
            .filter(|(_, l)| !l.call_sites.is_empty())
        {
            let Some(number) = offset.checked_add(i) else {
                break;
            };
            let mut owners = types
                .into_iter()
                .flat_map(|t| &t.routines)
                .filter(|s| s.contains(number));
            let scope = owners.next();
            let mut stored = doc.into_iter().flat_map(|d| d.routines_on(number, 1));
            let child = stored.next();
            let unique = owners.next().is_none()
                && stored.next().is_none()
                && child.map(|r| &r.annotations.scope) == scope;
            let routine = scope.map(|s| s.entry);
            for site in &line.call_sites {
                if unique {
                    let key = (scope.map(|s| s.first_line), site.source.address, site.tail);
                    requested
                        .entry(key)
                        .or_insert_with(Vec::new)
                        .push(out.len());
                }
                out.push(Self {
                    line: number,
                    routine,
                    site: site.clone(),
                    details: None,
                });
            }
        }
        if let Some(doc) = doc {
            let mut seen = std::collections::BTreeSet::new();
            let children = doc
                .routines_on(offset, lines.len())
                .map(|r| (Some(r.annotations.scope.first_line), &r.calls));
            for (scope, calls) in std::iter::once((None, &doc.calls)).chain(children) {
                for row in calls {
                    let key = (scope, row.address, row.tail);
                    let Some(indices) = requested.get(&key) else {
                        continue;
                    };
                    let unique = seen.insert(key);
                    for &i in indices {
                        out[i].details = unique.then(|| row.clone());
                    }
                }
            }
        }
        out
    }
}
