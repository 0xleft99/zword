//! A pair of machine reads is evidence for an access path. It establishes
//! neither a C++ vtable type nor the value at the second address.
use super::{Context, expression};
use crate::decompile::{
    calls::RecoveredCall,
    hir::{Op, RetLoc, Target, ValueId},
    provenance::CallProducer,
};
use crate::ir::BinaryOp;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerDispatch {
    pub base: ValueId,
    pub base_expression: String,
    /// The base is a register value from an earlier call in this routine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_producer: Option<CallProducer>,
    pub table_load: u64,
    pub slot_load: u64,
    pub offset: u32,
    pub slot: u32,
    /// Zero-based displayed position with precisely the same SSA value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_argument: Option<usize>,
    pub depends_on_unknown: bool,
}

impl Context<'_> {
    pub(super) fn dispatch(
        &self,
        target: ValueId,
        call: &RecoveredCall,
    ) -> Option<PointerDispatch> {
        let f = self.f;
        let pointer = |id| {
            let v = f.value(id);
            if v.bits != 64 || self.ordered(id) {
                return None;
            }
            match v.op {
                Op::Load { addr, .. } if f.value(addr).bits == 64 => Some(addr),
                _ => None,
            }
        };
        let slot = pointer(target)?;
        let constant = |id| match f.value(id).op {
            Op::Const(n) if f.value(id).bits == 64 => Some(n.get() as u64),
            _ => None,
        };
        let (table, displacement) = match f.value(slot).op {
            Op::Load { .. } => (slot, 0),
            Op::Bin(BinaryOp::Add, a, b) => match constant(b) {
                Some(n) => (a, n),
                None => (b, constant(a)?),
            },
            Op::Bin(BinaryOp::Subtract, a, b) => (a, constant(b)?.wrapping_neg()),
            _ => return None,
        };
        let offset = u32::try_from(displacement).ok()?;
        if offset > i32::MAX as u32 || !offset.is_multiple_of(8) {
            return None;
        }
        let base = pointer(table)?;
        let depends_on_unknown = [base, table, slot, target]
            .iter()
            .any(|&id| f.value(id).tainted);
        let base_argument = call.args.iter().position(|a| {
            a.value == base && !a.unknown && a.float.is_none() && !f.value(base).tainted
        });
        let base_producer = match &f.value(base).op {
            Op::CallResult { call, loc }
                if !matches!(loc, RetLoc::Memory(_)) && !f.value(base).tainted =>
            {
                match (&f.value(*call).op, self.instruction(*call)) {
                    (Op::Call(site), Some(ip)) => Some(CallProducer {
                        call: ip,
                        target: match site.target {
                            Target::Direct { address } => Some(address),
                            Target::Indirect { .. } => None,
                        },
                        register: f.var_name(loc.var()),
                    }),
                    _ => None,
                }
            }
            _ => None,
        };
        let base_expression = match f.value(base).op {
            Op::Bin(BinaryOp::Add, x, y) if constant(y).is_some_and(|n| n > i64::MAX as u64) => {
                format!(
                    "({} - 0x{:x})",
                    expression(f, x),
                    constant(y)?.wrapping_neg()
                )
            }
            _ => expression(f, base),
        };
        Some(PointerDispatch {
            base,
            base_expression,
            base_producer,
            table_load: self.instruction(table)?,
            slot_load: self.instruction(target)?,
            offset,
            slot: offset / 8,
            base_argument,
            depends_on_unknown,
        })
    }
}

impl PointerDispatch {
    pub(super) fn describe(&self) -> String {
        let base = match &self.base_producer {
            Some(p)
                if p.register.len() <= 16
                    && p.register.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                format!("{} after call 0x{:x}", p.register, p.call)
            }
            _ => self.base_expression.clone(),
        };
        let argument = self
            .base_argument
            .map(|i| format!(" (argument {})", i + 1))
            .unwrap_or_default();
        let unknown = if self.depends_on_unknown {
            ", depends on unknown data"
        } else {
            ""
        };
        format!(
            " table pointer read from {}{} at 0x{:x}, slot {} (+0x{:x}) read at 0x{:x}{unknown},",
            base, argument, self.table_load, self.slot, self.offset, self.slot_load
        )
    }
}
