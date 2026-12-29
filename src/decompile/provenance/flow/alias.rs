//! Recover byte relations, never pointer types. Arithmetic is in Z/(2^64).
//! Distinct SSA names are *not* evidence that pointers are disjoint.
use super::{Context, FlowGuard};
use crate::decompile::hir::{Op, ValueId, VarId};
use crate::ir::BinaryOp;
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Relation {
    Same,
    Disjoint,
    Overlap,
    Contained(u16),
    MayAlias,
    Split(ValueId),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Atom {
    Entry(VarId),
    Value(ValueId),
}

#[derive(Default)]
struct Difference<'a> {
    offset: u64,
    terms: BTreeMap<Atom, u64>,
    guards: &'a [FlowGuard],
}

impl Difference<'_> {
    // Count nodes, including repeated visits to a shared subexpression.
    fn add(&mut self, cx: &Context<'_>, id: ValueId, scale: u64, budget: &mut u8) -> Option<()> {
        *budget = budget.checked_sub(1)?;
        let f = cx.f;
        let value = f.value(id);
        if value.bits != 64 || value.tainted {
            return None;
        }
        let number = |v| match f.value(v).op {
            Op::Const(n) => Some(n.get() as u64),
            _ => None,
        };
        let atom = match value.op {
            Op::Const(n) => {
                self.offset = self.offset.wrapping_add(scale.wrapping_mul(n.get() as u64));
                return Some(());
            }
            Op::LiveIn(var) => Atom::Entry(var),
            Op::Select { c, t, f } => match super::decision(self.guards, c) {
                Some(yes) => return self.add(cx, if yes { t } else { f }, scale, budget),
                None => Atom::Value(id),
            },
            Op::Load { .. } if cx.copies.contains_key(&id) => {
                return self.add(cx, cx.copies[&id], scale, budget);
            }
            Op::Unknown { .. } => return None,
            Op::Bin(op @ (BinaryOp::Add | BinaryOp::Subtract), x, y) => {
                self.add(cx, x, scale, budget)?;
                let right = if op == BinaryOp::Add {
                    scale
                } else {
                    scale.wrapping_neg()
                };
                return self.add(cx, y, right, budget);
            }
            Op::Bin(BinaryOp::Multiply, x, y) => {
                if let Some(n) = number(y) {
                    return self.add(cx, x, scale.wrapping_mul(n), budget);
                }
                if let Some(n) = number(x) {
                    return self.add(cx, y, scale.wrapping_mul(n), budget);
                }
                Atom::Value(id)
            }
            Op::Bin(op @ (BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft), x, y) => {
                let mut shift = number(y)?;
                if op == BinaryOp::X86ShiftLeft {
                    shift &= 63;
                }
                if shift >= 64 {
                    return None;
                }
                return self.add(cx, x, scale << shift, budget);
            }
            Op::Neg(x) => return self.add(cx, x, scale.wrapping_neg(), budget),
            // Keep the whole SSA value as an atom. In particular, distributing
            // through narrowing casts would silently change the modulus.
            _ => Atom::Value(id),
        };
        let term = self.terms.entry(atom).or_default();
        *term = term.wrapping_add(scale);
        Some(())
    }

    fn relation(&self, read_bytes: u16, written_bytes: u16) -> Relation {
        // Every possible store - load offset is congruent to offset modulo
        // the gcd of the coefficients and 2^64. This also proves disjoint
        // fields of different elements even when their indices may coincide.
        let bits = self
            .terms
            .values()
            .map(|n| n.trailing_zeros())
            .min()
            .unwrap_or(64);
        let period = 1u128 << bits;
        let gap = u128::from(self.offset) % period;
        if gap >= u128::from(read_bytes) && period - gap >= u128::from(written_bytes) {
            Relation::Disjoint
        } else if bits != 64 {
            Relation::MayAlias
        } else if gap == 0 && read_bytes == written_bytes {
            Relation::Same
        } else {
            Relation::Overlap
        }
    }
}

pub(super) fn compare(
    cx: &Context<'_>,
    load: ValueId,
    store: ValueId,
    guards: &[FlowGuard],
) -> Relation {
    let f = cx.f;
    let (Op::Load { addr: read, .. }, Op::Store { addr: write, v, .. }) =
        (&f.value(load).op, &f.value(store).op)
    else {
        return Relation::MayAlias;
    };
    let (a, b) = (f.value(load).bits, f.value(*v).bits);
    let byte_width = |w: u16| w > 0 && w <= 128 && w.is_multiple_of(8);
    let mut delta = Difference {
        guards,
        ..Default::default()
    };
    if !byte_width(a)
        || !byte_width(b)
        || f.device_memory
        || delta.add(cx, *read, u64::MAX, &mut 24).is_none()
        || delta.add(cx, *write, 1, &mut 24).is_none()
    {
        return Relation::MayAlias;
    }
    let relation = delta.relation(a / 8, b / 8);
    // A strict subrange of a wider write. The displacement is store
    // minus load modulo 2^64. A complete cancellation is essential here.
    if cx.revision7
        && relation == Relation::Overlap
        && b > a
        && a <= 64
        && delta.terms.values().all(|&v| v == 0)
        && delta.offset.wrapping_neg() <= u64::from((b - a) / 8)
    {
        return Relation::Contained(delta.offset.wrapping_neg() as u16);
    }
    // Split only if a conditional term still matters after cancellation.
    if relation == Relation::MayAlias {
        for (atom, coefficient) in delta.terms {
            if coefficient != 0
                && let Atom::Value(id) = atom
                && let Op::Select { c, .. } = f.value(id).op
            {
                return Relation::Split(c);
            }
        }
    }
    relation
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disjoint_residues_and_wraparound() {
        let mut d = Difference::default();
        for (gap, expected) in [
            (0, Relation::Same),
            (7, Relation::Overlap),
            (8, Relation::Disjoint),
            (u64::MAX - 7, Relation::Disjoint),
            (u64::MAX - 6, Relation::Overlap),
        ] {
            d.offset = gap;
            assert_eq!(d.relation(8, 8), expected);
        }
        d.offset = 0;
        assert_eq!(d.relation(8, 4), Relation::Overlap);
        d.terms.insert(Atom::Value(1), 8);
        d.terms.insert(Atom::Value(2), 0u64.wrapping_sub(16));
        d.offset = 4;
        assert_eq!(d.relation(4, 4), Relation::Disjoint);
        assert_eq!(d.relation(4, 5), Relation::MayAlias);
        d.terms.insert(Atom::Value(3), 1);
        assert_eq!(d.relation(4, 4), Relation::MayAlias);
    }
}
