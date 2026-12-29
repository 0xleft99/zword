//! Show the two memory states of one little-endian ARM32 STRD as a
//! doubleword in pseudocode. Keep the two stores in the line's replay and
//! preserve the two separate word stores for device memory.
use super::*;
use crate::ir::CallConvention::{Aapcs32, Aapcs32Vfp};

struct Word {
    store: ValueId,
    previous: ValueId,
    address: ValueId,
    value: ValueId,
    source: InsnIx,
}

impl Printer<'_> {
    fn arm_store_word(&self, node: &Node) -> Option<Word> {
        let Node::Stmt(Stmt::Effect { value, binds }) = node else {
            return None;
        };
        if !binds.is_empty()
            || self.condensed.is_quiet(*value)
            || self.function.memory_order(*value).is_some()
        {
            return None;
        }
        let store = self.function.value(*value);
        let Op::Store { mem_in, addr, v } = store.op else {
            return None;
        };
        let [source] = self.function.origins.members(store.origin) else {
            return None;
        };
        if self.function.origins.truncated(store.origin)
            || self.bits(v) != 32
            || self.bits(addr) != 32
            || self.function.observed_store(addr)
            || self.pointer_field(addr, 32).is_some()
            || self.pointer_member(addr, 32)
            || self.string_slot(addr, 32)
            || self.decls.argument_access(addr, 32).is_some()
        {
            return None;
        }
        Some(Word {
            store: *value,
            previous: mem_in,
            address: addr,
            value: v,
            source: *source,
        })
    }

    /// Require consecutive GPRs in the original pair and exactly the same
    /// entry values in HIR. Do not merge independent STRs, even adjacent
    /// ones. A writeback or an additional effect also keeps both lines.
    fn arm_strd(&self, nodes: &[Node]) -> Option<(Word, Word)> {
        if !self.revision_1 || !matches!(self.summary.convention, Some(Aapcs32 | Aapcs32Vfp)) {
            return None;
        }
        let [a, b, ..] = nodes else { return None };
        let low = self.arm_store_word(a)?;
        let high = self.arm_store_word(b)?;
        if high.source != low.source || high.previous != low.store {
            return None;
        }
        let insn = super::super::original_instruction(self.ir, self.function, low.source)?;
        if insn.status != LiftStatus::Exact || insn.size != 4 || insn.bytes.as_str().len() != 8 {
            return None;
        }
        let (first, second) = match insn.effects.as_slice() {
            [
                Effect::StorePair {
                    element_bits: 32,
                    first,
                    second,
                    ..
                },
            ] => (first, second.as_ref()),
            [Effect::StoreWords32 { values, .. }] => {
                // A32 uses StoreWords32 for both STRD and STM. Require
                // an unconditional STRD with immediate offset, no writeback.
                let word = u32::from_str_radix(insn.bytes.as_str(), 16)
                    .ok()?
                    .swap_bytes();
                let [first, second] = values.as_slice() else {
                    return None;
                };
                if word & 0xff70_00f0 != 0xe140_00f0 {
                    return None;
                }
                (first, second)
            }
            _ => return None,
        };
        let incoming = |value: &IrValue, id| {
            let IrValue::Read { location } = value else {
                return None;
            };
            let Location::Register { slice } = &**location else {
                return None;
            };
            let Op::LiveIn(var) = self.function.value(id).op else {
                return None;
            };
            let n = slice.root.strip_prefix("arm_r")?.parse::<u8>().ok()?;
            (n <= 12
                && slice.low_bit == 0
                && slice.bits == 32
                && self.function.var_is(var, &slice.root)
                && matches!(
                    self.decls.param(var),
                    None | Some(super::super::inferred_types::Decl::Uint(_))
                ))
            .then_some(n)
        };
        let r = incoming(first, low.value)?;
        if r & 1 != 0 || incoming(second, high.value)? != r + 1 {
            return None;
        }
        let (base, offset) = self.base_offset(low.address);
        let (other, second_offset) = self.base_offset(high.address);
        if !matches!(self.function.value(base).op, Op::LiveIn(_))
            || !self.same_base(base, other)
            || second_offset != offset.checked_add(4)?
        {
            return None;
        }
        Some((low, high))
    }

    pub(super) fn paired_arm_store(&mut self, indent: usize, nodes: &[Node]) -> bool {
        let Some((low, high)) = self.arm_strd(nodes) else {
            return false;
        };
        let mut line = self.line(indent);
        self.dereference(&mut line, low.store, 64, low.address);
        line.text.push_str(" = ");
        self.operand(&mut line, low.value, OR + 1);
        line.text.push_str(" | (");
        self.cast(&mut line, high.value, "uint64_t");
        self.operand(&mut line, high.value, UNARY);
        line.text.push_str(" << ");
        let source = self.function.value(high.store);
        self.token(
            &mut line,
            "32",
            TokenKind::Literal,
            source.origin,
            source.basis,
        );
        line.text.push_str(");");
        self.cite(&mut line, high.address);
        self.push_stores(line, &nodes[..2]);
        true
    }
}
