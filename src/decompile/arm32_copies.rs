//! VFP registers used to copy memory in base-PCS ARM leaf functions.
//! AAPCS32 (Result Return) returns a word in r0 under the base PCS. A VFP register
//! used only for a load followed by a store of that very lane is scratch.
//! A hard-float return, an unknown image ABI or a second, unconsumed
//! write must retain the ordinary floating-point diagnostics.

use crate::ir::{BinaryOp, Effect, FunctionIr, LiftStatus, Location, RegisterSlice, Value};

fn loaded_word(value: &Value) -> bool {
    matches!(value,Value::Read{location} if matches!(location.as_ref(),Location::Memory{bits:32,..}))
}

fn stored_word(value: &Value, dst: &RegisterSlice, low: u8) -> bool {
    matches!(value, Value::Read{location} if matches!(location.as_ref(),
        Location::Register{slice} if slice.root==dst.root && slice.bits==32 && slice.low_bit==low))
}

/// Double transfers use two little-endian word loads and a StorePair.
/// Both halves have to be accounted for, in order.
fn copied_to(dst: &RegisterSlice, value: &Value, next: &[Effect]) -> bool {
    if dst.bits == 32 {
        return loaded_word(value)
            && matches!(next,[Effect::Write{
            destination:Location::Memory{bits:32,..},value,..}] if stored_word(value,dst,dst.low_bit));
    }
    let [
        Effect::StorePair {
            element_bits: 32,
            first,
            second,
            ..
        },
    ] = next
    else {
        return false;
    };
    let Value::Binary {
        op: BinaryOp::Or,
        left,
        right,
        bits: 64,
    } = value
    else {
        return false;
    };
    let Value::Binary {
        op: BinaryOp::ShiftLeft,
        left: high,
        right: shift,
        bits: 64,
    } = right.as_ref()
    else {
        return false;
    };
    dst.bits==64 && dst.low_bit==0 && matches!(shift.as_ref(),Value::Constant{value:32,bits:64})
        && [left,high].iter().all(|v|matches!(v.as_ref(),Value::Extend{value,bits:64,signed:false} if loaded_word(value)))
        && stored_word(first,dst,0) && stored_word(second,dst,32)
}

/// One bit per d0..d3. The predication layer already splits off the
/// guarded block. Do not pair across blocks, conditions or intervening
/// instructions. A proof failure affects only this optional refinement.
pub(super) fn stored_lanes(ir: &FunctionIr) -> u8 {
    if ir.blocks.len() > 512
        || ir.exact_count > 2048
        || ir.partial_count != 0
        || ir.opaque_count != 0
    {
        return 0;
    }
    let mut copied = 0u8;
    let mut other = 0u8;
    for block in &ir.blocks {
        for (index, row) in block.instructions.iter().enumerate() {
            if row.status != LiftStatus::Exact {
                return 0;
            }
            for effect in &row.effects {
                let (dst, value) = match effect {
                    Effect::Write {
                        destination: Location::Register { slice },
                        value,
                        ..
                    } => (slice, value),
                    Effect::Write {
                        destination: Location::Memory { .. },
                        ..
                    }
                    | Effect::Flags { .. }
                    | Effect::Arm32GuardedFlags { .. }
                    | Effect::Arm32Branch { .. }
                    | Effect::Branch { .. }
                    | Effect::Nop
                    | Effect::Arm32Return { .. }
                    | Effect::StorePair { .. } => continue,
                    _ => return 0,
                };
                let mask = match dst.root.as_str() {
                    "arm_d0" => 1,
                    "arm_d1" => 2,
                    "arm_d2" => 4,
                    "arm_d3" => 8,
                    _ => continue,
                };
                if row.effects.len() == 1
                    && let Some(next) = block.instructions.get(index + 1)
                    && row.address.checked_add(u64::from(row.size)) == Some(next.address)
                    && copied_to(dst, value, &next.effects)
                {
                    copied |= mask;
                } else {
                    other |= mask;
                }
            }
        }
    }
    copied & !other
}
