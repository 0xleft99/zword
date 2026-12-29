//! R5900 unaligned word and doubleword transfers. EE Core Instruction
//! Set Manual pp. 72–75, 80–83, 99–102 and 117–120. A single transfer
//! selects a contiguous run of bytes, even for an unaligned address.
//! A left/right pair need not be adjacent or ordered.
use crate::ir::R5900MergeOp;
use crate::ssa::Variable;
use std::collections::BTreeSet;

pub(crate) struct Transfer {
    pub address: u32,
    pub bits: u16,
    pub shift: u32,
    extend: bool,
}

impl Transfer {
    /// Only a transfer that actually loads bit 31 of a word replaces
    /// bits 63:32 by its sign. In particular an unaligned LWR preserves
    /// those bits, even when they differ from sign extension.
    pub(crate) fn merge(&self, previous: u64, loaded: u64) -> u64 {
        let mask = (u64::MAX >> (64 - self.bits)) << self.shift;
        let value = (previous & !mask) | (loaded << self.shift & mask);
        if self.extend {
            (value as i32 as i64) as u64
        } else {
            value
        }
    }
}

impl R5900MergeOp {
    pub(crate) fn mnemonic(self) -> &'static str {
        use R5900MergeOp::*;
        match self {
            Lwl => "lwl",
            Lwr => "lwr",
            Ldl => "ldl",
            Ldr => "ldr",
            Swl => "swl",
            Swr => "swr",
            Sdl => "sdl",
            Sdr => "sdr",
        }
    }

    pub(crate) fn store(self) -> bool {
        matches!(self, Self::Swl | Self::Swr | Self::Sdl | Self::Sdr)
    }

    pub(crate) fn transfer(self, base: u32, offset: i16) -> Transfer {
        use R5900MergeOp::*;
        let left = matches!(self, Lwl | Ldl | Swl | Sdl);
        let size = if matches!(self, Lwl | Lwr | Swl | Swr) {
            4
        } else {
            8
        };
        let at = base.wrapping_add_signed(i32::from(offset));
        let lane = at % size;
        let count = if left { lane + 1 } else { size - lane };
        Transfer {
            address: if left { at - lane } else { at },
            bits: (count * 8) as u16,
            shift: if left { (size - count) * 8 } else { 0 },
            extend: size == 4 && (left || lane == 0),
        }
    }

    pub(crate) fn access(
        self,
        base: u8,
        rt: u8,
        reads: &mut BTreeSet<Variable>,
    ) -> Option<Vec<Variable>> {
        if base >= 32 || rt >= 32 {
            return None;
        }
        let gpr = |index| Variable::Register {
            root: format!("r5900_r{index}"),
        };
        reads.insert(Variable::Memory);
        if base != 0 {
            reads.insert(gpr(base));
        }
        if rt != 0 {
            // A load can keep some old bytes, plus the whole upper 64 bits.
            reads.insert(gpr(rt));
        }
        Some(if self.store() {
            vec![Variable::Memory]
        } else if rt != 0 {
            vec![gpr(rt)]
        } else {
            Vec::new()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        constant, defined_domain_partial, extended, instruction, put, tests::record,
    };
    use crate::decompile::eval::{Event, Machine, check_refines, run_hir, run_ir};
    use crate::decompile::ssa_build::{self, BuildOptions, tests::function};
    use crate::ir::{Effect, IrBlock, LiftStatus, R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION};

    /// A byte-wise reference, with two signs of source data. It does
    /// not use the lifter's bit masks, byte counts or shifts.
    #[test]
    fn r5900_merges_touch_only_selected_bytes_at_every_alignment() {
        const SCHEMA: u32 = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        const INITIAL: u64 = 0x789a_bcde_8123_4567;
        for (opcode, width, left, store) in [
            (0x22, 4, true, false),
            (0x26, 4, false, false),
            (0x1a, 8, true, false),
            (0x1b, 8, false, false),
            (0x2a, 4, true, true),
            (0x2e, 4, false, true),
            (0x2c, 8, true, true),
            (0x2d, 8, false, true),
        ] {
            for lane in 0..width {
                // An address that wraps in 32-bit arithmetic. In every
                // case the backing aligned block starts at 0xfffffff8.
                let offset = lane as i16 - 9;
                let word = (opcode << 26) | (4 << 21) | (2 << 16) | u32::from(offset as u16);
                let access = record(word);
                assert_eq!(extended(&access, SCHEMA, false).status, LiftStatus::Opaque);
                let lifted = extended(&access, SCHEMA, true);
                assert!(defined_domain_partial(&lifted), "{word:#x}");
                let mut bad = lifted.clone();
                bad.bytes = record(word ^ 1).bytes.as_str().into();
                assert!(!defined_domain_partial(&bad));
                let mut setup = record(0);
                setup.address = access.address - 4;
                let mut end = record(0);
                end.address = access.address + 4;
                let mut ir = function(vec![IrBlock {
                    start: setup.address,
                    successors: vec![],
                    instructions: vec![
                        instruction(
                            &setup,
                            LiftStatus::Exact,
                            vec![put(4, constant(1, 64)), put(2, constant(INITIAL, 64))],
                        ),
                        lifted,
                        instruction(
                            &end,
                            LiftStatus::Exact,
                            vec![Effect::Return { stack_pop_bytes: 0 }],
                        ),
                    ],
                }]);
                ir.entry = setup.address;
                ir.schema_version = SCHEMA;
                let ssa = crate::ssa::build_ssa(&ir);
                let row = &ssa.blocks[0].instructions[1].effects[0];
                assert_eq!((row.reads.len(), row.writes.len()), (3, 1));
                let hir = ssa_build::build(
                    &ir,
                    &BuildOptions {
                        r5900_outputs: true,
                        observe_all_exits: true,
                        ..Default::default()
                    },
                )
                .unwrap()
                .function;
                for seed in [0, 1, 42, 12345] {
                    const START: u64 = 0xffff_fff8;
                    let pre = Machine::new(seed);
                    let mut bytes = (pre.load(START, 64).unwrap() as u64).to_le_bytes();
                    let mut reg = INITIAL.to_le_bytes();
                    let selected = if left { 0..lane + 1 } else { lane..width };
                    for mem in selected.clone() {
                        let n = if left {
                            width - 1 - (lane - mem)
                        } else {
                            mem - lane
                        };
                        if store {
                            bytes[mem] = reg[n];
                        } else {
                            reg[n] = bytes[mem];
                        }
                    }
                    if !store && width == 4 && (left || lane == 0) {
                        let sign = if reg[3] & 128 == 0 { 0 } else { 255 };
                        reg[4..].fill(sign);
                    }
                    let trace = run_ir(&ir, seed, 8).unwrap();
                    let high = pre.register("r5900_r2").unwrap() & (u128::MAX << 64);
                    assert_eq!(
                        trace.machine.register("r5900_r2"),
                        Some(high | u128::from(u64::from_le_bytes(reg))),
                        "{word:#x}"
                    );
                    assert_eq!(
                        trace.machine.load(START, 64),
                        Some(u128::from(u64::from_le_bytes(bytes)))
                    );
                    if store {
                        assert!(matches!(trace.events.as_slice(),
                            [Event::Store { address, bits, .. }] if *address == START + selected.start as u64
                                && *bits == selected.len() as u16 * 8));
                    } else {
                        assert!(trace.events.is_empty());
                    }
                    let rebuilt = run_hir(&hir, seed, 8).unwrap();
                    check_refines(&trace, &rebuilt).unwrap();
                }
            }
        }
    }
}
