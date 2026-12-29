//! The Thumb encodings that form a data address relative to the PC.
//! Indexing and decompilation must use the same PC, including at an
//! instruction two bytes into a word. The pool load and ADR round PC
//! down to a word. ADD of the PC register does not.

use super::ArmMode;
use crate::image::Image;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Address {
    Direct(u32),
    Relative { base: u32, slot: u64 },
}

impl Address {
    pub(crate) fn resolve(self, read: impl FnOnce(u64) -> Option<u32>) -> Option<u64> {
        Some(u64::from(match self {
            Self::Direct(address) => address,
            Self::Relative { base, slot } => base.wrapping_add(read(slot)?),
        }))
    }
}

/// Only an unambiguous, aligned word of file-backed read-only code may
/// supply a displacement. A pending rebase changes a displacement too.
pub(crate) fn word(image: &Image, slot: u64) -> Option<u32> {
    if !slot.is_multiple_of(4) || !image.thumb_literal_bytes(slot, 4) {
        return None;
    }
    let mapped = image.read_mapped_bytes(slot, 4).ok()?;
    Some(u32::from_le_bytes(mapped.bytes.try_into().ok()?))
}

#[derive(Default)]
pub(crate) struct Tracker {
    // For each register the LDR literal slot and its instruction ordinal.
    registers: [Option<(u64, u32)>; 16],
    ordinal: u32,
    predicated: u8,
}

impl Tracker {
    /// Feed adjacent instructions, in order, resetting at block boundaries.
    /// A branch, a call, an IT block, or any instruction whose writes are
    /// not modelled here prevents pairing with an earlier load.
    pub(crate) fn step(&mut self, pc: u64, bytes: &[u8]) -> Option<Address> {
        self.ordinal = self.ordinal.wrapping_add(1);
        if self.predicated != 0 {
            self.predicated -= 1;
            return None;
        }
        let pc = u32::try_from(pc).ok()?;
        let base = pc.wrapping_add(4);
        let half = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
        let second = || Some(u16::from_le_bytes(bytes.get(2..4)?.try_into().ok()?));
        if let Some(slot) =
            crate::quick_refs::arm32_literal_pool(ArmMode::Thumb, bytes, u64::from(pc))
        {
            let rd = if bytes.len() == 2 {
                (half >> 8) & 7
            } else {
                second()? >> 12
            };
            if rd < 13 || rd == 14 {
                self.registers[usize::from(rd)] = Some((slot, self.ordinal));
                return None;
            }
        }
        match bytes.len() {
            // ADD (register) T2, Rm = PC. D:Rdn is both input and output.
            2 if half & 0xff78 == 0x4478 => {
                let rd = usize::from((half & 7) | (half >> 4 & 8));
                if rd != 15 && rd != 13 {
                    let (slot, last) = self.registers[rd].take()?;
                    return (self.ordinal.wrapping_sub(last) <= 16)
                        .then_some(Address::Relative { base, slot });
                }
            }
            // ADR T1.
            2 if half & 0xf800 == 0xa000 => {
                self.registers[usize::from(half >> 8 & 7)] = None;
                let offset = u32::from(half & 255) * 4;
                return Some(Address::Direct((base & !3).wrapping_add(offset)));
            }
            // ADR T2 (SUBW) and T3 (ADDW), i:imm3:imm8.
            4 if matches!(half & 0xfbff, 0xf20f | 0xf2af) && second()? & 0x8000 == 0 => {
                let next = second()?;
                let rd = usize::from(next >> 8 & 15);
                if rd != 13 && rd != 15 {
                    self.registers[rd] = None;
                    let offset =
                        u32::from((half >> 10 & 1) << 11 | (next >> 12 & 7) << 8 | (next & 255));
                    return Some(Address::Direct(if half & 0x80 != 0 {
                        (base & !3).wrapping_sub(offset)
                    } else {
                        (base & !3).wrapping_add(offset)
                    }));
                }
            }
            // MOV Rd, Rm, with no transfer of control. Never guess that a
            // value written by the move is another pool displacement.
            2 if half & 0xff00 == 0x4600 => {
                let rd = usize::from((half & 7) | (half >> 4 & 8));
                if rd != 15 {
                    self.registers[rd] = None;
                    return None;
                }
            }
            2 if half & 0xf800 == 0x2000 => {
                self.registers[usize::from(half >> 8 & 7)] = None;
                return None;
            }
            // MOV{S}.W (modified immediate), MOVW and MOVT. At -Oz
            // Clang can set a buffer size between a literal-pool load
            // and ADD of PC. Only the destination loses its evidence.
            4 if second()? & 0x8000 == 0 => {
                let next = second()?;
                let rd = usize::from(next >> 8 & 15);
                // ThumbExpandImm reserves a replicated zero byte.
                let imm12 = (half & 0x400) << 1 | (next & 0x7000) >> 4 | (next & 255);
                let modified = half & 0xfbef == 0xf04f && !matches!(imm12, 0x100 | 0x200 | 0x300);
                if !matches!(rd, 13 | 15) && (modified || matches!(half & 0xfbf0, 0xf240 | 0xf2c0))
                {
                    self.registers[rd] = None;
                    return None;
                }
            }
            2 if half == 0xbf00 => return None,
            2 if half & 0xff00 == 0xbf00 && half & 15 != 0 => {
                self.predicated = 4 - half.trailing_zeros() as u8;
            }
            _ => {}
        }
        self.registers.fill(None);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaved_displacements_use_the_pc_of_each_add() {
        let mut state = Tracker::default();
        for (at, half) in [
            (0x14ce, 0x4808_u16),
            (0x14d0, 0x4623),
            (0x14d2, 0x4a08),
            (0x14d4, 0x4908),
        ] {
            assert_eq!(state.step(at, &half.to_le_bytes()), None);
        }
        for (at, half, slot, expected) in [
            (0x14d6, 0x4478_u16, 0x14f0, 0x14da),
            (0x14d8, 0x447a, 0x14f4, 0x14dc),
            (0x14da, 0x4479, 0x14f8, 0x14de),
        ] {
            let address = state.step(at, &half.to_le_bytes()).unwrap();
            assert_eq!(
                address,
                Address::Relative {
                    base: expected,
                    slot
                }
            );
            assert_eq!(
                address.resolve(|_| Some(0x3c2_u32.wrapping_sub(expected))),
                Some(0x3c2)
            );
        }
        assert_eq!(state.step(0x14dc, &[0x78, 0x44]), None);
    }

    #[test]
    fn adr_and_wide_ldr_respect_alignment_and_subtraction() {
        let mut state = Tracker::default();
        assert_eq!(
            state.step(0x1002, &[3, 0xa0]),
            Some(Address::Direct(0x1010))
        );
        assert_eq!(
            state.step(0x1004, &[0x0f, 0xf2, 0x34, 0x21]),
            Some(Address::Direct(0x123c))
        );
        assert_eq!(
            state.step(0x1008, &[0xaf, 0xf2, 4, 0x02]),
            Some(Address::Direct(0x1008))
        );
        assert_eq!(state.step(0x100c, &[0x5f, 0xf8, 8, 0x80]), None);
        assert_eq!(
            state.step(0x1010, &[0xf8, 0x44]),
            Some(Address::Relative {
                base: 0x1014,
                slot: 0x1008
            })
        );
    }

    #[test]
    fn wide_moves_kill_only_the_overwritten_displacement() {
        for (first, second) in [
            (0xf44f_u16, 0x7180_u16), // mov.w r1, #256
            (0xf05f, 0x0104),         // movs.w r1, #4
            (0xf240, 0x0101),         // movw r1, #1
            (0xf2c0, 0x0101),         // movt r1, #1
        ] {
            let mut state = Tracker::default();
            state.step(0x1000, &[4, 0x48]);
            state.step(0x1002, &[4, 0x49]);
            let bytes = [first.to_le_bytes(), second.to_le_bytes()].concat();
            assert_eq!(state.step(0x1004, &bytes), None);
            assert_eq!(
                state.step(0x1008, &[0x78, 0x44]),
                Some(Address::Relative {
                    base: 0x100c,
                    slot: 0x1014
                })
            );
            assert_eq!(state.step(0x100a, &[0x79, 0x44]), None);
        }
    }

    #[test]
    fn clobbers_calls_branches_predication_and_distance_break_a_pair() {
        for kill in [
            &[0, 0x20][..],
            &[8, 0x46],
            &[0, 0xf0, 0, 0xf8],
            &[0, 0xe0],
            &[8, 0xbf],
            &[1, 0x30],
            &[0x4f, 0xf0, 0, 0x11],    // reserved immediate expansion, r1
            &[0x4f, 0xf4, 0x80, 0x7f], // writes PC
            &[0x4f, 0xf4, 0x80, 0x7d], // writes SP
            &[0x4f, 0xf4, 0x80, 0x70], // overwrites r0
        ] {
            let mut state = Tracker::default();
            state.step(0x1000, &[1, 0x48]);
            state.step(0x1002, kill);
            assert_eq!(state.step(0x1002 + kill.len() as u64, &[0x78, 0x44]), None);
        }
        let mut state = Tracker::default();
        state.step(0x1000, &[1, 0x48]);
        for n in 0..16 {
            state.step(0x1002 + n * 2, &[0, 0xbf]);
        }
        assert_eq!(state.step(0x1022, &[0x78, 0x44]), None);
    }
}
