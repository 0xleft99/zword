//! VU0 macro instructions on the defined, nonfaulting path (VU User's
//! Manual 3.1, sections 3.1, 4 and 6). There is no microprogram running
//! concurrently under this assumption. The retained partial status also
//! covers availability, synchronization, pipeline hazards and alignment.

use super::vu_math::{ACC, I, MAC, Q, STATUS};
use super::{
    BinaryOp, Effect, Location, Value, address, binary, constant, extend, put, read, reg, scratch,
    slice, write,
};
use serde::{Deserialize, Serialize};

/// Pure VU0 operations. For masked writes the last input is the old
/// destination, omitted on a full write. Field x is the least significant
/// word of a vector and the most significant bit of the instruction mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum R5900VectorOp {
    Vf00,
    Move { mask: u8 },
    Rotate { mask: u8 },
    Abs { mask: u8 },
    FromInt { mask: u8 },
    ToInt { field: u8 },
}

use R5900VectorOp as Op;

/// VU0 register files are distinct from COP1 and the EE GPRs.
pub(crate) fn bits(root: &str) -> Option<u8> {
    match root {
        ACC => return Some(128),
        STATUS | MAC => return Some(16),
        I | Q => return Some(32),
        _ => (),
    }
    match root.strip_prefix("r5900_v")? {
        name if matches!(crate::ir::r5900_register_index(name, "f"), Some(1..=31)) => Some(128),
        name if matches!(crate::ir::r5900_register_index(name, "i"), Some(1..=15)) => Some(16),
        _ => None,
    }
}

impl Op {
    pub(crate) fn result_bits(self) -> u16 {
        if matches!(self, Self::ToInt { .. }) {
            16
        } else {
            128
        }
    }

    fn mask(self) -> Option<u8> {
        match self {
            Self::Move { mask }
            | Self::Rotate { mask }
            | Self::Abs { mask }
            | Self::FromInt { mask } => Some(mask),
            _ => None,
        }
    }

    pub(crate) fn mnemonic(self) -> String {
        let name = match self {
            Self::Vf00 => return "vf00".into(),
            Self::ToInt { field } => {
                return format!(
                    "vmtir_{}",
                    ["x", "y", "z", "w"]
                        .get(usize::from(field))
                        .unwrap_or(&"invalid")
                );
            }
            Self::Move { .. } => "vmove",
            Self::Rotate { .. } => "vmr32",
            Self::Abs { .. } => "vabs",
            Self::FromInt { .. } => "vmfir",
        };
        let fields = crate::r5900::vector_channels(self.mask().unwrap_or(0));
        format!("{name}_{fields}")
    }

    pub(crate) fn operand_bits(self) -> Option<&'static [u16]> {
        Some(match self {
            Self::Vf00 => &[],
            Self::ToInt { field: 0..=3 } => &[128],
            Self::ToInt { .. } => return None,
            _ => match (self.mask()?, matches!(self, Self::FromInt { .. })) {
                (15, true) => &[16],
                (15, false) => &[128],
                (1..=14, true) => &[16, 128],
                (1..=14, false) => &[128, 128],
                _ => return None,
            },
        })
    }

    pub(crate) fn valid_operands(self, operands: &[Value]) -> bool {
        let Some(widths) = self.operand_bits() else {
            return false;
        };
        widths.len() == operands.len()
            && operands
                .iter()
                .zip(widths)
                .enumerate()
                .all(|(i, (arg, &bits))| match arg {
                    Value::Constant { value: 0, bits: 16 } => bits == 16,
                    Value::R5900Vector {
                        op: Op::Vf00,
                        operands,
                    } => bits == 128 && i == 0 && operands.is_empty(),
                    Value::Read { location } => {
                        let Location::Register { slice } = &**location else {
                            return false;
                        };
                        slice.bits as u16 == bits
                            && slice.low_bit == 0
                            && if bits == 16 {
                                matches!(
                                    crate::ir::r5900_register_index(&slice.root, "r5900_vi"),
                                    Some(1..=15)
                                )
                            } else {
                                matches!(
                                    crate::ir::r5900_register_index(&slice.root, "r5900_vf"),
                                    Some(1..=31)
                                )
                            }
                    }
                    _ => false,
                })
    }

    pub(crate) fn evaluate(self, args: &[u128]) -> Option<u128> {
        if args.len() != self.operand_bits()?.len() {
            return None;
        }
        let x = match self {
            Self::Vf00 => return Some(0x3f80_0000u128 << 96),
            Self::ToInt { field } => return Some((args[0] >> (field * 32)) & 0xffff),
            Self::Move { .. } => args[0],
            Self::Rotate { .. } => args[0].rotate_right(32),
            Self::Abs { .. } => args[0] & 0x7fff_ffff_7fff_ffff_7fff_ffff_7fff_ffff,
            Self::FromInt { .. } => {
                u128::from(args[0] as i16 as u32) * 0x0000_0001_0000_0001_0000_0001_0000_0001
            }
        };
        let channels = self.mask()?;
        let mut selected = 0u128;
        for lane in 0..4 {
            if channels & (8 >> lane) != 0 {
                selected |= u128::from(u32::MAX) << (lane * 32);
            }
        }
        Some((x & selected) | (args.get(1).copied().unwrap_or(0) & !selected))
    }
}

pub(super) fn vf(n: u8) -> Location {
    scratch(&format!("r5900_vf{n}"), 128)
}

fn vi(n: u8) -> Location {
    scratch(&format!("r5900_vi{n}"), 16)
}

pub(super) fn vector(n: u8) -> Value {
    if n == 0 {
        Value::R5900Vector {
            op: Op::Vf00,
            operands: Vec::new(),
        }
    } else {
        read(vf(n))
    }
}

fn integer(n: u8) -> Value {
    if n == 0 { constant(0, 16) } else { read(vi(n)) }
}

fn set(n: u8, destination: fn(u8) -> Location, value: Value) -> Effect {
    if n == 0 {
        Effect::Nop
    } else {
        write(destination(n), value)
    }
}

/// The decoder has rejected reserved fields. Neither LQC2 nor SQC2
/// rounds addresses down like the EE's ordinary LQ/SQ do.
pub(super) fn lift(word: u32) -> Option<Effect> {
    let opcode = word >> 26;
    let mode = ((word >> 21) & 31) as u8;
    let t = ((word >> 16) & 31) as u8;
    let s = ((word >> 11) & 31) as u8;
    let d = ((word >> 6) & 31) as u8;
    if matches!(opcode, 0x36 | 0x3e) {
        let offset = word as i16;
        if mode == 0 && offset % 16 != 0 {
            return None;
        }
        let addr = address(mode, offset);
        if opcode == 0x36 && t == 0 {
            return Some(Effect::DiscardLoad {
                address: addr,
                bits: 128,
            });
        }
        let memory = Location::Memory {
            address: addr,
            bits: 128,
        };
        return Some(if opcode == 0x36 {
            write(vf(t), read(memory))
        } else {
            write(memory, vector(t))
        });
    }
    if opcode != 0x12 {
        return None;
    }
    if mode < 16 {
        // CCR16..31 are control and status registers with individual
        // side effects. The generic VI path cannot describe them.
        if word & 0x7ff > 1 {
            return None;
        }
        return Some(match mode {
            1 if t == 0 => Effect::Nop,
            1 => write(
                Location::Register {
                    slice: slice(t, 128),
                },
                vector(s),
            ),
            2 if s < 16 => put(t, extend(integer(s), 64, false)),
            2 if s == 16 => put(
                t,
                extend(
                    binary(
                        BinaryOp::And,
                        read(scratch(STATUS, 16)),
                        constant(0xfff, 16),
                        16,
                    ),
                    64,
                    false,
                ),
            ),
            2 if s == 17 => put(t, extend(read(scratch(MAC, 16)), 64, false)),
            2 if matches!(s, 21 | 22) => put(
                t,
                extend(read(scratch(if s == 21 { I } else { Q }, 32)), 64, true),
            ),
            6 if matches!(s, 21 | 22) => {
                write(scratch(if s == 21 { I } else { Q }, 32), reg(t, 32))
            }
            5 => set(s, vf, reg(t, 128)),
            6 if s < 16 => set(s, vi, reg(t, 16)),
            _ => return None,
        });
    }
    let mask = mode & 15;
    if mode == 16 && s < 16 && t < 16 {
        let op = match word & 63 {
            0x30 => Some(BinaryOp::Add),
            0x31 => Some(BinaryOp::Subtract),
            0x34 => Some(BinaryOp::And),
            0x35 => Some(BinaryOp::Or),
            0x32 => {
                let imm = i16::from((d << 3) as i8 >> 3);
                return Some(set(
                    t,
                    vi,
                    binary(
                        BinaryOp::Add,
                        integer(s),
                        constant(u64::from(imm as u16), 16),
                        16,
                    ),
                ));
            }
            _ => None,
        };
        if let Some(op) = op
            && d < 16
        {
            return Some(set(d, vi, binary(op, integer(s), integer(t), 16)));
        }
    }
    let op = match word & 0x7ff {
        0x2ff if word == 0x4a00_02ff => return Some(Effect::Nop),
        0x33c => Op::Move { mask },
        0x33d => Op::Rotate { mask },
        0x1fd => Op::Abs { mask },
        0x3fd if s < 16 => Op::FromInt { mask },
        0x3fc if t < 16 && mask < 4 => {
            let value = if s == 0 {
                // Each field of VF00 has a zero low halfword.
                constant(0, 16)
            } else {
                Value::R5900Vector {
                    op: Op::ToInt { field: mask },
                    operands: vec![vector(s)],
                }
            };
            return Some(set(t, vi, value));
        }
        _ => return None,
    };
    if t == 0 || mask == 0 {
        return Some(Effect::Nop);
    }
    let mut operands = vec![if matches!(op, Op::FromInt { .. }) {
        integer(s)
    } else {
        vector(s)
    }];
    if mask != 15 {
        operands.push(vector(t));
    }
    Some(write(vf(t), Value::R5900Vector { op, operands }))
}
