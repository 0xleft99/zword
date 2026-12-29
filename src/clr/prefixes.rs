//! Lexical constraints shared by the CIL transfer scanner and the renderer.
//! ECMA-335 III.2 and the .NET static virtual interface method augment.
use super::{ClrInstruction, is_cil_prefix};

#[derive(Clone, Copy, Default)]
pub(crate) struct Prefixes {
    pub(crate) volatile: bool,
    pub(crate) alignment: u8,
    pub(crate) readonly: bool,
    pub(crate) constrained: Option<u32>,
    pub(crate) unsupported: bool,
}

impl Prefixes {
    pub(crate) fn memory(self) -> bool {
        self.volatile || self.readonly || self.alignment != 0
    }

    /// Prefix rows only change the pending state. A consumer takes the
    /// whole chain exactly once, including when the consumer is illegal.
    pub(crate) fn step(&mut self, op: &ClrInstruction) -> Result<Self, &'static str> {
        if is_cil_prefix(op.opcode) {
            match op.opcode {
                0xfe12 => {
                    let Some(value @ (1 | 2 | 4)) = op.operand_value else {
                        return Err("unaligned. requires alignment 1, 2 or 4");
                    };
                    self.unsupported |= self.alignment != 0;
                    self.alignment = value as u8;
                }
                0xfe13 => {
                    self.unsupported |= self.volatile;
                    self.volatile = true;
                }
                0xfe16 => {
                    let Some(ty) = op.operand_value.and_then(|n| u32::try_from(n).ok()) else {
                        return Err("missing constrained. type token");
                    };
                    if !matches!(ty >> 24, 1 | 2 | 27) || ty & 0x00ff_ffff == 0 {
                        return Err("invalid constrained. type token");
                    }
                    self.unsupported |= self.constrained.is_some();
                    self.constrained = Some(ty);
                }
                0xfe1e => {
                    self.unsupported |= self.readonly;
                    self.readonly = true;
                }
                // tail. and no. still need additional semantic checks.
                _ => self.unsupported = true,
            }
            return Ok(Self::default());
        }
        let mut active = std::mem::take(self);
        if active.volatile || active.alignment != 0 {
            let indirect = matches!(
                op.opcode,
                0x46..=0x57 | 0x71 | 0x7b | 0x7d | 0x81 | 0xdf | 0xfe17 | 0xfe18
            );
            let static_field = matches!(op.opcode, 0x7e | 0x80);
            if active.alignment != 0 && !indirect {
                return Err("unaligned. requires an indirect memory access");
            }
            if !indirect && !static_field {
                return Err("volatile. requires a memory access");
            }
        }
        if active.readonly {
            match op.opcode {
                0x8f => {}
                // A call to an array's special Address method needs its
                // owner and signature checked before we can lower it.
                0x28 | 0x6f => active.unsupported = true,
                _ => return Err("readonly. requires ldelema or an array Address call"),
            }
        }
        if active.constrained.is_some() && !matches!(op.opcode, 0x28 | 0x6f | 0xfe06) {
            return Err("constrained. requires callvirt, call or ldftn");
        }
        Ok(active)
    }
}

#[cfg(test)]
mod tests {
    use super::super::ControlFlowBoundaries;

    #[test]
    fn placement_errors_are_recorded_independently_of_edge_pagination() {
        for bad in [
            &[0x00, 0x00, 0x2b, 1, 0x20, 0, 0, 0, 0, 0x2a][..], // into an operand
            &[0x00, 0xfe, 0x13, 0x4a, 0x2b, 0xfd, 0x2a],        // back to a consumer
            &[0x00, 0xfe, 0x12, 0, 0x4a, 0x2a],
            &[0x00, 0xfe, 0x13, 0x00, 0x2a],
            &[0x00, 0x45, 1, 0, 0, 0, 0xfa, 0xff, 0xff, 0xff, 0x2a],
            &[0x00, 0x2b, 1, 0x2a],
            &[0x00, 0x2b, 0x80, 0x2a],
            &[0x00, 0xfe, 0x13],
        ] {
            let scan = ControlFlowBoundaries::scan(bad, 0x200);
            assert!(scan.placement_error.is_some(), "{bad:02x?}");
            assert_eq!(scan.decoded_end, bad.len());
        }
        let valid = [0x00, 0x2b, 0, 0xfe, 0x13, 0xfe, 0x12, 2, 0x4a, 0x2a];
        let scan = ControlFlowBoundaries::scan(&valid, 0x200);
        assert!(scan.placement_error.is_none());
    }
}
