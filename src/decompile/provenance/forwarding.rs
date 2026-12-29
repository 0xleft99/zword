//! Pin literal XMM transfers even when neither call has a scalar type.
//! No inference about a floating return or a source-level parameter.
use super::Provenance;
use crate::ir::{CallConvention, FunctionIr, InstructionIr};
use iced_x86::{FlowControl, Instruction, Mnemonic, Register};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmmForward {
    /// Call after which the source bits were present in XMM0.
    pub producer: u64,
    pub copy: u64,
    /// Architectural XMM number at the consuming call.
    pub destination: u8,
    pub bits: u16,
    /// Bits actually rendered as a scalar or register argument at the consumer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown_input_bits: Option<u16>,
}

fn decode(raw: &InstructionIr) -> Option<Instruction> {
    let mut buf = [0; 15];
    let n = crate::ir::decode_hex_into(&raw.bytes, &mut buf)?;
    let i = crate::analysis::decode_x86(64, buf.get(..n)?, raw.address);
    (!i.is_invalid() && n == raw.size as usize && i.len() == n).then_some(i)
}

fn transfer(window: &[InstructionIr]) -> Option<(u64, bool, XmmForward)> {
    use FlowControl::{Call, IndirectBranch, IndirectCall, Next, UnconditionalBranch};
    use Mnemonic::*;
    let source = decode(window.first()?)?;
    if !matches!(source.flow_control(), Call | IndirectCall) {
        return None;
    }
    let mut next = source.next_ip();
    let mut copied = None;
    for raw in window.iter().skip(1).take(8) {
        if raw.address != next {
            return None;
        }
        let i = decode(raw)?;
        next = i.next_ip();
        match i.flow_control() {
            Call | IndirectCall => return Some((raw.address, false, copied?)),
            UnconditionalBranch | IndirectBranch => return Some((raw.address, true, copied?)),
            Next => {}
            _ => return None,
        }
        // Only allow instructions incapable of changing any XMM lane.
        let bits = match i.mnemonic() {
            Mov | Movzx | Movsx | Movsxd | Lea | Nop | Pop | Push | Add | Sub | Xor => continue,
            Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu => 128,
            Movsd => 64,
            Movss => 32,
            _ => return None,
        };
        if copied.is_some() || i.op_count() != 2 || i.op1_register() != Register::XMM0 {
            return None;
        }
        let destination = match i.op0_register() {
            Register::XMM1 => 1,
            Register::XMM2 => 2,
            Register::XMM3 => 3,
            _ => return None,
        };
        copied = Some(XmmForward {
            producer: source.ip(),
            copy: raw.address,
            destination,
            bits,
            shown_input_bits: None,
        });
    }
    None
}

impl Provenance {
    pub(in crate::decompile) fn record_xmm_forwarding(
        &mut self,
        ir: &FunctionIr,
        table: Option<&crate::decompile::calls::CallTable>,
    ) {
        if self.calls.len() < 2 {
            return;
        }
        let calls: BTreeMap<_, _> = self
            .calls
            .iter()
            .enumerate()
            .filter(|(_, c)| c.convention == Some(CallConvention::MicrosoftX64))
            .map(|(i, c)| ((c.address, c.tail), i))
            .collect();
        for block in &ir.blocks {
            for (start, i) in block.instructions.iter().enumerate() {
                if calls.contains_key(&(i.address, false))
                    && let Some((ip, tail, mut copy)) = transfer(&block.instructions[start..])
                    && let Some(&index) = calls.get(&(ip, tail))
                {
                    let n = usize::from(copy.destination);
                    if let Some(arg) = table
                        .and_then(|t| t.calls.get(index))
                        .and_then(|c| c.args.get(n))
                        && !arg.unknown
                        && let Some(lane) = arg.float
                        && self.calls[index]
                            .inputs
                            .as_ref()
                            .and_then(|inputs| inputs.positions.get(n))
                            .and_then(|input| input.register.as_deref())
                            == Some(["xmm0", "xmm1", "xmm2", "xmm3"][n])
                    {
                        use crate::decompile::calls::FloatLane;
                        let width = match lane {
                            FloatLane::Float => 32,
                            FloatLane::Double => 64,
                            FloatLane::Register => 128,
                        };
                        if width <= copy.bits {
                            copy.shown_input_bits = Some(width);
                        }
                    }
                    self.calls[index].xmm_forward = Some(Box::new(copy));
                }
            }
        }
    }
}
