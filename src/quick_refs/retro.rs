//! Raw ROMs interleave tables and code. Follow reachable instructions
//! only. Explicit data addresses are useful even outside the supplied ROM.
use super::{Image, RefKind, Scan};
use crate::{
    analysis::{self, AnalysisProfile, Limits},
    retro::{Compact, Cpu, Insn, Known, Operand::*},
};
use iced_x86::FlowControl;

pub(super) fn scan(scan: &mut Scan<'_>, image: &Image, cpu: Cpu) -> bool {
    let size = scan.end.saturating_sub(scan.start).min(65536) as usize;
    if size == 0 {
        return false;
    }
    let limits = Limits {
        max_instructions: size,
        max_blocks: size.min(4096),
    };
    let Ok(code) =
        analysis::analyze_callee_code(image, scan.start, limits, AnalysisProfile::Current)
    else {
        return false;
    };
    let graph = code.to_lift();
    if graph.instruction_count >= limits.max_instructions || graph.blocks.len() >= limits.max_blocks
    {
        scan.coverage.truncated_functions += 1;
    }
    let incoming = Known::incoming(graph, cpu);
    for block in &graph.blocks {
        let mut known = incoming.get(&block.start).copied().unwrap_or_default();
        for record in &block.instructions {
            let pc = record.address;
            let bytes = record.bytes.as_slice();
            scan.coverage.bytes_decoded += bytes.len() as u64;
            scan.coverage.instructions_decoded += 1;
            let Some(insn) = Compact::decode(cpu, pc, bytes).insn() else {
                scan.coverage.invalid_instructions += 1;
                break;
            };
            if pc >= scan.start && pc < scan.end {
                if let Some(target) = insn.target() {
                    let kind = match insn.flow {
                        FlowControl::Call => RefKind::Call,
                        FlowControl::ConditionalBranch => RefKind::ConditionalBranch,
                        _ => RefKind::Jump,
                    };
                    scan.transfer(kind, pc, target, bytes.len());
                }
                if cpu == Cpu::I8051 {
                    mcs_data(scan, pc, insn, &known);
                } else {
                    mos_data(scan, pc, insn, &known);
                }
            }
            known.step(cpu, insn);
        }
    }
    true
}

fn mcs_data(scan: &mut Scan<'_>, pc: u64, insn: Insn, known: &Known) {
    use RefKind::{DataRead, DataReadWrite, DataWrite};
    for (index, &operand) in insn.operands.iter().enumerate() {
        let Some(address) = known.mcs_address(pc as u16, insn, operand) else {
            continue;
        };
        let kind = match insn.name {
            "xch" | "xchd" => DataReadWrite,
            _ if index > 0 => DataRead,
            "mov" | "movx" | "pop" | "clr" | "setb" => DataWrite,
            "jb" | "jnb" | "cjne" | "push" => DataRead,
            _ => DataReadWrite,
        };
        scan.push(kind, pc, address, usize::from(insn.len));
    }
}

fn mos_data(scan: &mut Scan<'_>, pc: u64, insn: Insn, known: &Known) {
    use RefKind::{DataRead, DataReadWrite, DataWrite, IndirectJumpSlot};
    let size = usize::from(insn.len);
    let arg = insn.operands[0];
    let pointer = match arg {
        IndY(n) | ZpInd(n) => Some(n),
        IndX(n) => known.x.map(|x| n.wrapping_add(x)),
        _ => None,
    };
    if let Some(low) = pointer {
        scan.push(DataRead, pc, u64::from(low), size);
        scan.push(DataRead, pc, u64::from(low.wrapping_add(1)), size);
    }
    if let Ind(addr) = arg {
        scan.push(IndirectJumpSlot, pc, u64::from(addr), size);
    } else if let AbsIndX(addr) = arg
        && let Some(x) = known.x
    {
        scan.push(
            IndirectJumpSlot,
            pc,
            u64::from(addr.wrapping_add(u16::from(x))),
            size,
        );
    }
    if let Some(address) = known.mos_address(arg) {
        let kind = match insn.name {
            "sta" | "stx" | "sty" | "stz" => DataWrite,
            "asl" | "lsr" | "rol" | "ror" | "inc" | "dec" | "tsb" | "trb" => DataReadWrite,
            n if n.starts_with("smb") || n.starts_with("rmb") => DataReadWrite,
            _ => DataRead,
        };
        scan.push(kind, pc, address, size);
    }
}
