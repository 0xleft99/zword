//! Follow the same instruction boundaries as the DOS analyzer. A near
//! pointer has no meaning outside its segment. Segment provenance never
//! crosses a call, an interrupt, or an incoming control-flow edge.

use super::{
    Image, Instruction, InstructionInfoFactory, OpAccess, OpKind, RefKind, Register, Scan,
};
use crate::analysis::{self, AnalysisProfile, DecodedInstruction, Limits};
use crate::dos::{self, Services, address};
use iced_x86::{FlowControl, Mnemonic};

pub(super) fn scan(scan: &mut Scan<'_>, image: &Image, info: &mut InstructionInfoFactory) -> bool {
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
    let com_entry = image.info.format == dos::COM
        && image.info.entry == Some(scan.start)
        && !graph
            .blocks
            .iter()
            .any(|b| b.successors.contains(&scan.start));
    if graph.instruction_count >= limits.max_instructions || graph.blocks.len() >= limits.max_blocks
    {
        scan.coverage.truncated_functions += 1;
    }
    for block in &graph.blocks {
        let mut state = DataSegments::new(com_entry && block.start == scan.start);
        let mut services = Services::default();
        for record in &block.instructions {
            let source = record.address;
            let bytes = record.bytes.as_slice();
            let size = bytes.len();
            scan.coverage.bytes_decoded += size as u64;
            scan.coverage.instructions_decoded += 1;
            if source < scan.start || source >= scan.end {
                continue;
            }
            let implied = image
                .dos_x87
                .then(|| dos::Emulated::from_record(record))
                .flatten();
            let insn = implied.map_or_else(
                || analysis::decode_x86(16, bytes, source),
                |e| e.instruction,
            );
            if insn.is_invalid() || (implied.is_none() && insn.len() != size) {
                scan.coverage.invalid_instructions += 1;
                break;
            }
            if let Some(t) = &record.jump_table
                && t.encoding == dos::switches::ENCODING
            {
                for row in &t.entries {
                    scan.data(RefKind::IndirectJumpSlot, source, row.entry_address, size);
                }
                for &target in &record.successors {
                    scan.transfer(RefKind::Jump, source, target, size);
                }
                continue;
            }
            let kind = match insn.flow_control() {
                FlowControl::Call => Some(RefKind::Call),
                FlowControl::UnconditionalBranch => Some(RefKind::Jump),
                FlowControl::ConditionalBranch => Some(RefKind::ConditionalBranch),
                _ => None,
            };
            if let Some(kind) = kind
                && let Some(target) = DecodedInstruction::X86(insn)
                    .direct_target(source)
                    .or_else(|| (size == 5).then(|| image.dos_far_target(source)).flatten())
            {
                scan.transfer(kind, source, target, size);
            }
            let relocated = image.dos_segment_word(source, size);
            if let Some(int) = services.observe(image, &insn, source)
                && int.vector == 0x21
                && let Some(ah) = int.ah
            {
                state.service(ah, |kind, addr| scan.data(kind, source, addr, size));
            }
            if relocated.is_some() {
                services = Services::default();
            } else if let Some((kind, target)) = state.memory(&insn, info) {
                scan.data(kind, source, target, size);
            }
            state.step(&insn, info, relocated);
        }
    }
    true
}

struct DataSegments {
    ds: Option<u16>,
    es: Option<u16>,
    dx: Option<u16>,
    bx: Option<u16>,
    cx: Option<u16>,
    si: Option<u16>,
    di: Option<u16>,
    pushed_cs: Option<u16>,
    // A segment value is proven only by a relocation or MOV r16,CS.
    segment_copy: Option<(Register, u16)>,
}

impl DataSegments {
    fn new(com_entry: bool) -> Self {
        let segment = com_entry.then_some(0);
        Self {
            ds: segment,
            es: segment,
            dx: None,
            bx: None,
            cx: None,
            si: None,
            di: None,
            pushed_cs: None,
            segment_copy: None,
        }
    }

    // Report uses of the pointer passed to DOS. A read from a file
    // writes the buffer. A write with CX=0 changes the file length and
    // need not read any buffer. Unknown lengths prove no access either.
    fn service(&self, ah: u8, mut emit: impl FnMut(RefKind, u64)) {
        use RefKind::{DataAddress, DataRead, DataReadWrite, DataWrite};
        let mut access = |kind, seg: Option<u16>, off: Option<u16>| {
            if let (Some(seg), Some(off)) = (seg, off) {
                emit(kind, address(seg, off));
            }
        };
        match ah {
            9 | 0x39..=0x3d | 0x41 | 0x43 | 0x4e | 0x5b => access(DataRead, self.ds, self.dx),
            0x0a | 0x5a => access(DataReadWrite, self.ds, self.dx),
            0x1a => access(DataAddress, self.ds, self.dx),
            0x3f | 0x40 if self.cx.is_some_and(|n| n != 0) => {
                access(
                    if ah == 0x3f { DataWrite } else { DataRead },
                    self.ds,
                    self.dx,
                );
            }
            0x47 => access(DataWrite, self.ds, self.si),
            0x4b => {
                access(DataRead, self.ds, self.dx);
                access(DataRead, self.es, self.bx);
            }
            0x56 => {
                access(DataRead, self.ds, self.dx);
                access(DataRead, self.es, self.di);
            }
            _ => {}
        }
    }

    fn offset(&mut self, register: Register) -> Option<&mut Option<u16>> {
        match register {
            Register::DX => Some(&mut self.dx),
            Register::BX => Some(&mut self.bx),
            Register::CX => Some(&mut self.cx),
            Register::SI => Some(&mut self.si),
            Register::DI => Some(&mut self.di),
            _ => None,
        }
    }

    fn memory(
        &self,
        insn: &Instruction,
        info: &mut InstructionInfoFactory,
    ) -> Option<(RefKind, u64)> {
        if insn.mnemonic() == Mnemonic::Lea || insn.memory_displ_size() != 2 {
            return None;
        }
        let disp = u16::try_from(super::x86_static_memory(insn)?).ok()?;
        let seg = match insn.memory_segment() {
            Register::CS => (insn.ip() >> 16) as u16,
            Register::DS => self.ds?,
            Register::ES => self.es?,
            _ => return None,
        };
        let kind = match insn.flow_control() {
            FlowControl::IndirectCall => RefKind::IndirectCallSlot,
            FlowControl::IndirectBranch => RefKind::IndirectJumpSlot,
            _ => match info
                .info(insn)
                .used_memory()
                .iter()
                .find(|m| {
                    m.base() == Register::None
                        && m.index() == Register::None
                        && m.segment() == insn.memory_segment()
                })?
                .access()
            {
                OpAccess::Read | OpAccess::CondRead => RefKind::DataRead,
                OpAccess::Write | OpAccess::CondWrite => RefKind::DataWrite,
                OpAccess::ReadWrite | OpAccess::ReadCondWrite => RefKind::DataReadWrite,
                _ => return None,
            },
        };
        Some((kind, address(seg, disp)))
    }

    fn step(
        &mut self,
        insn: &Instruction,
        info: &mut InstructionInfoFactory,
        relocated: Option<u64>,
    ) {
        if insn.flow_control() != FlowControl::Next {
            *self = Self::new(false);
            return;
        }
        let copied = self.segment_copy.take();
        let pushed = self.pushed_cs.take();
        for r in info.info(insn).used_registers() {
            if matches!(
                r.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            ) {
                match r.register() {
                    Register::DS => self.ds = None,
                    Register::ES => self.es = None,
                    reg if reg.full_register() == Register::RDX => self.dx = None,
                    reg if reg.full_register() == Register::RCX => self.cx = None,
                    reg if reg.full_register() == Register::RBX => self.bx = None,
                    reg if reg.full_register() == Register::RSI => self.si = None,
                    reg if reg.full_register() == Register::RDI => self.di = None,
                    _ => {}
                }
            }
        }
        if insn.op0_kind() != OpKind::Register {
            return;
        }
        let dest = insn.op0_register();
        if relocated.is_none() {
            match insn.mnemonic() {
                Mnemonic::Push if dest == Register::CS && insn.len() == 1 => {
                    self.pushed_cs = Some((insn.ip() >> 16) as u16);
                }
                Mnemonic::Pop if insn.len() == 1 && dest == Register::DS => self.ds = pushed,
                Mnemonic::Pop if insn.len() == 1 && dest == Register::ES => self.es = pushed,
                Mnemonic::Lea
                    if insn.memory_base() == Register::None
                        && insn.memory_index() == Register::None
                        && insn.memory_displ_size() == 2 =>
                {
                    if let Some(slot) = self.offset(dest) {
                        *slot = Some(insn.memory_displacement32() as u16);
                    }
                }
                _ => {}
            }
        }
        if insn.mnemonic() != Mnemonic::Mov {
            return;
        }
        match insn.op1_kind() {
            OpKind::Immediate16 if insn.len() == 3 && relocated == Some(insn.ip() + 1) => {
                self.segment_copy = Some((dest, insn.immediate16()))
            }
            OpKind::Immediate16 if relocated.is_none() => {
                if let Some(slot) = self.offset(dest) {
                    *slot = Some(insn.immediate16());
                }
            }
            OpKind::Register if relocated.is_none() => {
                let source = insn.op1_register();
                if source == Register::CS {
                    self.segment_copy = Some((dest, (insn.ip() >> 16) as u16));
                } else if let Some((reg, seg)) = copied
                    && reg == source
                {
                    match dest {
                        Register::DS => self.ds = Some(seg),
                        Register::ES => self.es = Some(seg),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}
