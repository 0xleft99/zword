//! Constants agreed on by all incoming paths. An incomplete graph only
//! contributes local evidence. Calls and potentially aliasing writes
//! invalidate the affected facts. Writable RAM is never read as ROM.

use super::{
    Cpu, Insn,
    Operand::{self, *},
    mcs51,
};
use iced_x86::FlowControl;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct Known {
    pub a: Option<u8>,
    pub b: Option<u8>,
    pub x: Option<u8>,
    pub y: Option<u8>,
    dpl: Option<u8>,
    dph: Option<u8>,
    r: [Option<u8>; 8],
    pub binary: bool,
}

impl Known {
    pub fn dptr(&self) -> Option<u16> {
        Some(u16::from_le_bytes([self.dpl?, self.dph?]))
    }

    pub fn mos_address(&self, operand: Operand) -> Option<u64> {
        Some(match operand {
            Zp(byte) => u64::from(byte),
            Zpx(byte) => u64::from(byte.wrapping_add(self.x?)),
            Zpy(byte) => u64::from(byte.wrapping_add(self.y?)),
            Abs(address) => u64::from(address),
            AbsX(address) => u64::from(address.wrapping_add(u16::from(self.x?))),
            AbsY(address) => u64::from(address.wrapping_add(u16::from(self.y?))),
            _ => return None,
        })
    }

    pub fn mcs_address(&self, pc: u16, insn: Insn, op: Operand) -> Option<u64> {
        Some(match op {
            Direct(address) => mcs51::direct_address(address),
            Bit(bit) | NotBit(bit) => mcs51::direct_address(mcs51::bit_byte(bit)),
            AtDptr => mcs51::XDATA + u64::from(self.dptr()?),
            AtReg(n) if insn.name != "movx" => mcs51::IDATA + u64::from(self.r[usize::from(n)]?),
            // MOVX @Ri also depends on external page selection.
            AtADptr if insn.name == "movc" => {
                u64::from(self.dptr()?.wrapping_add(u16::from(self.a?)))
            }
            AtAPc => u64::from(
                pc.wrapping_add(u16::from(insn.len))
                    .wrapping_add(u16::from(self.a?)),
            ),
            _ => return None,
        })
    }

    fn value(&self, op: Operand) -> Option<u8> {
        match op {
            A | Direct(0xe0) => self.a,
            Direct(0xf0) => self.b,
            Imm(n) => Some(n),
            Reg(i) => self.r[usize::from(i)],
            Direct(0x82) => self.dpl,
            Direct(0x83) => self.dph,
            _ => None,
        }
    }

    fn set(&mut self, op: Operand, v: Option<u8>) {
        match op {
            A | Direct(0xe0) => self.a = v,
            Direct(0xf0) => self.b = v,
            Reg(i) => self.r[usize::from(i)] = v,
            Direct(0x82) => self.dpl = v,
            Direct(0x83) => self.dph = v,
            Direct(0x00..=0x1f | 0xd0) | AtReg(_) => self.r.fill(None),
            Bit(b) => self.set(Direct(mcs51::bit_byte(b)), None),
            _ => {}
        }
    }

    fn step_51(&mut self, insn: Insn) {
        let [dst, src, _] = insn.operands;
        match (insn.name, dst, src) {
            ("mov", Dptr, Word(n)) => {
                self.dpl = Some(n as u8);
                self.dph = Some((n >> 8) as u8);
            }
            ("inc", Dptr, _) => {
                let next = self.dptr().map(|n| n.wrapping_add(1));
                self.dpl = next.map(|n| n as u8);
                self.dph = next.map(|n| (n >> 8) as u8);
            }
            ("mov", _, _) => self.set(dst, self.value(src)),
            ("movx", A, _) | ("movc", _, _) => self.a = None,
            ("mul" | "div", _, _) => {
                self.a = None;
                self.b = None;
            }
            ("movx" | "nop", _, _) => {}
            ("clr", _, _) => self.set(dst, Some(0)),
            ("inc", _, _) => self.set(dst, self.value(dst).map(|x| x.wrapping_add(1))),
            ("dec", _, _) => self.set(dst, self.value(dst).map(|x| x.wrapping_sub(1))),
            ("xch" | "xchd", _, _) => {
                self.set(src, None);
                self.a = None;
            }
            ("push", _, _) => self.r.fill(None),
            _ => self.set(dst, None),
        }
    }

    /// A join can only forget a fact. Each slot can fall to unknown
    /// once per block, so loops converge without unfolding iterations.
    fn meet(&mut self, rhs: Self) {
        let keep = |left: &mut Option<u8>, right| {
            if *left != right {
                *left = None;
            }
        };
        keep(&mut self.a, rhs.a);
        keep(&mut self.b, rhs.b);
        keep(&mut self.x, rhs.x);
        keep(&mut self.y, rhs.y);
        keep(&mut self.dpl, rhs.dpl);
        keep(&mut self.dph, rhs.dph);
        for (left, right) in self.r.iter_mut().zip(rhs.r) {
            keep(left, right);
        }
        self.binary &= rhs.binary;
    }

    /// Return the incoming state of each block, keyed by its start.
    /// Ignore the solution entirely on an unverified edge or if the
    /// work bound is reached. Partial results could assert a constant
    /// before the last predecessor has been examined.
    pub(crate) fn incoming(
        graph: &crate::analysis::FunctionGraph,
        cpu: Cpu,
    ) -> std::collections::BTreeMap<u64, Self> {
        use crate::analysis::AnalysisStatus;
        use std::collections::{BTreeMap, VecDeque};
        let mut result = BTreeMap::new();
        if graph.status != AnalysisStatus::Complete
            || !(2..=4096).contains(&graph.blocks.len())
            || graph.instruction_count > 65536
        {
            return result;
        }
        let mut index = BTreeMap::new();
        for b in &graph.blocks {
            if b.start > 0xffff
                || b.instructions.is_empty()
                || b.successors.len() > 2
                || index.insert(b.start, b).is_some()
            {
                return result;
            }
        }
        let mut work = VecDeque::from([graph.entry]);
        result.insert(graph.entry, Self::default());
        let mut fuel = 65536usize * 16;
        while let Some(start) = work.pop_front() {
            let Some(block) = index.get(&start) else {
                return BTreeMap::new();
            };
            let mut state = result[&start];
            let mut pc = start;
            let mut destinations = [None, None];
            for (pos, record) in block.instructions.iter().enumerate() {
                if record.address != pc || fuel == 0 {
                    return BTreeMap::new();
                }
                fuel -= 1;
                let Some(i) = super::lift::instruction(cpu, record) else {
                    return BTreeMap::new();
                };
                pc = (pc + u64::from(i.len)) & 0xffff;
                let last = pos + 1 == block.instructions.len();
                match i.flow {
                    FlowControl::Next | FlowControl::Call => {
                        state.step(cpu, i);
                        if last {
                            destinations[0] = Some(pc);
                        }
                    }
                    FlowControl::ConditionalBranch if last => {
                        // Both outcomes of DJNZ decrement the destination.
                        // JBC may clear an addressable bit of A, B or PSW.
                        if matches!(i.name, "djnz" | "jbc") {
                            state.set(i.operands[0], None);
                        }
                        destinations = [Some(pc), i.target()];
                    }
                    FlowControl::UnconditionalBranch if last => destinations[0] = i.target(),
                    FlowControl::Return if last => {}
                    _ => return BTreeMap::new(),
                }
            }
            if !block
                .successors
                .iter()
                .all(|&to| destinations.contains(&Some(to)))
                || !destinations
                    .into_iter()
                    .flatten()
                    .all(|to| block.successors.contains(&to))
            {
                return BTreeMap::new();
            }
            for &target in &block.successors {
                if let Some(prior) = result.get_mut(&target) {
                    let old = *prior;
                    prior.meet(state);
                    if *prior == old {
                        continue;
                    }
                } else {
                    result.insert(target, state);
                }
                work.push_back(target);
            }
        }
        result
    }

    pub fn step(&mut self, cpu: Cpu, insn: Insn) {
        if insn.flow != FlowControl::Next {
            *self = Self::default();
            return;
        }
        if cpu == Cpu::I8051 {
            self.step_51(insn);
            return;
        }
        let arg = insn.operands[0];
        match insn.name {
            "lda" => self.a = self.value(arg),
            "ldx" => self.x = self.value(arg),
            "ldy" => self.y = self.value(arg),
            "tax" => self.x = self.a,
            "tay" => self.y = self.a,
            "txa" => self.a = self.x,
            "tya" => self.a = self.y,
            "inx" => self.x = self.x.map(|x| x.wrapping_add(1)),
            "iny" => self.y = self.y.map(|x| x.wrapping_add(1)),
            "dex" => self.x = self.x.map(|x| x.wrapping_sub(1)),
            "dey" => self.y = self.y.map(|x| x.wrapping_sub(1)),
            "cld" => self.binary = true,
            "sed" | "plp" => self.binary = false,
            "tsx" | "plx" => self.x = None,
            "ply" => self.y = None,
            "pla" | "adc" | "sbc" | "and" | "ora" | "eor" => self.a = None,
            _ if arg == A => self.a = None,
            _ => {}
        }
    }
}
