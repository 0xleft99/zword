//! Small abstract domain for the two repeated scope-table scans.
//! All displacements below are Win64 ABI fields, relative to an argument or
//! to the first byte of the scope table (including its count).
use super::{Instruction, Mnemonic, OpKind, Register, Stage, require};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fact {
    Unknown,
    Original(Register),
    Stack(i32),
    Global(u64),
    Number(u32),
    Exception,
    Establisher,
    Context,
    Dispatcher,
    ExceptionCode,
    Flags,
    Control,
    Base,
    Target,
    SavedContext,
    Table,
    History,
    PcRva,
    TargetRva,
    Count,
    Cursor,
    Next,
    Twice,
    TwiceNext,
    Row(u8),
    Peer,
    TwicePeer,
    PeerRow(u8),
    HandlerVa,
    JumpVa,
    FilterResult,
    HelperResult,
    LowOne,
}
use Fact::*;

impl Fact {
    fn dword(self) -> Self {
        match self {
            Number(_) | Cursor | Count | Peer | Next | Row(_) | PeerRow(_) | ExceptionCode
            | FilterResult | HelperResult => self,
            _ => Unknown,
        }
    }
    fn derived(self, peer: bool) -> bool {
        if peer {
            matches!(self, Peer | TwicePeer | PeerRow(_))
        } else {
            matches!(
                self,
                Cursor | Twice | Next | TwiceNext | Row(_) | HandlerVa | JumpVa
            )
        }
    }
    fn plus(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Cursor, Cursor) => Some(Twice),
            (Next, Next) => Some(TwiceNext),
            (Peer, Peer) => Some(TwicePeer),
            (Base, Row(12)) | (Row(12), Base) => Some(HandlerVa),
            (Base, Row(16)) | (Row(16), Base) => Some(JumpVa),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Test {
    Compare(Fact, Fact),
    Mask(Fact, Fact),
}

const SAVED: [Register; 8] = [
    Register::RBX,
    Register::RBP,
    Register::RDI,
    Register::RSI,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Frame {
    regs: [Fact; 16],
    slots: BTreeMap<i32, Fact>,
    cursor: Option<Register>,
    pub(super) test: Option<Test>,
}

impl Frame {
    pub(super) fn entry() -> Self {
        use Register::{R8, R9, RCX, RDX, RSP};
        let mut frame = Self {
            regs: [Unknown; 16],
            slots: BTreeMap::new(),
            cursor: Option::None,
            test: Option::None,
        };
        for (r, value) in [
            (RCX, Exception),
            (RDX, Establisher),
            (R8, Context),
            (R9, Dispatcher),
            (RSP, Stack(0)),
        ] {
            frame.regs[r.number()] = value;
        }
        for r in SAVED {
            frame.regs[r.number()] = Original(r);
        }
        frame
    }
    pub(super) fn get(&self, r: Register) -> Fact {
        if !r.is_gpr() {
            return Unknown;
        }
        let src = self.regs[r.full_register().number()];
        if r.is_gpr64() {
            src
        } else if r.is_gpr32() {
            src.dword()
        } else {
            Unknown
        }
    }
    pub(super) fn sp(&self) -> Option<i32> {
        let Stack(pos) = self.get(Register::RSP) else {
            return None;
        };
        Some(pos)
    }
    pub(super) fn at(&self, pos: i32) -> Fact {
        self.slots.get(&pos).copied().unwrap_or(Unknown)
    }
    fn set(&mut self, r: Register, v: Fact) -> Option<()> {
        let value = if r.is_gpr64() {
            v
        } else if r.is_gpr32() {
            v.dword()
        } else if r == Register::CL && v == Number(1) {
            LowOne
        } else {
            return None;
        };
        if r.full_register() == Register::RSP {
            let Stack(pos) = value else { return None };
            require((-4096..=0).contains(&pos) && pos % 8 == 0)?;
        }
        self.regs[r.full_register().number()] = value;
        Some(())
    }
    fn store(&mut self, pos: i32, value: Fact) -> Option<()> {
        require(pos % 8 == 0 && pos != 0 && (self.sp()?..=32).contains(&pos))?;
        self.slots.insert(pos, value);
        Some(())
    }
    pub(super) fn join(&mut self, other: &Self) -> Option<bool> {
        require(self.cursor == other.cursor && self.sp()? == other.sp()?)?;
        let mut changed = false;
        for (old, src) in self.regs.iter_mut().zip(other.regs) {
            if *old != src && *old != Unknown {
                *old = Unknown;
                changed = true;
            }
        }
        let prev = self.slots.len();
        self.slots.retain(|k, v| other.slots.get(k) == Some(v));
        if self.test.is_some() && self.test != other.test {
            self.test = None;
            changed = true;
        }
        Some(changed || prev != self.slots.len())
    }
    pub(super) fn returning(&self, n: u32) -> Option<()> {
        require(
            self.sp()? == 0
                && self.get(Register::RAX) == Number(n)
                && SAVED.into_iter().all(|r| self.get(r) == Original(r)),
        )
    }
    pub(super) fn after_call(&mut self, filter: bool, sp: i32) {
        use Register::{R8, R9, R10, R11, RAX, RCX, RDX};
        for r in [RCX, RDX, R8, R9, R10, R11] {
            self.regs[r.number()] = Unknown;
        }
        self.regs[RAX.number()] = if filter { FilterResult } else { HelperResult };
        self.slots.retain(|k, _| *k >= sp + 32);
        self.test = None;
    }
    fn address(&self, i: &Instruction) -> Option<(Fact, i32)> {
        require(i.memory_base().is_gpr64())?;
        Some((
            self.get(i.memory_base()),
            i32::try_from(i.memory_displacement64() as i64).ok()?,
        ))
    }
    fn load(&self, i: &Instruction) -> Option<Fact> {
        let bytes = i.memory_size().size();
        if i.memory_base() == Register::RIP && bytes == 8 {
            return Some(Global(i.ip_rel_memory_address()));
        }
        let (base, off) = self.address(i)?;
        let index = i.memory_index();
        if index != Register::None {
            require(
                base == Table && bytes == 4 && index.is_gpr64() && i.memory_index_scale() == 8,
            )?;
            let (delta, peer) = match self.get(index) {
                Twice => (0, false),
                TwiceNext => (16, false),
                TwicePeer => (0, true),
                _ => return None,
            };
            let field = off.checked_add(delta)?;
            require(matches!(field, 4 | 8 | 12 | 16))?;
            return Some(if peer {
                PeerRow(field as u8)
            } else {
                Row(field as u8)
            });
        }
        Some(match (base, off, bytes) {
            (Exception, 0, 4) => ExceptionCode,
            (Exception, 4, 1) => Flags,
            (Dispatcher, 0, 8) => Control,
            (Dispatcher, 8, 8) => Base,
            (Dispatcher, 32, 8) => Target,
            (Dispatcher, 40, 8) => SavedContext,
            (Dispatcher, 56, 8) => Table,
            (Dispatcher, 64, 8) => History,
            (Dispatcher, 72, 4) => Cursor,
            (Table, 0, 4) => Count,
            (Stack(pos), off, 8) => self.at(pos.checked_add(off)?),
            _ => return None,
        })
    }
    fn source(&self, i: &Instruction, n: u32) -> Option<Fact> {
        match i.op_kind(n) {
            OpKind::Register => Some(self.get(i.op_register(n))),
            OpKind::Memory => self.load(i),
            OpKind::Immediate8
            | OpKind::Immediate32
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Some(Number(i.immediate(n) as u32)),
            _ => None,
        }
    }
    fn advance(&mut self, r: Register, stage: &mut Stage) -> Option<()> {
        let peer = match (self.get(r), *stage) {
            (Cursor, Stage::Advance(pass))
                if r.is_gpr32() && self.cursor == Some(r.full_register()) =>
            {
                *stage = Stage::Guard(pass);
                false
            }
            (Peer, Stage::OtherRows) if r.is_gpr32() => true,
            (Cursor, Stage::TerminationTest) if r.is_gpr64() => return self.set(r, Next),
            _ => return None,
        };
        for value in self.regs.iter_mut().chain(self.slots.values_mut()) {
            if value.derived(peer) {
                *value = Unknown;
            }
        }
        self.set(r, if peer { Peer } else { Cursor })
    }

    pub(super) fn step(&mut self, i: &Instruction, stage: &mut Stage) -> Option<()> {
        use Mnemonic::*;
        use Register::RSP;
        let r = i.op0_register();
        if i.rflags_modified() != 0 {
            self.test = None;
        }
        match i.mnemonic() {
            Nop => Some(()),
            Push if r.is_gpr64() => {
                let saved = self.get(r);
                let pos = self.sp()? - 8;
                self.set(RSP, Stack(pos))?;
                self.store(pos, saved)
            }
            Pop if r.is_gpr64() && r != RSP => {
                let pos = self.sp()?;
                let v = self.slots.remove(&pos)?;
                self.set(r, v)?;
                self.set(RSP, Stack(pos + 8))
            }
            Mov if i.op0_kind() == OpKind::Memory && i.memory_index() == Register::None => {
                let src = self.source(i, 1)?;
                match (self.address(i)?, i.memory_size().size()) {
                    ((Stack(base), disp), 8) => self.store(base.checked_add(disp)?, src),
                    ((Dispatcher, 72), 4) if src == Next && *stage == Stage::Finally => {
                        *stage = Stage::Updated;
                        Some(())
                    }
                    _ => None,
                }
            }
            Mov if r.is_gpr() => {
                let value = self.source(i, 1)?;
                if i.op1_kind() == OpKind::Memory && value == Cursor {
                    require(*stage == Stage::Entry && self.cursor.is_none() && r.is_gpr32())?;
                    self.cursor = Some(r.full_register());
                }
                self.set(r, value)
            }
            Lea if i.memory_index() == Register::None => {
                let v = if i.memory_base() == Register::RIP {
                    Unknown
                } else {
                    match self.address(i)? {
                        (Stack(pos), off) => {
                            Stack(pos.checked_add(off).filter(|p| (-4096..=32).contains(p))?)
                        }
                        (Cursor, 1) => Next,
                        _ => return None,
                    }
                };
                self.set(r, v)
            }
            Xor if r.is_gpr32() && r == i.op1_register() => self.set(
                r,
                if *stage == Stage::OtherRows {
                    Peer
                } else {
                    Number(0)
                },
            ),
            Inc => self.advance(r, stage),
            Add | Sub if r == RSP => {
                let Number(n) = self.source(i, 1)? else {
                    return None;
                };
                require(n <= 4096)?;
                let n = if i.mnemonic() == Add {
                    n as i32
                } else {
                    -(n as i32)
                };
                self.set(RSP, Stack(self.sp()? + n))
            }
            Add if r.is_gpr64() => self.set(r, self.get(r).plus(self.source(i, 1)?)?),
            Sub if r.is_gpr64() && self.source(i, 1)? == Base => self.set(
                r,
                match self.get(r) {
                    Control => PcRva,
                    Target => TargetRva,
                    _ => return None,
                },
            ),
            Test | Cmp => {
                let (a, b) = (self.source(i, 0)?, self.source(i, 1)?);
                self.test = Some(if i.mnemonic() == Test {
                    self::Test::Mask(a, b)
                } else {
                    self::Test::Compare(a, b)
                });
                Some(())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Pass, call};
    use super::*;
    use Register::{R8, R9, RCX, RDI, RDX, RSP};
    use iced_x86::{Decoder, DecoderOptions};

    #[test]
    fn unwind_needs_the_slot_and_all_six_values_on_every_path() {
        let i = Decoder::with_ip(
            64,
            &[0xff, 0x15, 0x20, 0, 0, 0],
            0x100,
            DecoderOptions::NONE,
        )
        .decode();
        let inputs = [
            (RCX, Establisher),
            (RDX, JumpVa),
            (R8, Exception),
            (R9, ExceptionCode),
        ];
        let mut frame = Frame::entry();
        frame.set(RSP, Stack(-56)).unwrap();
        for (r, value) in inputs {
            frame.set(r, value).unwrap();
        }
        frame.store(-24, SavedContext).unwrap();
        frame.store(-16, History).unwrap();
        let accept = |mut f: Frame, site| {
            call(&i, Stage::Accepted, &mut f, site) == Some(Stage::Advance(Pass::Dispatch))
        };
        assert!(accept(frame.clone(), 0x126));
        assert!(!accept(frame.clone(), 0x128));
        for arg in 0..6 {
            let mut other = frame.clone();
            if arg < 4 {
                other.set(inputs[arg].0, Unknown).unwrap();
            } else {
                other.store(-24 + 8 * (arg as i32 - 4), Unknown).unwrap();
            }
            let mut joined = frame.clone();
            assert!(joined.join(&other).unwrap());
            assert!(!accept(joined, 0x126), "unknown argument {arg}");
        }
    }

    #[test]
    fn both_row_stride_and_cursor_freshness_matter() {
        let mut frame = Frame::entry();
        frame.set(RDI, Cursor).unwrap();
        frame.cursor = Some(RDI);
        frame.set(RDX, Table).unwrap();
        frame.set(RCX, Twice).unwrap();
        let load = |sib| Decoder::new(64, &[0x8b, 0x44, sib, 0x0c], DecoderOptions::NONE).decode();
        assert_eq!(frame.load(&load(0xca)), Some(Row(12))); // [rdx + rcx*8 + 12]
        assert_eq!(frame.load(&load(0x8a)), None); // stride of 8 bytes, not 16
        let mut stage = Stage::Advance(Pass::Unwind);
        frame.advance(Register::EDI, &mut stage).unwrap();
        assert_eq!(stage, Stage::Guard(Pass::Unwind));
        assert_eq!(frame.load(&load(0xca)), None);
        assert!(frame.advance(Register::EDI, &mut stage).is_none());
    }
}
