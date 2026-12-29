//! Evidence for a statically linked x64 FH3 handler without a symbol.
//!
//! The handler ABI and DISPATCHER_CONTEXT come from Microsoft's x64
//! exception-handling contract. The recognition rule was derived from a
//! locally compiled /EHsc /MT /d2FH4- fixture and the linker's map.
//! No byte signature, section layout, target RVA or binary name is used.
//!
//! Follow a straight-line adapter with the four original arguments.
//! Prove how the fifth argument of its final call is formed, check the
//! associated helper and the dispatcher's exception and version tests,
//! then require valid immutable FH3 tables separately for each owner.
//! This is a structural identification. Conformance of the CRT found
//! this way is an assumption, as stated in the graph's provenance.
use super::ScopeEvidence;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::BTreeMap;

pub(super) const PROVENANCE: &str = "a local handler with an x64 FH3 adapter and C++ dispatch checks. Assumes MSVC FH3 runtime behavior. Handler data checked per owner";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Original(Register),
    Stack(i32),
    Base,
    ExceptionBase,
    Thread,
    Data,
    InfoRva,
    Info,
    Zero,
    Outcome,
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

type Slots = BTreeMap<i32, (u32, Source)>;
struct Adapter {
    regs: BTreeMap<Register, Source>,
    slots: Slots,
    thread: Slots,
    getter: Option<u64>,
    visits: usize,
    dispatch: Option<u64>,
}
fn require(test: bool) -> Option<()> {
    test.then_some(())
}

impl Adapter {
    fn new() -> Self {
        let mut regs: BTreeMap<_, _> = SAVED
            .into_iter()
            .chain([Register::RCX, Register::RDX, Register::R8, Register::R9])
            .map(|r| (r, Source::Original(r)))
            .collect();
        regs.insert(Register::RSP, Source::Stack(0));
        Self {
            regs,
            slots: Slots::new(),
            thread: Slots::new(),
            getter: None,
            visits: 0,
            dispatch: None,
        }
    }
    fn reg(&self, reg: Register) -> Option<Source> {
        self.regs.get(&reg).copied()
    }
    fn sp(&self) -> Option<i32> {
        let Source::Stack(n) = self.reg(Register::RSP)? else {
            return None;
        };
        Some(n)
    }
    fn position(&self, i: &Instruction) -> Option<(Source, i32)> {
        require(
            i.memory_index() == Register::None
                && i.memory_base().is_gpr64()
                && !i.has_segment_prefix(),
        )?;
        let base = self.reg(i.memory_base())?;
        let disp = i32::try_from(i.memory_displacement64() as i64).ok()?;
        Some((base, disp))
    }
    fn slot(&self, off: i32, size: u32) -> Option<Source> {
        let &(len, value) = self.slots.get(&off)?;
        (size == len).then_some(value)
    }
    fn load(&self, i: &Instruction, bits: u32) -> Option<Source> {
        use Source::*;
        match (self.position(i)?, bits) {
            ((Original(Register::R9), 8), 64) => Some(Base),
            ((Original(Register::RCX), 56), 64) => Some(ExceptionBase),
            ((Original(Register::R9), 56), 64) => Some(Data),
            ((Data, 0), 32) => Some(InfoRva),
            ((Thread, n), 64) => self.thread.get(&n).map(|&(_, value)| value),
            ((Stack(n), off), _) => self.slot(n.checked_add(off)?, bits / 8),
            _ => None,
        }
    }
    fn store(&mut self, off: i32, len: u32, src: Source) -> Option<()> {
        // No write over the return address or outside this frame
        // and its incoming home area. A partial overlap invalidates the
        // old binding, even when an instruction later reloads more bytes.
        let end = off.checked_add(len as i32)?;
        require(off >= self.sp()? && end <= 40 && (end <= 0 || off >= 8))?;
        self.slots
            .retain(|&p, (n, _)| p + (*n as i32) <= off || p >= end);
        self.slots.insert(off, (len, src));
        Some(())
    }
    fn write(&mut self, i: &Instruction, len: u32, src: Source) -> Option<()> {
        match self.position(i)? {
            (Source::Stack(n), off) => self.store(n.checked_add(off)?, len, src),
            (Source::Thread, off)
                if len == 8
                    && (0..=504).contains(&off)
                    && off % 8 == 0
                    && matches!(src, Source::Base | Source::ExceptionBase) =>
            {
                require(self.thread.insert(off, (len, src)).is_none())?;
                Some(())
            }
            _ => None,
        }
    }
    fn move_value(&mut self, i: &Instruction) -> Option<()> {
        let dst = i.op0_register();
        let size = if i.op0_kind() == OpKind::Memory {
            i.memory_size().size()
        } else {
            dst.size()
        };
        require(matches!(size, 1 | 4 | 8))?;
        let value = match i.op1_kind() {
            OpKind::Register => {
                let r = i.op1_register();
                let v = self.reg(r.full_register())?;
                require(r.is_gpr64() || v == Source::Zero && (r.is_gpr32() || r.is_gpr8()))?;
                v
            }
            OpKind::Memory => self.load(i, 8 * size as u32)?,
            OpKind::Immediate8 | OpKind::Immediate32 | OpKind::Immediate32to64
                if i.immediate(1) == 0 =>
            {
                Source::Zero
            }
            _ => return None,
        };
        if i.op0_kind() == OpKind::Memory {
            self.write(i, size as u32, value)
        } else {
            require(
                (dst.is_gpr64() || dst.is_gpr32()) && dst != Register::RSP && dst != Register::ESP,
            )?;
            self.regs.insert(dst.full_register(), value);
            Some(())
        }
    }
    fn call(&mut self, i: &Instruction) -> Option<()> {
        use Source::*;
        let sp = self.sp()?;
        require(
            i.op0_kind() == OpKind::NearBranch64
                && sp <= -32
                && sp.rem_euclid(16) == 8
                && self.dispatch.is_none(),
        )?;
        let target = i.near_branch_target();
        let result = if self.visits < 3 {
            require(self.getter.is_none_or(|a| a == target))?;
            self.getter = Some(target);
            self.visits += 1;
            Thread
        } else {
            let Stack(frame) = self.reg(Register::RDX)? else {
                return None;
            };
            require(
                self.getter != Some(target)
                    && frame >= sp + 32
                    && self.slot(frame, 8) == Some(Original(Register::RDX))
                    && [Register::RCX, Register::R8, Register::R9]
                        .into_iter()
                        .all(|r| self.reg(r) == Some(Original(r)))
                    && self.slot(sp + 32, 8) == Some(Info)
                    && self.slot(sp + 40, 4) == Some(Zero)
                    && self.slot(sp + 48, 8) == Some(Zero)
                    && self.slot(sp + 56, 1) == Some(Zero)
                    && self.thread.len() == 2
                    && self.thread.iter().any(|(&off, &(_, v))| {
                        v == Base && self.thread.get(&(off + 8)) == Some(&(8, ExceptionBase))
                    }),
            )?;
            self.dispatch = Some(target);
            Outcome
        };
        self.slots.retain(|&at, _| at >= sp + 32);
        self.regs
            .retain(|&reg, _| reg == Register::RSP || SAVED.contains(&reg));
        self.regs.insert(Register::RAX, result);
        Some(())
    }

    fn step(&mut self, i: &Instruction) -> Option<()> {
        use Mnemonic::*;
        use Source::*;
        let a = i.op0_register();
        let b = i.op1_register();
        let sp = self.sp()?;
        match i.mnemonic() {
            Endbr64 | Nop => {}
            Mov => self.move_value(i)?,
            Lea if a.is_gpr64() && a != Register::RSP => {
                let (Stack(base), off) = self.position(i)? else {
                    return None;
                };
                self.regs.insert(a, Stack(base.checked_add(off)?));
            }
            Push if SAVED.contains(&a) => {
                self.regs.insert(Register::RSP, Stack(sp - 8));
                self.store(sp - 8, 8, self.reg(a)?)?;
            }
            Pop if SAVED.contains(&a) => {
                self.regs.insert(a, self.slot(sp, 8)?);
                self.slots.remove(&sp);
                self.regs.insert(Register::RSP, Stack(sp + 8));
            }
            Add | Sub
                if a == Register::RSP
                    && matches!(
                        i.op1_kind(),
                        OpKind::Immediate8to64 | OpKind::Immediate32to64
                    ) =>
            {
                let diff = i32::try_from(i.immediate(1)).ok()?;
                require((8..=512).contains(&diff) && diff % 8 == 0)?;
                let updated = if i.mnemonic() == Add {
                    sp + diff
                } else {
                    sp - diff
                };
                require((-1024..=0).contains(&updated))?;
                self.slots.retain(|&at, _| at >= updated);
                self.regs.insert(a, Stack(updated));
            }
            Xor if a == b
                && (a.is_gpr32() || a.is_gpr64())
                && a.full_register() != Register::RSP =>
            {
                self.regs.insert(a.full_register(), Zero);
            }
            Add if a.is_gpr64() && a != Register::RSP => {
                let x = self.reg(a)?;
                let y = if i.op1_kind() == OpKind::Memory {
                    self.load(i, 64)?
                } else {
                    self.reg(b)?
                };
                require(matches!((x, y), (InfoRva, Base) | (Base, InfoRva)))?;
                self.regs.insert(a, Info);
            }
            Call => self.call(i)?,
            _ => return None,
        }
        Some(())
    }
}

fn adapter(code: &[u8], rva: u64) -> Option<(u64, u64)> {
    let decoder = Decoder::with_ip(64, code, rva, DecoderOptions::NONE);
    let mut state = Adapter::new();
    for i in decoder {
        if i.is_invalid() || i.has_lock_prefix() || i.has_segment_prefix() {
            return None;
        }
        if i.mnemonic() == Mnemonic::Ret {
            require(
                i.op_count() == 0
                    && i.next_ip() == rva.checked_add(code.len() as u64)?
                    && state.sp() == Some(0)
                    && state.reg(Register::RAX) == Some(Source::Outcome)
                    && SAVED
                        .iter()
                        .all(|&r| state.reg(r) == Some(Source::Original(r))),
            )?;
            return Some((state.getter?, state.dispatch?));
        }
        state.step(&i)?;
    }
    None
}

// A dispatcher processes a C++ exception code, masks the function
// information version, checks supported versions and consults state,
// try-count and flag fields. Count only decoded, reachable operations.
// In particular constants in unreachable padding are not evidence.
fn dispatcher(code: &[u8], rva: u64, getter: u64) -> Option<()> {
    let mut pending = vec![rva];
    let mut starts = BTreeMap::<u64, u64>::new();
    let mut cmp = std::collections::BTreeSet::new();
    let mut fields = BTreeMap::<Register, u8>::new();
    let (mut mask, mut calls_getter, mut returns) = (false, false, false);
    while let Some(ip) = pending.pop() {
        if starts.contains_key(&ip) {
            continue;
        }
        if starts.len() >= 768 {
            return None;
        }
        let start = usize::try_from(ip.checked_sub(rva)?).ok()?;
        let i = Decoder::with_ip(64, code.get(start..)?, ip, DecoderOptions::NONE).decode();
        require(!i.is_invalid() && !i.has_lock_prefix())?;
        if let Some((_, end)) = starts.range(..ip).next_back() {
            require(*end <= ip)?;
        }
        require(starts.range(ip..i.next_ip()).next().is_none())?;
        starts.insert(ip, i.next_ip());
        match i.flow_control() {
            FlowControl::Return if i.mnemonic() == Mnemonic::Ret => {
                returns = true;
                continue;
            }
            FlowControl::Interrupt if i.mnemonic() == Mnemonic::Int3 => continue,
            FlowControl::Call if i.op0_kind() == OpKind::NearBranch64 => {
                calls_getter |= i.near_branch_target() == getter;
            }
            // A call through an image slot can return to the next
            // instruction. Its destination supplies no positive evidence.
            // Never give an indirect *jump* a fallthrough.
            FlowControl::IndirectCall
                if i.is_ip_rel_memory_operand() && i.memory_size().size() == 8 => {}
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                if i.op0_kind() == OpKind::NearBranch64 =>
            {
                pending.push(i.near_branch_target());
                if i.flow_control() == FlowControl::UnconditionalBranch {
                    continue;
                }
            }
            FlowControl::Next => {}
            _ => return None,
        }
        let conditional = || {
            Decoder::with_ip(
                64,
                &code[start + i.len()..],
                i.next_ip(),
                DecoderOptions::NONE,
            )
            .decode()
            .flow_control()
                == FlowControl::ConditionalBranch
        };
        if matches!(i.op1_kind(), OpKind::Immediate32 | OpKind::Immediate32to64) {
            let k = i.immediate32();
            if i.mnemonic() == Mnemonic::Cmp && (k == 0x1993_0520 || conditional()) {
                cmp.insert(k);
            }
            if matches!(i.mnemonic(), Mnemonic::And | Mnemonic::Mov) && k == 0x1fff_ffff {
                mask = true;
            }
        }
        if i.memory_base().is_gpr64()
            && i.memory_index() == Register::None
            && i.op0_kind() == OpKind::Memory
            && !i.has_segment_prefix()
        {
            let seen = match (
                i.mnemonic(),
                i.memory_displacement64(),
                i.memory_size().size(),
            ) {
                (Mnemonic::Cmp, 4, 4) => 1,
                (Mnemonic::Cmp, 12, 4) => 2,
                (Mnemonic::Test, 36, 1) => 4,
                _ => 0,
            };
            if seen != 0 && conditional() {
                *fields.entry(i.memory_base()).or_default() |= seen;
            }
        }
        pending.push(i.next_ip());
    }
    require(
        returns
            && calls_getter
            && mask
            && fields.values().any(|&bits| bits == 7)
            && [0xe06d_7363, 0x1993_0520, 0x1993_0521, 0x1993_0522]
                .iter()
                .all(|x| cmp.contains(x)),
    )
}

pub(super) fn prove<'a>(
    rva: u64,
    base: u64,
    read: impl Fn(u64, u64) -> Option<(u64, &'a [u8])>,
    size: impl Fn(u64) -> Option<u64>,
) -> Option<Vec<ScopeEvidence>> {
    // Each bounded code extent is original executable data outside
    // loader writes. Keep every relied-on byte in replayable chunks.
    let mut evidence = Vec::new();
    let mut code = |at: u64, n: u64| {
        let (offset, bytes) = read(at, n)?;
        require(bytes.len() as u64 == n)?;
        for (k, chunk) in bytes.chunks(256).enumerate() {
            let delta = k as u64 * 256;
            evidence.push(ScopeEvidence {
                address: base.checked_add(at)?.checked_add(delta)?,
                file_offset: offset.checked_add(delta)?,
                bytes: chunk.to_vec(),
            });
        }
        Some(bytes)
    };
    let length = size(rva)?;
    require((48..=256).contains(&length))?;
    let (getter, mut target) = adapter(code(rva, length)?, rva)?;
    require(getter != rva && target != rva)?;
    let getter_size = size(getter)?;
    require((4..=256).contains(&getter_size))?;
    let helper = code(getter, getter_size)?;
    let mut call = false;
    let mut ret = false;
    for i in Decoder::with_ip(64, helper, getter, DecoderOptions::NONE) {
        require(!i.is_invalid())?;
        call |= i.flow_control() == FlowControl::Call;
        ret |= i.mnemonic() == Mnemonic::Ret && call;
    }
    require(ret)?;
    if size(target).is_none() {
        // A frameless veneer can tail-jump to the common dispatcher.
        let jmp = Decoder::with_ip(64, code(target, 5)?, target, DecoderOptions::NONE).decode();
        require(
            jmp.mnemonic() == Mnemonic::Jmp
                && jmp.op0_kind() == OpKind::NearBranch64
                && jmp.len() == 5,
        )?;
        target = jmp.near_branch_target();
    }
    let n = size(target)?;
    require(target != rva && target != getter && (96..=2048).contains(&n))?;
    dispatcher(code(target, n)?, target, getter)?;
    Some(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    // Independent synthetic adapter. Spill arguments to frame slots
    // and use R10/R11 as scratch registers.
    const ENTRY: &[u8] = &[
        0x48, 0x83, 0xec, 0x78, // sub rsp, 0x78
        0x48, 0x89, 0x4c, 0x24, 0x40, // mov [rsp+64], rcx
        0x48, 0x89, 0x54, 0x24, 0x48, // mov [rsp+72], rdx
        0x4c, 0x89, 0x44, 0x24, 0x50, // mov [rsp+80], r8
        0x4c, 0x89, 0x4c, 0x24, 0x58, // mov [rsp+88], r9
        0xe8, 0xe3, 0x03, 0x00, 0x00, // call 0x1400
        0x4c, 0x8b, 0x54, 0x24, 0x58, // mov r10,[rsp+88]
        0x4d, 0x8b, 0x5a, 0x08, // mov r11,[r10+8]
        0x4c, 0x89, 0x58, 0x20, // mov [rax+0x20],r11
        0xe8, 0xd1, 0x03, 0x00, 0x00, // call 0x1400
        0x4c, 0x8b, 0x54, 0x24, 0x40, // mov r10,[rsp+64]
        0x4d, 0x8b, 0x5a, 0x38, // mov r11,[r10+0x38]
        0x4c, 0x89, 0x58, 0x28, // mov [rax+0x28],r11
        0xe8, 0xbf, 0x03, 0x00, 0x00, // call 0x1400
        0x4c, 0x8b, 0x4c, 0x24, 0x58, // mov r9,[rsp+88]
        0x4d, 0x8b, 0x51, 0x38, // mov r10,[r9+0x38]
        0x45, 0x8b, 0x1a, // mov r11d,[r10]
        0x4c, 0x03, 0x58, 0x20, // add r11,[rax+0x20]
        0x4c, 0x89, 0x5c, 0x24, 0x20, // mov [rsp+32],r11
        0x31, 0xc0, // xor eax,eax
        0x89, 0x44, 0x24, 0x28, // mov [rsp+40],eax
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp+48],rax
        0x88, 0x44, 0x24, 0x38, // mov [rsp+56],al
        0x4c, 0x8b, 0x44, 0x24, 0x50, // mov r8,[rsp+80]
        0x48, 0x8d, 0x54, 0x24, 0x48, // lea rdx,[rsp+72]
        0x48, 0x8b, 0x4c, 0x24, 0x40, // mov rcx,[rsp+64]
        0xe8, 0x87, 0x05, 0x00, 0x00, // call 0x1600
        0x48, 0x83, 0xc4, 0x78, // add rsp,0x78
        0xc3, // ret
    ];
    fn core() -> Vec<u8> {
        let mut ops = vec![
            0xe8, 0xfb, 0xfd, 0xff, 0xff, // call 0x1400
            0xb9, 0xff, 0xff, 0xff, 0x1f, // mov ecx,0x1fffffff
            0x81, 0x3f, 0x63, 0x73, 0x6d, 0xe0, // cmp dword ptr [rdi],0xe06d7363
            0x75, 0x4e, // jne 0x1660
            0x3d, 0x20, 0x05, 0x93, 0x19, // cmp eax,0x19930520
            0x3d, 0x21, 0x05, 0x93, 0x19, // cmp eax,0x19930521
            0x72, 0x42, // jb 0x1660
            0x3d, 0x22, 0x05, 0x93, 0x19, // cmp eax,0x19930522
            0x72, 0x3b, // jb 0x1660
            0x83, 0x7e, 0x04, 0x00, // cmp dword ptr [rsi+4],0
            0x74, 0x35, // je 0x1660
            0x83, 0x7e, 0x0c, 0x00, // cmp dword ptr [rsi+12],0
            0x75, 0x2f, // jne 0x1660
            0xf6, 0x46, 0x24, 0x01, // test byte ptr [rsi+36],1
            0x74, 0x29, // je 0x1660
        ];
        ops.resize(96, 0x90);
        ops.push(0xc3);
        ops
    }
    #[test]
    fn verifies_the_adapter_and_the_dispatch_callees() {
        let body = core();
        let helper = &[0xe8u8, 0, 1, 0, 0, 0xc3];
        let lookup = |ip: u64| match ip {
            0x1000 => Some(ENTRY),
            0x1400 => Some(helper.as_slice()),
            0x1600 => Some(body.as_slice()),
            _ => None,
        };
        let get = |ip, n: u64| Some((ip - 256, lookup(ip)?.get(..n as usize)?));
        let size = |ip| Some(lookup(ip)?.len() as u64);
        assert_eq!(adapter(ENTRY, 0x1000), Some((0x1400, 0x1600)));
        assert!(dispatcher(&body, 0x1600, 0x1400).is_some());
        let records = prove(0x1000, 0x180000000, get, size).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[2].bytes, body);
        assert!(
            prove(
                0x1000,
                0x180000000,
                |ip, n| if ip == 0x1400 { None } else { get(ip, n) },
                size
            )
            .is_none()
        );
        assert!(prove(0x1000, 0x180000000, get, |ip| size(ip).map(|n| n - 1)).is_none());
    }
    #[test]
    fn a_missing_argument_or_unknown_store_is_not_a_handler() {
        for (bytes, change) in [
            (&[0x4d, 0x8b, 0x5a, 8][..], 0x10),      // image base
            (&[0x4d, 0x8b, 0x51, 0x38], 0x30),       // handler data
            (&[0x4c, 0x03, 0x58, 0x20], 0x28),       // wrong base
            (&[0x4c, 0x89, 0x5c, 0x24, 0x20], 0x10), // not fifth argument
            (&[0x48, 0x8d, 0x54, 0x24, 0x48], 0x40), // not the incoming frame
            (&[0x4c, 0x8b, 0x44, 0x24, 0x50], 0x40), // wrong context
            (&[0x48, 0x83, 0xc4, 0x78], 0x70),       // unbalanced frame
        ] {
            let mut broken = ENTRY.to_vec();
            let pos = broken
                .windows(bytes.len())
                .position(|w| w == bytes)
                .unwrap();
            broken[pos + bytes.len() - 1] = change;
            assert_eq!(adapter(&broken, 0x1000), None, "{bytes:02x?}");
        }
    }
    #[test]
    fn dispatch_tests_are_reachable_and_use_the_fields() {
        for (key, value) in [
            (&[0x63u8, 0x73, 0x6d, 0xe0][..], 0),
            (&[0x3d, 0x21, 0x05, 0x93, 0x19], 0),
            (&[0xf6, 0x46, 0x24], 0x28),
            (&[0x83, 0x7e, 0x0c], 0x08),
        ] {
            let mut bytes = core();
            let pos = bytes.windows(key.len()).position(|w| w == key).unwrap();
            bytes[pos + key.len() - 1] = value;
            assert!(dispatcher(&bytes, 0x1600, 0x1400).is_none());
        }
        let mut pad = core();
        pad[0] = 0xc3;
        assert!(dispatcher(&pad, 0x1600, 0x1400).is_none());
        assert!(dispatcher(&core(), 0x1600, 0x1401).is_none());
    }
}
