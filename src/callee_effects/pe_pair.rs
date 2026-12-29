//! A small PE adapter may give a local buffer to another function, then
//! reload the two words into RAX and RDX. A load from the stack alone is
//! not evidence of a result (it could be a register restore). Require
//! both a fresh local outside shadow space and a separate producer that
//! initializes both words and returns the buffer on every normal exit.
//! This names an observed post-call value only, without assigning a source
//! type to the buffer or making a claim about the general calling convention.

use super::{Fingerprint, Summary};
use crate::analysis::FunctionGraph;
use crate::image::{Image, PeUnwindRule};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfo, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};
use std::collections::BTreeMap;

const MAX_WRAPPER: usize = 32;
const MAX_PRODUCER: usize = 512;
const SAVED: [Register; 8] = [
    Register::RBX,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

fn require(ok: bool) -> Option<()> {
    ok.then_some(())
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn overwrites(info: &InstructionInfo, r: Register) -> bool {
    info.used_registers()
        .iter()
        .any(|u| writes(u.access()) && u.register().full_register() == r)
}

fn slot(i: &Instruction) -> Option<(Register, i32)> {
    require(
        !i.has_segment_prefix() && i.memory_index() == Register::None && i.memory_base().is_gpr64(),
    )?;
    Some((
        i.memory_base(),
        i32::try_from(i.memory_displacement64() as i64).ok()?,
    ))
}

fn adjustment(i: &Instruction) -> Option<i32> {
    require(
        i.op0_register() == Register::RSP
            && matches!(
                i.op1_kind(),
                OpKind::Immediate8to64 | OpKind::Immediate32to64
            ),
    )?;
    let size = i32::try_from(i.immediate(1) as i64).ok()?;
    require((8..=65536).contains(&size) && size % 8 == 0)?;
    Some(size)
}

struct Adapter {
    producer: u64,
    // Address registers that must survive the call.
    bases: [Register; 2],
}

/// A single frame allocation below all pushes, a direct call with a
/// local buffer, and two full-width reloads from exactly that buffer.
/// Exclude stores, partial-register aliases and additional calls before
/// both loads. After them other effects are allowed only if the pair
/// survives to the return.
fn adapter(start: u64, code: &[u8]) -> Option<Adapter> {
    use Register::{RAX, RCX, RDX, RSP};
    let mut saved = Vec::new();
    let mut slots = BTreeMap::from([(RSP, 0i32)]);
    let mut size = None;
    let mut call = None;
    let mut bases = [Register::None; 2];
    let mut restored = false;
    let mut factory = InstructionInfoFactory::new();
    for (n, i) in Decoder::with_ip(64, code, start, DecoderOptions::NONE)
        .into_iter()
        .enumerate()
    {
        require(n < MAX_WRAPPER && !i.is_invalid())?;
        let reg = i.op0_register();
        let dst = reg.full_register();
        if i.mnemonic() == Mnemonic::Nop {
            continue;
        }
        let Some((producer, offset)) = call else {
            require(!i.has_segment_prefix() && !i.has_lock_prefix())?;
            match i.mnemonic() {
                Mnemonic::Push
                    if size.is_none() && SAVED.contains(&reg) && !saved.contains(&reg) =>
                {
                    saved.push(reg);
                    *slots.get_mut(&RSP)? -= 8;
                }
                Mnemonic::Sub if size.is_none() => {
                    let amount = adjustment(&i)?;
                    size = Some(amount);
                    *slots.get_mut(&RSP)? -= amount;
                }
                Mnemonic::Mov | Mnemonic::Lea if size.is_some() && reg.is_gpr64() && reg != RSP => {
                    require(!SAVED.contains(&reg) || saved.contains(&reg))?;
                    let value = if i.mnemonic() == Mnemonic::Lea {
                        let (base, disp) = slot(&i)?;
                        slots.get(&base).and_then(|v| v.checked_add(disp))
                    } else {
                        require(i.op1_kind() == OpKind::Register)?;
                        slots.get(&i.op1_register()).copied()
                    };
                    slots.remove(&reg);
                    if let Some(address) = value {
                        slots.insert(reg, address);
                    }
                }
                Mnemonic::Call if i.op0_kind() == OpKind::NearBranch64 => {
                    let address = *slots.get(&RCX)?;
                    let sp = *slots.get(&RSP)?;
                    require(
                        sp.rem_euclid(16) == 8 && address >= sp + 32 && address <= sp + size? - 16,
                    )?;
                    call = Some((i.near_branch_target(), address));
                }
                _ => return None,
            }
            continue;
        };
        if bases.contains(&Register::None) {
            require(
                i.mnemonic() == Mnemonic::Mov
                    && matches!(reg, RAX | RDX)
                    && i.op1_kind() == OpKind::Memory
                    && i.memory_size().size() == 8,
            )?;
            let index = usize::from(reg == RDX);
            let (base, disp) = slot(&i)?;
            require(
                bases[index] == Register::None
                    && (base == RSP || SAVED.contains(&base))
                    && slots.get(&base)?.checked_add(disp)? == offset + 8 * index as i32,
            )?;
            bases[index] = base;
            continue;
        }
        match i.mnemonic() {
            Mnemonic::Add if reg == RSP && !restored => {
                require(adjustment(&i)? == size?)?;
                restored = true;
            }
            Mnemonic::Pop if restored => require(saved.pop()? == reg)?,
            Mnemonic::Ret if restored && saved.is_empty() => {
                require(i.op_count() == 0 && i.next_ip() == start.checked_add(code.len() as u64)?)?;
                return Some(Adapter { producer, bases });
            }
            _ => {
                let info = factory.info(&i);
                require(
                    !restored
                        && i.flow_control() == FlowControl::Next
                        && !matches!(dst, RSP | RAX | RDX)
                        && ![RAX, RDX, RSP].iter().any(|&r| overwrites(info, r)),
                )?;
            }
        }
    }
    None
}

// A forward must-analysis. At a join a definition survives only if
// every predecessor supplied it. No induction, guessed loop exits or
// following a branch into an instruction.
#[derive(Clone, Copy, Default)]
struct Facts {
    lost: bool,
    sp: i32,
    words: u8,
    returns_pointer: bool,
}

impl Facts {
    fn meet(&mut self, other: Self) {
        self.lost |= other.lost || self.sp != other.sp;
        self.words &= other.words;
        self.returns_pointer &= other.returns_pointer;
    }

    fn apply(&mut self, i: &Instruction, info: &InstructionInfo, bases: &[Register; 2]) {
        use Register::{RAX, RCX, RSP};
        if self.lost {
            return;
        }
        if overwrites(info, RCX) || bases.iter().any(|&r| r != RSP && overwrites(info, r)) {
            self.lost = true;
            return;
        }
        if overwrites(info, RSP) {
            let change = match i.mnemonic() {
                Mnemonic::Push if i.op0_register().is_gpr64() => Some(-8),
                Mnemonic::Pop if i.op0_register().is_gpr64() && i.op0_register() != RSP => Some(8),
                Mnemonic::Add => adjustment(i),
                Mnemonic::Sub => adjustment(i).map(|x| -x),
                _ => None,
            };
            let Some(next) = change
                .and_then(|x| self.sp.checked_add(x))
                .filter(|n| (-65536..=0).contains(n))
            else {
                self.lost = true;
                return;
            };
            self.sp = next;
        }
        if overwrites(info, RAX) {
            self.returns_pointer = i.op0_register() == RAX
                && ((i.mnemonic() == Mnemonic::Mov && i.op1_register() == RCX)
                    || (i.mnemonic() == Mnemonic::Lea && slot(i) == Some((RCX, 0))));
        }
        if info.used_memory().iter().any(|m| writes(m.access())) {
            if i.mnemonic() == Mnemonic::Mov
                && i.op0_kind() == OpKind::Memory
                && i.memory_size().size() == 8
                && i.op1_register().is_gpr64()
                && !matches!(i.op1_register(), RSP | RCX)
                && let Some((RCX, off @ (0 | 8))) = slot(i)
            {
                self.words |= if off == 0 { 1 } else { 2 };
            } else {
                // A different write may alias either field.
                self.words = 0;
            }
        }
    }
}

fn initialized(proof: &Adapter, code: &[u8]) -> Option<()> {
    let mut factory = InstructionInfoFactory::new();
    let mut incoming = BTreeMap::from([(proof.producer, Facts::default())]);
    let mut returned = false;
    let end = proof.producer.checked_add(code.len() as u64)?;
    for i in Decoder::with_ip(64, code, proof.producer, DecoderOptions::NONE) {
        let Some(mut state) = incoming.remove(&i.ip()) else {
            continue;
        };
        require(!i.is_invalid())?;
        if matches!(i.mnemonic(), Mnemonic::Ud2 | Mnemonic::Int3) {
            // Exceptional stop. Do not make a normal edge past a trap.
            continue;
        }
        match i.flow_control() {
            FlowControl::Return => {
                require(
                    i.mnemonic() == Mnemonic::Ret
                        && i.op_count() == 0
                        && !state.lost
                        && state.sp == 0
                        && state.words == 3
                        && state.returns_pointer,
                )?;
                returned = true;
                continue;
            }
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                require(i.op0_kind() == OpKind::NearBranch64)?;
                let target = i.near_branch_target();
                require(target >= i.next_ip() && target < end)?;
                state.apply(&i, factory.info(&i), &proof.bases);
                incoming
                    .entry(target)
                    .and_modify(|other| other.meet(state))
                    .or_insert(state);
                if i.flow_control() == FlowControl::UnconditionalBranch {
                    continue;
                }
            }
            // A call on a path that may return leaves the producer
            // unproved. Still follow it in case it only leads to a trap.
            FlowControl::Call if i.op0_kind() == OpKind::NearBranch64 => state.lost = true,
            FlowControl::Next => state.apply(&i, factory.info(&i), &proof.bases),
            _ => return None,
        }
        incoming
            .entry(i.next_ip())
            .and_modify(|other| other.meet(state))
            .or_insert(state);
    }
    require(returned && incoming.is_empty())
}

pub(super) fn observe(
    image: &Image,
    graph: &FunctionGraph,
    summary: &mut Summary,
    fingerprint: &mut Option<Fingerprint>,
) {
    if summary.kept.contains(&"rdx")
        || summary.written.iter().any(|s| s == "rdx")
        || graph.blocks.len() != 1
        || graph.instruction_count > MAX_WRAPPER
        || graph.instruction_count < 6
    {
        return;
    }
    let mut code = Vec::new();
    for i in &graph.blocks[0].instructions {
        if graph.entry.checked_add(code.len() as u64) != Some(i.address)
            || i.bytes.as_slice().len() != i.size as usize
        {
            return;
        }
        code.extend_from_slice(i.bytes.as_slice());
    }
    let Some(proof) = adapter(graph.entry, &code) else {
        return;
    };
    // In addition to the wrapper, the proof uses the image's exception
    // directory and loader-write map. An instruction-only fingerprint
    // could not bind those facts on a mutable image, even for a miss.
    if image.verified_capture_id().is_none() {
        *fingerprint = None;
    }
    let Some(range) =
        image.pe_x64_unwind_owner_extent_under(proof.producer, PeUnwindRule::ANY_SIZE)
    else {
        return;
    };
    let Ok(len) = usize::try_from(range.end - range.start) else {
        return;
    };
    if !(1..=MAX_PRODUCER).contains(&len)
        || !image.is_executable_address(range.start)
        || !image.is_executable_address(range.end - 1)
        || range.contains(&graph.entry)
        || !image
            .read_static_dispatch_table(graph.entry, code.len())
            .is_ok_and(|(_, b)| b == code)
    {
        return;
    }
    if let Ok((_, bytes)) = image.read_static_dispatch_table(range.start, len)
        && initialized(&proof, &bytes).is_some()
    {
        summary.written.push("rdx".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::fixtures;

    const BASE: u64 = 0x1_4000_1000;
    const WRAPPER: &[u8] = &[
        0x48, 0x83, 0xec, 0x38, // sub rsp,56
        0x48, 0x8d, 0x4c, 0x24, 0x20, // lea rcx,[rsp+32]
        0xe8, 0x32, 0, 0, 0, // call producer, 64 bytes from wrapper
        0x48, 0x8b, 0x54, 0x24, 0x28, // mov rdx,[rsp+40]
        0x48, 0x8b, 0x44, 0x24, 0x20, // mov rax,[rsp+32]
        0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp,56; ret
    ];
    const OUTPUT: &[u8] = &[
        0x48, 0x89, 0xc8, // mov rax,rcx
        0x4c, 0x89, 0x41, 8, // mov [rcx+8],r8
        0x48, 0x89, 0x11, // mov [rcx],rdx
        0xc3,
    ];

    #[test]
    fn accepts_only_a_matched_local_pair_and_one_return() {
        let proof = adapter(BASE, WRAPPER).unwrap();
        assert_eq!(proof.producer, BASE + 64);
        assert!(initialized(&proof, OUTPUT).is_some());
        for (i, value) in [(8, 24), (8, 48), (18, 32), (23, 40), (27, 40)] {
            let mut wrong = WRAPPER.to_vec();
            wrong[i] = value;
            assert!(adapter(BASE, &wrong).is_none(), "{i}");
        }
        for extra in [
            &[0x31, 0xc0][..], // xor eax,eax
            &[0xb2, 0],        // mov dl,0
            &[0xe8, 0, 0, 0, 0],
            &[0x74, 2],
        ] {
            let p = [&WRAPPER[..24], extra, &WRAPPER[24..]].concat();
            assert!(adapter(BASE, &p).is_none());
        }
        let store = &[0x48, 0x89, 0x54, 0x24, 0x28][..];
        let p = [&WRAPPER[..14], store, &WRAPPER[14..]].concat();
        assert!(adapter(BASE, &p).is_none());
    }

    #[test]
    fn all_normal_returns_need_both_fields_and_the_original_address() {
        let proof = adapter(BASE, WRAPPER).unwrap();
        let good = [&[0x85, 0xd2, 0x75, 2, 0x0f, 0x0b][..], OUTPUT].concat();
        assert!(initialized(&proof, &good).is_some());
        let both = [&[0x85, 0xd2, 0x75, 11][..], OUTPUT, OUTPUT].concat();
        assert!(initialized(&proof, &both).is_some());
        let join = [&[0x85, 0xd2, 0x74, 1, 0x90][..], OUTPUT].concat();
        assert!(initialized(&proof, &join).is_some());
        for n in [1, 3, 7, 10, 23, 254] {
            let p = [&[0x85, 0xd2, 0x75, n][..], OUTPUT].concat();
            assert!(initialized(&proof, &p).is_none(), "bad target {n}");
        }
        for extra in [
            &[0x48, 0x89, 0x16][..], // aliasing store
            &[0xc6, 0x01, 0],        // partial overwrite
            &[0x48, 0x89, 0xc1],     // lost original RCX
            &[0x31, 0xc0],           // wrong return pointer
            &[0xe8, 0, 0, 0, 0],     // call returning normally
            &[0x50],                 // unbalanced stack
        ] {
            let p = [&OUTPUT[..10], extra, &[0xc3]].concat();
            assert!(initialized(&proof, &p).is_none());
        }
        assert!(initialized(&proof, &[0xcc]).is_none());
        assert!(initialized(&proof, &OUTPUT[..10]).is_none());
    }

    #[test]
    fn preserved_address_for_both_fields_survives_only_a_checked_producer() {
        let bytes = [
            0x53, // push rbx
            0x48, 0x83, 0xec, 0x30, // sub rsp,48
            0x48, 0x8d, 0x5c, 0x24, 0x20, // lea rbx,[rsp+32]
            0x48, 0x89, 0xd9, // mov rcx,rbx
            0xe8, 0, 0, 0, 0, 0x48, 0x8b, 0x03, 0x48, 0x8b, 0x53, 8, 0x48, 0x83, 0xc4, 0x30, 0x5b,
            0xc3,
        ];
        let proof = adapter(BASE, &bytes).unwrap();
        assert!(initialized(&proof, OUTPUT).is_some());
        let clobber = [&[0x31, 0xdb][..], OUTPUT].concat();
        assert!(initialized(&proof, &clobber).is_none());
        let wrong_segment = [&bytes[..18], &[0x65], &bytes[18..]].concat();
        assert!(adapter(BASE, &wrong_segment).is_none());
    }

    fn fixture(producer: &[u8], declared: bool) -> Vec<u8> {
        let mut code = [0xcc; 160];
        code[..9].copy_from_slice(&[0xe8, 0x1b, 0, 0, 0, 0x48, 0x89, 0x17, 0xc3]);
        code[32..32 + WRAPPER.len()].copy_from_slice(WRAPPER);
        code[96..96 + producer.len()].copy_from_slice(producer);
        let mut data = [0u8; 128];
        data[0] = 1;
        data[16..20].copy_from_slice(&0x1060u32.to_le_bytes());
        data[20..24].copy_from_slice(&(0x1060u32 + producer.len() as u32).to_le_bytes());
        data[24..28].copy_from_slice(&0x2000u32.to_le_bytes());
        let mut bytes = fixtures::pe64_sections(&code, &data);
        if declared {
            let directory = 0x98 + 112 + 3 * 8;
            bytes[directory..directory + 4].copy_from_slice(&0x2010u32.to_le_bytes());
            bytes[directory + 4..directory + 8].copy_from_slice(&12u32.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn observes_rdx_only_for_a_verified_producer_in_the_current_profile() -> anyhow::Result<()> {
        use crate::analysis::{AnalysisProfile, analyze_function_with_profile};
        use crate::decompile::{
            pipeline::{self, Context},
            profile,
        };
        let scratch = fixtures::Scratch::new("pair-proof");
        for (p, declared, expected) in [
            (OUTPUT, true, true),
            (OUTPUT, false, false),
            (&OUTPUT[3..], true, false),
            (&OUTPUT[7..], true, false),
            (OUTPUT, true, true),
        ] {
            let file = fixtures::write(&scratch.0, &fixture(p, declared));
            let image = Image::open(&file)?;
            for current in [true, false, true] {
                let (mode, context) = if current {
                    (AnalysisProfile::Current, Context::current())
                } else {
                    (
                        AnalysisProfile::PreSelectedX64,
                        Context::for_profile(profile::revision_2()),
                    )
                };
                let graph = analyze_function_with_profile(
                    &image,
                    BASE,
                    super::super::SUMMARY_LIMITS,
                    mode,
                    None,
                )?;
                let result = pipeline::run(&graph, &context).decompilation.text();
                assert_eq!(
                    result.contains("__result_rdx("),
                    expected && current,
                    "{result} {:?}",
                    graph.warnings
                );
                assert_eq!(
                    result.contains("unknown_rdx_"),
                    !(expected && current),
                    "{result}"
                );
            }
        }
        Ok(())
    }
}
