//! Optional DOS frame interpretation. The caller selects the convention.
//! No choice is carried into a different function or into the stored IR.

use std::{collections::BTreeMap, str::FromStr};

use anyhow::{Result, ensure};
use iced_x86::{FlowControl, InstructionInfoFactory, OpAccess, Register};
use serde::Serialize;

use crate::analysis::{self, AnalysisStatus, FunctionGraph, InstructionRecord};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Abi {
    None,
    Cdecl,
    Pascal,
    Watcom,
}

impl FromStr for Abi {
    type Err = &'static str;
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "none" => Ok(Self::None),
            "cdecl" => Ok(Self::Cdecl),
            "pascal" => Ok(Self::Pascal),
            "watcom" => Ok(Self::Watcom),
            _ => Err("DOS ABI must be none, cdecl, pascal or watcom"),
        }
    }
}

impl Abi {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cdecl => "cdecl",
            Self::Pascal => "pascal",
            Self::Watcom => "watcom",
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Frame {
    pub abi: Abi,
    pub basis: &'static str,
    pub return_form: Option<&'static str>,
    pub cleanup_bytes: Option<u16>,
    pub far_data_access: bool,
    pub push_cs_near_calls: Vec<String>,
    pub words: Vec<Word>,
    pub note: &'static str,
}

#[derive(Debug, Serialize)]
pub(crate) struct Word {
    /// This is a word position, not an inferred source parameter number.
    pub index: u16,
    pub location: String,
    pub first_read: String,
}

fn ret(insn: &InstructionRecord) -> Option<(&'static str, u16)> {
    match insn.bytes.as_slice() {
        [0xc3] => Some(("near", 0)),
        [0xcb] => Some(("far", 0)),
        [0xc2, lo, hi] => Some(("near", u16::from_le_bytes([*lo, *hi]))),
        [0xca, lo, hi] => Some(("far", u16::from_le_bytes([*lo, *hi]))),
        _ => None,
    }
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn reads(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

const UNKNOWN: &str = "No consistent 16-bit return frame was established.";
const STACK: &str = "Candidate incoming words in the entry block under the selected stack convention. Multiword arguments and source types remain unknown.";
const REGISTERS: &str = "Incoming word reads in Watcom register order. Wide arguments may use register pairs. No argument count is inferred.";

impl Frame {
    pub(crate) fn inspect(g: &FunctionGraph, abi: Abi) -> Result<Self> {
        ensure!(
            super::is_real_mode(&g.format) && g.architecture == crate::ne::ARCHITECTURE,
            "--abi on decompile requires a DOS MZ or a selected dos-com image"
        );
        let mut view = Self {
            abi,
            basis: if abi == Abi::None {
                "observed"
            } else {
                "user_assumption"
            },
            return_form: None,
            cleanup_bytes: None,
            far_data_access: false,
            push_cs_near_calls: Vec::new(),
            words: Vec::new(),
            note: UNKNOWN,
        };
        let mut shape = None;
        let mut consistent = g.status == AnalysisStatus::Complete;
        for b in &g.blocks {
            let mut after_push = None;
            for i in &b.instructions {
                let bytes = i.bytes.as_slice();
                if i.flow == "return" {
                    let kind = ret(i);
                    if kind.is_none() || shape.is_some() && kind != shape {
                        consistent = false;
                    }
                    shape = kind;
                }
                if after_push == Some(i.address)
                    && matches!(bytes, [0xe8, _, _])
                    && view.push_cs_near_calls.len() < 16
                {
                    view.push_cs_near_calls.push(format!("{:#x}", i.address));
                }
                after_push = if bytes == [0x0e] {
                    i.address.checked_add(1)
                } else {
                    None
                };
                if matches!(bytes, [0xc4 | 0xc5, ..]) {
                    let insn = analysis::decode_x86(16, bytes, i.address);
                    view.far_data_access |= matches!(
                        insn.code(),
                        iced_x86::Code::Lds_r16_m1616 | iced_x86::Code::Les_r16_m1616
                    );
                }
            }
        }
        let Some((form, pop)) = shape.filter(|_| consistent) else {
            return Ok(view);
        };
        view.return_form = Some(form);
        view.cleanup_bytes = Some(pop);
        let Some(entry) = g.blocks.iter().find(|b| b.start == g.entry) else {
            return Ok(view);
        };
        let instructions = entry.instructions.as_slice();
        match abi {
            Abi::None => {
                view.note = "No calling convention selected. Only the observed frame is shown."
            }
            Abi::Watcom => {
                view.note = REGISTERS;
                view.words = register_words(instructions);
            }
            Abi::Cdecl if pop != 0 => {
                view.note = "Callee stack cleanup conflicts with the selected cdecl convention."
            }
            Abi::Pascal if !pop.is_multiple_of(2) => {
                view.note = "Odd cleanup size does not establish a Pascal word layout."
            }
            Abi::Cdecl | Abi::Pascal => {
                let first = if form == "far" { 6 } else { 4 };
                if let Some(words) =
                    frame_words(instructions, first, (abi == Abi::Pascal).then_some(pop))
                {
                    view.note = STACK;
                    view.words = words;
                } else {
                    view.note = "No standard BP frame at entry. No stack words were assigned.";
                }
            }
        }
        Ok(view)
    }

    pub(crate) fn render(&self, line: &mut crate::decompile::SourceLine) {
        if self.abi == Abi::None || line.text != crate::decompile::REGISTER_NOTICE {
            return;
        }
        let [token] = line.tokens.as_mut_slice() else {
            return;
        };
        if token.start != 0 || usize::from(token.len) != line.text.len() {
            return;
        }
        let mut text = format!("// DOS {} assumed. ", self.abi.name());
        if let (Some(form), Some(pop)) = (self.return_form, self.cleanup_bytes) {
            text.push_str(&format!("{form} return, {pop} cleanup bytes. "));
        }
        if self.words.is_empty() {
            text.push_str(self.note);
        } else {
            let words = self
                .words
                .iter()
                .map(|w| format!("w{} = {}", w.index, w.location))
                .collect::<Vec<_>>();
            text.push_str(&format!(
                "Candidate input words ({}). Types unknown.",
                words.join(", ")
            ));
        }
        if let Ok(len) = u16::try_from(text.len()) {
            token.len = len;
            line.text = text;
        }
    }
}

fn frame_words(body: &[InstructionRecord], first: u16, pascal: Option<u16>) -> Option<Vec<Word>> {
    let body = match body {
        [push, set, rest @ ..]
            if push.bytes.as_slice() == [0x55]
                && matches!(set.bytes.as_slice(), [0x8b, 0xec] | [0x89, 0xe5])
                && push.address.checked_add(1) == Some(set.address) =>
        {
            rest
        }
        [enter, rest @ ..] if matches!(enter.bytes.as_slice(), [0xc8, _, _, 0]) => rest,
        _ => return None,
    };
    let mut words = BTreeMap::new();
    let mut factory = InstructionInfoFactory::new();
    for row in body.iter().take(128) {
        let insn = analysis::decode_x86(16, row.bytes.as_slice(), row.address);
        if insn.is_invalid() || insn.flow_control() != FlowControl::Next || row.pe_import.is_some()
        {
            break;
        }
        let info = factory.info(&insn);
        // No claim about a word after a possible aliasing store, a call,
        // a changed SS or a redefined frame pointer.
        if info.used_memory().iter().any(|m| writes(m.access())) {
            break;
        }
        for mem in info.used_memory() {
            if !reads(mem.access())
                || mem.segment() != Register::SS
                || mem.base() != Register::BP
                || mem.index() != Register::None
                || mem.memory_size().size() != 2
            {
                continue;
            }
            let Ok(d) = u16::try_from(mem.displacement()) else {
                continue;
            };
            if d < first || d > 0x7ffe || !d.is_multiple_of(2) {
                continue;
            }
            let delta = d - first;
            let index = match pascal {
                Some(n) if delta < n => (n - delta) / 2 - 1,
                Some(_) => continue,
                None => delta / 2,
            };
            words.entry(index).or_insert_with(|| Word {
                index,
                location: format!("SS:[BP+{d}]"),
                first_read: format!("{:#x}", row.address),
            });
        }
        if info.used_registers().iter().any(|r| {
            writes(r.access())
                && matches!(r.register().full_register(), Register::RBP | Register::SS)
        }) {
            break;
        }
    }
    Some(words.into_values().take(16).collect())
}

fn register_words(body: &[InstructionRecord]) -> Vec<Word> {
    use Register::{AX, BX, CX, DX};
    let mut factory = InstructionInfoFactory::new();
    let mut live = [true; 4];
    let mut words = BTreeMap::new();
    for row in body.iter().take(128) {
        let insn = analysis::decode_x86(16, row.bytes.as_slice(), row.address);
        if insn.is_invalid() || insn.flow_control() != FlowControl::Next {
            break;
        }
        let used = factory.info(&insn).used_registers();
        for (pos, reg) in [AX, DX, BX, CX].into_iter().enumerate() {
            if !live[pos] {
                continue;
            }
            if used
                .iter()
                .any(|r| r.register() == reg && reads(r.access()))
            {
                words.insert(
                    pos,
                    Word {
                        index: pos as u16,
                        location: format!("{reg:?}"),
                        first_read: format!("{:#x}", row.address),
                    },
                );
                live[pos] = false;
            }
            if used
                .iter()
                .any(|r| r.register().full_register() == reg.full_register() && writes(r.access()))
            {
                live[pos] = false;
            }
        }
    }
    words.into_values().collect()
}
