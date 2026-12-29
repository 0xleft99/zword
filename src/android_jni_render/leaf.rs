//! Project a single side-effect-free native return through the JNI ABI.
//! The native emitter owns expression formation. This view only substitutes
//! proven input words and converts the final scalar to its declared type.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{JniLine, JniLineOrigin, MAX_TEXT_BYTES, header_tokens, token_text};
use crate::analysis::AnalysisStatus;
use crate::android_jni::{DeclaredSignature, NativeCandidate, jni_type};
use crate::decomp_store::{self, DecompilationPage, SemanticDocument};
use crate::decompile::abi::{
    self, AbiId, AssignStatus, CallShape, ParamKind, Passing, Place, RetLoc,
};
use crate::decompile::tokens::TokenKind;
use crate::decompile::{SourceLine, SourceSpan};
use crate::ir::{Effect, FunctionIr, LiftStatus, Location, Value};
use crate::store::FunctionPage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scalar {
    Int,
    Long,
    Ref,
}

impl Scalar {
    fn descriptor(descriptor: &str) -> Option<Self> {
        match descriptor {
            "I" => Some(Self::Int),
            "J" => Some(Self::Long),
            s if s.starts_with(['L', '[']) && jni_type(s).is_some() => Some(Self::Ref),
            _ => None,
        }
    }

    fn bytes(self, word: u8) -> u8 {
        match self {
            Self::Int => 4,
            Self::Long => 8,
            Self::Ref => word,
        }
    }
}

struct Argument {
    name: String,
    ty: &'static str,
    scalar: Scalar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Word {
    argument: usize,
    high: bool,
}

struct Layout {
    abi: AbiId,
    args: Vec<Argument>,
    registers: BTreeMap<String, Word>,
    stack: BTreeMap<i32, Word>,
}

fn register_name(abi: AbiId, name: &str) -> String {
    match abi {
        AbiId::Aapcs32 => format!("arm_{name}"),
        _ => name.to_owned(),
    }
}

impl Layout {
    fn new(abi: AbiId, args: Vec<Argument>, result: Option<Scalar>) -> Option<Self> {
        let model = abi.model();
        let word = model.data_model.pointer_bytes();
        let kind = |ty: Scalar| ParamKind::Integer {
            bytes: ty.bytes(word),
        };
        let params: Vec<_> = args.iter().map(|a| kind(a.scalar)).collect();
        let results = result.map(kind);
        let assignment = abi::assign(model, &CallShape::fixed(&params, results.as_slice()));
        if assignment.status != AssignStatus::Complete || assignment.params.len() != args.len() {
            return None;
        }
        // The emitter must have produced the whole result in one register.
        match (result, assignment.results.as_slice()) {
            (None, [RetLoc::Void]) => {}
            (Some(_), [RetLoc::Regs(regs)]) if regs.len() == 1 => {}
            _ => return None,
        }
        let mut registers = BTreeMap::new();
        let mut stack = BTreeMap::new();
        for (argument, loc) in assignment.params.iter().enumerate() {
            if !loc.certain || loc.passing != Passing::Direct {
                return None;
            }
            let bytes = args[argument].scalar.bytes(word);
            let words = usize::from(bytes.div_ceil(word));
            let piece = |i| Word {
                argument,
                high: i == 1,
            };
            match loc.place {
                Place::Regs(regs) if regs.len() == words => {
                    for (i, reg) in regs.as_slice().iter().enumerate() {
                        if registers
                            .insert(register_name(abi, reg), piece(i))
                            .is_some()
                        {
                            return None;
                        }
                    }
                }
                Place::Stack(slot) if slot.bytes >= u32::from(bytes) => {
                    for i in 0..words {
                        let offset = slot
                            .entry_sp_offset
                            .checked_add(i as i32 * i32::from(word))?;
                        if stack.insert(offset, piece(i)).is_some() {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
        }
        Some(Self {
            abi,
            args,
            registers,
            stack,
        })
    }

    fn from_declaration(
        abi: AbiId,
        declaration: &DeclaredSignature,
    ) -> Option<(Self, Option<Scalar>)> {
        let method = &declaration.method;
        let id = &method.method;
        let ret = id.return_descriptor.value.as_str();
        let result = if ret == "V" {
            None
        } else {
            Some(Scalar::descriptor(ret)?)
        };
        let mut args = vec![
            Argument {
                name: "env".into(),
                ty: "JNIEnv*",
                scalar: Scalar::Ref,
            },
            Argument {
                name: "receiver".into(),
                ty: if method.access_flags & 8 != 0 {
                    "jclass"
                } else {
                    "jobject"
                },
                scalar: Scalar::Ref,
            },
        ];
        if id.parameter_count != id.parameter_types.len() {
            return None;
        }
        for (i, parameter) in id.parameter_types.iter().enumerate() {
            let desc = parameter.descriptor.value.as_str();
            args.push(Argument {
                name: format!("arg{i}"),
                ty: jni_type(desc)?,
                scalar: Scalar::descriptor(desc)?,
            });
        }
        let types: Vec<_> = args.iter().map(|a| a.ty).collect();
        if declaration.jni_signature != format!("{} ({})", jni_type(ret)?, types.join(", ")) {
            return None;
        }
        Some((Self::new(abi, args, result)?, result))
    }

    fn header(
        &self,
        line: &SourceLine,
        candidate: &NativeCandidate,
        address: u64,
        ret: &str,
    ) -> Option<(String, BTreeMap<String, u8>)> {
        let (old, tokens) = header_tokens(line, candidate, address)?;
        if (ret == "void" && old != "void")
            || (ret != "void" && !matches!(old, "uint32_t" | "uint64_t"))
            || (old == "uint32_t"
                && self.abi.model().data_model.pointer_bytes() == 8
                && ret != "jint")
        {
            return None;
        }
        let model = self.abi.model();
        // The generic native header may name an unused prefix, including a
        // hole before an aligned AAPCS32 long. Reading the hole is refused.
        let mut widths = BTreeMap::new();
        let mut original = format!("{old} {}(", candidate.symbol);
        for (i, token) in tokens.iter().enumerate() {
            if token.kind != TokenKind::Param {
                return None;
            }
            let name = token_text(line, token)?;
            let expected = if let Some(reg) = model.int_args.get(i) {
                register_name(self.abi, reg)
            } else {
                let at = (i - model.int_args.len()) as i32 * i32::from(model.stack_slot)
                    + model.stack_arg_base;
                self.stack.get(&at)?;
                format!("stack_{at:x}")
            };
            if name != expected {
                return None;
            }
            let before = line.text.get(..token.start as usize)?;
            let (ty, width) = if before.ends_with("uint32_t ") {
                ("uint32_t", 4)
            } else if before.ends_with("uint64_t ") && model.data_model.pointer_bytes() == 8 {
                ("uint64_t", 8)
            } else {
                return None;
            };
            if i > 0 {
                original.push_str(", ");
            }
            if before.ends_with(&format!("/*?*/ {ty} ")) {
                original.push_str("/*?*/ ");
            }
            original.push_str(&format!("{ty} "));
            if before != original || widths.insert(name.to_owned(), width).is_some() {
                return None;
            }
            original.push_str(name);
        }
        if line.text != format!("{original}) {{") {
            return None;
        }
        let params = self
            .args
            .iter()
            .map(|a| format!("{} {}", a.ty, a.name))
            .collect::<Vec<_>>();
        Some((
            format!("{ret} {}({}) {{", candidate.symbol, params.join(", ")),
            widths,
        ))
    }

    fn scalar_word(&self, part: Word, width: u8, low_only: bool) -> Option<String> {
        let arg = self.args.get(part.argument)?;
        let name = &arg.name;
        let cast = match width {
            4 => "uint32_t",
            8 => "uint64_t",
            _ => return None,
        };
        match (arg.scalar, part.high) {
            (Scalar::Int, false) if width == 4 => Some(format!("(uint32_t){name}")),
            // An unspecified high half may only be discarded when every
            // operation preserves the low word independently of those bits.
            (Scalar::Int, false) if low_only => Some(format!("(uint64_t)(uint32_t){name}")),
            (Scalar::Ref, false) => Some(format!("({cast})(uintptr_t){name}")),
            (Scalar::Long, false) => Some(format!("({cast}){name}")),
            (Scalar::Long, true) if width == 4 => {
                Some(format!("(uint32_t)((uint64_t){name} >> 32)"))
            }
            _ => None,
        }
    }
}

// For an actual stack dereference, re-open just the compact, verified IR
// document. A variable printed "esp" alone does not prove entry SP. Reject
// stack adjustment, stores, extra effects and noncanonical loads.
fn memory_reads(value: &Value, sp: &str, reads: &mut BTreeSet<i32>) -> Option<()> {
    match value {
        Value::Read { location } => match location.as_ref() {
            Location::Register { .. } => {}
            Location::Memory { address, bits: 32 }
                if address.base.as_ref().is_some_and(|base| {
                    base.root.as_str() == sp && base.bits == 32 && base.low_bit == 0
                }) && address.address_bits == 32
                    && address.segment.is_none()
                    && address.index.is_none()
                    && address.absolute.is_none()
                    && address.linear_bits.is_none() =>
            {
                reads.insert(address.displacement.try_into().ok()?);
            }
            _ => return None,
        },
        Value::Constant { .. } => {}
        Value::Extend { value, .. } => memory_reads(value, sp, reads)?,
        Value::Binary { left, right, .. } => {
            memory_reads(left, sp, reads)?;
            memory_reads(right, sp, reads)?;
        }
        Value::Select {
            when_true,
            when_false,
            ..
        } => {
            memory_reads(when_true, sp, reads)?;
            memory_reads(when_false, sp, reads)?;
        }
        _ => return None,
    }
    Some(())
}

fn entry_stack_reads(ir: &FunctionIr, graph: &FunctionPage, sp: &str) -> Option<BTreeSet<i32>> {
    let [block] = ir.blocks.as_slice() else {
        return None;
    };
    let recorded = &graph.blocks.first()?.instructions;
    if ir.status != AnalysisStatus::Complete
        || ir.entry != graph.address
        || block.instructions.len() != recorded.len()
    {
        return None;
    }
    let mut reads = BTreeSet::new();
    for (i, (ir, raw)) in block.instructions.iter().zip(recorded).enumerate() {
        if ir.status != LiftStatus::Exact
            || ir.address != raw.address
            || ir.size != raw.size
            || raw.bytes.as_str() != ir.bytes.as_str()
        {
            return None;
        }
        if i + 1 == recorded.len() {
            if !matches!(
                ir.effects.as_slice(),
                [Effect::Return { stack_pop_bytes: 0 }] | [Effect::Arm32Return { .. }]
            ) {
                return None;
            }
            continue;
        }
        for effect in &ir.effects {
            match effect {
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    ..
                } if slice.root.as_str() != sp => memory_reads(value, sp, &mut reads)?,
                Effect::Flags { left, right, .. } => {
                    memory_reads(left, sp, &mut reads)?;
                    memory_reads(right, sp, &mut reads)?;
                }
                Effect::Nop => {}
                _ => return None,
            }
        }
    }
    Some(reads)
}

fn checked_loads(
    root: &Path,
    page: &DecompilationPage,
    graph: &FunctionPage,
    abi: AbiId,
) -> Result<Option<BTreeSet<i32>>> {
    let sp = match abi {
        AbiId::I386Cdecl => "esp",
        AbiId::Aapcs32 => "arm_r13",
        _ => return Ok(None),
    };
    let artifact = &page.artifact;
    let doc = decomp_store::read_semantic_document_page(
        root,
        &artifact.binary_id,
        artifact.address,
        &artifact.artifact_id,
        SemanticDocument::Ir,
        0,
        decomp_store::MAX_SEMANTIC_PAGE_BYTES,
    )?;
    if doc.next_offset.is_some() {
        return Ok(None);
    }
    let ir: FunctionIr = serde_json::from_slice(&STANDARD.decode(doc.data_base64)?)?;
    if ir.schema_version != artifact.ir_schema_version {
        return Ok(None);
    }
    Ok(entry_stack_reads(&ir, graph, sp))
}

fn decimal_or_hex(number: &str) -> Option<u64> {
    match number.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None if number.bytes().all(|b| b.is_ascii_digit()) => number.parse().ok(),
        None => None,
    }
}

fn stack_operand(line: &SourceLine, start: usize, abi: AbiId) -> Option<(usize, i32)> {
    let tail = line.text.get(start..)?.strip_prefix("*(uint32_t*)")?;
    let base = match abi {
        AbiId::Aapcs32 => "arm_r13",
        AbiId::I386Cdecl => "esp",
        _ => return None,
    };
    let (remaining, offset) = if let Some(rest) = tail.strip_prefix(base) {
        (rest, 0)
    } else {
        let (number, rest) = tail
            .strip_prefix('(')?
            .strip_prefix(base)?
            .strip_prefix(" + ")?
            .split_once(')')?;
        (rest, i32::try_from(decimal_or_hex(number)?).ok()?)
    };
    if remaining.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((line.text.len() - remaining.len(), offset))
}

fn native_expression(
    line: &SourceLine,
    layout: &Layout,
    widths: &BTreeMap<String, u8>,
    ret: Scalar,
    ret_name: &str,
    loads: &BTreeSet<i32>,
) -> Option<String> {
    let [keyword, tokens @ ..] = line.tokens.as_slice() else {
        return None;
    };
    if keyword.kind != TokenKind::Keyword
        || keyword.start != 4
        || token_text(line, keyword)? != "return"
    {
        return None;
    }
    let body = line.text.strip_prefix("    return ")?.strip_suffix(';')?;
    let end = line.text.len() - 1;
    let mut cursor = end - body.len();
    let gaps = |s: &str| s.bytes().all(|b| matches!(b, b'(' | b')' | b' '));
    let low_only = ret == Scalar::Int
        && tokens.iter().all(|t| match t.kind {
            TokenKind::Operator => {
                matches!(token_text(line, t), Some("+" | "-" | "*" | "^" | "&" | "|"))
            }
            TokenKind::Intrinsic => false,
            _ => true,
        });
    let mut expression = String::new();
    let mut used = BTreeSet::new();
    let mut iter = tokens.iter().filter(|t| t.len != 0).peekable();
    let mut operands = 0;
    while let Some(token) = iter.next() {
        let at = token.start as usize;
        let part = token_text(line, token)?;
        let gap = line.text.get(cursor..at)?;
        if !gaps(gap) {
            return None;
        }
        expression.push_str(gap);
        cursor = at + part.len();
        let (word, width) = match (token.kind, part) {
            (TokenKind::Param, reg) => (*layout.registers.get(reg)?, *widths.get(reg)?),
            (TokenKind::Operator, "*(uint32_t*)") => {
                let (stop, offset) = stack_operand(line, at, layout.abi)?;
                if !loads.contains(&offset) {
                    return None;
                }
                used.insert(offset);
                let base = iter.next()?;
                if base.kind != TokenKind::Global
                    || !matches!(token_text(line, base)?, "esp" | "arm_r13")
                    || base.start as usize + base.len as usize > stop
                {
                    return None;
                }
                while let Some(t) = iter.next_if(|t| (t.start as usize) < stop) {
                    if t.start as usize + t.len as usize > stop
                        || !matches!(t.kind, TokenKind::Literal | TokenKind::Operator)
                    {
                        return None;
                    }
                }
                cursor = stop;
                (*layout.stack.get(&offset)?, 4)
            }
            (TokenKind::Literal, number) => {
                let value = decimal_or_hex(number)?;
                if ret == Scalar::Ref && (value != 0 || body != "0") {
                    return None;
                }
                operands += 1;
                expression.push_str(number);
                continue;
            }
            (TokenKind::Operator, "+" | "-" | "*" | "^" | "|" | "&" | "==" | "!=")
            | (TokenKind::Type, "(uint32_t)" | "(uint64_t)" | "(uint16_t)" | "(uint8_t)")
            | (TokenKind::Intrinsic, "__count_leading_zeros_32")
                if ret != Scalar::Ref =>
            {
                expression.push_str(part);
                continue;
            }
            (TokenKind::Operator, "<<" | ">>") if ret != Scalar::Ref => {
                let amount = iter.peek()?;
                let n = decimal_or_hex(token_text(line, amount)?)?;
                if amount.kind != TokenKind::Literal || n >= 64 {
                    return None;
                }
                if n >= 32
                    && !widths.iter().any(|(name, bytes)| {
                        *bytes == 8 && body.starts_with(&format!("{name} {part} "))
                    })
                {
                    return None;
                }
                expression.push_str(part);
                continue;
            }
            _ => return None,
        };
        let arg = layout.args.get(word.argument)?;
        if ret == Scalar::Ref
            && (word.argument == 0
                || arg.scalar != Scalar::Ref
                || (arg.ty != ret_name && ret_name != "jobject")
                || width != layout.abi.model().data_model.pointer_bytes())
        {
            return None;
        }
        operands += 1;
        expression.push_str(&layout.scalar_word(word, width, low_only)?);
        if expression.len() > MAX_TEXT_BYTES {
            return None;
        }
    }
    let rest = line.text.get(cursor..end)?;
    if !gaps(rest) || operands == 0 || (ret == Scalar::Ref && operands != 1) || used != *loads {
        return None;
    }
    expression.push_str(rest);
    let via = if ret == Scalar::Ref {
        "(uintptr_t)"
    } else {
        ""
    };
    Some(format!("    return ({ret_name}){via}({expression});"))
}

fn matches_graph(origin: &SourceSpan, graph: &FunctionPage) -> bool {
    graph.blocks[0].instructions.iter().any(|i| {
        i.address == origin.address
            && i.size == origin.size
            && i.bytes.as_str() == origin.bytes.as_str()
    })
}

pub(super) fn project(
    root: &Path,
    page: &DecompilationPage,
    declaration: &DeclaredSignature,
    candidate: &NativeCandidate,
    address: u64,
    graph: &FunctionPage,
) -> Result<Option<Vec<JniLine>>> {
    if graph.blocks[0]
        .instructions
        .iter()
        .any(|i| i.flow == "call")
        || !graph.call_targets.is_empty()
        || graph.call_targets_truncated
        || page.artifact.coverage.rendered_exact != graph.instruction_count
        || page.lines.iter().any(|line| {
            !line.call_sites.is_empty()
                || line
                    .source
                    .as_ref()
                    .is_some_and(|s| !matches_graph(s, graph))
        })
    {
        return Ok(None);
    }
    let Some(abi) = AbiId::default_for(&graph.format, &graph.architecture) else {
        return Ok(None);
    };
    let Some((layout, result)) = Layout::from_declaration(abi, declaration) else {
        return Ok(None);
    };
    let ret_name = &declaration.return_type;
    let Some((signature, widths)) = layout.header(&page.lines[0], candidate, address, ret_name)
    else {
        return Ok(None);
    };
    let Some((close, before)) = page.lines.split_last() else {
        return Ok(None);
    };
    if close.text != "}" {
        return Ok(None);
    }
    let mut lines = vec![JniLine {
        text: signature,
        origin: JniLineOrigin::DexDeclaration,
        source: None,
        original_call_sites: Vec::new(),
    }];
    match (before, result) {
        ([_], None) if graph.instruction_count == 1 => {}
        ([_, line], Some(ret)) => {
            let loads = if line.text.contains("*(uint32_t*)") {
                let Some(loads) = checked_loads(root, page, graph, abi)? else {
                    return Ok(None);
                };
                loads
            } else {
                BTreeSet::new()
            };
            let Some(text) = native_expression(line, &layout, &widths, ret, ret_name, &loads)
            else {
                return Ok(None);
            };
            lines.push(JniLine {
                text,
                origin: JniLineOrigin::TypedReturn { native_line: 1 },
                source: line.source.clone(),
                original_call_sites: Vec::new(),
            });
        }
        _ => return Ok(None),
    }
    lines.push(JniLine {
        text: close.text.clone(),
        origin: JniLineOrigin::Native {
            native_line: before.len(),
        },
        source: close.source.clone(),
        original_call_sites: Vec::new(),
    });
    Ok((lines.iter().map(|l| l.text.len()).sum::<usize>() <= MAX_TEXT_BYTES).then_some(lines))
}

#[cfg(test)]
#[path = "leaf_tests.rs"]
mod tests;
