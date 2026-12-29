//! A variadic declaration can establish a string boundary even when the
//! preceding byte is the high byte of a floating-point constant. Keep the
//! proof local to the actual format argument, never to a numeric address.
use super::*;
use crate::decompile::literals::{self, StringWindow};
use crate::decompile::protos::{self, Family};

pub(super) struct CallFormat {
    pub(super) family: FormatFamily,
    pub(super) text: String,
}

impl CallFormat {
    pub(super) fn read(
        function: &Function,
        name: Option<&str>,
        prototype: Prototype,
        args: &[RecoveredArg],
        callees: &dyn CalleeSource,
        pointed: Option<(&mut FormatPointers, InsnIx)>,
    ) -> Option<Self> {
        let name = name?;
        let family = format_family(name)?;
        let slot = usize::from(prototype.parameters).checked_sub(1)?;
        let arg = args.get(slot)?;
        let Op::Const(constant) = function.value(arg.value).op else {
            return None;
        };
        let address = u64::try_from(constant.get()).ok()?;
        let text = match callees.string_at(address) {
            Some((text, false)) => text,
            Some((_, true)) => return None,
            None => {
                let (pointers, instruction) = pointed?;
                if arg.unknown
                    || !matches!(
                        name,
                        "printf"
                            | "__printf_chk"
                            | "fprintf"
                            | "__fprintf_chk"
                            | "sprintf"
                            | "__sprintf_chk"
                            | "snprintf"
                            | "__snprintf_chk"
                    )
                {
                    return None;
                }
                // A matching name alone gives no declaration. Check both
                // the bound libc row and its last fixed argument.
                let row = protos::lookup(Family::Posix, None, name)?.prototype;
                if !row.is_variadic()
                    || row.row_id().0 != prototype.row
                    || row.param_count() != slot + 1
                {
                    return None;
                }
                let text = pointers.probe(callees, address)?;
                pointers
                    .sites
                    .insert((instruction, slot, arg.value, address));
                text
            }
        };
        Some(Self { family, text })
    }

    pub(super) fn arguments(&self) -> Option<Vec<FormatArgument>> {
        let mut args = Vec::new();
        each_conversion(&self.text, self.family, |arg| args.push(arg))?;
        Some(args)
    }

    pub(super) fn kinds(&self) -> Option<Vec<bool>> {
        Self::register_kinds(self.arguments()?)
    }

    pub(super) fn register_kinds(args: Vec<FormatArgument>) -> Option<Vec<bool>> {
        args.into_iter()
            .map(|arg| match arg {
                FormatArgument::Integer => Some(false),
                FormatArgument::Double => Some(true),
                FormatArgument::LongDouble => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default)]
pub(in crate::decompile) struct FormatPointers {
    pub(in crate::decompile) windows: BTreeMap<u64, Option<StringWindow>>,
    sites: BTreeSet<(InsnIx, usize, ValueId, u64)>,
    pub(in crate::decompile) bytes: usize,
    pub(in crate::decompile) limited: bool,
}

impl FormatPointers {
    fn probe(&mut self, callees: &dyn CalleeSource, address: u64) -> Option<String> {
        let source = callees.constant_literals()?;
        let full = self.windows.len() >= literals::MAX_CONSTANTS;
        let window = match self.windows.entry(address) {
            std::collections::btree_map::Entry::Occupied(hit) => hit.into_mut(),
            std::collections::btree_map::Entry::Vacant(slot) if !full => {
                // The literal pass reuses both hits and misses. Even if all
                // 128 probes succeed they cost only 128 * (256 + 1) bytes.
                let bytes = source.layer_string_window(address, literals::FIRST_READ_BYTES);
                if let Some(w) = &bytes {
                    self.bytes += w.bytes.len() + 1;
                }
                slot.insert(bytes)
            }
            _ => {
                self.limited = true;
                return None;
            }
        }
        .as_ref()?;
        if window.wide {
            return None;
        }
        let end = window.bytes.iter().position(|&byte| byte == 0)?;
        let run = &window.bytes[..end];
        if !run
            .iter()
            .all(|byte| matches!(*byte, 0x20..=0x7e | b'\t' | b'\n' | b'\r'))
        {
            return None;
        }
        let text = std::str::from_utf8(run).ok()?;
        let (ints, floats) = format_conversions(text, FormatFamily::Printf)?;
        (ints + floats != 0).then(|| text.to_owned())
    }

    pub(in crate::decompile) fn literal(
        &self,
        address: u64,
        id: ValueId,
        calls: &[RecoveredCall],
        uses: &[(usize, usize)],
    ) -> Option<literals::Literal> {
        let mut window = self.windows.get(&address)?.clone()?;
        if uses.is_empty()
            || !uses.iter().all(|&(site, slot)| {
                self.sites
                    .contains(&(calls[site].instruction, slot, id, address))
            })
        {
            return None;
        }
        window.previous = None;
        literals::string_literal(&window, address)
    }
}
