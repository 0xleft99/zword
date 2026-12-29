//! Evidence for byte slices in read-only string pools. An address alone
//! cannot distinguish a suffix, a prefix or a whole C string. Keep the
//! extent on the SSA value, never on the address shared by several values.

use super::{
    ByValue, Function, Literal, MAX_STRING_BYTES, Op, StringWindow, User, ValueId, candidate,
};
use crate::decompile::calls::{
    ArgPlace, CallTable, CalleeKind, CalleeSource, RecoveredCall, Source, argument_registers,
};
use crate::ir::CallConvention;

// A UTF-16 string beginning with a CJK or supplementary character has no
// zero high byte. Only a declared Windows input string is strong enough
// evidence to bypass that test and the previous-byte heuristic.
pub(super) fn wide_input(
    function: &Function,
    users: &ByValue<User>,
    calls: &CallTable,
    callees: &dyn CalleeSource,
    id: ValueId,
) -> bool {
    use crate::decompile::protos::TypeKind;
    let mut found = false;
    for &user in users.of(id) {
        let Some(call) = (match user {
            User::Value(reader) => calls.of_value(reader),
            User::Terminator(block) => calls.of_block(block),
        }) else {
            return false;
        };
        if call.convention != Some(CallConvention::MicrosoftX64) || call.arity != Source::Prototype
        {
            return false;
        }
        let Some(row) = call.declared_row(function, callees) else {
            return false;
        };
        let mut there = false;
        for (i, arg) in call.args.iter().enumerate() {
            if arg.value != id {
                continue;
            }
            let Some(param) = row.params().nth(i) else {
                return false;
            };
            let TypeKind::Pointer {
                pointee,
                const_pointee,
            } = param.ty.resolved().kind()
            else {
                return false;
            };
            if arg.unknown
                || arg.float.is_some()
                || !const_pointee
                || !(matches!(param.ty.typedef_name(), Some("PCWSTR" | "LPCWSTR"))
                    || matches!(pointee.typedef_name(), Some("WCHAR" | "wchar_t")))
            {
                return false;
            }
            there = true;
        }
        if !there {
            return false;
        }
        found = true;
    }
    found
}

fn call_length(
    function: &Function,
    call: &RecoveredCall,
    id: ValueId,
    callees: &dyn CalleeSource,
) -> Option<usize> {
    if call.arity == Source::Prototype
        || call.kind == CalleeKind::Import
        || call.signature_evidence.is_some()
        || call.slot.is_some()
        || (call.name.is_some() && call.declared_row(function, callees).is_some())
    {
        return None;
    }
    let abi = call.convention?;
    if !matches!(
        abi,
        CallConvention::MicrosoftX64 | CallConvention::SysvAmd64
    ) {
        return None;
    }
    let mut found = None;
    for (index, pointer) in call.args.iter().enumerate() {
        if pointer.value != id {
            continue;
        }
        let length = call.args.get(index + 1)?;
        if pointer.unknown || length.unknown || pointer.float.is_some() || length.float.is_some() {
            return None;
        }
        let adjacent = match (pointer.place, length.place) {
            (ArgPlace::Register(a), ArgPlace::Register(b)) => argument_registers(abi)
                .windows(2)
                .any(|r| function.var_is(a, r[0]) && function.var_is(b, r[1])),
            (ArgPlace::Stack { offset: a }, ArgPlace::Stack { offset: b }) => {
                a.checked_add(8) == Some(b)
            }
            _ => false,
        };
        if !adjacent {
            return None;
        }
        let n = usize::try_from(candidate(function, length.value)?).ok()?;
        if found.replace(n).is_some_and(|prev| prev != n) {
            return None;
        }
    }
    found
}

// Both store orders are common. A compiler may schedule stores to other
// fields between the two. Follow a single memory chain, skipping at most
// three writes proved disjoint from BOTH words by their base and extent.
// A call, unproved alias, ordered access or fork stops the walk.
pub(super) fn store_length(
    function: &Function,
    users: &ByValue<User>,
    store: ValueId,
    id: ValueId,
) -> Option<(usize, ValueId)> {
    let Op::Store { addr, v, .. } = function.value(store).op else {
        return None;
    };
    if v != id || addr == v || function.memory_order(store).is_some() {
        return None;
    }
    let search = |forward: bool| {
        let mut current = store;
        for _ in 0..4 {
            let next = if forward {
                let [User::Value(next)] = users.of(current) else {
                    return None;
                };
                *next
            } else {
                let Op::Store { mem_in, .. } = function.value(current).op else {
                    return None;
                };
                if !matches!(users.of(mem_in), [User::Value(user)] if *user==current) {
                    return None;
                }
                mem_in
            };
            let Op::Store {
                mem_in,
                addr: other,
                v: value,
            } = function.value(next).op
            else {
                return None;
            };
            if (forward && mem_in != current) || function.memory_order(next).is_some() {
                return None;
            }
            let distance = crate::decompile::condense_alias::field_distance(function, addr, other)?;
            let bits = function.value(value).bits;
            if distance == 8 {
                return if bits == 64 {
                    Some((usize::try_from(candidate(function, value)?).ok()?, next))
                } else {
                    None
                };
            }
            if bits == 0 || (distance < 16 && distance > -i32::from(bits.div_ceil(8))) {
                return None;
            }
            current = next;
        }
        None
    };
    let before = search(false);
    let after = search(true);
    // Two equal stores support the same interpretation. Prefer the
    // later definition for a possible consumer of this pair.
    if matches!((before,after),(Some((a,_)),Some((b,_))) if a!=b) {
        return None;
    }
    after.or(before)
}

// The machine-state record may keep RAX when a temporary is still in
// it at a Microsoft x64 call. Do not use that observation as an argument
// or let it invalidate an independently witnessed store/length pair.
// Reject multiple occurrences, declarations, register inputs, hidden
// arguments and the register holding an indirect target.
fn incidental_rax(
    function: &Function,
    site: &crate::decompile::hir::CallSite,
    call: &RecoveredCall,
    id: ValueId,
) -> bool {
    use crate::decompile::hir::{ArgLoc, Target};
    if site.convention != Some(CallConvention::MicrosoftX64)
        || site.convention != call.convention
        || matches!(site.target, Target::Indirect { value } if value == id)
        || call.args.iter().any(|a| a.value == id)
        || call.carried.is_some_and(|a| a.value == id)
        || call.register_inputs().any(|a| a.value == id)
    {
        return false;
    }
    let mut candidates = site.args.iter().filter(|arg| arg.value == id);
    let Some(arg) = candidates.next() else {
        return false;
    };
    let ArgLoc::Register(var) = arg.loc;
    function.var_is(var, "rax")
        && arg.declared.is_no()
        && !arg.pointer
        && candidates.next().is_none()
}

pub(super) fn extent(
    function: &Function,
    users: &ByValue<User>,
    calls: &CallTable,
    callees: &dyn CalleeSource,
    id: ValueId,
) -> Option<usize> {
    if function.value(id).bits != 64 {
        return None;
    }
    let mut found = None;
    for &user in users.of(id) {
        let n = match user {
            User::Value(reader) if matches!(function.value(reader).op, Op::Store { .. }) => {
                store_length(function, users, reader, id)?.0
            }
            User::Value(reader) => {
                let call = calls.of_value(reader)?;
                if let Op::Call(site) = &function.value(reader).op
                    && incidental_rax(function, site, call, id)
                {
                    continue;
                }
                call_length(function, call, id, callees)?
            }
            User::Terminator(block) => call_length(function, calls.of_block(block)?, id, callees)?,
        };
        if !(2..=MAX_STRING_BYTES).contains(&n) || found.replace(n).is_some_and(|prev| prev != n) {
            return None;
        }
    }
    found
}

pub(super) fn decode(window: &StringWindow, n: usize) -> Option<Literal> {
    let bytes = window.bytes.get(..n)?;
    let s = std::str::from_utf8(bytes).ok()?;
    // Tiny ASCII fragments and padding are especially ambiguous. Count
    // characters, not code units, for the minimum evidence of actual text.
    if !(2..=MAX_STRING_BYTES).contains(&n)
        || n < 4 && s.is_ascii()
        || !s.chars().all(super::textual)
        || s.chars().filter(|c| c.is_alphanumeric()).take(2).count() < 2
    {
        return None;
    }
    let (body, truncated) = super::escape_chars_mode(s.chars(), false, true);
    Some(Literal {
        text: format!("\"{body}\""),
        truncated: truncated.then_some(n),
    })
}

/// A recurring pointer/length pair at the same storage location, or
/// argument number of the same directly called routine.
#[derive(PartialEq, Eq, Hash, Clone, Copy)]
enum Pair {
    Store(crate::decompile::condense_alias::Base, i128),
    Argument(u64, usize),
}

fn pair(
    function: &Function,
    users: &ByValue<User>,
    calls: &CallTable,
    id: ValueId,
) -> Option<Pair> {
    let [user] = users.of(id) else {
        return None;
    };
    let call = match *user {
        User::Value(reader) => {
            if let Op::Store { addr, v, .. } = function.value(reader).op
                && v == id
            {
                let (base, offset) = crate::decompile::condense_alias::split(function, addr)?;
                return Some(Pair::Store(base, offset));
            }
            calls.of_value(reader)?
        }
        User::Terminator(block) => calls.of_block(block)?,
    };
    let position = call.args.iter().position(|a| a.value == id)?;
    Some(Pair::Argument(call.target?, position))
}

#[derive(Default)]
struct Repeats {
    addresses: super::IdSet<u64>,
    boundaries: super::IdSet<u64>,
    conflict: bool,
}

impl Repeats {
    fn observe(&mut self, addr: u64, word: usize, ends: Ends) {
        if word.is_multiple_of(2) || ends.full && !ends.short {
            self.conflict = true;
        }
        self.addresses.insert(addr);
        if ends.short && !ends.full && word >= 13 {
            self.boundaries.insert(addr);
        }
    }

    fn supports(&self) -> bool {
        !self.conflict && self.addresses.len() >= 4 && self.boundaries.len() >= 2
    }
}

/// Distinct data addresses observed just after a hypothetical view.
#[derive(Clone, Copy, Default)]
pub(super) struct Ends {
    full: bool,
    short: bool,
    repeated: bool,
}

impl Ends {
    fn at(starts: &super::IdSet<u64>, address: u64, word: usize) -> Self {
        let used = |n| address.checked_add(n).is_some_and(|a| starts.contains(&a));
        Self {
            full: used(word as u64),
            short: used((word >> 1) as u64),
            repeated: false,
        }
    }
}

// A word that is merely odd is not evidence of tagging. Use corroboration
// only if the same pair has at least four distinct pointers, all lengths
// are odd, and two independently referenced next objects agree with the
// shifted extents. This pass reads no additional image bytes.
pub(super) fn boundaries(
    function: &Function,
    users: &ByValue<User>,
    calls: &CallTable,
    candidates: &[(ValueId, u64, bool)],
    extents: &super::IdMap<ValueId, usize>,
    starts: &super::IdSet<u64>,
) -> super::IdMap<ValueId, Ends> {
    let mut ends = super::IdMap::default();
    let mut groups = std::collections::HashMap::<Pair, Repeats>::new();
    let mut keys = Vec::new();
    for &(id, address, _) in candidates {
        let Some(&n) = extents.get(&id) else { continue };
        let view = Ends::at(starts, address, n);
        ends.insert(id, view);
        if extents.len() >= 4
            && let Some(key) = pair(function, users, calls, id)
        {
            groups.entry(key).or_default().observe(address, n, view);
            keys.push((id, key));
        }
    }
    for (id, key) in keys {
        if groups[&key].supports()
            && let Some(view) = ends.get_mut(&id)
        {
            view.repeated = true;
        }
    }
    ends
}

/// Some two-word string views carry the byte length shifted left by one
/// and tagged in the low bit. Prefer a complete ordinary view. A shorter
/// ambiguous view can win only at an independently referenced boundary
/// with the raw end in the middle of text. Always expose the original
/// word and the uncertainty. A matching C literal wins at the use site.
pub(super) fn interpret(
    window: &StringWindow,
    word: usize,
    ends: Ends,
) -> Option<(Literal, super::SliceLength)> {
    use super::SliceLength;
    let plain = decode(window, word).map(|s| (s, SliceLength::Bytes(word)));
    let n = word >> 1;
    if word.is_multiple_of(2) || n < 6 || word > MAX_STRING_BYTES || window.bytes.len() < word {
        return plain;
    }
    let boundary = |c| matches!(c,0..=8|11..=12|14..=31|0x7f..=0xc1|0xf5..=0xff);
    if plain.is_some()
        && (!ends.short || ends.full || window.bytes.get(word).is_none_or(|&c| boundary(c)))
    {
        return plain;
    }
    if (!ends.short && !ends.repeated && !boundary(window.bytes[n]))
        || (window.bytes[..n].is_ascii() && n < 8)
    {
        return plain;
    }
    decode(window, n)
        .map(|s| (s, SliceLength::Tagged(word)))
        .or(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_odd_words_need_two_distinct_boundaries_without_a_conflict() {
        let mut group = Repeats::default();
        let short = Ends {
            short: true,
            ..Ends::default()
        };
        for address in [1, 1, 1, 1] {
            group.observe(address, 17, short);
        }
        group.observe(2, 21, short);
        group.observe(3, 29, Ends::default());
        assert!(!group.supports());
        group.observe(4, 15, Ends::default());
        assert!(group.supports());
        group.observe(5, 16, Ends::default());
        assert!(!group.supports());
    }

    #[test]
    fn an_ordinary_end_or_an_unavailable_full_view_is_not_overridden() {
        let mut window = StringWindow {
            previous: Some(1),
            wide: false,
            pure: false,
            bytes: b"abcdefghijklmnoqrstuv".to_vec(),
        };
        let short = Ends {
            short: true,
            ..Ends::default()
        };
        let length = |w: &StringWindow, n, e| interpret(w, n, e).map(|x| x.1.byte_len());
        assert_eq!(length(&window, 17, short), Some(8));
        assert_eq!(
            length(
                &window,
                17,
                Ends {
                    full: true,
                    ..short
                }
            ),
            Some(17)
        );
        assert_eq!(
            length(
                &window,
                17,
                Ends {
                    repeated: true,
                    ..Ends::default()
                }
            ),
            Some(17)
        );
        assert_eq!(length(&window, 25, short), None);
        window.bytes[17] = 0;
        assert_eq!(length(&window, 17, short), Some(17));
    }
}
