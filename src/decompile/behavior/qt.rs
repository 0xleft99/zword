//! Qt 5 Core, MS x64. Keep private layout observations separate from
//! binding named functions. The payload of an arbitrary functor is data.
use super::{extract::Extract, *};
use crate::decompile::{
    calls::RecoveredCall,
    hir::{Op, RetLoc, ValueId},
    literals::Shape,
};
use std::collections::BTreeMap;

fn literal(place: &Place) -> Option<u64> {
    match place {
        Place {
            root: Root::Literal(n),
            offset: 0,
        } => Some(*n),
        _ => None,
    }
}

fn object(p: &Place) -> bool {
    !matches!(p.root, Root::Literal(_))
}

fn qt_core(site: &Site) -> bool {
    site.kind == CalleeKind::Import
        && site
            .library
            .as_deref()
            .is_some_and(|lib| lib.eq_ignore_ascii_case("Qt5Core.dll"))
}

impl Extract<'_> {
    /// Backwards along memory SSA, never instruction address order. Stop at
    /// joins, overlapping writes, unclassified stores and escaping arguments.
    /// Disjoint stack slots and distinct base classes are the only skips.
    fn word(&self, mem: ValueId, at: &Place) -> Option<Word> {
        self.stored_word(mem, at, false)
    }

    pub(super) fn stored_word(&self, mut mem: ValueId, at: &Place, strict: bool) -> Option<Word> {
        let stack = matches!(at.root, Root::Stack);
        if !stack && !matches!(at.root, Root::Result(_)) {
            return None;
        }
        let mut crossed_calls = false;
        for _ in 0..64 {
            match self.f.value(mem).op {
                Op::Store { addr, v, mem_in } => {
                    let dest = self.place(addr)?;
                    let bits = self.f.value(v).bits;
                    if dest == *at {
                        if bits != 64 {
                            return None;
                        }
                        return Some(Word {
                            store: self.origin(mem)?,
                            value: self.place(v)?,
                            crossed_calls,
                        });
                    }
                    if dest.root == at.root {
                        if bits == 0
                            || (dest.offset < at.offset.checked_add(8)?
                                && at.offset
                                    < dest.offset.checked_add(i64::from(bits.div_ceil(8)))?)
                        {
                            return None;
                        }
                    } else if strict
                        || !matches!(
                            (&at.root, &dest.root),
                            (Root::Stack, Root::Result(_)) | (Root::Result(_), Root::Stack)
                        )
                    {
                        return None;
                    }
                    mem = mem_in;
                }
                Op::CallResult {
                    call,
                    loc: RetLoc::Memory(_),
                } if stack && !strict => {
                    let c = self.table.of_value(call)?;
                    if c.hide_arguments
                        || c.incomplete_arguments
                        || c.args.iter().any(|a| {
                            a.unknown || self.place(a.value).is_none_or(|p| p.root == Root::Stack)
                        })
                    {
                        return None;
                    }
                    let Op::Call(raw) = &self.f.value(call).op else {
                        return None;
                    };
                    crossed_calls = true;
                    mem = raw.mem;
                }
                _ => return None,
            }
        }
        self.limited.set(true);
        None
    }

    fn copied(&self, slot: &Word, payload: &Word) -> bool {
        if literal(&slot.value).is_some() && slot.value == payload.value {
            return true;
        }
        let Place {
            root: Root::Read(id),
            offset: 0,
        } = payload.value
        else {
            return false;
        };
        let Op::Load { addr, mem } = self.f.value(id).op else {
            return false;
        };
        self.place(addr)
            .and_then(|p| self.word(mem, &p))
            .is_some_and(|w| w.store == slot.store && w.value == slot.value)
    }

    pub fn event(&self, s: &Site, c: &RecoveredCall, mem: ValueId) -> Option<Event> {
        if !qt_core(s) {
            return None;
        }
        let name = s.name.as_deref()?;
        let (request, context, functor) = match name {
            "QObject::connectImpl" => (Request::Connect, 3, Some(5)),
            "QTimer::singleShotImpl" => (Request::Timer, 2, Some(3)),
            "QMetaObject::invokeMethod" => (Request::Invoke, 0, None),
            _ => return None,
        };
        // Inferred display lists may have holes. Never shift later
        // register or stack arguments into a missing ABI position.
        let arg = |i: usize| {
            let a = s.arguments.get(i)?;
            if i < 4 {
                if a.register.as_deref() != Some(["rcx", "rdx", "r8", "r9"][i]) {
                    return None;
                }
            } else if !matches!(c.args.get(i)?.place, crate::decompile::calls::ArgPlace::Stack{offset} if offset as usize==i*8)
            {
                return None;
            }
            s.argument(i)
        };
        let mut event = Event {
            site: s.address,
            request,
            sender: None,
            context: arg(context).filter(|p| object(p)).cloned(),
            signal_word: None,
            slot_word: None,
            wrapper_word: None,
            payload_word: None,
            slot_copied: false,
            method: None,
            mode: None,
        };
        if let Some(i) = functor
            && let Some(base) = arg(i)
            && matches!(base.root, Root::Result(_))
            && base.offset == 0
        {
            event.wrapper_word = base.plus(8).and_then(|p| self.word(mem, &p));
            event.payload_word = base.plus(16).and_then(|p| self.word(mem, &p));
        }
        match request {
            Request::Connect => {
                event.sender = arg(1).filter(|p| object(p)).cloned();
                event.signal_word = arg(2).and_then(|p| self.word(mem, p));
                event.slot_word = arg(4).and_then(|p| self.word(mem, p));
                event.mode = arg(6).and_then(literal);
                if let (Some(slot), Some(payload)) = (&event.slot_word, &event.payload_word) {
                    event.slot_copied = self.copied(slot, payload);
                }
            }
            Request::Invoke => {
                // Use only the literal emitted for the actual member operand.
                if let Some(a) = c.args.get(1)
                    && let Some(shown) = self.table.constants.get(a.value)
                    && shown.shape == Shape::String
                    && arg(1).and_then(literal) == Some(shown.address)
                    && let Some(method) = shown
                        .text
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                    && !method.is_empty()
                    && method
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    event.method = Some(method.to_owned());
                    event.mode = arg(2).and_then(literal);
                }
            }
            Request::Timer => {}
        }
        Some(event)
    }
}

fn constructor_or_destructor(s: &Site) -> Option<(&str, Action)> {
    if !matches!(s.kind, CalleeKind::Import | CalleeKind::Symbol) {
        return None;
    }
    let (class, method) = s.name.as_deref()?.rsplit_once("::")?;
    let short = class.rsplit("::").next()?;
    if short.is_empty() {
        return None;
    }
    if method == short {
        Some((class, Action::Construct))
    } else if method.strip_prefix('~') == Some(short) {
        Some((class, Action::Destroy))
    } else {
        None
    }
}

const CONNECTION: &str = "QMetaObject::Connection";

// Only a common start on *every* incoming path survives. Back edges are
// unknown here. Never carry an earlier generation around a loop.
type Live<'a> = BTreeMap<(&'a Place, &'a str), u64>;

fn incoming<'a>(preds: &[u32], exits: &[Live<'a>]) -> Live<'a> {
    let Some((first, others)) = preds.split_first() else {
        return Live::new();
    };
    let Some(start) = exits.get(*first as usize) else {
        return Live::new();
    };
    let mut live = start.clone();
    for pred in others {
        let Some(other) = exits.get(*pred as usize) else {
            return Live::new();
        };
        live.retain(|key, value| other.get(key) == Some(value));
        if live.is_empty() {
            break;
        }
    }
    live
}

fn observe(live: &Live<'_>, site: u64, p: &Place, action: Action) -> Lifetime {
    let mut starts = live.iter().filter(|((object, _), _)| *object == p);
    let mut event = Lifetime {
        site,
        object: p.clone(),
        class: None,
        action,
        began_at: None,
    };
    if let Some(((_, class), start)) = starts.next()
        && starts.next().is_none()
    {
        event.began_at = Some(*start);
        event.class = Some(class.to_string());
    }
    event
}

pub(super) fn lifetimes<'a>(
    r: &'a Routine,
    blocks: impl IntoIterator<Item = &'a [u32]>,
    ends: &[usize],
    limited: &std::cell::Cell<bool>,
) -> Vec<Lifetime> {
    let mut exits = vec![];
    let mut result = vec![];
    let mut events = r.requests.iter().peekable();
    let mut start = 0;
    for (preds, &end) in blocks.into_iter().zip(ends) {
        let mut live = incoming(preds, &exits);
        for s in &r.calls[start..end] {
            let event = events.next_if(|e| e.site == s.address);
            if let Some(context) = event.and_then(|e| e.context.as_ref()) {
                result.push(observe(&live, s.address, context, Action::ContextObserved));
            }
            if let Some(sender) = event.and_then(|e| e.sender.as_ref()) {
                result.push(observe(&live, s.address, sender, Action::SenderObserved));
            }
            let Some(p) = s.argument(0).filter(|p| object(p)) else {
                continue;
            };
            let (class, action) = if event.is_some_and(|e| e.request == Request::Connect) {
                (CONNECTION, Action::HandleCreated)
            } else if qt_core(s) && s.name.as_deref() == Some("QObject::deleteLater") {
                result.push(observe(&live, s.address, p, Action::DeleteRequested));
                continue;
            } else if let Some((class, action)) = constructor_or_destructor(s) {
                if class == CONNECTION && action == Action::Destroy {
                    (class, Action::HandleDestroyed)
                } else {
                    (class, action)
                }
            } else {
                continue;
            };
            let key = (p, class);
            let began_at = match action {
                Action::Construct | Action::HandleCreated => {
                    // Limit simultaneous generations, not total observations.
                    if live.len() >= 128 {
                        limited.set(true);
                        live.clear();
                    }
                    live.insert(key, s.address);
                    None
                }
                Action::Destroy | Action::HandleDestroyed => live.remove(&key),
                _ => None,
            };
            result.push(Lifetime {
                site: s.address,
                object: p.clone(),
                class: Some(class.to_owned()),
                action,
                began_at,
            });
        }
        exits.push(live);
        start = end;
    }
    result
}
