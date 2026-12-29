//! Joins within one image. Direct paths, registrations and shared fields
//! have different meanings and never share a transitive closure.
use super::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_EFFECTS: usize = 65_536;
const MAX_DEPTH: usize = 8;
const MAX_GROUP: usize = 64;

#[derive(Default)]
pub struct Program {
    routines: BTreeMap<u64, Routine>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Hop {
    pub entry: u64,
    pub site: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effect {
    pub name: String,
    pub library: Option<String>,
    /// Caller first, ending in the named site. Each hop indexes a Site
    /// with local guards. No guards are moved outside their routine.
    pub path: Vec<Hop>,
    /// Terminal argument zero expressed in the first caller's scope.
    /// Unsubstitutable origins (e.g. a callee's own stack) stop here.
    pub first_argument: Option<Place>,
    pub partial: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEffect {
    pub registration: Hop,
    pub member: u64,
    /// Index of an effect in the same trace, starting at this member.
    pub effect: usize,
    /// Includes the registration routine as well as the direct path.
    pub partial: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    pub depth: usize,
    pub effects: Vec<Effect>,
    /// Candidates only. These are never followed as synchronous edges.
    pub member_effects: Vec<MemberEffect>,
    pub limited: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StateLink {
    /// The caller passes the same source to different routines. These are
    /// possible transitions across invocations, not an execution order.
    pub caller: u64,
    pub receiver: Place,
    pub setter_call: u64,
    pub consumer_call: u64,
    pub setter: Hop,
    pub consumer: Hop,
    pub offset: i64,
    pub bits: u16,
    pub from: u64,
    pub to: u64,
    pub partial: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct States {
    pub candidates: Vec<StateLink>,
    pub limited: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub registration: Hop,
    /// A wrapper is a dispatch candidate and may handle destruction too.
    pub dispatcher: Option<u64>,
    /// Requires a corroborated member pointer, never just captured data.
    pub member: Option<u64>,
}

fn substitute(site: &Site, p: &Place) -> Option<Place> {
    match &p.root {
        Root::Input(reg) => {
            let mut matches = site
                .arguments
                .iter()
                .filter(|a| a.register.as_ref() == Some(reg));
            let a = matches.next()?;
            if matches.next().is_some() || a.confidence == Confidence::Low {
                return None;
            }
            let src = a.source.as_ref()?;
            if matches!(src.root, Root::Literal(_)) && p.offset != 0 {
                return None;
            }
            src.plus(p.offset)
        }
        Root::Literal(_) => Some(p.clone()),
        _ => None,
    }
}

impl Routine {
    fn incomplete(&self) -> bool {
        self.status != DecompilationStatus::Complete || self.limited
    }
}

impl Program {
    /// Entries must belong to the same image and analysis profile.
    /// Returns the previous summary when reanalyzing a routine.
    pub fn insert(&mut self, routine: Routine) -> Option<Routine> {
        self.routines.insert(routine.entry, routine)
    }

    pub fn get(&self, entry: u64) -> Option<&Routine> {
        self.routines.get(&entry)
    }

    pub fn routines(&self) -> impl Iterator<Item = &Routine> {
        self.routines.values()
    }

    /// One shortest witness per (entry, library, display name). All local sites are
    /// retained in the routine. Cycles, imports and unresolved dispatches
    /// cannot create invented edges. Depth counts internal calls only.
    pub fn trace(&self, prefix: &str, depth: usize) -> Trace {
        let mut trace = Trace {
            depth: depth.min(MAX_DEPTH),
            effects: vec![],
            member_effects: vec![],
            limited: depth > MAX_DEPTH,
        };
        let mut incoming: BTreeMap<u64, Vec<(&Routine, &Site)>> = BTreeMap::new();
        let mut queue = VecDeque::new();
        let mut seen = BTreeSet::new();
        for r in self.routines() {
            for s in &r.calls {
                if let Some(target) = s.direct() {
                    incoming.entry(target).or_default().push((r, s));
                }
                if let Some(name) = &s.name
                    && s.kind != CalleeKind::Indirect
                    && name.starts_with(prefix)
                    && seen.len() < MAX_EFFECTS
                    && seen.insert((r.entry, name.as_str(), s.library.as_deref()))
                {
                    if seen.len() == MAX_EFFECTS {
                        trace.limited = true;
                    }
                    queue.push_back((
                        (name.as_str(), s.library.as_deref()),
                        Effect {
                            library: s.library.clone(),
                            name: name.clone(),
                            path: vec![Hop {
                                entry: r.entry,
                                site: s.address,
                            }],
                            first_argument: s.argument(0).cloned(),
                            partial: r.incomplete(),
                        },
                    ));
                }
            }
        }
        while let Some(((name, library), effect)) = queue.pop_front() {
            if effect.path.len() <= trace.depth
                && let Some(parents) = incoming.get(&effect.path[0].entry)
            {
                for &(r, s) in parents {
                    if seen.contains(&(r.entry, name, library)) {
                        continue;
                    }
                    if seen.len() >= MAX_EFFECTS {
                        trace.limited = true;
                        break;
                    }
                    seen.insert((r.entry, name, library));
                    let mut next = effect.clone();
                    next.path.insert(
                        0,
                        Hop {
                            entry: r.entry,
                            site: s.address,
                        },
                    );
                    next.first_argument = effect
                        .first_argument
                        .as_ref()
                        .and_then(|p| substitute(s, p));
                    next.partial |= r.incomplete();
                    queue.push_back(((name, library), next));
                }
            }
            trace.effects.push(effect);
        }
        let mut by_entry: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for (i, e) in trace.effects.iter().enumerate() {
            by_entry.entry(e.path[0].entry).or_default().push(i);
        }
        for b in self.bindings() {
            if let Some(member) = b.member
                && let Some(indices) = by_entry.get(&member)
            {
                for &effect in indices {
                    if trace.member_effects.len() >= MAX_EFFECTS {
                        trace.limited = true;
                        return trace;
                    }
                    trace.member_effects.push(MemberEffect {
                        registration: b.registration,
                        partial: trace.effects[effect].partial
                            || self.routines[&b.registration.entry].incomplete(),
                        member,
                        effect,
                    });
                }
            }
        }
        trace
    }

    /// Link only values for which a decompilation exists in this program.
    /// Keep unresolved registrations, including named requests.
    pub fn bindings(&self) -> Vec<Binding> {
        let known = |word: &Word| match word.value {
            Place {
                root: Root::Literal(n),
                offset: 0,
            } if n != 0 && self.get(n).is_some() => Some(n),
            _ => None,
        };
        let mut bindings = vec![];
        for r in self.routines() {
            for event in &r.requests {
                let registration = Hop {
                    entry: r.entry,
                    site: event.site,
                };
                let dispatcher = event.wrapper_word.as_ref().and_then(known);
                let member = event
                    .slot_word
                    .as_ref()
                    .filter(|_| {
                        event.slot_copied
                            && event.request == Request::Connect
                            && event.context.is_some()
                    })
                    .and_then(known);
                bindings.push(Binding {
                    registration,
                    dispatcher,
                    member,
                });
            }
        }
        bindings
    }

    /// Join a literal setter with a guarded rewrite of the same input
    /// field. Require a common caller and identical actual receiver source.
    /// A shared field offset by itself supplies no link.
    pub fn states(&self) -> States {
        let mut result = States {
            candidates: vec![],
            limited: false,
        };
        for caller in self.routines() {
            let mut groups = BTreeMap::new();
            for call in &caller.calls {
                let Some(callee) = call.direct().and_then(|t| self.get(t)) else {
                    continue;
                };
                for write in &callee.writes {
                    let p = &write.field.place;
                    let Root::Input(reg) = &p.root else { continue };
                    let base = Place {
                        root: Root::Input(reg.clone()),
                        offset: 0,
                    };
                    let Some(receiver) = substitute(call, &base) else {
                        continue;
                    };
                    if !matches!(receiver.root, Root::Input(_) | Root::Result(_)) {
                        continue;
                    }
                    let key = (receiver, p.offset, write.field.bits);
                    let group = groups.entry(key).or_insert_with(Vec::new);
                    if group.len() < MAX_GROUP {
                        group.push((call.address, callee.entry, write));
                    } else {
                        result.limited = true;
                    }
                }
            }
            for ((receiver, offset, bits), group) in groups {
                for &(consumer_call, dst, rewrite) in &group {
                    let Some(test) = rewrite.guards.iter().find(
                        |g| matches!(&g.subject,Subject::Field(field) if *field==rewrite.field),
                    ) else {
                        continue;
                    };
                    for &(setter_call, src, set) in &group {
                        if src == dst
                            || set.site == rewrite.site
                            || set.value == rewrite.value
                            || (set.value == test.value) != test.equal
                            || (rewrite.value == test.value) == test.equal
                        {
                            continue;
                        }
                        if result.candidates.len() >= MAX_EFFECTS {
                            result.limited = true;
                            return result;
                        }
                        result.candidates.push(StateLink {
                            caller: caller.entry,
                            receiver: receiver.clone(),
                            setter_call,
                            consumer_call,
                            setter: Hop {
                                entry: src,
                                site: set.site,
                            },
                            consumer: Hop {
                                entry: dst,
                                site: rewrite.site,
                            },
                            offset,
                            bits,
                            from: set.value,
                            to: rewrite.value,
                            partial: [caller.entry, src, dst].iter().any(|e| {
                                let r = &self.routines[e];
                                r.incomplete()
                            }),
                        });
                    }
                }
            }
        }
        result
    }
}
