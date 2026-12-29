//! Optional, image-local summaries of an emitted native decompilation.
//!
//! Collect a [Routine] before discarding the emitter. [Program] links those
//! summaries without opening an image, resolving imports or running callbacks.
//! A site is scoped by its routine, even for overlapping function ranges.
//! Guards are necessary conditions in the modeled graph, never a claim of
//! reachability. Event bindings and state transfers are candidates.

use super::{DecompilationStatus, calls::CalleeKind, confidence::Confidence};
use serde::{Deserialize, Serialize};

mod extract;
mod link;
mod qt;
#[cfg(test)]
mod tests;

pub use link::{Binding, Effect, Hop, MemberEffect, Program, StateLink, States, Trace};

/// Origins are scoped to a single routine. `Read` deliberately keeps the
/// SSA identity, so two reads at the same offset need not be the same object.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Root {
    Input(String),
    Stack,
    Result(u64),
    Literal(u64),
    Read(u32),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Place {
    pub root: Root,
    pub offset: i64,
}

impl Place {
    fn plus(&self, delta: i64) -> Option<Self> {
        Some(Self {
            root: self.root.clone(),
            offset: self.offset.checked_add(delta)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argument {
    pub position: usize,
    pub confidence: Confidence,
    /// Missing for stack positions and other non-register arguments.
    pub register: Option<String>,
    /// Absent for withheld, unknown, tainted or unsupported expressions.
    pub source: Option<Place>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub place: Place,
    pub bits: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Subject {
    Result { site: u64, low_bits: u16 },
    Field(Field),
}

/// Test on the path to a recorded effect. The condition is equality when
/// `equal` is true, inequality otherwise. The value is a bit pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guard {
    pub branch: u64,
    pub subject: Subject,
    pub equal: bool,
    pub value: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub address: u64,
    pub block: u64,
    pub kind: CalleeKind,
    pub target: Option<u64>,
    pub name: Option<String>,
    pub library: Option<String>,
    pub tail: bool,
    pub arguments: Vec<Argument>,
    pub guards: Vec<Guard>,
}

impl Site {
    fn argument(&self, position: usize) -> Option<&Place> {
        let arg = self.arguments.get(position)?;
        if arg.position != position {
            return None;
        }
        arg.source.as_ref()
    }

    fn direct(&self) -> Option<u64> {
        match self.kind {
            CalleeKind::Address | CalleeKind::Symbol => self.target,
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Write {
    pub site: u64,
    pub block: u64,
    pub field: Field,
    pub value: u64,
    pub guards: Vec<Guard>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Construct,
    Destroy,
    HandleCreated,
    HandleDestroyed,
    DeleteRequested,
    ContextObserved,
    SenderObserved,
}

/// A local observation. A start must agree on all modeled incoming paths.
/// This does not establish ownership or resource release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lifetime {
    pub site: u64,
    pub object: Place,
    pub class: Option<String>,
    pub action: Action,
    pub began_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Connect,
    Timer,
    Invoke,
}

/// An earlier word stored in a known location. A stack slot carried
/// across intervening calls is explicitly weaker evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Word {
    pub store: u64,
    pub value: Place,
    pub crossed_calls: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub site: u64,
    pub request: Request,
    pub sender: Option<Place>,
    pub context: Option<Place>,
    pub signal_word: Option<Word>,
    pub slot_word: Option<Word>,
    pub wrapper_word: Option<Word>,
    pub payload_word: Option<Word>,
    /// The functor payload reuses the slot word or reads the same stack store.
    pub slot_copied: bool,
    pub method: Option<String>,
    pub mode: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routine {
    pub entry: u64,
    pub status: DecompilationStatus,
    pub calls: Vec<Site>,
    pub writes: Vec<Write>,
    pub lifetimes: Vec<Lifetime>,
    pub requests: Vec<Event>,
    /// At least one bounded walk or argument list reached its limit.
    pub limited: bool,
}
