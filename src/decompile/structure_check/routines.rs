//! Optional validation context for PE exception routines and Mach-O pads.
//! A child has its own IR and SSA. Checking the parent's IR against the
//! concatenation of all routines would conflate their entry states.

use super::{TextCheck, check_results};
use crate::analysis::FunctionGraph;
use crate::decompile::{
    SourceLine,
    calls::CalleeSource,
    pe_catch::{self, Kind},
    pipeline::{self, Context, Output},
};
use std::ops::Range;

enum Part {
    Note(String),
    Routine(u64, Kind, Box<Output>),
}

/// The individual routines and explanatory notes that follow the ordinary
/// body. Only produced by [run_with_routines]. Never stored with a graph.
pub struct Routines {
    parts: Vec<Part>,
}

/// Like [pipeline::run_with], retaining the PE catch routines, exception
/// continuations and Mach-O landing pads for execution by the text checker.
/// Each retained routine costs its own lifted IR and pruned SSA. The normal
/// decompiler and bulk sweep do not pay that cost.
pub fn run_with_routines(
    graph: &FunctionGraph,
    context: &Context,
    callees: &dyn CalleeSource,
) -> (Output, Routines) {
    let mut routines = Routines { parts: Vec::new() };
    let output = pipeline::run_observed(graph, context, callees, Some(&mut routines));
    (output, routines)
}

impl Routines {
    pub(in crate::decompile) fn note(&mut self, note: &str) {
        self.parts.push(Part::Note(note.to_owned()));
    }

    pub(in crate::decompile) fn routine(&mut self, address: u64, kind: Kind, output: Output) {
        self.parts
            .push(Part::Routine(address, kind, Box::new(output)));
    }

    /// Number of extra routines actually printed. A note naming an
    /// unresolved continuation is not a routine.
    pub fn routine_count(&self) -> usize {
        self.parts
            .iter()
            .filter(|p| matches!(p, Part::Routine(..)))
            .count()
    }

    /// As [super::check], also matching the appended text and checking
    /// every printed child against its own IR on the same seeds. A failed
    /// routine takes precedence over a skipped one. The count is the total
    /// number of successful (routine, seed) comparisons, including the body.
    /// Does not simulate the operating system's exception dispatcher.
    pub fn check(&self, output: &Output, seeds: Range<u64>) -> TextCheck {
        self.verify(output, seeds, false)
    }

    /// Like [Self::check], using [super::check_abi] for each body.
    pub fn check_abi(&self, output: &Output, seeds: Range<u64>) -> TextCheck {
        self.verify(output, seeds, true)
    }

    // Verify exact membership, contents and order even for notes. Merely
    // recognizing a comment prefix or a new function name would let a
    // changed or missing code line evade this check.
    fn suffix_len(&self, lines: &[SourceLine]) -> Option<usize> {
        let count = self
            .parts
            .iter()
            .map(|part| match part {
                Part::Note(_) => 1,
                Part::Routine(_, _, out) => out.decompilation.lines.len(),
            })
            .sum::<usize>();
        let mut actual = lines.get(lines.len().checked_sub(count)?..)?.iter();
        for part in &self.parts {
            match part {
                Part::Note(note) => {
                    let line = actual.next()?;
                    if &line.text != note
                        || !note.starts_with("//")
                        || note.contains(['\r', '\n'])
                        || note.trim_end().ends_with('\\')
                        || line.source.is_some()
                        || !line.tokens.is_empty()
                        || !line.call_sites.is_empty()
                        || !line.stack_accesses.is_empty()
                    {
                        return None;
                    }
                }
                Part::Routine(address, kind, child) => {
                    let (from, to) = pe_catch::routine_names_of(*kind, *address);
                    for expected in &child.decompilation.lines {
                        let row = actual.next()?;
                        let text = if child.profile.has_revision_3() && *kind != Kind::LandingPad {
                            crate::decompile::provenance::routines::relabel(expected, &from, &to)
                        } else {
                            expected.text.replace(&from, &to)
                        };
                        if row.text != text || !row.tokens.is_empty() {
                            return None;
                        }
                    }
                }
            }
        }
        Some(count)
    }

    fn verify(&self, output: &Output, seeds: Range<u64>, abi: bool) -> TextCheck {
        let Some(tail) = self.suffix_len(&output.decompilation.lines) else {
            return TextCheck::Failed("the appended exception text changed".into());
        };
        let mut result = check_results(&output.ir, output, seeds.clone(), abi, tail);
        for part in &self.parts {
            let Part::Routine(address, kind, child) = part else {
                continue;
            };
            let label = kind.label();
            if matches!(result, TextCheck::Failed(_)) {
                break;
            }
            match check_results(&child.ir, child, seeds.clone(), abi, 0) {
                TextCheck::Failed(reason) => {
                    return TextCheck::Failed(format!("{label} 0x{address:x}: {reason}"));
                }
                TextCheck::Skipped(reason) => {
                    result = TextCheck::Skipped(format!("{label} 0x{address:x}: {reason}"));
                }
                TextCheck::Passed { compared: count } => {
                    if let TextCheck::Passed { compared } = &mut result {
                        *compared = compared.saturating_add(count);
                    }
                }
            }
        }
        result
    }
}
