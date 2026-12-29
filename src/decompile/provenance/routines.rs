//! Exception sections are decompiled as independent routines. The outer
//! SSA has no meaning for their local identifiers. Preserve the resolved
//! literal and switch uses in a separate namespace, addressed by the
//! routine entry and absolute lines in the combined pseudocode.
use super::{Provenance, StringUse, StringUsePage, SwitchUse, SwitchUsePage};
use crate::decompile::{
    Decompilation, DecompilationStatus, SourceLine,
    library_types::LibraryTypes,
    pe_catch::Kind,
    switch::FixedTableJump,
    tokens::{Token, TokenKind},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutineKind {
    Continuation,
    Fh3Handler,
    LandingPad,
}

/// Location of a separately emitted section. Notes before its header
/// are outside this half-open range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutineScope {
    pub entry: u64,
    pub kind: RoutineKind,
    pub first_line: usize,
    pub line_count: usize,
    /// Status of the routine in isolation. The caller may have further
    /// issues, such as unavailable state supplied by the dispatcher.
    pub status: DecompilationStatus,
}
impl RoutineScope {
    pub fn contains(self, line: usize) -> bool {
        line.checked_sub(self.first_line)
            .is_some_and(|i| i < self.line_count)
    }

    pub(crate) fn intersects(self, offset: usize, count: usize) -> bool {
        self.line_count != 0
            && count != 0
            && self.first_line < offset.saturating_add(count)
            && offset < self.first_line.saturating_add(self.line_count)
    }
}

/// Declarations and fixed dispatches belong to this routine only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutineAnnotations {
    pub scope: RoutineScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types: Option<LibraryTypes>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_table_jumps: Vec<FixedTableJump>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory: Vec<super::ValueFlow>,
}

/// Resolved child references. Token origins, block and value identifiers
/// are local to the child. The instruction addresses are already resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRoutine {
    pub annotations: RoutineAnnotations,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<super::StoredCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<StringUse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switches: Vec<SwitchUse>,
}

/// Keep data, comments and longer identifiers intact. In particular
/// a string can spell the same text as a synthetic function name.
fn names(line: &SourceLine, from: &str) -> Vec<usize> {
    if !line.text.contains(from) {
        return Vec::new();
    }
    line.tokens
        .iter()
        .filter_map(|t| {
            let at = t.start as usize;
            (t.kind == TokenKind::Function
                && usize::from(t.len) == from.len()
                && line.text.get(at..at.saturating_add(from.len())) == Some(from))
            .then_some(at)
        })
        .collect()
}

pub(in crate::decompile) fn rendered_len(line: &SourceLine, from: &str, to: &str) -> usize {
    let count = names(line, from).len();
    line.text.len() - from.len() * count + to.len() * count
}

pub(in crate::decompile) fn relabel(line: &SourceLine, from: &str, to: &str) -> String {
    let sites = names(line, from);
    let mut text = String::with_capacity(line.text.len());
    let mut prev = 0;
    for start in sites {
        text.push_str(&line.text[prev..start]);
        text.push_str(to);
        prev = start + from.len();
    }
    text.push_str(&line.text[prev..]);
    text
}

impl StoredRoutine {
    pub(in crate::decompile) fn capture(
        body: &Decompilation,
        doc: &Provenance,
        kind: Kind,
        first_line: usize,
        from: &str,
        to: &str,
    ) -> Self {
        let scope = RoutineScope {
            entry: body.entry,
            kind: match kind {
                Kind::Continuation => RoutineKind::Continuation,
                Kind::Fh3Handler => RoutineKind::Fh3Handler,
                Kind::LandingPad => RoutineKind::LandingPad,
            },
            first_line,
            line_count: body.lines.len(),
            status: body.status,
        };
        let mut strings = StringUsePage::from_lines(0, &body.lines, None, Some(doc)).uses;
        let mut switches = SwitchUsePage::from_lines(0, &body.lines, None, Some(doc)).uses;
        // Project already resolved tokens through exactly the same name
        // substitutions as the displayed child. The names are ASCII.
        let mut cached = (usize::MAX, Vec::new());
        let mut adjust = |line: usize, t: &mut Token| {
            if cached.0 != line {
                cached = (line, names(&body.lines[line], from));
            }
            let count = cached.1.partition_point(|&at| at < t.start as usize);
            t.start = (t.start as usize - count * from.len() + count * to.len()) as u32;
        };
        for site in &mut strings {
            adjust(site.line, &mut site.token);
            site.routine = Some(scope.entry);
            if let Some(d) = &mut site.details {
                d.start = site.token.start;
            }
        }
        for site in &mut switches {
            adjust(site.line, &mut site.token);
            site.routine = Some(scope.entry);
        }
        let mut saved = Self {
            calls: Vec::new(),
            annotations: RoutineAnnotations {
                scope,
                types: body.library_types.clone(),
                fixed_table_jumps: doc.fixed_table_jumps.clone(),
                memory: doc.memory.clone(),
            },
            strings,
            switches,
        };
        saved.shift_sites(first_line);
        saved
    }

    fn shift_sites(&mut self, rows: usize) {
        for site in &mut self.strings {
            site.line += rows;
            if let Some(d) = &mut site.details {
                d.line += rows as u32;
            }
        }
        for site in &mut self.switches {
            site.line += rows;
        }
    }

    pub(in crate::decompile) fn shift(&mut self, rows: usize) {
        self.annotations.scope.first_line += rows;
        self.shift_sites(rows);
    }

    pub(super) fn strings_on<'a>(
        &'a self,
        offset: usize,
        lines: &'a [SourceLine],
    ) -> impl Iterator<Item = &'a StringUse> {
        self.strings.iter().filter(move |s| {
            let scope = self.annotations.scope;
            scope.contains(s.line)
                && s.routine == Some(scope.entry)
                && matches_token(lines, offset, s.line, &s.token, &s.rendered)
        })
    }

    pub(super) fn switches_on<'a>(
        &'a self,
        offset: usize,
        lines: &'a [SourceLine],
    ) -> impl Iterator<Item = &'a SwitchUse> {
        self.switches.iter().filter(move |s| {
            let scope = self.annotations.scope;
            scope.contains(s.line)
                && s.routine == Some(scope.entry)
                && matches_token(lines, offset, s.line, &s.token, "switch")
        })
    }
}

fn matches_token(
    lines: &[SourceLine],
    offset: usize,
    line: usize,
    token: &Token,
    text: &str,
) -> bool {
    let Some(local) = line.checked_sub(offset).and_then(|i| lines.get(i)) else {
        return false;
    };
    let start = token.start as usize;
    local.tokens.is_empty()
        && local
            .text
            .get(start..start.saturating_add(usize::from(token.len)))
            == Some(text)
}

impl Provenance {
    pub(crate) fn routines_on(
        &self,
        offset: usize,
        count: usize,
    ) -> impl Iterator<Item = &StoredRoutine> {
        self.routines
            .iter()
            .filter(move |r| r.annotations.scope.intersects(offset, count))
    }
}
