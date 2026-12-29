//! Lexical CIL exception rules shared by transfer pages and pseudocode v6.
//! ECMA-335 I.12.4.2.7–8. Offsets are relative to the method's first opcode.
use super::{ClrExceptionRegion, ClrInstruction, MAX_EXCEPTION_REGIONS, is_cil_prefix};

const _: () = assert!(MAX_EXCEPTION_REGIONS <= u32::BITS as usize);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Span {
    start: usize,
    end: usize,
}

impl Span {
    fn has(self, pc: usize) -> bool {
        self.start <= pc && pc < self.end
    }

    fn encloses(self, other: Span) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    fn overlaps(self, other: Span) -> bool {
        self.start < other.end && other.start < self.end
    }
}

struct Clause {
    guarded: Span,
    handler: Span,
    // A filter, when present, occupies the interval immediately before
    // its handler. Treat the union as one span only for overlap checks.
    combined: Span,
    cleanup: bool,
}

impl Clause {
    fn inside(&self, other: &Self) -> bool {
        [other.guarded, other.handler]
            .into_iter()
            .any(|outer| outer.encloses(self.guarded) && outer.encloses(self.combined))
    }

    fn compatible(&self, other: &Self) -> bool {
        if self.guarded == other.guarded {
            return !self.cleanup && !other.cleanup && !self.combined.overlaps(other.combined);
        }
        self.inside(other)
            || other.inside(self)
            || (!self.guarded.overlaps(other.guarded)
                && !self.guarded.overlaps(other.combined)
                && !self.combined.overlaps(other.guarded)
                && !self.combined.overlaps(other.combined))
    }
}

/// Each bit identifies one table entry. A source may have several enclosing
/// clauses. In particular, a single innermost handler is insufficient to
/// decide a leave or a branch from a nested protected region.
#[derive(Default, Clone, Copy)]
struct Position {
    start: usize,
    end: usize,
    guarded: u32,
    starts: u32,
    filters: u32,
    catches: u32,
    cleanup: u32,
    // All equivalent protected blocks associated with an enclosing catch.
    associated: u32,
    innermost_cleanup: bool,
}

impl Position {
    fn starts_at(self, offset: usize) -> u32 {
        if self.start == offset { self.starts } else { 0 }
    }
}

pub(crate) struct ExceptionFlow {
    positions: Vec<Position>,
}

impl ExceptionFlow {
    pub(crate) fn new(
        regions: &[ClrExceptionRegion],
        length: usize,
    ) -> Result<Self, (usize, &'static str)> {
        if regions.is_empty() {
            return Ok(Self {
                positions: Vec::new(),
            });
        }
        if regions.len() > MAX_EXCEPTION_REGIONS {
            return Err((0, "too many CIL exception regions"));
        }
        let mut clauses = Vec::with_capacity(regions.len());
        let mut points = vec![0, length];
        for row in regions {
            let span = |start: u32, size: u32| {
                let start = start as usize;
                let end = start.saturating_add(size as usize);
                if start >= end || end > length {
                    return Err((start, "CIL exception range outside the method"));
                }
                Ok(Span { start, end })
            };
            let guarded = span(row.try_il_offset, row.try_length)?;
            let handler = span(row.handler_il_offset, row.handler_length)?;
            let begin = match (row.kind, row.filter_il_offset) {
                ("filter", Some(pc)) if (pc as usize) < handler.start => pc as usize,
                ("catch" | "finally" | "fault", None) => handler.start,
                _ => return Err((handler.start, "invalid exception clause kind or filter")),
            };
            let combined = Span {
                start: begin,
                end: handler.end,
            };
            if begin == 0 {
                return Err((0, "method entry is inside a filter or handler"));
            }
            if guarded.overlaps(combined) {
                return Err((begin, "protected block overlaps its filter or handler"));
            }
            let clause = Clause {
                guarded,
                handler,
                combined,
                cleanup: matches!(row.kind, "finally" | "fault"),
            };
            if !clauses.iter().all(|other| clause.compatible(other)) {
                return Err((
                    begin,
                    "exception clauses overlap without legal nesting or shared protection",
                ));
            }
            clauses.push(clause);
            points.extend([
                guarded.start,
                guarded.end,
                begin,
                handler.start,
                handler.end,
            ]);
        }
        points.sort_unstable();
        points.dedup();
        // There are at most 5 boundaries per clause, regardless of IL size.
        let positions = points
            .windows(2)
            .map(|span| {
                let pc = span[0];
                let mut position = Position {
                    start: pc,
                    end: span[1],
                    ..Position::default()
                };
                let mut shortest = usize::MAX;
                for (i, c) in clauses.iter().enumerate() {
                    let bit = 1u32 << i;
                    let (size, cleanup) = if c.guarded.has(pc) {
                        position.guarded |= bit;
                        if pc == c.guarded.start {
                            position.starts |= bit;
                        }
                        (c.guarded.end - c.guarded.start, false)
                    } else if c.handler.has(pc) {
                        if c.cleanup {
                            position.cleanup |= bit;
                        } else {
                            position.catches |= bit;
                            for (j, other) in clauses.iter().enumerate() {
                                if c.guarded == other.guarded {
                                    position.associated |= 1u32 << j;
                                }
                            }
                        }
                        (c.handler.end - c.handler.start, c.cleanup)
                    } else if c.combined.has(pc) {
                        position.filters |= bit;
                        (c.handler.start - c.combined.start, false)
                    } else {
                        continue;
                    };
                    if size < shortest {
                        shortest = size;
                        position.innermost_cleanup = cleanup;
                    }
                }
                position
            })
            .collect();
        Ok(Self { positions })
    }

    fn at(&self, pc: usize) -> Position {
        self.positions
            .get(
                self.positions
                    .partition_point(|position| position.end <= pc),
            )
            .copied()
            .unwrap_or_default()
    }

    fn transfer(from: Position, to: Position, pc: usize, leave: bool) -> Result<(), &'static str> {
        if from.filters != to.filters
            || from.cleanup != to.cleanup
            || to.catches & !from.catches != 0
        {
            return Err("illegal transfer across a filter or handler boundary");
        }
        let mut allowed = from.guarded | to.starts_at(pc);
        if leave {
            allowed |= from.associated;
        } else if from.catches != to.catches || from.guarded & !to.guarded != 0 {
            return Err("leaving a protected block or catch requires leave");
        }
        if to.guarded & !allowed != 0 {
            return Err("illegal entry into the middle of a protected block");
        }
        Ok(())
    }

    pub(super) fn permits_edge(&self, source: usize, target: usize, leave: bool) -> bool {
        self.positions.is_empty()
            || Self::transfer(self.at(source), self.at(target), target, leave).is_ok()
    }

    /// Validate placement and every encoded successor, including cases that
    /// are outside the caller's requested transfer page. Instruction boundary
    /// checks and the ordinary out-of-method diagnostics are kept separately.
    pub(crate) fn check(&self, code: &[u8], op: &ClrInstruction) -> Result<(), &'static str> {
        let pc = op.il_offset;
        let next = pc + op.size;
        let from = self.at(pc);
        match op.opcode {
            0xdc if !from.innermost_cleanup => {
                return Err("endfinally outside the innermost finally or fault");
            }
            0xfe1a if from.catches == 0 => return Err("rethrow outside a catch handler"),
            0xfe11 if from.filters == 0 || from.filters & self.at(next).catches == 0 => {
                return Err("endfilter must be the final instruction of a filter");
            }
            _ if self.positions.is_empty() => return Ok(()),
            0x27 | 0x2a if from.guarded | from.catches | from.cleanup | from.filters != 0 => {
                return Err("ret or jmp inside a protected block, filter or handler");
            }
            0xfe0f if from.catches | from.filters | from.cleanup != 0 => {
                return Err("localloc inside a filter or handler");
            }
            0xdd | 0xde if from.filters != 0 => return Err("leave inside a filter"),
            _ => {}
        }
        if from.end < next || (from.end == next && is_cil_prefix(op.opcode)) {
            return Err("exception boundary splits an instruction or prefix sequence");
        }
        if from.filters != 0 && next == from.end && op.opcode != 0xfe11 {
            return Err("filter does not end with endfilter");
        }
        let leave = matches!(op.opcode, 0xdd | 0xde);
        let check_target = |target: i64| -> Result<(), &'static str> {
            if let Ok(target) = usize::try_from(target)
                && target < code.len()
            {
                Self::transfer(from, self.at(target), target, leave)?;
            }
            Ok(())
        };
        if let Some(target) = op.branch_target_il_offset {
            check_target(target)?;
        } else if op.opcode == 0x45 {
            for target in switch_targets(&code[pc..next], next) {
                check_target(target)?;
            }
        }
        if from.end == next && falls_through(op.opcode) {
            Self::transfer(from, self.at(next), next, false)?;
        }
        Ok(())
    }

    pub(crate) fn stack_problem(&self, op: &ClrInstruction, before: usize) -> Option<&'static str> {
        if before != 0 && self.at(op.il_offset).starts_at(op.il_offset) != 0 {
            return Some("protected block requires an empty entry stack");
        }
        match op.opcode {
            0xfe0f if before != 1 => Some("localloc requires exactly the size on the stack"),
            0xfe11 if before != 1 => Some("endfilter requires exactly one result on the stack"),
            _ => None,
        }
    }
}

pub(crate) fn falls_through(opcode: u16) -> bool {
    !matches!(
        opcode,
        0x27 | 0x2a | 0x2b | 0x38 | 0x7a | 0xdc..=0xde | 0xfe11 | 0xfe1a
    )
}

pub(crate) fn switch_targets(bytes: &[u8], next: usize) -> impl Iterator<Item = i64> {
    // One opcode byte and four target-count bytes precede the displacements.
    bytes[5..]
        .chunks_exact(4)
        .map(move |raw| next as i64 + i64::from(i32::from_le_bytes(raw.try_into().unwrap())))
}
