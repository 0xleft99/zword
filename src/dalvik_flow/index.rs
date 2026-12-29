//! Complete-method state shared by the control-flow and rendering passes.
//! No instruction strings, decoded operands or pseudocode are retained here.
//! Pages are allocated only where an instruction (or a payload) starts.
//! Successors refer to code units, never to positions in a rendered page.
use super::{ControlFlow, FlowAnalysis, FlowIssue, Method};
use crate::dex::{Code, DexInstruction, DexIssue, DexStatus, ReadResult};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
};

type Offsets = Result<Rc<[i32]>, FlowIssue>;
type SharedTables = RefCell<BTreeMap<usize, Offsets>>;

const UNITS: usize = 512;
struct Page {
    base: usize,
    flags: [Cell<u8>; UNITS],
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum Mark {
    Start = 1,
    Payload = 2,
    Target = 4,
    Incoming = 8,
    Normal = 16,
    Handler = 32,
    Limited = 64,
    Referenced = 128,
}
pub(crate) struct Index<'a> {
    pub(crate) code: Code<'a>,
    pages: Vec<Page>,
    last: Cell<usize>,
    shared: Option<SharedTables>,
    pub(crate) end: usize,
    pub(crate) complete: bool,
}

impl<'a> Index<'a> {
    pub(crate) fn scan(
        code: Code<'a>,
        storage_bytes: Option<u64>,
        share_tables: bool,
    ) -> (Self, Option<(DexStatus, DexIssue)>) {
        let mut this = Self {
            code,
            pages: Vec::new(),
            last: Cell::new(0),
            shared: share_tables.then(SharedTables::default),
            end: 0,
            complete: false,
        };
        let mut cost = 0u64;
        while this.end < this.code.units() {
            let row = match this.decode(this.end) {
                Ok(row) => row,
                Err(issue) => return (this, Some(issue)),
            };
            // A serialized line necessarily has field names and hex evidence.
            // Stop index growth once even this lower bound exceeds the store.
            cost = cost.saturating_add(96 + 4 * row.code_units as u64);
            if storage_bytes.is_some_and(|limit| cost > limit) {
                return (
                    this,
                    Some((
                        DexStatus::Partial,
                        DexIssue {
                            offset: Some(row.file_offset),
                            message: "Dalvik pseudocode exceeds the artifact storage budget",
                        },
                    )),
                );
            }
            let base = this.end / UNITS;
            if this.pages.last().is_none_or(|p| p.base != base) {
                this.pages.push(Page {
                    base,
                    flags: [const { Cell::new(0) }; UNITS],
                });
            }
            let kind = if row.payload.is_some() {
                Mark::Payload as u8
            } else {
                0
            };
            this.pages.last().expect("page created").flags[this.end % UNITS]
                .set(Mark::Start as u8 | kind);
            this.end += row.code_units;
        }
        this.complete = true;
        (this, None)
    }

    fn flags(&self, unit: usize) -> Option<&Cell<u8>> {
        let base = unit / UNITS;
        let page = if let Some(p) = self.pages.get(self.last.get()).filter(|p| p.base == base) {
            p
        } else {
            let i = self.pages.binary_search_by_key(&base, |p| p.base).ok()?;
            self.last.set(i);
            &self.pages[i]
        };
        Some(&page.flags[unit % UNITS])
    }
    pub(crate) fn has(&self, unit: usize, mark: Mark) -> bool {
        self.flags(unit)
            .is_some_and(|flags| flags.get() & mark as u8 != 0)
    }
    fn mark(&self, unit: usize, mark: Mark) -> bool {
        let Some(flags) = self.flags(unit) else {
            return false;
        };
        let old = flags.get();
        if old & Mark::Start as u8 == 0 || old & mark as u8 != 0 {
            return false;
        }
        flags.set(old | mark as u8);
        true
    }

    pub(crate) fn decode(&self, unit: usize) -> ReadResult<DexInstruction> {
        self.code.decode(unit)
    }
    fn method(&self) -> Method<'_> {
        Method {
            code: self.code.bytes,
            index: Some(self),
            rows: &[],
            fully_decoded: self.complete,
            prefix_end: self.end,
        }
    }
    pub(crate) fn transfer(&self, row: &DexInstruction) -> ControlFlow {
        self.method().transfer(row).unwrap_or(ControlFlow::Unknown)
    }
    pub(super) fn shared_offsets(&self, at: usize) -> Option<Offsets> {
        self.shared.as_ref()?.borrow().get(&at).cloned()
    }

    // A unique payload costs linear time in its physical extent. Retain
    // offsets only after seeing a second user. Validate the ordered keys
    // before deduplication and never cache absolute targets across users.
    // Charge the expansion guard only for distinct edges of repeated large
    // tables. Small inline switches have bounded per-instruction work.
    fn switch_work(
        &self,
        method: &Method<'_>,
        row: &DexInstruction,
        at: usize,
    ) -> ReadResult<usize> {
        let count = usize::from(self.code.bytes.u16(at * 2 + 2)?);
        let Some(shared) = &self.shared else {
            return Ok(count);
        };
        if count <= super::MAX_SWITCH_CASES || self.mark(at, Mark::Referenced) {
            return Ok(0);
        }
        // The normal transfer path reports malformed table references,
        // including a mismatched opcode at just one of multiple users.
        let Ok(layout) = method.switch_layout(row) else {
            return Ok(0);
        };
        let mut tables = shared.borrow_mut();
        let offsets = tables.entry(at).or_insert_with(|| layout.offsets(method));
        Ok(offsets.as_ref().map_or(0, |offsets| offsets.len()))
    }

    /// A complete linear verification pass is required even for unreachable
    /// instructions. In particular a later branch can target a move-result.
    pub(crate) fn validate(&self) -> ReadResult<FlowAnalysis> {
        let method = self.method();
        let mut result = FlowAnalysis {
            transfers: Vec::new(),
            reachable: Vec::new(),
            diagnostics: Vec::new(),
            failed: false,
            partial: !self.complete,
        };
        if let Err(issue) = method.executable(0) {
            result.report(0, issue);
        }
        self.mark(0, Mark::Incoming);
        let mut cursor = 0;
        // Normal method size is linear in the sum of its distinct tables.
        // Bound repeated reference work separately, independent of page size.
        let mut work = self
            .code
            .units()
            .saturating_mul(4)
            .max(usize::from(u16::MAX));
        while cursor < self.end {
            let row = self.decode(cursor)?;
            if matches!(row.opcode_unit as u8, 0x2b | 0x2c)
                && let Some(target) = &row.target
                && self.has(target.unit_offset, Mark::Payload)
            {
                let count = self.switch_work(&method, &row, target.unit_offset)?;
                if count > work {
                    self.mark(cursor, Mark::Limited);
                } else {
                    work -= count;
                }
            }
            let transfer = match method.transfer(&row) {
                Ok(transfer) => transfer,
                Err(issue) => {
                    result.report(cursor, issue);
                    ControlFlow::Unknown
                }
            };
            match &transfer {
                ControlFlow::Branch { target, .. } => {
                    self.mark(*target, Mark::Target);
                }
                ControlFlow::SwitchTable { targets, .. } => {
                    for &target in targets {
                        self.mark(target, Mark::Target);
                    }
                }
                ControlFlow::Switch { cases, .. } => {
                    for &(_, target) in cases {
                        self.mark(target, Mark::Target);
                    }
                }
                _ => {}
            }
            crate::dalvik_exceptions::visit_successors(&row, Some(&transfer), |unit| {
                self.mark(unit, Mark::Incoming);
            });
            cursor += row.code_units;
        }
        self.walk([0], Mark::Normal, &mut result)?;
        Ok(result)
    }

    /// Iterative reachability over the complete method, independent of the
    /// order in which chunks will later be written. Schedule each unit once.
    pub(crate) fn walk(
        &self,
        roots: impl IntoIterator<Item = usize>,
        mark: Mark,
        result: &mut FlowAnalysis,
    ) -> ReadResult<()> {
        let method = self.method();
        let mut stack = Vec::<u32>::new();
        let enqueue = |unit: usize, stack: &mut Vec<u32>| {
            if !self.has(unit, Mark::Payload) && self.mark(unit, mark) {
                stack.push(unit as u32);
            }
        };
        for unit in roots {
            enqueue(unit, &mut stack);
        }
        while let Some(unit) = stack.pop() {
            let row = self.decode(unit as usize)?;
            let transfer = self.transfer(&row);
            if method.alignment_nop(&row) {
                result.report(
                    row.unit_offset,
                    FlowIssue::Failed("reachable nop falls through into payload data"),
                );
            }
            crate::dalvik_exceptions::visit_successors(&row, Some(&transfer), |unit| {
                enqueue(unit, &mut stack)
            });
        }
        Ok(())
    }
}
