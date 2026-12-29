//! Prove a read-only relative table's address when LLVM has moved its
//! computation out of the dispatch block. Repeat this on the completed CFG:
//! any case that can reach the load with a different base invalidates it.
use std::cell::{Cell, OnceCell};
use std::collections::{HashMap, HashSet};

use smallvec::SmallVec;

use super::{
    FunctionGraph, InstructionRecord, NOP, adr, adr_immediate, is_plain_store, single_destination,
    word,
};

type Incoming<'a> = HashMap<u64, SmallVec<[&'a InstructionRecord; 1]>>;

pub(super) struct Bases<'a> {
    graph: &'a FunctionGraph,
    incoming: OnceCell<Incoming<'a>>,
    // Shared by all probes, so a sequence of guards cannot trigger quadratic
    // walks over the same large graph. Exhaustion simply leaves the jump open.
    remaining: Cell<usize>,
}

impl<'a> Bases<'a> {
    pub(super) fn new(graph: &'a FunctionGraph) -> Self {
        Self {
            graph,
            incoming: OnceCell::new(),
            remaining: Cell::new(0),
        }
    }

    fn predecessors(&self) -> &Incoming<'a> {
        self.incoming.get_or_init(|| {
            let mut incoming = Incoming::new();
            let mut edges = 0usize;
            for r in self.graph.blocks.iter().flat_map(|b| &b.instructions) {
                for &next in &r.successors {
                    incoming.entry(next).or_default().push(r);
                    edges += 1;
                }
            }
            // Entering the function or a possible alternate entry never
            // supplies a constant, regardless of any local back edge.
            incoming.remove(&self.graph.entry);
            for pc in &self.graph.call_targets {
                incoming.remove(pc);
            }
            self.remaining.set(edges.saturating_mul(8));
            incoming
        })
    }

    /// Traverse *all* incoming edges up to the last definition of Xn. A
    /// loop is safe when every entry supplies the same address and no
    /// path around it clobbers Xn. An entry with no definition is unknown.
    pub(super) fn at(&self, load: u64, base: usize) -> Option<u64> {
        let incoming = self.predecessors();
        let mut result = None;
        let mut pending = vec![load];
        let mut seen = HashSet::new();
        while let Some(pc) = pending.pop() {
            if !seen.insert(pc) {
                continue;
            }
            let edges = incoming.get(&pc)?;
            self.remaining
                .set(self.remaining.get().checked_sub(edges.len())?);
            for &r in edges {
                let w = word(r, r.address)?;
                if r.flow == "invalid" {
                    return None;
                }
                if preserves(w, base) {
                    pending.push(r.address);
                    continue;
                }
                if (w & 31) as usize != base {
                    return None;
                }
                let value = if let Some(addr) = adr(w, r.address) {
                    addr
                } else if w & 0xffc0_0000 == 0x9100_0000 {
                    // Only an adjacent ADRP + ADD pair with no alternate entry.
                    let [prev] = incoming.get(&r.address)?.as_slice() else {
                        return None;
                    };
                    let adrp = word(prev, r.address.checked_sub(4)?)?;
                    if prev.flow == "invalid"
                        || adrp & 0x9f00_0000 != 0x9000_0000
                        || adrp & 31 == 31
                        || adrp & 31 != (w >> 5) & 31
                    {
                        return None;
                    }
                    let page =
                        (prev.address & !0xfff).checked_add_signed(adr_immediate(adrp) * 4096)?;
                    page.checked_add(u64::from((w >> 10) & 0xfff))?
                } else {
                    return None;
                };
                if result.is_some_and(|old| old != value) {
                    return None;
                }
                result = Some(value);
            }
        }
        result
    }
}

/// Only instructions whose general-register destinations are known. A
/// write of Wn kills Xn. Calls, writeback and unknown instructions stop us.
fn preserves(w: u32, base: usize) -> bool {
    if w==NOP || is_plain_store(w)
        || w&0xfc00_0000==0x1400_0000 // B, excluding BL
        || w&0xff00_0010==0x5400_0000 // B.cond
        || w&0x7e00_0000==0x3400_0000 // CBZ, CBNZ
        || w&0x7e00_0000==0x3600_0000 // TBZ, TBNZ
        || w&0xffff_fc1f==0xd61f_0000
    // BR, including table back edges
    {
        return true;
    }
    if (w & 31) as usize == base {
        return false;
    }
    single_destination(w).is_some()
        || w&0x1f00_0000==0x1000_0000 // ADR, ADRP
        || w&0x1f00_0000==0x1b00_0000 // multiply-add family
        || w&0x7fe0_f800==0x1ac0_0800 // UDIV, SDIV
        || matches!(w&0xffe0_fc00,
             0x3860_4800|0x3860_6800|0x7860_5800|0x7860_7800|0xb8a0_7800)
}
