//! Definite assignment and local categories (JVMS 2.6.1 and 4.10).
//!
//! Use the stack pass's decoded instructions and normal edges. Only a
//! block entry needs a saved frame and only a load or iinc needs a slot.
//! A high wide index therefore costs as much as any other index. Handlers
//! receive the locals *before* every protected instruction.

use super::{JvmAction, JvmEffect, JvmPseudocode, JvmPseudocodeInput, JvmValueKind};
use std::collections::VecDeque;

/// Saved local categories and work per method. Each visit, examined
/// protected range, edge, copied slot and merged slot consumes work.
const MAX_SAVED: usize = 1_048_576;
const MAX_WORK: usize = 8_388_608;

pub(super) struct Handler {
    pub start: usize,
    pub end: usize,
    pub target: usize,
}

// Unvisited blocks have no frame. None *inside* a frame denotes a slot
// that is unassigned, the high word of a pair, or unusable after a join.
type Slot = Option<JvmValueKind>;

#[derive(Clone, Default)]
struct Block {
    leader: bool,
    queued: bool,
    frame: Option<Box<[Slot]>>,
}

struct Inputs {
    blocks: Vec<Block>,
    pending: VecDeque<usize>,
    remaining: usize,
    work: usize,
}

impl Inputs {
    fn charge(&mut self, amount: usize) -> Result<(), &'static str> {
        self.work = self.work.checked_sub(amount).ok_or("work")?;
        Ok(())
    }

    fn merge(&mut self, index: usize, incoming: &[Slot]) -> Result<(), &'static str> {
        self.charge(incoming.len() + 1)?;
        let block = &mut self.blocks[index];
        let changed = if let Some(previous) = &mut block.frame {
            let mut changed = false;
            for (slot, &other) in previous.iter_mut().zip(incoming) {
                if slot.is_some() && *slot != other {
                    *slot = None;
                    changed = true;
                }
            }
            changed
        } else {
            self.remaining = self
                .remaining
                .checked_sub(incoming.len())
                .ok_or("saved frame")?;
            block.frame = Some(incoming.into());
            true
        };
        if changed && !block.queued {
            block.queued = true;
            self.pending.push_back(index);
        }
        Ok(())
    }
}

/// A write to either word kills a long or double. The high word is never
/// independently readable. Also handle a wide store overlapping two pairs.
fn store(indices: &[usize], frame: &mut [Slot], at: usize, kind: JvmValueKind) {
    let mut pos = indices.partition_point(|&index| index < at);
    if pos > 0
        && indices[pos - 1] + 1 == at
        && frame[pos - 1].is_some_and(|value| value.slots() == 2)
    {
        frame[pos - 1] = None;
    }
    if indices.get(pos) == Some(&at) {
        frame[pos] = Some(kind);
        pos += 1;
    }
    if kind.slots() == 2 && indices.get(pos) == Some(&(at + 1)) {
        frame[pos] = None;
    }
}

fn read(effect: &JvmEffect) -> Option<(usize, JvmValueKind)> {
    match effect.action {
        JvmAction::Load(index) => Some((index, *effect.pushes.first()?)),
        JvmAction::Increment(index, _) => Some((index, JvmValueKind::Int)),
        _ => None,
    }
}

pub(super) fn check(
    input: &JvmPseudocodeInput<'_>,
    effects: &mut [Option<JvmEffect>],
    edges: &[Vec<usize>],
    handlers: &[Handler],
    result: &mut JvmPseudocode,
) -> Result<(), &'static str> {
    let mut indices: Vec<_> = effects
        .iter()
        .flatten()
        .filter_map(read)
        .map(|(index, _)| index)
        .collect();
    if indices.is_empty() {
        return Ok(());
    }
    indices.sort_unstable();
    indices.dedup();
    let mut frame = vec![None; indices.len()];
    let receiver = (input.method.access_flags & 0x0008 == 0).then_some(JvmValueKind::Reference);
    let mut word = 0;
    for kind in receiver
        .into_iter()
        .chain(input.signature.parameters.iter().copied())
    {
        store(&indices, &mut frame, word, kind);
        word += kind.slots();
    }
    let mut flow = Inputs {
        blocks: vec![Block::default(); effects.len()],
        pending: VecDeque::new(),
        remaining: MAX_SAVED,
        work: MAX_WORK,
    };
    // Keep consecutive single-successor runs in the scratch frame. A
    // jump into the middle of such a run always starts another block.
    flow.blocks[0].leader = true;
    for (i, successors) in edges.iter().enumerate() {
        if successors.as_slice() != [i + 1] {
            for &next in successors {
                flow.blocks[next].leader = true;
            }
        }
    }
    for handler in handlers {
        flow.blocks[handler.target].leader = true;
    }
    flow.merge(0, &frame)?;
    while let Some(mut i) = flow.pending.pop_front() {
        flow.charge(frame.len())?;
        let block = &mut flow.blocks[i];
        block.queued = false;
        frame.copy_from_slice(
            block
                .frame
                .as_deref()
                .expect("only visited blocks are queued"),
        );
        let mut changed = true;
        loop {
            flow.charge(1 + handlers.len())?;
            let row = &input.instructions[i];
            for handler in handlers {
                if (changed || row.offset == handler.start)
                    && (handler.start..handler.end).contains(&row.offset)
                {
                    flow.merge(handler.target, &frame)?;
                }
            }
            let Some(effect) = &effects[i] else {
                // No local facts beyond an operation with unknown effects.
                break;
            };
            if let Some((word, required)) = read(effect)
                && indices.binary_search(&word).ok().and_then(|pos| frame[pos]) != Some(required)
            {
                // A join can only lose information. This path already
                // disproves definite assignment. Preserve the opcode, but
                // never invent its stack output or propagate it to callers.
                result.diagnose("failed", || format!(
                    "L{}: {} requires local {word} to contain a definitely assigned {} on every incoming path",
                    row.offset, row.mnemonic, format!("{required:?}").to_ascii_lowercase()
                ));
                effects[i] = None;
                break;
            }
            changed = false;
            if let JvmAction::Store(word) = effect.action
                && let Some(&kind) = effect.pops.first()
            {
                store(&indices, &mut frame, word, kind);
                changed = true;
            }
            let successors = &edges[i];
            if let [next] = successors.as_slice()
                && *next == i + 1
                && !flow.blocks[*next].leader
            {
                i = *next;
                continue;
            }
            for &next in successors {
                flow.merge(next, &frame)?;
            }
            break;
        }
    }
    Ok(())
}
