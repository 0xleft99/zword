//! Sparse dispatches compiled to a tree of comparisons, without a jump table.
//!
//! Work on the executable statement tree. Partition the complete bit-vector
//! domain at each test, keeping the two paths disjoint. Every small partition
//! becomes case labels. The remainder must have one continuation, even in a
//! binary search with several ways to miss. No fresh memory reads, implicit
//! fallthroughs, jumps into a removed test, or breaks of an enclosing construct.

use super::emit::{self, Cond, Kind, Node, SwitchCase, Tree, TreeStats};
use super::hir::{BlockId, Class, Function, Op, Pred, Terminator, ValueId};
use std::borrow::Cow;

const MAX_TESTS: usize = 64;
const MAX_RANGE: u128 = 16;
const MAX_LABELS: usize = 128;
const MAX_FRAGMENT: usize = 2048;

// Half-open, with room for the exclusive bound of a 64-bit selector.
type Span = (u128, u128);

#[derive(Clone, Copy)]
struct Test {
    sel: ValueId,
    pred: Pred,
    key: u128,
    inverted: bool,
    yes: BlockId,
    no: BlockId,
}

impl Test {
    fn split(self, domain: &[Span], top: u128) -> (Vec<Span>, Vec<Span>) {
        use Pred::*;
        let key = self.key;
        let sign = top / 2;
        // Signed order is the unsigned upper half followed by the lower half.
        let (lo, hi, reverse) = match self.pred {
            Eq | Ne => (key, key + 1, self.pred == Ne),
            Ult | Uge => (0, key, self.pred == Uge),
            Ule | Ugt => (0, key + 1, self.pred == Ugt),
            Slt | Sge | Sle | Sgt => {
                let before = key + u128::from(matches!(self.pred, Sle | Sgt));
                let reverse = matches!(self.pred, Sge | Sgt);
                if key >= sign {
                    (sign, before, reverse)
                } else {
                    (before, sign, !reverse)
                }
            }
        };
        let (mut inside, mut outside) = (Vec::new(), Vec::new());
        for &(a, b) in domain {
            let left = lo.clamp(a, b);
            let right = hi.clamp(a, b);
            if a < left {
                outside.push((a, left));
            }
            if left < right {
                inside.push((left, right));
            }
            if right < b {
                outside.push((right, b));
            }
        }
        if self.inverted ^ reverse {
            (outside, inside)
        } else {
            (inside, outside)
        }
    }
}

struct Context<'a> {
    function: &'a Function,
    kinds: &'a [Kind],
    labels: &'a [bool],
    scalar: bool,
}

impl Context<'_> {
    fn test(&self, block: BlockId, cond: Cond) -> Option<Test> {
        let Terminator::Branch {
            cond: source,
            then_,
            else_,
        } = self.function.blocks.get(block as usize)?.term
        else {
            return None;
        };
        if source != cond.value
            || then_ == else_
            || self.kinds.get(source as usize) != Some(&Kind::Fold)
        {
            return None;
        }
        self.comparison(source, cond.negate, then_, else_)
    }

    fn comparison(
        &self,
        source: ValueId,
        negate: bool,
        then_: BlockId,
        else_: BlockId,
    ) -> Option<Test> {
        let Op::Cmp { pred, a, b } = self.function.value(source).op else {
            return None;
        };
        let value = |id| self.function.value(id);
        use Pred::*;
        let (sel, key, pred) = match (&value(a).op, &value(b).op) {
            (Op::Const(_), Op::Const(_)) => return None,
            (_, Op::Const(c)) => (a, c.get(), pred),
            (Op::Const(c), _) => (
                b,
                c.get(),
                match pred {
                    Eq | Ne => pred,
                    Ult => Ugt,
                    Ugt => Ult,
                    Ule => Uge,
                    Uge => Ule,
                    Slt => Sgt,
                    Sgt => Slt,
                    Sle => Sge,
                    Sge => Sle,
                },
            ),
            _ => return None,
        };
        let v = value(sel);
        if v.class != Class::Int
            || !matches!(v.bits, 8 | 16 | 32 | 64)
            || key >= (1u128 << v.bits)
            || matches!(v.op, Op::Unknown { .. } | Op::SlotAddr(_))
        {
            return None;
        }
        let (yes, no) = if negate {
            (else_, then_)
        } else {
            (then_, else_)
        };
        Some(Test {
            sel,
            pred,
            key,
            inverted: negate,
            yes,
            no,
        })
    }

    // A different load is a different read, even if the addresses look alike.
    // Only look through identical, non-trapping projections of one SSA value.
    fn same(&self, mut a: ValueId, mut b: ValueId) -> bool {
        for _ in 0..8 {
            if a == b {
                return true;
            }
            let (x, y) = (self.function.value(a), self.function.value(b));
            if x.bits != y.bits {
                return false;
            }
            (a, b) = match (&x.op, &y.op) {
                (Op::Extract { lo, v }, Op::Extract { lo: j, v: w }) if lo == j => (*v, *w),
                (Op::Ext { signed, v }, Op::Ext { signed: s, v: w }) if signed == s => (*v, *w),
                _ => return false,
            };
        }
        false
    }

    fn head<'b>(&self, nodes: &'b [Node]) -> &'b [Node] {
        let mut rest = nodes;
        while let Some((Node::Label(block), next)) = rest.split_first() {
            if self.labels.get(*block as usize) != Some(&false) {
                break;
            }
            rest = next;
        }
        rest
    }

    // Compare integer trees by operation and width, never their printed
    // spelling. The same walk also proves purity when called on one tree.
    // Do not equate even identical-looking loads, calls, joins or temporaries.
    fn same_integer(&self, a: ValueId, b: ValueId) -> bool {
        let mut pending: smallvec::SmallVec<[(ValueId, ValueId); 8]> = smallvec::smallvec![(a, b)];
        for _ in 0..96 {
            let Some((a, b)) = pending.pop() else {
                return true;
            };
            let inline = |id: ValueId| {
                matches!(
                    self.kinds.get(id as usize),
                    Some(Kind::Fold | Kind::Leaf | Kind::Trivial)
                )
            };
            let (left, right) = (self.function.value(a), self.function.value(b));
            if left.bits != right.bits
                || left.class != Class::Int
                || right.class != Class::Int
                || !inline(a)
                || !inline(b)
            {
                return false;
            }
            match (&left.op, &right.op) {
                (Op::Const(x), Op::Const(y)) if x == y => {}
                (Op::LiveIn(x), Op::LiveIn(y)) if x == y => {}
                (Op::Extract { lo: x, v }, Op::Extract { lo: y, v: w }) if x == y => {
                    pending.push((*v, *w))
                }
                (Op::Ext { signed: x, v }, Op::Ext { signed: y, v: w }) if x == y => {
                    pending.push((*v, *w))
                }
                (Op::Neg(x), Op::Neg(y)) | (Op::Not(x), Op::Not(y)) => pending.push((*x, *y)),
                (Op::Bin(op, x, y), Op::Bin(other, u, v)) if op == other => {
                    use crate::ir::BinaryOp::*;
                    if !matches!(
                        op,
                        Add | Subtract
                            | Multiply
                            | And
                            | Or
                            | Xor
                            | ShiftLeft
                            | ShiftRight
                            | ShiftArithmeticRight
                            | X86ShiftLeft
                            | X86ShiftRight
                            | X86ShiftArithmeticRight
                    ) {
                        return false;
                    }
                    pending.push((*x, *u));
                    pending.push((*y, *v));
                }
                _ => return false,
            }
        }
        pending.is_empty()
    }

    // Only the low, unconditionally returned integer. A zero extension
    // is represented by the result width at the return itself. Retain a
    // signed extension, narrow ABI result or additional output verbatim.
    fn integer_return(&self, block: BlockId) -> Option<ValueId> {
        let Terminator::Return {
            values,
            target: None,
            stack_pop_bytes: 0,
            ..
        } = &self.function.blocks.get(block as usize)?.term
        else {
            return None;
        };
        let [(super::hir::RetLoc::Integer(_), id)] = values.as_slice() else {
            return None;
        };
        let value = self.function.value(*id);
        if !self.scalar
            || value.bits != 64
            || value.class != Class::Int
            || emit::declared_returned(self.function, values) != Some(*id)
        {
            return None;
        }
        match value.op {
            Op::Ext { signed: false, v } if self.kinds.get(*id as usize) == Some(&Kind::Fold) => {
                Some(v)
            }
            _ => Some(*id),
        }
    }

    fn select_return(&self, body: &[Node], sel: ValueId) -> Option<(Test, ValueId, ValueId)> {
        let [Node::Exit { block }] = self.head(body) else {
            return None;
        };
        let id = self.integer_return(*block)?;
        let Op::Select { c, t, f } = self.function.value(id).op else {
            return None;
        };
        if self.kinds.get(id as usize) != Some(&Kind::Fold)
            || self.kinds.get(c as usize) != Some(&Kind::Fold)
            || !matches!(self.function.value(id).bits, 8 | 16 | 32 | 64)
        {
            return None;
        }
        let test = self.comparison(c, false, *block, *block)?;
        if !matches!(test.pred, Pred::Eq | Pred::Ne)
            || !self.same(sel, test.sel)
            || !self.same_integer(sel, sel)
            || !self.same_integer(t, t)
            || !self.same_integer(f, f)
            || self.function.value(t).bits != self.function.value(id).bits
            || self.function.value(f).bits != self.function.value(id).bits
        {
            return None;
        }
        Some((test, t, f))
    }

    fn equivalent_miss(&self, a: &[Node], b: &[Node]) -> bool {
        if same_body(a, b) {
            return true;
        }
        let result = |body: &[Node]| match self.head(body) {
            [Node::CaseReturn { value, .. }] => Some(*value),
            [Node::Exit { block }] => self.integer_return(*block),
            _ => None,
        };
        matches!((result(a),result(b)),(Some(x),Some(y)) if self.same_integer(x,y))
    }

    // A run of early exits may occupy consecutive siblings, followed by a
    // shared join. Never capture the join in only one arm of the new switch.
    fn prefix(&self, nodes: &[Node], sel: ValueId) -> usize {
        let mut rest = nodes;
        let mut end = 0;
        for _ in 0..MAX_TESTS {
            let Some((
                Node::If {
                    block,
                    cond,
                    then_,
                    else_,
                },
                tail,
            )) = self.head(rest).split_first()
            else {
                break;
            };
            if !self
                .test(*block, *cond)
                .is_some_and(|t| self.same(sel, t.sel))
            {
                break;
            }
            end = nodes.len() - tail.len();
            if !((else_.is_empty() && emit::never_falls_through(then_))
                || (then_.is_empty() && emit::never_falls_through(else_)))
            {
                break;
            }
            if tail.len() <= 8
                && self
                    .head(tail)
                    .iter()
                    .all(|n| matches!(n, Node::Stmt(_) | Node::Exit { .. } | Node::Goto { .. }))
                && emit::never_falls_through(tail)
            {
                return nodes.len();
            }
            rest = tail;
        }
        end
    }
}

struct Leaf<'a> {
    domain: Vec<Span>,
    body: Cow<'a, [Node]>,
    target: BlockId,
}

struct Plan<'a> {
    sel: ValueId,
    top: u128,
    keys: Vec<u128>,
    branches: u32,
    leaves: Vec<Leaf<'a>>,
}

impl<'a> Plan<'a> {
    fn visit(
        &mut self,
        cx: &Context<'_>,
        domain: Vec<Span>,
        body: &'a [Node],
        target: BlockId,
    ) -> Option<()> {
        if domain.is_empty() {
            return None;
        }
        if let Some((
            Node::If {
                block,
                cond,
                then_,
                else_,
            },
            rest,
        )) = cx.head(body).split_first()
            && let Some(test) = cx.test(*block, *cond)
            && cx.same(self.sel, test.sel)
        {
            if self.keys.len() == MAX_TESTS {
                return None;
            }
            let (yes, no) = test.split(&domain, self.top);
            // The rest belongs to the empty arm only when the other one
            // leaves explicitly. A shared suffix in a subtree stays intact.
            let arms = if rest.is_empty() {
                Some((then_.as_slice(), else_.as_slice()))
            } else if else_.is_empty() && emit::never_falls_through(then_) {
                Some((then_.as_slice(), rest))
            } else if then_.is_empty() && emit::never_falls_through(else_) {
                Some((rest, else_.as_slice()))
            } else {
                None
            };
            if let Some((left, right)) = arms {
                self.keys.push(test.key);
                self.branches += 1;
                self.visit(cx, yes, left, test.yes)?;
                return self.visit(cx, no, right, test.no);
            }
        }
        // Optimizers often finish either side of a binary search with
        // a conditional move. Partition that final test too, provided the
        // whole tail is one pure, non-trapping scalar result.
        if self.keys.len() < MAX_TESTS
            && let Some((test, t, f)) = cx.select_return(body, self.sel)
        {
            let (yes, no) = test.split(&domain, self.top);
            if !yes.is_empty() && !no.is_empty() {
                self.keys.push(test.key);
                for (part, value) in [(yes, t), (no, f)] {
                    self.leaves.push(Leaf {
                        domain: part,
                        body: Cow::Owned(vec![Node::CaseReturn {
                            block: test.yes,
                            value,
                        }]),
                        target,
                    });
                }
                return Some(());
            }
        }
        self.leaves.push(Leaf {
            domain,
            body: Cow::Borrowed(body),
            target,
        });
        Some(())
    }

    fn build(mut self, cx: &Context<'_>, block: BlockId, stats: &mut TreeStats) -> Option<Node> {
        let tests = self.branches;
        self.keys.sort_unstable();
        self.keys.dedup();
        if self.keys.len() < 3 {
            return None;
        }
        let mut cases: Vec<SwitchCase> = Vec::new();
        let mut default: Option<Cow<'_, [Node]>> = None;
        let mut labels = 0;
        for leaf in self.leaves {
            if emit::breaks_out(&leaf.body) {
                return None;
            }
            let count = leaf.domain.iter().map(|(a, b)| b - a).sum::<u128>();
            if count > MAX_RANGE {
                match &default {
                    Some(prev) if !cx.equivalent_miss(prev, &leaf.body) => return None,
                    None => default = Some(leaf.body),
                    _ => {}
                }
                continue;
            }
            labels += count as usize;
            if labels > MAX_LABELS {
                return None;
            }
            let values = leaf
                .domain
                .into_iter()
                .flat_map(|(a, b)| a..b)
                .map(|x| x as u64);
            if let Some(case) = cases
                .iter_mut()
                .find(|c| c.target == leaf.target && same_body(&c.body, &leaf.body))
            {
                case.values.extend(values);
            } else {
                cases.push(SwitchCase {
                    target: leaf.target,
                    body: leaf.body.into_owned(),
                    values: values.collect(),
                });
            }
        }
        if cases.len() < 2 {
            return None;
        }
        for case in &mut cases {
            if !emit::never_falls_through(&case.body) {
                case.body.push(Node::Break { block });
                stats.breaks += 1;
            }
        }
        stats.switches += 1;
        stats.ifs = stats.ifs.saturating_sub(tests);
        Some(Node::Switch {
            block,
            sel: self.sel,
            cases,
            // A miss with no work continues at the common suffix. In
            // particular never print a bare default label before the brace.
            default: default.filter(|body| !body.is_empty()).map(Cow::into_owned),
        })
    }
}

fn same_body(a: &[Node], b: &[Node]) -> bool {
    a == b
        || matches!((a, b), ([Node::Goto {target: x, ..}], [Node::Goto {target: y, ..}]) if x == y)
}

fn candidate(cx: &Context<'_>, nodes: &[Node], stats: &mut TreeStats) -> Option<(usize, Node)> {
    let Node::If { block, cond, .. } = nodes.first()? else {
        return None;
    };
    let sel = cx.test(*block, *cond)?.sel;
    let n = cx.prefix(nodes, sel);
    let nodes = nodes.get(..n)?;
    let top = 1u128 << cx.function.value(sel).bits;
    let mut plan = Plan {
        sel,
        top,
        keys: Vec::new(),
        branches: 0,
        leaves: Vec::new(),
    };
    plan.visit(cx, vec![(0, top)], nodes, *block)?;
    if plan.keys.len() < 3
        || emit::count_nodes_up_to(nodes, MAX_FRAGMENT as u32 + 1) > MAX_FRAGMENT as u32
    {
        return None;
    }
    Some((n, plan.build(cx, *block, stats)?))
}

fn walk(cx: &Context<'_>, nodes: &mut Vec<Node>, stats: &mut TreeStats, depth: usize) {
    if depth >= emit::MAX_NESTING {
        return;
    }
    // Compact a sibling run in one pass. Splicing each recovered switch
    // would move the whole tail repeatedly in long sequences of guards.
    let (mut read, mut written) = (0, 0);
    while read < nodes.len() {
        if let Some((count, replacement)) = candidate(cx, &nodes[read..], stats) {
            nodes[written] = replacement;
            read += count;
        } else {
            if written != read {
                nodes.swap(written, read);
            }
            read += 1;
        }
        let mut child = |body: &mut Vec<Node>| walk(cx, body, stats, depth + 1);
        match &mut nodes[written] {
            Node::If { then_, else_, .. } => {
                child(then_);
                child(else_);
            }
            Node::While { body, .. } | Node::Loop { body, .. } | Node::DoWhile { body, .. } => {
                child(body)
            }
            Node::Switch { cases, default, .. } => {
                for case in cases {
                    child(&mut case.body);
                }
                if let Some(body) = default {
                    child(body);
                }
            }
            _ => {}
        }
        written += 1;
    }
    nodes.truncate(written);
}

pub(super) fn recover(function: &Function, tree: &mut Tree, scalar: bool) {
    if tree.stats.ifs < 2 {
        return;
    }
    let cx = Context {
        function,
        kinds: &tree.kind,
        labels: &tree.label_used,
        scalar,
    };
    walk(&cx, &mut tree.nodes, &mut tree.stats, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::{
        calls::NoCallees,
        pipeline::{self, Context},
        profile,
        structure_check::{self, TextCheck},
        tail_paths_tests::{Code, graph_of},
    };

    #[test]
    fn signed_and_unsigned_partitions_cover_each_byte_once() {
        use Pred::*;
        for pred in [Eq, Ne, Ult, Ule, Ugt, Uge, Slt, Sle, Sgt, Sge] {
            for key in [0u8, 1, 7, 127, 128, 129, 254, 255] {
                for inverted in [false, true] {
                    let (yes, no) = Test {
                        sel: 0,
                        pred,
                        key: key.into(),
                        inverted,
                        yes: 1,
                        no: 2,
                    }
                    .split(&[(0, 12), (14, 256)], 256);
                    for i in 0..=u8::MAX {
                        let includes =
                            |v: &[Span]| v.iter().any(|&(a, b)| (a..b).contains(&u128::from(i)));
                        let valid = !(12..14).contains(&i);
                        let chosen = inverted
                            ^ match pred {
                                Eq => i == key,
                                Ne => i != key,
                                Ult => i < key,
                                Ule => i <= key,
                                Ugt => i > key,
                                Uge => i >= key,
                                Slt => (i as i8) < key as i8,
                                Sle => (i as i8) <= key as i8,
                                Sgt => (i as i8) > key as i8,
                                Sge => (i as i8) >= key as i8,
                            };
                        assert_eq!(
                            (includes(&yes), includes(&no)),
                            (valid && chosen, valid && !chosen)
                        );
                    }
                }
            }
        }
    }

    fn compare(blocks: &[(u64, &[Code<'_>])], expect: bool) -> String {
        let graph = graph_of("pe", "x86_64", blocks);
        let run = |p| pipeline::run_with(&graph, &Context::for_profile(p), &NoCallees);
        let old = run(profile::revision_2());
        let new = run(profile::current());
        let text = new.decompilation.text();
        assert!(!old.decompilation.text().contains("switch ("), "{text}");
        assert_eq!(new.decompilation.status, old.decompilation.status);
        assert!(new.profile.has_revision_3());
        assert_eq!(text.contains("switch ("), expect, "{text}");
        let doc = new.provenance.as_ref().unwrap();
        assert!(old.provenance.as_ref().unwrap().switches.is_empty());
        assert_eq!(!doc.switches.is_empty(), expect, "{text}");
        for site in &doc.switches {
            assert_eq!(
                site.source,
                crate::decompile::provenance::SwitchSource::Comparisons
            );
            let mut values = std::collections::BTreeSet::new();
            for arm in &site.cases {
                assert!(arm.target.is_some());
                for &value in &arm.values {
                    assert!(values.insert(value));
                    assert_eq!(site.case(value), Some(arm));
                    assert!((value as u128) < (1u128 << site.bits));
                }
            }
        }
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..128),
            TextCheck::Passed { compared: 128 },
            "{text}"
        );
        text
    }

    const A: &[Code<'static>] = &[("b801000000", "next", &[]), ("c3", "return", &[])];
    const B: &[Code<'static>] = &[("b802000000", "next", &[]), ("c3", "return", &[])];
    const C: &[Code<'static>] = &[("b803000000", "next", &[]), ("c3", "return", &[])];
    const D: &[Code<'static>] = &[("33c0", "next", &[]), ("c3", "return", &[])];

    #[test]
    fn sparse_byte_tests_become_cases_with_an_explicit_miss() {
        let text = compare(
            &[
                (
                    0x1000,
                    &[
                        ("80f901", "next", &[]),
                        ("741b", "conditional_branch", &[0x1020, 0x1005]),
                    ],
                ),
                (
                    0x1005,
                    &[
                        ("80f907", "next", &[]),
                        ("741c", "conditional_branch", &[0x1026, 0x100a]),
                    ],
                ),
                (
                    0x100a,
                    &[
                        ("80f9ff", "next", &[]),
                        ("741d", "conditional_branch", &[0x102c, 0x100f]),
                    ],
                ),
                (0x100f, D),
                (0x1020, A),
                (0x1026, B),
                (0x102c, C),
            ],
            true,
        );
        for word in ["case 1:", "case 7:", "case 0xff:", "default:"] {
            assert!(text.contains(word), "{text}");
        }
    }

    #[test]
    fn two_sided_search_keeps_disjoint_ranges_and_a_large_default() {
        // cl == 0, 1..4, 5..10, or the unenumerated remainder.
        let text = compare(
            &[
                (
                    0x1000,
                    &[
                        ("80f904", "next", &[]),
                        ("770e", "conditional_branch", &[0x1013, 0x1005]),
                    ],
                ),
                (
                    0x1005,
                    &[
                        ("80f901", "next", &[]),
                        ("7216", "conditional_branch", &[0x1020, 0x100a]),
                    ],
                ),
                (0x100a, B),
                (
                    0x1013,
                    &[
                        ("80f90a", "next", &[]),
                        ("770e", "conditional_branch", &[0x1026, 0x1018]),
                    ],
                ),
                (0x1018, C),
                (0x1020, A),
                (0x1026, D),
            ],
            true,
        );
        assert_eq!(text.matches("switch (").count(), 1, "{text}");
        // The emitter compresses consecutive labels into GNU case ranges.
        assert_eq!(text.matches("case ").count(), 3, "{text}");
        for label in ["case 0:", "case 1 ... 4:", "case 5 ... 0xa:"] {
            assert!(text.contains(label), "{text}");
        }
        assert_eq!(text.matches("default:").count(), 1, "{text}");
    }

    #[test]
    fn conditional_move_leaves_need_equivalent_pure_defaults() {
        // A byte dispatch with equality guards and two CMOV tails. The
        // selector is never reloaded. One tail uses the opposite predicate.
        for (fallback, expected) in [("83f031", true), ("83f030", false), ("3302", false)] {
            let low = [
                ("8bc2", "next", &[][..]), // mov eax,edx
                ("83f031", "next", &[]),
                ("448d4211", "next", &[]),
                ("80f917", "next", &[]),
                ("410f44c0", "next", &[]),
                ("c3", "return", &[]),
            ];
            let high = [
                ("8bc2", "next", &[][..]),
                (fallback, "next", &[]),
                ("448d4222", "next", &[]),
                ("80f9f1", "next", &[]),
                ("440f45c0", "next", &[]),
                ("418bc0", "next", &[]),
                ("c3", "return", &[]),
            ];
            let graph = graph_of(
                "pe",
                "x86_64",
                &[
                    (
                        0x1000,
                        &[
                            ("80f97f", "next", &[]),
                            ("771b", "conditional_branch", &[0x1020, 0x1005]),
                        ],
                    ),
                    (
                        0x1005,
                        &[
                            ("80f907", "next", &[]),
                            ("7436", "conditional_branch", &[0x1040, 0x100a]),
                        ],
                    ),
                    (0x100a, &low),
                    (
                        0x1020,
                        &[
                            ("80f99a", "next", &[]),
                            ("7421", "conditional_branch", &[0x1046, 0x1025]),
                        ],
                    ),
                    (0x1025, &high),
                    (0x1040, A),
                    (0x1046, B),
                ],
            );
            let result = pipeline::run_with(&graph, &Context::current(), &NoCallees);
            let text = result.decompilation.text();
            assert_eq!(
                text.matches("switch (").count(),
                usize::from(expected),
                "{fallback} {text}"
            );
            if expected {
                assert_eq!(text.matches("case ").count(), 4, "{text}");
                assert!(!text.contains('?'), "{text}");
                let doc = result.provenance.as_ref().unwrap();
                let [switch] = doc.switches.as_slice() else {
                    panic!("{text}");
                };
                assert_eq!(switch.bits, 8);
                for key in [7, 0x17, 0x9a, 0xf1] {
                    assert!(switch.case(key).is_some(), "{key} {text}");
                }
                assert!(switch.case(127).is_none());
            }
            // Random register seeds rarely hit the last equality key.
            for byte in 0u128..=255 {
                assert_eq!(
                    structure_check::check_with_registers(
                        &result.ir,
                        &result,
                        0..3,
                        &[("rcx", 0xdef0_1234_5600 | byte)]
                    ),
                    TextCheck::Passed { compared: 3 },
                    "{byte:#x} {text}"
                );
            }
        }
    }

    #[test]
    fn identical_addresses_are_not_identical_loads() {
        compare(
            &[
                (
                    0x1000,
                    &[
                        ("803901", "next", &[]),
                        ("741b", "conditional_branch", &[0x1020, 0x1005]),
                    ],
                ),
                (
                    0x1005,
                    &[
                        ("803907", "next", &[]),
                        ("741c", "conditional_branch", &[0x1026, 0x100a]),
                    ],
                ),
                (
                    0x100a,
                    &[
                        ("8039ff", "next", &[]),
                        ("741d", "conditional_branch", &[0x102c, 0x100f]),
                    ],
                ),
                (0x100f, D),
                (0x1020, A),
                (0x1026, B),
                (0x102c, C),
            ],
            false,
        );
    }

    #[test]
    fn a_store_on_the_miss_path_cannot_move_past_another_comparison() {
        compare(
            &[
                (
                    0x1000,
                    &[
                        ("80f901", "next", &[]),
                        ("741b", "conditional_branch", &[0x1020, 0x1005]),
                    ],
                ),
                (
                    0x1005,
                    &[
                        ("880a", "next", &[]),
                        ("80f907", "next", &[]),
                        ("741a", "conditional_branch", &[0x1026, 0x100c]),
                    ],
                ),
                (
                    0x100c,
                    &[
                        ("80f9ff", "next", &[]),
                        ("741b", "conditional_branch", &[0x102c, 0x1011]),
                    ],
                ),
                (0x1011, D),
                (0x1020, A),
                (0x1026, B),
                (0x102c, C),
            ],
            false,
        );
    }
}
