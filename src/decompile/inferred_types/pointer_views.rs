//! Qualify pointer parameters only when every use agrees. Never extrapolate
//! a read-only view to other aliases or to other functions. If the pointer
//! escapes, the older width and cast decisions stand.

use super::{
    Class, Decl, IdMap, Inferred, Op, Owner, Pass, Pred, Step, Stepped, User, ValueId, VarId, VarIx,
};

/// More specific than the element width used to scale pointer arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerView {
    /// Only reads through this parameter or an inline, typed step of it.
    ReadOnly,
    /// Every load through the parameter needs a signed interpretation.
    ReadOnlySigned(u16),
    /// Every use is a read of a recovered field or a null test.
    ReadOnlyStruct,
    /// Loads of a word through this parameter are used as pointers to
    /// elements of the given width. The pointer slot is itself only read.
    Indirect {
        bits: u16,
        read_only: bool,
        signed: bool,
    },
}

impl PointerView {
    pub fn evidence(self) -> &'static str {
        match self {
            Self::ReadOnlyStruct => {
                "only reads of fields at constant offsets through this parameter, without escape"
            }
            Self::ReadOnlySigned(_) => {
                "only loads of this width, each sign-extended or compared as signed, without escape"
            }
            Self::ReadOnly => {
                "only loads of this width through this parameter and its steps, without escape"
            }
            Self::Indirect {
                read_only: true,
                signed: true,
                ..
            } => "all loaded pointers address read-only elements used only by signed operations",
            Self::Indirect {
                read_only: true, ..
            } => {
                "only pointer loads through this parameter, each used to read elements of this width without escape"
            }
            Self::Indirect { .. } => {
                "each loaded pointer addresses elements of this width, with no conflicting use"
            }
        }
    }

    fn spelling(self, base: String) -> String {
        match self {
            Self::ReadOnly | Self::ReadOnlyStruct => format!("const {base}"),
            Self::ReadOnlySigned(bits) => format!("const int{bits}_t *"),
            Self::Indirect {
                bits,
                read_only: true,
                signed,
            } => format!(
                "const {}int{bits}_t * const *",
                if signed { "" } else { "u" }
            ),
            Self::Indirect {
                bits,
                read_only: false,
                ..
            } => format!("uint{bits}_t * const *"),
        }
    }
}

impl Inferred {
    /// Refinement of a byte pointer already supplied by the local slot
    /// analysis. That analysis still owns its dereference and layout.
    pub(crate) fn byte_view(&self, reg: VarId) -> Option<(&'static str, PointerView)> {
        if self.pointer_views.is_empty() || self.param(reg).is_some() {
            return None;
        }
        match *self.pointer_views.get(&reg)? {
            view @ PointerView::ReadOnlySigned(8) => Some(("const int8_t *", view)),
            view @ PointerView::ReadOnly => Some(("const uint8_t *", view)),
            _ => None,
        }
    }

    pub(crate) fn cursor_view(&self, var: VarIx, decl: Decl) -> bool {
        matches!(decl,Decl::Pointer(bits) if self.read_only_cursors.get(&var)==Some(&bits))
    }

    pub(crate) fn byte_cursor_spelling(&self, var: VarIx) -> Option<&'static str> {
        (self.read_only_cursors.get(&var) == Some(&8) && self.var(var).is_none())
            .then_some("const uint8_t *")
    }

    pub(crate) fn local_spelling(&self, var: VarIx, decl: Decl) -> String {
        let ty = self.spelling(decl);
        if self.cursor_view(var, decl) {
            format!("const {ty}")
        } else {
            ty
        }
    }

    pub fn parameter_spelling(&self, register: VarId, decl: Decl) -> String {
        let base = self.spelling(decl);
        match (decl, self.pointer_views.get(&register)) {
            (Decl::Pointer(_) | Decl::Struct(_), Some(view)) => view.spelling(base),
            _ => base,
        }
    }
}

#[derive(Default)]
struct Accesses {
    width: Option<u16>,
    stores: bool,
    loads: smallvec::SmallVec<[ValueId; 2]>,
    steps: smallvec::SmallVec<[(ValueId, ValueId, Step); 1]>,
}

impl Pass<'_> {
    // The state recorded for a return includes some input registers whose
    // original bits simply survive it. That implicit preservation is neither
    // a cast to an integer nor a pointer escape. A copy into a result
    // register, a tail call, and every actual operand remain uses.
    pub(super) fn preserved_input(&self, id: ValueId, block: u32) -> bool {
        use super::super::hir::{RetLoc, Terminator};
        let Op::LiveIn(reg) = self.function.value(id).op else {
            return false;
        };
        let Some(Terminator::Return { values, target, .. }) =
            self.function.blocks.get(block as usize).map(|b| &b.term)
        else {
            return false;
        };
        if *target == Some(id) {
            return false;
        }
        let mut found = false;
        for &(loc, value) in values {
            if value == id {
                if !matches!(loc, RetLoc::Preserved(r) | RetLoc::Live(r) if r == reg) {
                    return false;
                }
                found = true;
            }
        }
        found
    }

    // An inline pointer loaded from a field or pointer slot may never
    // have received a variable declaration. Accept a new step only if
    // every use is a direct access, and it scales exactly once. Never
    // publish a tentative step before validating the whole field.
    fn nested_step(
        &self,
        base: ValueId,
        sum: ValueId,
        decls: &Inferred,
        remaining: &mut usize,
    ) -> Option<Step> {
        if !matches!(self.function.value(base).op, Op::Load { .. })
            || self.function.value(base).bits != 64
            || self.function.value(sum).bits != 64
            || decls.fields.contains_key(&sum)
            || decls.step(sum).is_some()
            || self.library_pointer.is_some_and(|known| known(sum))
        {
            return None;
        }
        let mut width = None;
        for &user in self.users(sum) {
            *remaining = remaining.checked_sub(1)?;
            let User::Value(access) = user else {
                return None;
            };
            let w = self.access_width(access, sum)?;
            if !matches!(w, 8 | 16 | 32 | 64 | 128)
                || width.replace(w).is_some_and(|prior| prior != w)
            {
                return None;
            }
        }
        let element = i64::from(width? / 8);
        match self.step_of(sum, base, &IdMap::default())? {
            Stepped::Bytes(bytes) if bytes % element == 0 => Some(Step::Elements(bytes / element)),
            Stepped::Integer(v) if element > 1 => {
                let (index, scale) = self.scaled_index(v)?;
                if scale != element as u64
                    || self.library_pointer.is_some_and(|known| known(index))
                    || decls.pointer_loads.contains_key(&index)
                    || decls.indirect_loads.contains_key(&index)
                    || self
                        .tree
                        .var(index)
                        .and_then(|var| decls.var(var))
                        .is_some_and(|d| !matches!(d, Decl::Uint(_) | Decl::Int32))
                    || matches!(self.function.value(index).op, Op::LiveIn(r) if decls.param(r).is_some_and(|d| !matches!(d,Decl::Uint(_)|Decl::Int32)))
                {
                    return None;
                }
                Some(Step::Index(index))
            }
            _ => None,
        }
    }

    // Two levels only. A join, an escaping address, a store of the pointer
    // itself or a conflicting width ends the proof. The step map already
    // establishes scaling and rules out pointer + pointer.
    fn accesses(
        &self,
        ids: &[ValueId],
        decls: &Inferred,
        structure: Option<usize>,
        remaining: &mut usize,
    ) -> Option<Accesses> {
        let mut result = Accesses::default();
        let mut work: smallvec::SmallVec<[(ValueId, bool); 4]> =
            ids.iter().map(|&id| (id, true)).collect();
        while let Some((addr, base)) = work.pop() {
            for &user in self.users(addr) {
                *remaining = remaining.checked_sub(1)?;
                if let User::Whole(block) = user
                    && self.preserved_input(addr, block)
                {
                    continue;
                }
                let User::Value(reader) = user else {
                    return None;
                };
                let value = self.function.value(reader);
                if let Some(width) = self.access_width(reader, addr) {
                    if !matches!(width, 8 | 16 | 32 | 64 | 128) {
                        return None;
                    }
                    let prior = result.width.replace(width);
                    if let Some(index) = structure {
                        let (root, index_read, _) = decls.struct_field(addr, width)?;
                        if index_read != index || !ids.contains(&root) {
                            return None;
                        }
                    } else if prior.is_some_and(|prior| prior != width) {
                        return None;
                    }
                    match value.op {
                        Op::Load { .. } if value.class == Class::Int => result.loads.push(reader),
                        Op::Store { v, .. } if self.function.value(v).class == Class::Int => {
                            result.stores = true
                        }
                        _ => return None,
                    }
                    continue;
                }
                if base
                    && self.tree.var(reader).is_none()
                    && match structure {
                        Some(index) => decls
                            .fields
                            .get(&reader)
                            .is_some_and(|&(from, i, _)| from == addr && i == index),
                        None => decls.step(reader).is_some_and(|(from, _)| from == addr),
                    }
                {
                    work.push((reader, false));
                    continue;
                }
                if base
                    && structure.is_none()
                    && self.tree.var(reader).is_none()
                    && let Some(step) = self.nested_step(addr, reader, decls, remaining)
                {
                    result.steps.push((reader, addr, step));
                    work.push((reader, false));
                    continue;
                }
                if let Op::Cmp {
                    pred: Pred::Eq | Pred::Ne,
                    a,
                    b,
                } = value.op
                    && self.constant(if a == addr { b } else { a }) == Some(0)
                {
                    continue;
                }
                return None;
            }
        }
        result.width?;
        Some(result)
    }

    fn nested_pointer(
        &self,
        loads: &[ValueId],
        decls: &mut Inferred,
        remaining: &mut usize,
    ) -> Option<PointerView> {
        let mut shared = None;
        let mut read_only = true;
        let mut signed = true;
        let mut pending = smallvec::SmallVec::<[(ValueId, ValueId, Step); 2]>::new();
        for &id in loads {
            let inner = self.accesses(&[id], decls, None, remaining)?;
            let width = inner.width?;
            if shared.replace(width).is_some_and(|prior| prior != width)
                || self.library_pointer.is_some_and(|known| known(id))
            {
                return None;
            }
            if let Some(var) = self.tree.var(id) {
                if decls.var(var) != Some(Decl::Pointer(width))
                    || decls.pointer_loads.get(&id) != Some(&width)
                {
                    return None;
                }
                // A materialized pointer may itself be assigned a new
                // value. Never silently drop const on that assignment.
                read_only = false;
            }
            read_only &= !inner.stores;
            signed =
                signed && read_only && width <= 64 && self.signed_elements(&inner.loads, remaining);
            pending.extend(inner.steps);
        }
        let bits = shared?;
        for (sum, base, step) in pending {
            decls.steps.insert(sum, (base, step));
        }
        Some(PointerView::Indirect {
            bits,
            read_only,
            signed,
        })
    }

    pub(super) fn byte_view(
        &self,
        reg: VarId,
        ids: &[ValueId],
        decls: &mut Inferred,
        remaining: &mut usize,
    ) {
        let Some(access) = self.accesses(ids, decls, None, remaining) else {
            return;
        };
        if access.width == Some(8) && !access.stores && !access.loads.is_empty() {
            let view = if self.signed_elements(&access.loads, remaining) {
                PointerView::ReadOnlySigned(8)
            } else {
                PointerView::ReadOnly
            };
            decls.pointer_views.insert(reg, view);
        }
    }

    // A materialized induction variable is also a pointer to const only
    // if it and every one of its incoming definitions stay in this closed
    // component. The cursor itself may advance. Its elements may not be
    // written. In particular a different input to a phi ends the proof.
    fn read_cursor<'b>(
        &self,
        roots: &[ValueId],
        width: u16,
        members: impl Fn(VarIx) -> Option<&'b [ValueId]>,
        byte_group: bool,
        decls: &Inferred,
        remaining: &mut usize,
    ) -> Option<Vec<VarIx>> {
        let mut work = roots.to_vec();
        let mut seen = std::collections::BTreeSet::new();
        let mut locals = std::collections::BTreeSet::new();
        let mut incoming = Vec::new();
        let mut read = false;
        let mut joined = false;
        let mut moved = false;
        while let Some(address) = work.pop() {
            if !seen.insert(address) {
                continue;
            }
            if seen.len() > 128
                || self.function.value(address).bits != 64
                || !byte_group && self.library_pointer.is_some_and(|known| known(address))
            {
                return None;
            }
            if let Some(var) = self.tree.var(address) {
                members(var)?;
                locals.insert(var);
            }
            for &user in self.users(address) {
                *remaining = remaining.checked_sub(1)?;
                if let User::Whole(block) = user
                    && self.preserved_input(address, block)
                {
                    continue;
                }
                let User::Value(reader) = user else {
                    return None;
                };
                let result = self.function.value(reader);
                match &result.op {
                    Op::Load { addr, .. }
                        if *addr == address
                            && result.bits == width
                            && result.class == Class::Int =>
                    {
                        read = true
                    }
                    Op::Cmp {
                        pred: Pred::Eq | Pred::Ne,
                        a,
                        b,
                    } if self.constant(if *a == address { *b } else { *a }) == Some(0) => {}
                    Op::Phi { inputs, .. }
                        if self.tree.var(reader).is_some() && inputs.len() <= 16 =>
                    {
                        if !incoming.contains(&reader) {
                            incoming.push(reader);
                        }
                        joined = true;
                        work.push(reader);
                    }
                    Op::Bin(..) => {
                        let Some(Stepped::Bytes(bytes)) =
                            self.step_of(reader, address, &IdMap::default())
                        else {
                            return None;
                        };
                        if bytes == 0 || bytes % i64::from(width / 8) != 0 {
                            return None;
                        }
                        if self.tree.var(reader).is_none()
                            && decls.step(reader)
                                != Some((address, Step::Elements(bytes / i64::from(width / 8))))
                        {
                            return None;
                        }
                        moved = true;
                        work.push(reader);
                    }
                    _ => return None,
                }
            }
        }
        if !(read && joined && moved) || locals.is_empty() {
            return None;
        }
        for id in incoming {
            let Op::Phi { inputs, .. } = &self.function.value(id).op else {
                return None;
            };
            if !inputs.iter().all(|&(_, v)| seen.contains(&v)) {
                return None;
            }
        }
        // A local may have multiple SSA definitions. Never change its
        // spelling if another use of that local is outside the walk.
        for var in &locals {
            let ids = members(*var)?;
            if ids.len() > seen.len() || !ids.iter().all(|id| seen.contains(id)) {
                return None;
            }
        }
        Some(locals.into_iter().collect())
    }

    pub(super) fn byte_cursor_view(
        &self,
        reg: VarId,
        roots: &[ValueId],
        members: &[Vec<ValueId>],
        rendered: &super::super::library_types::Rendered<'_>,
        decls: &mut Inferred,
        remaining: &mut usize,
    ) {
        let local = |var: VarIx| {
            if rendered.byte_cursor_of(reg, var) {
                members.get(var as usize).map(Vec::as_slice)
            } else {
                None
            }
        };
        if let Some(locals) = self.read_cursor(roots, 8, local, true, decls, remaining) {
            for var in locals {
                decls.read_only_cursors.insert(var, 8);
            }
            decls.pointer_views.insert(reg, PointerView::ReadOnly);
        }
    }

    pub(super) fn cursor_views(&self, nodes: &[(Owner, Vec<ValueId>)], decls: &mut Inferred) {
        if !nodes.iter().any(|(owner,_)|matches!(owner,Owner::Param(r) if matches!(decls.param(*r),Some(Decl::Pointer(_))) && !decls.pointer_views.contains_key(r))) {return;}
        let members: IdMap<VarIx, &[ValueId]> = nodes
            .iter()
            .filter_map(|(owner, ids)| match owner {
                Owner::Var(var) => Some((*var, ids.as_slice())),
                _ => None,
            })
            .collect();
        let mut remaining = self
            .function
            .values
            .len()
            .saturating_mul(3)
            .clamp(64, 32768);
        for (owner, ids) in nodes {
            if remaining == 0 {
                break;
            }
            let Owner::Param(reg) = *owner else {
                continue;
            };
            if decls.pointer_views.contains_key(&reg) {
                continue;
            }
            let Some(Decl::Pointer(width @ (8 | 16 | 32 | 64 | 128))) = decls.param(reg) else {
                continue;
            };
            let local = |var: VarIx| {
                if decls.var(var) == Some(Decl::Pointer(width)) {
                    members.get(&var).copied()
                } else {
                    None
                }
            };
            if let Some(locals) = self.read_cursor(ids, width, local, false, decls, &mut remaining)
            {
                for var in locals {
                    decls.read_only_cursors.insert(var, width);
                }
                decls.pointer_views.insert(reg, PointerView::ReadOnly);
            }
        }
    }

    pub(super) fn pointer_views(&self, nodes: &[(Owner, Vec<ValueId>)], decls: &mut Inferred) {
        let mut remaining = self
            .function
            .values
            .len()
            .saturating_mul(4)
            .clamp(64, 65536);
        for (owner, ids) in nodes {
            let Owner::Param(reg) = *owner else { continue };
            if remaining == 0 {
                break;
            }
            if let Some(Decl::Struct(index)) = decls.param(reg)
                && self
                    .accesses(ids, decls, Some(usize::from(index)), &mut remaining)
                    .is_some_and(|access| !access.stores && !access.loads.is_empty())
            {
                decls.pointer_views.insert(reg, PointerView::ReadOnlyStruct);
            }
            let Some(Decl::Pointer(width)) = decls.param(reg) else {
                continue;
            };
            let Some(access) = self.accesses(ids, decls, None, &mut remaining) else {
                continue;
            };
            if access.stores || access.width != Some(width) || access.loads.is_empty() {
                continue;
            }
            let mut view = PointerView::ReadOnly;
            if width == 64
                && let Some(nested @ PointerView::Indirect { bits, .. }) =
                    self.nested_pointer(&access.loads, decls, &mut remaining)
            {
                for id in access.loads {
                    decls.indirect_loads.insert(id, (reg, bits));
                }
                view = nested;
            } else if width <= 64 && self.signed_elements(&access.loads, &mut remaining) {
                view = PointerView::ReadOnlySigned(width);
            }
            decls.pointer_views.insert(reg, view);
        }
    }
}

/// Additional facts about a field whose storage width is already known.
/// A pointer uses a 64-bit slot regardless of its element width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldView {
    Signed(u16),
    Pointer {
        bits: u16,
        read_only: bool,
        signed: bool,
    },
}

impl FieldView {
    pub fn spelling(self) -> String {
        match self {
            Self::Signed(bits) => format!("int{bits}_t"),
            Self::Pointer {
                bits,
                read_only,
                signed,
            } => {
                format!(
                    "{}{}int{bits}_t *",
                    if read_only { "const " } else { "" },
                    if signed { "" } else { "u" }
                )
            }
        }
    }

    pub fn evidence(self) -> &'static str {
        match self {
            Self::Signed(_) => {
                "every observed read of this field is a signed comparison or sign extension of the stored width"
            }
            Self::Pointer {
                read_only: true,
                signed: true,
                ..
            } => "all loads from this field address elements used only by signed reads",
            Self::Pointer {
                read_only: true, ..
            } => {
                "all loads from this field are used only as pointers to read elements of this width"
            }
            Self::Pointer { .. } => {
                "all loads from this field address elements of this width, without conflicting uses"
            }
        }
    }
}

impl Pass<'_> {
    // Some x86 lifts express a sign extension as a zero extension
    // followed by an XOR and subtraction, or a pair of shifts. Reuse the
    // renderer's exact mask/count proof. Both intermediate results must
    // have just that one use, otherwise the unsigned meaning may be read.
    fn signed_idiom(&self, load: ValueId, extended: ValueId) -> bool {
        let [User::Value(inner)] = self.users(extended) else {
            return false;
        };
        let [User::Value(last)] = self.users(*inner) else {
            return false;
        };
        if self.tree.var(extended).is_some() || self.tree.var(*inner).is_some() {
            return false;
        }
        super::super::readable_text::sign_extension(self.function, *last, |v| {
            self.tree.var(v).is_some()
        })
        .is_some_and(|(source, width)| {
            (source == load || source == extended) && width == self.function.value(load).bits
        })
    }

    /// Equality, arithmetic, stores, calls and an unobserved reader are
    /// insufficient. Only inline loads whose complete set of users calls
    /// for the signed interpretation qualify.
    fn signed_elements(&self, loads: &[ValueId], budget: &mut usize) -> bool {
        !loads.is_empty()
            && loads.iter().all(|&id| {
                let users = self.users(id);
                if users.is_empty()
                    || self.tree.var(id).is_some()
                    || self.library_pointer.is_some_and(|known| known(id))
                {
                    return false;
                }
                users.iter().all(|&user| {
                    let Some(left) = budget.checked_sub(1) else {
                        return false;
                    };
                    *budget = left;
                    let User::Value(reader) = user else {
                        return false;
                    };
                    let value = self.function.value(reader);
                    match value.op {
                        Op::Ext { signed: false, v } => v == id && self.signed_idiom(id, reader),
                        Op::Ext { signed: true, v } => {
                            v == id && value.bits > self.function.value(id).bits
                        }
                        Op::Cmp {
                            pred: Pred::Slt | Pred::Sle | Pred::Sgt | Pred::Sge,
                            a,
                            b,
                        } => a != b,
                        _ => false,
                    }
                })
            })
    }

    /// Decide per offset across every alias in a recovered structure. No
    /// stores to the field itself, no conflict with a structure pointer,
    /// and no escape of any pointer loaded from it. Reuse the same nested
    /// dereference proof as a pointer-to-pointer parameter.
    pub(super) fn field_views(&self, decls: &mut Inferred) {
        if decls.fields.is_empty() {
            return;
        }
        let mut fields = std::collections::BTreeMap::<(usize, u64), Accesses>::new();
        for (i, v) in self.function.values.iter().enumerate() {
            let (addr, read) = match v.op {
                Op::Load { addr, .. } => (addr, true),
                Op::Store { addr, .. } => (addr, false),
                _ => continue,
            };
            let Some(&(base, index, offset)) = decls.fields.get(&addr) else {
                continue;
            };
            let entry = fields.entry((index, offset)).or_default();
            let decl = if let Some(var) = self.tree.var(base) {
                decls.var(var)
            } else if let Op::LiveIn(r) = self.function.value(base).op {
                decls.param(r)
            } else {
                None
            };
            if !read
                || v.class != Class::Int
                || decl != Some(Decl::Struct(index as u16))
                || entry
                    .width
                    .replace(v.bits)
                    .is_some_and(|prev| prev != v.bits)
            {
                entry.stores = true;
            } else {
                entry.loads.push(i as ValueId);
            }
        }
        let mut remaining = self
            .function
            .values
            .len()
            .saturating_mul(4)
            .clamp(64, 65536);
        for (key @ (index, offset), access) in fields {
            if remaining == 0 {
                break;
            }
            if access.stores || access.loads.is_empty() {
                continue;
            }
            let Some(field) = decls.structs[index]
                .fields
                .iter()
                .find(|f| f.offset == offset)
            else {
                continue;
            };
            if field.pointee.is_some()
                || access.width != Some(field.bits)
                || !matches!(field.bits, 8 | 16 | 32 | 64)
            {
                continue;
            }
            let stored_bits = field.bits;
            let view = if stored_bits == 64
                && let Some(PointerView::Indirect {
                    bits,
                    read_only,
                    signed,
                }) = self.nested_pointer(&access.loads, decls, &mut remaining)
            {
                FieldView::Pointer {
                    bits,
                    read_only,
                    signed,
                }
            } else if self.signed_elements(&access.loads, &mut remaining) {
                FieldView::Signed(stored_bits)
            } else {
                continue;
            };
            decls.field_views.insert(key, view);
        }
    }
}
