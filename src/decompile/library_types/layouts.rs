//! Structured views of the local layouts the emitter actually declares.
//! Keep the original field width separate from the width of a read or
//! write. A smaller load can refer to a prefix of a field, and a single
//! zero store can cover several adjacent fields.
use super::{Function, LibraryTypes, MAX_REPORTED, Op, ValueId};
use crate::decompile::inferred_types::{Inferred, StructDef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A local reconstruction. Padding has no inferred semantic role.
/// Names are local to one pinned function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredLayout {
    pub name: String,
    /// Exclusive end of the last observed field, before tail padding.
    pub min_bytes: u64,
    /// Known span of a named frame object. Absent for a pointer view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_bytes: Option<u64>,
    /// Whether the emitted definition requires packed fields.
    pub packed: bool,
    /// Non-overlapping fields ordered by increasing byte offset.
    pub fields: Vec<InferredField>,
}

impl InferredLayout {
    /// Find the field starting at exactly this byte displacement.
    /// Interior bytes and padding yield None.
    pub fn field_at(&self, offset: u64) -> Option<&InferredField> {
        let index = self
            .fields
            .binary_search_by_key(&offset, |f| f.offset)
            .ok()?;
        self.fields.get(index)
    }
}

/// A field as declared. Pointer width is the storage width of the pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredField {
    pub name: String,
    pub offset: u64,
    pub bits: u16,
    #[serde(rename = "type")]
    pub ty: String,
    /// Name of the target for pointers to another inferred structure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointee: Option<String>,
    /// Distinct HIR loads and stores printed with this field name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accesses: Vec<FieldAccess>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accesses_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldAccessKind {
    Read,
    Write,
}

/// Origins can include instructions contributing to the address or value.
/// Neither adjacency nor the numeric displacement alone identifies an access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAccess {
    /// The entity on the printed field token, local to this HIR.
    pub value: ValueId,
    pub kind: FieldAccessKind,
    /// Width of the load or store before projection to this field.
    pub bits: u16,
    pub instructions: Vec<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub origins_truncated: bool,
}

const MAX_ACCESSES: usize = 8;
const MAX_ORIGINS: usize = 8;
const MAX_FIELDS: usize = 512;

#[derive(Default)]
struct Seen {
    ids: Vec<ValueId>,
    truncated: bool,
}

/// Scope these to a single printing attempt. Retrying can change which
/// dereferences survive.
#[derive(Default)]
pub(in crate::decompile) struct FieldUses {
    by_field: BTreeMap<(usize, u64), Seen>,
    retained: usize,
    published_fields: usize,
}

impl FieldUses {
    pub(in crate::decompile) fn observe(&mut self, index: usize, off: u64, id: ValueId) {
        let seen = self.by_field.entry((index, off)).or_default();
        if seen.ids.contains(&id) {
            return;
        }
        if seen.ids.len() == MAX_ACCESSES || self.retained == MAX_REPORTED {
            seen.truncated = true;
            return;
        }
        seen.ids.push(id);
        self.retained += 1;
    }

    pub(in crate::decompile) fn publish(
        &mut self,
        report: &mut LibraryTypes,
        f: &Function,
        decls: &Inferred,
        index: usize,
        def: &StructDef,
    ) {
        if self.published_fields.saturating_add(def.fields.len()) > MAX_FIELDS
            || report.layouts.len() == MAX_REPORTED
        {
            report.layouts_truncated = true;
            return;
        }
        let Some(last) = def.fields.last() else {
            return;
        };
        let mut fields = Vec::with_capacity(def.fields.len());
        for field in &def.fields {
            let seen = self
                .by_field
                .remove(&(index, field.offset))
                .unwrap_or_default();
            let accesses: Vec<_> = seen.ids.iter().filter_map(|&id| access(f, id)).collect();
            let view = decls.field_views.get(&(index, field.offset)).copied();
            let ty = field.declaration_type(&decls.structs, view);
            let pointee = field
                .pointee
                .and_then(|i| decls.structs.get(i as usize))
                .map(|p| p.name.clone());
            fields.push(InferredField {
                name: field.name(),
                offset: field.offset,
                bits: field.bits,
                ty: ty.trim_end().to_owned(),
                pointee,
                accesses_truncated: seen.truncated || accesses.len() != seen.ids.len(),
                accesses,
            });
        }
        self.published_fields += fields.len();
        report.layouts.push(InferredLayout {
            name: def.name.clone(),
            min_bytes: last.offset + u64::from(last.bits / 8),
            frame_bytes: (def.size != 0).then_some(def.size),
            packed: def.packed(),
            fields,
        });
    }
}

fn access(f: &Function, id: ValueId) -> Option<FieldAccess> {
    let v = f.value(id);
    let (kind, bits) = match v.op {
        Op::Load { .. } => (FieldAccessKind::Read, v.bits),
        Op::Store { v: stored, .. } => (FieldAccessKind::Write, f.value(stored).bits),
        _ => return None,
    };
    let origins = f.origins.members(v.origin);
    let mut instructions = Vec::new();
    for &ix in origins.iter().take(MAX_ORIGINS) {
        instructions.push(f.insns.get(ix as usize)?.address);
    }
    Some(FieldAccess {
        value: id,
        kind,
        bits,
        instructions,
        origins_truncated: origins.len() > MAX_ORIGINS || f.origins.truncated(v.origin),
    })
}
