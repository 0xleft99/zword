//! Check one supplied execution against a saved indirect call. Instruction
//! addresses are in the pin's coordinates. Data addresses and values must
//! all come from the same invocation and address space.
use super::StoredCall;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedSlot {
    pub load: u64,
    pub slot: u64,
    /// Static file contents, only if the pointer addresses executable bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_target: Option<u64>,
    pub depends_on_unknown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DispatchFacts {
    /// Both pointer loads, plus the independently observed branch destination.
    Dispatch {
        table_load: u64,
        table: u64,
        slot_load: u64,
        slot_address: u64,
        slot_value: u64,
        branch_target: u64,
    },
    /// Fixed slot VA normalized to the image. Values are runtime addresses.
    Slot {
        slot_load: u64,
        slot_address: u64,
        slot_value: u64,
        branch_target: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedTarget {
    pub call: u64,
    pub tail: bool,
    pub slot_load: u64,
    pub slot_address: u64,
    pub target: u64,
}

impl StoredCall {
    /// Reject contradictory, incomplete or mismatched observations. Success
    /// is conditional on the supplied trace. Never rewrite the static target.
    pub fn observed_target(&self, facts: &DispatchFacts) -> Option<ObservedTarget> {
        let flow = self.indirect.as_ref()?;
        if self.target.is_some() || self.import_slot.is_some() || flow.bits != 64 {
            return None;
        }
        let (slot_load, slot_address, slot_value, target) = match *facts {
            DispatchFacts::Dispatch {
                table_load,
                table,
                slot_load,
                slot_address,
                slot_value,
                branch_target,
            } => {
                let d = self.dispatch.as_ref()?;
                if d.depends_on_unknown
                    || d.table_load != table_load
                    || d.slot_load != slot_load
                    || d.slot.checked_mul(8)? != d.offset
                    || table == 0
                    || table.checked_add(u64::from(d.offset))? != slot_address
                {
                    return None;
                }
                (slot_load, slot_address, slot_value, branch_target)
            }
            DispatchFacts::Slot {
                slot_load,
                slot_address,
                slot_value,
                branch_target,
            } => {
                let p = self.fixed_slot.as_ref()?;
                if p.load != slot_load || p.slot != slot_address {
                    return None;
                }
                (slot_load, slot_address, slot_value, branch_target)
            }
        };
        // Reject addresses that cannot even be canonical with five-level paging.
        let canonical = |n: u64| n != 0 && matches!(n >> 56, 0 | 255);
        if !canonical(slot_address)
            || !canonical(slot_address.checked_add(7)?)
            || !canonical(target)
            || target != slot_value
            || !slot_address.is_multiple_of(8)
        {
            return None;
        }
        Some(ObservedTarget {
            call: self.address,
            tail: self.tail,
            slot_load,
            slot_address,
            target,
        })
    }
}
