//! String evidence follows an SSA value. The same address may denote a
//! complete C string at one call and a bounded view at another.

use super::{SliceLength, StringWindow};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    /// Includes ASCII.
    Utf8,
    Utf16Le,
    /// A byte string in a string-only section with invalid UTF-8.
    Bytes,
}

/// Observations and hypotheses behind one literal, before escaping.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringEvidence {
    pub encoding: StringEncoding,
    /// Full extent in bytes, excluding any terminator.
    pub byte_len: u32,
    /// The next code unit, when present in the probe, was zero.
    /// A zero following a slice need not be a terminator.
    pub zero_after: Option<bool>,
    /// No inferred length means the decoder used a NUL terminator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<SliceLength>,
    /// A wide-character input type from the callee declaration.
    pub wide_prototype: bool,
    /// Only a prefix is shown in the pseudocode.
    pub truncated: bool,
}

impl StringEvidence {
    pub(super) fn from_window(
        window: &StringWindow,
        address: u64,
        slice: Option<SliceLength>,
        wide_prototype: bool,
        truncated: bool,
    ) -> Option<Self> {
        let bytes = window.bytes.as_slice();
        let wide = slice.is_none() && (wide_prototype || window.is_utf16(address));
        let len = if let Some(view) = slice {
            view.byte_len()
        } else if wide {
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .position(|unit| *unit == [0, 0])?
                * 2
        } else {
            bytes.iter().position(|&b| b == 0)?
        };
        let run = bytes.get(..len)?;
        let encoding = if wide {
            StringEncoding::Utf16Le
        } else if std::str::from_utf8(run).is_ok() {
            StringEncoding::Utf8
        } else {
            StringEncoding::Bytes
        };
        let zero_after = bytes
            .get(len..len.checked_add(if wide { 2 } else { 1 })?)
            .map(|following| following.iter().all(|&b| b == 0));
        Some(Self {
            encoding,
            byte_len: u32::try_from(len).ok()?,
            zero_after,
            slice,
            wide_prototype,
            truncated,
        })
    }
}
