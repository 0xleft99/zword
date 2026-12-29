//! A large encoded_catch_handler is addressed independently of line ordinals.
//! Validate all of it before exposing the first page. The second pass emits
//! each referenced handler only once, in first-use order, before code rows.
use super::*;

const TARGETS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DalvikHandlerRange {
    pub first_page: usize,
    pub page_count: usize,
    pub target_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DalvikHandlerPage {
    pub handler_file_offset: usize,
    pub count_bytes_hex: String,
    pub first_page: usize,
    pub first_target: usize,
    pub target_count: usize,
    pub file_offset: usize,
    pub bytes_hex: String,
    pub targets: Vec<DalvikExceptionTarget>,
}

pub(super) struct Start {
    pub template: Rc<DalvikExceptionRegion>,
    pub offset: usize,
    pub raw: [u8; 8],
}

#[derive(Clone, Copy)]
pub(super) struct Spill {
    count: i32,
    offset: usize,
    body: usize,
    end: usize,
}

fn count(signed: i32) -> usize {
    signed.unsigned_abs() as usize + usize::from(signed <= 0)
}

impl DalvikHandlerRange {
    pub(super) fn matches(&self, signed: i32) -> bool {
        self.target_count == count(signed)
            && self.target_count > TARGETS
            && self.page_count == self.target_count.div_ceil(TARGETS)
    }
    pub(crate) fn in_bounds(&self, pages: usize) -> bool {
        self.first_page
            .checked_add(self.page_count)
            .is_some_and(|end| end <= pages)
    }
}

impl Spill {
    pub(super) fn range(&self, first_page: usize) -> DalvikHandlerRange {
        let target_count = count(self.count);
        DalvikHandlerRange {
            first_page,
            page_count: target_count.div_ceil(TARGETS),
            target_count,
        }
    }
}

fn header(bytes: DexBytes<'_>, cursor: &mut usize) -> Result<i32, Issue> {
    let signed = leb128(bytes, cursor, true)? as i32;
    let room = bytes.len().saturating_sub(*cursor);
    if signed.unsigned_abs() as usize > room.saturating_sub(usize::from(signed <= 0)) / 2 {
        return Err(Issue::Failed(
            "encoded catch handler targets exceed the DEX data section",
        ));
    }
    Ok(signed)
}

fn target(
    bytes: DexBytes<'_>,
    cursor: &mut usize,
    signed: i32,
    ordinal: usize,
) -> Result<EncodedTarget, Issue> {
    let typed = if ordinal < signed.unsigned_abs() as usize {
        let offset = *cursor;
        Some((leb128(bytes, cursor, false)?, offset))
    } else {
        None
    };
    let target_unit = leb128(bytes, cursor, false)? as usize;
    Ok(EncodedTarget { typed, target_unit })
}

pub(super) fn skip_handler(bytes: DexBytes<'_>, cursor: &mut usize) -> Result<(), Issue> {
    let signed = header(bytes, cursor)?;
    for ordinal in 0..count(signed) {
        target(bytes, cursor, signed, ordinal)?;
    }
    Ok(())
}

/// A small method can have a large out-of-line catch list. Decide which
/// writer to use before reserving a shared pack. Uncertain lengths also
/// go to the private writer. The actual parser still validates everything.
pub(crate) fn has_large_handlers(bytes: DexBytes<'_>, item: &DexCodeItem) -> bool {
    if item.tries_size == 0 {
        return false;
    }
    (|| -> Option<bool> {
        let list = item
            .instruction_bytes_offset
            .checked_add(item.instruction_code_units.checked_mul(2)?)?
            .checked_next_multiple_of(4)?
            .checked_add(usize::from(item.tries_size) * 8)?;
        let mut cursor = list;
        let size = leb128(bytes, &mut cursor, false).ok()?;
        for _ in 0..size {
            if cursor - list > usize::from(u16::MAX) {
                break;
            }
            let signed = header(bytes, &mut cursor).ok()?;
            if count(signed) > TARGETS {
                return Some(true);
            }
            for ordinal in 0..count(signed) {
                target(bytes, &mut cursor, signed, ordinal).ok()?;
            }
        }
        Some(false)
    })()
    .unwrap_or(true)
}

pub(super) fn prepare(
    bytes: DexBytes<'_>,
    cursor: &mut usize,
    bounds: &Boundaries<'_>,
    refs: &DalvikReferences<'_>,
) -> Result<Option<CatchHandler>, Issue> {
    let offset = *cursor;
    let mut body = offset;
    let signed = header(bytes, &mut body)?;
    if count(signed) <= TARGETS {
        return Ok(None);
    }
    *cursor = body;
    let mut issue = None;
    for ordinal in 0..count(signed) {
        let raw = target(bytes, cursor, signed, ordinal)?;
        if let Err(error) = checked_target(raw, bounds, refs)
            && (issue.is_none() || matches!(error, Issue::Failed(_)))
        {
            issue = Some(error);
        }
    }
    let prefix = bytes
        .window(offset..body)
        .map_err(|(_, issue)| Issue::Failed(issue.message))?;
    Ok(Some(CatchHandler {
        file_offset: offset,
        bytes_hex: hex(&prefix),
        targets: issue.map_or_else(|| Ok((Vec::new(), Vec::new())), Err),
        spill: Some(Spill {
            count: signed,
            offset,
            body,
            end: *cursor,
        }),
    }))
}

impl ExceptionAnalysis {
    pub(crate) fn take_region(&mut self, unit: usize) -> Option<Box<DalvikExceptionRegion>> {
        let start = self.sparse_regions.remove(&unit)?;
        let mut region = Rc::unwrap_or_clone(start.template);
        region.try_item_file_offset = start.offset;
        region.try_item_bytes_hex = hex(&start.raw);
        region.start_unit = unit;
        region.end_unit_exclusive =
            unit + usize::from(u16::from_le_bytes([start.raw[4], start.raw[5]]));
        Some(Box::new(region))
    }

    pub(crate) fn emit_pages(
        &mut self,
        bytes: DexBytes<'_>,
        index: &Index<'_>,
        item: &DexCodeItem,
        refs: &DalvikReferences<'_>,
        mut emit: impl FnMut(&DalvikHandlerPage) -> anyhow::Result<bool>,
    ) -> anyhow::Result<()> {
        use anyhow::{anyhow, ensure};
        let bounds = Boundaries {
            indexed: Some(index),
            rows: &[],
            units: item.instruction_code_units,
            fully_decoded: index.complete,
        };
        let mut first_page = 0;
        for spill in &self.spills {
            let mut cursor = spill.body;
            let range = spill.range(first_page);
            let prefix = bytes
                .window(spill.offset..cursor)
                .map_err(|(_, e)| anyhow!(e.message))?;
            let count_bytes_hex = hex(&prefix);
            for first_target in (0..range.target_count).step_by(TARGETS) {
                let file_offset = cursor;
                let mut targets = Vec::with_capacity(TARGETS);
                for ordinal in first_target..(first_target + TARGETS).min(range.target_count) {
                    let (target, entry) = target(bytes, &mut cursor, spill.count, ordinal)
                        .and_then(|raw| checked_target(raw, &bounds, refs))
                        .map_err(|_| anyhow!("Dalvik catch target changed during rendering"))?;
                    targets.push(target);
                    self.handler_units.insert(entry);
                }
                let raw = bytes
                    .window(file_offset..cursor)
                    .map_err(|(_, e)| anyhow!(e.message))?;
                ensure!(
                    emit(&DalvikHandlerPage {
                        handler_file_offset: spill.offset,
                        count_bytes_hex: count_bytes_hex.clone(),
                        first_page,
                        first_target,
                        target_count: range.target_count,
                        file_offset,
                        bytes_hex: hex(&raw),
                        targets,
                    })?,
                    "could not persist a Dalvik exception target page"
                );
            }
            ensure!(cursor == spill.end, "Dalvik catch handler extent changed");
            first_page += range.page_count;
        }
        self.validate_entries(index, item);
        Ok(())
    }
}

impl DalvikHandlerPage {
    pub(crate) fn valid(
        &self,
        item: &DexCodeItem,
        size: u64,
        ordinal: usize,
        pages: usize,
    ) -> bool {
        (|| {
            let header = unhex(&self.count_bytes_hex, 5)?;
            let raw = unhex(&self.bytes_hex, TARGETS * 10)?;
            let mut cursor = 0;
            let signed = leb128((&header).into(), &mut cursor, true).ok()? as i32;
            let range = DalvikHandlerRange {
                first_page: self.first_page,
                page_count: self.target_count.div_ceil(TARGETS),
                target_count: self.target_count,
            };
            let list = item
                .instruction_bytes_offset
                .checked_add(item.instruction_code_units.checked_mul(2)?)?
                .checked_next_multiple_of(4)?
                .checked_add(usize::from(item.tries_size) * 8)?;
            let delta = self.handler_file_offset.checked_sub(list)?;
            let body = self.handler_file_offset.checked_add(header.len())?;
            let relative = self.file_offset.checked_sub(body)?;
            if cursor != header.len()
                || !range.matches(signed)
                || !range.in_bounds(pages)
                || self.first_target
                    != ordinal.checked_sub(self.first_page)?.checked_mul(TARGETS)?
                || self.first_target >= self.target_count
                || self.targets.len() != (self.target_count - self.first_target).min(TARGETS)
                || item.tries_size == 0
                || !(1..=usize::from(u16::MAX)).contains(&delta)
                || relative < self.first_target.checked_mul(2)?
                || relative > self.first_target.checked_mul(10)?
                || self.file_offset.checked_add(raw.len())? as u64 > size
            {
                return None;
            }
            cursor = 0;
            for (i, observed) in self.targets.iter().enumerate() {
                let value =
                    target((&raw).into(), &mut cursor, signed, self.first_target + i).ok()?;
                if !value.matches(observed) || value.target_unit >= item.instruction_code_units {
                    return None;
                }
            }
            (cursor == raw.len()).then_some(())
        })()
        .is_some()
    }
}
