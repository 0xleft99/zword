//! Host-selected layouts for inputs without a loader-supplied address map.

use anyhow::{Context, Result};
use serde_json::Value;

use super::Binary;
use crate::{dos, gba_view, raw_firmware, retro};
pub use crate::{
    m68k::{Abi as M68kAbi, decode::Cpu as M68kCpu},
    raw_firmware::{ArmLayout, ArmMode, M68kOptions},
    retro::{Cpu as RetroCpu, banks::Region as BankRegion, view::Layout as RetroLayout},
};

/// Assumptions supplied by the host. The mapping and its provenance are
/// saved separately from the original bytes. For inferred ARM layouts and
/// wrapped firmware see [Binary::firmware].
#[non_exhaustive]
pub enum RawLayout<'a> {
    Arm32(ArmLayout),
    CortexM {
        base: u64,
    },
    /// Use `None` only for a recognized Mega Drive ROM.
    M68k {
        options: Option<M68kOptions<'a>>,
        abi: M68kAbi,
    },
    /// Mapping and entry strings follow the GBA firmware reader's syntax.
    Gba {
        base: Option<u64>,
        maps: &'a [String],
        entries: &'a [String],
    },
    Retro(RetroLayout),
    DosCom {
        emulate_x87: bool,
    },
    DosMz,
}

impl Binary {
    /// Map the verified input and return a normal analysis handle plus the
    /// complete selection report. The original binary remains unchanged.
    pub fn map_raw(&self, layout: RawLayout<'_>) -> Result<(Binary, Value)> {
        let path = self.snapshot()?;
        let selection = Some((self.engine.store(), self.id()));
        let bytes = || raw_firmware::read_input(&path);
        let report = match layout {
            RawLayout::Arm32(layout) => raw_firmware::declared_arm32(&bytes()?, layout, selection)?,
            RawLayout::CortexM { base } => raw_firmware::cortex_m(&bytes()?, base, selection)?,
            RawLayout::M68k { options, abi } => {
                raw_firmware::m68k(&bytes()?, options.as_ref(), abi, selection)?
            }
            RawLayout::Gba {
                base,
                maps,
                entries,
            } => gba_view::firmware(&path, base, maps, entries, selection)?,
            RawLayout::Retro(layout) => retro::view::open(&path, layout, selection)?,
            RawLayout::DosCom { emulate_x87 } => dos::com(&path, selection, emulate_x87)?,
            RawLayout::DosMz => dos::view::mz(&path, selection)?,
        };
        let view = self.mapped_view(&report)?;
        Ok((view, report))
    }

    /// Open one verified 8051 image per bank in the order reported by the
    /// loader. The report also carries transitions and unresolved transfers.
    pub fn map_8051_banks(
        &self,
        layout: RetroLayout,
        banks: Vec<BankRegion>,
    ) -> Result<(Vec<Binary>, Value)> {
        let report = retro::banks::open(
            &self.snapshot()?,
            layout,
            banks,
            Some((self.engine.store(), self.id())),
        )?;
        let views = report["banks"]
            .as_array()
            .context("bank mapping did not return its views")?
            .iter()
            .map(|row| self.mapped_view(row))
            .collect::<Result<_>>()?;
        Ok((views, report))
    }

    fn mapped_view(&self, report: &Value) -> Result<Binary> {
        let id = report["binary_id"]
            .as_str()
            .with_context(|| format!("image mapping produced no view: {report}"))?;
        self.engine.open_id(id)
    }
}
