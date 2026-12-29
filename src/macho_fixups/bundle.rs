//! Extra fields requested only by bundle analysis, collected by the
//! existing bounded Mach-O load-command reader.

use super::{
    DYLIB_COMMAND_SIZE, DYLIB_USE_COMMAND_SIZE, DYLIB_USE_MARKER, LC_LAZY_LOAD_DYLIB,
    LC_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_REQ_DYLD,
    MAX_LOAD_COMMAND_BYTES, MAX_NAME_BYTES, Source, read_commands_with, u32_at,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const LC_ID_DYLIB: u32 = 0xd;
const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_VERSION_MIN_MACOSX: u32 = 0x24;
const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
const LC_VERSION_MIN_TVOS: u32 = 0x2f;
const LC_VERSION_MIN_WATCHOS: u32 = 0x30;

#[derive(Debug, Clone)]
pub(crate) struct Load {
    pub name: Option<String>,
    pub kind: &'static str,
    pub flags: u32,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Header {
    pub cpu: u32,
    pub subtype: u32,
    pub file_type: u32,
    pub platform: Option<u32>,
    pub install_name: Option<String>,
    pub rpaths: Vec<String>,
    pub loads: Vec<Load>,
    pub encrypted: bool,
    pub malformed: bool,
    pub text_bytes: usize,
}

impl Header {
    pub(super) fn start(&mut self, header: &[u8], count: u32) -> Result<()> {
        ensure!(
            count <= 16_384,
            "too many Mach-O commands for bundle analysis"
        );
        self.cpu = u32_at(header, 4).context("missing Mach-O CPU")?;
        self.subtype = u32_at(header, 8).context("missing Mach-O subtype")?;
        self.file_type = u32_at(header, 12).context("missing Mach-O file type")?;
        Ok(())
    }

    fn path(&mut self, body: &[u8], minimum: usize) -> Result<Option<String>> {
        let name = u32_at(body, 8)
            .map(|value| value as usize)
            .filter(|&offset| offset >= minimum)
            .and_then(|offset| body.get(offset..))
            .and_then(|tail| {
                let end = tail.iter().take(MAX_NAME_BYTES + 1).position(|&b| b == 0)?;
                std::str::from_utf8(&tail[..end]).ok()
            })
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control));
        if let Some(name) = name {
            self.text_bytes += name.len();
            ensure!(
                self.text_bytes <= 1 << 20,
                "Mach-O dependency paths exceed 1 MiB"
            );
        }
        Ok(name.map(str::to_owned))
    }

    pub(super) fn observe(&mut self, cmd: u32, body: &[u8]) -> Result<()> {
        match cmd {
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB => {
                ensure!(self.loads.len() < 2048, "too many Mach-O library commands");
                let extended = u32_at(body, 8) == Some(DYLIB_USE_COMMAND_SIZE as u32)
                    && u32_at(body, 12) == Some(DYLIB_USE_MARKER);
                let flags = if extended {
                    u32_at(body, 24).context("missing dylib use flags")?
                } else {
                    0
                };
                let name = self.path(
                    body,
                    if extended {
                        DYLIB_USE_COMMAND_SIZE
                    } else {
                        DYLIB_COMMAND_SIZE
                    },
                )?;
                let kind = match cmd {
                    LC_LOAD_WEAK_DYLIB => "weak",
                    LC_REEXPORT_DYLIB => "reexport",
                    LC_LAZY_LOAD_DYLIB => "lazy",
                    LC_LOAD_UPWARD_DYLIB => "upward",
                    _ => "load",
                };
                // Even an unreadable name occupies one two-level ordinal.
                self.loads.push(Load { name, kind, flags });
            }
            LC_ID_DYLIB => {
                ensure!(self.install_name.is_none(), "multiple Mach-O install names");
                self.install_name = self.path(body, DYLIB_COMMAND_SIZE)?;
                self.malformed |= self.install_name.is_none();
            }
            LC_RPATH => {
                ensure!(self.rpaths.len() < 64, "too many Mach-O run paths");
                if let Some(name) = self.path(body, 12)? {
                    self.rpaths.push(name);
                } else {
                    self.malformed = true;
                }
            }
            LC_BUILD_VERSION
            | LC_VERSION_MIN_MACOSX
            | LC_VERSION_MIN_IPHONEOS
            | LC_VERSION_MIN_TVOS
            | LC_VERSION_MIN_WATCHOS => {
                ensure!(body.len() >= 16, "truncated Mach-O version command");
                let platform = match cmd {
                    LC_VERSION_MIN_MACOSX => 1,
                    LC_VERSION_MIN_IPHONEOS => 2,
                    LC_VERSION_MIN_TVOS => 3,
                    LC_VERSION_MIN_WATCHOS => 4,
                    _ => {
                        let tools =
                            u32_at(body, 20).context("truncated LC_BUILD_VERSION")? as usize;
                        ensure!(
                            tools <= (body.len() - 24) / 8,
                            "truncated Mach-O build tools"
                        );
                        u32_at(body, 8).context("missing Mach-O platform")?
                    }
                };
                if self.platform.is_some_and(|p| p != platform) || platform == 0 {
                    self.malformed = true;
                }
                self.platform = Some(platform);
            }
            _ => {}
        }
        Ok(())
    }
}

pub(crate) fn read(file: &File, base: u64, size: u64) -> Result<Header> {
    let read = |offset: u64, bytes: &mut [u8]| -> Result<()> {
        let mut cursor = file;
        cursor.seek(SeekFrom::Start(
            base.checked_add(offset).context("slice offset overflows")?,
        ))?;
        cursor.read_exact(bytes)?;
        Ok(())
    };
    let source = Source::new(&read, size, MAX_LOAD_COMMAND_BYTES + 64);
    let mut header = Header::default();
    let commands = read_commands_with(&source, 0, MAX_LOAD_COMMAND_BYTES, Some(&mut header))?;
    ensure!(
        !commands.protection.overlaps(
            0,
            commands.command_bytes + if commands.is_64 { 32 } else { 28 }
        ),
        "load commands overlap encrypted bytes"
    );
    header.encrypted = commands.protection.range().is_some();
    Ok(header)
}
