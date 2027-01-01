//! Original, reviewable layout models distributed with the application.
//! Parse them in isolation so a project's aliases cannot change their ABI.
use super::{Catalog, Header, c};
use crate::type_store::{Abi, CategoryId, history::ProjectTypes};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standard {
    CommonC,
    Linux,
    Elf,
    MachO,
    Windows,
}

impl Standard {
    pub const ALL: [Self; 5] = [
        Self::CommonC,
        Self::Linux,
        Self::Elf,
        Self::MachO,
        Self::Windows,
    ];
    pub const RELEASE: &str = "1.0.0";

    pub fn release(self) -> &'static str {
        match self {
            Self::Windows => "1.1.0",
            _ => Self::RELEASE,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::CommonC => "Common C",
            Self::Linux => "Linux (glibc)",
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Windows => "Windows SDK subset",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::CommonC => "Integer aliases, size_t, div_t, FILE and common callback types.",
            Self::Linux => {
                "Time, file offsets, buffers and sockets. Default 32-bit time and offsets on i386."
            }
            Self::Elf => "ELF32 and ELF64 headers, sections, symbols and relocations.",
            Self::MachO => "Mach headers, segments, load commands and symbols.",
            Self::Windows => {
                "Handles, files, processes, memory, exceptions, register contexts, debug events, PE headers and directories, windows and callbacks."
            }
        }
    }

    pub fn supports(self, abi: Abi) -> bool {
        match self {
            Self::CommonC => true,
            Self::Linux | Self::Elf => {
                matches!(
                    abi,
                    Abi::X86Gcc | Abi::X64Gcc | Abi::Aarch64Default | Abi::Riscv32D | Abi::Riscv64D
                )
            }
            Self::MachO => matches!(abi, Abi::X86Darwin | Abi::X64Darwin | Abi::Aarch64Apple),
            Self::Windows => abi.organization().is_ms(),
        }
    }

    pub fn catalog(self, abi: Abi) -> Result<Catalog, String> {
        if !self.supports(abi) {
            return Err(format!(
                "ABI mismatch. {} does not support {abi:?}",
                self.name()
            ));
        }
        let text = match self {
            Self::CommonC => include_str!("../../data/types/common.h"),
            Self::Linux => include_str!("../../data/types/linux.h"),
            Self::Elf => include_str!("../../data/types/elf.h"),
            Self::MachO => include_str!("../../data/types/macho.h"),
            Self::Windows => include_str!("../../data/types/windows.h"),
        };
        c::parse(
            &[Header {
                name: self.name().into(),
                text: text.into(),
            }],
            abi,
            &ProjectTypes::default(),
            CategoryId::ROOT,
            Some((self.name(), self.release())),
            self == Self::Windows,
        )
    }
}
