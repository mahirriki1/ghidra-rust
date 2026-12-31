//! Instruction relocations for single AArch64 objects. Recover the addend
//! from COFF instruction fields, or take it from an explicit ELF RELA entry.
//! Never treat the opcode bits themselves as a displacement.
use object::RelocationFlags;

#[derive(Clone, Copy)]
pub(super) enum Field {
    Branch { link: Option<bool> },
    Address { page: bool },
    Add,
    Memory { scale: Option<u32> },
}

impl Field {
    pub(super) fn from_flags(flags: RelocationFlags) -> Option<Self> {
        use Field::*;
        use object::{elf::*, pe::*};
        Some(match flags {
            RelocationFlags::Elf { r_type } => match r_type {
                R_AARCH64_CALL26 => Branch { link: Some(true) },
                R_AARCH64_JUMP26 => Branch { link: Some(false) },
                R_AARCH64_ADR_PREL_LO21 => Address { page: false },
                R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC => {
                    Address { page: true }
                }
                R_AARCH64_ADD_ABS_LO12_NC => Add,
                R_AARCH64_LDST8_ABS_LO12_NC => Memory { scale: Some(0) },
                R_AARCH64_LDST16_ABS_LO12_NC => Memory { scale: Some(1) },
                R_AARCH64_LDST32_ABS_LO12_NC => Memory { scale: Some(2) },
                R_AARCH64_LDST64_ABS_LO12_NC => Memory { scale: Some(3) },
                R_AARCH64_LDST128_ABS_LO12_NC => Memory { scale: Some(4) },
                _ => return None,
            },
            RelocationFlags::Coff { typ } => match typ {
                IMAGE_REL_ARM64_BRANCH26 => Branch { link: None },
                IMAGE_REL_ARM64_REL21 => Address { page: false },
                IMAGE_REL_ARM64_PAGEBASE_REL21 => Address { page: true },
                IMAGE_REL_ARM64_PAGEOFFSET_12A => Add,
                IMAGE_REL_ARM64_PAGEOFFSET_12L => Memory { scale: None },
                _ => return None,
            },
            _ => return None,
        })
    }

    pub(super) fn encode(
        self,
        word: u32,
        place: u64,
        value: i128,
        implicit: bool,
    ) -> Result<u32, String> {
        let invalid = "Invalid AArch64 instruction relocation";
        if !place.is_multiple_of(4) {
            return Err(invalid.into());
        }
        let target = |addend: i32| {
            let sum = value + if implicit { i128::from(addend) } else { 0 };
            u64::try_from(sum).map_err(|_| invalid)
        };
        match self {
            Self::Branch { link } => {
                let dest = target(((word << 6) as i32) >> 4)?;
                let delta = i128::from(dest) - i128::from(place);
                if word & 0x7c00_0000 != 0x1400_0000
                    || link.is_some_and(|bl| bl != (word >> 31 != 0))
                    || delta % 4 != 0
                    || !(-(1 << 27)..(1 << 27)).contains(&delta)
                {
                    return Err(invalid.into());
                }
                Ok((word & 0xfc00_0000) | ((delta >> 2) as u32 & 0x03ff_ffff))
            }
            Self::Address { page } => {
                if word & 0x9f00_0000 != if page { 0x9000_0000 } else { 0x1000_0000 } {
                    return Err(invalid.into());
                }
                // Even ADRP's encoded COFF addend is a byte offset.
                // Apply it before rounding each address down to a page.
                let imm = ((word >> 29) & 3) | ((word >> 3) & 0x1f_fffc);
                let dest = target(((imm << 11) as i32) >> 11)?;
                let shift = if page { 12 } else { 0 };
                let delta = i128::from(dest >> shift) - i128::from(place >> shift);
                if !(-(1 << 20)..(1 << 20)).contains(&delta) {
                    return Err(invalid.into());
                }
                let delta = delta as u32;
                Ok((word & 0x9f00_001f) | ((delta & 3) << 29) | ((delta & 0x1f_fffc) << 3))
            }
            Self::Add | Self::Memory { .. } => {
                let scale = match self {
                    Self::Add if word & 0x7fc0_0000 == 0x1100_0000 => 0,
                    Self::Memory { scale } if word & 0x3b00_0000 == 0x3900_0000 => {
                        // SIMD/FP Q loads and stores use a 16-byte scale.
                        let mut actual = word >> 30;
                        if word & 0x0480_0000 == 0x0480_0000 {
                            actual += 4;
                        }
                        if actual > 4 || scale.is_some_and(|s| s != actual) {
                            return Err(invalid.into());
                        }
                        actual
                    }
                    _ => return Err(invalid.into()),
                };
                let offset = target((((word >> 10) & 0xfff) << scale) as i32)? as u32 & 0xfff;
                if !offset.is_multiple_of(1 << scale) {
                    return Err(invalid.into());
                }
                Ok((word & !(0xfff << 10)) | ((offset >> scale) << 10))
            }
        }
    }
}
