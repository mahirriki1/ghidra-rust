//! Static RVC ILP32D and LP64D ELF RELA fixups. No relaxation, synthetic
//! PLT, or rewriting of instruction boundaries. An AUIPC/JALR transfer
//! remains two instructions, including when the linker could shorten it.
use super::*;
use object::elf::*;

#[derive(Clone, Copy)]
pub(super) enum Field {
    Call,
    Jump,
    Branch,
    CompressedJump,
    CompressedBranch,
    High { relative: bool },
    Low { relative: bool, store: bool },
}

impl Field {
    pub(super) fn from_type(kind: u32) -> Option<Self> {
        Some(match kind {
            R_RISCV_CALL | R_RISCV_CALL_PLT => Self::Call,
            R_RISCV_JAL => Self::Jump,
            R_RISCV_BRANCH => Self::Branch,
            R_RISCV_RVC_JUMP => Self::CompressedJump,
            R_RISCV_RVC_BRANCH => Self::CompressedBranch,
            R_RISCV_HI20 | R_RISCV_PCREL_HI20 => Self::High {
                relative: kind == R_RISCV_PCREL_HI20,
            },
            R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S | R_RISCV_LO12_I | R_RISCV_LO12_S => {
                Self::Low {
                    relative: matches!(kind, R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S),
                    store: matches!(kind, R_RISCV_PCREL_LO12_S | R_RISCV_LO12_S),
                }
            }
            _ => return None,
        })
    }

    pub(super) fn width(self) -> usize {
        match self {
            Self::CompressedJump | Self::CompressedBranch => 2,
            Self::Call => 8,
            _ => 4,
        }
    }

    pub(super) fn encode(
        self,
        original: &[u8],
        place: u64,
        target: i128,
        rv32: bool,
    ) -> Result<u64, String> {
        let invalid = "Invalid RISC-V instruction relocation";
        // The object layout is limited to the low 4 GiB on both targets.
        if place & 1 != 0 || u32::try_from(target).is_err() {
            return Err(invalid.into());
        }
        let delta = target - i128::from(place);
        let high = |v: i128| {
            // The low 12-bit immediate is signed. On RV64 the shifted
            // upper immediate is sign-extended to the whole register.
            let h = (v + 0x800) >> 12;
            if !rv32 && !(-(1 << 19)..(1 << 19)).contains(&h) {
                return Err(invalid);
            }
            Ok((h as u32) << 12)
        };
        let branch = |bits: u32| {
            let bound = 1i128 << (bits - 1);
            if delta & 1 != 0 || !(-bound..bound).contains(&delta) {
                return Err(invalid);
            }
            Ok(delta as u32)
        };
        let mut bytes = [0; 8];
        bytes[..original.len()].copy_from_slice(original);
        let pair = u64::from_le_bytes(bytes);
        let word = pair as u32;
        let opcode = word & 0x7f;
        let funct3 = (word >> 12) & 7;
        let result = match self {
            Self::Call => {
                let jalr = (pair >> 32) as u32;
                let rd = (word >> 7) & 31;
                if opcode != 0x17
                    || rd == 0
                    || jalr & 0x707f != 0x67
                    || (jalr >> 15) & 31 != rd
                    || delta & 1 != 0
                {
                    return Err(invalid.into());
                }
                let first = (word & 0xfff) | high(delta)?;
                let second = (jalr & 0xfffff) | ((delta as u32) << 20);
                return Ok(u64::from(first) | (u64::from(second) << 32));
            }
            Self::High { relative } if opcode == if relative { 0x17 } else { 0x37 } => {
                (word & 0xfff) | high(if relative { delta } else { target })?
            }
            Self::Low { store, .. } => {
                let low = target as u32 & 0xfff;
                let valid = match (store, opcode) {
                    (true, 0x23) => funct3 <= 2 || (!rv32 && funct3 == 3),
                    (false, 0x03) => funct3 <= 6 && (!rv32 || !matches!(funct3, 3 | 6)),
                    (false, 0x13 | 0x67) => funct3 == 0,
                    (false, 0x1b) => !rv32 && funct3 == 0,
                    (true, 0x27) | (false, 0x07) => matches!(funct3, 2 | 3),
                    _ => false,
                };
                if !valid {
                    return Err(invalid.into());
                }
                if store {
                    (word & 0x01ff_f07f) | ((low & 31) << 7) | ((low & 0xfe0) << 20)
                } else {
                    (word & 0x000f_ffff) | (low << 20)
                }
            }
            Self::Jump if opcode == 0x6f => {
                let d = branch(21)?;
                (word & 0xfff)
                    | ((d & 0x100000) << 11)
                    | ((d & 0x7fe) << 20)
                    | ((d & 0x800) << 9)
                    | (d & 0xff000)
            }
            Self::Branch if opcode == 0x63 && !matches!(funct3, 2 | 3) => {
                let d = branch(13)?;
                (word & 0x01ff_f07f)
                    | ((d & 0x1000) << 19)
                    | ((d & 0x7e0) << 20)
                    | ((d & 0x1e) << 7)
                    | ((d & 0x800) >> 4)
            }
            Self::CompressedJump
                if word & 0xe003 == 0xa001 || (rv32 && word & 0xe003 == 0x2001) =>
            {
                let d = branch(12)?;
                (word & 0xe003)
                    | ((d & 0x800) << 1)
                    | ((d & 0x10) << 7)
                    | ((d & 0x300) << 1)
                    | ((d & 0x400) >> 2)
                    | ((d & 0x40) << 1)
                    | ((d & 0x80) >> 1)
                    | ((d & 0xe) << 2)
                    | ((d & 0x20) >> 3)
            }
            Self::CompressedBranch if word & 0xc003 == 0xc001 => {
                let d = branch(9)?;
                (word & 0xe383)
                    | ((d & 0x100) << 4)
                    | ((d & 0x18) << 7)
                    | ((d & 0xc0) >> 1)
                    | ((d & 6) << 2)
                    | ((d & 0x20) >> 3)
            }
            _ => return Err(invalid.into()),
        };
        Ok(u64::from(result))
    }
}

/// The low relocation points at a local label on the corresponding AUIPC,
/// not directly at the data symbol. Index by the label address in this
/// section. The high relocation can come later, and can have multiple users.
#[derive(Default)]
pub(super) struct Pairs(BTreeMap<u64, Option<u64>>);

impl Pairs {
    pub(super) fn collect(
        records: impl Iterator<Item = (u64, Relocation)>,
        base: u64,
        addresses: &BTreeMap<usize, Option<u64>>,
    ) -> Result<Self, String> {
        let mut pairs = Self::default();
        let mut relaxable = None;
        for (offset, relocation) in records {
            let RelocationFlags::Elf { r_type } = relocation.flags() else {
                return Err("Expected RISC-V ELF relocation".into());
            };
            if relocation.has_implicit_addend() {
                return Err("RISC-V objects require explicit ELF RELA addends".into());
            }
            if r_type == R_RISCV_RELAX {
                if relaxable.take() != Some(offset)
                    || relocation.addend() != 0
                    || relocation.target() != RelocationTarget::Absolute
                {
                    return Err("Orphan or invalid RISC-V relaxation marker".into());
                }
                continue;
            }
            relaxable = Field::from_type(r_type).map(|_| offset);
            if r_type != R_RISCV_PCREL_HI20 {
                continue;
            }
            let place = base
                .checked_add(offset)
                .ok_or("RISC-V high relocation exceeds the section")?;
            let RelocationTarget::Symbol(index) = relocation.target() else {
                return Err("Expected RISC-V high relocation symbol".into());
            };
            let low = addresses
                .get(&index.0)
                .ok_or("Unknown RISC-V high symbol")?
                .map(|target| {
                    ((i128::from(target) + i128::from(relocation.addend()) - i128::from(place))
                        & 0xfff) as u64
                });
            if pairs.0.insert(place, low).is_some() {
                return Err("Duplicate RISC-V high relocation".into());
            }
        }
        Ok(pairs)
    }

    pub(super) fn low(&self, label: Option<u64>, addend: i64) -> Result<Option<u64>, String> {
        if addend != 0 {
            return Err("A RISC-V PC-relative low relocation cannot add to its label".into());
        }
        label
            .and_then(|pc| self.0.get(&pc))
            .copied()
            .ok_or_else(|| "RISC-V low relocation lacks its local high relocation".into())
    }
}

#[cfg(test)]
mod tests {
    use super::Field::*;

    #[test]
    fn branch_fields_match_llvm_mc_for_forward_and_backward_transfers() {
        // llvm-mc -triple=riscv32 -mattr=+c --show-encoding, using
        // .option norvc for the first four instructions.
        for (kind, initial, distance, encoded) in [
            (Branch, 0x00d6_0063u32, -1310, 0xaed6_01e3u64), // beq a2, a3
            (Branch, 0x00d5_f063, 2710, 0x28d5_fbe3),        // bgeu a1, a3
            (Jump, 0xef, -86226, 0xf2fe_a0ef),               // jal ra
            (Jump, 0x6f, 83894, 0x7b61_406f),                // jal zero
            (CompressedJump, 0xa001, -1482, 0xbc1d),         // c.j
            (CompressedJump, 0x2001, 1370, 0x2ba9),          // c.jal
            (CompressedBranch, 0xe301, -170, 0xfb39),        // c.bnez a4
            (CompressedBranch, 0xc281, 86, 0xcab9),          // c.beqz a3
        ] {
            let bytes = initial.to_le_bytes();
            let transfer = |rv32, offset: i128| {
                kind.encode(&bytes[..kind.width()], 0x20000, 0x20000 + offset, rv32)
            };
            assert_eq!(transfer(true, distance).unwrap(), encoded);
            if initial == 0x2001 {
                // This opcode is C.ADDIW on RV64.
                assert!(transfer(false, distance).is_err());
            } else {
                assert_eq!(transfer(false, distance).unwrap(), encoded);
            }
            assert!(transfer(true, distance + 1).is_err());
            assert!(transfer(true, 1 << 20).is_err());
        }
    }
}
