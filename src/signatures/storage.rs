//! Target-specific formal-to-physical lowering. This is also the editor
//! preview. It only consumes validated layouts, never a binary or engine IDs.
//! The worker turns these exact locations into checked ParameterPieces.
mod classify;
mod riscv;

use super::{FunctionSignature, ProjectTypes};
use crate::type_store::{Abi, Layouts, MAX_FIELDS};
use classify::{Class, Value};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Explicit GPR storage names. Width is determined by the formal type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgumentRegister {
    Rdi,
    Rsi,
    Rdx,
    Rcx,
    R8,
    R9,
    R10,
    R11,
}

impl ArgumentRegister {
    pub fn name(self) -> &'static str {
        use ArgumentRegister::*;
        match self {
            Rdi => "RDI",
            Rsi => "RSI",
            Rdx => "RDX",
            Rcx => "RCX",
            R8 => "R8",
            R9 => "R9",
            R10 => "R10",
            R11 => "R11",
        }
    }
    pub fn choices(abi: Abi, convention: CallingConvention) -> &'static [Self] {
        use ArgumentRegister::*;
        use CallingConvention::{Default, MicrosoftX64, SystemV};
        match (abi, convention) {
            (Abi::X64Gcc, Default | SystemV) => &[Rdi, Rsi, Rdx, Rcx, R8, R9, R10, R11],
            (Abi::X64Gcc, MicrosoftX64) | (Abi::X64Windows, Default | MicrosoftX64) => {
                &[Rcx, Rdx, R8, R9, R10, R11]
            }
            _ => &[],
        }
    }
}

/// Only nonstandard argument modes extend session v4 signatures.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ArgumentMode {
    #[default]
    Standard,
    Variadic,
    Registers(#[serde(deserialize_with = "crate::bounded::vec::<_, _, 8>")] Vec<ArgumentRegister>),
}
impl ArgumentMode {
    pub(super) fn is_standard(&self) -> bool {
        matches!(self, Self::Standard)
    }
    pub(super) fn validate(&self, count: usize) -> Result<(), String> {
        if self.is_standard() {
            return Ok(());
        }
        if count == 0 {
            return Err("Choose at least one fixed argument".into());
        }
        if let Self::Registers(regs) = self
            && (regs.len() != count
                || regs.len() > 8
                || regs.iter().enumerate().any(|(i, r)| regs[..i].contains(r)))
        {
            return Err("Choose a distinct register for every argument".into());
        }
        Ok(())
    }
}

/// A choice within the loaded compiler spec. In particular, its "__stdcall"
/// on x64 ELF means System V, not the Windows convention of the same name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallingConvention {
    #[default]
    Default,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
    Regparm1,
    Regparm2,
    Regparm3,
    SystemV,
    MicrosoftX64,
    Aapcs64,
    Riscv,
}

impl CallingConvention {
    pub(super) fn is_default(&self) -> bool {
        *self == Self::Default
    }

    pub fn choices(abi: Abi) -> &'static [Self] {
        use CallingConvention::*;
        match abi {
            Abi::X86Gcc => &[Default, Cdecl, Regparm1, Regparm2, Regparm3],
            Abi::X86Darwin => &[Default, Cdecl],
            Abi::X86Windows => &[Default, Cdecl, Stdcall, Fastcall, Thiscall],
            Abi::X64Gcc => &[Default, SystemV, MicrosoftX64],
            Abi::X64Darwin => &[Default, SystemV],
            Abi::X64Windows => &[Default, MicrosoftX64, Thiscall],
            Abi::Aarch64Default => &[Default, Aapcs64],
            Abi::Aarch64Windows | Abi::Aarch64Apple => &[Default],
            Abi::Riscv32D | Abi::Riscv64D => &[Default, Riscv],
        }
    }

    pub fn label(self) -> &'static str {
        use CallingConvention::*;
        match self {
            Default => "Image default",
            Cdecl => "__cdecl",
            Stdcall => "__stdcall",
            Fastcall => "__fastcall",
            Thiscall => "__thiscall",
            Regparm1 => "regparm(1)",
            Regparm2 => "regparm(2)",
            Regparm3 => "regparm(3)",
            SystemV => "System V AMD64",
            MicrosoftX64 => "Microsoft x64",
            Aapcs64 => "AAPCS64",
            Riscv => "RISC-V psABI",
        }
    }

    pub(crate) fn model(self, abi: Abi) -> Result<&'static str, String> {
        use CallingConvention::*;
        if !Self::choices(abi).contains(&self) {
            return Err(format!(
                "{} is unavailable for {}",
                self.label(),
                abi.language()
            ));
        }
        Ok(match self {
            Default => match abi {
                Abi::X86Windows | Abi::X64Gcc | Abi::X64Darwin | Abi::Riscv32D | Abi::Riscv64D => {
                    "__stdcall"
                }
                Abi::X64Windows => "__fastcall",
                _ => "__cdecl",
            },
            Cdecl | Aapcs64 => "__cdecl",
            Stdcall | SystemV | Riscv => "__stdcall",
            Fastcall => "__fastcall",
            Thiscall => "__thiscall",
            Regparm1 => "__regparm1",
            Regparm2 => "__regparm2",
            Regparm3 => "__regparm3",
            MicrosoftX64 if abi == Abi::X64Gcc => "MSABI",
            MicrosoftX64 => "__fastcall",
        })
    }

    pub(super) fn for_model(language: &str, model: Option<&str>) -> Option<Self> {
        let abi = Abi::ALL
            .into_iter()
            .find(|abi| abi.language() == language)?;
        let name = model?;
        Self::choices(abi)
            .iter()
            .copied()
            .find(|c| c.model(abi) == Ok(name))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Register {
    pub name: &'static str,
    /// Only the low bytes of a register belong to this value.
    pub bytes: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Location {
    Void,
    Registers(Vec<Register>),
    Stack(u32),
    // Low XLEN bits in a7, remaining bytes at the entry stack pointer.
    Split(Register, u32, u32),
    X87,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Storage {
    pub location: Location,
    pub indirect: bool,
}

impl Storage {
    fn direct(location: Location) -> Self {
        Self {
            location,
            indirect: false,
        }
    }
    fn register(name: &'static str, bytes: u32) -> Self {
        Self::direct(Location::Registers(vec![Register { name, bytes }]))
    }
    fn indirect(mut self) -> Self {
        self.indirect = true;
        self
    }
}

impl fmt::Display for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.indirect {
            f.write_str("indirect · ")?;
        }
        match &self.location {
            Location::Void => f.write_str("void"),
            Location::X87 => f.write_str("ST0"),
            Location::Stack(offset) => write!(f, "Stack +{offset:#x}"),
            Location::Split(reg, offset, rest) => {
                write!(f, "{}:{} + Stack +{offset:#x}:{rest}", reg.name, reg.bytes)
            }
            Location::Registers(pieces) => {
                for (index, piece) in pieces.iter().enumerate() {
                    if index != 0 {
                        f.write_str(" + ")?;
                    }
                    write!(f, "{}:{}", piece.name, piece.bytes)?;
                }
                Ok(())
            }
        }
    }
}

/// Locations are relative to function entry. Hidden result storage never
/// consumes an editable formal ordinal. Register pieces are low byte first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePlan {
    pub(super) output: Storage,
    pub(super) hidden: Option<Storage>,
    pub(super) inputs: Vec<Storage>,
    pub(super) extra_pop: i32,
}

impl StoragePlan {
    pub fn for_signature(
        signature: &FunctionSignature,
        types: &ProjectTypes,
        abi: Abi,
    ) -> Result<Self, String> {
        Planner::new(types, abi).plan(signature)
    }

    pub fn return_storage(&self) -> String {
        match &self.hidden {
            Some(destination) if self.output.location == Location::Void => {
                format!("via {destination}")
            }
            Some(destination) => format!("via {destination} → {}", self.output),
            None => self.output.to_string(),
        }
    }

    pub fn parameter_storage(&self, index: usize) -> Option<String> {
        self.inputs.get(index).map(ToString::to_string)
    }

    /// Bytes removed by the return instruction, including the return address.
    pub fn extra_pop(&self) -> i32 {
        self.extra_pop
    }
}

pub(crate) struct Planner<'a> {
    types: &'a ProjectTypes,
    layouts: Layouts<'a>,
    work: usize,
}

impl<'a> Planner<'a> {
    pub(crate) fn new(types: &'a ProjectTypes, abi: Abi) -> Self {
        Self {
            types,
            layouts: types.store().layouts(abi),
            work: MAX_FIELDS * 16,
        }
    }

    pub(crate) fn plan(&mut self, signature: &FunctionSignature) -> Result<StoragePlan, String> {
        signature.validate()?;
        signature.check_types(self.types)?;
        let abi = self.layouts.abi();
        if signature.abi != abi.language() {
            return Err("Signature ABI does not match the type layout".into());
        }
        let convention = signature.convention;
        convention.model(abi)?;
        let output = self
            .value(signature.return_type)
            .map_err(|e| format!("Return type: {e}"))?;
        let inputs = signature
            .parameters
            .iter()
            .map(|p| {
                let value = self
                    .value(p.ty)
                    .map_err(|e| format!("Parameter {}: {e}", p.name))?;
                if value.size == 0 {
                    return Err(format!("Parameter {} cannot be void", p.name));
                }
                Ok(value)
            })
            .collect::<Result<Vec<_>, String>>()?;
        if convention == CallingConvention::Thiscall {
            if !inputs.first().is_some_and(Value::is_pointer) {
                return Err(
                    "__thiscall needs an explicit object pointer as the first parameter".into(),
                );
            }
            if output.aggregate() {
                return Err("Member-function aggregate returns are unsupported".into());
            }
        }
        let mut plan = match abi {
            Abi::X86Windows | Abi::X86Gcc | Abi::X86Darwin => x86(abi, convention, output, &inputs),
            Abi::X64Gcc if convention != CallingConvention::MicrosoftX64 => sysv(output, &inputs),
            Abi::X64Darwin => sysv(output, &inputs),
            Abi::X64Gcc | Abi::X64Windows => microsoft(output, &inputs),
            Abi::Riscv32D | Abi::Riscv64D => {
                riscv::plan(abi.organization().pointer_size(), output, &inputs)
            }
            Abi::Aarch64Default | Abi::Aarch64Windows | Abi::Aarch64Apple => {
                arm64(abi, output, &inputs)
            }
        }?;
        // RISC-V named parameters of a variadic function retain the
        // regular floating-point convention. Only the unnamed tail changes.
        let riscv_prefix = matches!(abi, Abi::Riscv32D | Abi::Riscv64D)
            && signature.arguments == ArgumentMode::Variadic;
        if !signature.arguments.is_standard() && !riscv_prefix {
            let allowed = ArgumentRegister::choices(abi, convention);
            if allowed.is_empty()
                || output.aggregate()
                || inputs
                    .iter()
                    .any(|v| v.aggregate() || v.float() || v.size > 8)
            {
                return Err("Variadic prefixes and custom registers require x86-64 ELF or PE, scalar returns and integer or pointer arguments without thiscall".into());
            }
            if let ArgumentMode::Registers(regs) = &signature.arguments {
                for ((slot, reg), value) in plan.inputs.iter_mut().zip(regs).zip(&inputs) {
                    if !allowed.contains(reg) {
                        return Err(format!(
                            "{} is not a volatile argument register in this ABI",
                            reg.name()
                        ));
                    }
                    *slot = Storage::register(reg.name(), value.size);
                }
            }
        }
        if plan.hidden.is_some() && signature.parameters.iter().any(|p| p.name == "rethidden") {
            return Err("The ABI reserves rethidden for the return pointer".into());
        }
        Ok(plan)
    }
}

// Byte offsets in every supported model are measured from the entry SP.
// The compiler specs describe a 500-byte stack parameter resource.
struct Stack {
    start: u32,
    used: u32,
}

impl Stack {
    fn new(start: u32) -> Self {
        Self { start, used: 0 }
    }

    fn take(&mut self, size: u32, align: u32, slot: u32) -> Result<Storage, String> {
        let offset = self
            .used
            .checked_next_multiple_of(align.max(slot))
            .ok_or("Argument alignment overflow")?;
        self.used = offset
            .checked_add(size)
            .and_then(|n| n.checked_next_multiple_of(slot))
            .filter(|&n| n <= 500)
            .ok_or("Stack arguments exceed the engine's 500-byte parameter area")?;
        Ok(Storage::direct(Location::Stack(self.start + offset)))
    }
}

const XMM: [&str; 8] = [
    "XMM0", "XMM1", "XMM2", "XMM3", "XMM4", "XMM5", "XMM6", "XMM7",
];
const INTEGER: [&str; 6] = ["RDI", "RSI", "RDX", "RCX", "R8", "R9"];
const WIN: [&str; 4] = ["RCX", "RDX", "R8", "R9"];
const X: [&str; 8] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
const Q: [&str; 8] = ["q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"];

fn chunks(bank: &[&'static str], bytes: u32, width: u32) -> Storage {
    let pieces = bank
        .iter()
        .take(bytes.div_ceil(width) as usize)
        .enumerate()
        .map(|(i, &name)| Register {
            name,
            bytes: (bytes - i as u32 * width).min(width),
        })
        .collect();
    Storage::direct(Location::Registers(pieces))
}

fn sysv(output: Value, inputs: &[Value]) -> Result<StoragePlan, String> {
    // A padding-only eightbyte consumes no register. It cannot be part of
    // a contiguous engine join and must not silently turn into a stack arg.
    for value in std::iter::once(&output).chain(inputs) {
        if value.sysv().is_some_and(|classes| {
            classes[..value.size.div_ceil(8) as usize].contains(&Class::Empty)
        }) {
            return Err(
                "An aggregate with a padding-only eightbyte cannot use System V register storage"
                    .into(),
            );
        }
    }
    fn registers(
        value: Value,
        gprs: &[&'static str],
        gp: &mut usize,
        fp: &mut usize,
    ) -> Option<Storage> {
        let classes = value.sysv()?;
        // A two-eightbyte value spills as a unit if either class is exhausted.
        let (mut g, mut f) = (*gp, *fp);
        let mut pieces = Vec::new();
        for (i, class) in classes
            .into_iter()
            .take(value.size.div_ceil(8) as usize)
            .enumerate()
        {
            let name = match class {
                Class::Integer => {
                    g += 1;
                    *gprs.get(g - 1)?
                }
                Class::Float => {
                    f += 1;
                    *XMM.get(f - 1)?
                }
                Class::Empty => return None,
            };
            pieces.push(Register {
                name,
                bytes: (value.size - i as u32 * 8).min(8),
            });
        }
        (*gp, *fp) = (g, f);
        Some(Storage::direct(Location::Registers(pieces)))
    }

    let mut gp = 0;
    let mut fp = 0;
    let (output, hidden) = if output.size == 0 {
        (Storage::direct(Location::Void), None)
    } else if let Some(result) = registers(output, &["RAX", "RDX"], &mut 0, &mut 0) {
        (result, None)
    } else {
        gp = 1;
        (
            Storage::register("RAX", 8).indirect(),
            Some(Storage::register("RDI", 8)),
        )
    };
    let mut stack = Stack::new(8);
    let inputs = inputs
        .iter()
        .map(
            |&value| match registers(value, &INTEGER, &mut gp, &mut fp) {
                Some(binding) => Ok(binding),
                None => stack.take(value.size, value.align, 8),
            },
        )
        .collect::<Result<_, String>>()?;
    Ok(StoragePlan {
        output,
        hidden,
        inputs,
        extra_pop: 8,
    })
}

fn microsoft(output: Value, inputs: &[Value]) -> Result<StoragePlan, String> {
    let indirect = |value: Value| value.aggregate() && !matches!(value.size, 1 | 2 | 4 | 8);
    let (output, hidden) = if output.size == 0 {
        (Storage::direct(Location::Void), None)
    } else if indirect(output) {
        (
            Storage::register("RAX", 8).indirect(),
            Some(Storage::register(WIN[0], 8)),
        )
    } else {
        (
            Storage::register(if output.float() { XMM[0] } else { "RAX" }, output.size),
            None,
        )
    };
    // One ordinal consumes one slot in *both* banks, including sret.
    let mut stack = Stack::new(40);
    let inputs = inputs
        .iter()
        .enumerate()
        .map(|(i, &value)| {
            let position = i + usize::from(hidden.is_some());
            let by_ref = indirect(value);
            let size = if by_ref { 8 } else { value.size };
            let mut storage = if position < WIN.len() {
                Storage::register(
                    if value.float() {
                        XMM[position]
                    } else {
                        WIN[position]
                    },
                    size,
                )
            } else {
                stack.take(size, 8, 8)?
            };
            storage.indirect = by_ref;
            Ok(storage)
        })
        .collect::<Result<_, String>>()?;
    Ok(StoragePlan {
        output,
        hidden,
        inputs,
        extra_pop: 8,
    })
}

fn arm64(abi: Abi, output: Value, inputs: &[Value]) -> Result<StoragePlan, String> {
    // The extra result pointer is outside both argument banks. x0 is still
    // available to the first integer argument and is not a pointer result.
    let (output, hidden) = if output.size == 0 {
        (Storage::direct(Location::Void), None)
    } else if let Some(width) = output.hfa_width() {
        (chunks(&Q, output.size, width), None)
    } else if output.size <= 16 {
        (chunks(&X, output.size, 8), None)
    } else {
        (
            Storage::direct(Location::Void).indirect(),
            Some(Storage::register("x8", 8)),
        )
    };
    let apple = abi == Abi::Aarch64Apple;
    let mut stack = Stack::new(0);
    let mut gp = 0;
    let mut fp = 0;
    let inputs = inputs
        .iter()
        .map(|&value| {
            let slot = if apple { 1 } else { 8 };
            if let Some(width) = value.hfa_width() {
                let count = (value.size / width) as usize;
                if fp + count <= Q.len() {
                    let storage = chunks(&Q[fp..], value.size, width);
                    fp += count;
                    return Ok(storage);
                }
                fp = Q.len();
                return stack.take(value.size, value.align, slot);
            }
            let indirect = value.size > 16;
            let (size, align) = if indirect {
                (8, 8)
            } else {
                (value.size, value.align)
            };
            if !apple && align == 16 {
                gp = (gp + 1) & !1;
            }
            let count = size.div_ceil(8) as usize;
            let mut storage = if gp + count <= X.len() {
                let result = chunks(&X[gp..], size, 8);
                gp += count;
                result
            } else {
                gp = X.len();
                stack.take(size, align, slot)?
            };
            storage.indirect = indirect;
            Ok(storage)
        })
        .collect::<Result<_, String>>()?;
    Ok(StoragePlan {
        output,
        hidden,
        inputs,
        extra_pop: 0,
    })
}

fn x86(
    abi: Abi,
    convention: CallingConvention,
    output: Value,
    inputs: &[Value],
) -> Result<StoragePlan, String> {
    use CallingConvention::*;
    let registers: &[&str] = match convention {
        Fastcall => &["ECX", "EDX"],
        Thiscall => &["ECX"],
        Regparm1 => &["EAX"],
        Regparm2 => &["EAX", "EDX"],
        Regparm3 => &["EAX", "EDX", "ECX"],
        _ => &[],
    };
    let mut stack = Stack::new(4);
    let mut next = 0;
    let regparm = matches!(convention, Regparm1 | Regparm2 | Regparm3);
    // Darwin i386 can return a one-float structure through ST0. The
    // engine's float-extension join requires a scalar floating type.
    if abi == Abi::X86Darwin && output.aggregate() && output.hfa_width() == Some(output.size) {
        return Err("Single floating-field aggregate returns on i386 Darwin require unsupported x87 storage".into());
    }
    let (output, hidden) = if output.size == 0 {
        (Storage::direct(Location::Void), None)
    } else if output.float() {
        (Storage::direct(Location::X87), None)
    } else if output.aggregate() && (abi == Abi::X86Gcc || !matches!(output.size, 1 | 2 | 4 | 8)) {
        if !registers.is_empty() {
            return Err(
                "Hidden x86 return pointers with register conventions are unsupported".into(),
            );
        }
        (
            Storage::register("EAX", 4).indirect(),
            Some(stack.take(4, 4, 4)?),
        )
    } else {
        (chunks(&["EAX", "EDX"], output.size, 4), None)
    };
    let inputs = inputs
        .iter()
        .map(|&value| {
            if next < registers.len() && !value.float() {
                if regparm && (value.aggregate() || value.size > 4) {
                    return Err(
                        "Wide or aggregate regparm arguments in register slots are unsupported"
                            .into(),
                    );
                }
                if !value.aggregate() && value.size <= 4 {
                    next += 1;
                    return Ok(Storage::register(registers[next - 1], value.size));
                }
            }
            if value.aggregate() && value.align > 4 && abi != Abi::X86Windows {
                return Err("Over-aligned i386 stack aggregates are unsupported".into());
            }
            stack.take(value.size, 4, 4)
        })
        .collect::<Result<_, String>>()?;
    let callee = abi == Abi::X86Windows && convention != Cdecl;
    let extra_pop = if callee {
        4 + stack.used as i32
    } else if hidden.is_some() && abi != Abi::X86Windows {
        // i386 SysV pops the hidden result word even for a caller-cleaned call.
        8
    } else {
        4
    };
    Ok(StoragePlan {
        output,
        hidden,
        inputs,
        extra_pop,
    })
}
