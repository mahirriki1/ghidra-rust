//! Native, read-only method inventories. All offsets are relative to the
//! method's first byte of code. Never interpret a pool index or metadata token
//! as an address, follow an external assembly reference, or run a class loader.
use serde::{Deserialize, Serialize};

mod cli;
mod code;
mod jvm;
#[cfg(test)]
mod tests;

const MAX_METHODS: usize = 4096;
pub(crate) const MAX_NAME: usize = 1024;
const MAX_TEXT: usize = 1024 * 1024;
const MAX_CODE: usize = 256 * 1024;
const MAX_OPS: usize = 32 * 1024;
const MAX_TARGETS: usize = 32 * 1024;
const MAX_HANDLERS: usize = 4096;
const MAX_METADATA: usize = 16 * 1024 * 1024;

/// Count both target offsets and switch keys. Optional fields can be present
/// on untrusted replies, so validate their shape again after deserialization.
pub(crate) const REPLY_NODES: usize =
    64 + MAX_METHODS * 19 + MAX_OPS * 19 + MAX_TARGETS * 2 + MAX_HANDLERS * 15;

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Runtime {
    Jvm,
    Dotnet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Managed {
    pub runtime: Runtime,
    #[serde(deserialize_with = "crate::bounded::string::<_, MAX_NAME>")]
    pub module: String,
    #[serde(deserialize_with = "crate::bounded::string::<_, 64>")]
    pub version: String,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_METHODS>")]
    pub methods: Vec<Method>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Method {
    /// JVM method ordinal (one-based), or CLI MethodDef token.
    pub id: u32,
    #[serde(deserialize_with = "crate::bounded::string::<_, MAX_NAME>")]
    pub name: String,
    #[serde(deserialize_with = "crate::bounded::string::<_, MAX_NAME>")]
    pub signature: String,
    pub flags: u16,
    pub file_offset: Option<u64>,
    pub length: u32,
    pub max_stack: u16,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_OPS>")]
    pub instructions: Vec<Operation>,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_HANDLERS>")]
    pub handlers: Vec<Handler>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub offset: u32,
    pub length: u32,
    pub opcode: u16,
    #[serde(deserialize_with = "crate::bounded::string::<_, 32>")]
    pub mnemonic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operand: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<i32>,
    /// A symbolic reference describes the declared method, never a proven
    /// runtime dispatch target. The original token/index remains in operand.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "crate::bounded::string::<_, MAX_NAME>"
    )]
    pub reference: String,
    /// A JVM switch has its default first, followed by targets in key order.
    /// A CLI switch falls through on default.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, MAX_TARGETS>"
    )]
    pub targets: Vec<u32>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, MAX_TARGETS>"
    )]
    pub keys: Vec<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerKind {
    Catch,
    CatchAll,
    Filter,
    Finally,
    Fault,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handler {
    pub kind: HandlerKind,
    pub start: u32,
    pub end: u32,
    pub handler: u32,
    pub handler_end: Option<u32>,
    pub filter: Option<u32>,
    pub catch: Option<u32>,
}

impl Handler {
    fn valid_clause(&self, runtime: Runtime) -> bool {
        use HandlerKind::*;
        match (runtime, self.kind, self.catch, self.filter) {
            (Runtime::Jvm, Catch, Some(index), None) => (1..=0xfffe).contains(&index),
            (Runtime::Jvm, CatchAll, None, None)
            | (Runtime::Dotnet, Filter, None, Some(_))
            | (Runtime::Dotnet, Finally | Fault, None, None) => true,
            (Runtime::Dotnet, Catch, Some(token), None) => {
                matches!(token >> 24, 1 | 2 | 27) && token & 0x00ff_ffff != 0
            }
            _ => false,
        }
    }
}

#[derive(Default)]
struct Budget {
    text: usize,
    bytes: usize,
    ops: usize,
    targets: usize,
    handlers: usize,
}

fn charge(count: &mut usize, n: usize, cap: usize) -> Result<()> {
    *count = count
        .checked_add(n)
        .filter(|v| *v <= cap)
        .ok_or("Managed image exceeds the inspection budget")?;
    Ok(())
}

impl Budget {
    fn label(&mut self, text: &str) -> Result<()> {
        if text.is_empty() || text.len() > MAX_NAME || text.chars().any(char::is_control) {
            return Err("Invalid or oversized managed name or signature".into());
        }
        charge(&mut self.text, text.len(), MAX_TEXT)
    }

    fn body(&mut self, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Err("Empty managed method body".into());
        }
        charge(&mut self.bytes, bytes, MAX_CODE)
    }

    fn operation(&mut self, op: &Operation) -> Result<()> {
        charge(&mut self.ops, 1, MAX_OPS)?;
        charge(&mut self.targets, op.targets.len(), MAX_TARGETS)?;
        if !op.reference.is_empty() {
            self.label(&op.reference)?;
        }
        Ok(())
    }
}

impl Managed {
    pub(super) fn validate(&self, file_len: u64) -> Result<()> {
        let mut budget = Budget::default();
        budget.label(&self.module)?;
        budget.label(&self.version)?;
        if self.methods.len() > MAX_METHODS || self.version.len() > 64 {
            return Err("Invalid managed method inventory".into());
        }
        let mut ranges = Vec::new();
        for (i, method) in self.methods.iter().enumerate() {
            let id = (i as u32 + 1)
                | if self.runtime == Runtime::Dotnet {
                    0x0600_0000
                } else {
                    0
                };
            if method.id != id {
                return Err("Incorrect managed method ordinal or token".into());
            }
            budget.label(&method.name)?;
            budget.label(&method.signature)?;
            let Some(start) = method.file_offset else {
                if method.length != 0
                    || method.max_stack != 0
                    || !method.instructions.is_empty()
                    || !method.handlers.is_empty()
                {
                    return Err("Unbacked managed method contains code".into());
                }
                continue;
            };
            let end = start
                .checked_add(method.length.into())
                .filter(|&n| n <= file_len)
                .ok_or("Managed code extends beyond the input")?;
            budget.body(method.length as usize)?;
            ranges.push((start, end));
            if method.instructions.last().is_some_and(code::prefix) {
                return Err("Incomplete CIL prefix sequence".into());
            }
            let is_pc = |offset| {
                method
                    .instructions
                    .binary_search_by_key(&offset, |op| op.offset)
                    .is_ok_and(|i| i == 0 || !code::prefix(&method.instructions[i - 1]))
            };
            let mut next = 0u32;
            for op in &method.instructions {
                budget.operation(op)?;
                if op.offset != next
                    || !code::valid(self.runtime, op)
                    || op.targets.iter().any(|&target| !is_pc(target))
                {
                    return Err("Invalid bytecode instruction span or branch target".into());
                }
                next = next
                    .checked_add(op.length)
                    .ok_or("Bytecode offset overflow")?;
            }
            if next != method.length {
                return Err("Incomplete managed instruction coverage".into());
            }
            charge(&mut budget.handlers, method.handlers.len(), MAX_HANDLERS)?;
            let is_end = |offset| offset == method.length || is_pc(offset);
            for h in &method.handlers {
                if !h.valid_clause(self.runtime)
                    || !is_pc(h.start)
                    || !is_pc(h.handler)
                    || h.end <= h.start
                    || !is_end(h.end)
                    || h.handler_end.is_some() != (self.runtime == Runtime::Dotnet)
                    || h.handler_end.is_some_and(|n| n <= h.handler || !is_end(n))
                    || h.filter.is_some_and(|pc| !is_pc(pc) || pc >= h.handler)
                {
                    return Err("Invalid managed exception range".into());
                }
            }
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|p| p[0].1 > p[1].0) {
            return Err("Overlapping managed method bodies".into());
        }
        Ok(())
    }
}

/// Class files and 32-bit universal Mach-O share CAFEBABE. The low 16
/// bits of an admitted slice count (1..=32) cannot be a JVM major (>=45).
pub(crate) fn is_class(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        && bytes
            .get(6..8)
            .is_some_and(|n| u16::from_be_bytes([n[0], n[1]]) >= 45)
}

pub(crate) fn is_cli(file: &object::File<'_>) -> bool {
    cli::directory(file).is_some()
}

pub(super) fn inspect(bytes: &[u8]) -> Result<Option<Managed>> {
    if is_class(bytes) {
        return jvm::parse(bytes).map(Some);
    }
    if bytes.starts_with(b"MZ")
        && let Ok(file) = object::File::parse(bytes)
        && let Some(directory) = cli::directory(&file)
    {
        return cli::parse(bytes, &file, directory).map(Some);
    }
    Ok(None)
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or("Managed offset overflow")?;
        let bytes = self
            .bytes
            .get(self.at..end)
            .ok_or("Truncated managed input")?;
        self.at = end;
        Ok(bytes)
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n).map(|_| ())
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn be16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn be32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn le16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn le32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn le64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}
