//! Modern CodeView TPI records. Follow only indices in this file. Field
//! lists have no per-member lengths, so an unknown leaf invalidates that
//! composite instead of guessing the next member's position.
#[cfg(test)]
mod tests;

use super::{Reader, symbols::Procedure, u32_at};
use crate::{
    debug_info::{
        DW_CC_LLVM_X86_STDCALL, MAX_TYPE_DEPTH, MAX_TYPE_NODES, Prototype, Ty, g,
        recovery::graph::{Dimension, Graph, Id, Member, Node, Record, Tag},
    },
    type_store::{Abi, BuiltinId as B, EnumValue, MAX_ENUM_VALUES, MAX_FIELDS},
};
use ghidra_decompiler::types::TypeMetatype;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_TPI_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECORDS: usize = 524_288;
const FIRST: Id = 0x1000;

pub(super) fn valid_type_index(index: Id) -> bool {
    index
        .checked_sub(FIRST)
        .is_some_and(|i| (i as usize) < MAX_RECORDS)
}

const LF_MODIFIER: u16 = 0x1001;
const LF_POINTER: u16 = 0x1002;
const LF_PROCEDURE: u16 = 0x1008;
const LF_ARGLIST: u16 = 0x1201;
const LF_FIELDLIST: u16 = 0x1203;
const LF_BITFIELD: u16 = 0x1205;
const LF_BCLASS: u16 = 0x1400;
const LF_INDEX: u16 = 0x1404;
const LF_ENUMERATE: u16 = 0x1502;
const LF_ARRAY: u16 = 0x1503;
const LF_CLASS: u16 = 0x1504;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;
const LF_ALIAS: u16 = 0x150a;
const LF_MEMBER: u16 = 0x150d;
const LF_STMEMBER: u16 = 0x150e;
const LF_METHOD: u16 = 0x150f;
const LF_NESTTYPE: u16 = 0x1510;
const LF_ONEMETHOD: u16 = 0x1511;

pub(super) struct Types {
    abi: Abi,
    bytes: Vec<u8>,
    offsets: Vec<u32>,
    complete: bool,
}

struct Function<'a> {
    ret: Id,
    calling_convention: g::DwCc,
    count: usize,
    args: Reader<'a>,
}

/// The same UDT header supplies import names and prototype pointees. Keep
/// lazy prototype lookup from accepting a prefix of a malformed declaration.
struct Declaration<'a> {
    tag: Tag,
    count: usize,
    properties: u16,
    field_list: Id,
    virtuals: bool,
    size: Option<u32>,
    enumeration: Option<Id>,
    name: &'a str,
    unique: Option<&'a str>,
}

impl<'a> Declaration<'a> {
    fn read(kind: u16, mut data: Reader<'a>) -> Option<Self> {
        let count = usize::from(data.u16()?);
        let properties = data.u16()?;
        let (tag, enumeration) = match kind {
            LF_CLASS => (Tag::Class, None),
            LF_STRUCTURE => (Tag::Struct, None),
            LF_UNION => (Tag::Union, None),
            LF_ENUM => (Tag::Enum, Some(data.u32()?)),
            _ => return None,
        };
        let field_list = data.u32()?;
        let mut virtuals = false;
        if matches!(tag, Tag::Class | Tag::Struct) {
            data.u32()?;
            virtuals = data.u32()? != 0;
        }
        let size = if enumeration.is_none() {
            Some(data.size()?)
        } else {
            None
        };
        let name = data.name()?;
        let unique = if properties & 0x200 != 0 {
            let key = data.name()?;
            if key.trim().is_empty() {
                return None;
            }
            Some(key)
        } else {
            None
        };
        data.padding()?;
        if !data.0.is_empty() || (properties & 0x80 != 0 && (count != 0 || field_list != 0)) {
            return None;
        }
        Some(Self {
            tag,
            count,
            properties,
            field_list,
            virtuals,
            size,
            enumeration,
            name,
            unique,
        })
    }

    fn enum_base(&self, abi: Abi) -> Option<B> {
        let Node::Scalar(b) = primitive(self.enumeration?, abi)? else {
            return None;
        };
        b.is_integer().then_some(b)
    }
}

impl Types {
    pub fn parse(bytes: Vec<u8>, abi: Abi) -> Option<Self> {
        if bytes.len() > MAX_TPI_BYTES
            || u32_at(&bytes, 0)? != 20040203
            || u32_at(&bytes, 8)? != FIRST
        {
            return None;
        }
        let start = u32_at(&bytes, 4)? as usize;
        let count = u32_at(&bytes, 12)?.checked_sub(FIRST)? as usize;
        let len = u32_at(&bytes, 16)? as usize;
        if start != 56 || start.checked_add(len)? != bytes.len() || count == 0 {
            return None;
        }
        let mut data = Reader(bytes.get(start..)?);
        let mut offsets = Vec::with_capacity(count.min(MAX_RECORDS).min(len / 4));
        for _ in 0..count.min(MAX_RECORDS) {
            let offset = bytes.len() - data.0.len();
            let Some(n) = data.u16() else { break };
            if n < 2 || (n & 3) != 2 || data.take(usize::from(n)).is_none() {
                break;
            }
            offsets.push(offset as Id);
        }
        if offsets.is_empty() {
            return None;
        }
        let complete = offsets.len() == count && data.0.is_empty();
        Some(Self {
            abi,
            bytes,
            offsets,
            complete,
        })
    }

    pub fn complete(&self) -> bool {
        self.complete
    }

    fn record(&self, index: Id) -> Option<(u16, Reader<'_>)> {
        let at = *self.offsets.get(index.checked_sub(FIRST)? as usize)? as usize;
        let mut tail = Reader(self.bytes.get(at..)?);
        let len = usize::from(tail.u16()?);
        let mut data = Reader(tail.take(len)?);
        Some((data.u16()?, data))
    }

    pub fn procedure(&self, index: Id) -> Option<Reader<'_>> {
        let (kind, reader) = self.record(index)?;
        (kind == LF_PROCEDURE).then_some(reader)
    }

    fn function(&self, index: Id) -> Option<Function<'_>> {
        let mut def = self.procedure(index)?;
        let ret = def.u32()?;
        let calling_convention = match (self.abi, def.u8()?) {
            (Abi::X86Windows, 7) => DW_CC_LLVM_X86_STDCALL,
            (Abi::X86Windows | Abi::X64Windows | Abi::Aarch64Windows, 0) => g::DW_CC_normal,
            _ => return None,
        };
        if def.u8()? != 0 {
            return None;
        }
        let count = usize::from(def.u16()?);
        if count > crate::signatures::MAX_PARAMETERS {
            return None;
        }
        let (LF_ARGLIST, mut args) = self.record(def.u32()?)? else {
            return None;
        };
        if args.u32()? as usize != count || args.0.len() != 4 * count || !def.0.is_empty() {
            return None;
        }
        Some(Function {
            ret,
            calling_convention,
            count,
            args,
        })
    }

    pub fn prototype(&self, proc: &Procedure) -> Option<Prototype> {
        let Function {
            ret,
            calling_convention,
            count,
            mut args,
        } = self.function(proc.ty)?;
        let mut remaining = MAX_TYPE_NODES;
        let output = self.ty(ret, 0, &mut remaining)?;
        let mut inputs = Vec::with_capacity(count);
        let mut seen = BTreeSet::new();
        if !proc.parameters.is_empty() && proc.parameters.len() != count {
            return None;
        }
        let named_homes = proc.parameters.is_empty()
            && proc.homes.len() == count
            && proc.homes.iter().all(|(&i, value)| {
                i < count
                    && value
                        .as_ref()
                        .is_some_and(|(ty, _)| u32_at(args.0, i * 4) == Some(*ty))
            });
        for i in 0..count {
            let key = args.u32()?;
            let ty = self.ty(key, 0, &mut remaining)?;
            if matches!(ty, Ty::Void) {
                return None;
            }
            let name = match proc.parameters.get(i) {
                Some((id, _)) if *id != key => return None,
                Some((_, name)) if !name.is_empty() => name.clone(),
                None if named_homes => proc.homes.get(&i)?.as_ref()?.1.clone(),
                _ => format!("param_{}", i + 1),
            };
            if !seen.insert(name.clone()) {
                return None;
            }
            inputs.push((name, ty, None));
        }
        Some(Prototype {
            calling_convention,
            output,
            inputs,
        })
    }

    fn ty(&self, key: Id, depth: usize, remaining: &mut usize) -> Option<Ty> {
        *remaining = remaining.checked_sub(1)?;
        if depth > MAX_TYPE_DEPTH {
            return None;
        }
        let node = if key < FIRST {
            primitive(key, self.abi)?
        } else {
            let (kind, data) = self.record(key)?;
            match kind {
                LF_CLASS | LF_STRUCTURE | LF_UNION => {
                    let name = Declaration::read(kind, data)?.name;
                    return Some(Ty::Opaque(
                        crate::semantic::validate_name(name)
                            .is_ok()
                            .then(|| name.to_owned()),
                    ));
                }
                LF_ENUM => Node::Scalar(Declaration::read(kind, data)?.enum_base(self.abi)?),
                LF_PROCEDURE => return self.function(key).map(|_| Ty::Code),
                _ => self.node(kind, data)?,
            }
        };
        match node {
            Node::Scalar(B::Void) => Some(Ty::Void),
            Node::Scalar(b) => {
                let size = b.size(self.abi.organization())? as i32;
                let meta = match b {
                    B::Bool => TypeMetatype::Bool,
                    B::Float | B::Double => TypeMetatype::Float,
                    b if signed(b) => TypeMetatype::Int,
                    _ => TypeMetatype::Uint,
                };
                Some(Ty::Base(
                    size,
                    meta,
                    matches!(b, B::Char | B::SChar | B::UChar),
                ))
            }
            Node::Pointer(Some(to)) => {
                Some(Ty::Pointer(Box::new(self.ty(to, depth + 1, remaining)?)))
            }
            Node::Alias(to) => self.ty(to, depth + 1, remaining),
            _ => None,
        }
    }

    fn node(&self, kind: u16, mut data: Reader<'_>) -> Option<Node> {
        let node = match kind {
            LF_MODIFIER => {
                let to = data.u32()?;
                if data.u16()? & !3 != 0 {
                    return None;
                }
                Node::Alias(to)
            }
            LF_ALIAS => {
                let to = data.u32()?;
                data.name()?;
                Node::Alias(to)
            }
            LF_POINTER => {
                let to = data.u32()?;
                let attributes = data.u32()?;
                let size = self.abi.organization().pointer_size();
                if !matches!((size, attributes & 0x1f), (4, 10) | (8, 12))
                    || attributes >> 5 & 7 != 0
                    || attributes >> 13 & 63 != size
                    // Unaligned, managed and reference modes have no
                    // equivalent in the ordinary project pointer model.
                    || attributes & (1 << 11) != 0
                    || attributes >> 19 != 0
                {
                    return None;
                }
                Node::Pointer(Some(to))
            }
            LF_ARRAY => {
                let element = data.u32()?;
                data.u32()?;
                let bytes = data.size()?;
                data.name()?;
                Node::Array {
                    element,
                    dimensions: vec![Dimension::Bytes(bytes)],
                    bytes: None,
                }
            }
            LF_BITFIELD => Node::BitField {
                base: data.u32()?,
                width: data.u8()?,
                first: data.u8()?,
            },
            _ => return None,
        };
        data.padding()?;
        data.0.is_empty().then_some(node)
    }

    pub fn collect(&self, graph: &mut Graph) -> Result<(), String> {
        for key in 0..0x800 {
            if let Some(node) = primitive(key, self.abi) {
                graph.nodes.insert(key, node);
            }
        }
        let mut scopes = BTreeMap::new();
        for i in 0..self.offsets.len() {
            if graph.full() {
                graph.notice("PDB type budget reached. Remaining declarations skipped.".into());
                break;
            }
            let key = FIRST + i as Id;
            let (kind, data) = self.record(key).ok_or("Malformed PDB type record")?;
            if matches!(kind, LF_CLASS | LF_STRUCTURE | LF_UNION | LF_ENUM) {
                if let Some(record) = self.aggregate(kind, data, graph, &mut scopes) {
                    graph.records.insert(key, record);
                } else {
                    graph.notice(format!("Invalid PDB declaration at TPI {key:#x}"));
                }
            } else if let Some(node) = self.node(kind, data) {
                graph.nodes.insert(key, node);
            }
        }
        // Only follow function types referenced by a pointer or alias.
        // Sharing an argument-list record cannot multiply the work budget.
        let targets = graph
            .nodes
            .values()
            .filter_map(|node| match node {
                Node::Pointer(Some(to)) | Node::Alias(to) if *to >= FIRST => Some(*to),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        for index in targets {
            let Some(Function {
                ret,
                calling_convention,
                count,
                mut args,
            }) = self.function(index)
            else {
                continue;
            };
            if graph.full() || !(0..count).all(|_| graph.member_available()) {
                graph.notice("PDB callback budget reached. Remaining callbacks skipped.".into());
                break;
            }
            let parameters = (0..count)
                .map(|_| args.u32())
                .collect::<Option<Vec<_>>>()
                .ok_or("Invalid PDB callback argument list")?;
            if !parameters.contains(&0)
                && let Some(node) =
                    Node::callback(self.abi, calling_convention, Some(ret), parameters)
            {
                graph.nodes.insert(index, node);
            }
        }
        Ok(())
    }

    fn aggregate(
        &self,
        kind: u16,
        data: Reader<'_>,
        graph: &mut Graph,
        scopes: &mut BTreeMap<String, Id>,
    ) -> Option<Record> {
        let header = Declaration::read(kind, data)?;
        let scope = if let Some(unique) = header.unique {
            let next = (scopes.len() + 1) as Id;
            *scopes.entry(unique.to_owned()).or_insert(next)
        } else {
            0
        };
        let mut record = Record::new(header.name.to_owned(), scope, header.tag);
        record.declaration = header.properties & 0x80 != 0;
        record.size = header.size;
        if record.declaration {
            return Some(record);
        }
        if header.enumeration.is_some() {
            let b = header.enum_base(self.abi)?;
            record.size = b.size(self.abi.organization());
            record.enumeration = Some((signed(b), vec![]));
        }
        if header.virtuals || header.properties & 0x800 != 0 {
            record.problem = Some("virtual or intrinsic layout");
        } else if self
            .fields(header.field_list, header.count, &mut record, graph)
            .is_none()
        {
            record.problem = Some("missing, malformed or unsupported field list");
        }
        Some(record)
    }

    fn fields(
        &self,
        mut key: Id,
        mut count: usize,
        r: &mut Record,
        graph: &mut Graph,
    ) -> Option<()> {
        let mut seen = BTreeSet::new();
        'list: loop {
            if seen.len() >= 32 || !seen.insert(key) {
                return None;
            }
            let (LF_FIELDLIST, mut data) = self.record(key)? else {
                return None;
            };
            while !data.0.is_empty() {
                if !graph.member_available() {
                    return None;
                }
                let leaf = data.u16()?;
                if leaf == LF_INDEX {
                    data.take(2)?;
                    key = data.u32()?;
                    data.padding()?;
                    if !data.0.is_empty() {
                        return None;
                    }
                    continue 'list;
                }
                count = count.checked_sub(1)?;
                let attributes = data.u16()?;
                match leaf {
                    LF_MEMBER | LF_BCLASS if r.tag != Tag::Enum => {
                        if r.members.len() >= MAX_FIELDS {
                            return None;
                        }
                        let ty = data.u32()?;
                        let offset = data.size()?;
                        let base = leaf == LF_BCLASS;
                        let name = if base {
                            String::new()
                        } else {
                            data.name()?.to_owned()
                        };
                        r.members.push(Member {
                            name,
                            ty,
                            offset,
                            bytes: None,
                            alignment: None,
                            bits: None,
                            base,
                        });
                    }
                    LF_ENUMERATE => {
                        let (signed, values) = r.enumeration.as_mut()?;
                        if values.len() >= MAX_ENUM_VALUES {
                            return None;
                        }
                        let n = data.number()?;
                        let value = if *signed {
                            i64::try_from(n).ok()?
                        } else {
                            u64::try_from(n).ok()? as i64
                        };
                        values.push(EnumValue {
                            name: data.name()?.into(),
                            value,
                        });
                    }
                    LF_STMEMBER | LF_METHOD | LF_NESTTYPE | LF_ONEMETHOD if r.tag != Tag::Enum => {
                        data.u32()?;
                        if leaf == LF_ONEMETHOD && matches!(attributes >> 2 & 7, 4 | 6) {
                            data.u32()?;
                        }
                        data.name()?;
                    }
                    _ => return None,
                }
                data.padding()?;
            }
            return (count == 0).then_some(());
        }
    }
}

fn signed(b: B) -> bool {
    matches!(
        b,
        B::Char
            | B::SChar
            | B::Short
            | B::Int
            | B::Long
            | B::LongLong
            | B::Int8
            | B::Int16
            | B::Int32
            | B::Int64
    )
}

fn primitive(key: Id, abi: Abi) -> Option<Node> {
    if key >= 0x800 {
        return None;
    }
    if key > 0xff {
        if !matches!(
            (abi.organization().pointer_size(), key >> 8),
            (4, 4) | (8, 6)
        ) {
            return None;
        }
        return Some(Node::Pointer(Some(key & 0xff)));
    }
    Some(Node::Scalar(match key {
        0x03 => B::Void,
        0x10 => B::SChar,
        0x20 => B::UChar,
        0x70 => B::Char,
        0x71 => B::WChar,
        0x68 => B::Int8,
        0x69 => B::UInt8,
        0x11 => B::Short,
        0x21 => B::UShort,
        0x12 => B::Long,
        0x22 => B::ULong,
        0x13 => B::LongLong,
        0x23 => B::ULongLong,
        0x72 => B::Int16,
        0x73 | 0x7a => B::UInt16,
        0x74 => B::Int,
        0x75 => B::UInt,
        0x7b => B::UInt32,
        0x76 => B::Int64,
        0x77 => B::UInt64,
        0x30 => B::Bool,
        0x40 => B::Float,
        0x41 => B::Double,
        _ => return None,
    }))
}
