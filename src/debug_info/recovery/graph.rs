//! Producer offsets/indices are meaningful only in this one debug source.
//! Allocate local identities before translating fields. A pointer can then
//! close a cycle. A value needs a complete, already checked layout.
use super::{Definitions, MAX_NOTICE_BYTES, MAX_NOTICES, MAX_RECORDS};
use crate::debug_info::{DW_CC_LLVM_X86_STDCALL, g};
use crate::type_store::{
    Abi, Alignment, BitField, BuiltinId as B, Composite, Convention, EnumValue, Field,
    FunctionShape, Kind, Layout, MAX_ALIGNMENT, MAX_BITFIELD_WIDTH, MAX_FIELD_NAME, MAX_FIELDS,
    MAX_NESTING, MAX_TY_DEPTH, MAX_TYPE_NAME, MAX_TYPE_SIZE, OpaqueTag, Packing, Param, Ty, TypeId,
    TypeRecord, TypeRef, TypeStore,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(in crate::debug_info) type Id = u32;
pub(in crate::debug_info) const MAX_NODES: usize = 65_536;
pub(in crate::debug_info) const MAX_MEMBERS: usize = 12_288;
const MAX_INLINE_NODES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::debug_info) enum Tag {
    Struct,
    Class,
    Union,
    Enum,
}

impl Tag {
    fn opaque(self) -> Kind {
        Kind::Opaque(match self {
            Self::Struct | Self::Class => OpaqueTag::Struct,
            Self::Union => OpaqueTag::Union,
            Self::Enum => OpaqueTag::Unknown,
        })
    }
}

#[derive(Clone, Copy)]
pub(in crate::debug_info) enum Dimension {
    Count(u32),
    Bytes(u32),
}

pub(in crate::debug_info) enum Node {
    Scalar(B),
    Alias(Id),
    Pointer(Option<Id>),
    Array {
        element: Id,
        dimensions: Vec<Dimension>,
        bytes: Option<u32>,
    },
    Callback {
        ret: Option<Id>,
        args: Vec<Id>,
        convention: Convention,
    },
    BitField {
        base: Id,
        width: u8,
        first: u8,
    },
}

impl Node {
    pub(in crate::debug_info) fn callback(
        abi: Abi,
        cc: g::DwCc,
        ret: Option<Id>,
        args: Vec<Id>,
    ) -> Option<Self> {
        let convention = match (abi, cc) {
            (Abi::X86Windows, DW_CC_LLVM_X86_STDCALL) => Convention::Stdcall,
            (Abi::X86Windows, g::DW_CC_normal) => Convention::Cdecl,
            (_, g::DW_CC_normal) => Convention::Default,
            _ => return None,
        };
        Some(Self::Callback {
            ret,
            args,
            convention,
        })
    }
}

#[derive(Clone, Copy)]
pub(in crate::debug_info) enum Bits {
    /// DWARF 4+ offset from the start of the object, in bits.
    Absolute { start: u32, width: u8 },
    /// DWARF 2/3 high-order bit offset inside a storage unit.
    Legacy {
        high: u32,
        width: u8,
        bytes: Option<u32>,
    },
    /// CodeView low-order bit offset inside a storage unit.
    Low { first: u8, width: u8 },
}

pub(in crate::debug_info) struct Member {
    pub name: String,
    pub ty: Id,
    pub offset: u32,
    pub bytes: Option<u32>,
    pub alignment: Option<u32>,
    pub bits: Option<Bits>,
    pub base: bool,
}

pub(in crate::debug_info) struct Record {
    pub name: String,
    pub scope: Id,
    pub tag: Tag,
    pub size: Option<u32>,
    pub alignment: Option<u32>,
    pub declaration: bool,
    pub members: Vec<Member>,
    pub enumeration: Option<(bool, Vec<EnumValue>)>,
    pub problem: Option<&'static str>,
}

impl Record {
    pub(in crate::debug_info) fn new(name: String, scope: Id, tag: Tag) -> Self {
        Self {
            name,
            scope,
            tag,
            size: None,
            alignment: None,
            declaration: false,
            members: Vec::new(),
            enumeration: None,
            problem: None,
        }
    }
}

pub(in crate::debug_info) struct Graph {
    pub abi: Abi,
    pub nodes: BTreeMap<Id, Node>,
    pub records: BTreeMap<Id, Record>,
    notices: Vec<String>,
    members: usize,
}

impl Graph {
    pub(super) fn new(abi: Abi) -> Self {
        Self {
            abi,
            nodes: BTreeMap::new(),
            records: BTreeMap::new(),
            notices: Vec::new(),
            members: 0,
        }
    }
    pub(in crate::debug_info) fn member_available(&mut self) -> bool {
        if self.members >= MAX_MEMBERS {
            return false;
        }
        self.members += 1;
        true
    }
    pub(in crate::debug_info) fn full(&self) -> bool {
        self.records.len() >= MAX_RECORDS
            || self.nodes.len() >= MAX_NODES
            || self.members >= MAX_MEMBERS
    }
    pub(in crate::debug_info) fn notice(&mut self, text: String) {
        notice(&mut self.notices, text);
    }

    pub(super) fn finish(mut self) -> Result<Definitions, String> {
        // Never match declarations across compilation units or ambiguous
        // scopes. Use exact producer identities for all non-forward records.
        let mut complete = BTreeMap::new();
        for (&key, r) in &self.records {
            if !r.declaration && !r.name.is_empty() {
                complete
                    .entry((r.scope, r.tag, r.name.as_str()))
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(key));
            }
        }
        let mut forward = Vec::new();
        let mut store = TypeStore::new();
        let mut ids = BTreeMap::new();
        let mut locations = BTreeMap::new();
        let mut names = BTreeSet::new();
        for (&key, r) in &self.records {
            if r.declaration
                && !r.name.is_empty()
                && let Some(Some(target)) = complete.get(&(r.scope, r.tag, r.name.as_str()))
            {
                forward.push((key, *target));
                continue;
            }
            let name = identifier(&r.name, key, MAX_TYPE_NAME, "anonymous", &mut names);
            let mut record = TypeRecord::new(&name, r.tag.opaque());
            if name != r.name {
                notice(
                    &mut self.notices,
                    format!("{} at {key:#x} is shown as {name}", spelling(&r.name)),
                );
            }
            record.comment = format!("{:?} {}", r.tag, spelling(&r.name));
            let id = store.insert(record)?;
            ids.insert(key, id);
            locations.insert(id, key);
        }
        drop(complete);
        for (key, target) in forward {
            ids.insert(key, ids[&target]);
        }

        // A single pass over the by-value edges orders layouts without
        // following arbitrary depth in Rust's call stack.
        let mut waiting = BTreeMap::<Id, usize>::new();
        let mut parents = BTreeMap::<Id, Vec<Id>>::new();
        let mut ready = VecDeque::new();
        for &key in locations.values() {
            let r = &self.records[&key];
            let mut dependencies = 0;
            for m in &r.members {
                if let Some(target) = dependency(&self.nodes, m.ty)
                    && let Some(id) = ids.get(&target)
                {
                    parents.entry(locations[id]).or_default().push(key);
                    dependencies += 1;
                }
            }
            if dependencies == 0 {
                ready.push_back(key);
            }
            waiting.insert(key, dependencies);
        }
        let mut types = Types {
            abi: self.abi,
            ids: &ids,
            nodes: &self.nodes,
            shapes: BTreeMap::new(),
            work: MAX_INLINE_NODES,
        };
        let mut inferred = 0;
        while let Some(key) = ready.pop_front() {
            waiting.remove(&key);
            let binding = ids[&key];
            let mut local = store.get(binding).expect("allocated record").clone();
            let record = self.records.remove(&key).expect("queued record");
            let inferred_alignment = record.alignment.is_none() && record.tag != Tag::Enum;
            let result = types.definition(record).and_then(|(kind, shape)| {
                local.kind = kind;
                crate::type_store::check_record(&local)
                    .map_err(|_| "unsupported names, fields or enum values")?;
                Ok(shape)
            });
            match result {
                Ok(shape) => {
                    if inferred_alignment {
                        inferred += 1;
                        local
                            .comment
                            .push_str(". Alignment inferred from the ABI, size and field offsets.");
                    }
                    types.shapes.insert(binding, shape);
                    store.replace(local)?;
                }
                Err(reason) => {
                    opaque(&mut store, binding, reason, &mut self.notices)?;
                }
            }
            if let Some(users) = parents.remove(&key) {
                for parent in users {
                    let count = waiting.get_mut(&parent).expect("pending dependent");
                    *count -= 1;
                    if *count == 0 {
                        ready.push_back(parent);
                    }
                }
            }
        }
        for key in waiting.into_keys() {
            opaque(
                &mut store,
                ids[&key],
                "cyclic by-value dependency",
                &mut self.notices,
            )?;
        }
        if inferred != 0 {
            notice(
                &mut self.notices,
                format!(
                    "Alignment inferred for {inferred} records. Verify alignment before embedding them in computed layouts."
                ),
            );
        }
        // Apply the same contextual rules as an analyst-created type. Drop
        // suspect closures together, never publish a half-validated graph.
        let mut layouts = store.layouts(self.abi);
        let mut invalid = Vec::new();
        for &id in locations.keys() {
            if layouts.check(TypeRef::User(id)).is_err() {
                invalid.push(id);
                if invalid.len() > MAX_NOTICES {
                    return Err("Too many invalid debug type dependencies".into());
                }
            }
        }
        drop(layouts);
        for id in invalid {
            opaque(
                &mut store,
                id,
                "unsupported layout or dependency",
                &mut self.notices,
            )?;
        }
        store.validate(self.abi)?;
        Ok(Definitions {
            store,
            locations,
            notices: self.notices,
        })
    }
}

fn notice(notices: &mut Vec<String>, text: String) {
    if notices.len() < MAX_NOTICES - 1 {
        let mut s = text.replace(char::is_control, " ");
        s.truncate(s.floor_char_boundary(MAX_NOTICE_BYTES));
        notices.push(s);
    } else if notices.len() == MAX_NOTICES - 1 {
        notices.push(
            "Further notices omitted. Inspect the comments on incomplete declarations.".into(),
        );
    }
}

fn opaque(
    store: &mut TypeStore,
    id: TypeId,
    reason: &str,
    notices: &mut Vec<String>,
) -> Result<(), String> {
    let mut r = store.get(id).expect("allocated declaration").clone();
    r.kind = match r.kind {
        Kind::Opaque(_) => r.kind,
        Kind::Struct(_) => Tag::Struct.opaque(),
        Kind::Union(_) => Tag::Union.opaque(),
        _ => Tag::Enum.opaque(),
    };
    notice(
        notices,
        format!("{} remains a declaration: {reason}", r.name),
    );
    r.comment
        .push_str(&format!(". Declaration only. {reason}."));
    store.replace(r)
}

fn spelling(raw: &str) -> String {
    if raw.is_empty() {
        return "(anonymous)".into();
    }
    raw[..raw.floor_char_boundary(256)].replace(char::is_control, " ")
}

fn identifier(
    raw: &str,
    key: Id,
    limit: usize,
    prefix: &str,
    used: &mut BTreeSet<String>,
) -> String {
    let mut name: String = raw
        .chars()
        .take(limit)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if name.is_empty() {
        name = format!("{prefix}_{key:x}");
    }
    if name.as_bytes()[0].is_ascii_digit()
        || crate::semantic::is_c_keyword(&name)
        || (prefix == "anonymous" && B::from_name(&name).is_some())
    {
        name.insert(0, '_');
        name.truncate(limit);
    }
    if used.insert(name.clone()) {
        return name;
    }
    // A unique producer id is part of the suffix, avoiding linear searches
    // through every earlier collision with the same display spelling.
    let stem = name;
    for n in 0..=used.len() {
        let suffix = format!("_{key:x}_{n}");
        name = format!("{}{suffix}", &stem[..stem.len().min(limit - suffix.len())]);
        if used.insert(name.clone()) {
            return name;
        }
    }
    unreachable!("more candidates than occupied names")
}

fn dependency(nodes: &BTreeMap<Id, Node>, mut key: Id) -> Option<Id> {
    for _ in 0..=MAX_TY_DEPTH {
        match nodes.get(&key) {
            None => return Some(key),
            Some(
                Node::Alias(to) | Node::Array { element: to, .. } | Node::BitField { base: to, .. },
            ) => key = *to,
            _ => return None,
        }
    }
    None
}

#[derive(Clone, Copy)]
struct Shape {
    layout: Layout,
    depth: usize,
    integer: bool,
}

struct Types<'a> {
    abi: Abi,
    ids: &'a BTreeMap<Id, TypeId>,
    nodes: &'a BTreeMap<Id, Node>,
    shapes: BTreeMap<TypeId, Shape>,
    work: usize,
}
type Checked<T> = Result<T, &'static str>;

impl Types<'_> {
    fn ty(&mut self, key: Id, depth: usize) -> Checked<(Ty, Option<Shape>)> {
        self.work = self
            .work
            .checked_sub(1)
            .ok_or("inline type budget exhausted")?;
        if depth > MAX_TY_DEPTH {
            return Err("recursive or deep type expression");
        }
        let org = self.abi.organization();
        match self.nodes.get(&key) {
            Some(Node::Scalar(b)) => Ok((
                Ty::builtin(*b),
                b.layout(org).map(|layout| Shape {
                    layout,
                    depth: 0,
                    integer: b.is_integer(),
                }),
            )),
            Some(Node::Alias(to)) => self.ty(*to, depth + 1),
            Some(Node::Callback {
                ret,
                args,
                convention,
            }) => {
                let ret = match ret {
                    Some(to) => self.ty(*to, depth + 1)?.0,
                    None => Ty::builtin(B::Void),
                };
                let mut params = Vec::with_capacity(args.len());
                for &id in args {
                    params.push(Param {
                        name: String::new(),
                        ty: self.ty(id, depth + 1)?.0,
                    });
                }
                Ok((
                    Ty::Function(Box::new(FunctionShape {
                        ret,
                        params,
                        varargs: false,
                        convention: *convention,
                    })),
                    None,
                ))
            }
            Some(Node::Pointer(target)) => {
                let to = match target {
                    None => Ty::builtin(B::Void),
                    Some(to) => self.ty(*to, depth + 1)?.0,
                };
                let size = org.pointer_size();
                Ok((
                    Ty::pointer(to),
                    Some(Shape {
                        layout: Layout {
                            size,
                            align: org.pointer_alignment(size),
                        },
                        depth: 0,
                        integer: false,
                    }),
                ))
            }
            Some(Node::Array {
                element,
                dimensions,
                bytes,
            }) => {
                if dimensions.is_empty() || depth + dimensions.len() > MAX_TY_DEPTH {
                    return Err("missing or excessive array bounds");
                }
                let (mut ty, shape) = self.ty(*element, depth + dimensions.len())?;
                let mut shape = shape.ok_or("incomplete array element")?;
                for dim in dimensions.iter().rev() {
                    let size = shape.layout.size;
                    let count = match *dim {
                        Dimension::Count(count) => count,
                        Dimension::Bytes(bytes) if size > 0 && bytes.is_multiple_of(size) => {
                            bytes / size
                        }
                        _ => return Err("inconsistent array size"),
                    };
                    shape.layout.size = count
                        .checked_mul(size)
                        .filter(|s| (1..=MAX_TYPE_SIZE).contains(s))
                        .ok_or("unsupported array size")?;
                    shape.integer = false;
                    ty = Ty::array(ty, count);
                }
                if bytes.is_some_and(|n| n != shape.layout.size) {
                    return Err("array bounds disagree with the declared byte size");
                }
                Ok((ty, Some(shape)))
            }
            Some(Node::BitField { .. }) => Err("unsupported nested bitfield"),
            None => {
                let id = *self
                    .ids
                    .get(&key)
                    .ok_or("missing or unsupported field type")?;
                Ok((Ty::user(id), self.shapes.get(&id).copied()))
            }
        }
    }

    fn definition(&mut self, r: Record) -> Checked<(Kind, Shape)> {
        if let Some(reason) = r.problem {
            return Err(reason);
        }
        if r.declaration {
            return Err("forward declaration");
        }
        let size = r
            .size
            .filter(|n| (1..=MAX_TYPE_SIZE).contains(n))
            .ok_or("unknown or excessive byte size")?;
        if r.tag == Tag::Enum {
            let (signed, values) = r.enumeration.ok_or("unknown enumeration encoding")?;
            let align = self.abi.organization().size_alignment(size);
            if !matches!(size, 1 | 2 | 4 | 8) || r.alignment.is_some_and(|n| n != align) {
                return Err("unsupported enum layout");
            }
            return Ok((
                Kind::Enum {
                    size: size as u8,
                    signed,
                    values,
                },
                Shape {
                    layout: Layout { size, align },
                    depth: 1,
                    integer: true,
                },
            ));
        }
        if r.members.is_empty() || r.members.len() > MAX_FIELDS {
            return Err("missing or excessive fields");
        }
        let mut fields = Vec::with_capacity(r.members.len());
        let mut spans = Vec::with_capacity(r.members.len());
        let mut names = BTreeSet::new();
        let mut align = 1;
        let mut requested = 1;
        let mut multiple = size;
        let mut depth = 1;
        for (i, mut member) in r.members.into_iter().enumerate() {
            if let Some(&Node::BitField { base, width, first }) = self.nodes.get(&member.ty) {
                member.ty = base;
                member.bits = Some(Bits::Low { first, width });
            }
            let (ty, shape) = self.ty(member.ty, 0)?;
            let shape = shape.ok_or("incomplete by-value member")?;
            if member.bytes.is_some_and(|n| n != shape.layout.size) {
                return Err("member byte size disagrees with its type");
            }
            depth = depth.max(shape.depth + 1);
            if depth > MAX_NESTING {
                return Err("excessive by-value nesting");
            }
            align = align.max(shape.layout.align);
            let name = identifier(
                &member.name,
                i as Id,
                MAX_FIELD_NAME,
                if member.base { "base" } else { "field" },
                &mut names,
            );
            let mut field = Field::new(&name, ty);
            if member.base {
                field.comment = "Non-virtual base subobject".into();
            } else if member.name != name {
                field.comment = format!("Original member {}", spelling(&member.name));
            }
            field.offset = member.offset;
            if let Some(n) = member.alignment {
                if !n.is_power_of_two()
                    || n > MAX_ALIGNMENT
                    || member.bits.is_some()
                    || !member.offset.is_multiple_of(n)
                {
                    return Err("invalid or unsupported member alignment");
                }
                field.align = Some(n);
                requested = requested.max(n);
            }
            let (start, width) = if let Some(bits) = member.bits {
                let (start, width) = bit_position(member.offset, bits, shape)?;
                field.offset = start / 8;
                field.bits = Some(BitField {
                    width,
                    first: (start % 8) as u8,
                });
                (start, u32::from(width))
            } else {
                // A naturally aligned short at +2 does not imply pack(2)
                // for a later pointer at +8. Only an actual *misalignment*
                // supplies evidence for a smaller packing limit.
                if !field.offset.is_multiple_of(shape.layout.align) {
                    multiple |= field.offset;
                }
                (
                    field
                        .offset
                        .checked_mul(8)
                        .ok_or("member offset overflow")?,
                    shape.layout.size * 8,
                )
            };
            let end = start
                .checked_add(width)
                .filter(|&n| n <= size * 8)
                .ok_or("member exceeds the declared byte size")?;
            spans.push((start, end));
            if r.tag == Tag::Union
                && (field.offset != 0 || field.bits.is_some_and(|b| b.first != 0))
            {
                return Err("nonzero union member offset");
            }
            fields.push(field);
        }
        if r.tag != Tag::Union {
            spans.sort_unstable();
            if spans.windows(2).any(|pair| pair[0].1 > pair[1].0) {
                return Err("overlapping members");
            }
        }
        fields.sort_by_key(|f| (f.offset, f.bits.map_or(0, |b| b.first)));
        let align = r
            .alignment
            .unwrap_or_else(|| requested.max(align.min(1 << multiple.trailing_zeros())));
        if !align.is_power_of_two()
            || align < requested
            || align > MAX_ALIGNMENT
            || !size.is_multiple_of(align)
        {
            return Err("inconsistent declared alignment");
        }
        let composite = Composite {
            packing: Packing::Disabled,
            alignment: Alignment::Explicit(align),
            size,
            fields,
            align_floor: 1,
        };
        let kind = if r.tag == Tag::Union {
            Kind::Union(composite)
        } else {
            Kind::Struct(composite)
        };
        Ok((
            kind,
            Shape {
                layout: Layout { size, align },
                depth,
                integer: false,
            },
        ))
    }
}

fn bit_position(offset: u32, bits: Bits, shape: Shape) -> Checked<(u32, u8)> {
    let storage = shape.layout.size;
    if !shape.integer || storage > 8 {
        return Err("non-integer bitfield type");
    }
    let base = offset.checked_mul(8).ok_or("bitfield offset overflow")?;
    let (start, width) = match bits {
        Bits::Absolute { start, width } => (start, width),
        Bits::Legacy { high, width, bytes } => {
            let storage = bytes.unwrap_or(storage);
            if storage == 0 || storage > 8 {
                return Err("unsupported legacy bitfield storage");
            }
            let first = storage
                .checked_mul(8)
                .and_then(|s| s.checked_sub(high))
                .and_then(|n| n.checked_sub(u32::from(width)))
                .ok_or("invalid legacy bit offset")?;
            (
                base.checked_add(first).ok_or("bitfield offset overflow")?,
                width,
            )
        }
        Bits::Low { first, width } => {
            if u32::from(first) + u32::from(width) > storage * 8 {
                return Err("invalid bit position");
            }
            (
                base.checked_add(u32::from(first))
                    .ok_or("bitfield offset overflow")?,
                width,
            )
        }
    };
    if width == 0 || width > MAX_BITFIELD_WIDTH || u32::from(width) > storage * 8 {
        return Err("invalid bitfield width");
    }
    Ok((start, width))
}
