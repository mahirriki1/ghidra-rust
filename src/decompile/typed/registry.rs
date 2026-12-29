//! Convert checked project layouts to the engine's arena on demand. The
//! factory's C parser cannot represent manual offsets or ABI pack settings.
//! Its public binary type decoder can, using field records constructed here
//! from already validated placements. No project bytes reach that decoder.
use crate::type_store::{
    Abi, BuiltinId, Composite, FunctionShape, Kind, Layout, Layouts, MAX_FIELDS, MAX_NESTING,
    MAX_TYPE_SIZE, OpaqueTag, Ty, TypeId, TypeRecord, TypeRef, TypeStore,
};
use ghidra_decompiler::{
    address::ATTRIB_FIRST,
    architecture::Architecture,
    error::{Error, Result},
    fspec::PrototypePieces,
    marshal::{
        ATTRIB_ID, ATTRIB_METATYPE, ATTRIB_NAME, ATTRIB_OFFSET, ATTRIB_SIZE, ATTRIB_VALUE,
        ELEM_VAL, Encoder, PackedDecode, PackedEncode,
    },
    types::{
        ATTRIB_ALIGNMENT, ELEM_BITFIELD, ELEM_TYPE, TypeFactory, TypeField, TypeId as EngineId,
        TypeMetatype as Meta, types_of,
    },
};
use std::collections::{BTreeMap, BTreeSet};

// Bound the cost of factory insertion and type copies. An engine typedef
// clones its base, so aliases of large composites also consume this budget.
const MAX_WORK: usize = MAX_FIELDS * 16;

/// Type order compares an array's element type once. ABI classification
/// instead expands every element before combining union alternatives.
#[derive(Clone, Copy)]
struct Expansion {
    comparison: usize,
    abi: usize,
}

impl Expansion {
    const LEAF: Self = Self {
        comparison: 1,
        abi: 1,
    };
}

/// The assignment and prototype frames share one arena, identity map and
/// import budget. Only keep these between frames, never a borrowed layout.
pub(crate) struct Cache {
    done: BTreeMap<TypeId, Result<EngineId>>,
    expansions: BTreeMap<TypeId, Expansion>,
    work: usize,
}

pub(crate) struct Registry<'a> {
    store: &'a TypeStore,
    layouts: Layouts<'a>,
    done: BTreeMap<TypeId, Result<EngineId>>,
    expansions: BTreeMap<TypeId, Expansion>,
    parent: Option<TypeId>,
    dependents: BTreeMap<TypeId, Vec<TypeId>>,
    work: usize,
}

fn error(message: &str) -> Error {
    Error::Lowlevel(message.to_owned())
}

impl<'a> Registry<'a> {
    pub(crate) fn new(store: &'a TypeStore, abi: Abi) -> Self {
        Self {
            store,
            layouts: store.layouts(abi),
            done: BTreeMap::new(),
            expansions: BTreeMap::new(),
            parent: None,
            dependents: BTreeMap::new(),
            work: MAX_WORK,
        }
    }

    pub(crate) fn resume(store: &'a TypeStore, abi: Abi, cache: Cache) -> Self {
        Self {
            done: cache.done,
            expansions: cache.expansions,
            work: cache.work,
            ..Self::new(store, abi)
        }
    }

    pub(super) fn finish(self) -> Cache {
        Cache {
            done: self.done,
            expansions: self.expansions,
            work: self.work,
        }
    }

    /// The engine treats an unknown scalar's type lock as a size hint and
    /// can replace its type during analysis, even on a shared global symbol.
    /// Undefined members, array elements and pointees do not have that lock.
    pub(crate) fn assignment(
        &mut self,
        arch: &mut Architecture,
        ty: &Ty,
    ) -> std::result::Result<EngineId, String> {
        let id = self.object(arch, ty)?;
        if types_of(arch).get(id).get_metatype() == Meta::Unknown {
            return Err("the engine treats undefined scalar types as size hints".into());
        }
        Ok(id)
    }

    /// A failed conversion is specific to this application. Never substitute
    /// an engine type of a different width or expose unbounded engine errors.
    pub(super) fn object(
        &mut self,
        arch: &mut Architecture,
        ty: &Ty,
    ) -> std::result::Result<EngineId, String> {
        let layout = self
            .layouts
            .of(ty)
            .map_err(|_| "invalid object layout".to_string())?;
        let result = self.lower(arch, ty, 0);
        self.dependents.clear();
        let id = result.map_err(|e| {
            let message = e.explain();
            message
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(116)
                .collect::<String>()
        })?;
        if types_of(arch).get(id).get_size() != layout.size as i32 {
            return Err("engine and project disagree on storage width".into());
        }
        Ok(id)
    }

    fn charge(&mut self, cost: usize) -> Result<()> {
        self.work = self
            .work
            .checked_sub(cost)
            .ok_or_else(|| error("engine type import limit reached"))?;
        Ok(())
    }

    /// A child may already have completed using a provisional parent tag.
    /// Invalidate only cached records that depend on a failed definition.
    /// Each charged reference contributes at most one edge for this import.
    fn invalidate_dependents(&mut self, failed: TypeId) {
        let mut pending = vec![failed];
        while let Some(id) = pending.pop() {
            let Some(parents) = self.dependents.remove(&id) else {
                continue;
            };
            for parent in parents {
                if let Some(result) = self.done.get_mut(&parent)
                    && result.is_ok()
                {
                    *result = Err(error("a referenced project type could not be imported"));
                    pending.push(parent);
                }
            }
        }
    }

    fn lower(&mut self, arch: &mut Architecture, ty: &Ty, depth: usize) -> Result<EngineId> {
        if depth >= MAX_NESTING {
            return Err(error("engine type nesting limit reached"));
        }
        self.charge(1)?;
        match ty {
            Ty::Ref(TypeRef::Builtin(id)) => self.builtin(arch, *id),
            Ty::Ref(reference) => {
                let (TypeRef::User(id), record) = self
                    .store
                    .resolver()
                    .resolve(*reference)
                    .ok_or_else(|| error("missing project type"))?
                else {
                    return Err(error("unavailable archive type"));
                };
                if let Some(parent) = self.parent {
                    self.dependents.entry(id).or_default().push(parent);
                }
                if let Some(result) = self.done.get(&id) {
                    return result.clone();
                }
                // A recursive record can point to its own typedef. In that
                // case a second visit to the alias now reaches the provisional
                // tag. Cycles without a tag stop at the nesting limit.
                let parent = self.parent.replace(id);
                let result = self.record(arch, record, depth + 1);
                self.parent = parent;
                self.done.insert(id, result.clone());
                if result.is_err() {
                    self.invalidate_dependents(id);
                }
                result
            }
            Ty::Pointer { to, size } => {
                let base = self.lower(arch, to, depth + 1)?;
                let width = size
                    .map(u32::from)
                    .unwrap_or_else(|| self.layouts.abi().organization().pointer_size());
                arch.types_mut()?.get_type_pointer(width as i32, base, 1)
            }
            Ty::Array { element, count } => {
                let base = self.lower(arch, element, depth + 1)?;
                let stride = types_of(arch).get(base).get_align_size();
                if stride <= 0 || *count == 0 || *count > MAX_TYPE_SIZE / stride as u32 {
                    return Err(error("unsupported array stride"));
                }
                arch.types_mut()?.get_type_array(*count as i32, base)
            }
            Ty::Function(shape) => self.function(arch, shape, depth + 1),
        }
    }

    fn builtin(&self, arch: &mut Architecture, id: BuiltinId) -> Result<EngineId> {
        use BuiltinId::*;
        let types = arch.types_mut()?;
        let Some(layout) = id.layout(self.layouts.abi().organization()) else {
            return types.get_type_void();
        };
        let size = layout.size;
        // The engine has native 10- and 16-byte extended float entries.
        // i386 SysV stores the same value in a 12-byte object. Preserve
        // that full storage width instead of falling back to a byte array.
        if id == LongDouble && size == 12 {
            return decode(
                arch,
                type_header((1 << 32) + id as u64, id.name(), "float", layout),
            );
        }
        let meta = match id {
            Bool => Meta::Bool,
            Float | Double | LongDouble => Meta::Float,
            Undefined1 | Undefined2 | Undefined4 | Undefined8 => Meta::Unknown,
            UInt | UShort | UChar | ULong | ULongLong | UInt8 | UInt16 | UInt32 | UInt64
            | UIntPtr => Meta::Uint,
            WChar if size == 2 => Meta::Uint,
            _ => Meta::Int,
        };
        let size = size as i32;
        let base = match id {
            Char => types.get_type_char(1)?,
            _ => types.get_base_no_char(size, meta)?,
        };
        let original = types.get(base);
        if original.get_size() != size || original.get_metatype() != meta {
            return Err(error("unsupported primitive type width"));
        }
        if original.get_name() == id.name() {
            return Ok(base);
        }
        // Project identities use the low half of the id space. The engine
        // reserves the high two bits for its own hash-derived type ids.
        types.get_typedef(base, id.name(), (1 << 32) + id as u64, 0)
    }

    fn record(
        &mut self,
        arch: &mut Architecture,
        record: &'a TypeRecord,
        depth: usize,
    ) -> Result<EngineId> {
        let id = u64::from(record.id.0);
        match &record.kind {
            Kind::Struct(c) | Kind::Union(c) => self.composite(arch, record, c, depth),
            Kind::Enum {
                size,
                signed,
                values,
            } => {
                self.charge(values.len())?;
                let meta = if *signed { "enum_int" } else { "enum_uint" };
                let mut out = header(
                    record,
                    meta,
                    Layout {
                        size: u32::from(*size),
                        align: self
                            .layouts
                            .abi()
                            .organization()
                            .size_alignment(u32::from(*size)),
                    },
                );
                for value in values {
                    out.open_element(ELEM_VAL);
                    out.write_string(ATTRIB_NAME, &value.name);
                    out.write_signed_integer(ATTRIB_VALUE, value.value);
                    out.close_element(ELEM_VAL);
                }
                decode(arch, out)
            }
            Kind::Opaque(tag) => {
                // Forward declarations are legal only behind pointers. Give
                // them a nonzero placeholder without claiming a field layout.
                let meta = if *tag == OpaqueTag::Union {
                    "union"
                } else {
                    "struct"
                };
                decode(arch, header(record, meta, Layout { size: 1, align: 1 }))
            }
            Kind::Typedef(alias) => {
                let base = self.lower(arch, &alias.ty, depth)?;
                if let Some(result) = self.done.get(&record.id) {
                    return result.clone();
                }
                self.charge(self.typedef_cost(&alias.ty)?)?;
                arch.types_mut()?.get_typedef(base, &record.name, id, 0)
            }
            Kind::FunctionDef(shape) => {
                let base = self.function(arch, shape, depth)?;
                arch.types_mut()?.get_typedef(base, &record.name, id, 0)
            }
        }
    }

    /// Count the complete project definition. An incomplete engine tag has
    /// zero fields now but the factory copies all of them into each alias
    /// once the recursive record is completed.
    fn typedef_cost(&self, mut ty: &'a Ty) -> Result<usize> {
        for _ in 0..MAX_NESTING {
            let Ty::Ref(r) = ty else {
                return Ok(match ty {
                    Ty::Function(f) => f.params.len() + 1,
                    _ => 1,
                });
            };
            let Some((_, record)) = self.store.resolver().resolve(*r) else {
                return Ok(1);
            };
            match &record.kind {
                Kind::Struct(c) | Kind::Union(c) => return Ok(c.fields.len() + 1),
                Kind::Enum { values, .. } => return Ok(values.len() + 1),
                Kind::Typedef(alias) => ty = &alias.ty,
                Kind::FunctionDef(f) => return Ok(f.params.len() + 1),
                Kind::Opaque(_) => return Ok(1),
            }
        }
        Err(error("engine alias nesting limit reached"))
    }

    /// Recursive comparison and ABI classification may visit every union
    /// alternative. A small shared record graph can therefore cost much
    /// more than its byte size or number of unique types.
    /// Memoize the cost of each record but count every use by value. Pointers
    /// stop the walk, including pointers to recursive tags and callbacks.
    fn expansion(&mut self, ty: &Ty, depth: usize) -> Result<Expansion> {
        if depth >= MAX_NESTING {
            return Err(error("engine type nesting limit reached"));
        }
        match ty {
            Ty::Array { element, count } if *count != 0 => {
                let element = self.expansion(element, depth + 1)?;
                Ok(Expansion {
                    comparison: element.comparison.saturating_add(1),
                    abi: element
                        .abi
                        .saturating_mul(*count as usize)
                        .saturating_add(1),
                })
            }
            Ty::Ref(TypeRef::User(id)) => {
                if let Some(cost) = self.expansions.get(id) {
                    return Ok(*cost);
                }
                let record = self
                    .store
                    .get(*id)
                    .ok_or_else(|| error("missing project type"))?;
                let cost = match &record.kind {
                    Kind::Struct(c) | Kind::Union(c) => {
                        let mut cost = Expansion::LEAF;
                        for field in &c.fields {
                            let child = self.expansion(&field.ty, depth + 1)?;
                            cost.comparison = cost.comparison.saturating_add(child.comparison);
                            cost.abi = cost.abi.saturating_add(child.abi);
                        }
                        cost
                    }
                    Kind::Typedef(alias) => self.expansion(&alias.ty, depth + 1)?,
                    _ => Expansion::LEAF,
                };
                self.expansions.insert(*id, cost);
                Ok(cost)
            }
            _ => Ok(Expansion::LEAF),
        }
    }

    fn function(
        &mut self,
        arch: &mut Architecture,
        shape: &FunctionShape,
        depth: usize,
    ) -> Result<EngineId> {
        let abi = self.layouts.abi();
        let model = crate::signatures::CallingConvention::declared(shape.convention, abi)
            .and_then(|cc| cc.model(abi))
            .map_err(Error::Lowlevel)?;
        let model = arch
            .get_model(model)
            .ok_or_else(|| error("unsupported calling convention"))?;
        let outtype = self.lower(arch, &shape.ret, depth)?;
        let intypes = shape
            .params
            .iter()
            .map(|p| self.lower(arch, &p.ty, depth))
            .collect::<Result<Vec<_>>>()?;
        let mut cost = self.expansion(&shape.ret, 0)?.abi;
        for param in &shape.params {
            cost = cost.saturating_add(self.expansion(&param.ty, 0)?.abi);
        }
        self.charge(cost)
            .map_err(|_| error("callback ABI expansion exceeds the engine type import limit"))?;
        let pieces = PrototypePieces {
            model: Some(model),
            name: String::new(),
            outtype: Some(outtype),
            intypes,
            innames: shape.params.iter().map(|p| p.name.clone()).collect(),
            first_var_arg_slot: if shape.varargs {
                shape.params.len() as i32
            } else {
                -1
            },
        };
        TypeFactory::get_type_code_proto(arch, &pieces)
    }

    fn composite(
        &mut self,
        arch: &mut Architecture,
        record: &'a TypeRecord,
        c: &'a Composite,
        depth: usize,
    ) -> Result<EngineId> {
        let layout = self
            .layouts
            .record(TypeRef::User(record.id))
            .map_err(Error::Lowlevel)?;
        let union = matches!(record.kind, Kind::Union(_));
        if union && c.fields.iter().any(|f| f.bits.is_some()) {
            return Err(error("engine cannot represent union bitfields"));
        }
        // This limit is per definition. A shared child does not consume
        // the remaining factory import budget once per parent.
        if self.expansion(&Ty::user(record.id), 0)?.comparison > MAX_WORK {
            return Err(error(
                "aggregate comparison exceeds the engine type import limit",
            ));
        }
        let meta = if union { "union" } else { "struct" };
        // Allocate identity before children. The factory completes this same
        // tag below, preserving pointers, including recursive declarations.
        let stub = decode(arch, header(record, meta, layout.layout))?;
        self.done.insert(record.id, Ok(stub));
        let mut out = header(record, meta, layout.layout);
        let mut order = layout
            .members
            .iter()
            .enumerate()
            .filter_map(|(i, p)| Some((i, p.as_ref()?)))
            .collect::<Vec<_>>();
        order.sort_by_key(|(_, p)| (p.offset, p.first_bit));
        let names: BTreeSet<_> = c.fields.iter().map(|field| field.name.as_str()).collect();
        let mut anonymous = 0;
        let mut expected = 0;
        for (i, pos) in order {
            let field = &c.fields[i];
            if matches!(field.ty, Ty::Array { count: 0, .. }) {
                // A flexible tail occupies no bytes in the applied object.
                continue;
            }
            let tp = self.lower(arch, &field.ty, depth)?;
            let name = if field.name.is_empty() {
                loop {
                    let name = format!("__anonymous_{anonymous}");
                    anonymous += 1;
                    if !names.contains(name.as_str()) {
                        break name;
                    }
                }
            } else {
                field.name.clone()
            };
            let offset = pos.offset as i32;
            if let Some(bits) = field.bits {
                // TypeBitField::encode omits the declaration id required
                // by TypeBitField::decode in this engine revision.
                out.open_element(ELEM_BITFIELD);
                out.write_string(ATTRIB_NAME, &name);
                out.write_signed_integer(ATTRIB_ID, i as i64);
                out.write_signed_integer(ATTRIB_OFFSET, i64::from(offset));
                out.write_signed_integer(ATTRIB_SIZE, i64::from(bits.width));
                out.write_signed_integer(ATTRIB_FIRST, i64::from(pos.first_bit));
                types_of(arch).get(tp).encode_ref(&mut out, arch)?;
                out.close_element(ELEM_BITFIELD);
            } else {
                let ident = if union { i as i32 } else { offset };
                TypeField::new(ident, offset, &name, tp).encode(&mut out, arch)?;
            }
            expected += 1;
        }
        let id = decode(arch, out)?;
        let dt = types_of(arch).get(id);
        let actual = dt.get_fields().len()
            + if union {
                0
            } else {
                dt.num_bit_fields() as usize
            };
        if id != stub || dt.get_size() != layout.layout.size as i32 || actual != expected {
            return Err(error("engine did not accept the complete record layout"));
        }
        Ok(id)
    }
}

fn header(record: &TypeRecord, meta: &str, layout: Layout) -> PackedEncode {
    type_header(u64::from(record.id.0), &record.name, meta, layout)
}

fn type_header(id: u64, name: &str, meta: &str, layout: Layout) -> PackedEncode {
    let mut out = PackedEncode::new();
    out.open_element(ELEM_TYPE);
    out.write_string(ATTRIB_NAME, name);
    out.write_unsigned_integer(ATTRIB_ID, id);
    out.write_signed_integer(ATTRIB_SIZE, i64::from(layout.size));
    out.write_signed_integer(ATTRIB_ALIGNMENT, i64::from(layout.align));
    out.write_string(ATTRIB_METATYPE, meta);
    out
}

fn decode(arch: &mut Architecture, mut out: PackedEncode) -> Result<EngineId> {
    out.close_element(ELEM_TYPE);
    let spaces = arch.manager.clone();
    let mut decode = PackedDecode::new(Some(&spaces));
    decode.end_ingest(Some(out.into_bytes()))?;
    TypeFactory::decode_type(arch, &mut decode)
}
