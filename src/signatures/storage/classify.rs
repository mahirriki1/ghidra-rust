//! Classify actual bytes of a validated C object. Never expand through a
//! pointer. Bound every visit, including repeated array elements and union
//! alternatives, across the complete batch of prototypes.
use super::Planner;
use crate::signatures::SignatureType;
use crate::type_store::{BuiltinId, Kind, MAX_NESTING, Ty, TypeRef};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(super) enum Class {
    #[default]
    Empty,
    Float,
    Integer,
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    Integer,
    Pointer,
    Float,
    Aggregate,
}

#[derive(Clone, Copy, Debug, Default)]
struct Members {
    // SysV merges all alternatives of each eightbyte, INTEGER dominating SSE.
    classes: [Class; 2],
    memory: bool,
    // AArch64 homogeneous floating aggregates have one contiguous base
    // type in one to four positions. Overlapping union members count once.
    float_width: Option<u32>,
    positions: u8,
    heterogeneous: bool,
    // RISC-V flattens at most two scalar fields, never union alternatives.
    fields: [Field; 2],
    count: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Field {
    pub class: Class,
    pub offset: u32,
    pub bytes: u32,
}

impl Members {
    fn add(&mut self, class: Class, offset: u32, bytes: u32, align: u32) -> Result<(), String> {
        if let Some(field) = self.fields.get_mut(self.count) {
            *field = Field {
                class,
                offset,
                bytes,
            };
        }
        self.count += 1;
        if !offset.is_multiple_of(align) {
            self.memory = true;
        }
        let end = offset
            .checked_add(bytes)
            .ok_or("Aggregate field offset overflow")?;
        for (i, slot) in self.classes.iter_mut().enumerate() {
            let start = i as u32 * 8;
            if offset < start + 8
                && end > start
                && (*slot == Class::Empty || class == Class::Integer)
            {
                *slot = class;
            }
        }
        if class == Class::Float
            && self.float_width.is_none_or(|n| n == bytes)
            && offset.is_multiple_of(bytes)
            && offset / bytes < 4
        {
            self.float_width = Some(bytes);
            self.positions |= 1 << (offset / bytes);
        } else {
            self.heterogeneous = true;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Value {
    pub size: u32,
    pub align: u32,
    shape: Shape,
    members: Members,
}

impl Value {
    pub(super) fn aggregate(&self) -> bool {
        matches!(self.shape, Shape::Aggregate)
    }
    pub(super) fn float(&self) -> bool {
        matches!(self.shape, Shape::Float)
    }
    pub(super) fn is_pointer(&self) -> bool {
        matches!(self.shape, Shape::Pointer)
    }
    pub(super) fn flattened(&self) -> Option<&[Field]> {
        self.members.fields.get(..self.members.count)
    }
    pub(super) fn sysv(&self) -> Option<[Class; 2]> {
        (self.size <= 16 && !self.members.memory).then_some(self.members.classes)
    }
    pub(super) fn hfa_width(&self) -> Option<u32> {
        let width = self.members.float_width?;
        let count = self.members.positions.count_ones();
        (!self.members.heterogeneous
            && count * width == self.size
            && self.members.positions == (1 << count) - 1)
            .then_some(width)
    }
}

impl Planner<'_> {
    pub(super) fn value(&mut self, signature: SignatureType) -> Result<Value, String> {
        if signature.is_void() {
            return Ok(Value {
                size: 0,
                align: 1,
                shape: Shape::Integer,
                members: Members::default(),
            });
        }
        let ty = signature.ty();
        let layout = self.layouts.of(&ty)?;
        if layout.size == 0 || layout.align > 16 {
            return Err(
                "Empty objects and alignments over 16 bytes are unsupported by value".into(),
            );
        }
        let mut members = Members::default();
        let shape = self.walk(&ty, 0, &mut members, 0, false)?;
        Ok(Value {
            size: layout.size,
            align: layout.align,
            shape,
            members,
        })
    }

    fn walk(
        &mut self,
        ty: &Ty,
        offset: u32,
        members: &mut Members,
        depth: usize,
        in_record: bool,
    ) -> Result<Shape, String> {
        if depth >= MAX_NESTING {
            return Err("Signature type nesting limit reached".into());
        }
        self.work = self
            .work
            .checked_sub(1)
            .ok_or("Signature ABI expansion limit reached")?;
        let org = self.layouts.abi().organization();
        match ty {
            Ty::Pointer { size, .. } => {
                let bytes = org.pointer_size();
                if size.is_some_and(|s| u32::from(s) != bytes) {
                    return Err("Only native-width pointer storage is supported".into());
                }
                members.add(Class::Integer, offset, bytes, bytes)?;
                Ok(Shape::Pointer)
            }
            Ty::Ref(TypeRef::Builtin(id)) => {
                use BuiltinId::*;
                let layout = id
                    .layout(org)
                    .ok_or("Void is only supported as a return or pointee")?;
                let (class, shape) = match id {
                    Float | Double => (Class::Float, Shape::Float),
                    LongDouble
                        if matches!(
                            org.abi(),
                            crate::type_store::Abi::Riscv32D | crate::type_store::Abi::Riscv64D
                        ) =>
                    {
                        (Class::Float, Shape::Float)
                    }
                    LongDouble => {
                        return Err("Extended floating-point storage is unsupported".into());
                    }
                    Undefined1 | Undefined2 | Undefined4 | Undefined8 => {
                        return Err("Choose a concrete type instead of undefined storage".into());
                    }
                    _ => (Class::Integer, Shape::Integer),
                };
                members.add(class, offset, layout.size, layout.align)?;
                Ok(shape)
            }
            Ty::Ref(reference) => {
                let (_, record) = self
                    .types
                    .store()
                    .resolver()
                    .resolve(*reference)
                    .ok_or("Missing project type")?;
                match &record.kind {
                    Kind::Typedef(alias) => {
                        self.walk(&alias.ty, offset, members, depth + 1, in_record)
                    }
                    Kind::Enum { size, .. } => {
                        let bytes = u32::from(*size);
                        members.add(Class::Integer, offset, bytes, org.size_alignment(bytes))?;
                        Ok(Shape::Integer)
                    }
                    Kind::Struct(c) | Kind::Union(c) => {
                        if matches!(record.kind, Kind::Union(_)) {
                            members.count = 3;
                        }
                        let layout = self.layouts.record(*reference)?;
                        if layout.flexible || c.fields.is_empty() {
                            return Err("Flexible and empty aggregates require a pointer".into());
                        }
                        for (field, position) in c.fields.iter().zip(&layout.members) {
                            if field.bits.is_some() {
                                return Err(
                                    "Aggregates containing bitfields require a pointer".into()
                                );
                            }
                            let position =
                                position.as_ref().ok_or("Field without fixed storage")?;
                            let start = offset
                                .checked_add(position.offset)
                                .ok_or("Field offset overflow")?;
                            self.walk(&field.ty, start, members, depth + 1, true)?;
                        }
                        Ok(Shape::Aggregate)
                    }
                    Kind::Opaque(_) | Kind::FunctionDef(_) => {
                        Err("Incomplete and function types require a pointer".into())
                    }
                }
            }
            Ty::Array { element, count } => {
                if !in_record {
                    return Err("Array parameters and results require a pointer".into());
                }
                let stride = self.layouts.of(element)?.size;
                for index in 0..*count {
                    let start = stride
                        .checked_mul(index)
                        .and_then(|n| offset.checked_add(n))
                        .ok_or("Array offset overflow")?;
                    self.walk(element, start, members, depth + 1, true)?;
                }
                Ok(Shape::Aggregate)
            }
            Ty::Function(_) => Err("Function parameters must be adjusted to pointers".into()),
        }
    }
}
