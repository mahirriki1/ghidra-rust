//! Member boundaries of a project data definition. The type store indexes
//! placements by offset at validation time, including explicitly padded
//! layouts. A row lookup never evaluates a layout or enumerates elements.
use crate::type_store::{
    Composite, Kind, MAX_NESTING, Placement, RecordLayout, Ty, TypeRef, TypeStore,
};

pub(crate) fn unalias<'a>(store: &'a TypeStore, mut ty: &'a Ty) -> &'a Ty {
    for _ in 0..MAX_NESTING {
        let Ty::Ref(TypeRef::User(id)) = ty else {
            break;
        };
        let Some(Kind::Typedef(alias)) = store.get(*id).map(|r| &r.kind) else {
            break;
        };
        ty = &alias.ty;
    }
    ty
}

/// Resolve only the requested slot, one division per dimension. Stop at
/// the leaf (including a record's tail padding) and preserve named aliases.
pub(crate) fn array_element<'a>(
    store: &'a TypeStore,
    mut ty: &'a Ty,
    mut size: u32,
    mut offset: u32,
    mut index: impl FnMut(u32),
) -> Option<(&'a Ty, u32)> {
    if offset >= size {
        return None;
    }
    for depth in 0..MAX_NESTING {
        let Ty::Array { element, count } = unalias(store, ty) else {
            return (depth != 0).then_some((ty, size));
        };
        if *count == 0 || !size.is_multiple_of(*count) {
            return None;
        }
        size /= count;
        index(offset / size);
        offset %= size;
        ty = element;
    }
    None
}

#[derive(Clone, Copy)]
pub(crate) enum Members<'a> {
    Array {
        element: &'a Ty,
        stride: u32,
    },
    Fields {
        record: &'a Composite,
        layout: &'a RecordLayout,
        order: &'a [usize],
        union: bool,
    },
}

impl<'a> Members<'a> {
    pub(crate) fn new(store: &'a TypeStore, ty: &'a Ty, size: u32) -> Option<Self> {
        match unalias(store, ty) {
            Ty::Array { .. } => {
                let (element, stride) = array_element(store, ty, size, 0, |_| {})?;
                Some(Self::Array { element, stride })
            }
            Ty::Ref(TypeRef::User(id)) => {
                let kind = &store.get(*id)?.kind;
                let (Kind::Struct(record) | Kind::Union(record)) = kind else {
                    return None;
                };
                Some(Self::Fields {
                    record,
                    layout: store.memory_layout(*id)?,
                    order: store.memory_members(*id)?,
                    union: matches!(kind, Kind::Union(_)),
                })
            }
            _ => None,
        }
    }

    /// A union is one span with several interpretations shown together in
    /// the tooltip. Empty records have no storage-bearing member to show.
    pub(crate) fn expandable(self) -> bool {
        match self {
            Self::Array { .. } => true,
            Self::Fields { union, order, .. } => !union && !order.is_empty(),
        }
    }

    /// The storage covered by a field group or element, or the intervening
    /// padding. Several bitfields can start in one byte. A later group can
    /// share the final byte of the preceding storage unit.
    pub(crate) fn part(self, offset: u32) -> (u32, u32, &'a [usize]) {
        let (layout, order, union) = match self {
            Self::Array { stride, .. } => {
                let start = offset / stride * stride;
                return (start, start + stride, &[]);
            }
            Self::Fields {
                layout,
                order,
                union,
                ..
            } => (layout, order, union),
        };
        let size = layout.layout.size;
        if union {
            return (0, size, order);
        }
        let slot = |i: usize| -> Placement { layout.members[i].expect("indexed placement") };
        let right = order.partition_point(|&i| slot(i).offset <= offset);
        let next = order.get(right).map_or(size, |&i| slot(i).offset);
        if right == 0 {
            return (0, next, &[]);
        }
        let start = slot(order[right - 1]).offset;
        let left = order[..right].partition_point(|&i| slot(i).offset < start);
        let group = &order[left..right];
        // At most eight positive-width, non-overlapping fields start
        // in the same byte of a structure.
        let end = group.iter().fold(start, |end, &i| {
            let p = slot(i);
            end.max(p.offset + p.length)
        });
        if offset < end {
            (start, end.min(next), group)
        } else {
            (end, next, &[])
        }
    }

    pub(super) fn clip(self, base: u64, address: u64, (start, end): (u64, u64)) -> (u64, u64) {
        let (low, high, _) = self.part((address - base) as u32);
        (
            start.max(base + u64::from(low)),
            end.min(base + u64::from(high)),
        )
    }
}
