//! Drafts have no mutable access to the live project. Validation, dependent
//! layouts, history and the storage limit are checked against the same copy.
use super::{Item, layout_view::Map};
use crate::type_store::{
    Abi, BuiltinId, CategoryId, Composite, Convention, EnumValue, Field, FunctionShape, Kind,
    OpaqueTag, RecordLayout, Ty, TypeId, TypeRecord, TypeRef, TypeStore, history::ProjectTypes,
};

#[derive(Clone, Copy, Debug)]
pub(super) enum New {
    Structure,
    Union,
    Enum,
    Typedef,
    Function,
    Opaque,
    Category,
}

impl New {
    pub(super) const ALL: [Self; 7] = [
        Self::Structure,
        Self::Union,
        Self::Enum,
        Self::Typedef,
        Self::Function,
        Self::Opaque,
        Self::Category,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Structure => "Structure",
            Self::Union => "Union",
            Self::Enum => "Enum",
            Self::Typedef => "Typedef",
            Self::Function => "Function",
            Self::Opaque => "Opaque",
            Self::Category => "Category",
        }
    }

    pub(super) fn create(self, store: &TypeStore, category: CategoryId) -> Draft {
        let base = format!("New{}", self.label());
        let folders = matches!(self, Self::Category).then(|| {
            store
                .categories()
                .filter(|c| c.parent == category)
                .map(|c| c.name.as_str())
                .collect::<std::collections::HashSet<_>>()
        });
        let exists = |name: &str| match &folders {
            Some(names) => names.contains(name),
            None => store.find(category, name).is_some(),
        };
        let mut name = base.clone();
        for suffix in 2.. {
            if !exists(&name) {
                break;
            }
            name = format!("{base}{suffix}");
        }
        let word = Ty::builtin(BuiltinId::UInt32);
        let composite = || Composite::packed(vec![Field::new("field_0", word.clone())]);
        let kind = match self {
            Self::Structure => Kind::Struct(composite()),
            Self::Union => Kind::Union(composite()),
            Self::Enum => Kind::Enum {
                size: 4,
                signed: true,
                values: vec![EnumValue {
                    name: "VALUE_0".into(),
                    value: 0,
                }],
            },
            Self::Typedef => Kind::typedef(word),
            Self::Function => Kind::FunctionDef(FunctionShape {
                ret: Ty::builtin(BuiltinId::Void),
                params: vec![],
                convention: Convention::Default,
                varargs: false,
            }),
            Self::Opaque => Kind::Opaque(OpaqueTag::Struct),
            Self::Category => {
                return Draft::Category {
                    id: None,
                    parent: category,
                    name,
                };
            }
        };
        let mut record = TypeRecord::new(&name, kind);
        record.category = category;
        // A self pointer can be formed before the first Apply. Stale drafts
        // cannot be adopted against a different snapshot.
        record.id = store.next_type_id();
        Draft::Record(Box::new(record))
    }
}

#[derive(Clone)]
pub(super) enum Draft {
    Home,
    Builtin(BuiltinId),
    Category {
        id: Option<CategoryId>,
        parent: CategoryId,
        name: String,
    },
    Record(Box<TypeRecord>),
}

impl Draft {
    pub(super) fn load(store: &TypeStore, item: Item) -> Self {
        match item {
            Item::Folder(id) => store.category(id).map_or(Self::Home, |c| Self::Category {
                id: Some(id),
                parent: c.parent,
                name: c.name.clone(),
            }),
            Item::Builtin(id) => Self::Builtin(id),
            Item::Record(id) => store
                .get(id)
                .map_or(Self::Home, |r| Self::Record(Box::new(r.clone()))),
        }
    }

    pub(super) fn item(&self) -> Option<Item> {
        match self {
            Self::Home => Some(Item::ROOT),
            Self::Builtin(id) => Some(Item::Builtin(*id)),
            Self::Category { id, .. } => id.map(Item::Folder),
            Self::Record(r) => Some(Item::Record(r.id)),
        }
    }

    pub(super) fn category(&self) -> CategoryId {
        match self {
            Self::Record(r) => r.category,
            Self::Category { id, parent, .. } => id.unwrap_or(*parent),
            _ => CategoryId::ROOT,
        }
    }

    pub(super) fn name(&self) -> &str {
        match self {
            Self::Category { name, .. } => name,
            Self::Record(r) => &r.name,
            Self::Home => "Project",
            Self::Builtin(b) => b.name(),
        }
    }

    fn stage(self, types: &mut ProjectTypes, abi: Abi) -> Result<Item, String> {
        let id = match self {
            Self::Record(mut record) => {
                let id = record.id;
                if let Some(old) = types.store().get(id) {
                    if old.name != record.name {
                        record.conflict_base = None;
                    }
                    // replace bumps a revision, even if a user typed then
                    // removed a character. Leave history intact for a no-op.
                    if old != record.as_ref() {
                        types.commit(abi, |edit| edit.replace(*record))?;
                    }
                } else if id == types.store().next_type_id() {
                    types.commit(abi, |edit| edit.insert(*record))?;
                } else {
                    return Err("This type no longer exists".into());
                }
                return Ok(Item::Record(id));
            }
            Self::Category {
                id: Some(id),
                parent,
                name,
            } => {
                types.commit(abi, |edit| edit.update_category(id, parent, &name))?;
                id
            }
            Self::Category {
                id: None,
                parent,
                name,
            } => {
                types
                    .commit(abi, |edit| edit.add_category(parent, &name))?
                    .0
            }
            _ => return Err("Select a project type or category".into()),
        };
        Ok(Item::Folder(id))
    }
}

pub(super) enum Change {
    Edit(Draft),
    Assign(Box<super::assignment::Change>),
    Delete(Item),
    Undo(Item),
    Redo(Item),
}

pub(super) struct Preview {
    pub layout: RecordLayout,
    pub map: Option<Map>,
}

pub(super) struct Prepared {
    pub types: ProjectTypes,
    pub selected: Item,
    pub preview: Option<Preview>,
    pub links: super::links::Links,
    pub index: Option<super::browser::Index>,
}

impl Change {
    pub(super) fn prepare(self, mut types: ProjectTypes, abi: Abi) -> Result<Prepared, String> {
        // Most field edits leave the browser unchanged. Rebuild its sorted
        // index on this worker only for changes to the tree or kind labels.
        let reindex = match &self {
            Self::Assign(_) => false,
            Self::Edit(Draft::Record(r)) => types.store().get(r.id).is_none_or(|old| {
                r.name != old.name
                    || r.category != old.category
                    || std::mem::discriminant(&r.kind) != std::mem::discriminant(&old.kind)
            }),
            _ => true,
        };
        let selected = match self {
            Self::Edit(draft) => draft.stage(&mut types, abi)?,
            Self::Assign(change) => {
                types.commit(abi, |edit| change.apply(edit))?;
                Item::ROOT
            }
            Self::Delete(item) => {
                let (parent, _) = types.commit(abi, |edit| match item {
                    Item::Record(id) => {
                        if let Some(user) = edit.store().records().find(|r| r.id != id && r.refers_to(id)) {
                            return Err(format!("Referenced by {}. Change its definition before deleting this type.", user.name));
                        }
                        Ok(edit.remove(id)?.category)
                    }
                    Item::Folder(id) => {
                        let parent = edit.store().category(id).ok_or("Unknown category")?.parent;
                        edit.remove_category(id)?;
                        Ok(parent)
                    }
                    Item::Builtin(_) => Err("Built-in types are read-only".into()),
                })?;
                Item::Folder(parent)
            }
            Self::Undo(selection) => {
                types.undo(abi)?;
                selection
            }
            Self::Redo(selection) => {
                types.redo(abi)?;
                selection
            }
        };
        Prepared::new(types, selected, abi, reindex)
    }
}

impl Prepared {
    pub(super) fn new(
        types: ProjectTypes,
        selected: Item,
        abi: Abi,
        reindex: bool,
    ) -> Result<Self, String> {
        let store = types.store();
        let selected = match selected {
            Item::Record(id) if store.get(id).is_none() => Item::ROOT,
            Item::Folder(id) if store.category(id).is_none() => Item::ROOT,
            item => item,
        };
        let (preview, links) = match selected {
            Item::Record(id) => (
                preview(store, abi, id)?,
                super::links::Links::new(store, id),
            ),
            _ => (None, Default::default()),
        };
        Ok(Prepared {
            index: reindex.then(|| super::browser::Index::new(store)),
            types,
            selected,
            preview,
            links,
        })
    }
}

fn preview(store: &TypeStore, abi: Abi, id: TypeId) -> Result<Option<Preview>, String> {
    let kind = &store.get(id).ok_or("Unknown type")?.kind;
    let layout = match store.layouts(abi).record(TypeRef::User(id)) {
        Ok(layout) => (*layout).clone(),
        // A validated alias of void, a function or an incomplete type also
        // has no object layout. It can still be used behind a pointer.
        Err(_)
            if matches!(
                kind,
                Kind::Opaque(_) | Kind::FunctionDef(_) | Kind::Typedef(_)
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let map = matches!(kind, Kind::Struct(_) | Kind::Union(_))
        .then(|| Map::new(&layout, matches!(kind, Kind::Union(_))));
    Ok(Some(Preview { layout, map }))
}

#[cfg(test)]
mod tests;
