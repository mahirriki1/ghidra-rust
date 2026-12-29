//! Qualified type names and C declarator order for the desktop and headless API.
use super::{CategoryId, MAX_CATEGORY_DEPTH, Ty, TypeId, TypeRef, TypeStore};

impl TypeStore {
    pub(crate) fn describe_type(&self, ty: &Ty) -> String {
        describe(ty, self, None)
    }
}

pub(crate) type Current<'a> = Option<(TypeId, &'a str)>;

pub(crate) fn path(store: &TypeStore, mut id: CategoryId) -> String {
    let mut parts = Vec::new();
    while let Some(category) = store.category(id) {
        parts.push(category.name.as_str());
        if parts.len() == MAX_CATEGORY_DEPTH {
            break;
        }
        id = category.parent;
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

pub(crate) fn label(r: TypeRef, store: &TypeStore, current: Current<'_>) -> (String, String) {
    match r {
        TypeRef::Builtin(id) => (id.name().into(), "Built-in".into()),
        TypeRef::User(id) => {
            if let Some((_, name)) = current.filter(|(draft, _)| *draft == id) {
                let name = if name.is_empty() { "(unnamed)" } else { name };
                (name.into(), "This type".into())
            } else if let Some(record) = store.get(id) {
                (record.name.clone(), path(store, record.category))
            } else {
                (format!("#{}", id.0), "Unknown type".into())
            }
        }
        TypeRef::Archive(a) => (format!("{}:{:#x}", a.slot, a.key), "Archive".into()),
    }
}

/// C abstract declarator order. For example, T*[2] is an array of pointers
/// while T(*)[2] is a pointer to an array. An explicit pointer width is in bits.
pub(crate) fn describe(mut ty: &Ty, store: &TypeStore, current: Current<'_>) -> String {
    let mut suffix = String::new();
    loop {
        match ty {
            Ty::Pointer { to, size } => {
                if let Some(bytes) = size {
                    suffix.insert_str(0, &format!("*{}", u16::from(*bytes) * 8));
                } else {
                    suffix.insert(0, '*');
                }
                ty = to;
            }
            Ty::Array { count, element } => {
                if suffix.starts_with('*') {
                    suffix = format!("({suffix})");
                }
                suffix.push('[');
                if *count > 0 {
                    suffix.push_str(&count.to_string());
                }
                suffix.push(']');
                ty = element;
            }
            Ty::Ref(r) => {
                let (name, folder) = label(*r, store, current);
                return if folder.starts_with('/') {
                    format!("{}/{name}{suffix}", folder.trim_end_matches('/'))
                } else {
                    format!("{name}{suffix}")
                };
            }
            Ty::Function(_) => return format!("fn{suffix}"),
        }
    }
}
