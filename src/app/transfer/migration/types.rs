use super::{AtomicBool, BTreeMap, Element, Ordering};
use crate::{type_library::Catalog, type_store::*};

pub(super) fn builtin(name: &str) -> Option<BuiltinId> {
    use BuiltinId::*;
    Some(match name {
        "byte" => UInt8,
        "word" => UInt16,
        "dword" => UInt32,
        "qword" => UInt64,
        "unsigned int" => UInt,
        "unsigned char" => UChar,
        "unsigned short" => UShort,
        "unsigned long" => ULong,
        "long long" => LongLong,
        "unsigned long long" => ULongLong,
        "int8" => Int64,
        "int4" => Int32,
        "int2" => Int16,
        "int1" => Int8,
        "uint8" => UInt64,
        "uint4" => UInt32,
        "uint2" => UInt16,
        "uint1" => UInt8,
        "float4" => Float,
        "float8" => Double,
        _ => BuiltinId::from_name(name)?,
    })
}

pub(super) fn convention(name: &str) -> Result<Convention, String> {
    Ok(match name {
        "" | "default" | "__default" => Convention::Default,
        "__cdecl" => Convention::Cdecl,
        "__stdcall" => Convention::Stdcall,
        "__fastcall" => Convention::Fastcall,
        "__thiscall" => Convention::Thiscall,
        "__vectorcall" => Convention::Vectorcall,
        _ => return Err(format!("Unsupported convention {name}")),
    })
}

fn number(e: &Element, key: &str) -> Result<u32, String> {
    e.num(key)
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| format!("Invalid {} {key}", e.tag))
}

type Names = BTreeMap<(String, String), TypeId>;

fn resolve(e: &Element, names: &Names) -> Result<Ty, String> {
    if e.attrs.contains_key("UNSUPPORTED") {
        return Err(e.get("UNSUPPORTED").into());
    }
    let mut text = e.get("DATATYPE").trim();
    let mut suffix = Vec::new();
    let ns = e.get("DATATYPE_NAMESPACE").trim_end_matches('/');
    if text.len() > 512 || ns.len() > 1024 {
        return Err("Oversized type name".into());
    }
    let mut ty = loop {
        if suffix.len() > 16 {
            return Err("Deep declarator".into());
        }
        if let Some(id) = names.get(&(ns.to_owned(), text.to_owned())) {
            break Ty::user(*id);
        }
        if let Some(base) = text.strip_suffix('*') {
            suffix.push(None);
            text = base.trim_end();
        } else if let Some((base, count)) = text.strip_suffix(']').and_then(|s| s.rsplit_once('['))
        {
            suffix.push(Some(
                count.parse::<u32>().map_err(|_| "Invalid array length")?,
            ));
            text = base.trim_end();
        } else if ns.is_empty()
            && let Some(id) = builtin(text)
        {
            break Ty::builtin(id);
        } else {
            return Err(format!("Unknown type {ns}/{text}"));
        }
    };
    for part in suffix.into_iter().rev() {
        ty = if let Some(n) = part {
            Ty::array(ty, n)
        } else {
            Ty::pointer(ty)
        };
    }
    Ok(ty)
}
fn definition(e: &Element, names: &Names) -> Result<Kind, String> {
    Ok(match e.tag.as_str() {
        "TYPE_DEF" => Kind::typedef(resolve(e, names)?),
        "STRUCTURE" | "UNION" => {
            let mut fields = vec![];
            for m in e.all("MEMBER") {
                let mut f = Field::new(m.get("NAME"), resolve(m, names)?);
                f.offset = number(m, "OFFSET")?;
                fields.push(f);
            }
            let alignment = if e.attrs.contains_key("ALIGN") {
                Alignment::Explicit(number(e, "ALIGN")?)
            } else {
                Alignment::Default
            };
            let c = Composite {
                fields,
                packing: Packing::Disabled,
                alignment,
                size: number(e, "SIZE")?,
                align_floor: 1,
            };
            if e.tag == "UNION" {
                Kind::Union(c)
            } else {
                Kind::Struct(c)
            }
        }
        "ENUM" => {
            let mut values = Vec::new();
            for v in e.all("ENUM_ENTRY") {
                let text = v.get("VALUE");
                let n = text
                    .parse::<i64>()
                    .ok()
                    .or_else(|| v.num("VALUE")?.try_into().ok())
                    .ok_or("Invalid enum value")?;
                values.push(EnumValue {
                    name: v.get("NAME").into(),
                    value: n,
                });
            }
            let signed = if e.attrs.contains_key("SIGNED") {
                e.get("SIGNED") == "true"
            } else {
                values.iter().any(|v| v.value < 0)
            };
            Kind::Enum {
                size: number(e, "SIZE")?
                    .try_into()
                    .map_err(|_| "Invalid enum size")?,
                signed,
                values,
            }
        }
        "FUNCTION_DEF" => {
            let mut params = vec![];
            for a in e.all("PARAMETER") {
                if a.attrs.contains_key("ORDINAL") && a.num("ORDINAL") != Some(params.len() as u64)
                {
                    return Err("Parameter order mismatch".into());
                }
                params.push(Param {
                    name: a.get("NAME").into(),
                    ty: resolve(a, names)?,
                });
            }
            Kind::FunctionDef(FunctionShape {
                ret: resolve(e.one("RETURN_TYPE")?, names)?,
                params,
                varargs: matches!(e.get("VARARGS"), "true" | "y"),
                convention: convention(e.get("CONVENTION"))?,
            })
        }
        _ => return Err("Unsupported definition".into()),
    })
}

pub(super) fn catalog(
    root: &Element,
    abi: Abi,
    digest: String,
    stop: &AtomicBool,
    plan: &mut super::Plan,
) -> Result<Catalog, String> {
    let all: Vec<_> = root
        .one("DATATYPES")?
        .children
        .iter()
        .filter(|e| e.tag != "SKIPPED")
        .collect();
    if all.len() > 4096 {
        return Err("Type record limit".into());
    }
    let store = match assemble(&all, abi, stop) {
        Ok(store) => store,
        Err(why) => {
            // A program also contains loader-defined PE/ELF records. Partition
            // independent definitions so unsupported ones cannot hide user types.
            let mut names = BTreeMap::new();
            for (i, e) in all.iter().enumerate() {
                if names
                    .insert((e.get("NAMESPACE").trim_end_matches('/'), e.get("NAME")), i)
                    .is_some()
                {
                    return Err("Duplicate type in category".into());
                }
            }
            let mut edges = vec![vec![]; all.len()];
            for (i, e) in all.iter().enumerate() {
                for member in std::iter::once(*e).chain(e.children.iter()) {
                    let ns = member.get("DATATYPE_NAMESPACE").trim_end_matches('/');
                    let text = member.get("DATATYPE").trim();
                    let base = text.split(['*', '[']).next().unwrap_or("").trim_end();
                    for key in [text, base] {
                        if let Some(&j) = names.get(&(ns, key)) {
                            edges[i].push(j);
                            edges[j].push(i);
                        }
                    }
                }
            }
            let mut seen = vec![false; all.len()];
            let mut good = vec![];
            for i in 0..all.len() {
                if seen[i] {
                    continue;
                }
                let mut todo: Vec<usize> = vec![i];
                let mut component = Vec::new();
                while let Some(j) = todo.pop() {
                    if std::mem::replace(&mut seen[j], true) {
                        continue;
                    }
                    todo.extend(&edges[j]);
                    component.push(all[j]);
                }
                if stop.load(Ordering::Relaxed) {
                    return Err("Migration canceled".into());
                }
                match assemble(&component, abi, stop) {
                    Ok(_) => good.extend(component),
                    Err(reason) => {
                        for e in component {
                            plan.skip(&format!("Type {} · {reason}", e.get("NAME")))
                        }
                    }
                }
            }
            if good.is_empty() {
                return Err(why);
            }
            assemble(&good, abi, stop)?
        }
    };
    Catalog::ghidra(store, abi, digest)
}

fn assemble(items: &[&Element], abi: Abi, stop: &AtomicBool) -> Result<TypeStore, String> {
    let mut store = TypeStore::new();
    let mut names = Names::new();
    let mut paths = BTreeMap::new();
    let mut records = Vec::new();
    // Allocate identities first so recursive pointers cannot bind by an unqualified fallback.
    for &e in items {
        if e.tag == "SKIPPED" {
            continue;
        }
        let path = e.get("NAMESPACE").trim_end_matches('/');
        if path.len() > 1024 || path.split('/').count() > 32 || records.len() >= 4096 {
            return Err("Library or category limit".into());
        }
        let mut folder = CategoryId::ROOT;
        for name in path
            .strip_prefix('/')
            .unwrap_or(path)
            .split('/')
            .filter(|s| !s.is_empty())
        {
            let key = (folder, name);
            folder = if let Some(id) = paths.get(&key) {
                *id
            } else {
                let id = store.add_category(folder, name)?;
                paths.insert(key, id);
                id
            };
        }
        let mut r = TypeRecord::new(e.get("NAME"), Kind::Opaque(OpaqueTag::Struct));
        r.category = folder;
        let id = store.insert(r)?;
        names.insert((path.into(), e.get("NAME").into()), id);
        records.push((id, e));
    }
    for &(id, e) in &records {
        if stop.load(Ordering::Relaxed) {
            return Err("Migration canceled".into());
        }
        let mut r = store.get(id).unwrap().clone();
        r.kind = definition(e, &names).map_err(|why| format!("{} · {why}", r.name))?;
        store.replace(r)?;
    }
    store.validate(abi)?;
    let mut layouts = store.layouts(abi);
    for (id, e) in records {
        if e.tag != "FUNCTION_DEF" {
            let actual = layouts.of(&Ty::user(id))?;
            for (key, value) in [("SIZE", actual.size), ("ALIGN", actual.align)] {
                if e.attrs.contains_key(key) && number(e, key)? != value {
                    return Err(format!("{} {key} mismatch", e.get("NAME")));
                }
            }
        }
        for m in e.all("MEMBER") {
            if layouts.of(&resolve(m, &names)?)?.size != number(m, "SIZE")? {
                return Err(format!("{} member width mismatch", e.get("NAME")));
            }
        }
    }
    Ok(store)
}

// Capture the qualified source name and canonical dependency hash before
// the catalog moves to the type manager. IDs are always project-local.
#[derive(Default)]
pub(super) struct Definitions {
    names: BTreeMap<(String, String), Expected>,
}
#[derive(Default)]
struct Expected {
    hash: Option<[u8; 32]>,
    id: Option<TypeId>,
}
impl Definitions {
    pub(super) fn new(root: &Element, catalog: Option<&Catalog>) -> Result<Self, String> {
        let mut names = BTreeMap::new();
        for n in root.all("DATATYPES").flat_map(|e| &e.children) {
            if !n.get("NAME").is_empty() {
                names.insert(
                    (
                        n.get("NAMESPACE").trim_end_matches('/').to_string(),
                        n.get("NAME").to_string(),
                    ),
                    Expected::default(),
                );
            }
        }
        if let Some(c) = catalog {
            let store = c.store();
            let hashes = store.content_hashes()?;
            for record in store.records() {
                let path = display::path(store, record.category);
                if let Some(item) =
                    names.get_mut(&(path.trim_end_matches('/').into(), record.name.clone()))
                {
                    item.hash = hashes.get(&record.id).copied();
                }
            }
        }
        Ok(Self { names })
    }
    pub(super) fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
    pub(super) fn bind(&mut self, project: &history::ProjectTypes) {
        for item in self.names.values_mut() {
            item.id = None;
        }
        let store = project.store();
        for r in store.records() {
            let path = display::path(store, r.category);
            if let Some(item) = self
                .names
                .get_mut(&(path.trim_end_matches('/').into(), r.name.clone()))
                && item.hash.is_some()
                && item.hash.as_ref() == project.type_hash(r.id)
            {
                item.id = Some(r.id);
            }
        }
    }
    pub(super) fn base(
        &self,
        project: &history::ProjectTypes,
        namespace: &str,
        name: &str,
    ) -> Result<crate::signatures::SignatureBase, String> {
        use crate::signatures::SignatureBase;
        let path = namespace.trim_end_matches('/');
        if let Some(expected) = self.names.get(&(path.into(), name.into())) {
            if let Some(id) = expected.id
                && project.type_hash(id) == expected.hash.as_ref()
                && let Some(r) = project.store().get(id)
                && display::path(project.store(), r.category).trim_end_matches('/') == path
            {
                return Ok(SignatureBase::Project(id));
            }
            return Err(format!(
                "Review {path}/{name} and recheck project types. Its definition and dependencies must match."
            ));
        }
        if path.is_empty()
            && let Some(id) = builtin(name)
        {
            return Ok(SignatureBase::from_builtin(id));
        }
        Err(format!("Unsupported type {path}/{name}"))
    }
}
