use super::*;
use crate::type_store::{
    BuiltinId as B, Convention, Kind, Layout, Packing, Ty, TypeRecord, TypeRef,
    conflict::ConflictPolicy as Policy, sources::SourceKind,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

mod declarations;
mod libraries;
mod preprocessing;
mod standard;

const ROOT: CategoryId = CategoryId::ROOT;
const ABI: Abi = Abi::X64Gcc;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/type_import")
}

fn header(text: &str) -> Header {
    Header {
        name: "example.h".into(),
        text: text.into(),
    }
}

fn read(text: &str, abi: Abi) -> Result<Catalog, String> {
    parse_headers(&[header(text)], abi, &ProjectTypes::default(), ROOT)
}

fn fixture(types: &ProjectTypes, abi: Abi) -> Catalog {
    let files = ["shared.h", "frame.h"].map(|name| read_header(&fixtures().join(name)).unwrap());
    parse_headers(&files, abi, types, ROOT).unwrap()
}

fn parse(types: &ProjectTypes, text: &str) -> Catalog {
    parse_headers(&[header(text)], ABI, types, ROOT).unwrap()
}

fn installed(types: &ProjectTypes, text: &str) -> ProjectTypes {
    let catalog = parse(types, text);
    catalog
        .preview(types, ABI, &catalog.all(ROOT))
        .unwrap()
        .after
}

fn record<'a>(store: &'a TypeStore, name: &str) -> &'a TypeRecord {
    store
        .find(ROOT, name)
        .unwrap_or_else(|| panic!("missing {name}"))
}

fn id(store: &TypeStore, name: &str) -> TypeId {
    record(store, name).id
}

fn layout(store: &TypeStore, name: &str, abi: Abi) -> Layout {
    store
        .layouts(abi)
        .record(TypeRef::User(id(store, name)))
        .unwrap()
        .layout
}

fn callback<'a>(store: &'a TypeStore, name: &str) -> &'a crate::type_store::FunctionShape {
    let Kind::Typedef(alias) = &record(store, name).kind else {
        panic!("expected alias")
    };
    let Ty::Pointer { to, .. } = &alias.ty else {
        panic!("expected pointer")
    };
    let Ty::Function(f) = to.as_ref() else {
        panic!("expected function")
    };
    f
}
