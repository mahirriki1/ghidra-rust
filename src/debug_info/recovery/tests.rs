use super::{graph::*, *};
use crate::{
    type_library::Catalog,
    type_store::{
        BitField, BuiltinId as B, CategoryId, Kind, OpaqueTag, Ty, TypeRecord, TypeRef,
        conflict::ConflictPolicy, history::ProjectTypes, sources::SourceKind,
    },
};

const ABI: Abi = Abi::X64Windows;
const ROOT: CategoryId = CategoryId::ROOT;

fn structure(name: &str, size: u32, members: Vec<Member>) -> Record {
    let mut r = Record::new(name.into(), 1, Tag::Struct);
    r.size = Some(size);
    r.members = members;
    r
}

fn field(name: &str, ty: Id, offset: u32) -> Member {
    Member {
        name: name.into(),
        ty,
        offset,
        bytes: None,
        alignment: None,
        bits: None,
        base: false,
    }
}

fn graph() -> Graph {
    let mut graph = Graph::new(ABI);
    graph.nodes.insert(0x20, Node::Scalar(B::UInt));
    graph.nodes.insert(0x21, Node::Pointer(Some(0x30)));
    graph.nodes.insert(0x22, Node::Pointer(Some(0x40)));
    let mut forward = structure("Link", 0, vec![]);
    forward.declaration = true;
    graph.records.insert(0x30, forward);
    graph
        .records
        .insert(0x40, structure("Queue", 8, vec![field("first", 0x21, 0)]));
    graph.records.insert(
        0x50,
        structure(
            "Link",
            24,
            vec![
                field("tag", 0x20, 0),
                field("next", 0x21, 8),
                field("owner", 0x22, 16),
            ],
        ),
    );
    graph
}

fn binding() -> Binding {
    Binding::new(&"a".repeat(64), "debug-dwarf-test", None, Source::Embedded).unwrap()
}

#[test]
fn resolves_forward_links_once_and_preserves_named_analyst_records() {
    let data = graph().finish().unwrap();
    assert_eq!(data.store.len(), 2);
    let link = data.store.find(ROOT, "Link").unwrap();
    let queue = data.store.find(ROOT, "Queue").unwrap();
    assert_eq!(data.locations[&link.id], 0x50);
    let Kind::Struct(link_layout) = &link.kind else {
        panic!("{link:?}")
    };
    assert_eq!(link_layout.fields[1].ty, Ty::pointer(Ty::user(link.id)));
    assert_eq!(link_layout.fields[2].ty, Ty::pointer(Ty::user(queue.id)));
    let encoded = Recovered::encode(binding(), ABI, data).unwrap();
    let catalog = Catalog::from_debug(encoded, &binding(), ABI).unwrap();
    let mut local = ProjectTypes::default();
    let (old, _) = local
        .commit(ABI, |edit| {
            edit.insert(TypeRecord::new("Link", Kind::Opaque(OpaqueTag::Struct)))
        })
        .unwrap();
    let mut options = catalog.all(ROOT);
    assert_eq!(options.policy, ConflictPolicy::RenameAndAdd);
    options.selected = [catalog.store().find(ROOT, "Queue").unwrap().id].into();
    let plan = catalog.preview(&local, ABI, &options).unwrap();
    assert_eq!(plan.changes(), 2);
    let result = plan.result();
    assert!(matches!(
        result.store().get(old).unwrap().kind,
        Kind::Opaque(_)
    ));
    let id = plan.rows.iter().find(|r| r.dependency).unwrap().local;
    let source = &result.provenance(id).unwrap().sources[0];
    assert_eq!(source.kind, SourceKind::Dwarf);
    assert_eq!(source.name, "DWARF DIE 0x50");
    assert_eq!(source.sha256, binding().binary_sha256);
    let Kind::Struct(link) = &result.store().get(id).unwrap().kind else {
        panic!()
    };
    assert_eq!(link.fields[1].ty, Ty::pointer(Ty::user(id)));
    let again = catalog.preview(result, ABI, &options).unwrap();
    assert_eq!(again.changes(), 0);

    // A second project gets new identities and the original debug source
    // before its own library import. Neither project needs an external file.
    let archive =
        crate::type_library::export(result, ABI, &[id].into(), "Records", "1.2.3").unwrap();
    let reopened = Catalog::decode(archive.bytes(), ABI).unwrap();
    let copy = reopened
        .preview(&ProjectTypes::default(), ABI, &reopened.all(ROOT))
        .unwrap();
    let imported = copy.result();
    let provenance = imported
        .store()
        .records()
        .find_map(|item| {
            imported
                .provenance(item.id)
                .filter(|p| p.sources.first() == Some(source))
        })
        .unwrap();
    assert_eq!(provenance.sources.len(), 2);
    assert_eq!(provenance.sources[1].kind, SourceKind::Library);
    assert_eq!(provenance.sources[1].version.as_deref(), Some("1.2.3"));
}

#[test]
fn source_labels_cannot_disguise_a_header_or_a_primitive_as_a_debug_declaration() {
    use crate::type_store::sources::Source as Origin;
    for (kind, name) in [
        (SourceKind::Dwarf, "DWARF DIE 0x0"),
        (SourceKind::Dwarf, "DWARF DIE 0x000a"),
        (SourceKind::Dwarf, "PDB TPI 0x1000"),
        (SourceKind::Pdb, "PDB TPI 0xfff"),
        (SourceKind::Pdb, "PDB TPI 0x100000000"),
        (SourceKind::Pdb, "custom.h"),
    ] {
        let mut source = Origin::debug(kind, 0x1100, "a".repeat(64)).unwrap();
        source.name = name.into();
        assert!(source.validate().is_err(), "{name}");
    }
}

#[test]
fn bad_value_cycles_offsets_and_aliases_degrade_independently() {
    let mut g = graph();
    g.nodes.insert(1, Node::Alias(2));
    g.nodes.insert(2, Node::Alias(1));
    g.nodes.insert(
        3,
        Node::Array {
            element: 0x20,
            dimensions: vec![Dimension::Count(u32::MAX)],
            bytes: None,
        },
    );
    for (key, name, children) in [
        (0x60, "AliasCycle", vec![field("x", 1, 0)]),
        (0x61, "ValueCycle", vec![field("x", 0x62, 0)]),
        (0x62, "OtherCycle", vec![field("x", 0x61, 0)]),
        (0x63, "PastEnd", vec![field("x", 0x20, u32::MAX)]),
        (
            0x64,
            "Overlap",
            vec![field("x", 0x20, 0), field("y", 0x20, 2)],
        ),
        (0x65, "Overflow", vec![field("x", 3, 0)]),
        (0x66, "Incomplete", vec![field("x", 0x63, 0)]),
        (0x67, "Missing", vec![field("x", 0x999, 0)]),
    ] {
        g.records.insert(key, structure(name, 8, children));
    }
    g.nodes.insert(4, Node::Pointer(Some(0x64)));
    g.records
        .insert(0x68, structure("Indirect", 8, vec![field("p", 4, 0)]));
    let data = g.finish().unwrap();
    for r in data.store.records() {
        if matches!(r.name.as_str(), "Queue" | "Link" | "Indirect") {
            assert!(matches!(r.kind, Kind::Struct(_)), "{r:?}");
        } else {
            assert!(matches!(r.kind, Kind::Opaque(_)), "{r:?}");
            assert!(r.comment.contains("Declaration only"));
        }
    }
    assert!(data.notices.iter().any(|n| n.contains("cyclic by-value")));
}

#[test]
fn stable_names_distinguish_anonymous_types_and_ambiguous_forwards() {
    let mut g = graph();
    g.records
        .insert(0x51, structure("Link", 4, vec![field("tag", 0x20, 0)]));
    g.records.insert(
        0x52,
        structure(
            "scope::class",
            8,
            vec![field("x+y", 0x20, 0), field("x-y", 0x20, 4)],
        ),
    );
    g.records
        .insert(0x53, structure("", 4, vec![field("", 0x20, 0)]));
    let data = g.finish().unwrap();
    assert_eq!(data.store.len(), 6);
    let forward = data.store.find(ROOT, "Link").unwrap();
    assert!(matches!(forward.kind, Kind::Opaque(_)));
    let Kind::Struct(queue) = &data.store.find(ROOT, "Queue").unwrap().kind else {
        panic!()
    };
    assert_eq!(queue.fields[0].ty, Ty::pointer(Ty::user(forward.id)));
    let scoped = data.store.find(ROOT, "scope__class").unwrap();
    assert!(scoped.comment.contains("scope::class"));
    let Kind::Struct(record) = &scoped.kind else {
        panic!()
    };
    assert_ne!(record.fields[0].name, record.fields[1].name);
    assert!(record.fields[1].comment.contains("x-y"));
    assert!(data.store.find(ROOT, "anonymous_53").is_some());
}

#[test]
fn bitfields_use_real_bit_positions_and_invalid_units_are_not_guessed() {
    let mut g = graph();
    let mut first = field("a", 0x20, 0);
    first.bits = Some(Bits::Legacy {
        high: 31,
        width: 1,
        bytes: Some(4),
    });
    let mut second = field("b", 0x20, 0);
    second.bits = Some(Bits::Absolute {
        start: 9,
        width: 11,
    });
    let mut third = field("c", 0x20, 0);
    third.bits = Some(Bits::Low {
        first: 20,
        width: 5,
    });
    g.records
        .insert(0x60, structure("Bits", 4, vec![first, second, third]));
    let mut bad = field("bad", 0x20, 0);
    bad.bits = Some(Bits::Legacy {
        high: u32::MAX,
        width: 8,
        bytes: Some(4),
    });
    g.records.insert(0x61, structure("Bad", 4, vec![bad]));
    let data = g.finish().unwrap();
    let good = data.store.find(ROOT, "Bits").unwrap();
    let Kind::Struct(bits) = &good.kind else {
        panic!("{good:?}")
    };
    assert_eq!(bits.fields[1].offset, 1);
    assert_eq!(
        bits.fields[1].bits,
        Some(BitField {
            first: 1,
            width: 11
        })
    );
    assert_eq!(bits.fields[2].offset, 2);
    assert_eq!(bits.fields[2].bits, Some(BitField { first: 4, width: 5 }));
    assert!(matches!(
        data.store.find(ROOT, "Bad").unwrap().kind,
        Kind::Opaque(_)
    ));
    data.store
        .layouts(ABI)
        .record(TypeRef::User(good.id))
        .unwrap();
}

#[test]
fn untrusted_reply_rejects_aliases_wrong_context_and_unreviewable_data() {
    let mut encoded = Recovered::encode(binding(), ABI, graph().finish().unwrap()).unwrap();
    let reply = crate::model::WorkerResponse {
        id: 1,
        response: crate::model::Response::DebugTypes {
            recovered: encoded.clone(),
        },
    };
    let json = serde_json::to_vec(&reply).unwrap();
    crate::bounded::check_reply(&json).unwrap();
    let _: crate::model::WorkerResponse = serde_json::from_slice(&json).unwrap();
    let mut other = binding();
    other.source_sha256 = "f".repeat(64);
    assert!(encoded.clone().decode(&other, ABI).is_err());
    let mut bad = encoded.clone();
    bad.locations[1].1 = bad.locations[0].1;
    assert!(bad.decode(&binding(), ABI).is_err());
    let mut bad = encoded.clone();
    bad.binding.format = DebugFormat::Pdb;
    bad.binding.source = Source::Companion;
    bad.locations[0].1 = 0x1000;
    bad.locations[1].1 = u32::MAX;
    let expected = bad.binding.clone();
    assert!(bad.decode(&expected, ABI).is_err());
    let mut bad = encoded.clone();
    bad.notices.push("x\nwarning".into());
    assert!(bad.decode(&binding(), ABI).is_err());
    let mut bad = encoded.clone();
    bad.contents = "??".into();
    assert!(bad.decode(&binding(), ABI).is_err());
    let original = graph().finish().unwrap().store.encode(ABI).unwrap();
    let mut assigned = ProjectTypes::loaded(&original, ABI).unwrap();
    assigned
        .commit(ABI, |e| {
            e.set_memory_type(0x1000, Some(Ty::builtin(B::Int)))
        })
        .unwrap();
    encoded.contents = STANDARD.encode(assigned.store().encode(ABI).unwrap());
    assert!(encoded.decode(&binding(), ABI).is_err());
}
