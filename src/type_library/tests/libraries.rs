use super::*;
use sha2::{Digest, Sha256};

fn library(project: &ProjectTypes) -> Catalog {
    let roots = project.store().records().map(|r| r.id).collect();
    let file = export(project, ABI, &roots, "Example", "2.0.0").unwrap();
    Catalog::decode(file.bytes(), ABI).unwrap()
}

#[test]
fn completing_a_forward_reuses_existing_aliases_and_callbacks_in_the_new_cycle() {
    let forwards = "
        struct Config;
        struct Node;
        typedef struct Node *Handle;
        typedef void (*Visit)(Handle node);
    ";
    let mut local = installed(&ProjectTypes::default(), forwards);
    let handle = id(local.store(), "Handle");
    local
        .commit(ABI, |edit| {
            let mut alias = edit.store().get(handle).unwrap().clone();
            alias.comment = "Keep this local note".into();
            edit.replace(alias)
        })
        .unwrap();
    let incoming = parse(
        &local,
        &format!("{forwards} struct Config {{ int mask; }}; struct Node {{ Visit visit; }};"),
    );
    let mut options = incoming.all(ROOT);
    for policy in [Policy::ReplaceEmptyOrRenameAndAdd, Policy::ReplaceExisting] {
        options.policy = policy;
        let plan = incoming.preview(&local, ABI, &options).unwrap();
        let result = plan.result();
        assert_eq!(plan.changes(), 2);
        assert_eq!(result.store().len(), local.store().len());
        for name in ["Handle", "Visit"] {
            let old = record(local.store(), name);
            assert_eq!(record(result.store(), name), old);
            assert_eq!(result.provenance(old.id), local.provenance(old.id));
        }
        assert!(record(result.store(), "Node").refers_to(id(local.store(), "Visit")));
        assert_eq!(
            plan.rows
                .iter()
                .filter(|r| r.decision == Decision::Reuse)
                .count(),
            2
        );
    }

    // Config is still completed, but assigning a new ID to Node must also
    // split Handle and Visit from the local cycle.
    options.policy = Policy::ReplaceEmptyOrRenameAndAdd;
    options
        .overrides
        .insert(id(incoming.store(), "Node"), Policy::RenameAndAdd);
    let split = incoming.preview(&local, ABI, &options).unwrap();
    let store = split.result().store();
    assert_eq!(split.changes(), 4);
    assert!(record(store, "Node_conflict2").refers_to(id(store, "Visit_conflict2")));
    assert!(record(store, "Visit_conflict2").refers_to(id(store, "Handle_conflict2")));
    assert!(record(store, "Handle_conflict2").refers_to(id(store, "Node_conflict2")));
    assert!(record(store, "Handle").refers_to(id(store, "Node")));
}

#[test]
fn only_reachable_replacements_invalidate_equivalent_aliases_and_their_parents() {
    let original = installed(
        &ProjectTypes::default(),
        "typedef int A; struct Boxed { A x; };",
    );
    // The source has both a short A and an int A_conflict2. Boxed must still
    // use the int after the short replaces the project's old A.
    let source = installed(&ProjectTypes::default(), "typedef short A;");
    let source = installed(&source, "typedef int A; struct Boxed { A x; };");
    let catalog = library(&source);
    let alias = id(catalog.store(), "A_conflict2");
    let mut opts = catalog.all(ROOT);
    opts.policy = Policy::ReplaceExisting;
    opts.selected = BTreeSet::from([alias]);
    let alias_only = catalog.preview(&original, ABI, &opts).unwrap();
    assert_eq!(alias_only.changes(), 0);
    assert_eq!(alias_only.rows[0].local, id(original.store(), "A"));
    opts.selected = BTreeSet::from([id(catalog.store(), "A"), id(catalog.store(), "Boxed")]);
    let plan = catalog.preview(&original, ABI, &opts).unwrap();
    let store = plan.result().store();
    assert_eq!(layout(store, "A", ABI).size, 2);
    assert_eq!(layout(store, "Boxed", ABI).size, 4);
    assert!(record(store, "Boxed").refers_to(id(store, "A_conflict2")));
    assert_eq!(
        catalog
            .preview(plan.result(), ABI, &opts)
            .unwrap()
            .changes(),
        0
    );
}

#[test]
fn automatic_completion_never_overwrites_a_literal_conflict_suffix() {
    let receiving = installed(&ProjectTypes::default(), "struct A_conflict2;");
    let source = installed(&ProjectTypes::default(), "struct A { int old; };");
    let source = installed(&source, "struct A { int updated; };");
    let catalog = library(&source);
    let plan = catalog
        .preview(&receiving, ABI, &catalog.all(ROOT))
        .unwrap();
    let store = plan.result().store();
    assert!(matches!(record(store, "A_conflict2").kind, Kind::Opaque(_)));
    assert_eq!(record(store, "A_conflict3").logical_name(), "A");
    assert_eq!(
        catalog
            .preview(plan.result(), ABI, &catalog.all(ROOT))
            .unwrap()
            .changes(),
        0
    );
}

#[test]
fn reimport_reuses_parents_resolved_through_forward_declarations_and_kept_dependencies() {
    let local = installed(
        &ProjectTypes::default(),
        "struct Link { int tag; }; typedef int Word;",
    );
    let source = installed(
        &ProjectTypes::default(),
        "
        struct Link; typedef struct Link *LinkPtr;
        typedef short Word; struct Packet { Word count; LinkPtr head; };
    ",
    );
    let catalog = library(&source);
    let mut opts = catalog.all(ROOT);
    opts.overrides
        .insert(id(catalog.store(), "Word"), Policy::UseExisting);
    let first = catalog.preview(&local, ABI, &opts).unwrap().after;
    assert!(record(first.store(), "LinkPtr").refers_to(id(local.store(), "Link")));
    let again = catalog.preview(&first, ABI, &opts).unwrap();
    assert_eq!(again.changes(), 0);
    assert!(first.same_snapshot(again.result()));
}

#[test]
fn a_definition_only_project_cannot_be_reinterpreted_under_another_abi() {
    let project = installed(&ProjectTypes::default(), "typedef long Offset;");
    let roots = BTreeSet::from([id(project.store(), "Offset")]);
    let abi = Abi::X64Windows;
    assert!(
        export(&project, abi, &roots, "Values", "1.0.0")
            .unwrap_err()
            .contains("ABI mismatch")
    );
    let headers = [header("typedef Offset *OffsetPtr;")];
    assert!(
        parse_headers(&headers, abi, &project, ROOT)
            .unwrap_err()
            .contains("ABI mismatch")
    );
    let incoming = Standard::Windows.catalog(abi).unwrap();
    assert!(
        incoming
            .preview(&project, abi, &incoming.all(ROOT))
            .unwrap_err()
            .contains("ABI mismatch")
    );
}

#[test]
fn selection_remaps_recursive_graph_and_undo_redo_preserve_provenance_and_ids() {
    let original = installed(&ProjectTypes::default(), "typedef int Existing;");
    let catalog = fixture(&original, ABI);
    let mut options = catalog.all(ROOT);
    options.selected = BTreeSet::from([id(catalog.store(), "Queue")]);
    let plan = catalog.preview(&original, ABI, &options).unwrap();
    assert_eq!(plan.rows.iter().filter(|r| !r.dependency).count(), 1);
    let mut types = plan.after;
    let store = types.store();
    for name in ["Frame", "Visitor", "Ticket", "Queue"] {
        assert!(store.find(ROOT, name).is_some());
    }
    for name in ["Attributes", "inspect"] {
        assert!(store.find(ROOT, name).is_none());
    }
    let frame = id(store, "Frame");
    assert_ne!(frame, id(catalog.store(), "Frame"));
    assert_eq!(
        callback(store, "Visitor").params[0].ty,
        Ty::pointer(Ty::user(frame))
    );
    let before = types.clone();
    let source = types.provenance(frame).unwrap().clone();
    assert!(types.undo(ABI).unwrap());
    assert!(types.provenance(frame).is_none());
    assert_eq!(types.store().len(), 1);
    assert!(types.redo(ABI).unwrap());
    assert_eq!(types.provenance(frame), Some(&source));
    assert_eq!(
        types.store().content_hashes().unwrap(),
        before.store().content_hashes().unwrap()
    );
    assert!(!before.same_snapshot(&types));
    assert!(types.undo(ABI).unwrap());
    let later = installed(&types, "typedef int New;");
    assert!(id(later.store(), "New") > frame);
    assert!(!later.can_redo());
}

#[test]
fn conflict_reuse_follows_the_whole_graph_and_reserves_literal_suffixes() {
    let old = installed(
        &ProjectTypes::default(),
        "
        struct Item { short n; struct Item *next; };
        typedef struct Item *Handle;
    ",
    );
    let changed = "
        struct Item { int n; struct Item *next; };
        typedef struct Item *Handle;
        typedef int Item_conflict2;
    ";
    let new = installed(&old, changed);
    let store = new.store();
    assert_eq!(layout(store, "Item_conflict2", ABI).size, 4);
    let incoming = record(store, "Item_conflict3");
    assert_eq!(incoming.logical_name(), "Item");
    let Kind::Struct(container) = &incoming.kind else {
        panic!()
    };
    assert_eq!(container.fields[1].ty, Ty::pointer(Ty::user(incoming.id)));
    let Kind::Typedef(handle) = &record(store, "Handle_conflict2").kind else {
        panic!()
    };
    assert_eq!(handle.ty, Ty::pointer(Ty::user(incoming.id)));
    assert_eq!(record(store, "Item"), record(old.store(), "Item"));
    let again = parse(&new, changed);
    let plan = again.preview(&new, ABI, &again.all(ROOT)).unwrap();
    assert_eq!(plan.changes(), 0);
    assert!(plan.rows.iter().all(|r| r.decision == Decision::Reuse));
    assert!(new.same_snapshot(plan.result()));
}

#[test]
fn complete_opaque_in_place_keep_local_closure_or_replace_with_per_type_policy() {
    let old = installed(
        &ProjectTypes::default(),
        "
        struct Link;
        typedef struct Link *LinkPtr;
        typedef int Old;
    ",
    );
    let forward = id(old.store(), "Link");
    let existing = id(old.store(), "Old");
    let catalog = parse(
        &old,
        "
        struct Link { struct Link *next; long data; };
        typedef unsigned short Extra;
        typedef Extra Old;
    ",
    );
    let mut options = catalog.all(ROOT);
    let extra = id(catalog.store(), "Extra");
    let alias = id(catalog.store(), "Old");
    options.selected.remove(&extra);
    options.overrides.insert(alias, Policy::UseExisting);
    let kept = catalog.preview(&old, ABI, &options).unwrap();
    assert_eq!(kept.changes(), 1);
    assert!(
        kept.rows
            .iter()
            .any(|r| r.local == forward && r.decision == Decision::Complete)
    );
    assert!(
        kept.rows
            .iter()
            .any(|r| r.local == existing && r.decision == Decision::Keep)
    );
    assert!(kept.result().store().find(ROOT, "Extra").is_none());
    assert_eq!(layout(kept.result().store(), "Link", ABI).size, 16);
    assert_eq!(kept.result().provenance(existing), old.provenance(existing));

    options.overrides.insert(alias, Policy::ReplaceExisting);
    let replaced = catalog.preview(&old, ABI, &options).unwrap();
    assert_eq!(replaced.changes(), 3);
    let store = replaced.result().store();
    assert_eq!(id(store, "Old"), existing);
    assert_eq!(record(store, "Old").revision, 1);
    assert_eq!(layout(store, "Old", ABI).size, 2);
    assert_eq!(layout(old.store(), "Old", ABI).size, 4);
    assert_eq!(replaced.result().provenance(existing).unwrap().revision, 1);
    let forward_again = installed(replaced.result(), "struct Link;");
    assert!(replaced.result().same_snapshot(&forward_again));

    options.policy = Policy::RenameAndAdd;
    options.overrides.clear();
    let renamed = catalog.preview(&old, ABI, &options).unwrap();
    assert_ne!(id(renamed.result().store(), "Link_conflict2"), forward);
    options.selected.clear();
    assert!(catalog.preview(&old, ABI, &options).is_err());
    options.selected.insert(TypeId(u32::MAX));
    assert!(catalog.preview(&old, ABI, &options).is_err());
}

#[test]
fn reconfigured_batch_revalidates_references_and_cannot_publish_an_invalid_layout() {
    let old = installed(
        &ProjectTypes::default(),
        "
        typedef int Index;
        struct Assignment { Index index; };
    ",
    );
    let catalog = parse(&old, "typedef void Index; typedef int Extra;");
    let mut opts = catalog.all(ROOT);
    opts.policy = Policy::ReplaceExisting;
    assert!(catalog.preview(&old, ABI, &opts).is_err());
    assert!(old.store().find(ROOT, "Extra").is_none());
    opts.overrides
        .insert(id(catalog.store(), "Index"), Policy::UseExisting);
    let plan = catalog.preview(&old, ABI, &opts).unwrap();
    assert_eq!(plan.changes(), 1);
    assert_eq!(layout(plan.result().store(), "Assignment", ABI).size, 4);
}

#[test]
fn selected_library_copies_nested_categories_and_local_edits_without_assignments() {
    let mut first = installed(&ProjectTypes::default(), "typedef int Discard;");
    let (folder, _) = first
        .commit(ABI, |edit| {
            let parent = edit.add_category(ROOT, "Device")?;
            edit.add_category(ROOT, "Unrelated")?;
            edit.add_category(parent, "Protocol")
        })
        .unwrap();
    let c = parse_headers(
        &[header("typedef unsigned long Key; struct Row { Key id; };")],
        ABI,
        &first,
        folder,
    )
    .unwrap();
    let mut first = c.preview(&first, ABI, &c.all(folder)).unwrap().after;
    let row = first.store().find(folder, "Row").unwrap().id;
    first
        .commit(ABI, |edit| {
            let mut r = edit.store().get(row).unwrap().clone();
            r.comment = "A local note".into();
            edit.replace(r)?;
            edit.set_memory_type(0x1234, Some(Ty::user(row)))
        })
        .unwrap();
    let roots = BTreeSet::from([row]);
    let file = export(&first, ABI, &roots, "Wire format", "2.1.0-rc.1").unwrap();
    assert_eq!((file.definitions, file.dependencies), (2, 1));
    assert_eq!(
        file.bytes(),
        export(&first, ABI, &roots, "Wire format", "2.1.0-rc.1")
            .unwrap()
            .bytes()
    );
    let catalog = Catalog::decode(file.bytes(), ABI).unwrap();
    assert_eq!(catalog.label(), "Wire format v2.1.0-rc.1");
    assert_eq!(catalog.store().categories().count(), 2);
    assert!(!catalog.store().has_assignments());
    let mut second = installed(
        &ProjectTypes::default(),
        "typedef int Other; typedef int Another; typedef int Third;",
    );
    let (into, _) = second
        .commit(ABI, |edit| {
            let into = edit.add_category(ROOT, "Imported")?;
            edit.add_category(into, "Device")?;
            Ok(into)
        })
        .unwrap();
    let opts = catalog.all(into);
    let applied = catalog.preview(&second, ABI, &opts).unwrap().after;
    let store = applied.store();
    assert_eq!(store.categories().count(), 3);
    let protocol = store
        .categories()
        .find(|c| c.name == "Protocol")
        .unwrap()
        .id;
    let copy = store.find(protocol, "Row").unwrap();
    assert_ne!(row, copy.id);
    assert_eq!(copy.comment, "A local note");
    assert!(!store.has_assignments());
    let origin = applied.provenance(copy.id).unwrap();
    assert!(origin.previously_edited);
    assert_eq!(origin.revision, copy.revision);
    assert_eq!(origin.sources.len(), 2);
    assert_eq!(origin.sources[0].name, "example.h");
    assert_eq!(origin.sources[1].name, "Wire format");
    assert_eq!(
        origin.sources[1].sha256,
        format!("{:x}", Sha256::digest(file.bytes()))
    );
    assert_eq!(catalog.preview(&applied, ABI, &opts).unwrap().changes(), 0);
    let mut renamed = applied.clone();
    renamed
        .commit(ABI, |edit| edit.rename(copy.id, "Edited"))
        .unwrap();
    assert!(renamed.store().find(protocol, "Edited").is_some());
    assert!(first.store().find(folder, "Row").is_some());
    assert!(catalog.store().records().any(|r| r.name == "Row"));
}

#[test]
fn darwin_x64_libraries_do_not_cross_the_elf_boundary() {
    let abi = Abi::X64Darwin;
    let project = ProjectTypes::default();
    let catalog = parse_headers(
        &[header(
            "struct Frame { char kind; long count; long double weight; void *next; };",
        )],
        abi,
        &project,
        ROOT,
    )
    .unwrap();
    let types = catalog
        .preview(&project, abi, &catalog.all(ROOT))
        .unwrap()
        .after;
    let frame = id(types.store(), "Frame");
    let library = export(&types, abi, &BTreeSet::from([frame]), "Darwin", "1.0.0").unwrap();
    let recovered = Catalog::decode(library.bytes(), abi).unwrap();
    let record = recovered
        .store()
        .layouts(abi)
        .record(TypeRef::User(id(recovered.store(), "Frame")))
        .unwrap();
    assert_eq!(
        record.layout,
        Layout {
            size: 48,
            align: 16
        }
    );
    assert_eq!(
        record
            .members
            .iter()
            .map(|m| m.unwrap().offset)
            .collect::<Vec<_>>(),
        [0, 8, 16, 32]
    );
    assert!(
        Catalog::decode(library.bytes(), Abi::X64Gcc)
            .unwrap_err()
            .contains("ABI mismatch")
    );
}

#[test]
fn manifest_is_bounded_versioned_and_tied_to_the_exact_abi_and_payload() {
    let abi = Abi::X86Gcc;
    let project = ProjectTypes::default();
    let catalog =
        parse_headers(&[header("typedef long double Value;")], abi, &project, ROOT).unwrap();
    let types = catalog
        .preview(&project, abi, &catalog.all(ROOT))
        .unwrap()
        .after;
    let roots = BTreeSet::from([id(types.store(), "Value")]);
    for (name, version) in [
        ("A", "next"),
        ("../other", "1.0.0"),
        ("", "0.0.0"),
        ("X", "1.2"),
    ] {
        assert!(export(&types, abi, &roots, name, version).is_err());
    }
    let export = export(&types, abi, &roots, "Numbers", "1.0.0").unwrap();
    let data = export.bytes();
    assert_eq!(abi.language(), Abi::X86Darwin.language());
    assert!(
        Catalog::decode(data, Abi::X86Darwin)
            .unwrap_err()
            .contains("ABI mismatch")
    );
    let same = Catalog::decode(data, abi).unwrap();
    assert!(
        same.preview(&types, Abi::X86Darwin, &same.all(ROOT))
            .is_err()
    );
    let original = std::str::from_utf8(data).unwrap();
    for (key, value) in [
        ("\"version\":1", "\"version\":99"),
        ("\"version\":1", "\"version\":1,\"extra\":false"),
        ("Numbers", "Hacked"),
        ("Value", "Other"),
        ("1.0.0", "1.0.1"),
    ] {
        let tampered = original.replacen(key, value, 1);
        assert_ne!(tampered, original);
        assert!(Catalog::decode(tampered.as_bytes(), abi).is_err());
    }
    for size in [0, 1, 64, data.len() / 2, data.len() - 1] {
        assert!(Catalog::decode(&data[..size], abi).is_err());
    }
    assert!(Catalog::decode(&[b' '; 4096], abi).is_err());
}

#[test]
fn repeated_exports_preserve_the_original_source_and_stop_at_the_lineage_limit() {
    let mut current = installed(&ProjectTypes::default(), "typedef int Value;");
    for generation in 1..crate::type_store::sources::MAX_LINEAGE {
        let id = id(current.store(), "Value");
        let file = export(
            &current,
            ABI,
            &BTreeSet::from([id]),
            "Archive",
            &format!("1.0.{generation}"),
        )
        .unwrap();
        let c = Catalog::decode(file.bytes(), ABI).unwrap();
        current = c
            .preview(&ProjectTypes::default(), ABI, &c.all(ROOT))
            .unwrap()
            .after;
    }
    let id = id(current.store(), "Value");
    assert_eq!(current.provenance(id).unwrap().sources[0].name, "example.h");
    assert!(export(&current, ABI, &BTreeSet::from([id]), "Archive", "1.1.0").is_err());
}
