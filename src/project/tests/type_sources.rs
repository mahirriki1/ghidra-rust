//! Persistence and protected-file behavior of a reviewed batch.
use super::*;
use crate::{
    type_library::{self, Header, ImportPlan},
    type_store::{BuiltinId, CategoryId, Ty, conflict::ConflictPolicy, sources::SourceKind},
};
use std::collections::BTreeSet;

const ROOT: CategoryId = CategoryId::ROOT;

fn prepare(data: &ProjectData, declarations: &str, replace: bool) -> ImportPlan {
    let abi = type_abi(&data.info).unwrap();
    let c = type_library::parse_headers(
        &[Header {
            name: "typed.h".into(),
            text: declarations.into(),
        }],
        abi,
        &data.types,
        ROOT,
    )
    .unwrap();
    let mut options = c.all(ROOT);
    if replace {
        options.policy = ConflictPolicy::ReplaceExisting;
    }
    c.preview(&data.types, abi, &options).unwrap()
}

fn version(path: &Path) -> i64 {
    verify_database(&Connection::open(path).unwrap()).unwrap()
}

// The same fixture works in the combined extension matrix with sample().
const DECLARATIONS: &str =
    "typedef unsigned int ImportedWord;\nstruct ImportedPair { ImportedWord left, right; };";

pub(super) fn add(data: &mut ProjectData) {
    prepare(data, DECLARATIONS, false).apply(data).unwrap();
    let id = data.types.store().find(ROOT, "ImportedPair").unwrap().id;
    data.edit_types(|edit| edit.rename(id, "ReviewedPair"))
        .unwrap();
}

pub(super) fn check(data: &ProjectData) {
    let pair = data.types.store().find(ROOT, "ReviewedPair").unwrap();
    let word = data.types.store().find(ROOT, "ImportedWord").unwrap();
    assert!(pair.refers_to(word.id));
    let provenance = data.types.provenance(pair.id).unwrap();
    assert!(pair.revision > provenance.revision);
    assert_eq!(provenance.sources.len(), 1);
    let source = &provenance.sources[0];
    assert_eq!(source.kind, SourceKind::Header);
    assert_eq!(source.name, "typed.h");
    assert_eq!(source.line, Some(2));
    assert_eq!(source.sha256, format!("{:x}", Sha256::digest(DECLARATIONS)));
}

#[test]
fn a_provenance_only_extension_preserves_the_edit_and_rejects_unsupported_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, protection) = sample(dir.path());
    let path = dir.path().join("extensions.grproj");
    add(&mut data);
    for embedded in [false, true] {
        data.save(&path, &protection, embedded).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert_eq!(loaded.binary.is_some(), embedded);
        check(&loaded.data);
        for key in [records::LISTING, records::PROTOTYPES] {
            if SUPPORTED_EXTENSIONS.contains(&key) {
                continue;
            }
            let db = Connection::open(&path).unwrap();
            db.execute(
                "INSERT INTO project_data VALUES (?1, ?2)",
                params![key, b"{}".as_slice()],
            )
            .unwrap();
            drop(db);
            let error = ProjectData::load(&path)
                .err()
                .expect("must not discard unknown edits");
            assert!(error.contains(key), "{error}");
            data.save(&path, &protection, embedded).unwrap();
        }
    }
}

#[test]
fn v9_with_another_extension_preserves_optional_legacy_types_and_checks_the_digest() {
    use crate::type_store::{Kind, TypeRecord};
    let dir = tempfile::tempdir().unwrap();
    let (mut data, protection) = sample_with_data(dir.path());
    let path = dir.path().join("extension.grproj");
    // Exercise the type reader independently of a sibling extension's decoder.
    // Full project loads require the build to implement every extension present.
    for old_version in [UNTYPED_VERSION, DEFINITIONS_VERSION, ASSIGNMENTS_VERSION] {
        if old_version == DEFINITIONS_VERSION {
            data.edit_types(|edit| {
                edit.insert(TypeRecord::new(
                    "Id",
                    Kind::typedef(Ty::builtin(BuiltinId::Int)),
                ))
            })
            .unwrap();
        } else if old_version == ASSIGNMENTS_VERSION {
            let id = data.types.store().find(ROOT, "Id").unwrap().id;
            data.edit_types(|edit| edit.set_memory_type(0x2000, Some(Ty::user(id))))
                .unwrap();
        }
        data.save(&path, &protection, true).unwrap();
        assert_eq!(version(&path), old_version);
        let db = Connection::open(&path).unwrap();
        db.execute(
            "INSERT INTO project_data VALUES (?1,x'00')",
            [records::LISTING],
        )
        .unwrap();
        records::verify(&db, VERSION, &[records::LISTING]).unwrap();
        let mut body: Body =
            serde_json::from_slice(&read_blob(&db, "body", MAX_BODY).unwrap().unwrap()).unwrap();
        let loaded = load_types(&db, VERSION, &body).unwrap();
        assert_eq!(loaded.pristine(), old_version == UNTYPED_VERSION);
        assert_eq!(
            loaded.store().has_assignments(),
            old_version == ASSIGNMENTS_VERSION
        );
        assert_eq!(
            loaded.store().content_hashes().unwrap(),
            data.types.store().content_hashes().unwrap()
        );
        body.type_context = if body.type_context.is_some() {
            None
        } else {
            Some([0; 32])
        };
        assert!(load_types(&db, VERSION, &body).is_err());
    }
    add(&mut data);
    data.save(&path, &protection, true).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute(
        "UPDATE project_data SET key=?1 WHERE key=?2",
        [records::PROTOTYPES, records::TYPE_SOURCES],
    )
    .unwrap();
    records::verify(&db, VERSION, &[records::PROTOTYPES]).unwrap();
    let body: Body =
        serde_json::from_slice(&read_blob(&db, "body", MAX_BODY).unwrap().unwrap()).unwrap();
    assert!(load_types(&db, VERSION, &body).is_err());
}

#[test]
fn sources_survive_project_reopen_with_and_without_assignments_and_undo_as_a_batch() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, protection) = sample_with_data(dir.path());
    let path = dir.path().join("copy.grproj");
    let json = serde_json::to_value(&data.session).unwrap();
    data.function_results.push(additional_function());
    let plan = prepare(&data, "typedef int Key; struct Boxed { Key key; };", false);
    assert!(data.decompiled.is_some() && data.types.store().is_empty());
    plan.apply(&mut data).unwrap();
    assert!(data.decompiled.is_none() && data.function_results[0].decompiled.is_none());
    let id = data.types.store().find(ROOT, "Boxed").unwrap().id;
    let source = data.types.provenance(id).unwrap().clone();
    assert_eq!(source.sources[0].kind, SourceKind::Header);
    assert!(data.undo_types().unwrap());
    assert!(data.types.store().is_empty() && data.types.provenance(id).is_none());
    data.save(&path, &protection, true).unwrap();
    assert_eq!(version(&path), 7);
    assert!(data.redo_types().unwrap());
    assert_eq!(data.types.provenance(id), Some(&source));
    data.edit_types(|edit| edit.rename(id, "LocalBox")).unwrap();
    for assigned in [false, true] {
        if assigned {
            data.edit_types(|edit| edit.set_memory_type(0x2000, Some(Ty::user(id))))
                .unwrap();
        }
        for embed in [false, true] {
            data.save(&path, &protection, embed).unwrap();
            assert_eq!(version(&path), 9);
            let loaded = ProjectData::load(&path).unwrap();
            assert_eq!(loaded.binary.is_some(), embed);
            assert!(loaded.cache_compatible);
            let types = &loaded.data.types;
            assert_eq!(types.provenance(id), Some(&source));
            let copy = types.store().find(ROOT, "LocalBox").unwrap();
            assert_eq!(copy.id, id);
            assert!(copy.revision > source.revision);
            assert_eq!(types.store().has_assignments(), assigned);
            assert_eq!(types.assignment_digest(), data.types.assignment_digest());
            assert_eq!(
                types.store().memory_types(),
                data.types.store().memory_types()
            );
            assert!(!types.can_undo() && !types.can_redo());
            assert_eq!(serde_json::to_value(&loaded.data.session).unwrap(), json);
        }
    }
    data.edit_types(|edit| {
        edit.set_memory_type(0x2000, Some(Ty::builtin(BuiltinId::Int)))?;
        edit.remove(id)?;
        edit.remove(edit.store().find(ROOT, "Key").unwrap().id)?;
        Ok(())
    })
    .unwrap();
    data.save(&path, &protection, true).unwrap();
    assert_eq!(version(&path), 8);
    assert!(
        ProjectData::load(&path)
            .unwrap()
            .data
            .types
            .store()
            .has_assignments()
    );
    assert!(data.undo_types().unwrap());
    assert_eq!(data.types.provenance(id), Some(&source));
}

#[test]
fn source_document_requires_known_ids_revisions_abi_and_a_bound_type_context() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, protection) = sample(dir.path());
    let path = dir.path().join("bad.grproj");
    prepare(&data, "typedef unsigned long Item;", false)
        .apply(&mut data)
        .unwrap();
    for sql in [
        "DELETE FROM project_data WHERE key='type_sources'",
        "DELETE FROM project_data WHERE key='types'",
        "INSERT INTO project_data SELECT * FROM project_data WHERE key='type_sources'",
        "UPDATE project_data SET value=zeroblob(4194305) WHERE key='type_sources'",
        "PRAGMA user_version=8",
        "PRAGMA user_version=10",
        "DELETE FROM project_data WHERE key='type_sources'; PRAGMA user_version=7",
    ] {
        data.save(&path, &protection, true).unwrap();
        Connection::open(&path).unwrap().execute_batch(sql).unwrap();
        assert!(ProjectData::load(&path).is_err(), "{sql}");
    }
    for case in [
        "unbound",
        "unknown",
        "format",
        "abi",
        "id",
        "revision",
        "digest",
        "path",
        "line",
        "empty",
        "duplicate",
        "depth",
        "version",
        "kind",
    ] {
        data.save(&path, &protection, true).unwrap();
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "type_sources", |v| {
            let entry = &mut v["entries"][0][1];
            let source = &mut entry["sources"][0];
            match case {
                "unbound" => source["name"] = "someone_else.h".into(),
                "unknown" => source["extension"] = false.into(),
                "format" => v["version"] = 2.into(),
                "abi" => v["abi"] = "x86_gcc".into(),
                "id" => v["entries"][0][0] = 1234.into(),
                "revision" => entry["revision"] = 99.into(),
                "digest" => source["sha256"] = "X".repeat(64).into(),
                "path" => source["name"] = "../source.h".into(),
                "line" => source["line"] = 0.into(),
                "empty" => v["entries"] = serde_json::json!([]),
                "duplicate" => v["entries"] = serde_json::json!([v["entries"][0], v["entries"][0]]),
                "depth" => entry["sources"] = serde_json::Value::Array(vec![source.clone(); 9]),
                "version" => source["version"] = "1.0.1".into(),
                "kind" => source["kind"] = "library".into(),
                _ => unreachable!(),
            }
        });
        if case != "unbound" {
            // A matching checksum cannot make an invalid source valid.
            let raw = read_blob(&db, "types", MAX_STORE_BYTES).unwrap().unwrap();
            let sources = read_blob(&db, "type_sources", MAX_SOURCE_BYTES)
                .unwrap()
                .unwrap();
            let hash = type_context(&raw, Some(&sources));
            rewrite_json(&db, "body", |v| v["type_context"] = serde_json::json!(hash));
        }
        drop(db);
        assert!(ProjectData::load(&path).is_err(), "{case}");
    }
}

#[test]
fn stale_plans_and_replacement_that_expands_an_assignment_cannot_leak_work() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, _) = sample_with_data(dir.path());
    let stale = prepare(&data, "typedef int Gone;", false);
    prepare(&data, "typedef uint32_t Counter;", false)
        .apply(&mut data)
        .unwrap();
    assert!(data.undo_types().unwrap());
    assert!(stale.apply(&mut data).is_err());
    assert!(data.redo_types().unwrap());
    let id = data.types.store().find(ROOT, "Counter").unwrap().id;
    data.edit_types(|edit| edit.set_memory_type(0x200c, Some(Ty::user(id))))
        .unwrap();
    data.decompiled = Some("still valid".into());
    let before = data.types.clone();
    let resize = prepare(&data, "typedef uint64_t Counter; typedef int Extra;", true);
    assert!(resize.apply(&mut data).unwrap_err().contains("section"));
    assert!(data.types.same_snapshot(&before));
    assert_eq!(data.decompiled.as_deref(), Some("still valid"));
    assert!(data.undo_types().unwrap());
    assert!(!data.types.store().has_assignments());
    assert!(data.types.store().find(ROOT, "Extra").is_none());
}

#[test]
fn library_file_is_optional_after_import_and_export_never_clobbers_a_file_or_guard() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, binary) = sample_with_data(dir.path());
    let project = dir.path().join("first.grproj");
    let library = dir.path().join("types.grtypes");
    let hint = Path::new(&data.info.path);
    let hint = hint.to_path_buf();
    prepare(
        &data,
        "typedef uint32_t Key; struct Pair { Key a, b; };",
        false,
    )
    .apply(&mut data)
    .unwrap();
    let id = data.types.store().find(ROOT, "Pair").unwrap().id;
    data.edit_types(|edit| edit.set_memory_type(0x2000, Some(Ty::user(id))))
        .unwrap();
    data.save(&project, &binary, true).unwrap();
    let abi = type_abi(&data.info).unwrap();
    let file = type_library::export(
        &data.types,
        abi,
        &BTreeSet::from([id]),
        "Pair formats",
        "2.0.0",
    )
    .unwrap();
    let guards = [BinaryProtection::open(&project).unwrap()];
    for target in [binary.path(), &project] {
        let before = fs::read(target).unwrap();
        assert!(file.save(target, &binary, &hint, &guards).is_err());
        assert_eq!(fs::read(target).unwrap(), before);
    }
    let alias = dir.path().join("alias.grtypes");
    fs::hard_link(binary.path(), &alias).unwrap();
    assert!(file.save(&alias, &binary, &hint, &guards).is_err());
    assert_eq!(fs::read(&alias).unwrap(), b"example binary");
    let missing = fs::canonicalize(dir.path())
        .unwrap()
        .join("external.grtypes");
    assert!(file.save(&missing, &binary, &missing, &guards).is_err());
    assert!(!missing.exists());
    file.save(&library, &binary, &hint, &guards).unwrap();
    assert!(file.save(&library, &binary, &hint, &guards).is_err());
    assert_eq!(fs::read(&library).unwrap(), file.bytes());

    let catalog = type_library::load(&library, abi).unwrap();
    let second = tempfile::tempdir().unwrap();
    let (mut data, second_guard) = sample(second.path());
    prepare(&data, "typedef short Other;", false)
        .apply(&mut data)
        .unwrap();
    let plan = catalog
        .preview(&data.types, abi, &catalog.all(ROOT))
        .unwrap();
    fs::write(&library, b"replaced after preview").unwrap();
    plan.apply(&mut data).unwrap();
    fs::remove_file(&library).unwrap();
    let second_project = second.path().join("second.grproj");
    data.save(&second_project, &second_guard, false).unwrap();
    let copy = ProjectData::load(&second_project).unwrap().data.types;
    let pair = copy.store().find(ROOT, "Pair").unwrap();
    assert_ne!(pair.id, id);
    assert!(!copy.store().has_assignments());
    let provenance = copy.provenance(pair.id).unwrap();
    assert_eq!(provenance.sources.len(), 2);
    assert_eq!(provenance.sources[1].version.as_deref(), Some("2.0.0"));
    assert_eq!(provenance.sources[1].kind, SourceKind::Library);

    // Windows denies writes to a retained input. Simulate a snapshot that
    // changed after analysis without relying on Unix file sharing rules.
    let mut mismatched = data.info.clone();
    mismatched.source_identity = FileIdentity::from_file(&File::open(binary.path()).unwrap());
    mismatched.sha256 = "0".repeat(64);
    let stale = BinaryProtection::open(binary.path())
        .unwrap()
        .bind_snapshot(&mismatched)
        .unwrap();
    assert!(
        file.save(&library, &stale, &hint, &guards)
            .unwrap_err()
            .contains("changed")
    );
    assert!(!library.exists());
}
