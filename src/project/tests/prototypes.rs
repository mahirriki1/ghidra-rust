use super::*;
use crate::signatures::{
    CallingConvention, SignatureBase, SignatureType, StoragePlan, state_digest,
};
use crate::type_store::{BuiltinId, Composite, Field, Kind, Ty, TypeRecord};

#[test]
fn styled_notes_and_extended_prototypes_round_trip_without_container_changes() {
    for version in [6, 7] {
        check_styled(version);
    }
}
fn check_styled(expected: u32) {
    use crate::session::{AnalystReference, CommentKind, ReviewedRegion};
    let dir = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample_with_data(dir.path());
    add(&mut data);
    assert_eq!(data.session.version, 4);
    let pc = 0x1000;
    let note = data.session.annotations.get_mut(&pc).unwrap();
    note.plate_comment = "Public header".into();
    note.function_note = "**Local** investigation".into();
    note.note_colors[CommentKind::Plate as usize] = Some([11, 22, 33]);
    note.note_colors[CommentKind::Function as usize] = Some([44, 55, 66]);
    if expected == 7 {
        note.region = Some(ReviewedRegion {
            name: ".sample".into(),
            length: 1,
            permissions: "rx".into(),
        });
        note.analyst_refs.push(AnalystReference {
            to: pc,
            kind: "READ".into(),
            operand: -1,
            primary: true,
        });
    }
    data.session.upgrade_version();
    assert_eq!(data.session.version, expected);
    let sidecar = dir.path().join("notes.json");
    data.session.save(&sidecar, &guard).unwrap();
    let restored = Session::load(&sidecar, &data.info.sha256).unwrap();
    assert_eq!(restored.annotations, data.session.annotations);
    assert_eq!(restored.signatures, data.session.signatures);
    for embedded in [false, true] {
        let path = dir.path().join(format!("styled-{embedded}.grproj"));
        for bad in [None, Some(expected - 1), Some(8), Some(expected)] {
            data.save(&path, &guard, embedded).unwrap();
            assert_eq!(version(&path), 9);
            if let Some(v) = bad {
                let db = Connection::open(&path).unwrap();
                rewrite_json(&db, "annotations", |value| {
                    value["version"] = v.into();
                    if v == expected {
                        value["signatures"] = serde_json::json!(data.session.signatures);
                    }
                });
                drop(db);
                assert!(
                    ProjectData::load(&path).is_err(),
                    "invalid or duplicate v{v}"
                );
            } else {
                let session = ProjectData::load(&path).unwrap().data.session;
                assert_eq!(session.version, expected);
                assert_eq!(session.annotations, restored.annotations);
                assert_eq!(session.signatures, restored.signatures);
            }
        }
    }
    let mut orphan = data.session.clone();
    orphan
        .annotations
        .get_mut(&pc)
        .unwrap()
        .plate_comment
        .clear();
    assert!(orphan.validate().is_err());
    let original = orphan.annotations[&pc].bytes();
    orphan.annotations.get_mut(&pc).unwrap().function_note =
        "a".repeat(crate::session::MAX_COMMENT_BYTES + 1);
    assert!(orphan.annotations[&pc].bytes() > original);
    orphan.annotations.get_mut(&pc).unwrap().note_colors = [None; 5];
    assert!(orphan.validate().is_err());
}

fn version(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap()
}

/// Also used by the combined project extension matrix on the original sample.
pub(super) fn add(data: &mut ProjectData) {
    let id = data
        .edit_types(|edit| {
            edit.insert(TypeRecord::new(
                "Reading",
                Kind::Struct(Composite::packed(vec![Field::new(
                    "value",
                    Ty::builtin(BuiltinId::Double),
                )])),
            ))
        })
        .unwrap();
    let mut proposal = signature(0x1000);
    proposal.abi = crate::signatures::current_abi(&data.info).unwrap();
    proposal.convention = CallingConvention::SystemV;
    proposal.return_type = SignatureType {
        base: SignatureBase::Project(id),
        pointer_depth: 0,
    };
    proposal.parameters[0].ty.base = SignatureBase::Project(id);
    proposal.parameters[1].ty.base = SignatureBase::F32;
    proposal.bind_types(&data.types).unwrap();
    data.set_signature(0x1000, Some(proposal)).unwrap();
}

pub(super) fn check(data: &ProjectData) {
    let prototype = data
        .session
        .signatures
        .iter()
        .find(|s| s.function == 0x1000)
        .unwrap();
    assert_eq!(data.session.version, 4);
    assert_eq!(prototype.convention, CallingConvention::SystemV);
    let SignatureBase::Project(id) = prototype.return_type.base else {
        panic!("lost project return type");
    };
    assert_eq!(data.types.store().get(id).unwrap().name, "Reading");
    assert_eq!(
        prototype.parameters[0].ty,
        SignatureType {
            base: SignatureBase::Project(id),
            pointer_depth: 1
        }
    );
    assert_eq!(prototype.parameters[1].ty.base, SignatureBase::F32);
    prototype.check_types(&data.types).unwrap();
    let plan = StoragePlan::for_signature(prototype, &data.types, Abi::X64Gcc).unwrap();
    // Reading contains one double, so System V returns it in the SSE bank.
    assert_eq!(plan.return_storage(), "XMM0:8");
    assert_eq!(plan.parameter_storage(0).as_deref(), Some("RDI:8"));
    assert_eq!(plan.parameter_storage(1).as_deref(), Some("XMM0:4"));
}

#[test]
fn older_scalar_projects_migrate_only_on_extended_edits_and_keep_assignments_and_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("portable.grproj");
    let sidecar = dir.path().join("portable.json");
    for old in 6..=8 {
        let (mut data, guard) = sample_with_data(dir.path());
        let mut original = signature(0x1000);
        original.abi = Abi::X64Gcc.language().into();
        data.set_signature(0x1000, Some(original.clone())).unwrap();
        if old >= 7 {
            data.edit_types(|edit| {
                let id = edit.insert(TypeRecord::new(
                    "Flag",
                    Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
                ))?;
                if old == 8 {
                    edit.set_memory_type(0x2000, Some(Ty::user(id)))?;
                }
                Ok(())
            })
            .unwrap();
        }
        data.save(&path, &guard, true).unwrap();
        assert_eq!(version(&path), old);
        let db = Connection::open(&path).unwrap();
        rewrite_json(&db, "body", |v| {
            v["signature_fingerprint"] = crate::signatures::SIGNATURE_FINGERPRINT.into()
        });
        let legacy = read_blob(&db, "annotations", session::MAX_SESSION_BYTES as usize)
            .unwrap()
            .unwrap();
        assert!(!String::from_utf8(legacy).unwrap().contains("convention"));
        drop(db);
        let mut reopened = ProjectData::load(&path).unwrap();
        assert!(reopened.cache_compatible);
        assert_eq!(reopened.data.session.version, 3);
        assert_eq!(reopened.data.session.signatures, [original]);
        let data = &mut reopened.data;
        data.info.source_identity = FileIdentity::from_file(&File::open(guard.path()).unwrap());
        add(data);
        assert_eq!(data.session.version, 4);
        data.session.save(&sidecar, &guard).unwrap();
        let imported = Session::load(&sidecar, &data.info.sha256).unwrap();
        assert_eq!(imported.signatures, data.session.signatures);
        assert!(
            imported.signatures[0]
                .check_types(&ProjectTypes::default())
                .is_err()
        );
        let mut downgrade = imported.clone();
        downgrade.version = 3;
        assert!(downgrade.validate().is_err());
        data.save(&path, &guard, true).unwrap();
        assert_eq!(version(&path), 9);
        let loaded = ProjectData::load(&path).unwrap().data;
        check(&loaded);
        assert_eq!(loaded.session.signatures, data.session.signatures);
        assert_eq!(loaded.session.annotations[&0x1000].comment, "saved note");
        assert_eq!(loaded.types.store().has_assignments(), old == 8);
        imported.signatures[0].check_types(&loaded.types).unwrap();
        assert_eq!(loaded.types.store().len(), if old == 6 { 1 } else { 2 });
    }
}

#[test]
fn extension_round_trips_and_removing_the_last_extended_signature_restores_legacy_storage() {
    for embedded in [false, true] {
        for legacy in 6..=8 {
            let dir = tempfile::tempdir().unwrap();
            let (mut data, guard) = sample_with_data(dir.path());
            let path = dir.path().join("prototypes.grproj");
            if legacy >= 7 {
                data.edit_types(|tx| {
                    tx.insert(TypeRecord::new(
                        "Count",
                        Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
                    ))?;
                    if legacy == 8 {
                        tx.set_memory_type(0x2000, Some(Ty::builtin(BuiltinId::UInt32)))?;
                    }
                    Ok(())
                })
                .unwrap();
            }
            let mut scalar = signature(0x1000);
            scalar.abi = Abi::X64Gcc.language().into();
            let mut custom = scalar.clone();
            custom.return_type.base = SignatureBase::F64;
            data.set_signature(0x1000, Some(custom.clone())).unwrap();
            data.save(&path, &guard, embedded).unwrap();
            assert_eq!(version(&path), 9);
            let mut loaded = ProjectData::load(&path).unwrap();
            assert_eq!(loaded.binary.is_some(), embedded);
            assert_eq!(loaded.data.session.signatures, [custom]);
            assert_eq!(
                loaded.data.session.annotations[&0x1000].comment,
                "saved note"
            );
            assert_eq!(loaded.data.types.store().has_assignments(), legacy == 8);
            loaded.data.info.source_identity = data.info.source_identity;
            loaded
                .data
                .set_signature(0x1000, Some(scalar.clone()))
                .unwrap();
            loaded.data.save(&path, &guard, embedded).unwrap();
            assert_eq!(version(&path), legacy);
            let saved = ProjectData::load(&path).unwrap();
            assert_eq!(saved.data.session.version, 3);
            assert_eq!(saved.data.session.signatures, [scalar]);
            assert_eq!(saved.binary.is_some(), embedded);
            assert_eq!(saved.data.types.store().has_assignments(), legacy == 8);
        }
    }
}

#[test]
fn sibling_extensions_keep_legacy_signatures_inline_and_cannot_be_silently_discarded() {
    let directory = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample_with_data(directory.path());
    let path = directory.path().join("sibling.grproj");
    let mut scalar = signature(0x1000);
    scalar.abi = Abi::X64Gcc.language().into();
    data.set_signature(0x1000, Some(scalar)).unwrap();
    data.edit_types(|tx| {
        tx.insert(TypeRecord::new(
            "Legacy",
            Kind::typedef(Ty::builtin(BuiltinId::Int)),
        ))
    })
    .unwrap();
    for sibling in [records::LISTING, records::TYPE_SOURCES] {
        data.save(&path, &guard, false).unwrap();
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "user_version", records::EXTENSIONS_VERSION)
            .unwrap();
        db.execute("INSERT INTO project_data VALUES (?1,x'00')", [sibling])
            .unwrap();
        // Exercise the common key check and just the signature codec. The
        // sibling's payload is deliberately opaque to this feature branch.
        records::verify(&db, records::EXTENSIONS_VERSION, &[sibling]).unwrap();
        let bytes = read_blob(&db, "annotations", session::MAX_SESSION_BYTES as usize)
            .unwrap()
            .unwrap();
        let inline =
            crate::project::prototypes::load(&db, records::EXTENSIONS_VERSION, &bytes).unwrap();
        assert_eq!(inline.version, 3);
        assert_eq!(inline.signatures, data.session.signatures);
        let mut missing = inline;
        missing.version = 4;
        missing.signatures.clear();
        assert!(
            crate::project::prototypes::load(
                &db,
                records::EXTENSIONS_VERSION,
                &serde_json::to_vec(&missing).unwrap()
            )
            .is_err()
        );
        drop(db);
        if !SUPPORTED_EXTENSIONS.contains(&sibling) {
            let error = ProjectData::load(&path).expect_err("unsupported extension");
            assert!(
                error.contains("Unsupported project extension") && error.contains(sibling),
                "{error}"
            );
        }
    }
}

#[test]
fn version_nine_rejects_split_state_conflicts_retargeting_and_missing_definitions() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample(dir.path());
    let path = dir.path().join("altered.grproj");
    add(&mut data);
    for fault in 0..12 {
        data.save(&path, &guard, false).unwrap();
        let db = Connection::open(&path).unwrap();
        match fault {
            0 => db
                .execute_batch("DELETE FROM project_data WHERE key='prototypes'")
                .unwrap(),
            1 => db.execute_batch("PRAGMA user_version=8").unwrap(),
            2 => rewrite_json(&db, "annotations", |v| {
                v["signatures"] = serde_json::to_value(&data.session.signatures).unwrap()
            }),
            3 => rewrite_json(&db, "prototypes", |v| {
                v[0]["convention"] = "microsoft_x64".into()
            }),
            4 => rewrite_json(&db, "prototypes", |v| {
                v[0]["type_context"] = "f".repeat(64).into()
            }),
            5 => {
                // Recompute the enclosing signature digest too. The binding
                // must still reject a colliding ID in another type snapshot.
                let mut forged = data.session.signatures.clone();
                forged[0].type_context = "0".repeat(64);
                rewrite_json(&db, "prototypes", |v| {
                    *v = serde_json::to_value(&forged).unwrap()
                });
                rewrite_json(&db, "body", |v| {
                    v["signature_context"] = state_digest(&forged).into()
                });
            }
            6 => {
                db.execute_batch("DELETE FROM project_data WHERE key='types'")
                    .unwrap();
                rewrite_json(&db, "body", |v| v["type_context"] = serde_json::Value::Null);
            }
            7 => rewrite_json(&db, "annotations", |v| v["version"] = 3.into()),
            8 => db
                .execute_batch(
                    "INSERT INTO project_data SELECT * FROM project_data WHERE key='prototypes'",
                )
                .unwrap(),
            9 => {
                db.execute(
                    "UPDATE project_data SET value=zeroblob(?1) WHERE key='prototypes'",
                    [crate::signatures::MAX_SIGNATURE_BYTES as i64 + 1],
                )
                .unwrap();
            }
            10 => {
                rewrite_json(&db, "prototypes", |v| *v = serde_json::json!([]));
                rewrite_json(&db, "body", |v| {
                    v["signature_context"] = state_digest(&[]).into()
                });
            }
            _ => {
                let legacy = [signature(0x1000)];
                rewrite_json(&db, "prototypes", |v| {
                    *v = serde_json::to_value(&legacy).unwrap()
                });
                rewrite_json(&db, "body", |v| {
                    v["signature_context"] = state_digest(&legacy).into()
                });
            }
        }
        drop(db);
        assert!(ProjectData::load(&path).is_err(), "fault {fault}");
    }
}

#[test]
fn dependent_type_edits_replan_storage_and_undo_or_reject_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, _) = sample(dir.path());
    let (item, alias) = data
        .edit_types(|edit| {
            let item = edit.insert(TypeRecord::new(
                "Value",
                Kind::typedef(Ty::builtin(BuiltinId::Double)),
            ))?;
            let alias = edit.insert(TypeRecord::new("Payload", Kind::typedef(Ty::user(item))))?;
            Ok((item, alias))
        })
        .unwrap();
    let mut prototype = signature(0x1000);
    prototype.abi = Abi::X64Gcc.language().into();
    prototype.return_type.base = SignatureBase::Project(alias);
    prototype.bind_types(&data.types).unwrap();
    data.set_signature(0x1000, Some(prototype.clone())).unwrap();
    assert!(data.view.is_none() && data.decompiled.is_none());
    let layout = |data: &ProjectData| {
        StoragePlan::for_signature(&data.session.signatures[0], &data.types, Abi::X64Gcc)
            .unwrap()
            .return_storage()
    };
    assert_eq!(layout(&data), "XMM0:8");
    data.discovery = Some(Arc::new(discovered(&data)));
    let before = data.types.clone();
    assert!(data.edit_types(|edit| edit.remove(alias)).is_err());
    assert!(data.undo_types().is_err());
    assert!(data.types.same_snapshot(&before));
    assert!(data.discovery.is_some());
    let mut record = data.types.store().get(item).unwrap().clone();
    record.kind = Kind::typedef(Ty::builtin(BuiltinId::LongDouble));
    assert!(
        data.edit_types(|edit| edit.replace(record.clone()))
            .is_err()
    );
    assert!(data.types.same_snapshot(&before));
    record.kind = Kind::typedef(Ty::builtin(BuiltinId::UInt64));
    data.edit_types(|edit| edit.replace(record)).unwrap();
    assert_eq!(layout(&data), "RAX:8");
    assert!(data.discovery.is_none());
    assert_ne!(
        prototype.type_context,
        data.session.signatures[0].type_context
    );
    assert!(data.set_signature(0x1000, Some(prototype.clone())).is_err());
    assert!(data.undo_types().unwrap());
    assert_eq!(data.session.signatures, [prototype]);
    assert_eq!(layout(&data), "XMM0:8");
    assert!(data.redo_types().unwrap());
    assert_eq!(layout(&data), "RAX:8");
    data.set_signature(0x1000, None).unwrap();
    data.edit_types(|edit| edit.remove(alias)).unwrap();
    assert!(data.session.signatures.is_empty());
    assert_eq!(data.session.version, 4);
}

#[test]
fn convention_only_session_needs_no_definition_blob_and_old_purge_caches_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample(dir.path());
    let path = dir.path().join("cleanup.grproj");
    data.info.architecture = "x86".into();
    data.info.format = "PE".into();
    let mut prototype = signature(0x1000);
    prototype.abi = Abi::X86Windows.language().into();
    data.session.signatures = vec![prototype.clone()];
    data.session.upgrade_version();
    data.save(&path, &guard, true).unwrap();
    let db = Connection::open(&path).unwrap();
    rewrite_json(&db, "body", |v| {
        v["signature_fingerprint"] = crate::signatures::SIGNATURE_FINGERPRINT.into()
    });
    drop(db);
    let old = ProjectData::load(&path).unwrap();
    assert!(!old.cache_compatible && old.data.view.is_none());
    assert_eq!(old.data.session.signatures, data.session.signatures);
    prototype.convention = CallingConvention::Cdecl;
    data.set_signature(0x1000, Some(prototype)).unwrap();
    data.save(&path, &guard, true).unwrap();
    assert_eq!(version(&path), 9);
    let loaded = ProjectData::load(&path).unwrap();
    assert!(loaded.cache_compatible && loaded.data.types.pristine());
    assert_eq!(loaded.data.session.signatures, data.session.signatures);
}

#[test]
fn analyst_v5_preserves_split_prototypes_and_both_v4_dialects() {
    use crate::session::{Bookmark, Markings};
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("markup.grproj");
    let sidecar = directory.path().join("markup.json");
    let (mut data, guard) = sample(directory.path());
    let pc = 0x1000;
    data.session.annotations.get_mut(&pc).unwrap().pre_comment = "before".into();
    data.session.upgrade_version();
    data.save(&project, &guard, false).unwrap();
    assert_eq!(version(&project), 6);
    // Historical pre-comment writer used v4 in a version 6 project.
    let db = Connection::open(&project).unwrap();
    rewrite_json(&db, "annotations", |v| v["version"] = 4.into());
    drop(db);
    let old = ProjectData::load(&project).unwrap().data.session;
    assert_eq!(old.version, 5);
    assert_eq!(old.annotations[&pc].pre_comment, "before");

    let note = data.session.annotations.get_mut(&pc).unwrap();
    note.plate_comment = "Parser".into();
    note.post_comment = "after".into();
    note.marks = Markings {
        bookmark: Some(Bookmark {
            category: "Checks".into(),
            text: "Inspect".into(),
        }),
        tags: vec!["parser".into(), "tested".into()],
        address_color: Some([1, 2, 3]),
        function_color: Some([42, 91, 144]),
    };
    add(&mut data);
    assert_eq!(data.session.version, 5);
    data.session.save(&sidecar, &guard).unwrap();
    let notes = Session::load(&sidecar, &data.info.sha256).unwrap();
    assert_eq!(notes.signatures, data.session.signatures);
    assert_eq!(notes.annotations, data.session.annotations);
    for embedded in [false, true] {
        data.save(&project, &guard, embedded).unwrap();
        assert_eq!(version(&project), 9);
        let reopened = ProjectData::load(&project).unwrap().data;
        assert_eq!(reopened.session.signatures, notes.signatures);
        assert_eq!(reopened.session.annotations, notes.annotations);
        assert_eq!(reopened.session.version, 5);
        let db = Connection::open(&project).unwrap();
        assert!(
            read_blob(&db, "prototypes", session::MAX_SESSION_BYTES as usize)
                .unwrap()
                .is_some()
        );
        rewrite_json(&db, "annotations", |v| {
            assert_eq!(v["signatures"], serde_json::json!([]));
            v["version"] = 4.into();
        });
        drop(db);
        assert!(
            ProjectData::load(&project).is_err(),
            "v4 must reject v5-only fields"
        );
    }
    data.set_signature(pc, None).unwrap();
    data.save(&project, &guard, false).unwrap();
    let reopened = ProjectData::load(&project).unwrap().data.session;
    assert!(reopened.signatures.is_empty());
    assert_eq!(reopened.annotations, notes.annotations);
    assert_eq!(reopened.version, 5);
}

#[test]
fn mixed_v4_preserves_pre_comments_and_bound_signatures_without_weakening_split_storage() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("mixed.grproj");
    let sidecar = directory.path().join("mixed.json");
    let (mut data, guard) = sample(directory.path());
    add(&mut data);
    let pc = 0x1000;
    data.session.annotations.get_mut(&pc).unwrap().pre_comment = "Check returned reading".into();

    // Test an input assembled with both historical v4 fields. A sidecar
    // carries the whole signature. A v9 project must still split it.
    assert_eq!(data.session.version, 4);
    std::fs::write(&sidecar, serde_json::to_vec(&data.session).unwrap()).unwrap();
    let imported = Session::load(&sidecar, &data.info.sha256).unwrap();
    assert_eq!(imported.version, 5);
    assert_eq!(imported.signatures, data.session.signatures);
    assert_eq!(imported.annotations, data.session.annotations);
    data.session = imported;
    data.save(&project, &guard, false).unwrap();
    let db = Connection::open(&project).unwrap();
    rewrite_json(&db, "annotations", |v| {
        v["version"] = 4.into();
        assert_eq!(v["signatures"], serde_json::json!([]));
    });
    drop(db);
    let reopened = ProjectData::load(&project).unwrap().data;
    assert_eq!(reopened.session.version, 5);
    assert_eq!(reopened.session.annotations, data.session.annotations);
    assert_eq!(reopened.session.signatures, data.session.signatures);
    reopened.session.signatures[0]
        .check_types(&reopened.types)
        .unwrap();

    let db = Connection::open(&project).unwrap();
    db.execute_batch("DELETE FROM project_data WHERE key='prototypes'")
        .unwrap();
    rewrite_json(&db, "annotations", |v| {
        v["signatures"] = serde_json::to_value(&data.session.signatures).unwrap();
    });
    drop(db);
    assert!(ProjectData::load(&project).is_err());
}
