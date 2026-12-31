use super::*;
use crate::listing_edits::data::{ByteOrder, Encoding, Format, Formatted};
use crate::listing_edits::{Change, Selection, Span};
use crate::type_store::BuiltinId;

fn apply(data: &mut ProjectData, action: Change, stream: &[crate::model::Instruction]) {
    let edit = data
        .definitions
        .prepare(
            data.info.clone(),
            data.types.clone(),
            action,
            stream,
            data.view.iter(),
            None,
        )
        .unwrap();
    data.definitions = edit.definitions;
    data.types = edit.types;
    data.info.functions = edit.functions;
}

pub(super) fn add(data: &mut ProjectData) {
    let code = [
        crate::model::Instruction {
            address: 0x1005,
            bytes: vec![0x6c],
            mnemonic: "INSB".into(),
            operands: String::new(),
        },
        crate::model::Instruction {
            address: 0x1007,
            bytes: vec![0x20, 0x62, 0x69],
            mnemonic: "AND".into(),
            operands: "byte ptr [RDX+0x69], AH".into(),
        },
    ];
    apply(
        data,
        Change::Function {
            entry: 0x1005,
            create: true,
            selection: Selection::Ranges {
                ranges: vec![
                    Span {
                        start: 0x1005,
                        end: 0x1006,
                    },
                    Span {
                        start: 0x1007,
                        end: 0x100a,
                    },
                ],
            },
        },
        &code,
    );
    apply(
        data,
        Change::Data {
            span: Span {
                start: 0x100a,
                end: 0x100e,
            },
            element: BuiltinId::UInt32,
        },
        &[],
    );
    data.selected_address = Some(0x100a);
}

pub(super) fn check(data: &ProjectData) {
    assert_eq!(data.definitions.owner(0x1005), Some(0x1005));
    assert_eq!(data.definitions.owner(0x1006), None);
    assert_eq!(data.definitions.owner(0x1008), Some(0x1005));
    assert_eq!(
        data.definitions.unit_at(0x1009),
        Some(Span {
            start: 0x1007,
            end: 0x100a
        })
    );
    assert_eq!(
        data.definitions.cleared(0x100b),
        Some(Span {
            start: 0x100a,
            end: 0x100e
        })
    );
    assert_eq!(data.types.store().memory_at(0x100b).unwrap().0, 0x100a);
}

// Use the unclaimed prefix between the entry and first manual instruction.
fn matrix_objects() -> [Formatted; 2] {
    [
        Formatted {
            span: Span::new(0x1001, 2).unwrap(),
            format: Format::String {
                encoding: Encoding::Utf8,
                terminated: false,
            },
        },
        Formatted {
            span: Span::new(0x1003, 2).unwrap(),
            format: Format::Pointer {
                width: 2,
                order: ByteOrder::Big,
            },
        },
    ]
}

pub(super) fn add_for_matrix(data: &mut ProjectData) {
    add(data);
    for object in matrix_objects() {
        apply(data, Change::Formatted(object), &[]);
    }
}

pub(super) fn check_for_matrix(data: &ProjectData) {
    check(data);
    assert_eq!(data.definitions.formats(), &matrix_objects());
    for address in [0x1001, 0x1003] {
        let (base, _, size) = data.types.store().memory_at(address + 1).unwrap();
        assert_eq!((base, size), (address, 2));
    }
    assert_eq!(data.session.annotations[&0x1000].comment, "saved note");
}

#[test]
fn string_and_pointer_decisions_survive_both_project_modes_without_saving_values() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample(dir.path());
    for (start, length, format) in [
        (
            0x1001,
            6,
            Format::String {
                encoding: Encoding::Ascii,
                terminated: false,
            },
        ),
        (
            0x1008,
            6,
            Format::Pointer {
                width: 2,
                order: ByteOrder::Big,
            },
        ),
    ] {
        let span = Span::new(start, length).unwrap();
        apply(
            &mut data,
            Change::Formatted(Formatted { span, format }),
            &[],
        );
    }
    let canonical = data.definitions.encode().unwrap();
    assert!(!String::from_utf8_lossy(&canonical).contains("xample"));
    let destination = dir.path().join("formatted.grproj");
    for embedded in [false, true] {
        data.save(&destination, &guard, embedded).unwrap();
        let loaded = ProjectData::load(&destination).unwrap();
        assert_eq!(loaded.data.definitions.encode().unwrap(), canonical);
        assert_eq!(
            loaded.data.types.store().memory_at(0x100d).unwrap().0,
            0x1008
        );
        assert_eq!(
            loaded.data.session.annotations[&0x1000].comment,
            "saved note"
        );
        let mut edited = loaded.data;
        edited.info.source_identity = data.info.source_identity;
        assert!(
            edited
                .edit_types(|edit| edit.set_memory_type(0x1001, None))
                .is_err()
        );
        edited.save(&destination, &guard, embedded).unwrap();
        assert_eq!(
            ProjectData::load(&destination)
                .unwrap()
                .data
                .definitions
                .encode()
                .unwrap(),
            canonical
        );
    }
}

#[test]
fn version_nine_binds_disjoint_code_cleared_data_and_annotations_in_both_storage_modes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample(dir.path());
    let destination = dir.path().join("listing.grproj");
    add(&mut data);
    for embedded in [false, true] {
        data.save(&destination, &guard, embedded).unwrap();
        let db = Connection::open(&destination).unwrap();
        assert_eq!(verify_database(&db).unwrap(), records::EXTENSIONS_VERSION);
        let bytes = read_blob(&db, "listing", crate::listing_edits::MAX_DOCUMENT)
            .unwrap()
            .unwrap();
        assert!(!String::from_utf8(bytes).unwrap().contains("INSB"));
        drop(db);
        let loaded = ProjectData::load(&destination).unwrap();
        assert_eq!(loaded.binary.is_some(), embedded);
        assert_eq!(loaded.data.definitions.digest(), data.definitions.digest());
        check(&loaded.data);
        assert_eq!(loaded.data.selected_address, Some(0x100a));
        assert_eq!(
            loaded.data.session.annotations[&0x1000].comment,
            "saved note"
        );
    }
    let json = serde_json::to_value(&data.session).unwrap();
    assert!(json.get("listing").is_none());
    let db = Connection::open(&destination).unwrap();
    rewrite_json(&db, "body", |body| body["engine"] = "retired engine".into());
    drop(db);
    let loaded = ProjectData::load(&destination).unwrap();
    assert!(!loaded.cache_compatible && loaded.data.view.is_none());
    assert_eq!(loaded.data.definitions.digest(), data.definitions.digest());
}

#[test]
fn tampered_listing_records_old_version_downgrades_and_stale_views_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample(dir.path());
    let path = dir.path().join("edited.grproj");
    apply(
        &mut data,
        Change::Clear(Span {
            start: 0x1008,
            end: 0x100a,
        }),
        &[],
    );
    for mutation in 0..5 {
        data.save(&path, &guard, true).unwrap();
        let db = Connection::open(&path).unwrap();
        match mutation {
            0 => {
                db.execute("DELETE FROM project_data WHERE key='listing'", [])
                    .unwrap();
            }
            1 => {
                db.pragma_update(None, "user_version", 6).unwrap();
            }
            2 => {
                rewrite_json(&db, "body", |body| {
                    body["listing_context"] = serde_json::json!([0u8; 32].as_slice())
                });
            }
            3 => {
                let mut record: serde_json::Value =
                    serde_json::from_slice(&read_blob(&db, "listing", 4096).unwrap().unwrap())
                        .unwrap();
                record["cleared"][0]["end"] = 0x2000.into();
                let bytes = serde_json::to_vec(&record).unwrap();
                db.execute(
                    "UPDATE project_data SET value=?1 WHERE key='listing'",
                    params![bytes],
                )
                .unwrap();
                let hash: [u8; 32] = Sha256::digest(bytes).into();
                rewrite_json(&db, "body", |body| {
                    body["listing_context"] = serde_json::json!(hash)
                });
            }
            _ => {
                rewrite_json(&db, "body", |body| {
                    body["mappings"][0]["addresses"] = serde_json::json!([0x1008])
                });
            }
        }
        drop(db);
        assert!(
            ProjectData::load(&path).is_err(),
            "accepted mutation {mutation}"
        );
    }
    data.function_results.push(additional_function());
    assert!(data.save(&path, &guard, true).is_err());
}

#[test]
fn code_only_edits_require_no_type_abi_and_an_undo_preserves_the_required_version() {
    for firmware in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let (mut data, guard) = sample(directory.path());
        let path = directory.path().join("code.grproj");
        if firmware {
            // A real untyped mapping must survive undo even with no listing
            // records left. A plain linked x64 image can return to v6.
            let loader =
                crate::loader::Loader::raw("arm", "0x1000", "thumb .text 0 0x1000 14").unwrap();
            let (target, _, sections) = loader.raw_layout(data.info.file_len).unwrap();
            data.info.loader = loader;
            data.info.format = "Raw".into();
            data.info.architecture = target.name.into();
            data.info.sections = sections;
            assert!(type_abi(&data.info).is_err());
        }
        let edit = data
            .definitions
            .prepare(
                data.info.clone(),
                data.types.clone(),
                Change::Clear(Span {
                    start: 0x1008,
                    end: 0x100a,
                }),
                &[],
                data.view.iter(),
                None,
            )
            .unwrap();
        data.definitions = edit.definitions;
        data.save(&path, &guard, true).unwrap();
        let loaded = ProjectData::load(&path).unwrap();
        assert_eq!(loaded.data.definitions.digest(), data.definitions.digest());
        let edits = edit
            .undo
            .unwrap()
            .undo(data.info.clone(), data.types.clone())
            .unwrap();
        data.definitions = edits.definitions;
        data.save(&path, &guard, true).unwrap();
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            verify_database(&db).unwrap(),
            if firmware {
                records::MAPPED_VERSION
            } else {
                UNTYPED_VERSION
            }
        );
        assert!(read_blob(&db, "listing", 4096).unwrap().is_none());
        drop(db);
        assert_eq!(
            ProjectData::load(&path).unwrap().data.info.loader,
            data.info.loader
        );
    }
}
