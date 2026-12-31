//! Exercise every combination implemented by this reader. Register new
//! payload fixtures alongside their production entries in SUPPORTED_EXTENSIONS.
use super::*;

struct Fixture {
    key: &'static str,
    add: fn(&mut ProjectData),
    check: fn(&ProjectData),
}

const FIXTURES: &[Fixture] = &[
    Fixture {
        key: records::LISTING,
        add: listing::add_for_matrix,
        check: listing::check_for_matrix,
    },
    Fixture {
        key: records::PROTOTYPES,
        add: prototypes::add,
        check: prototypes::check,
    },
    Fixture {
        key: records::TYPE_SOURCES,
        add: type_sources::add,
        check: type_sources::check,
    },
];

#[test]
fn supported_extensions_survive_save_reopen_and_resave_in_both_storage_modes() {
    assert_eq!(SUPPORTED_EXTENSIONS.len(), FIXTURES.len());
    assert!(
        SUPPORTED_EXTENSIONS
            .iter()
            .all(|&key| FIXTURES.iter().any(|f| f.key == key))
    );
    for mask in 1..(1 << FIXTURES.len()) {
        for embedded in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("extensions.grproj");
            let (mut data, guard) = sample(dir.path());
            let used = |index| mask & (1 << index) != 0;
            for (index, fixture) in FIXTURES.iter().enumerate() {
                if used(index) {
                    (fixture.add)(&mut data);
                }
            }
            for _ in 0..2 {
                data.save(&path, &guard, embedded).unwrap();
                let loaded = ProjectData::load(&path).unwrap();
                assert_eq!(loaded.binary.is_some(), embedded);
                loaded.data.validate_against(&data.info).unwrap();
                let db = Connection::open(&path).unwrap();
                assert_eq!(verify_database(&db).unwrap(), records::EXTENSIONS_VERSION);
                for (index, fixture) in FIXTURES.iter().enumerate() {
                    let present = blob_properties(&db, fixture.key, MAX_PROJECT as usize)
                        .unwrap()
                        .is_some();
                    assert_eq!(present, used(index), "{}", fixture.key);
                    if present {
                        (fixture.check)(&loaded.data);
                    }
                }
                let identity = data.info.source_identity;
                data = loaded.data;
                data.info.source_identity = identity;
            }
            for (index, fixture) in FIXTURES.iter().enumerate() {
                if !used(index) {
                    continue;
                }
                for sql in [
                    "DELETE FROM project_data WHERE key=?1",
                    "UPDATE project_data SET value=x'00' WHERE key=?1",
                    "INSERT INTO project_data SELECT key,value FROM project_data WHERE key=?1",
                ] {
                    data.save(&path, &guard, embedded).unwrap();
                    let db = Connection::open(&path).unwrap();
                    assert_eq!(db.execute(sql, [fixture.key]).unwrap(), 1);
                    drop(db);
                    assert!(
                        ProjectData::load(&path).is_err(),
                        "accepted {sql} for {}",
                        fixture.key
                    );
                }
            }
        }
    }
}

#[test]
fn unsupported_extensions_are_named_before_a_project_can_be_resaved() {
    for key in [
        records::LISTING,
        records::PROTOTYPES,
        records::TYPE_SOURCES,
        "future_listing",
    ] {
        if SUPPORTED_EXTENSIONS.contains(&key) {
            continue;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unsupported.grproj");
        let (mut data, guard) = sample(dir.path());
        for also_known in [false, true] {
            if also_known {
                (FIXTURES[0].add)(&mut data);
            }
            data.save(&path, &guard, true).unwrap();
            let db = Connection::open(&path).unwrap();
            db.pragma_update(None, "user_version", records::EXTENSIONS_VERSION)
                .unwrap();
            db.execute("INSERT INTO project_data VALUES (?1,x'00')", [key])
                .unwrap();
            drop(db);
            let error = ProjectData::load(&path).unwrap_err();
            if key == "future_listing" {
                assert!(error.contains("unsupported records"), "{error}");
            } else {
                assert!(
                    error.contains("Unsupported project extension") && error.contains(key),
                    "{error}"
                );
            }
        }
    }
}
