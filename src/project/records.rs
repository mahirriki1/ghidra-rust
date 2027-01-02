//! Shared project record-set rules. Each extension validates its own payload
//! and context. A reader must implement every extension present before it can
//! load (and later resave) a project.

use super::{
    ASSIGNMENTS_VERSION, Connection, DEFINITIONS_VERSION, ProjectTypes, UNTYPED_VERSION, sql_error,
};
use std::collections::BTreeSet;

pub(super) const EXTENSIONS_VERSION: i64 = 9;
/// Same record vocabulary as v9. The new interpretation is mandatory in
/// the body, even if the user has made no listing or type edits.
pub(super) const MAPPED_VERSION: i64 = 10;
pub(super) const LISTING: &str = "listing";
pub(super) const PROTOTYPES: &str = "prototypes";
pub(super) const TYPE_SOURCES: &str = "type_sources";
const EXTENSIONS: [&str; 3] = [LISTING, PROTOTYPES, TYPE_SOURCES];
const BASE: [(&str, i64); 7] = [
    ("body", 1),
    ("annotations", 1),
    ("decompiled", 1),
    ("binary", 1),
    ("discovery", 2),
    ("functions", 5),
    ("types", DEFINITIONS_VERSION),
];

pub(super) fn save_version(types: &ProjectTypes, has_extensions: bool) -> i64 {
    if has_extensions {
        EXTENSIONS_VERSION
    } else if types.store().has_assignments() {
        ASSIGNMENTS_VERSION
    } else if !types.pristine() {
        DEFINITIONS_VERSION
    } else {
        UNTYPED_VERSION
    }
}

/// Called after the application ID, version and exact schema have been checked.
pub(super) fn verify(db: &Connection, version: i64, supported: &[&str]) -> Result<(), String> {
    // Read one extra row to catch overflow without sorting or scanning the
    // table. Cap bytes before copying text, including a suffix after a NUL.
    let limit = BASE.iter().filter(|(_, since)| *since <= version).count()
        + if version >= EXTENSIONS_VERSION {
            EXTENSIONS.len()
        } else {
            0
        };
    let mut statement = db
        .prepare(
            "SELECT CASE WHEN typeof(key) = 'text' AND octet_length(key) BETWEEN 1 AND 32
                    THEN key END, typeof(value) = 'blob' FROM project_data LIMIT ?1",
        )
        .map_err(sql_error)?;
    let mut rows = statement.query([limit as i64 + 1]).map_err(sql_error)?;
    let mut keys = BTreeSet::new();
    while let Some(row) = rows.next().map_err(sql_error)? {
        if keys.len() == limit {
            return Err("Project contains an invalid record count".into());
        }
        let key: String = row
            .get::<_, Option<String>>(0)
            .map_err(sql_error)?
            .ok_or("Project record key has an invalid type or size")?;
        if !keys.insert(key) {
            return Err("Project contains duplicate records".into());
        }
        if !row.get::<_, bool>(1).map_err(sql_error)? {
            return Err("Project record has an invalid value type".into());
        }
    }
    verify_keys(&keys, version, supported)
}

pub(super) fn verify_keys(
    keys: &BTreeSet<String>,
    version: i64,
    supported: &[&str],
) -> Result<(), String> {
    for key in keys {
        if !(BASE
            .iter()
            .any(|&(name, since)| name == key && version >= since)
            || version >= EXTENSIONS_VERSION && EXTENSIONS.contains(&key.as_str()))
        {
            return Err("Project contains unsupported records".into());
        }
    }
    if !keys.contains("body") || !keys.contains("annotations") {
        return Err("Project metadata or annotations are missing".into());
    }
    if version >= EXTENSIONS_VERSION {
        if version == EXTENSIONS_VERSION && !EXTENSIONS.iter().any(|&key| keys.contains(key)) {
            return Err("Project version 9 requires at least one extension record".into());
        }
        for key in EXTENSIONS {
            if keys.contains(key) && !supported.contains(&key) {
                return Err(format!(
                    "Unsupported project extension '{key}' in this build"
                ));
            }
        }
    }
    if (matches!(version, DEFINITIONS_VERSION | ASSIGNMENTS_VERSION) || keys.contains(TYPE_SOURCES))
        && !keys.contains("types")
    {
        return Err("Project types are missing".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(keys: &[&str]) -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(super::super::SCHEMA).unwrap();
        for key in keys {
            db.execute("INSERT INTO project_data VALUES (?1,x'00')", [key])
                .unwrap();
        }
        db
    }

    #[test]
    fn every_nonempty_extension_subset_fits_both_external_and_embedded_record_sets() {
        for mask in 1..8 {
            for embedded in [false, true] {
                let mut keys: Vec<_> = BASE
                    .iter()
                    .map(|&(key, _)| key)
                    .filter(|&key| embedded || key != "binary")
                    .collect();
                for (index, key) in EXTENSIONS.into_iter().enumerate() {
                    if mask & (1 << index) != 0 {
                        keys.push(key);
                    }
                }
                let db = database(&keys);
                verify(&db, EXTENSIONS_VERSION, &EXTENSIONS).unwrap();
                assert!(verify(&db, ASSIGNMENTS_VERSION, &EXTENSIONS).is_err());
                for extension in EXTENSIONS {
                    let result = verify(&db, EXTENSIONS_VERSION, &[extension]);
                    if keys
                        .iter()
                        .any(|key| EXTENSIONS.contains(key) && *key != extension)
                    {
                        assert!(
                            result
                                .unwrap_err()
                                .contains("Unsupported project extension")
                        );
                    } else {
                        result.unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn v10_can_describe_a_map_without_extension_records() {
        for keys in [
            &["body", "annotations"][..],
            &["body", "annotations", LISTING],
        ] {
            let db = database(keys);
            verify(&db, MAPPED_VERSION, &EXTENSIONS).unwrap();
            assert_eq!(
                verify(&db, EXTENSIONS_VERSION, &EXTENSIONS).is_ok(),
                keys.len() == 3
            );
            assert_eq!(verify(&db, MAPPED_VERSION, &[]).is_ok(), keys.len() == 2);
        }
        assert!(
            verify(
                &database(&["body", "annotations", "unknown"]),
                MAPPED_VERSION,
                &EXTENSIONS
            )
            .is_err()
        );
    }

    #[test]
    fn reject_missing_dependencies_duplicates_unknown_keys_and_an_eleventh_row() {
        for keys in [
            &["body", "annotations"][..],
            &["body", "annotations", TYPE_SOURCES],
            &["body", "annotations", LISTING, LISTING],
            &["body", "annotations", PROTOTYPES, "unknown"],
            &["body", "annotations", "listing\0"],
            &["body", LISTING],
        ] {
            assert!(verify(&database(keys), EXTENSIONS_VERSION, &EXTENSIONS).is_err());
        }
        for key in [LISTING, PROTOTYPES] {
            verify(
                &database(&["body", "annotations", key]),
                EXTENSIONS_VERSION,
                &EXTENSIONS,
            )
            .unwrap();
        }
        let keys: Vec<_> = BASE
            .into_iter()
            .map(|(key, _)| key)
            .chain(EXTENSIONS)
            .collect();
        let db = database(&keys);
        db.execute("INSERT INTO project_data VALUES ('body',x'00')", [])
            .unwrap();
        assert!(
            verify(&db, EXTENSIONS_VERSION, &EXTENSIONS)
                .unwrap_err()
                .contains("record count")
        );
    }
}
