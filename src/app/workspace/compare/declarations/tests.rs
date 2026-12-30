use super::*;
use crate::linkage::{Export, Library, LinkageGap, Location, LocationKind};
use crate::linkage_ui::fixture::import;

fn pair(left: &Arc<Linkage>, right: &Arc<Linkage>) -> Report {
    compare(
        [left, right].map(|table| {
            Some(Capture {
                table: table.clone(),
                width: 8,
            })
        }),
        &AtomicBool::new(false),
    )
    .unwrap()
}

fn declarations(revised: bool) -> Arc<Linkage> {
    // The library and record IDs change independently between builds.
    let mut names = ["palette.dll", "ink.dll"];
    if revised {
        names.reverse();
    }
    let library = |name: &str| Some(names.iter().position(|&n| n == name).unwrap() as u32);
    let mut first = import(0, Some("Paint"), library("palette.dll"));
    first.stub = Some(0x1000);
    first.slot = Some(0x2000);
    first.display = Some(if revised { "Draw" } else { "Fill" }.to_owned());
    let mut second = import(1, Some("Paint"), library("ink.dll"));
    second.slot = Some(if revised { 0x2040 } else { 0x2020 });
    if revised {
        second.kind = ImportKind::Delay;
    }
    let mut versioned = import(2, Some("Paint"), None);
    versioned.version = Some(if revised { "V2" } else { "V1" }.to_owned());
    let mut ordinal = import(3, None, None);
    ordinal.ordinal = Some(42);
    ordinal.weak = revised;
    let mut scoped = import(4, Some("Size"), None);
    scoped.scope = Some(if revised {
        ImportScope::SelfImage
    } else {
        ImportScope::FlatNamespace
    });
    let mut imports = vec![
        first,
        second,
        versioned,
        ordinal,
        scoped,
        import(5, Some("Repeat"), None),
    ];
    if revised {
        imports.push(import(6, Some("Repeat"), None));
        imports.swap(0, 1);
        imports[0].id = 0;
        imports[1].id = 1;
    }
    let export = |id, name: &str, target| Export {
        id,
        raw: Some(name.to_owned()),
        display: None,
        ordinal: Some(id + 1),
        version: None,
        target,
    };
    let mut exports = [
        export(0, "Run", ExportTarget::Code { address: 0x1030 }),
        export(
            1,
            "Tape",
            ExportTarget::Forwarder {
                target: if revised { "Ink.Print" } else { "Ink.Line" }.to_owned(),
            },
        ),
        export(
            2,
            "Draw",
            if revised {
                ExportTarget::Data { address: 0x1100 }
            } else {
                ExportTarget::Resolver { address: 0x1100 }
            },
        ),
        export(3, "absent\u{202e}txt", ExportTarget::Unresolved),
        export(4, "Layer", ExportTarget::Code { address: 0x1040 }),
    ];
    exports[4].version = Some(if revised { "V2" } else { "V1" }.to_owned());
    if revised {
        exports[0].ordinal = Some(19);
    }
    Arc::new(Linkage {
        libraries: names
            .into_iter()
            .enumerate()
            .map(|(id, name)| Library {
                id: id as u32,
                name: name.into(),
            })
            .collect(),
        imports: imports.into(),
        exports: exports.into(),
        locations: vec![Location {
            import: u32::from(revised),
            kind: LocationKind::Slot,
            address: if revised { 0x2060 } else { 0x2070 },
        }]
        .into(),
        ..Default::default()
    })
}

#[test]
fn exact_owners_versions_ordinals_and_scope_ignore_display_text_and_exclude_ambiguous_keys() {
    let a = declarations(false);
    let b = declarations(true);
    let report = pair(&a, &b);
    let imports = report.view(Table::Imports).unwrap();
    let paint = imports.matching(true, "Pai");
    assert_eq!(paint.len(), 4);
    assert!(imports.matching(false, "paint").is_empty());
    assert_eq!(imports.ambiguous(), 1);
    assert!(imports.matching(false, "Repeat").is_empty());
    let rows = paint
        .iter()
        .map(|&row| imports.cells(row))
        .collect::<Vec<_>>();
    assert!(rows.contains(&["Paint", "", "V1", "Left only"].map(String::from)));
    assert!(rows.contains(&["Paint", "", "V2", "Right only"].map(String::from)));
    assert!(rows.contains(&["Paint", "ink.dll", "", "Attributes and locations"].map(String::from)));
    assert!(rows.contains(&["Paint", "palette.dll", "", "Locations changed"].map(String::from)));
    assert_eq!(imports.matching(false, "Size").len(), 2);
    let paint = paint
        .iter()
        .copied()
        .find(|&i| imports.cells(i)[1] == "ink.dll")
        .unwrap();
    assert_eq!(
        imports.endpoint(paint, 0),
        Some((
            LinkageItem::Import(1),
            Place::Data {
                address: 0x2020,
                length: 8
            }
        ))
    );
    assert_eq!(
        imports.endpoint(paint, 1),
        Some((
            LinkageItem::Import(0),
            Place::Data {
                address: 0x2040,
                length: 8
            }
        ))
    );
    assert!(imports.detail(paint, 1).0.contains("Delay load"));
    let ordinal = imports.matching(true, "")[0];
    assert_eq!(imports.cells(ordinal)[0], "Ordinal 42");
    assert!(imports.detail(ordinal, 1).0.contains("weak"));
    assert!(imports.detail(ordinal, 1).1.is_none());
}

#[test]
fn export_ordinals_and_target_kinds_are_visible_and_forwarders_are_not_followed() {
    let a = declarations(false);
    let b = declarations(true);
    let report = pair(&a, &b);
    let exports = report.view(Table::Exports).unwrap();
    assert_eq!(exports.matching(true, "").len(), 5);
    let layers = exports.matching(true, "Layer");
    assert_eq!(layers.len(), 2);
    for (&row, (version, side)) in layers.iter().zip([("V1", 0), ("V2", 1)]) {
        assert_eq!(exports.cells(row)[1], version);
        assert_eq!(exports.endpoint(row, side).unwrap().1, Place::Code(0x1040));
        assert!(exports.endpoint(row, 1 - side).is_none());
    }
    let draw = exports.matching(true, "D")[0];
    assert_eq!(exports.cells(draw)[2], "Resolver → Data");
    assert_eq!(exports.endpoint(draw, 0).unwrap().1, Place::Code(0x1100));
    assert_eq!(
        exports.endpoint(draw, 1).unwrap().1,
        Place::Data {
            address: 0x1100,
            length: 1
        }
    );
    let run = exports.matching(true, "R")[0];
    assert!(exports.detail(run, 1).0.contains("ordinal 19"));
    let tape = exports.matching(true, "Tape")[0];
    assert!(exports.detail(tape, 0).0.contains("Ink.Line"));
    assert!(exports.detail(tape, 1).0.contains("Ink.Print"));
    assert!(exports.detail(tape, 1).1.is_none());
    assert!(exports.detail(tape, 0).1.is_none());
    let missing = exports.matching(false, "absent")[0];
    assert!(!exports.cells(missing)[0].contains('\u{202e}'));
    assert!(exports.detail(missing, 0).1.is_none());
}

#[test]
fn no_partial_or_unavailable_tables_and_reports_do_not_pin_closed_programs() {
    let a = declarations(false);
    let mut b = declarations(true);
    let report = pair(&a, &b);
    assert!(report.view(Table::Imports).is_ok());
    drop(b);
    assert!(report.view(Table::Imports).is_err());
    b = declarations(true);
    Arc::get_mut(&mut b).unwrap().gaps = [LinkageGap::ImportLimit].into();
    assert!(pair(&a, &b).view(Table::Exports).is_err());
    let missing = compare([None, None], &AtomicBool::new(false)).unwrap();
    assert!(missing.view(Table::Imports).is_err());
    let canceled = compare(
        [declarations(false), declarations(true)].map(|table| Some(Capture { table, width: 8 })),
        &AtomicBool::new(true),
    );
    assert!(canceled.is_err());
}
